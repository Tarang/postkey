import Foundation

struct AssetBalance: Identifiable, Sendable, Equatable {
    let asset: CanonicalAsset
    /// Exact units, without the symbol. A failed read must never become a zero.
    let amount: String?

    var id: String { asset.id }
    var isPositive: Bool { amount.map { $0 != "0" } ?? false }
}

struct NetworkBalance: Identifiable, Sendable, Equatable {
    enum VerificationIssue: Error, Equatable, Sendable {
        case invalidAddress, invalidProvider, wrongNetwork, unreachable
    }

    let chain: SupportedChain
    let assets: [AssetBalance]
    var verificationIssue: VerificationIssue? = nil

    var id: UInt64 { chain.id }
    var isUnavailable: Bool { assets.allSatisfy { $0.amount == nil } }
    var isPartial: Bool { !isUnavailable && assets.contains { $0.amount == nil } }
    var hasFunds: Bool { assets.contains(where: \.isPositive) }
}

/// On-demand, read-only lookups using just the public wallet address. No app
/// connection, device credential, spending key or signing service is involved.
struct WalletBalanceService: Sendable {
    private static let session = WorkerAPIClient.makeHardenedNoRedirectSession()
    private let fetch: @Sendable (URLRequest) async throws -> (Data, URLResponse)

    // Keep Polygon entirely outside the signing and transfer registries.
    // https://docs.polygon.technology/pos/reference/rpc-endpoints
    private static let polygon = SupportedChain(
        chainId: 137, slug: "polygon", displayName: "Polygon", nativeSymbol: "POL", isTestnet: false,
        defaultPrimaryRpcURL: URL(string: "https://polygon.drpc.org")!,
        defaultSecondaryRpcURL: URL(string: "https://polygon.publicnode.com")!,
        defaultBundlerURL: nil, explorerBaseURL: URL(string: "https://polygonscan.com")!, entryPointV07: ""
    )
    // Polygon's existing USDT contract now represents USDT0. Read it only once.
    private static let polygonUSDT = "0xc2132D05D31c914a87C6611C10748AEb04B58e8F"
    private static let polygonAssets = [
        CanonicalAsset(assetId: "eip155:137/slip44:966", chainId: 137, contractAddress: nil,
                       decimals: 18, symbol: "POL", issuer: "Polygon", representation: .native, transferProfile: .standard),
        CanonicalAsset(assetId: "eip155:137/erc20:\(polygonUSDT)", chainId: 137, contractAddress: polygonUSDT,
                       decimals: 6, symbol: "USDT0", issuer: "Tether", representation: .omnichain, transferProfile: .standard)
    ]

    init(fetch: @escaping @Sendable (URLRequest) async throws -> (Data, URLResponse) = {
        try await WalletBalanceService.session.data(for: $0)
    }) {
        self.fetch = fetch
    }

    func balances(for address: String, preferences: RpcPreferences) async -> [NetworkBalance] {
        async let ethereum = read(.ethereumMainnet, address, preferences)
        async let base = read(.baseMainnet, address, preferences)
        async let arbitrum = read(.arbitrumOne, address, preferences)
        async let polygon = polygonBalances(for: address, preferences: preferences)
        return await [ethereum, base, arbitrum, polygon]
    }

    /// For a separate, explicitly requested public-address check, avoid
    /// disclosing that address to providers for any other network.
    func polygonBalances(for address: String, preferences: RpcPreferences) async -> NetworkBalance {
        await read(Self.polygon, address, preferences)
    }

    func ledgerBalances(for address: String, chain: SupportedChain, preferences: RpcPreferences) async -> NetworkBalance {
        await read(chain, address, preferences, ledgerOnly: true)
    }

    private func read(_ chain: SupportedChain, _ address: String, _ preferences: RpcPreferences,
                      ledgerOnly: Bool = false) async -> NetworkBalance {
        let assets = chain.id == Self.polygon.id ? Self.polygonAssets :
            CanonicalTokenRegistry.bundledV1.assets.filter {
                $0.chainId == chain.chainId && (!ledgerOnly || $0.symbol == "USDC" || $0.contractAddress == nil)
            }
        var rows = assets.map { AssetBalance(asset: $0, amount: nil) }
        // Verify the endpoint before disclosing the address. Never silently
        // switch to another provider if a user's configured endpoint fails.
        guard let holder = PublicAddressCheck.validated(address)?.lowercased() else {
            return NetworkBalance(chain: chain, assets: rows, verificationIssue: .invalidAddress)
        }
        let url: URL
        switch await verifiedEndpoint(chain, preferences) {
        case .failure(let issue):
            return NetworkBalance(chain: chain, assets: rows, verificationIssue: issue)
        case .success(let verified):
            url = verified
        }

        // The bundled registry bounds concurrency to at most four reads per chain.
        await withTaskGroup(of: (Int, AssetBalance).self) { group in
            for (index, asset) in assets.enumerated() {
                group.addTask {
                    let amount = await balance(of: asset, holder: holder, url: url)
                    return (index, AssetBalance(asset: asset, amount: amount))
                }
            }
            for await (index, row) in group { rows[index] = row }
        }
        return NetworkBalance(chain: chain, assets: rows)
    }

    func verifiedEndpoint(_ chain: SupportedChain, _ preferences: RpcPreferences) async
        -> Result<URL, NetworkBalance.VerificationIssue> {
        var candidates = [preferences.primaryRpc(for: chain)]
        // Only try a bundled secondary when the bundled primary is unreachable.
        // No address has been sent yet. A wrong chain ID always stops the lookup.
        if preferences.customPrimaryRpcByChain[chain.id] == nil,
           preferences.customSecondaryRpcByChain[chain.id] == nil {
            candidates.append(chain.defaultSecondaryRpcURL)
        }
        for url in candidates {
            guard url.scheme?.lowercased() == "https", let host = url.host, !host.isEmpty,
                  url.user == nil, url.password == nil, url.fragment == nil else { return .failure(.invalidProvider) }
            if let chainID = await rpc(url, method: "eth_chainId", params: []) {
                return Self.quantity(chainID) == String(chain.chainId) ? .success(url) : .failure(.wrongNetwork)
            }
        }
        return .failure(.unreachable)
    }

    // URLSession reports an explicit "/" for an HTTPS origin with no path.
    // Preserve the exact host, port, path and query in every other case.
    private static func canonicalEndpoint(_ url: URL) -> URL {
        guard var parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              parts.percentEncodedPath.isEmpty else { return url }
        parts.percentEncodedPath = "/"
        return parts.url ?? url
    }

    private func balance(of asset: CanonicalAsset, holder: String, url: URL) async -> String? {
        let atomic: String?
        if let contract = asset.contractAddress {
            // ERC-20 balanceOf(address) takes one left-padded ABI word.
            let data = "0x70a08231" + String(repeating: "0", count: 24) + holder.dropFirst(2)
            guard let result = await rpc(url, method: "eth_call",
                                         params: [["to": contract, "data": data], "latest"]) else { return nil }
            atomic = Self.quantity(result, abiWord: true)
        } else {
            guard let result = await rpc(url, method: "eth_getBalance", params: [holder, "latest"]) else { return nil }
            atomic = Self.quantity(result)
        }
        return atomic.map { WireEncoding.formatAtomicDecimal($0, decimals: asset.decimals) }
    }

    func rpc(_ url: URL, method: String, params: [Any]) async -> String? {
        let id = UUID().uuidString
        var request = URLRequest(url: url, timeoutInterval: 6)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        do {
            try Task.checkCancellation()
            request.httpBody = try JSONSerialization.data(withJSONObject: [
                "jsonrpc": "2.0", "id": id, "method": method, "params": params
            ])
            let (body, response) = try await fetch(request)
            guard (response as? HTTPURLResponse)?.statusCode == 200, let actual = response.url,
                  Self.canonicalEndpoint(actual) == Self.canonicalEndpoint(url),
                  body.count <= 16_384,
                  let reply = try JSONSerialization.jsonObject(with: body) as? [String: Any],
                  reply["jsonrpc"] as? String == "2.0", reply["id"] as? String == id,
                  reply["error"] == nil else { return nil }
            return reply["result"] as? String
        } catch {
            return nil
        }
    }

    /// JSON-RPC quantities omit leading zeroes. ABI data is exactly 32 bytes.
    /// Preserve the entire uint256 range without converting through Double.
    private static func quantity(_ value: String, abiWord: Bool = false) -> String? {
        guard value.hasPrefix("0x") else { return nil }
        let digits = value.dropFirst(2)
        guard (1...64).contains(digits.count), digits.allSatisfy({ $0.isASCII && $0.isHexDigit }),
              abiWord ? digits.count == 64 : (digits.count == 1 || digits.first != "0"),
              let data = WireEncoding.hexToData((digits.count.isMultiple(of: 2) ? "" : "0") + digits) else { return nil }
        return MinimalRLP.bytesToDecimalString(data)
    }
}

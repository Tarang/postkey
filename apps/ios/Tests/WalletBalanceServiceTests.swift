import XCTest
@testable import Postkey

final class WalletBalanceServiceTests: XCTestCase {
    private static let wallet = "0x" + String(repeating: "a", count: 40)
    private static let zeroWord = "0x" + String(repeating: "0", count: 64)
    private static let polygonRPC = URL(string: "https://polygon.drpc.org")!

    // Build responses in memory. No test contacts the configured RPCs.
    private static func service(
        respondAt: @escaping @Sendable (URL) -> URL = { $0 },
        _ handle: @escaping @Sendable (URL, String, [Any]) throws -> String
    ) -> WalletBalanceService {
        WalletBalanceService { request in
            let url = try XCTUnwrap(request.url)
            XCTAssertEqual(request.httpMethod, "POST")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Content-Type"), "application/json")
            XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
            XCTAssertTrue((1...10).contains(request.timeoutInterval))
            let data = try XCTUnwrap(request.httpBody)
            let body = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(body["jsonrpc"] as? String, "2.0")
            let method = try XCTUnwrap(body["method"] as? String)
            let params = try XCTUnwrap(body["params"] as? [Any])
            let result = try handle(url, method, params)
            let answer = try JSONSerialization.data(withJSONObject: [
                "jsonrpc": "2.0", "id": try XCTUnwrap(body["id"] as? String), "result": result
            ])
            return (answer, try XCTUnwrap(HTTPURLResponse(url: respondAt(url), statusCode: 200, httpVersion: nil, headerFields: nil)))
        }
    }

    @MainActor
    func testURLSessionRootSlashAndUnexpectedResponsePaths() async {
        let root = Self.service(respondAt: { URL(string: $0.absoluteString + "/")! }) { _, method, _ in
            if method == "eth_chainId" { return "0x89" }
            return method == "eth_getBalance" ? "0x1" : Self.zeroWord
        }
        let balances = await root.polygonBalances(for: Self.wallet, preferences: RpcPreferences())
        XCTAssertEqual(balances.assets.map(\.amount), ["0.000000000000000001", "0"])

        let unexpected = Self.service(respondAt: { $0.appendingPathComponent("other") }) { _, method, _ in
            XCTAssertEqual(method, "eth_chainId")
            return "0x89"
        }
        let rejected = await unexpected.polygonBalances(for: Self.wallet, preferences: RpcPreferences())
        XCTAssertTrue(rejected.isUnavailable)
    }

    @MainActor
    func testDefaultFallbackBeforeAddressLookupAndNoCustomFallback() async {
        let service = Self.service { url, method, _ in
            if url == Self.polygonRPC {
                XCTAssertEqual(method, "eth_chainId")
                throw URLError(.timedOut)
            }
            XCTAssertEqual(url.host, "polygon.publicnode.com")
            if method == "eth_chainId" { return "0x89" }
            return method == "eth_getBalance" ? "0x0" : Self.zeroWord
        }
        let result = await service.polygonBalances(for: Self.wallet, preferences: RpcPreferences())
        XCTAssertEqual(result.assets.map(\.amount), ["0", "0"])
        let pinned = RpcPreferences(customPrimaryRpcByChain: [137: Self.polygonRPC])
        let unavailable = await service.polygonBalances(for: Self.wallet, preferences: pinned)
        XCTAssertTrue(unavailable.isUnavailable)
        XCTAssertEqual(unavailable.verificationIssue, .unreachable)
    }

    @MainActor
    func testMainnetsAndExactQuantities() async {
        let service = Self.service { url, method, params in
            if url == Self.polygonRPC {
                if method == "eth_chainId" { return "0x89" }
                return method == "eth_getBalance" ? "0x1" : Self.zeroWord
            }
            let chain = try XCTUnwrap(SupportedChain.allSupported.first { $0.defaultPrimaryRpcURL == url })
            XCTAssertFalse(chain.isTestnet)
            switch method {
            case "eth_chainId":
                XCTAssertTrue(params.isEmpty)
                return "0x" + String(chain.chainId, radix: 16)
            case "eth_getBalance":
                XCTAssertEqual(params as? [String], [Self.wallet, "latest"])
                return chain.chainId == 1 ? "0x1" : "0x0"
            case "eth_call":
                XCTAssertEqual(params.count, 2)
                XCTAssertEqual(params.last as? String, "latest")
                let call = try XCTUnwrap(params.first as? [String: String])
                XCTAssertEqual(call["data"], "0x70a08231" + String(repeating: "0", count: 24) + Self.wallet.dropFirst(2))
                let contract = try XCTUnwrap(call["to"])
                let asset = try XCTUnwrap(CanonicalTokenRegistry.bundledV1.asset(chainId: chain.chainId, contractAddress: contract))
                return asset.symbol == "USDC" ? "0x" + String(repeating: "0", count: 58) + "12d687" : Self.zeroWord
            default:
                XCTFail("Unexpected RPC method")
                throw URLError(.badURL)
            }
        }
        let networks = await service.balances(for: Self.wallet, preferences: RpcPreferences())
        XCTAssertEqual(networks.map(\.id), [1, 8453, 42161, 137])
        XCTAssertEqual(networks.map { $0.assets.count }, [3, 4, 4, 2])
        XCTAssertEqual(networks[0].assets.map(\.amount), ["0.000000000000000001", "1.234567", "0"])
        XCTAssertEqual(networks[1].assets.map(\.amount), ["0", "1.234567", "0", "0"])
        XCTAssertTrue(networks.allSatisfy { $0.hasFunds && !$0.isPartial && !$0.isUnavailable })
    }

    @MainActor
    func testPolygonOnlyChecksTheRequestedAddressAndUSDTContract() async {
        let address = "0x" + String(repeating: "b", count: 40)
        let contract = "0xc2132D05D31c914a87C6611C10748AEb04B58e8F"
        let service = Self.service { url, method, params in
            XCTAssertEqual(url, Self.polygonRPC)
            switch method {
            case "eth_chainId":
                XCTAssertTrue(params.isEmpty)
                return "0x89"
            case "eth_getBalance":
                XCTAssertEqual(params as? [String], [address, "latest"])
                return "0xde0b6b3a7640001"
            case "eth_call":
                let call = try XCTUnwrap(params.first as? [String: String])
                XCTAssertEqual(call["to"], contract)
                XCTAssertEqual(call["data"], "0x70a08231" + String(repeating: "0", count: 24) + address.dropFirst(2))
                XCTAssertEqual(params.last as? String, "latest")
                return "0x" + String(repeating: "0", count: 58) + "12d687"
            default:
                XCTFail("Unexpected method")
                throw URLError(.badURL)
            }
        }
        let network = await service.polygonBalances(for: address, preferences: RpcPreferences())
        XCTAssertEqual(network.id, 137)
        XCTAssertEqual(network.assets.map { $0.asset.symbol }, ["POL", "USDT0"])
        XCTAssertEqual(network.assets.map(\.amount), ["1.000000000000000001", "1.234567"])
        XCTAssertNil(SupportedChain.byChainId(137))
        XCTAssertNil(CanonicalTokenRegistry.bundledV1.asset(chainId: 137, contractAddress: contract))
    }

    @MainActor
    func testWrongPolygonChainStopsBeforeRevealingTheAddress() async {
        let service = Self.service { url, method, params in
            XCTAssertEqual(url, Self.polygonRPC)
            XCTAssertEqual(method, "eth_chainId")
            XCTAssertTrue(params.isEmpty)
            return "0x1"
        }
        let network = await service.polygonBalances(for: Self.wallet, preferences: RpcPreferences())
        XCTAssertTrue(network.isUnavailable)
        XCTAssertEqual(network.verificationIssue, .wrongNetwork)
        XCTAssertEqual(network.assets.map(\.amount), [nil, nil])
    }

    @MainActor
    func testUnreadableBalancesAreUnknownEvenWhenOtherAssetsAreZero() async {
        let custom = URL(string: "https://rpc.example.test/ethereum")!
        let service = Self.service { url, method, _ in
            if url == custom {
                if method == "eth_chainId" { return "0x1" }
                if method == "eth_getBalance" { return "0x0" }
                throw URLError(.timedOut)
            }
            XCTAssertEqual(method, "eth_chainId", "Check the chain before sending any address")
            if url == SupportedChain.baseMainnet.defaultPrimaryRpcURL { return "0x1" }
            throw URLError(.notConnectedToInternet)
        }
        let networks = await service.balances(for: Self.wallet, preferences: RpcPreferences(customPrimaryRpcByChain: [1: custom]))
        XCTAssertEqual(networks[0].assets.map(\.amount), ["0", nil, nil])
        XCTAssertTrue(networks[0].isPartial)
        XCTAssertNil(networks[0].verificationIssue)
        XCTAssertFalse(networks[0].hasFunds)
        XCTAssertTrue(networks.dropFirst().allSatisfy { $0.isUnavailable && !$0.isPartial })
    }

    @MainActor
    func testInvalidAddressAndUnsafeEndpointsNeverSendRequests() async {
        let service = WalletBalanceService { _ in
            XCTFail("Invalid inputs must not trigger a request")
            throw URLError(.badURL)
        }
        let badAddress = await service.balances(for: "not an address", preferences: RpcPreferences())
        XCTAssertTrue(badAddress.allSatisfy(\.isUnavailable))
        XCTAssertTrue(badAddress.allSatisfy { $0.verificationIssue == .invalidAddress })
        let wrongChecksum = "0x" + String(repeating: "a", count: 39) + "A"
        let blocked = await service.polygonBalances(for: wrongChecksum, preferences: RpcPreferences())
        XCTAssertEqual(blocked.verificationIssue, .invalidAddress)
        let prefs = RpcPreferences(customPrimaryRpcByChain: [
            1: URL(string: "http://rpc.example.test")!,
            8453: URL(string: "https://user@rpc.example.test")!,
            42161: URL(string: "https://rpc.example.test/#fragment")!,
            137: URL(string: "http://rpc.example.test/polygon")!
        ])
        let badEndpoints = await service.balances(for: Self.wallet, preferences: prefs)
        XCTAssertTrue(badEndpoints.allSatisfy(\.isUnavailable))
        XCTAssertTrue(badEndpoints.allSatisfy { $0.verificationIssue == .invalidProvider })
    }

    @MainActor
    func testInvalidQuantitiesAndTruncatedContractDataDoNotDisplayZero() async {
        let service = Self.service { url, method, _ in
            if url == Self.polygonRPC { return method == "eth_chainId" ? "0x89" : "0x" }
            let chain = try XCTUnwrap(SupportedChain.allSupported.first { $0.defaultPrimaryRpcURL == url })
            if method == "eth_chainId" { return "0x" + String(chain.chainId, radix: 16) }
            if method == "eth_call" { return chain.chainId == 1 ? "0x" : "0x0" }
            switch chain.chainId {
            case 1: return "0x00"
            case 8453: return "0x" + String(repeating: "f", count: 65)
            default: return "0xgg"
            }
        }
        let networks = await service.balances(for: Self.wallet, preferences: RpcPreferences())
        XCTAssertTrue(networks.allSatisfy(\.isUnavailable))
    }
}

extension WalletBalanceServiceTests {
    private func watchDirectory() -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        return directory
    }

    func testSavedViewOnlyAddressIsOptInLocalAndSeparateForEachWallet() throws {
        let directory = watchDirectory()
        let store = PolygonWatchStore(directory: directory)
        let address = "0x" + String(repeating: "b", count: 40)
        let anotherWallet = "0x" + String(repeating: "c", count: 40)
        XCTAssertNil(try store.load(for: Self.wallet))
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))
        let saved = try store.save(PolygonWatch(address: address, label: .phantom), for: Self.wallet)
        XCTAssertEqual(saved.address, AddressFormatting.toChecksumAddress(address))
        let reopened = PolygonWatchStore(directory: directory)
        let checksummedWallet = try XCTUnwrap(AddressFormatting.toChecksumAddress(Self.wallet))
        XCTAssertEqual(try reopened.load(for: checksummedWallet), saved)
        XCTAssertNil(try reopened.load(for: anotherWallet))
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        let file = try XCTUnwrap(files.first)
        XCTAssertEqual(files.count, 1)
        XCTAssertFalse(file.lastPathComponent.contains(Self.wallet))
        let fields = try JSONDecoder().decode([String: String].self, from: Data(contentsOf: file))
        XCTAssertEqual(fields, ["address": saved.address, "label": "Phantom"])
        let resource = try directory.resourceValues(forKeys: [.isExcludedFromBackupKey])
        XCTAssertEqual(resource.isExcludedFromBackup, true)

        let replacement = try reopened.save(PolygonWatch(address: anotherWallet, label: .ledger), for: Self.wallet)
        XCTAssertEqual(try store.load(for: Self.wallet), replacement)
        try store.remove(for: anotherWallet)
        XCTAssertEqual(try reopened.load(for: Self.wallet), replacement)
        try reopened.remove(for: Self.wallet)
        XCTAssertNil(try store.load(for: Self.wallet))
        XCTAssertNoThrow(try reopened.remove(for: Self.wallet))
    }

    func testInvalidOrSameAddressCannotReplaceSavedAddress() throws {
        let directory = watchDirectory()
        let store = PolygonWatchStore(directory: directory)
        let valid = PolygonWatch(address: "0x" + String(repeating: "b", count: 40), label: .polygon)
        let original = try store.save(valid, for: Self.wallet)
        let same = try XCTUnwrap(AddressFormatting.toChecksumAddress(Self.wallet))
        for invalid in [same, "0x1234", "0x" + String(repeating: "a", count: 64), String(repeating: "words ", count: 12)] {
            XCTAssertThrowsError(try store.save(PolygonWatch(address: invalid, label: .phantom), for: Self.wallet))
            XCTAssertEqual(try store.load(for: Self.wallet), original)
        }
        XCTAssertThrowsError(try store.save(valid, for: "invalid"))
        XCTAssertThrowsError(try store.remove(for: "invalid"))
    }

    func testUnreadableViewOnlyAddressCanBeForgottenWithoutAffectingTheWallet() throws {
        let directory = watchDirectory()
        let store = PolygonWatchStore(directory: directory)
        try store.save(PolygonWatch(address: "0x" + String(repeating: "b", count: 40), label: .polygon), for: Self.wallet)
        let file = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil).first)
        let corrupt = try JSONEncoder().encode(PolygonWatch(address: Self.wallet, label: .polygon))
        for data in [Data(), Data(repeating: 0, count: 512), corrupt] {
            try data.write(to: file)
            XCTAssertThrowsError(try store.load(for: Self.wallet))
        }
        try store.remove(for: Self.wallet)
        XCTAssertNil(try store.load(for: Self.wallet))
    }

    func testPublicAddressCheckAcceptsOnlyCompleteAddresses() throws {
        let lower = "0x" + String(repeating: "a", count: 40)
        let checksum = try XCTUnwrap(AddressFormatting.toChecksumAddress(lower))
        XCTAssertEqual(PublicAddressCheck.validated("  " + lower + "\n"), checksum)
        XCTAssertEqual(PublicAddressCheck.validated(checksum), checksum)
        XCTAssertNil(PublicAddressCheck.validated("0x" + String(repeating: "c", count: 64)))
        XCTAssertNil(PublicAddressCheck.validated(String(repeating: "words ", count: 12)))
        XCTAssertNil(PublicAddressCheck.validated("0x…"))
        XCTAssertNil(PublicAddressCheck.validated("0x" + String(repeating: "a", count: 39) + "A"))
    }
}

extension WalletBalanceServiceTests {
    @MainActor
    func testLedgerOnlyReadsItsOwnNetworkNativeCurrencyAndUSDC() async throws {
        for id: UInt64 in [8453, 42161, 84532, 421614] {
            let chain = try XCTUnwrap(SupportedChain.byChainId(id))
            let service = Self.service { url, method, params in
                XCTAssertEqual(url, chain.defaultPrimaryRpcURL)
                switch method {
                case "eth_chainId": return "0x" + String(id, radix: 16)
                case "eth_getBalance": return "0x1"
                case "eth_call":
                    let body = try XCTUnwrap(params.first as? [String: String])
                    let contract = try XCTUnwrap(body["to"])
                    XCTAssertEqual(CanonicalTokenRegistry.bundledV1.asset(chainId: id, contractAddress: contract)?.symbol, "USDC")
                    return Self.zeroWord
                default: throw URLError(.badServerResponse)
                }
            }
            let value = await service.ledgerBalances(for: Self.wallet, chain: chain, preferences: RpcPreferences())
            XCTAssertEqual(value.assets.map { $0.asset.symbol }, ["ETH", "USDC"])
            XCTAssertFalse(value.isPartial || value.isUnavailable)
        }
    }
}

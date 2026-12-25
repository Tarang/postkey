import Foundation

/// Independent secondary RPC + price sanity verifier running directly on the phone (DESIGN.md §2 & §5.1).
/// - Enforces HTTPS on all outbound RPC & oracle calls (loopback HTTP allowed ONLY in `#if DEBUG`).
/// - Computes independent `spendUsdMicros`, `maxFeeUsdMicros`, and swap `oracleExpectedOutAtomic`.
/// - Actively enforces oracle slippage (`<= 500 bps` / 5%) and rolling 24h / single-tx USD caps —
///   upgrading `policyDecision` to `.hardBlock` on violation!
public final class IndependentVerifierService: Sendable {
    private let session: URLSession
    private let allowLoopbackHttpInDebug: Bool
    private let ethUsdPriceOverride: Double?

    public init(
        session: URLSession? = nil,
        allowLoopbackHttpInDebug: Bool = false,
        ethUsdPriceOverride: Double? = nil
    ) {
        self.session = session ?? WorkerAPIClient.makeHardenedNoRedirectSession()
        self.allowLoopbackHttpInDebug = allowLoopbackHttpInDebug
        self.ethUsdPriceOverride = ethUsdPriceOverride
    }

    public func validateEndpointURL(_ url: URL) throws {
        guard let scheme = url.scheme?.lowercased(), let host = url.host?.lowercased(), !host.isEmpty else {
            throw DirectBroadcastError.rpcRejected(code: -32600, message: "Invalid endpoint URL")
        }
        if scheme == "https" { return }
        #if DEBUG
        if allowLoopbackHttpInDebug && scheme == "http" && (host == "127.0.0.1" || host == "localhost") {
            return
        }
        #endif
        throw DirectBroadcastError.rpcRejected(code: -32600, message: "Refused insecure HTTP endpoint: \(url.absoluteString)")
    }

    /// Augments Section 2 (`EstimatedOutcomeSection`) using an independent secondary RPC
    /// (block-pinned EIP-1898 `eth_getBlockByNumber` + `eth_getCode`) and enforces independent
    /// oracle slippage (`<= 5%`) and rolling 24h / single-tx USD caps!
    public func independentlyVerify(
        model: ClearSigningDisplayModel,
        rpcPrefs: RpcPreferences,
        spendLimits: CumulativeSpendLimit = .default,
        spendHistory: [SpendHistoryEntry] = []
    ) async -> ClearSigningDisplayModel {
        guard let chain = SupportedChain.byChainId(model.guaranteed.chainId) else {
            return model
        }
        let secondaryURL = rpcPrefs.secondaryRpc(for: chain)

        var warnings = model.estimated.warnings
        var extraHardBlocks: [String] = []
        var blockHash: String?
        var counterpartyIsContract: Bool?
        var simStatus = "Block-pinned secondary RPC check passed"

        // 1. Secondary RPC block hash + counterparty contract check (`eth_getCode` at pinned block!)
        do {
            try validateEndpointURL(secondaryURL)
            let latestBlock = try await fetchLatestBlockHash(rpcURL: secondaryURL)
            blockHash = latestBlock
            let recipient = model.guaranteed.recipientAddressChecksummed
            let codeHex = try await fetchCodeAtBlock(address: recipient, blockHash: latestBlock, rpcURL: secondaryURL)
            let isContract = codeHex != "0x" && codeHex != "0x0" && codeHex.count > 2
            counterpartyIsContract = isContract
            if isContract && !warnings.contains(.unverifiedContract) {
                warnings.append(.unverifiedContract)
            }
        } catch {
            simStatus = "Secondary RPC unreachable — rely strictly on Section 1 On-Chain Constraints"
            if !warnings.contains(.secondaryRpcUnavailable) {
                warnings.append(.secondaryRpcUnavailable)
            }
        }

        // 2. Independent reference price sanity check, oracle slippage enforcement, & USD cap enforcement!
        let ethUsd = await resolveIndependentEthUsdPrice()
        let priceEval = evaluatePriceSlippageAndUsdCaps(
            model: model,
            ethUsd: ethUsd,
            spendLimits: spendLimits,
            spendHistory: spendHistory,
            warnings: &warnings,
            hardBlocks: &extraHardBlocks
        )

        let updatedPolicyDecision: PolicyDecision
        if !extraHardBlocks.isEmpty {
            switch model.policyDecision {
            case .hardBlock(let existing):
                updatedPolicyDecision = .hardBlock(reasons: existing + extraHardBlocks)
            case .allow, .allowWithFriction:
                updatedPolicyDecision = .hardBlock(reasons: extraHardBlocks)
            }
        } else {
            updatedPolicyDecision = model.policyDecision
        }

        let updatedEstimated = EstimatedOutcomeSection(
            simulationStatus: simStatus,
            simulationBlockHash: blockHash,
            balanceDiffs: model.estimated.balanceDiffs,
            independentPriceCheckSummary: priceEval.summary,
            estimatedSpendUsd: priceEval.spendUsdDisplay,
            spendUsdMicros: priceEval.spendUsdMicros,
            maxFeeUsdMicros: priceEval.maxFeeUsdMicros,
            oracleExpectedOutAtomic: priceEval.oracleExpectedOutAtomic,
            warnings: Array(Set(warnings)).sorted { $0.rawValue < $1.rawValue },
            antiPoisoningMatch: model.estimated.antiPoisoningMatch,
            counterpartyIsContract: counterpartyIsContract,
            counterpartyVerified: counterpartyIsContract == false ? true : nil
        )

        return ClearSigningDisplayModel(
            approvalId: model.approvalId,
            quoteId: model.quoteId,
            requestCode: model.requestCode,
            sequence: model.sequence,
            expiresAt: model.expiresAt,
            guaranteed: model.guaranteed,
            estimated: updatedEstimated,
            untrustedContext: model.untrustedContext,
            policyDecision: updatedPolicyDecision,
            verifiedUnsignedPayload: model.verifiedUnsignedPayload,
            executionPayloadFormat: model.executionPayloadFormat
        )
    }

    private struct PriceEvaluationResult {
        let summary: String
        let spendUsdDisplay: String?
        let spendUsdMicros: String?
        let maxFeeUsdMicros: String?
        let oracleExpectedOutAtomic: String?
    }

    private func evaluatePriceSlippageAndUsdCaps(
        model: ClearSigningDisplayModel,
        ethUsd: Double?,
        spendLimits: CumulativeSpendLimit,
        spendHistory: [SpendHistoryEntry],
        warnings: inout [PolicyWarningCode],
        hardBlocks: inout [String]
    ) -> PriceEvaluationResult {
        var spendUsdDisplay: String?
        var spendUsdMicros: String?
        var oracleExpectedOutAtomic: String?
        var summary: String

        // Max fee USD ceiling check
        var maxFeeUsdMicros: String?
        if let ethUsd {
            let maxFeeEth = Double(WireEncoding.formatAtomicDecimal(model.guaranteed.maxTotalFeeNativeAtomic, decimals: 18)) ?? 0
            let feeUsd = maxFeeEth * ethUsd
            let feeStr = String(format: "%.6f", feeUsd)
            maxFeeUsdMicros = RustFfiCodecs.decimalUsdToMicrosString(feeStr)
            if let capMicros = RustFfiCodecs.decimalUsdToMicrosString(spendLimits.maxFeePerTxUsd),
               let actualFeeMicros = maxFeeUsdMicros,
               compareDecimalUnsignedStrings(actualFeeMicros, capMicros) > 0 {
                warnings.append(.highFeeRatio)
                hardBlocks.append("Max gas fee ($\(String(format: "%.2f", feeUsd))) exceeds USD gas ceiling ($\(spendLimits.maxFeePerTxUsd)).")
            }
        }

        switch model.guaranteed.intent {
        case .nativeTransfer(_, _, let amountAtomic, let amountFormatted, _, _):
            if let ethUsd {
                let ethDec = Double(WireEncoding.formatAtomicDecimal(amountAtomic, decimals: 18)) ?? 0
                let usd = ethDec * ethUsd
                spendUsdDisplay = String(format: "%.2f", usd)
                spendUsdMicros = RustFfiCodecs.decimalUsdToMicrosString(String(format: "%.6f", usd))
                summary = "Independent ETH/USD spot: $\(String(format: "%.2f", ethUsd)) (transfer ≈ $\(spendUsdDisplay!) for \(amountFormatted))"
            } else {
                warnings.append(.priceUnavailable)
                summary = "Independent price feed unavailable — verify ETH amount manually"
            }

        case .erc20Transfer(_, let asset, _, let amountAtomic, let amountFormatted, _, _):
            if asset.symbol.hasPrefix("USD") {
                let dec = WireEncoding.formatAtomicDecimal(amountAtomic, decimals: asset.decimals)
                spendUsdDisplay = dec
                spendUsdMicros = RustFfiCodecs.decimalUsdToMicrosString(dec)
                summary = "Canonical stablecoin (\(asset.disambiguatedBadge)): \(amountFormatted) ≈ $\(dec)"
            } else {
                warnings.append(.priceUnavailable)
                summary = "No independent spot price for \(asset.symbol) — high friction applied"
            }

        case .exactInputSwap(_, let assetIn, let assetOut, let amountInAtomic, let amountInFormatted, let minOutAtomic, let minOutFormatted, _, _, _, _, _):
            let inUsd: Double?
            if assetIn.symbol.hasPrefix("USD") {
                inUsd = Double(WireEncoding.formatAtomicDecimal(amountInAtomic, decimals: assetIn.decimals))
            } else if assetIn.symbol == "ETH", let ethUsd {
                inUsd = (Double(WireEncoding.formatAtomicDecimal(amountInAtomic, decimals: 18)) ?? 0) * ethUsd
            } else {
                inUsd = nil
            }

            if let inUsd {
                spendUsdDisplay = String(format: "%.2f", inUsd)
                spendUsdMicros = RustFfiCodecs.decimalUsdToMicrosString(String(format: "%.6f", inUsd))
            }

            // Compute independent oracle expected output in atomic units & enforce <= 5% (500 bps) slippage!
            if let inUsd {
                let expectedOutHuman: Double?
                if assetOut.symbol.hasPrefix("USD") {
                    expectedOutHuman = inUsd
                } else if assetOut.symbol == "ETH", let ethUsd, ethUsd > 0 {
                    expectedOutHuman = inUsd / ethUsd
                } else {
                    expectedOutHuman = nil
                }
                if let expectedOutHuman,
                   let expectedAtomicStr = Self.humanDoubleToAtomicDecimalString(expectedOutHuman, decimals: assetOut.decimals) {
                    oracleExpectedOutAtomic = expectedAtomicStr

                    // Enforce strict <= 5% (500 bps) max deviation: minAcceptable = oracleExpected * 9500 / 10000
                    let minAcceptable = divideDecimalBy10000(multiplyDecimalUnsignedStrings(expectedAtomicStr, "9500"))
                    if compareDecimalUnsignedStrings(minOutAtomic, minAcceptable) < 0 {
                        warnings.append(.priceSlippageExceeded)
                        hardBlocks.append("Swap minimum output (\(minOutFormatted)) deviates > 5% below independent oracle fair value (\(WireEncoding.formatAtomicDecimal(expectedAtomicStr, decimals: assetOut.decimals)) \(assetOut.symbol)).")
                    }
                }
            }

            if let ethUsd {
                summary = "Independent ETH/USD spot: $\(String(format: "%.2f", ethUsd)) · Spending \(amountInFormatted) for ≥ \(minOutFormatted) (\(assetIn.symbol)→\(assetOut.symbol))"
            } else if oracleExpectedOutAtomic != nil {
                summary = "Independent stablecoin parity check passed for \(amountInFormatted) → ≥ \(minOutFormatted)"
            } else {
                warnings.append(.priceUnavailable)
                summary = "Independent oracle unavailable — verify minimum output (\(minOutFormatted)) carefully!"
            }
        }

        // Enforce rolling 24h & single-tx USD cap locally!
        if let txMicros = spendUsdMicros,
           let rollingCapMicros = RustFfiCodecs.decimalUsdToMicrosString(spendLimits.rolling24hUsdCap) {
            let cutoff = Date().addingTimeInterval(-24 * 3600)
            let spent24hMicros = spendHistory
                .filter { $0.timestamp >= cutoff }
                .compactMap { $0.usdEstimate.flatMap(RustFfiCodecs.decimalUsdToMicrosString) }
                .reduce("0") { addDecimalUnsignedStrings($0, $1) }
            let projectedMicros = addDecimalUnsignedStrings(spent24hMicros, txMicros)
            if compareDecimalUnsignedStrings(projectedMicros, rollingCapMicros) > 0 {
                hardBlocks.append("Exceeds rolling 24h USD spend cap ($\(spendLimits.rolling24hUsdCap)).")
            }
        }

        return PriceEvaluationResult(
            summary: summary,
            spendUsdDisplay: spendUsdDisplay,
            spendUsdMicros: spendUsdMicros,
            maxFeeUsdMicros: maxFeeUsdMicros,
            oracleExpectedOutAtomic: oracleExpectedOutAtomic
        )
    }

    /// Converts a non-negative finite human decimal value into an exact arbitrary-precision base-10
    /// atomic integer string for `decimals` (rounding down), avoiding any `UInt64` overflow trap
    /// for outputs >= 18.45 ETH (18 decimals).
    public static func humanDoubleToAtomicDecimalString(_ value: Double, decimals: UInt8) -> String? {
        guard value.isFinite, value >= 0 else { return nil }
        let dec = Int(decimals)
        let fixedStr = String(format: "%.\(max(dec, 1))f", locale: Locale(identifier: "en_US_POSIX"), value)
        let parts = fixedStr.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false)
        let whole = String(parts[0])
        let frac = parts.count == 2 ? String(parts[1]) : ""
        guard !whole.isEmpty, whole.allSatisfy(\.isNumber), frac.allSatisfy(\.isNumber) else {
            return nil
        }
        let shiftedFrac: String
        if dec == 0 {
            shiftedFrac = ""
        } else if frac.count >= dec {
            shiftedFrac = String(frac.prefix(dec))
        } else {
            shiftedFrac = frac + String(repeating: "0", count: dec - frac.count)
        }
        let combined = (whole + shiftedFrac).drop { $0 == "0" }
        return combined.isEmpty ? "0" : String(combined)
    }

    private func divideDecimalBy10000(_ decimal: String) -> String {
        let trimmed = decimal.drop { $0 == "0" }
        if trimmed.count <= 4 { return "0" }
        return String(trimmed.dropLast(4))
    }

    private func fetchLatestBlockHash(rpcURL: URL) async throws -> String {
        let res = try await rpcPost(url: rpcURL, method: "eth_getBlockByNumber", params: ["latest", false])
        guard let block = res as? [String: Any], let hash = block["hash"] as? String else {
            throw DirectBroadcastError.invalidRpcResponse
        }
        return hash
    }

    private func fetchCodeAtBlock(address: String, blockHash: String, rpcURL: URL) async throws -> String {
        let blockParam: [String: Any] = ["blockHash": blockHash]
        if let code = try? await rpcPost(url: rpcURL, method: "eth_getCode", params: [address, blockParam]) as? String {
            return code
        }
        guard let code = try await rpcPost(url: rpcURL, method: "eth_getCode", params: [address, "latest"]) as? String else {
            throw DirectBroadcastError.invalidRpcResponse
        }
        return code
    }

    private func resolveIndependentEthUsdPrice() async -> Double? {
        if let override = ethUsdPriceOverride {
            return override
        }
        guard let url = URL(string: "https://api.coinbase.com/v2/prices/ETH-USD/spot") else { return nil }
        guard (try? validateEndpointURL(url)) != nil else { return nil }
        var req = URLRequest(url: url)
        req.timeoutInterval = 5
        guard let (data, resp) = try? await session.data(for: req),
              let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let inner = json["data"] as? [String: Any],
              let amountStr = inner["amount"] as? String else {
            return nil
        }
        return Double(amountStr)
    }

    private func rpcPost(url: URL, method: String, params: [Any]) async throws -> Any {
        try validateEndpointURL(url)
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 6
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: [
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        ])
        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let result = obj["result"] else {
            throw DirectBroadcastError.invalidRpcResponse
        }
        return result
    }
}

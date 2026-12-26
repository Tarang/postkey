import Foundation

public enum BroadcastOutcome: Sendable, Equatable {
    case submitted(txHash: String)
    /// Network timeout or ambiguous RPC response AFTER sending raw tx.
    /// NEVER auto-retry; phone records locally and reconciles on-chain!
    case submissionUnknown(reason: String)
}

public enum DirectBroadcastError: Error, LocalizedError, Sendable {
    case missingChainConfig(UInt64)
    case missingBundlerConfig(UInt64)
    case rpcRejected(code: Int, message: String)
    case invalidRpcResponse
    case networkUnverified
    case requestChanged
    case alreadySubmitted
    case storageUnavailable

    public var errorDescription: String? {
        switch self {
        case .missingChainConfig(let id): return "No RPC configuration for chain \(id)."
        case .missingBundlerConfig(let id): return "No ERC-4337 bundler configured for chain \(id)."
        case .rpcRejected(let code, let message): return "RPC rejected broadcast (\(code)): \(message)"
        case .invalidRpcResponse: return "The network returned an incomplete response."
        case .networkUnverified: return "Postkey couldn’t verify the selected network. Nothing was sent."
        case .requestChanged: return "This request changed or expired. Close it and check the latest request."
        case .alreadySubmitted: return "This request or transaction number is already in use. Check Activity before sending another payment."
        case .storageUnavailable: return "Postkey can’t save payment status on this iPhone. Nothing was sent. Check your storage and reopen the app."
        }
    }
}

/// Direct Phone Broadcast client (DESIGN.md §2 & §6.2).
/// - Broadcasts signed EIP-1559 raw transactions directly to the user-configured EVM RPC (`eth_sendRawTransaction`)
///   or signed ERC-4337 v0.7 `PackedUserOperation` directly to the user-configured Bundler (`eth_sendUserOperation`).
/// - Eliminates signed-tx withholding and replay by a compromised Worker.
/// - Tracks nonces locally, reconciles receipts, and reports ONLY the tx hash / state back to Worker.
public final class DirectBroadcastService: Sendable {
    private let session: URLSession
    private let workerClient: WorkerAPIClient
    private let allowLoopbackHttpInDebug: Bool

    public init(
        session: URLSession? = nil,
        workerClient: WorkerAPIClient,
        allowLoopbackHttpInDebug: Bool = false
    ) {
        self.session = session ?? WorkerAPIClient.makeHardenedNoRedirectSession()
        self.workerClient = workerClient
        self.allowLoopbackHttpInDebug = allowLoopbackHttpInDebug
    }

    public func validateRpcURL(_ url: URL) throws {
        guard let scheme = url.scheme?.lowercased(), let host = url.host?.lowercased(), !host.isEmpty else {
            throw DirectBroadcastError.rpcRejected(code: -32600, message: "Malformed RPC URL")
        }
        guard url.user == nil, url.password == nil, url.fragment == nil else {
            throw DirectBroadcastError.invalidRpcResponse
        }
        if scheme == "https" { return }
        #if DEBUG
        if allowLoopbackHttpInDebug && scheme == "http" && (host == "127.0.0.1" || host == "localhost") {
            return
        }
        #endif
        throw DirectBroadcastError.rpcRejected(code: -32600, message: "The network provider must use HTTPS.")
    }

    // MARK: - Direct Broadcast

    public func broadcastSignedEoaTransaction(
        signedRawTxHex: String,
        expectedTxHash: String? = nil,
        approvalId: String,
        chainId: UInt64,
        pocketAddress: String,
        nonce: UInt64,
        rpcPrefs: RpcPreferences,
        nonceTracker: NonceTrackerStore,
        worker: PairedWorkerConfig?,
        deviceHandle: OpaqueDeviceIdentityHandle?,
        validateBeforeSend: @MainActor @Sendable () throws -> Void = {},
        onReserved: @MainActor @Sendable () -> Void = {}
    ) async throws -> BroadcastOutcome {
        guard let chain = SupportedChain.byChainId(chainId) else {
            throw DirectBroadcastError.missingChainConfig(chainId)
        }
        let rpcURL = rpcPrefs.primaryRpc(for: chain)
        return try await send(url: rpcURL, method: "eth_sendRawTransaction", params: [signedRawTxHex],
                              hash: expectedTxHash, approvalId: approvalId, chainId: chainId, pocketAddress: pocketAddress,
                              nonce: nonce, nonceTracker: nonceTracker, worker: worker, deviceHandle: deviceHandle,
                              validateBeforeSend: validateBeforeSend, onReserved: onReserved)
    }

    public func broadcastSignedSmartAccountUserOp(
        finalizedUserOpJson: String,
        expectedUserOpHash: String? = nil,
        approvalId: String,
        chainId: UInt64,
        pocketAddress: String,
        nonce: UInt64,
        rpcPrefs: RpcPreferences,
        nonceTracker: NonceTrackerStore,
        worker: PairedWorkerConfig?,
        deviceHandle: OpaqueDeviceIdentityHandle?,
        validateBeforeSend: @MainActor @Sendable () throws -> Void = {},
        onReserved: @MainActor @Sendable () -> Void = {}
    ) async throws -> BroadcastOutcome {
        guard let chain = SupportedChain.byChainId(chainId) else {
            throw DirectBroadcastError.missingChainConfig(chainId)
        }
        guard let bundlerURL = rpcPrefs.bundlerRpc(for: chain) else {
            throw DirectBroadcastError.missingBundlerConfig(chainId)
        }
        try validateRpcURL(bundlerURL)

        // Translate Rust/Worker snake_case PackedUserOperation into standard ERC-4337 v0.7 camelCase RPC object
        // (stripping internal `chain_id` and `entry_point` fields!).
        let opDict = try Erc4337BundlerRpcTranslator.toBundlerRpcObject(finalizedUserOpJson: finalizedUserOpJson)

        return try await send(url: bundlerURL, method: "eth_sendUserOperation", params: [opDict, chain.entryPointV07],
                              hash: expectedUserOpHash, approvalId: approvalId, chainId: chainId, pocketAddress: pocketAddress,
                              nonce: nonce, nonceTracker: nonceTracker, worker: worker, deviceHandle: deviceHandle,
                              validateBeforeSend: validateBeforeSend, onReserved: onReserved)
    }

    private func send(url: URL, method: String, params: [Any], hash: String?, approvalId: String,
                      chainId: UInt64, pocketAddress: String, nonce: UInt64, nonceTracker: NonceTrackerStore,
                      worker: PairedWorkerConfig?, deviceHandle: OpaqueDeviceIdentityHandle?,
                      validateBeforeSend: @MainActor @Sendable () throws -> Void,
                      onReserved: @MainActor @Sendable () -> Void) async throws -> BroadcastOutcome {
        guard let hash, Self.validHash(hash) else { throw DirectBroadcastError.invalidRpcResponse }
        try validateRpcURL(url)
        try await verifyChain(chainId, url: url)
        try Task.checkCancellation()
        try await MainActor.run {
            try validateBeforeSend()
            try nonceTracker.reserve(approvalId: approvalId, chainId: chainId, pocketAddress: pocketAddress,
                                     nonce: nonce, hash: hash, host: url.host ?? "rpc", worker: worker)
            onReserved()
        }

        // Once the send has started, even a malformed response, mismatched
        // hash or "already known" error cannot prove the payment wasn't sent.
        let reply = try? await jsonRpcCallString(url: url, method: method, params: params)
        let accepted = reply?.lowercased() == hash.lowercased()
        await nonceTracker.finishSubmission(approvalId, accepted: accepted)
        await syncReport(approvalId, hash: hash, nonce: nonce, nonceTracker: nonceTracker,
                         worker: worker, deviceHandle: deviceHandle)
        return accepted ? .submitted(txHash: hash) : .submissionUnknown(reason: "No matching receipt yet")
    }

    /// Only delivery of status information can be retried. Signed requests
    /// are never persisted or sent to the coordinator.
    private func syncReport(_ id: String, hash: String, nonce: UInt64, nonceTracker: NonceTrackerStore,
                            worker: PairedWorkerConfig?, deviceHandle: OpaqueDeviceIdentityHandle?) async {
        guard let worker, let deviceHandle, let report = await nonceTracker.report(for: id),
              report.scope == NonceTrackerStore.Report.scope(for: worker) else { return }
        if let state = report.decisionPending {
            let request = ApprovalDecisionRequest(decision: state.rawValue.lowercased(), txHash: hash,
                                                  nonce: nonce, reasonCode: state == .submissionUnknown ? "NO_ACK" : nil)
            do {
                try await workerClient.submitApprovalDecision(approvalId: id, request: request,
                                                             worker: worker, deviceHandle: deviceHandle)
                await nonceTracker.acknowledge(id, decision: state)
            } catch {
                // A previous report may have succeeded before we lost its acknowledgement.
                guard report.receiptPending != nil else { return }
            }
        }
        if let state = report.receiptPending, let block = report.block, let confirmations = report.confirmations {
            let request = ApprovalReconcileRequest(state: state.rawValue, txHash: hash,
                                                   blockNumber: block, confirmations: confirmations)
            do {
                try await workerClient.reconcileApproval(approvalId: id, request: request,
                                                        worker: worker, deviceHandle: deviceHandle)
                await nonceTracker.acknowledge(id, decision: report.decisionPending, receipt: state)
            } catch {
                // The Worker may have confirmed a standard transaction independently.
                if let remote = try? await workerClient.fetchDeviceApproval(approvalId: id, worker: worker, deviceHandle: deviceHandle),
                   remote.approvalId == id, remote.state == state || remote.state == .finalized {
                    await nonceTracker.acknowledge(id, decision: report.decisionPending, receipt: state)
                }
            }
        }
    }

    // MARK: - Nonce & Receipt Reconciliation

    public func fetchPendingNonce(pocketAddress: String, chain: SupportedChain, rpcPrefs: RpcPreferences) async throws -> UInt64 {
        let hex = try await jsonRpcCallString(
            url: rpcPrefs.primaryRpc(for: chain),
            method: "eth_getTransactionCount",
            params: [pocketAddress, "pending"]
        )
        let stripped = hex.hasPrefix("0x") ? String(hex.dropFirst(2)) : hex
        guard let val = UInt64(stripped, radix: 16) else {
            throw DirectBroadcastError.invalidRpcResponse
        }
        return val
    }

    /// Only look up this wallet's receipts. A confirmation is different from
    /// provider acceptance. The deployed Worker uses five confirmations for finality.
    public func reconcilePendingTransactions(
        nonceTracker: NonceTrackerStore,
        rpcPrefs: RpcPreferences,
        worker: PairedWorkerConfig?,
        deviceHandle: OpaqueDeviceIdentityHandle?,
        pocket: PocketConfiguration,
        authLog: AuthorizationLogStore? = nil
    ) async {
        for record in await nonceTracker.recordsToCheck(for: pocket.pocketAddress) {
            guard !Task.isCancelled else { return }
            guard let chain = SupportedChain.byChainId(record.chainId),
                  let hash = record.txHash, Self.validHash(hash) else { continue }

            if record.state.isResidualOnChainRisk || record.state == .confirmed,
               let receipt = try? await receipt(for: record, hash: hash, mode: pocket.pocketMode,
                                                chain: chain, prefs: rpcPrefs), !Task.isCancelled {
                let state: ApprovalState = receipt.succeeded
                    ? (receipt.confirmations >= 5 ? .finalized : .confirmed) : .reverted
                if record.state != state {
                    await nonceTracker.recordReceipt(for: record, state: state, block: receipt.block,
                                                     confirmations: receipt.confirmations,
                                                     transactionHash: receipt.txHash, worker: worker)
                    if record.state != .confirmed || state == .reverted {
                        let summary = receipt.succeeded ? "Payment confirmed" : "Payment reverted. A network fee may still apply."
                        _ = await authLog?.append(eventType: receipt.succeeded ? "APPROVAL_CONFIRMED" : "APPROVAL_REVERTED",
                                                  approvalId: record.approvalId,
                                                  summary: "\(summary) · \(chain.displayName) · \(receipt.txHash)")
                    }
                }
            }
            await syncReport(record.approvalId, hash: hash, nonce: record.nonce, nonceTracker: nonceTracker,
                             worker: worker, deviceHandle: deviceHandle)
        }
    }

    private struct Receipt {
        let succeeded: Bool
        let block: UInt64
        let confirmations: UInt64
        let txHash: String
    }

    private static func validHash(_ hash: String) -> Bool {
        hash.utf8.count == 66 && hash.hasPrefix("0x") && hash.dropFirst(2).allSatisfy { $0.isASCII && $0.isHexDigit }
    }

    private static func quantity(_ value: Any?) -> UInt64? {
        guard let hex = value as? String, hex.hasPrefix("0x"), (3...18).contains(hex.utf8.count),
              hex.dropFirst(2).allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
        return UInt64(hex.dropFirst(2), radix: 16)
    }

    private func verifyChain(_ expected: UInt64, url: URL) async throws {
        guard let id = try? await jsonRpcCallString(url: url, method: "eth_chainId", params: []),
              Self.quantity(id) == expected else { throw DirectBroadcastError.networkUnverified }
    }

    private func receipt(for record: PendingBroadcastRecord, hash: String, mode: PocketMode,
                         chain: SupportedChain, prefs: RpcPreferences) async throws -> Receipt? {
        let rpc = prefs.primaryRpc(for: chain)
        try await verifyChain(chain.chainId, url: rpc)
        var txHash = hash
        if mode == .smartAccountP256 {
            // A UserOperation hash is not an Ethereum transaction hash.
            guard let bundler = prefs.bundlerRpc(for: chain) else { return nil }
            try await verifyChain(chain.chainId, url: bundler)
            let response = try await jsonRpcCallRaw(url: bundler, method: "eth_getUserOperationReceipt", params: [hash])
            guard let op = response as? [String: Any],
                  (op["userOpHash"] as? String)?.lowercased() == hash.lowercased(),
                  (op["sender"] as? String)?.lowercased() == record.pocketAddress.lowercased(),
                  let outer = op["receipt"] as? [String: Any],
                  let actual = outer["transactionHash"] as? String, Self.validHash(actual) else { return nil }
            txHash = actual
        }
        let response = try await jsonRpcCallRaw(url: rpc, method: "eth_getTransactionReceipt", params: [txHash])
        guard let dict = response as? [String: Any],
              (dict["transactionHash"] as? String)?.lowercased() == txHash.lowercased(),
              let status = Self.quantity(dict["status"]), status <= 1,
              let block = Self.quantity(dict["blockNumber"]), block > 0 else { return nil }
        let succeeded: Bool
        if mode == .smartAccountP256 {
            // A successful bundle may contain a failed individual operation.
            guard status == 1, let logs = dict["logs"] as? [[String: Any]],
                  let success = Self.operationSuccess(logs, entryPoint: chain.entryPointV07,
                                                      hash: hash, sender: record.pocketAddress, nonce: record.nonce)
            else { return nil }
            succeeded = success
        } else {
            guard (dict["from"] as? String)?.lowercased() == record.pocketAddress.lowercased() else { return nil }
            succeeded = status == 1
        }
        let latest = try await jsonRpcCallString(url: rpc, method: "eth_blockNumber", params: [])
        guard let head = Self.quantity(latest), head >= block else { return nil }
        return Receipt(succeeded: succeeded, block: block, confirmations: head - block + 1, txHash: txHash)
    }

    private static let operationEvent = "0x" + Keccak256.hashHex(
        Data("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)".utf8)
    )

    private static func operationSuccess(_ logs: [[String: Any]], entryPoint: String, hash: String,
                                         sender: String, nonce: UInt64) -> Bool? {
        let senderTopic = "0x" + String(repeating: "0", count: 24) + sender.lowercased().dropFirst(2)
        for log in logs {
            guard (log["address"] as? String)?.lowercased() == entryPoint.lowercased(),
                  log["removed"] as? Bool != true,
                  let topics = log["topics"] as? [String], topics.count == 4,
                  topics[0].lowercased() == operationEvent,
                  topics[1].lowercased() == hash.lowercased(), topics[2].lowercased() == senderTopic,
                  let data = log["data"] as? String, data.hasPrefix("0x"), data.utf8.count == 258,
                  data.dropFirst(2).allSatisfy({ $0.isASCII && $0.isHexDigit }),
                  UInt64(data.dropFirst(2).prefix(64), radix: 16) == nonce,
                  let success = UInt64(data.dropFirst(66).prefix(64), radix: 16), success <= 1 else { continue }
            return success == 1
        }
        return nil
    }

    private func jsonRpcCallString(url: URL, method: String, params: [Any]) async throws -> String {
        let result = try await jsonRpcCallRaw(url: url, method: method, params: params)
        guard let str = result as? String else {
            throw DirectBroadcastError.invalidRpcResponse
        }
        return str
    }

    private func jsonRpcCallRaw(url: URL, method: String, params: [Any]) async throws -> Any {
        try validateRpcURL(url)
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 12
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body: [String: Any] = [
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        ]
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            throw DirectBroadcastError.invalidRpcResponse
        }
        guard data.count <= 2_097_152,
              let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              json["jsonrpc"] as? String == "2.0", json["id"] as? Int == 1 else {
            throw DirectBroadcastError.invalidRpcResponse
        }
        if let err = json["error"] as? [String: Any] {
            let code = (err["code"] as? Int) ?? -1
            let message = (err["message"] as? String) ?? "RPC error"
            throw DirectBroadcastError.rpcRejected(code: code, message: message)
        }
        guard let result = json["result"] else {
            throw DirectBroadcastError.invalidRpcResponse
        }
        return result
    }
}

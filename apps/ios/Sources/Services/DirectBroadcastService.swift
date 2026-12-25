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

    public var errorDescription: String? {
        switch self {
        case .missingChainConfig(let id): return "No RPC configuration for chain \(id)."
        case .missingBundlerConfig(let id): return "No ERC-4337 bundler configured for chain \(id)."
        case .rpcRejected(let code, let message): return "RPC rejected broadcast (\(code)): \(message)"
        case .invalidRpcResponse: return "Invalid JSON-RPC response from node."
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
        if scheme == "https" { return }
        #if DEBUG
        if allowLoopbackHttpInDebug && scheme == "http" && (host == "127.0.0.1" || host == "localhost") {
            return
        }
        #endif
        throw DirectBroadcastError.rpcRejected(code: -32600, message: "Refused insecure HTTP RPC/Bundler URL: \(url.absoluteString)")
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
        deviceHandle: OpaqueDeviceIdentityHandle?
    ) async throws -> BroadcastOutcome {
        guard let chain = SupportedChain.byChainId(chainId) else {
            throw DirectBroadcastError.missingChainConfig(chainId)
        }
        let rpcURL = rpcPrefs.primaryRpc(for: chain)
        let host = rpcURL.host ?? "rpc"

        do {
            let txHash = try await jsonRpcCallString(
                url: rpcURL,
                method: "eth_sendRawTransaction",
                params: [signedRawTxHex]
            )
            if let expectedTxHash, txHash.lowercased() != expectedTxHash.lowercased() {
                throw DirectBroadcastError.rpcRejected(code: -32000, message: "RPC returned mismatched txHash \(txHash) != expected \(expectedTxHash)")
            }
            await nonceTracker.recordBroadcastAttempt(
                approvalId: approvalId,
                chainId: chainId,
                pocketAddress: pocketAddress,
                nonce: nonce,
                txHash: txHash,
                state: .submitted,
                rpcEndpointHost: host
            )
            if let worker, let deviceHandle {
                try? await workerClient.submitApprovalDecision(
                    approvalId: approvalId,
                    request: ApprovalDecisionRequest(decision: "submitted", txHash: txHash, nonce: nonce, reasonCode: nil),
                    worker: worker,
                    deviceHandle: deviceHandle
                )
            }
            return .submitted(txHash: txHash)
        } catch let err as DirectBroadcastError {
            // Definitive JSON-RPC error (e.g. invalid nonce / insufficient funds) — NOT unknown
            throw err
        } catch {
            // Ambiguous transport/timeout failure AFTER broadcast attempt -> SUBMISSION_UNKNOWN!
            await nonceTracker.recordBroadcastAttempt(
                approvalId: approvalId,
                chainId: chainId,
                pocketAddress: pocketAddress,
                nonce: nonce,
                txHash: nil,
                state: .submissionUnknown,
                rpcEndpointHost: host
            )
            if let worker, let deviceHandle {
                try? await workerClient.submitApprovalDecision(
                    approvalId: approvalId,
                    request: ApprovalDecisionRequest(decision: "submission_unknown", txHash: nil, nonce: nonce, reasonCode: "RPC_TIMEOUT"),
                    worker: worker,
                    deviceHandle: deviceHandle
                )
            }
            return .submissionUnknown(reason: error.localizedDescription)
        }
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
        deviceHandle: OpaqueDeviceIdentityHandle?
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

        let host = bundlerURL.host ?? "bundler"
        do {
            let userOpHash = try await jsonRpcCallString(
                url: bundlerURL,
                method: "eth_sendUserOperation",
                params: [opDict, chain.entryPointV07]
            )
            if let expectedUserOpHash, userOpHash.lowercased() != expectedUserOpHash.lowercased() {
                throw DirectBroadcastError.rpcRejected(
                    code: -32000,
                    message: "Bundler returned mismatched userOpHash \(userOpHash) != expected \(expectedUserOpHash)"
                )
            }
            await nonceTracker.recordBroadcastAttempt(
                approvalId: approvalId,
                chainId: chainId,
                pocketAddress: pocketAddress,
                nonce: nonce,
                txHash: userOpHash,
                state: .submitted,
                rpcEndpointHost: host
            )
            if let worker, let deviceHandle {
                try? await workerClient.submitApprovalDecision(
                    approvalId: approvalId,
                    request: ApprovalDecisionRequest(decision: "submitted", txHash: userOpHash, nonce: nonce, reasonCode: nil),
                    worker: worker,
                    deviceHandle: deviceHandle
                )
            }
            return .submitted(txHash: userOpHash)
        } catch let err as DirectBroadcastError {
            throw err
        } catch {
            await nonceTracker.recordBroadcastAttempt(
                approvalId: approvalId,
                chainId: chainId,
                pocketAddress: pocketAddress,
                nonce: nonce,
                txHash: nil,
                state: .submissionUnknown,
                rpcEndpointHost: host
            )
            if let worker, let deviceHandle {
                try? await workerClient.submitApprovalDecision(
                    approvalId: approvalId,
                    request: ApprovalDecisionRequest(decision: "submission_unknown", txHash: nil, nonce: nonce, reasonCode: "BUNDLER_TIMEOUT"),
                    worker: worker,
                    deviceHandle: deviceHandle
                )
            }
            return .submissionUnknown(reason: error.localizedDescription)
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

    /// Reconciles all pending/unknown local broadcasts against on-chain receipts and updates Worker.
    public func reconcilePendingTransactions(
        nonceTracker: NonceTrackerStore,
        rpcPrefs: RpcPreferences,
        worker: PairedWorkerConfig?,
        deviceHandle: OpaqueDeviceIdentityHandle?
    ) async {
        let pending = await nonceTracker.residualRiskPendingTxs
        for record in pending {
            guard let chain = SupportedChain.byChainId(record.chainId),
                  let txHash = record.txHash else { continue }

            if let receipt = try? await fetchTransactionReceipt(txHash: txHash, rpcURL: rpcPrefs.primaryRpc(for: chain)) {
                let newState: ApprovalState = receipt.succeeded ? .confirmed : .reverted
                await nonceTracker.markReconciled(approvalId: record.approvalId, newState: newState, txHash: txHash)
                if let worker, let deviceHandle {
                    try? await workerClient.reconcileApproval(
                        approvalId: record.approvalId,
                        request: ApprovalReconcileRequest(
                            state: newState.rawValue,
                            txHash: txHash,
                            blockNumber: receipt.blockNumber,
                            confirmations: 1
                        ),
                        worker: worker,
                        deviceHandle: deviceHandle
                    )
                }
            }
        }
    }

    private struct ReceiptSummary {
        let succeeded: Bool
        let blockNumber: UInt64?
    }

    private func fetchTransactionReceipt(txHash: String, rpcURL: URL) async throws -> ReceiptSummary? {
        let raw = try await jsonRpcCallRaw(url: rpcURL, method: "eth_getTransactionReceipt", params: [txHash])
        guard let dict = raw as? [String: Any] else { return nil }
        let statusHex = (dict["status"] as? String) ?? "0x0"
        let blockHex = (dict["blockNumber"] as? String) ?? ""
        let blockNum = blockHex.hasPrefix("0x") ? UInt64(blockHex.dropFirst(2), radix: 16) : nil
        return ReceiptSummary(succeeded: statusHex == "0x1", blockNumber: blockNum)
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
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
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

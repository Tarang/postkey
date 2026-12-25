import Foundation
import Observation

/// Phone-authoritative nonce tracker & residual-risk pending transaction store (DESIGN.md §2 & §6.2).
/// - Phone owns nonce reuse until a transaction is finalized or explicitly replaced.
/// - Never silently retries transactions in `SUBMISSION_UNKNOWN` state.
/// - Feeds residual-risk warnings directly to the Panic Freeze screen.
@MainActor
@Observable
public final class NonceTrackerStore {
    public private(set) var pendingRecords: [PendingBroadcastRecord] = []
    public private(set) var highestReservedNonceByPocketChain: [String: UInt64] = [:]

    private let fileURL: URL

    public init(storageURL: URL? = nil) {
        if let storageURL {
            self.fileURL = storageURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            let dir = appSupport.appendingPathComponent("Postkey", isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            self.fileURL = dir.appendingPathComponent("nonce-tracker.json")
        }
        load()
    }

    private func key(pocketAddress: String, chainId: UInt64) -> String {
        "\(pocketAddress.lowercased()):\(chainId)"
    }

    /// All already-broadcast or uncertain-submission transactions that CANNOT be recalled by Panic Freeze
    /// without an explicit on-chain nonce replacement.
    public var residualRiskPendingTxs: [PendingBroadcastRecord] {
        pendingRecords.filter { $0.state.isResidualOnChainRisk }
    }

    public func hasUnresolvedPendingTx(pocketAddress: String, chainId: UInt64) -> Bool {
        let lower = pocketAddress.lowercased()
        return pendingRecords.contains {
            $0.pocketAddress.lowercased() == lower && $0.chainId == chainId && $0.state.isResidualOnChainRisk
        }
    }

    /// Computes next safe nonce reconciling chain pending count against local reserved nonces.
    public func nextSafeNonce(pocketAddress: String, chainId: UInt64, rpcPendingNonce: UInt64) -> UInt64 {
        let k = key(pocketAddress: pocketAddress, chainId: chainId)
        if let localNext = highestReservedNonceByPocketChain[k] {
            return max(rpcPendingNonce, localNext)
        }
        return rpcPendingNonce
    }

    public func recordBroadcastAttempt(
        approvalId: String,
        chainId: UInt64,
        pocketAddress: String,
        nonce: UInt64,
        txHash: String?,
        state: ApprovalState,
        rpcEndpointHost: String
    ) {
        let record = PendingBroadcastRecord(
            approvalId: approvalId,
            chainId: chainId,
            pocketAddress: pocketAddress,
            nonce: nonce,
            txHash: txHash,
            state: state,
            broadcastAt: Date(),
            rpcEndpointHost: rpcEndpointHost
        )
        pendingRecords.removeAll { $0.approvalId == approvalId }
        pendingRecords.append(record)

        let k = key(pocketAddress: pocketAddress, chainId: chainId)
        let currentNext = highestReservedNonceByPocketChain[k] ?? 0
        highestReservedNonceByPocketChain[k] = max(currentNext, nonce + 1)
        persist()
    }

    public func markReconciled(approvalId: String, newState: ApprovalState, txHash: String? = nil) {
        guard let idx = pendingRecords.firstIndex(where: { $0.approvalId == approvalId }) else { return }
        let old = pendingRecords[idx]
        pendingRecords[idx] = PendingBroadcastRecord(
            approvalId: old.approvalId,
            chainId: old.chainId,
            pocketAddress: old.pocketAddress,
            nonce: old.nonce,
            txHash: txHash ?? old.txHash,
            state: newState,
            broadcastAt: old.broadcastAt,
            rpcEndpointHost: old.rpcEndpointHost
        )
        persist()
    }

    private struct Snapshot: Codable {
        let pendingRecords: [PendingBroadcastRecord]
        let highestReservedNonceByPocketChain: [String: UInt64]
    }

    private func load() {
        guard let data = try? Data(contentsOf: fileURL),
              let snap = try? JSONDecoder().decode(Snapshot.self, from: data) else {
            return
        }
        pendingRecords = snap.pendingRecords
        highestReservedNonceByPocketChain = snap.highestReservedNonceByPocketChain
    }

    private func persist() {
        let snap = Snapshot(
            pendingRecords: pendingRecords,
            highestReservedNonceByPocketChain: highestReservedNonceByPocketChain
        )
        if let data = try? JSONEncoder().encode(snap) {
            try? data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            var url = fileURL
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? url.setResourceValues(values)
        }
    }
}

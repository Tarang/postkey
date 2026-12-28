import Foundation
import Observation

/// Write-ahead records for phone broadcasts. No signed payload or spending key
/// enters this file. A fresh launch can look up a receipt but cannot resubmit.
@MainActor
@Observable
public final class NonceTrackerStore {
    public private(set) var pendingRecords: [PendingBroadcastRecord] = []
    public private(set) var highestReservedNonceByPocketChain: [String: UInt64] = [:]
    public private(set) var storageUnavailable = false

    private let fileURL: URL
    private var reports: [String: Report] = [:]
    private var sending: Set<String> = []

    /// The original operation hash stays stable for the Worker. A smart wallet's
    /// outer transaction hash is different and is used for the on-chain receipt.
    struct Report: Codable, Sendable, Equatable {
        let scope: String?
        var decisionPending: ApprovalState?
        var receiptPending: ApprovalState?
        var block: UInt64?
        var confirmations: UInt64?
        var transactionHash: String?

        static func scope(for worker: PairedWorkerConfig?) -> String? {
            guard let worker else { return nil }
            let components = [worker.workerURL.absoluteString, worker.workerPubFingerprint,
                              worker.deviceId, worker.pocketId, worker.walletRoute ?? ""]
            return Keccak256.hashHex(Data(components.joined(separator: "\n").utf8))
        }
    }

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

    public var residualRiskPendingTxs: [PendingBroadcastRecord] {
        pendingRecords.filter { $0.state.isResidualOnChainRisk }
    }

    public func hasUnresolvedPendingTx(pocketAddress: String, chainId: UInt64) -> Bool {
        let lower = pocketAddress.lowercased()
        return pendingRecords.contains {
            $0.pocketAddress.lowercased() == lower && $0.chainId == chainId && $0.state.isResidualOnChainRisk
        }
    }

    public func nextSafeNonce(pocketAddress: String, chainId: UInt64, rpcPendingNonce: UInt64) -> UInt64 {
        let k = key(pocketAddress: pocketAddress, chainId: chainId)
        return max(rpcPendingNonce, highestReservedNonceByPocketChain[k] ?? 0)
    }

    func alreadyHandled(_ approvalId: String) -> Bool {
        pendingRecords.contains { $0.approvalId == approvalId }
    }

    func checkAvailable(approvalId: String, chainId: UInt64, pocketAddress: String, nonce: UInt64) throws {
        guard !storageUnavailable else { throw DirectBroadcastError.storageUnavailable }
        guard !alreadyHandled(approvalId), nonce < UInt64.max,
              nextSafeNonce(pocketAddress: pocketAddress, chainId: chainId, rpcPendingNonce: nonce) == nonce
        else { throw DirectBroadcastError.alreadySubmitted }
    }

    /// Reserve before contacting the provider. The write must succeed before
    /// transmitting anything. Keep the expected hash even on timeouts.
    func reserve(approvalId: String, chainId: UInt64, pocketAddress: String, nonce: UInt64,
                 hash: String, host: String, worker: PairedWorkerConfig?) throws {
        try checkAvailable(approvalId: approvalId, chainId: chainId, pocketAddress: pocketAddress, nonce: nonce)
        let k = key(pocketAddress: pocketAddress, chainId: chainId)
        let previous = highestReservedNonceByPocketChain[k]
        reports[approvalId] = Report(scope: Report.scope(for: worker), decisionPending: worker == nil ? nil : .submissionUnknown)
        recordBroadcastAttempt(approvalId: approvalId, chainId: chainId, pocketAddress: pocketAddress, nonce: nonce,
                               txHash: hash, state: .submissionUnknown, rpcEndpointHost: host)
        guard !storageUnavailable else {
            pendingRecords.removeAll { $0.approvalId == approvalId }
            highestReservedNonceByPocketChain[k] = previous
            reports[approvalId] = nil
            throw DirectBroadcastError.storageUnavailable
        }
        sending.insert(approvalId)
    }

    func finishSubmission(_ approvalId: String, accepted: Bool) {
        sending.remove(approvalId)
        if accepted {
            if reports[approvalId]?.scope != nil { reports[approvalId]?.decisionPending = .submitted }
            markReconciled(approvalId: approvalId, newState: .submitted)
        }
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
            approvalId: approvalId, chainId: chainId, pocketAddress: pocketAddress, nonce: nonce,
            txHash: txHash, state: state, broadcastAt: Date(), rpcEndpointHost: rpcEndpointHost
        )
        pendingRecords.removeAll { $0.approvalId == approvalId }
        pendingRecords.append(record)
        let k = key(pocketAddress: pocketAddress, chainId: chainId)
        highestReservedNonceByPocketChain[k] = max(highestReservedNonceByPocketChain[k] ?? 0,
                                                   nonce == UInt64.max ? nonce : nonce + 1)
        persist()
    }

    func recordsToCheck(for address: String) -> [PendingBroadcastRecord] {
        pendingRecords.filter {
            let report = reports[$0.approvalId]
            return $0.pocketAddress.lowercased() == address.lowercased() && !sending.contains($0.approvalId)
                && ($0.state.isResidualOnChainRisk || $0.state == .confirmed ||
                    report?.receiptPending != nil || report?.decisionPending != nil)
        }
    }

    func recordReceipt(for record: PendingBroadcastRecord, state: ApprovalState, block: UInt64,
                       confirmations: UInt64, transactionHash: String, worker: PairedWorkerConfig?) {
        let id = record.approvalId
        var report = reports[id] ?? Report(scope: Report.scope(for: worker))
        report.transactionHash = transactionHash
        if report.scope != nil {
            report.receiptPending = state
            report.block = block
            report.confirmations = confirmations
        }
        reports[id] = report
        markReconciled(approvalId: id, newState: state)
    }

    func report(for approvalId: String) -> Report? { reports[approvalId] }

    func acknowledge(_ approvalId: String, decision: ApprovalState? = nil, receipt: ApprovalState? = nil) {
        guard var report = reports[approvalId] else { return }
        if report.decisionPending == decision { report.decisionPending = nil }
        if report.receiptPending == receipt { report.receiptPending = nil }
        reports[approvalId] = report
        persist()
    }

    public func markReconciled(approvalId: String, newState: ApprovalState, txHash: String? = nil) {
        guard let idx = pendingRecords.firstIndex(where: { $0.approvalId == approvalId }) else { return }
        let old = pendingRecords[idx]
        pendingRecords[idx] = PendingBroadcastRecord(
            approvalId: old.approvalId, chainId: old.chainId, pocketAddress: old.pocketAddress,
            nonce: old.nonce, txHash: txHash ?? old.txHash, state: newState,
            broadcastAt: old.broadcastAt, rpcEndpointHost: old.rpcEndpointHost
        )
        persist()
    }

    private struct Snapshot: Codable {
        let pendingRecords: [PendingBroadcastRecord]
        let highestReservedNonceByPocketChain: [String: UInt64]
        // Optional so the previous on-disk format still loads.
        let reports: [String: Report]?
    }

    private func load() {
        do {
            let snap = try JSONDecoder().decode(Snapshot.self, from: Data(contentsOf: fileURL))
            pendingRecords = snap.pendingRecords
            highestReservedNonceByPocketChain = snap.highestReservedNonceByPocketChain
            reports = snap.reports ?? [:]
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            // First launch.
        } catch {
            storageUnavailable = true
        }
    }

    private func persist() {
        let snap = Snapshot(pendingRecords: pendingRecords,
                            highestReservedNonceByPocketChain: highestReservedNonceByPocketChain,
                            reports: reports)
        do {
            let data = try JSONEncoder().encode(snap)
            try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            var url = fileURL
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? url.setResourceValues(values)
        } catch {
            storageUnavailable = true
        }
    }
}

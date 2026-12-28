import CryptoKit
import Foundation
import Observation

public struct WorkerHeadSyncStatus: Codable, Sendable, Equatable {
    public let lastSyncedSeq: UInt64
    public let lastSyncedEventHash: String
    public let workerSignatureVerified: Bool
    public let syncedAt: Date
}

/// Maintains a local SHA-256 hash-chained authorization log on the phone
/// and cross-checks Worker `WalletCoordinatorDO` signed event log heads.
@MainActor
@Observable
public final class AuthorizationLogStore {
    public static let genesisHashHex = String(repeating: "0", count: 64)

    public private(set) var entries: [AuthorizationLogEntry] = []
    public private(set) var isLocalChainValid: Bool = true
    public private(set) var workerHeadStatus: WorkerHeadSyncStatus?

    private let fileURL: URL
    private let coreBridge: PostkeyCoreBridging

    public init(coreBridge: PostkeyCoreBridging, storageURL: URL? = nil) {
        self.coreBridge = coreBridge
        if let storageURL {
            self.fileURL = storageURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            let dir = appSupport.appendingPathComponent("Postkey", isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            self.fileURL = dir.appendingPathComponent("authorization-log.json")
        }
        load()
    }

    @discardableResult
    public func append(eventType: String, approvalId: String? = nil, summary: String) -> AuthorizationLogEntry {
        let nextSeq = (entries.last?.seq ?? 0) + 1
        let prevHash = entries.last?.entryHashHex ?? Self.genesisHashHex
        let now = Date()
        let ts = Int64(now.timeIntervalSince1970)
        let entryHash = coreBridge.computeAuthLogEntryHash(
            seq: nextSeq,
            timestampSec: ts,
            eventType: eventType,
            approvalId: approvalId,
            summary: summary,
            prevHashHex: prevHash
        )
        let entry = AuthorizationLogEntry(
            seq: nextSeq,
            timestamp: Date(timeIntervalSince1970: TimeInterval(ts)),
            eventType: eventType,
            approvalId: approvalId,
            summary: summary,
            prevHashHex: prevHash,
            entryHashHex: entryHash
        )
        entries.append(entry)
        isLocalChainValid = verifyLocalChain()
        persist()
        return entry
    }

    /// Recomputes every link from genesis to head and fails closed on ANY tamper or gap.
    public func verifyLocalChain() -> Bool {
        var expectedPrev = Self.genesisHashHex
        var expectedSeq: UInt64 = 1
        for entry in entries {
            guard entry.seq == expectedSeq, entry.prevHashHex == expectedPrev else {
                return false
            }
            let recomputed = coreBridge.computeAuthLogEntryHash(
                seq: entry.seq,
                timestampSec: Int64(entry.timestamp.timeIntervalSince1970),
                eventType: entry.eventType,
                approvalId: entry.approvalId,
                summary: entry.summary,
                prevHashHex: entry.prevHashHex
            )
            guard recomputed == entry.entryHashHex else {
                return false
            }
            expectedPrev = entry.entryHashHex
            expectedSeq += 1
        }
        return true
    }

    /// Verifies a signed Worker `WalletCoordinatorDO` event head against pinned Ed25519 + ML-DSA-65 keys
    /// and prevents rollback to a lower sequence number.
    public func verifyAndRecordWorkerHead(
        _ head: WorkerEventHead,
        worker: PairedWorkerConfig
    ) throws -> Bool {
        if let previous = workerHeadStatus {
            if head.seq < previous.lastSyncedSeq {
                // Rollback attack detected!
                append(
                    eventType: "WORKER_LOG_ROLLBACK_DETECTED",
                    summary: "Worker reported seq \(head.seq) < previously verified seq \(previous.lastSyncedSeq)"
                )
                return false
            }
            if head.seq == previous.lastSyncedSeq && head.eventHash.lowercased() != previous.lastSyncedEventHash.lowercased() {
                // Same-seq equivocation / fork detected!
                append(
                    eventType: "WORKER_LOG_EQUIVOCATION_DETECTED",
                    summary: "Worker reported conflicting hash for seq \(head.seq)"
                )
                return false
            }
        }

        let transcript = DeterministicCBOR.encode(.map([
            "domain": .text("postkey/v1/event-head"),
            "event_hash": .text(head.eventHash),
            "seq": .uint(head.seq),
            "version": .text("postkey/v1"),
            "worker_id": .text(worker.workerId)
        ]))

        guard let workerSig = head.workerSignature else {
            append(
                eventType: "WORKER_LOG_HEAD_REJECTED",
                summary: "Rejected unsigned Worker event head seq=\(head.seq) — lastSyncedSeq preserved"
            )
            return false
        }

        let verified = try coreBridge.verifyWorkerCompositeSignature(
            transcriptCbor: transcript,
            workerPubEd25519: worker.workerPubEd25519Base64Url,
            workerPubMlDsa65: worker.workerPubMlDsa65Base64Url,
            signatureBase64Url: workerSig
        )

        // NEVER poison `workerHeadStatus` / `lastSyncedSeq` when signature verification fails!
        guard verified else {
            append(
                eventType: "WORKER_LOG_HEAD_REJECTED",
                summary: "Rejected Worker event head seq=\(head.seq) with invalid composite signature"
            )
            return false
        }

        workerHeadStatus = WorkerHeadSyncStatus(
            lastSyncedSeq: head.seq,
            lastSyncedEventHash: head.eventHash,
            workerSignatureVerified: true,
            syncedAt: Date()
        )
        return true
    }

    /// A different wallet has a separate online sequence. Keep the local
    /// history intact without comparing unrelated coordinator event heads.
    func resetWorkerHeadForWalletChange() {
        workerHeadStatus = nil
    }

    public func exportReceiptsJSON() throws -> String {
        struct ExportBundle: Codable {
            let format: String
            let chainVerified: Bool
            let workerHeadStatus: WorkerHeadSyncStatus?
            let entries: [AuthorizationLogEntry]
        }
        let bundle = ExportBundle(
            format: "postkey-auth-log/v1",
            chainVerified: verifyLocalChain(),
            workerHeadStatus: workerHeadStatus,
            entries: entries
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(bundle)
        return String(decoding: data, as: UTF8.self)
    }

    private func load() {
        if let data = try? Data(contentsOf: fileURL),
           let decoded = try? JSONDecoder().decode([AuthorizationLogEntry].self, from: data) {
            self.entries = decoded
        }
        self.isLocalChainValid = verifyLocalChain()
    }

    private func persist() {
        if let data = try? JSONEncoder().encode(entries) {
            try? data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            var url = fileURL
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? url.setResourceValues(values)
        }
    }
}

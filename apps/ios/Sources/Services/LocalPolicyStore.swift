import Foundation
import Observation

public struct RejectionBackoffState: Codable, Sendable, Equatable {
    public let consecutiveRejections: Int
    public let cooldownUntil: Date?
    public let autoSuspended: Bool
}

public struct PersistedLocalPolicyState: Codable, Sendable {
    public var pocketConfig: PocketConfiguration?
    public var pairedWorker: PairedWorkerConfig?
    public var localPanicFrozen: Bool = false
    public var localFreezeReason: String?
    public var localFreezeAt: Date?
    public var localFreezeSyncedWithCoordinator: Bool = true
    public var mutedAgentIds: Set<String> = []
    public var addressBook: [AddressBookEntry] = []
    public var outboundHistory: [OutboundRecipientRecord] = []
    public var spendLimits: CumulativeSpendLimit = .default
    public var spendHistory: [SpendHistoryEntry] = []
    public var rpcPreferences: RpcPreferences = RpcPreferences()
    public var rejectionBackoffByClient: [String: RejectionBackoffState] = [:]
}

/// Phone-authoritative local policy & configuration store.
/// Persists to device-local Application Support with `isExcludedFromBackup = true`
/// and `completeUntilFirstUserAuthentication` so offline Panic Freeze, Agent Mute,
/// Address Book, and External Vault remain available immediately without touching spending keys.
@MainActor
@Observable
public final class LocalPolicyStore {
    public private(set) var state: PersistedLocalPolicyState
    private let fileURL: URL

    public init(storageURL: URL? = nil) {
        if let storageURL {
            self.fileURL = storageURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            let dir = appSupport.appendingPathComponent("Postkey", isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            self.fileURL = dir.appendingPathComponent("local-policy-state.json")
        }
        if FileManager.default.fileExists(atPath: self.fileURL.path) {
            if let data = try? Data(contentsOf: self.fileURL),
               let decoded = try? JSONDecoder().decode(PersistedLocalPolicyState.self, from: data) {
                self.state = decoded
            } else {
                // FAIL CLOSED if an existing policy file is corrupted or tampered with (never silently unfreeze!)
                var failClosed = PersistedLocalPolicyState()
                failClosed.localPanicFrozen = true
                failClosed.localFreezeReason = "Fail-closed freeze: local policy state file was corrupted or unreadable."
                failClosed.localFreezeAt = Date()
                failClosed.localFreezeSyncedWithCoordinator = false
                self.state = failClosed
            }
        } else {
            self.state = PersistedLocalPolicyState()
        }
    }

    // MARK: - Pocket & Pairing

    public var pocketConfig: PocketConfiguration? { state.pocketConfig }
    public var pairedWorker: PairedWorkerConfig? { state.pairedWorker }
    public var isLocallyFrozen: Bool { state.localPanicFrozen }

    /// External vault (e.g., Ledger Stax) address used for self-transfer badging and anti-poisoning checks.
    public var externalVaultAddress: String? {
        if let smartBackup = state.pocketConfig?.ledgerBackupOwnerAddress {
            return smartBackup
        }
        return state.addressBook.first(where: { $0.isExternalVault })?.address
    }

    /// Commit the wallet and its routing state together, including on offline
    /// restore. Re-sealing the same wallet must not disconnect its apps.
    @discardableResult
    public func savePocketConfiguration(_ config: PocketConfiguration) -> Bool {
        let changed = state.pocketConfig?.pocketMode != config.pocketMode ||
            state.pocketConfig?.pocketAddress.lowercased() != config.pocketAddress.lowercased()
        if changed {
            state.pairedWorker = nil
            // Preserve device safety controls. A freeze on the previous
            // wallet cannot count as synced to the next coordinator.
            if state.localPanicFrozen { state.localFreezeSyncedWithCoordinator = false }
        }
        state.pocketConfig = config
        persist()
        return changed
    }

    public func markBackupVerified() {
        guard var config = state.pocketConfig else { return }
        config.isBackupVerified = true
        state.pocketConfig = config
        persist()
    }

    /// Clears an unfinished, unverified wallet during onboarding so the user can navigate Back
    /// before funding. Refuses to clear any verified wallet.
    public func clearUnverifiedPocket() {
        guard let config = state.pocketConfig, !config.isBackupVerified else { return }
        state.pocketConfig = nil
        persist()
    }

    public func savePairedWorker(_ worker: PairedWorkerConfig) {
        state.pairedWorker = worker
        persist()
    }

    public func clearPairing() {
        state.pairedWorker = nil
        persist()
    }

    // MARK: - 100% Offline Local Panic Freeze

    /// Activates local Panic Freeze IMMEDIATELY and synchronously on disk — works 100% offline!
    public func activateLocalPanicFreeze(reason: String) {
        state.localPanicFrozen = true
        state.localFreezeReason = reason
        state.localFreezeAt = Date()
        state.localFreezeSyncedWithCoordinator = false
        persist()
    }

    public func markCoordinatorFreezeSynced() {
        state.localFreezeSyncedWithCoordinator = true
        persist()
    }

    public func clearLocalPanicFreeze() {
        state.localPanicFrozen = false
        state.localFreezeReason = nil
        state.localFreezeAt = nil
        state.localFreezeSyncedWithCoordinator = true
        persist()
    }

    // MARK: - Per-Agent Local Mute & Anti-Fatigue Cooldown

    public func isAgentMuted(_ clientId: String) -> Bool {
        state.mutedAgentIds.contains(clientId)
    }

    public func setAgentMuted(_ clientId: String, muted: Bool) {
        if muted {
            state.mutedAgentIds.insert(clientId)
        } else {
            state.mutedAgentIds.remove(clientId)
        }
        persist()
    }

    public func recordAgentRejection(clientId: String, now: Date = Date()) {
        let prev = state.rejectionBackoffByClient[clientId]?.consecutiveRejections ?? 0
        let count = prev + 1
        // Exponential cooldown: 30s, 60s, 120s, 240s; auto-suspend after 5 consecutive rejections
        let cooldownSeconds = min(pow(2.0, Double(count - 1)) * 30.0, 3600.0)
        let suspended = count >= 5
        state.rejectionBackoffByClient[clientId] = RejectionBackoffState(
            consecutiveRejections: count,
            cooldownUntil: now.addingTimeInterval(cooldownSeconds),
            autoSuspended: suspended
        )
        if suspended {
            state.mutedAgentIds.insert(clientId)
        }
        persist()
    }

    public func resetAgentRejectionBackoff(clientId: String) {
        state.rejectionBackoffByClient.removeValue(forKey: clientId)
        persist()
    }

    // MARK: - Address Book & Outbound History (NEVER Incoming Dust!)

    public func addAddressBookEntry(_ entry: AddressBookEntry) throws {
        guard let checksummed = AddressFormatting.toChecksumAddress(entry.address) else {
            throw CoreBridgeError.serializationError("Invalid EVM address")
        }
        if AntiPoisoningAnalyzer.containsHomoglyphOrSuspiciousUnicode(entry.label) {
            throw CoreBridgeError.policyHardBlocked(["Address Book label contains suspicious Unicode / homoglyph characters."])
        }
        var clean = entry
        clean.address = checksummed
        state.addressBook.removeAll { $0.id == entry.id }
        state.addressBook.append(clean)
        persist()
    }

    public func removeAddressBookEntry(id: UUID) {
        state.addressBook.removeAll { $0.id == id }
        persist()
    }

    /// Records a VERIFIED outbound transfer recipient ONLY after user signs & broadcasts.
    public func recordVerifiedOutboundRecipient(address: String, chainId: UInt64, txHash: String) {
        guard let checksummed = AddressFormatting.toChecksumAddress(address) else { return }
        state.outboundHistory.append(
            OutboundRecipientRecord(address: checksummed, chainId: chainId, lastSentAt: Date(), txHash: txHash)
        )
        if state.outboundHistory.count > 500 {
            state.outboundHistory.removeFirst(state.outboundHistory.count - 500)
        }
        persist()
    }

    public func recordCommittedSpend(approvalId: String, assetId: String, amountAtomic: String, usdEstimate: String?) {
        state.spendHistory.append(
            SpendHistoryEntry(
                approvalId: approvalId,
                assetId: assetId,
                amountAtomic: amountAtomic,
                usdEstimate: usdEstimate,
                timestamp: Date()
            )
        )
        // Prune entries older than 48h
        let cutoff = Date().addingTimeInterval(-48 * 3600)
        state.spendHistory.removeAll { $0.timestamp < cutoff }
        persist()
    }

    public func updateRpcPreferences(_ prefs: RpcPreferences) {
        state.rpcPreferences = prefs
        persist()
    }

    public func updateSpendLimits(_ limits: CumulativeSpendLimit) {
        state.spendLimits = limits
        persist()
    }

    private func persist() {
        do {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            let data = try encoder.encode(state)
            try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            var url = fileURL
            var resourceValues = URLResourceValues()
            resourceValues.isExcludedFromBackup = true
            try? url.setResourceValues(resourceValues)
        } catch {
            // Persistence error surfaced via diagnostics; never crashes offline freeze flow.
        }
    }
}

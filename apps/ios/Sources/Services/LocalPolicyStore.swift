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
    /// Older installations warned on a missing price. Keep that choice until the
    /// user explicitly requires a USD estimate for both payment and network fee.
    public var requirePriceEstimates: Bool?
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
    @ObservationIgnored var otherWalletName: ((String) -> String?)?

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
        let (next, changed) = replacingWallet(with: config)
        state = next
        persist()
        return changed
    }

    /// A newly created or restored key must remain pending until its policy
    /// snapshot has been durably saved. Throw rather than accepting a partial switch.
    @discardableResult
    func saveStandardWallet(_ config: PocketConfiguration) throws -> Bool {
        guard config.pocketMode == .standardEOA else {
            throw CoreBridgeError.policyHardBlocked(["Expected a standard wallet backup."])
        }
        let (next, changed) = replacingWallet(with: config)
        try writeState(next)
        state = next
        return changed
    }

    private func replacingWallet(with config: PocketConfiguration) -> (PersistedLocalPolicyState, Bool) {
        var next = state
        let changed = state.pocketConfig?.pocketMode != config.pocketMode ||
            state.pocketConfig?.pocketAddress.lowercased() != config.pocketAddress.lowercased()
        if changed {
            next.pairedWorker = nil
            // Preserve device safety controls. A freeze on the previous
            // wallet cannot count as synced to the next coordinator.
            if next.localPanicFrozen { next.localFreezeSyncedWithCoordinator = false }
        }
        next.pocketConfig = config
        return (next, changed)
    }

    public func markBackupVerified() {
        guard let address = state.pocketConfig?.pocketAddress else { return }
        try? markStandardBackupVerified(address)
    }

    func markStandardBackupVerified(_ address: String) throws {
        guard var config = state.pocketConfig, config.pocketMode == .standardEOA,
              let expected = AddressFormatting.normalizeLowercase(config.pocketAddress),
              expected == AddressFormatting.normalizeLowercase(address) else {
            throw CoreBridgeError.policyHardBlocked(["The wallet changed. Check your backup again."])
        }
        var next = state
        config.isBackupVerified = true
        next.pocketConfig = config
        try writeState(next)
        state = next
    }

    func clearUnverifiedStandardPocket() throws {
        guard let config = state.pocketConfig else { return }
        guard !config.isBackupVerified, config.pocketMode == .standardEOA, state.pairedWorker == nil else {
            throw CoreBridgeError.policyHardBlocked(["Only an unfinished standard wallet can be removed here."])
        }
        var next = state
        next.pocketConfig = nil
        try writeState(next)
        state = next
    }

    /// A Ledger setup starts in a pending state and must never replace an
    /// existing phone wallet or inherit an existing app connection.
    func saveNewLedgerWallet(_ pocket: PocketConfiguration) throws {
        guard state.pocketConfig == nil, state.pairedWorker == nil,
              pocket.pocketMode == .smartAccountP256, !pocket.isBackupVerified else {
            throw CoreBridgeError.policyHardBlocked(["Ledger setup requires an iPhone with no wallet or app connection."])
        }
        var next = state
        next.pocketConfig = pocket
        if next.localPanicFrozen { next.localFreezeSyncedWithCoordinator = false }
        try writeState(next)
        state = next
    }

    /// Called after the on-chain check and explicit recovery owner confirmation.
    func confirmLedgerWallet(_ address: String) throws {
        guard var pocket = state.pocketConfig, pocket.pocketMode == .smartAccountP256,
              !pocket.isBackupVerified, state.pairedWorker == nil,
              let expected = AddressFormatting.normalizeLowercase(pocket.pocketAddress),
              expected == AddressFormatting.normalizeLowercase(address) else {
            throw CoreBridgeError.policyHardBlocked(["The pending Ledger wallet changed. Review its address again."])
        }
        var next = state
        pocket.isBackupVerified = true
        next.pocketConfig = pocket
        try writeState(next)
        state = next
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

    /// Apply only the fields shown in the review. Preserve the native caps and
    /// any history committed while the biometric prompt was visible.
    func updateSpendLimits(_ change: SpendingLimitChange,
                           authorizeIncrease: @MainActor () async -> Bool) async throws {
        func validateReview() throws {
            guard let pocket = state.pocketConfig, pocket == change.wallet,
                  change.previous == PhoneSpendingLimits(state: state),
                  change.previous != change.proposed else { throw SpendingLimitError.staleReview }
            if change.needsAuthorization, isLocallyFrozen { throw SpendingLimitError.frozen }
        }

        try validateReview()
        if change.needsAuthorization {
            guard await authorizeIncrease() else { throw SpendingLimitError.notConfirmed }
            try validateReview()
        }
        try Task.checkCancellation()
        var next = state
        next.spendLimits.rolling24hUsdCap = change.proposed.dailyUSD
        next.spendLimits.maxFeePerTxUsd = change.proposed.feeUSD
        next.requirePriceEstimates = change.proposed.requirePrices
        do {
            try writeState(next)
        } catch {
            throw SpendingLimitError.saveFailed
        }
        state = next
    }

    private func persist() {
        try? writeState(state)
    }

    private func writeState(_ snapshot: PersistedLocalPolicyState) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(snapshot)
        try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        var url = fileURL
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        try? url.setResourceValues(resourceValues)
    }
}

import Foundation
import Observation

@MainActor
@Observable
public final class HistoryRecoveryViewModel {
    public var exportPassphrase: String = ""
    public var exportedRecoveryKitJson: String?
    public var offlineRestoreKitInput: String = ""
    public var offlineRestoreFileName: String?
    public var offlineRestorePassphrase: String = ""
    public var exportedReceiptsJson: String?
    public var workerEvents: [WorkerAuditEvent] = []
    public var statusMessage: String?
    public var errorMessage: String?
    public var isBusy: Bool = false

    private let container: AppContainer

    public init(container: AppContainer) {
        self.container = container
    }

    public var localLogEntries: [AuthorizationLogEntry] {
        container.authLog.entries.reversed()
    }

    public var isPaired: Bool {
        container.policyStore.pairedWorker != nil
    }

    public var isLocalHashChainValid: Bool {
        container.authLog.isLocalChainValid
    }

    public var workerHeadStatus: WorkerHeadSyncStatus? {
        container.authLog.workerHeadStatus
    }

    public var pocketConfig: PocketConfiguration? {
        container.policyStore.pocketConfig
    }

    /// The local log can outlive a wallet replacement. Only pin a setup event
    /// for the address currently on this iPhone and only from a verified log.
    var currentWalletSetup: AuthorizationLogEntry? {
        guard isLocalHashChainValid, let pocket = pocketConfig, pocket.isBackupVerified,
              let current = AddressFormatting.normalizeLowercase(pocket.pocketAddress) else { return nil }
        return container.authLog.entries.reversed().first { $0.setupAddress == current }
    }

    public func syncWorkerAuditLog() async {
        guard let worker = container.policyStore.pairedWorker,
              let handle = try? container.loadOrInitializeDeviceIdentity() else {
            return
        }
        statusMessage = nil
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let since = workerHeadStatus?.lastSyncedSeq ?? 0
            let res = try await container.workerClient.fetchAuditEvents(sinceSeq: since, worker: worker, deviceHandle: handle)
            guard worker == container.policyStore.pairedWorker else { return }
            workerEvents = res.events
            if let head = res.head {
                let verified = try container.authLog.verifyAndRecordWorkerHead(head, worker: worker)
                if verified {
                    statusMessage = "Online activity verified through event #\(head.seq)."
                } else {
                    errorMessage = "Couldn’t verify the latest online activity. Check the log before approving more requests."
                }
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func exportReceipts() {
        errorMessage = nil
        exportedReceiptsJson = nil
        do {
            exportedReceiptsJson = try container.authLog.exportReceiptsJSON()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func exportStandardRecoveryKit() async {
        guard !isBusy else { return }
        errorMessage = nil
        statusMessage = nil
        exportedRecoveryKitJson = nil
        let passphrase = exportPassphrase
        if let issue = BackupInput.newPasswordIssue(passphrase) {
            if BackupInput.looksLikeRecoveryWords(passphrase) { exportPassphrase = "" }
            errorMessage = issue
            return
        }
        isBusy = true
        defer { isBusy = false }
        do {
            let service = container.recoveryService
            let kit = try await Task.detached(priority: .userInitiated) {
                try service.exportRecoveryKitWithBiometrics(passphrase: passphrase)
            }.value
            exportedRecoveryKitJson = kit
            exportPassphrase = ""
            container.authLog.append(eventType: "RECOVERY_KIT_EXPORTED", summary: "Exported encrypted wallet backup (device keys excluded)")
        } catch {
            if let secErr = error as? SecurityError {
                container.biometricRecovery.handleSecurityError(secErr)
            }
            errorMessage = error.localizedDescription
        }
    }

    public func clearExportedRecoveryKit() {
        exportedRecoveryKitJson = nil
    }

    public func loadOfflineRestoreFile(url: URL) {
        errorMessage = nil
        offlineRestoreKitInput = ""
        offlineRestorePassphrase = ""
        offlineRestoreFileName = nil
        do {
            let text = try SafeBackupFileReader.readUtf8File(url: url)
            if let issue = BackupInput.kitIssue(text) {
                errorMessage = issue
                return
            }
            offlineRestoreKitInput = text
            offlineRestoreFileName = url.lastPathComponent
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func performOfflineRestore() async {
        guard !isBusy else { return }
        let previous = container.policyStore.pocketConfig
        errorMessage = nil
        statusMessage = nil
        let kit = offlineRestoreKitInput
        let passphrase = offlineRestorePassphrase
        if let issue = BackupInput.kitIssue(kit) {
            offlineRestoreKitInput = ""
            offlineRestorePassphrase = ""
            offlineRestoreFileName = nil
            errorMessage = issue
            return
        }
        // A previous kit may use a password that is no longer allowed for new backups.
        guard !passphrase.isEmpty else {
            errorMessage = "Enter the original backup password."
            return
        }
        isBusy = true
        defer { isBusy = false }
        do {
            let service = container.recoveryService
            let restored = try await Task.detached(priority: .userInitiated) {
                try service.restoreOfflineFromRecoveryKit(
                    kitJson: kit,
                    passphrase: passphrase
                )
            }.value
            if try container.commitStandardWallet(restored, replacing: previous) {
                container.inboxService.resetForWalletChange()
                container.authLog.resetWorkerHeadForWalletChange()
                workerEvents = []
            }
            container.biometricRecovery.markRecoveredWithFreshHardwareKey()
            offlineRestorePassphrase = ""
            offlineRestoreKitInput = ""
            offlineRestoreFileName = nil
            container.authLog.append(
                eventType: "OFFLINE_RECOVERY_RESTORED",
                summary: "Restored wallet \(restored.pocketAddress) offline and updated biometric protection"
            )
            statusMessage = "Wallet restored and protected with \(container.biometricRecovery.biometryDisplayName)."
        } catch let error as WalletCommitError {
            errorMessage = error.localizedDescription
        } catch {
            errorMessage = "Couldn't unlock that backup file. Double-check your backup password and try again."
        }
    }
}

extension AuthorizationLogEntry {
    /// Older receipts keep the wallet address in the event summary. Require
    /// the wallet field specifically so a Ledger recovery address is never used.
    var setupAddress: String? {
        switch eventType {
        case "STANDARD_POCKET_CREATED", "SMART_POCKET_CREATED", "OFFLINE_RECOVERY_RESTORED":
            let words = summary.split(whereSeparator: \.isWhitespace)
            guard let index = words.firstIndex(where: { $0.lowercased() == "wallet" }),
                  index + 1 < words.endIndex else { return nil }
            return AddressFormatting.normalizeLowercase(String(words[index + 1]))
        default: return nil
        }
    }
}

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
                    statusMessage = "Server activity verified through event #\(head.seq)."
                } else {
                    errorMessage = "Couldn’t verify the latest server activity. Check the log before approving more requests."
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
        errorMessage = nil
        statusMessage = nil
        let passphrase = exportPassphrase
        guard passphrase.count >= 12 else {
            errorMessage = "Choose a backup password of at least 12 characters."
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
        offlineRestoreFileName = nil
        do {
            offlineRestoreKitInput = try SafeBackupFileReader.readUtf8File(url: url)
            offlineRestoreFileName = url.lastPathComponent
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func performOfflineRestore() async {
        errorMessage = nil
        statusMessage = nil
        let kit = offlineRestoreKitInput
        let passphrase = offlineRestorePassphrase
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
            if container.policyStore.savePocketConfiguration(restored) {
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
        } catch {
            errorMessage = "Couldn't unlock that backup file. Double-check your backup password and try again."
        }
    }
}

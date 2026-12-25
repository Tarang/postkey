import Foundation
import Observation

@MainActor
@Observable
public final class HistoryRecoveryViewModel {
    public var exportPassphrase: String = ""
    public var exportedRecoveryKitJson: String?
    public var offlineRestoreKitInput: String = ""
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
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let since = workerHeadStatus?.lastSyncedSeq ?? 0
            let res = try await container.workerClient.fetchAuditEvents(sinceSeq: since, worker: worker, deviceHandle: handle)
            workerEvents = res.events
            if let head = res.head {
                let verified = try container.authLog.verifyAndRecordWorkerHead(head, worker: worker)
                statusMessage = verified
                    ? "Worker signed event head #\(head.seq) verified (Ed25519 + ML-DSA-65)."
                    : "WARNING: Worker signed head verification failed or rolled back!"
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func exportReceipts() {
        do {
            exportedReceiptsJson = try container.authLog.exportReceiptsJSON()
            statusMessage = "Generated verifiable hash-chained authorization log receipt bundle."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func exportStandardRecoveryKit() {
        errorMessage = nil
        statusMessage = nil
        guard exportPassphrase.count >= 12 else {
            errorMessage = "Enter a strong passphrase (>= 12 characters) for Argon2id Recovery Kit export."
            return
        }
        do {
            let kit = try container.recoveryService.exportRecoveryKitWithBiometrics(passphrase: exportPassphrase)
            exportedRecoveryKitJson = kit
            exportPassphrase = ""
            container.authLog.append(eventType: "RECOVERY_KIT_EXPORTED", summary: "Exported Argon2id Recovery Kit (device keys excluded)")
            statusMessage = "Argon2id Recovery Kit exported. Device transport/auth keys were strictly excluded."
        } catch {
            if let secErr = error as? SecurityError {
                container.biometricRecovery.handleSecurityError(secErr)
            }
            errorMessage = error.localizedDescription
        }
    }

    public func performOfflineRestore() {
        errorMessage = nil
        statusMessage = nil
        do {
            let restored = try container.recoveryService.restoreOfflineFromRecoveryKit(
                kitJson: offlineRestoreKitInput,
                passphrase: offlineRestorePassphrase
            )
            container.policyStore.savePocketConfiguration(restored)
            container.biometricRecovery.markRecoveredWithFreshHardwareKey()
            offlineRestorePassphrase = ""
            offlineRestoreKitInput = ""
            container.authLog.append(
                eventType: "OFFLINE_RECOVERY_RESTORED",
                summary: "Independently restored pocket \(restored.pocketAddress) offline and re-bound biometryCurrentSet"
            )
            statusMessage = "Restored \(restored.pocketAddress) offline and bound to fresh Secure Enclave biometrics."
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

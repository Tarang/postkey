import Foundation
import Observation

/// Three-Layer Panic Freeze Controller (DESIGN.md §5.2):
/// 1. Local Phone Signer Freeze — works 100% OFFLINE immediately and permanently refuses all signing.
/// 2. Coordinator Freeze — attempts synchronous freeze in `WalletCoordinatorDO` via `device-auth`
///    (NO biometric spending-key unlock needed!).
/// 3. Residual Risk Warning — explicitly lists every already-broadcast `SUBMITTED` / `SUBMISSION_UNKNOWN`
///    pending transaction that cannot be recalled without an on-chain nonce replacement.
@MainActor
@Observable
public final class PanicFreezeViewModel {
    public var freezeReasonInput: String = ""
    public var coordinatorSyncStatusMessage: String?
    public var workerReportedPendingTxs: [WorkerPendingSubmittedTx] = []
    public var isSyncing: Bool = false

    private let container: AppContainer

    public init(container: AppContainer) {
        self.container = container
    }

    public var isLocallyFrozen: Bool {
        container.policyStore.isLocallyFrozen
    }

    public var isSyncedWithCoordinator: Bool {
        container.policyStore.state.localFreezeSyncedWithCoordinator
    }

    /// Combines phone-tracked local pending broadcasts with any Worker-reported pending submitted txs.
    public var residualPendingTransactions: [PendingBroadcastRecord] {
        container.nonceTracker.residualRiskPendingTxs
    }

    /// Triggers 100% offline local Panic Freeze immediately, then attempts best-effort Coordinator Freeze.
    public func triggerPanicFreeze() async {
        coordinatorSyncStatusMessage = nil
        let reason = freezeReasonInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? "Manual Panic Freeze"
            : freezeReasonInput

        // Layer 1: ALWAYS succeeds instantaneously offline!
        container.policyStore.activateLocalPanicFreeze(reason: reason)
        container.authLog.append(
            eventType: "LOCAL_PANIC_FREEZE_ACTIVATED",
            summary: "Local offline signer frozen immediately (\(reason)). Residual pending txs: \(residualPendingTransactions.count)"
        )

        // Layer 2: Best-effort Coordinator Freeze via `device-auth` (NO spending key / NO biometry!)
        guard let worker = container.policyStore.pairedWorker,
              let deviceHandle = try? container.loadOrInitializeDeviceIdentity() else {
            coordinatorSyncStatusMessage = "This iPhone is frozen, even offline. No server confirmed the freeze."
            return
        }

        isSyncing = true
        defer { isSyncing = false }

        do {
            let res = try await container.workerClient.setCoordinatorFreeze(
                frozen: true,
                reason: reason,
                worker: worker,
                deviceHandle: deviceHandle
            )
            container.policyStore.markCoordinatorFreezeSynced()
            workerReportedPendingTxs = res.pendingSubmittedTxs
            if let head = res.eventHead {
                _ = try? container.authLog.verifyAndRecordWorkerHead(head, worker: worker)
            }
            coordinatorSyncStatusMessage = "Your server also confirmed the freeze."
        } catch {
            coordinatorSyncStatusMessage = "This iPhone is frozen offline. Couldn’t reach your server. \(error.localizedDescription)"
        }
    }

    public func liftPanicFreeze() async {
        coordinatorSyncStatusMessage = nil
        isSyncing = true
        defer { isSyncing = false }

        if let worker = container.policyStore.pairedWorker,
           let deviceHandle = try? container.loadOrInitializeDeviceIdentity() {
            do {
                _ = try await container.workerClient.setCoordinatorFreeze(
                    frozen: false,
                    reason: "Owner lifted freeze from phone",
                    worker: worker,
                    deviceHandle: deviceHandle
                )
                coordinatorSyncStatusMessage = "Your server also lifted the freeze."
            } catch {
                coordinatorSyncStatusMessage = "This iPhone is active. Your server may still be frozen. \(error.localizedDescription)"
            }
        }
        freezeReasonInput = ""
        container.policyStore.clearLocalPanicFreeze()
        container.authLog.append(eventType: "PANIC_FREEZE_LIFTED", summary: "Owner lifted Panic Freeze")
    }
}

import Foundation
import Observation

@MainActor
@Observable
public final class ApprovalInboxViewModel {
    public var selectedApproval: ClearSigningDisplayModel? {
        didSet {
            // Untrusted agent context MUST ALWAYS reset to collapsed on every new approval view!
            isUntrustedContextExpanded = false
            errorMessage = nil
        }
    }
    /// STRICT UX INVARIANT (DESIGN.md §5.1): Untrusted agent context starts collapsed by default!
    public var isUntrustedContextExpanded: Bool = false
    public var showMutedRequests: Bool = false
    public var isProcessing: Bool = false
    public var lastResultMessage: String?
    public var errorMessage: String?

    private let container: AppContainer

    public init(container: AppContainer) {
        self.container = container
    }

    public var visibleApprovals: [ClearSigningDisplayModel] {
        container.inboxService.pendingApprovals
    }

    public var mutedApprovals: [ClearSigningDisplayModel] {
        container.inboxService.mutedPendingApprovals
    }

    public var rejectedDecodeItems: [(approvalId: String, requestCode: String, reason: String)] {
        container.inboxService.rejectedDecodeItems
    }

    public var isLocallyFrozen: Bool {
        container.policyStore.isLocallyFrozen
    }

    public var isBiometryBlocked: Bool {
        container.biometricRecovery.isSigningBlockedByBiometry
    }

    public func canApprove(_ model: ClearSigningDisplayModel, now: Date = Date()) -> Bool {
        model.canSign(
            now: now,
            isLocallyFrozen: isLocallyFrozen,
            isBiometryInvalidated: isBiometryBlocked
        )
    }

    public func refreshInbox() async {
        await container.refreshInboxNow()
    }

    public func approveSelected() async {
        guard let model = selectedApproval else { return }
        guard canApprove(model) else {
            errorMessage = "This transaction cannot be signed right now (frozen, blocked by policy, expired, or biometry invalidated)."
            return
        }

        isProcessing = true
        errorMessage = nil
        defer { isProcessing = false }

        do {
            let result = try await container.approveAndBroadcast(model)
            switch result {
            case .broadcastSubmitted(let txHash, _):
                lastResultMessage = "Broadcast directly from phone: \(txHash.prefix(14))…"
            case .broadcastSubmissionUnknown(let reason):
                lastResultMessage = "Submission uncertain (\(reason)). DO NOT RETRY — Postkey is reconciling on-chain."
            }
            selectedApproval = nil
        } catch {
            if let secErr = error as? SecurityError {
                container.biometricRecovery.handleSecurityError(secErr)
            }
            errorMessage = error.localizedDescription
        }
    }

    /// Rejects using `device-auth` ONLY — never touches spending keys or prompts biometrics!
    public func rejectSelected(reasonCode: String = "USER_REJECTED") async {
        guard let model = selectedApproval else { return }
        isProcessing = true
        defer { isProcessing = false }
        await container.rejectApproval(model, reasonCode: reasonCode)
        lastResultMessage = "Rejected request \(model.requestCode)."
        selectedApproval = nil
    }

    public func muteSelectedAgent() async {
        guard let model = selectedApproval else { return }
        let clientId = model.untrustedContext.clientId
        container.policyStore.setAgentMuted(clientId, muted: true)
        container.authLog.append(eventType: "AGENT_MUTED", approvalId: model.approvalId, summary: "Locally muted agent \(clientId)")
        if let worker = container.policyStore.pairedWorker,
           let handle = try? container.loadOrInitializeDeviceIdentity() {
            try? await container.workerClient.setAgentMuted(clientId: clientId, muted: true, worker: worker, deviceHandle: handle)
            await container.inboxService.refreshNow(deviceHandle: handle)
        }
        selectedApproval = nil
    }
}

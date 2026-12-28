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
    private var lastPaymentId: String?
    private var lastNotice: String?
    public var lastResultMessage: String? {
        let tracker = container.nonceTracker
        if tracker.storageUnavailable {
            return "Payment records are unavailable. Signing is paused until this iPhone can save them."
        }
        let address = container.policyStore.pocketConfig?.pocketAddress.lowercased()
        let own = tracker.pendingRecords.filter { $0.pocketAddress.lowercased() == address }
        let latest = own.last { $0.state == .submissionUnknown }
            ?? own.last { $0.state == .submitted }
            ?? own.last { $0.approvalId == lastPaymentId }
        switch latest?.state {
        case .submitted:
            return "Payment submitted. Waiting for the network to confirm."
        case .submissionUnknown:
            return "Payment status is uncertain. Don’t send it again. Postkey checks for a receipt while this wallet is open."
        case .confirmed, .finalized:
            return "Payment confirmed. You can find the receipt in Activity."
        case .reverted:
            return "Payment failed on the network. A fee may still apply."
        default:
            return lastNotice
        }
    }
    public var errorMessage: String?

    private let container: AppContainer

    public init(container: AppContainer) {
        self.container = container
    }

    public var visibleApprovals: [ClearSigningDisplayModel] {
        container.inboxService.pendingApprovals.filter { !container.nonceTracker.alreadyHandled($0.approvalId) }
    }

    public var mutedApprovals: [ClearSigningDisplayModel] {
        container.inboxService.mutedPendingApprovals.filter { !container.nonceTracker.alreadyHandled($0.approvalId) }
    }

    public var rejectedDecodeItems: [(approvalId: String, requestCode: String, reason: String)] {
        container.inboxService.rejectedDecodeItems
    }

    public var isLocallyFrozen: Bool {
        container.policyStore.isLocallyFrozen || container.inboxService.coordinatorFrozen
    }

    public var isBiometryBlocked: Bool {
        container.biometricRecovery.isSigningBlockedByBiometry
    }

    public func canApprove(_ model: ClearSigningDisplayModel, now: Date = Date()) -> Bool {
        !isProcessing && !container.isProcessingApproval && approvalIssue(model) == nil && model.canSign(
            now: now,
            isLocallyFrozen: isLocallyFrozen,
            isBiometryInvalidated: isBiometryBlocked
        )
    }

    func approvalIssue(_ model: ClearSigningDisplayModel) -> String? {
        if container.policyStore.isAgentMuted(model.untrustedContext.clientId) {
            return "This app is muted. Unmute it in Apps before approving a request."
        }
        guard container.inboxService.isCurrent(model), let pocket = container.policyStore.pocketConfig else {
            return "This request is no longer current. Close it to check for updates."
        }
        do {
            try container.nonceTracker.checkAvailable(approvalId: model.approvalId, chainId: model.guaranteed.chainId,
                                                      pocketAddress: pocket.pocketAddress, nonce: model.guaranteed.nonce)
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    public func refreshInbox() async {
        await container.refreshInboxNow()
    }

    public func approveSelected() async {
        guard !isProcessing, !container.isProcessingApproval, let model = selectedApproval else { return }
        guard canApprove(model) else {
            errorMessage = "This transaction cannot be signed right now (frozen, blocked by policy, expired, or biometry invalidated)."
            return
        }

        isProcessing = true
        errorMessage = nil
        defer { isProcessing = false }

        do {
            _ = try await container.approveAndBroadcast(model)
            lastPaymentId = model.approvalId
            lastNotice = nil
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
        guard !isProcessing, !container.isProcessingApproval, let model = selectedApproval else { return }
        isProcessing = true
        defer { isProcessing = false }
        do {
            try await container.rejectApproval(model, reasonCode: reasonCode)
            lastPaymentId = nil
            lastNotice = "Declined request \(model.requestCode)."
            selectedApproval = nil
        } catch {
            errorMessage = "Couldn’t confirm the decline. No payment was signed. Refresh and check whether the request is still open."
        }
    }

    public func muteSelectedAgent() async {
        guard !isProcessing, !container.isProcessingApproval, let model = selectedApproval else { return }
        isProcessing = true
        defer { isProcessing = false }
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

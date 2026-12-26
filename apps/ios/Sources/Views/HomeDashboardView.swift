import SwiftUI
import UIKit

/// Tab 1: Home Dashboard — merges Pending Approvals, Setup Checklist, Phone-Only Wallet Card
/// (Receive QR + Address Book), and Instant Offline Freeze into one clean dark adaptive page.
public struct HomeDashboardView: View {
    @Bindable public var inboxVM: ApprovalInboxViewModel
    @Bindable public var oauthVM: OAuthConsentViewModel
    @Bindable public var freezeVM: PanicFreezeViewModel
    public let container: AppContainer
    @Binding public var selectedTab: PostkeyTab

    @State private var copiedAddress: Bool = false

    public var body: some View {
        NavigationStack {
            AdaptivePageContainer(spacing: 16) {
                if container.policyStore.isLocallyFrozen {
                    NavigationLink {
                        PanicFreezeView(viewModel: freezeVM)
                    } label: {
                        PostkeyBanner(
                            .error,
                            title: "Wallet Frozen",
                            message: "All approvals are blocked offline on this iPhone. Tap to manage or unfreeze."
                        )
                    }
                    .buttonStyle(.plain)
                }

                if container.biometricRecovery.isSigningBlockedByBiometry,
                   let mode = container.policyStore.pocketConfig?.pocketMode {
                    PostkeyBanner(
                        .warning,
                        title: container.biometricRecovery.plainBannerTitle,
                        message: container.biometricRecovery.plainRecoveryGuidance(for: mode)
                    )
                }

                // 1. Pending Approvals right at the top when any request is waiting!
                if !inboxVM.visibleApprovals.isEmpty || !inboxVM.rejectedDecodeItems.isEmpty {
                    pendingApprovalsSection
                }

                // 2. Setup Checklist until server is paired & at least 1 active AI agent connected
                if container.policyStore.pairedWorker == nil || oauthVM.activeConnectedAgents.isEmpty {
                    setupChecklistCard
                }

                // 3. Phone-Only Wallet Card (Receive QR + Copy + Address Book)
                if let pocket = container.policyStore.pocketConfig {
                    walletHeroCard(pocket: pocket)
                }

                // 4. Waiting / Sync Status when no pending approvals
                if inboxVM.visibleApprovals.isEmpty {
                    emptyInboxCard
                }

                // 5. Quick Actions (Freeze Wallet + Connect AI)
                quickActionsRow

                // 6. Collapsed muted requests if any
                if !inboxVM.mutedApprovals.isEmpty {
                    PostkeyCard {
                        DisclosureGroup(
                            "Muted Agent Requests (\(inboxVM.mutedApprovals.count))",
                            isExpanded: $inboxVM.showMutedRequests
                        ) {
                            VStack(spacing: 10) {
                                ForEach(inboxVM.mutedApprovals) { item in
                                    Button {
                                        inboxVM.selectedApproval = item
                                    } label: {
                                        approvalRowCard(item)
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(.top, 8)
                        }
                        .foregroundStyle(PostkeyTheme.textSecondary)
                    }
                }
            }
            .navigationTitle("Postkey")
            .toolbarBackground(PostkeyTheme.canvas, for: .navigationBar)
            .toolbarColorScheme(.dark, for: .navigationBar)
            .refreshable {
                await inboxVM.refreshInbox()
                await oauthVM.refreshTokens()
            }
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        Task {
                            await inboxVM.refreshInbox()
                            await oauthVM.refreshTokens()
                        }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .foregroundStyle(PostkeyTheme.textPrimary)
                    }
                }
            }
            .sheet(item: $inboxVM.selectedApproval) { model in
                ApprovalSheetView(
                    viewModel: inboxVM,
                    model: model,
                    biometricRecovery: container.biometricRecovery,
                    pocketMode: container.policyStore.pocketConfig?.pocketMode ?? .standardEOA
                )
            }
            .task {
                await oauthVM.refreshTokens()
            }
        }
    }

    // MARK: - Pending Approvals Section

    private var pendingApprovalsSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Needs Your Approval")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Spacer()
                if !inboxVM.visibleApprovals.isEmpty {
                    PostkeyStatusBadge("\(inboxVM.visibleApprovals.count) Pending", color: PostkeyTheme.amber)
                }
            }

            ForEach(inboxVM.visibleApprovals) { item in
                Button {
                    inboxVM.selectedApproval = item
                } label: {
                    approvalRowCard(item)
                }
                .buttonStyle(.plain)
            }

            ForEach(inboxVM.rejectedDecodeItems, id: \.approvalId) { blocked in
                PostkeyBanner(
                    .error,
                    title: "Blocked unsafe request (\(blocked.requestCode))",
                    message: blocked.reason
                )
            }
        }
    }

    private func approvalRowCard(_ item: ClearSigningDisplayModel) -> some View {
        PostkeyCard(
            background: PostkeyTheme.surfaceElevated,
            borderColor: item.policyDecision.isBlocked ? PostkeyTheme.coral.opacity(0.6) : PostkeyTheme.accent.opacity(0.6)
        ) {
            HStack {
                Label(item.guaranteed.intent.actionTitle, systemImage: "arrow.up.right.circle.fill")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Spacer()
                Text(item.requestCode)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(PostkeyTheme.textSecondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(PostkeyTheme.surface, in: RoundedRectangle(cornerRadius: 6))
            }

            Text("\(item.guaranteed.spendAmountDisplay) on \(item.guaranteed.chainName)")
                .font(.title3.bold())
                .foregroundStyle(PostkeyTheme.textPrimary)

            HStack {
                PostkeyAddressPill(item.guaranteed.recipientAddressChecksummed)
                Spacer()
                if item.policyDecision.isBlocked {
                    PostkeyStatusBadge("Blocked", color: PostkeyTheme.coral)
                } else if !item.estimated.warnings.isEmpty {
                    PostkeyStatusBadge("\(item.estimated.warnings.count) check\(item.estimated.warnings.count == 1 ? "" : "s")", color: PostkeyTheme.amber)
                } else {
                    HStack(spacing: 4) {
                        Text("Review")
                            .font(.caption.weight(.semibold))
                        Image(systemName: "chevron.right")
                            .font(.caption2)
                    }
                    .foregroundStyle(PostkeyTheme.cyan)
                }
            }
        }
    }

    // MARK: - Setup Checklist Card

    private var setupChecklistCard: some View {
        let isPaired = container.policyStore.pairedWorker != nil
        let activeCount = oauthVM.activeConnectedAgents.count
        let hasAgent = activeCount > 0

        return PostkeyCard {
            HStack {
                Text("Get Started")
                    .font(.headline)
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Spacer()
                let doneCount = 1 + (isPaired ? 1 : 0) + (hasAgent ? 1 : 0)
                PostkeyStatusBadge("\(doneCount)/3 Done", color: PostkeyTheme.cyan)
            }

            checklistRow(
                step: 1,
                title: "Wallet ready",
                subtitle: "Backed up and locked with Face ID",
                isDone: true
            )

            Divider().overlay(PostkeyTheme.border)

            if isPaired {
                checklistRow(
                    step: 2,
                    title: "Server connected",
                    subtitle: container.policyStore.pairedWorker?.workerURL.host ?? "Connected",
                    isDone: true
                )
            } else {
                NavigationLink {
                    PairingScannerView(viewModel: PairingViewModel(container: container))
                } label: {
                    checklistActionRow(
                        step: 2,
                        title: "Connect your server",
                        subtitle: "Scan the pairing QR code from your terminal"
                    )
                }
                .buttonStyle(.plain)
            }

            Divider().overlay(PostkeyTheme.border)

            if hasAgent {
                checklistRow(
                    step: 3,
                    title: "AI agent connected",
                    subtitle: "\(activeCount) active agent\(activeCount == 1 ? "" : "s")",
                    isDone: true
                )
            } else {
                Button {
                    selectedTab = .connectAI
                } label: {
                    checklistActionRow(
                        step: 3,
                        title: "Connect Grok, Claude, or CLI",
                        subtitle: "Copy your MCP link and create an agent key"
                    )
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func checklistRow(step: Int, title: String, subtitle: String, isDone: Bool) -> some View {
        HStack(spacing: 12) {
            Image(systemName: isDone ? "checkmark.circle.fill" : "\(step).circle")
                .font(.title3)
                .foregroundStyle(isDone ? PostkeyTheme.emerald : PostkeyTheme.textMuted)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
            Spacer()
        }
    }

    private func checklistActionRow(step: Int, title: String, subtitle: String) -> some View {
        HStack(spacing: 12) {
            ZStack {
                Circle()
                    .fill(PostkeyTheme.accent.opacity(0.2))
                    .frame(width: 26, height: 26)
                Text("\(step)")
                    .font(.caption.bold())
                    .foregroundStyle(PostkeyTheme.cyan)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(PostkeyTheme.textPrimary)
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
            Spacer()
            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(PostkeyTheme.cyan)
        }
    }

    // MARK: - Wallet Hero Card

    private func walletHeroCard(pocket: PocketConfiguration) -> some View {
        PostkeyCard {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(pocket.pocketMode == .standardEOA ? "Standard Wallet" : "Smart Wallet")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(PostkeyTheme.cyan)
                    Text("Your Agent Wallet")
                        .font(.title3.bold())
                        .foregroundStyle(PostkeyTheme.textPrimary)
                }
                Spacer()
                statusConnectionPill
            }

            HStack(spacing: 8) {
                PostkeyAddressPill(pocket.pocketAddress)
                Button {
                    UIPasteboard.general.string = pocket.pocketAddress
                    copiedAddress = true
                    Task {
                        try? await Task.sleep(for: .seconds(2))
                        copiedAddress = false
                    }
                } label: {
                    Label(copiedAddress ? "Copied" : "Copy", systemImage: copiedAddress ? "checkmark" : "doc.on.doc")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(copiedAddress ? PostkeyTheme.emerald : PostkeyTheme.cyan)
                }
                .buttonStyle(.plain)
                Spacer()
            }

            HStack(spacing: 10) {
                NavigationLink {
                    ReceiveView(container: container)
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "qrcode")
                        Text("Receive")
                            .fontWeight(.semibold)
                    }
                    .font(.subheadline)
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity)
                    .frame(height: 44)
                    .background(PostkeyTheme.accent, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
                .buttonStyle(.plain)

                NavigationLink {
                    AddressBookView(container: container)
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "person.crop.rectangle.stack")
                        Text("Contacts")
                            .fontWeight(.semibold)
                    }
                    .font(.subheadline)
                    .foregroundStyle(PostkeyTheme.textPrimary)
                    .frame(maxWidth: .infinity)
                    .frame(height: 44)
                    .background(PostkeyTheme.surfaceElevated, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(PostkeyTheme.border, lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
            }

            if let result = inboxVM.lastResultMessage {
                PostkeyBanner(.success, title: result)
            }
            if let err = container.inboxService.lastSyncError {
                PostkeyBanner(.warning, title: "Sync issue", message: err)
            }
        }
    }

    private var emptyInboxCard: some View {
        PostkeyCard {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(PostkeyTheme.surfaceElevated)
                        .frame(width: 44, height: 44)
                    Image(systemName: "checkmark.shield.fill")
                        .font(.title3)
                        .foregroundStyle(PostkeyTheme.emerald)
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text("No pending approvals")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(PostkeyTheme.textPrimary)
                    Text("When an AI agent proposes a transfer or swap, it will appear right here for Face ID review.")
                        .font(.caption)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
                Spacer(minLength: 0)
            }
        }
    }

    private var quickActionsRow: some View {
        HStack(spacing: 12) {
            NavigationLink {
                PanicFreezeView(viewModel: freezeVM)
            } label: {
                PostkeyCard(
                    background: container.policyStore.isLocallyFrozen ? PostkeyTheme.coral.opacity(0.18) : PostkeyTheme.surface,
                    borderColor: container.policyStore.isLocallyFrozen ? PostkeyTheme.coral : PostkeyTheme.border,
                    padding: 14
                ) {
                    Image(systemName: "snowflake")
                        .font(.title3)
                        .foregroundStyle(container.policyStore.isLocallyFrozen ? PostkeyTheme.coral : PostkeyTheme.cyan)
                    Text(container.policyStore.isLocallyFrozen ? "Wallet Frozen" : "Freeze Wallet")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(PostkeyTheme.textPrimary)
                    Text("Works offline")
                        .font(.caption2)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
            }
            .buttonStyle(.plain)

            Button {
                selectedTab = .connectAI
            } label: {
                PostkeyCard(padding: 14) {
                    Image(systemName: "sparkles")
                        .font(.title3)
                        .foregroundStyle(PostkeyTheme.accent)
                    Text("Connect AI")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(PostkeyTheme.textPrimary)
                    Text(container.policyStore.pairedWorker == nil ? "Pair server first" : "MCP link & keys")
                        .font(.caption2)
                        .foregroundStyle(PostkeyTheme.textSecondary)
                }
            }
            .buttonStyle(.plain)
        }
    }

    private var statusConnectionPill: some View {
        let (label, color): (String, Color) = {
            if container.policyStore.pairedWorker == nil {
                return ("Not Paired", PostkeyTheme.amber)
            }
            switch container.inboxService.connectionState {
            case .websocketConnected: return ("Live", PostkeyTheme.emerald)
            case .polling: return ("Connected", PostkeyTheme.cyan)
            case .disconnected: return ("Offline", PostkeyTheme.amber)
            }
        }()
        return HStack(spacing: 5) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text(label)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(color)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(color.opacity(0.15), in: Capsule())
    }
}

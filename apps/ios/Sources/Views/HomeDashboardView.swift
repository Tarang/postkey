import SwiftUI
import UIKit

public struct HomeDashboardView: View {
    @Bindable public var inboxVM: ApprovalInboxViewModel
    @Bindable public var oauthVM: OAuthConsentViewModel
    @Bindable public var freezeVM: PanicFreezeViewModel
    public let container: AppContainer
    @Binding public var selectedTab: PostkeyTab
    @State private var scanning = false
    @State private var refreshing = false
    @Environment(\.scenePhase) private var phase

    private var hasRequests: Bool {
        !inboxVM.visibleApprovals.isEmpty || !inboxVM.rejectedDecodeItems.isEmpty || !oauthVM.pendingConsents.isEmpty
    }

    public var body: some View {
        NavigationStack {
            AdaptiveColumns {
                header
                notices
                if let pocket = container.policyStore.pocketConfig {
                    WalletPass(pocket: pocket, container: container)
                }
                PostkeyPrimaryButton("Scan QR code", icon: "qrcode.viewfinder") { scanning = true }
                    .accessibilityHint("Scan the code in the browser to connect an app.")
            } detail: {
                if hasRequests || oauthVM.isServerPaired { inbox }
                if !inboxVM.mutedApprovals.isEmpty {
                    DisclosureGroup("Muted requests (\(inboxVM.mutedApprovals.count))", isExpanded: $inboxVM.showMutedRequests) {
                        ForEach(inboxVM.mutedApprovals) { request($0) }
                    }
                    .font(.headline).padding(.vertical, 8)
                }
                if oauthVM.activeConnectedAgents.isEmpty && !hasRequests && oauthVM.errorMessage == nil {
                    startHere
                } else {
                    appAccess
                }
            }
            .toolbar(.hidden, for: .navigationBar)
            .refreshable { await refresh() }
            .task(id: phase) {
                if phase == .active { await oauthVM.refreshTokens() }
            }
            .navigationDestination(isPresented: $scanning) {
                PairingScannerView(viewModel: PairingViewModel(container: container))
            }
            .fullScreenCover(item: $inboxVM.selectedApproval) { model in
                ApprovalSheetView(viewModel: inboxVM, model: model, biometricRecovery: container.biometricRecovery,
                                  pocketMode: container.policyStore.pocketConfig?.pocketMode ?? .standardEOA)
            }
        }
    }

    private var header: some View {
        HStack(spacing: 9) {
            PostkeyWordmark()
            Spacer(minLength: 0)
            NavigationLink { AddressBookView(container: container) } label: {
                headerIcon("person.2")
            }.accessibilityLabel("Contacts")
            NavigationLink { PanicFreezeView(viewModel: freezeVM) } label: {
                headerIcon("snowflake")
            }.accessibilityLabel(freezeVM.isLocallyFrozen ? "Manage wallet freeze" : "Freeze wallet")
        }
        .buttonStyle(PostkeyPressStyle())
    }

    private func headerIcon(_ name: String) -> some View {
        Image(systemName: name)
            .font(.body.weight(.medium)).foregroundStyle(PostkeyTheme.textPrimary)
            .frame(width: 44, height: 44)
            .background(PostkeyTheme.surface, in: Circle())
            .overlay(Circle().strokeBorder(PostkeyTheme.border, lineWidth: 0.7))
    }

    @ViewBuilder private var notices: some View {
        if freezeVM.isLocallyFrozen {
            NavigationLink {
                PanicFreezeView(viewModel: freezeVM)
            } label: {
                PostkeyBanner(.error, title: "Wallet frozen", message: "Payments are blocked. Tap to manage the freeze.")
            }.buttonStyle(.plain)
        }
        if inboxVM.isBiometryBlocked, let mode = container.policyStore.pocketConfig?.pocketMode {
            PostkeyBanner(.warning, title: container.biometricRecovery.plainBannerTitle,
                          message: container.biometricRecovery.plainRecoveryGuidance(for: mode))
        }
        if let message = inboxVM.lastResultMessage {
            PostkeyBanner(.info, title: message)
        }
    }

    private var startHere: some View {
        PostkeyCard {
            Text("Where’s the code?").font(.title3.bold()).accessibilityAddTraits(.isHeader)
            Text("Open Postkey in Grok Bot and tap Authorize. Scan the QR code in your browser, then compare the six digits.")
                .foregroundStyle(PostkeyTheme.textSecondary).lineSpacing(2)
            Divider()
            Button { selectedTab = .connectAI } label: {
                HStack {
                    Label("Add Postkey to an app", systemImage: "plus.circle")
                    Spacer()
                    Image(systemName: "arrow.right")
                }
                .font(.subheadline.weight(.semibold))
                .frame(minHeight: 44).contentShape(Rectangle())
            }
        }
    }

    private var appAccess: some View {
        Button { selectedTab = .connectAI } label: {
            HStack(spacing: 14) {
                PostkeyIcon("square.grid.2x2.fill")
                Text("Manage apps").font(.headline).foregroundStyle(PostkeyTheme.textPrimary)
                Spacer()
                Image(systemName: "chevron.right").font(.subheadline.weight(.semibold))
                    .foregroundStyle(PostkeyTheme.textSecondary)
            }
            .padding(16)
            .background(PostkeyTheme.surface, in: RoundedRectangle(cornerRadius: 22, style: .continuous))
        }.buttonStyle(PostkeyPressStyle())
    }

    private func refresh() async {
        guard !refreshing else { return }
        refreshing = true
        defer { refreshing = false }
        await inboxVM.refreshInbox()
        await oauthVM.refreshTokens()
    }

    @ViewBuilder private var inbox: some View {
        HStack {
            Text("Requests").font(.title2.bold()).accessibilityAddTraits(.isHeader)
            Spacer()
            Button { Task { await refresh() } } label: {
                Group {
                    if refreshing { ProgressView() }
                    else { Image(systemName: "arrow.clockwise").font(.headline) }
                }.frame(width: 44, height: 44).contentShape(Rectangle())
            }
            .accessibilityLabel("Refresh requests")
            .disabled(refreshing)
        }
        if let error = container.inboxService.lastSyncError {
            PostkeyBanner(.warning, title: "Couldn’t refresh requests", message: error)
        } else if !hasRequests {
            HStack(spacing: 14) {
                PostkeyIcon("tray", color: PostkeyTheme.textSecondary)
                VStack(alignment: .leading, spacing: 5) {
                    Text("No new requests").font(.headline)
                    Text("Payments from connected apps will appear here for your review.")
                        .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                }
            }.padding(.bottom, 6)
        }
        if let consent = oauthVM.pendingConsents.first {
            Button { selectedTab = .connectAI } label: {
                PostkeyCard {
                    HStack {
                        PostkeyIcon("link")
                        Text(consent.isGrokBot ? "Grok Bot wants to connect" : "Review app access")
                            .font(.headline)
                        Spacer()
                        Image(systemName: "chevron.right").foregroundStyle(PostkeyTheme.accent)
                    }
                    Text("Check the app, return address and requested permissions.")
                        .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                }
            }.buttonStyle(PostkeyPressStyle())
        }
        ForEach(inboxVM.visibleApprovals) { request($0) }
        ForEach(inboxVM.rejectedDecodeItems, id: \.approvalId) { item in
            PostkeyBanner(.error, title: "Blocked request \(item.requestCode)", message: item.reason)
        }
    }

    private func request(_ item: ClearSigningDisplayModel) -> some View {
        Button { inboxVM.selectedApproval = item } label: {
            PostkeyCard {
                HStack {
                    Text(item.guaranteed.intent.actionTitle).font(.subheadline.weight(.medium))
                    Spacer()
                    Text(item.requestCode).font(.footnote.monospaced())
                }.foregroundStyle(PostkeyTheme.textSecondary)
                Text(item.guaranteed.spendAmountDisplay).font(.title.bold()).monospacedDigit()
                Text(item.guaranteed.chainName).font(.subheadline.weight(.medium))
                PostkeyAddressPill(item.guaranteed.recipientAddressChecksummed)
                Divider()
                HStack {
                    if item.policyDecision.isBlocked {
                        PostkeyStatusBadge("Blocked", color: PostkeyTheme.coral)
                    } else if !item.estimated.warnings.isEmpty {
                        PostkeyStatusBadge("Review warnings", color: PostkeyTheme.amber)
                    } else {
                        Text("Review details").font(.headline)
                    }
                    Spacer()
                    Image(systemName: "arrow.right")
                }.foregroundStyle(PostkeyTheme.accent)
            }
        }.buttonStyle(PostkeyPressStyle())
    }
}

private struct WalletPass: View {
    let pocket: PocketConfiguration
    let container: AppContainer
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top) {
                Text(pocket.pocketMode == .standardEOA ? "My wallet" : "Smart wallet")
                    .font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
                Spacer()
                PostkeyMark().frame(width: 30, height: 30).accessibilityHidden(true)
            }
            Spacer(minLength: 72)
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) {
                    addressButton.fixedSize()
                    Spacer(minLength: 0)
                    receiveButton.fixedSize()
                }
                VStack(alignment: .leading, spacing: 12) {
                    addressButton
                    receiveButton
                }
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, minHeight: 215, alignment: .leading)
        .foregroundStyle(.white)
        .background {
            ZStack {
                LinearGradient(colors: [PostkeyTheme.ink, PostkeyTheme.indigo, PostkeyTheme.ink],
                               startPoint: .bottomLeading, endPoint: .topTrailing)
                PostkeyWave()
                LinearGradient(stops: [
                    .init(color: PostkeyTheme.ink.opacity(0.68), location: 0),
                    .init(color: .clear, location: 0.42),
                    .init(color: .clear, location: 0.53),
                    .init(color: PostkeyTheme.ink.opacity(0.90), location: 0.88)
                ], startPoint: .top, endPoint: .bottom)
            }.accessibilityHidden(true)
        }
        .clipShape(RoundedRectangle(cornerRadius: 28, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 28, style: .continuous).strokeBorder(Color.white.opacity(0.2)))
        .background {
            RoundedRectangle(cornerRadius: 24, style: .continuous)
                .fill(PostkeyTheme.periwinkle.opacity(0.7))
                .padding(.horizontal, 14).offset(y: 7)
        }
        .shadow(color: PostkeyTheme.ink.opacity(0.15), radius: 12, y: 7)
        .padding(.bottom, 7)
        .buttonStyle(PostkeyPressStyle())
    }

    private var addressButton: some View {
        Button {
            UIPasteboard.general.string = pocket.pocketAddress
            copied = true
        } label: {
            HStack(spacing: 7) {
                Text(copied ? "Copied" : PostkeyAddressPill(pocket.pocketAddress).compactAddress)
                    .font(.subheadline.monospaced().weight(.medium))
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
                    .font(.subheadline.weight(.medium))
            }
            .frame(minHeight: 44).contentShape(Rectangle())
        }
        .accessibilityLabel(copied ? "Wallet address copied" : "Copy wallet address")
        .accessibilityValue(pocket.pocketAddress)
        .sensoryFeedback(.success, trigger: copied) { _, value in value }
        .task(id: copied) {
            guard copied else { return }
            do { try await Task.sleep(for: .seconds(2)) } catch { return }
            copied = false
        }
    }

    private var receiveButton: some View {
        NavigationLink { ReceiveView(container: container) } label: {
            Label("Receive", systemImage: "arrow.down.left")
                .font(.subheadline.weight(.semibold))
                .padding(.horizontal, 14)
                .frame(minHeight: 44)
                .foregroundStyle(PostkeyTheme.ink)
                .background(.white, in: Capsule())
        }
    }
}

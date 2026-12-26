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
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.scenePhase) private var phase

    private var hasRequests: Bool {
        !inboxVM.visibleApprovals.isEmpty || !inboxVM.rejectedDecodeItems.isEmpty || !oauthVM.pendingConsents.isEmpty
    }

    public var body: some View {
        NavigationStack {
            AdaptiveColumns {
                header
                if let pocket = container.policyStore.pocketConfig {
                    identity(pocket)
                    shortcuts
                }
                notices
                if hasRequests || oauthVM.isServerPaired { inbox }
            } detail: {
                if let pocket = container.policyStore.pocketConfig {
                    WalletAssetsView(pocket: pocket, preferences: container.policyStore.state.rpcPreferences)
                        .id(pocket.pocketAddress)
                }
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
                PairingScannerView(viewModel: PairingViewModel(container: container, consents: oauthVM))
            }
            .fullScreenCover(item: $inboxVM.selectedApproval) { model in
                ApprovalSheetView(viewModel: inboxVM, model: model, biometricRecovery: container.biometricRecovery,
                                  pocketMode: container.policyStore.pocketConfig?.pocketMode ?? .standardEOA)
            }
        }
    }

    private var header: some View {
        HStack(spacing: 6) {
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

    private func identity(_ pocket: PocketConfiguration) -> some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 3) {
                Text(pocket.pocketMode == .standardEOA ? "My wallet" : "Smart wallet")
                    .font(.largeTitle.weight(.bold)).tracking(-1.25)
                    .accessibilityAddTraits(.isHeader)
                NavigationLink { ReceiveView(container: container) } label: {
                    HStack(spacing: 4) {
                        Text(verbatim: PostkeyAddressPill(pocket.pocketAddress).compactAddress)
                            .font(.subheadline.monospaced().weight(.medium))
                            .lineLimit(1).minimumScaleFactor(0.75)
                        Image(systemName: "chevron.right").font(.caption.bold())
                    }
                    .foregroundStyle(PostkeyTheme.textSecondary)
                    .frame(minHeight: 44).contentShape(Rectangle())
                }.buttonStyle(.plain)
                    .accessibilityLabel("Show full wallet address")
                    .accessibilityValue(pocket.pocketAddress)
                    .privacySensitive()
            }
            .layoutPriority(1)
            Spacer(minLength: 0)
            if !typeSize.isAccessibilitySize {
                PostkeyHero().frame(maxWidth: 128, maxHeight: 124)
            }
        }.padding(.vertical, 3)
    }

    private var shortcuts: some View {
        let layout = typeSize >= .xxLarge
            ? AnyLayout(VStackLayout(spacing: 10)) : AnyLayout(HStackLayout(spacing: 10))
        return layout {
            Button { scanning = true } label: {
                Label("Scan QR code", systemImage: "qrcode.viewfinder")
                    .font(.headline).fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 12).padding(.vertical, 12)
                    .frame(maxWidth: .infinity, minHeight: 54)
                    .foregroundStyle(PostkeyTheme.onAccent)
                    .background(PostkeyTheme.textPrimary, in: Capsule())
            }
            .accessibilityHint("Scan the code from Grok Bot or another app.")
            NavigationLink { ReceiveView(container: container) } label: {
                Label("Receive", systemImage: "arrow.down.left")
                    .font(.headline).padding(.horizontal, 18).padding(.vertical, 12)
                    .frame(maxWidth: typeSize >= .xxLarge ? .infinity : nil, minHeight: 54)
                    .background(PostkeyTheme.surfaceElevated, in: Capsule())
            }
        }
        .buttonStyle(PostkeyPressStyle())
    }

    private var startHere: some View {
        Button { selectedTab = .connectAI } label: {
            HStack(spacing: 14) {
                PostkeyIcon("link")
                VStack(alignment: .leading, spacing: 4) {
                    Text("Connect an app").font(.headline)
                    Text("Get the link for Grok Bot or Claude.")
                        .font(.subheadline).foregroundStyle(PostkeyTheme.textSecondary)
                }
                Spacer(minLength: 0)
                Image(systemName: "arrow.up.right").font(.callout.weight(.semibold))
            }
            .contentShape(Rectangle()).padding(.vertical, 8)
        }.buttonStyle(PostkeyPressStyle())
    }

    private var appAccess: some View {
        Button { selectedTab = .connectAI } label: {
            HStack(spacing: 12) {
                PostkeyIcon("square.grid.2x2")
                Text("Manage apps").font(.headline)
                Spacer()
                Image(systemName: "chevron.right").font(.footnote.bold())
            }
            .padding(.vertical, 8).contentShape(Rectangle())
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

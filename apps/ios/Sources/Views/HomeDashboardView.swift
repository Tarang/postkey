import SwiftUI
import UIKit

public struct HomeDashboardView: View {
    @Bindable public var inboxVM: ApprovalInboxViewModel
    @Bindable public var oauthVM: OAuthConsentViewModel
    @Bindable public var freezeVM: PanicFreezeViewModel
    public let container: AppContainer
    @Binding public var selectedTab: PostkeyTab
    @Environment(\.ledgerProfile) private var profiles
    private enum WalletSheet: Int, Identifiable {
        case manage, add
        var id: Int { rawValue }
    }
    @State private var walletSheet: WalletSheet?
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
                    WalletPresentation { wide in
                        if wide {
                            WalletFace(pocket: pocket, name: activeName, change: { walletSheet = .manage })
                        } else {
                            identity(pocket)
                        }
                    }
                    shortcuts
                }
                WalletPresentation { wide in
                    if !wide || hasRequests || freezeVM.isLocallyFrozen { notices }
                    if wide, let profiles {
                        walletList(profiles)
                    } else if hasRequests || oauthVM.isServerPaired {
                        inbox
                    }
                }
            } detail: {
                WalletPresentation { wide in
                    if wide && hasRequests { inbox }
                }
                if let pocket = container.policyStore.pocketConfig {
                    WalletAssetsView(pocket: pocket, preferences: container.policyStore.state.rpcPreferences)
                        .id(pocket.pocketAddress)
                }
                WalletPresentation { wide in
                    if wide && !hasRequests && !freezeVM.isLocallyFrozen { notices }
                    if wide && !hasRequests && oauthVM.isServerPaired { inbox }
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
            .sheet(item: $walletSheet) { page in WalletSwitcherView(adding: page == .add) }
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
                Button { walletSheet = .manage } label: {
                    HStack(spacing: 6) {
                        Text(verbatim: activeName)
                            .font(.largeTitle.weight(.bold)).tracking(-1.25)
                            .multilineTextAlignment(.leading).lineLimit(2)
                            .minimumScaleFactor(0.8)
                        Image(systemName: "chevron.down.circle.fill")
                            .font(.title3).foregroundStyle(PostkeyTheme.accent)
                    }.frame(minHeight: 44)
                }.buttonStyle(.plain)
                    .accessibilityLabel("Wallets, " + activeName)
                    .accessibilityHint("Add, switch or rename wallets.")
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
            if !typeSize.isAccessibilitySize && activeName.count <= 16 {
                PostkeyHero().frame(maxWidth: 128, maxHeight: 124)
            }
        }.padding(.vertical, 3)
    }

    private var activeName: String {
        profiles?.activeName ?? (container.policyStore.pocketConfig?.pocketMode == .standardEOA ? "My wallet" : "Smart wallet")
    }

    private func walletList(_ profiles: LedgerProfile) -> some View {
        let wallets = profiles.wallets.filter { !$0.isArchived }
        return VStack(spacing: 5) {
            HStack {
                Text("Wallets").font(.title2.bold()).tracking(-0.6)
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                Button { walletSheet = .manage } label: {
                    Text("Manage").font(.subheadline.weight(.semibold)).foregroundStyle(PostkeyTheme.accent)
                        .frame(minHeight: 44)
                }.accessibilityLabel("Manage wallets")
            }
            ForEach(wallets) { wallet in
                Button {
                    if wallet.isActive { walletSheet = .manage }
                    else { profiles.openWallet(id: wallet.id) }
                } label: {
                    WalletListLabel(wallet: wallet)
                        .padding(.horizontal, 12).padding(.vertical, 6)
                        .background(wallet.isActive ? PostkeyTheme.surfaceElevated : Color.clear,
                                    in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                }.buttonStyle(PostkeyPressStyle())
                    .disabled(container.isProcessingApproval)
                    .accessibilityHint(wallet.isActive ? "Manage wallets" : "Switch to this wallet")
            }
            Button { walletSheet = .add } label: {
                HStack(spacing: 12) {
                    Image(systemName: "plus.circle.fill").font(.title3).frame(width: 46)
                    Text("Add wallet").font(.headline)
                    Spacer()
                }.foregroundStyle(PostkeyTheme.accent).frame(minHeight: 48)
                    .padding(.horizontal, 12).contentShape(Rectangle())
            }.buttonStyle(PostkeyPressStyle())
        }
    }

    private var shortcuts: some View {
        return WalletActions { stacked in
            Button { scanning = true } label: {
                Label("Scan QR code", systemImage: "qrcode.viewfinder")
                    .font(.headline).lineLimit(1).minimumScaleFactor(0.82)
                    .padding(.horizontal, 8).padding(.vertical, 12)
                    .frame(maxWidth: .infinity, minHeight: 54)
                    .foregroundStyle(PostkeyTheme.onAccent)
                    .background(PostkeyTheme.textPrimary, in: Capsule())
            }
            .accessibilityHint("Scan the code from Grok Bot or another app.")
            NavigationLink { ReceiveView(container: container) } label: {
                Label("Receive", systemImage: "arrow.down.left")
                    .font(.headline).lineLimit(1).minimumScaleFactor(0.82).padding(.horizontal, 14).padding(.vertical, 12)
                    .frame(maxWidth: stacked ? .infinity : nil, minHeight: 54)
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

/// Read the layout inside the adaptive container so the presentation can
/// change at a fold without reconstructing the tab or the balance readout.
private struct WalletPresentation<Content: View>: View {
    @Environment(\.postkeyWide) private var wide
    @ViewBuilder var content: (Bool) -> Content
    var body: some View { content(wide) }
}

private struct WalletActions<Content: View>: View {
    @Environment(\.dynamicTypeSize) private var typeSize
    @ViewBuilder var content: (Bool) -> Content
    var body: some View {
        let stacked = typeSize >= .xxLarge
        let layout = stacked ? AnyLayout(VStackLayout(spacing: 10)) : AnyLayout(HStackLayout(spacing: 10))
        layout { content(stacked) }
    }
}

/// A continuous graphic is clipped to the wallet face, away from the hinge.
private struct WalletFace: View {
    let pocket: PocketConfiguration
    let name: String
    let change: () -> Void
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.accessibilityReduceTransparency) private var opaque

    var body: some View {
        Button(action: change) {
            VStack(alignment: .leading, spacing: 4) {
                Label(pocket.ledgerChainID == nil ? "On this iPhone" : "Ledger", systemImage: pocket.ledgerChainID == nil ? "iphone" : "key")
                    .font(.subheadline.weight(.semibold)).foregroundStyle(.white.opacity(0.84))
                Spacer(minLength: 28)
                HStack(spacing: 7) {
                    Text(verbatim: name).font(.largeTitle.weight(.bold)).tracking(-0.9)
                        .multilineTextAlignment(.leading).lineLimit(2).minimumScaleFactor(0.8)
                    Image(systemName: "chevron.down").font(.footnote.weight(.bold))
                }
                Text(verbatim: PostkeyAddressPill(pocket.pocketAddress).compactAddress)
                    .font(.subheadline.monospaced().weight(.medium))
                    .foregroundStyle(.white.opacity(0.85)).privacySensitive()
            }
            .frame(maxWidth: .infinity, minHeight: 138, alignment: .leading)
            .padding(22)
            .foregroundStyle(.white)
            .background {
                ZStack(alignment: .trailing) {
                    LinearGradient(colors: [Color(red: 0.105, green: 0.092, blue: 0.093),
                                            Color(red: 0.235, green: 0.113, blue: 0.077),
                                            Color(red: 0.56, green: 0.191, blue: 0.058)],
                                   startPoint: .bottomLeading, endPoint: .topTrailing)
                    Canvas { context, size in
                        let w = size.width, h = size.height
                        for i in 0..<27 {
                            let t = CGFloat(i) / 26
                            var path = Path()
                            path.move(to: CGPoint(x: w * 0.02, y: h * (1.08 + t * 0.46)))
                            path.addCurve(to: CGPoint(x: 1.16 * w, y: h * (0.04 + t * 0.97)),
                                          control1: CGPoint(x: w * (0.45 + 0.18 * t), y: h * (1.22 - 0.68 * t)),
                                          control2: CGPoint(x: w * (0.66 - 0.15 * t), y: h * (0.1 + 1.43 * t)))
                            context.stroke(path, with: .color(PostkeyTheme.flame.opacity(0.33)), lineWidth: 0.75)
                        }
                    }.accessibilityHidden(true)
                    if !typeSize.isAccessibilitySize && !opaque && name.count <= 14 {
                        PostkeyHero()
                            .frame(maxWidth: 150, maxHeight: 164)
                            .rotationEffect(.degrees(9)).offset(x: 6, y: -12)
                    }
                    LinearGradient(stops: [
                        .init(color: .black.opacity(0.2), location: 0),
                        .init(color: .black.opacity(name.count > 12 ? 0.62 : 0.18), location: 0.55),
                        .init(color: .clear, location: 1)
                    ], startPoint: .leading, endPoint: .trailing)
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: 28, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 28, style: .continuous).strokeBorder(.white.opacity(0.13)))
        }
        .buttonStyle(PostkeyPressStyle())
        .accessibilityLabel("Wallets, " + name)
        .accessibilityHint("Switch, add or rename wallets.")
    }
}

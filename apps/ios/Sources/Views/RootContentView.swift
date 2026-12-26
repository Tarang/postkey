import SwiftUI

public enum PostkeyTab: Hashable, Sendable {
    case home
    case connectAI
    case activity
    case settings
}

public struct RootContentView: View {
    public let container: AppContainer
    @Environment(\.ledgerProfile) private var profile
    @State private var onboardingVM: OnboardingViewModel

    public init(container: AppContainer) {
        self.container = container
        _onboardingVM = State(initialValue: OnboardingViewModel(container: container))
    }

    public var body: some View {
        Group {
            if profile?.isSecondary == true && container.policyStore.pocketConfig?.isBackupVerified != true {
                NavigationStack { LedgerWalletView(container: container) }
            } else if let wallet = container.policyStore.pocketConfig,
               wallet.pocketMode != .standardEOA || wallet.isBackupVerified {
                // A restore can replace the wallet while the app is open. All
                // navigation, tokens and in-progress reviews belong to one wallet.
                WalletTabs(container: container)
                    .id(wallet.pocketAddress.lowercased())
            } else {
                OnboardingView(viewModel: onboardingVM)
            }
        }
        .tint(PostkeyTheme.accent)
    }
}

private struct WalletTabs: View {
    let container: AppContainer
    @State private var selection: PostkeyTab = .home
    @State private var inbox: ApprovalInboxViewModel
    @State private var apps: OAuthConsentViewModel
    @State private var freeze: PanicFreezeViewModel
    @State private var history: HistoryRecoveryViewModel

    init(container: AppContainer) {
        self.container = container
        _inbox = State(initialValue: ApprovalInboxViewModel(container: container))
        _apps = State(initialValue: OAuthConsentViewModel(container: container))
        _freeze = State(initialValue: PanicFreezeViewModel(container: container))
        _history = State(initialValue: HistoryRecoveryViewModel(container: container))
    }

    var body: some View {
        TabView(selection: $selection) {
            HomeDashboardView(inboxVM: inbox, oauthVM: apps, freezeVM: freeze,
                              container: container, selectedTab: $selection)
                .tabItem { Label("Wallet", systemImage: "wallet.bifold") }
                .badge(inbox.visibleApprovals.count + inbox.rejectedDecodeItems.count)
                .tag(PostkeyTab.home)

            ConnectAIView(viewModel: apps, container: container)
                .tabItem { Label("Apps", systemImage: "square.grid.2x2") }
                .badge(apps.pendingConsents.count)
                .tag(PostkeyTab.connectAI)

            HistoryRecoveryView(viewModel: history)
                .tabItem { Label("Activity", systemImage: "clock.arrow.circlepath") }
                .tag(PostkeyTab.activity)

            SettingsView(container: container, freezeVM: freeze, historyVM: history)
                .tabItem { Label("Settings", systemImage: "gearshape.fill") }
                .tag(PostkeyTab.settings)
        }
        .environment(\.postkeyTab, $selection)
        .onAppear {
            container.biometricRecovery.refreshBiometryCapability()
            container.startLiveServices()
        }
    }
}

extension EnvironmentValues {
    @Entry var postkeyTab: Binding<PostkeyTab> = .constant(.home)
}

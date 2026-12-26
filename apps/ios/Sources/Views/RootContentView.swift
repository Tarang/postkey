import SwiftUI

public enum PostkeyTab: Hashable, Sendable {
    case home
    case connectAI
    case activity
    case settings
}

public struct RootContentView: View {
    public let container: AppContainer

    @State private var selectedTab: PostkeyTab = .home
    @State private var onboardingVM: OnboardingViewModel
    @State private var inboxVM: ApprovalInboxViewModel
    @State private var oauthVM: OAuthConsentViewModel
    @State private var freezeVM: PanicFreezeViewModel
    @State private var historyVM: HistoryRecoveryViewModel

    public init(container: AppContainer) {
        self.container = container
        _onboardingVM = State(initialValue: OnboardingViewModel(container: container))
        _inboxVM = State(initialValue: ApprovalInboxViewModel(container: container))
        _oauthVM = State(initialValue: OAuthConsentViewModel(container: container))
        _freezeVM = State(initialValue: PanicFreezeViewModel(container: container))
        _historyVM = State(initialValue: HistoryRecoveryViewModel(container: container))
    }

    private var needsOnboarding: Bool {
        guard let pocket = container.policyStore.pocketConfig else { return true }
        return pocket.pocketMode == .standardEOA && !pocket.isBackupVerified
    }

    public var body: some View {
        Group {
            if needsOnboarding {
                OnboardingView(viewModel: onboardingVM)
            } else {
                TabView(selection: $selectedTab) {
                    HomeDashboardView(
                        inboxVM: inboxVM,
                        oauthVM: oauthVM,
                        freezeVM: freezeVM,
                        container: container,
                        selectedTab: $selectedTab
                    )
                    .tabItem {
                        Label("Home", systemImage: "house.fill")
                    }
                    .badge(container.inboxService.pendingApprovals.count)
                    .tag(PostkeyTab.home)

                    ConnectAIView(viewModel: oauthVM, container: container)
                        .tabItem {
                            Label("Connect AI", systemImage: "sparkles")
                        }
                        .badge(container.inboxService.pendingConsents.count)
                        .tag(PostkeyTab.connectAI)

                    HistoryRecoveryView(viewModel: historyVM)
                        .tabItem {
                            Label("Activity", systemImage: "clock.arrow.circlepath")
                        }
                        .tag(PostkeyTab.activity)

                    SettingsView(container: container, freezeVM: freezeVM)
                        .tabItem {
                            Label("Settings", systemImage: "gearshape.fill")
                        }
                        .tag(PostkeyTab.settings)
                }
                .tint(PostkeyTheme.accent)
                .onAppear {
                    container.biometricRecovery.refreshBiometryCapability()
                    container.startLiveServices()
                }
            }
        }
        .preferredColorScheme(.dark)
    }
}

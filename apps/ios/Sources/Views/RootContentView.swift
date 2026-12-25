import SwiftUI

public struct RootContentView: View {
    public let container: AppContainer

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
                TabView {
                    PendingInboxView(viewModel: inboxVM, container: container)
                        .tabItem {
                            Label("Inbox", systemImage: "tray.full")
                        }
                        .badge(container.inboxService.pendingApprovals.count)

                    ReceiveView(container: container)
                        .tabItem {
                            Label("Receive", systemImage: "qrcode")
                        }

                    OAuthConsentView(viewModel: oauthVM, container: container)
                        .tabItem {
                            Label("Agents", systemImage: "person.badge.key")
                        }
                        .badge(container.inboxService.pendingConsents.count)

                    PanicFreezeView(viewModel: freezeVM)
                        .tabItem {
                            Label("Freeze", systemImage: "snowflake")
                        }

                    HistoryRecoveryView(viewModel: historyVM)
                        .tabItem {
                            Label("History", systemImage: "clock.arrow.circlepath")
                        }

                    SettingsView(container: container)
                        .tabItem {
                            Label("Settings", systemImage: "gearshape")
                        }
                }
                .onAppear {
                    container.biometricRecovery.refreshBiometryCapability()
                    container.startLiveServices()
                }
            }
        }
    }
}

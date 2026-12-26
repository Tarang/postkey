import SwiftUI

@main
public struct PostkeyApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var profiles = LedgerProfile()

    public init() {}

    public var body: some Scene {
        WindowGroup {
            let active = profiles.container
            RootContentView(container: active)
                .id(ObjectIdentifier(active))
                .environment(\.ledgerProfile, profiles)
                .onChange(of: ObjectIdentifier(active), initial: true) {
                    configureNotifications(for: profiles.container)
                }
                .alert("Can’t switch wallets", isPresented: Binding(
                    get: { profiles.switchError != nil },
                    set: { if !$0 { profiles.switchError = nil } }
                )) {
                    Button("OK", role: .cancel) { profiles.switchError = nil }
                } message: {
                    Text(profiles.switchError ?? "")
                }
        }
    }

    private func configureNotifications(for container: AppContainer) {
        appDelegate.pushManager = container.pushManager
        appDelegate.onPushTokenUpdated = { [weak profiles, weak container] in
            Task { @MainActor in
                guard let container, profiles?.container === container,
                      let worker = container.policyStore.pairedWorker,
                      let handle = try? container.loadOrInitializeDeviceIdentity() else { return }
                await container.pushManager.uploadTokenIfNeeded(
                    workerClient: container.workerClient,
                    worker: worker,
                    deviceHandle: handle
                )
            }
        }
        container.pushManager.configureNotificationCategories()
    }
}

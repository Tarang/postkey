import SwiftUI

@main
public struct PostkeyApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var container = AppContainer()

    public init() {}

    public var body: some Scene {
        WindowGroup {
            RootContentView(container: container)
                .onAppear {
                    appDelegate.pushManager = container.pushManager
                    appDelegate.onPushTokenUpdated = { [container] in
                        Task { @MainActor in
                            if let worker = container.policyStore.pairedWorker,
                               let handle = try? container.loadOrInitializeDeviceIdentity() {
                                await container.pushManager.uploadTokenIfNeeded(
                                    workerClient: container.workerClient,
                                    worker: worker,
                                    deviceHandle: handle
                                )
                            }
                        }
                    }
                    container.pushManager.configureNotificationCategories()
                }
        }
    }
}

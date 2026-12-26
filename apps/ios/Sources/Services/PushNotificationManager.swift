import Foundation
import Observation
import UIKit
import UserNotifications

/// Manages APNs registration, visible `time-sensitive` generic alert handling, and token rotation.
///
/// HARD SECURITY INVARIANTS (DESIGN.md §2, §8.2 & Audit Checklist):
/// - ZERO Notification Service Extension (NSE).
/// - ZERO silent pushes (`content-available` is NOT relied upon).
/// - ZERO notification-level Approve/Sign actions! Tapping an alert ONLY opens the app and refreshes the pull inbox.
/// - Push notifications are an optional accelerator — Pending Inbox works 100% independently via polling + foreground WS.
@MainActor
@Observable
public final class PushNotificationManager: NSObject {
    public private(set) var authorizationStatus: UNAuthorizationStatus = .notDetermined
    public private(set) var currentApnsTokenHex: String?
    public private(set) var lastUploadedTokenHex: String?
    private var lastUploadedWorker: PairedWorkerConfig?
    public private(set) var lastRegistrationError: String?

    /// Explicit sandbox vs production APNs flag matching entitlements (`Postkey.entitlements` vs `PostkeyRelease.entitlements`).
    public var isSandboxEnvironment: Bool {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }

    /// Notification category intentionally contains ZERO Approve actions!
    public static let genericApprovalCategoryId = "POSTKEY_GENERIC_REVIEW"

    public var onNotificationTappedRefreshInbox: (() -> Void)?

    public override init() {
        super.init()
    }

    /// Configures `UNUserNotificationCenter` with strictly review-only generic alert category (ZERO Approve action!).
    public func configureNotificationCategories() {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        // Intentionally empty actions array: NO notification-level Approve or Sign button!
        let reviewCategory = UNNotificationCategory(
            identifier: Self.genericApprovalCategoryId,
            actions: [],
            intentIdentifiers: [],
            options: []
        )
        center.setNotificationCategories([reviewCategory])
    }

    public func requestPermissionAndRegister() async {
        let center = UNUserNotificationCenter.current()
        do {
            // Time-sensitive interruption delivery is granted by the `com.apple.developer.usernotifications.time-sensitive` entitlement.
            let granted = try await center.requestAuthorization(options: [.alert, .sound, .badge])
            let settings = await center.notificationSettings()
            authorizationStatus = settings.authorizationStatus
            if granted {
                UIApplication.shared.registerForRemoteNotifications()
            }
        } catch {
            lastRegistrationError = error.localizedDescription
        }
    }

    public func refreshAuthorizationStatus() async {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        authorizationStatus = settings.authorizationStatus
    }

    public func didRegisterForRemoteNotifications(deviceToken: Data) {
        let hex = deviceToken.map { String(format: "%02x", $0) }.joined()
        currentApnsTokenHex = hex
        lastRegistrationError = nil
    }

    public func didFailToRegisterForRemoteNotifications(error: Error) {
        lastRegistrationError = error.localizedDescription
    }

    /// Uploads or rotates APNs push token with Worker using `device-auth` (no spending key access).
    public func uploadTokenIfNeeded(
        workerClient: WorkerAPIClient,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async {
        guard let token = currentApnsTokenHex, token != lastUploadedTokenHex || worker != lastUploadedWorker else { return }
        do {
            try await workerClient.registerPushToken(
                apnsHexToken: token,
                sandbox: isSandboxEnvironment,
                worker: worker,
                deviceHandle: deviceHandle
            )
            lastUploadedWorker = worker
            lastUploadedTokenHex = token
            lastRegistrationError = nil
        } catch {
            lastRegistrationError = error.localizedDescription
        }
    }
}

extension PushNotificationManager: UNUserNotificationCenterDelegate {
    nonisolated public func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        await MainActor.run {
            self.onNotificationTappedRefreshInbox?()
        }
        return [.banner, .sound, .list]
    }

    nonisolated public func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        // Never approves from notification — strictly opens app and refreshes local pull inbox.
        await MainActor.run {
            self.onNotificationTappedRefreshInbox?()
        }
    }
}

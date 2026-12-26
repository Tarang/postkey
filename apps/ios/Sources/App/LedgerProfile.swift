import Foundation
import Observation
import SwiftUI

enum LedgerProfileError: LocalizedError {
    case ledgerOnly, unreadable, paymentInProgress

    var errorDescription: String? {
        switch self {
        case .ledgerOnly:
            return "Switch to your original wallet to use a Postkey backup."
        case .unreadable:
            return "Couldn’t open the Ledger wallet on this iPhone. Its setup was left untouched. Unlock your phone and try again."
        case .paymentInProgress:
            return "Finish the current payment before switching wallets."
        }
    }
}

/// Selects one of two independent wallets. Keep the original container alive so
/// any outstanding work stays attached to its original policy and credentials.
@MainActor
@Observable
final class LedgerProfile {
    private static let selectionKey = "org.postkey.activeLedgerProfile.v2"
    private let primary: AppContainer
    private var secondary: AppContainer?
    private let defaults: UserDefaults
    private let policyURL: URL
    private let makeSecondary: @MainActor (LocalPolicyStore) -> AppContainer

    private(set) var container: AppContainer
    var switchError: String?

    var isSecondary: Bool { container !== primary }
    var hasLedger: Bool {
        if let secondary { return secondary.policyStore.pocketConfig?.pocketMode == .smartAccountP256 }
        return FileManager.default.fileExists(atPath: policyURL.path)
    }

    nonisolated static func storageURL(_ filename: String) -> URL {
        URL.applicationSupportDirectory
            .appending(path: "Postkey/Ledger-v2", directoryHint: .isDirectory)
            .appendingPathComponent(filename)
    }

    init(primary: AppContainer = AppContainer(), defaults: UserDefaults = .standard,
         policyURL: URL = LedgerProfile.storageURL("local-policy-state.json"),
         makeSecondary: @escaping @MainActor (LocalPolicyStore) -> AppContainer = { policy in
             AppContainer(deviceKeyStore: KeychainDeviceKeyStore(ledgerProfile: true),
                          policyStore: policy, ledgerProfile: true)
         }) {
        self.primary = primary
        self.container = primary
        self.defaults = defaults
        self.policyURL = policyURL
        self.makeSecondary = makeSecondary
        if defaults.bool(forKey: Self.selectionKey), hasLedger { switchToLedger() }
    }

    @discardableResult
    func switchToLedger() -> Bool {
        guard !isSecondary else { return true }
        guard !container.isProcessingApproval else { return refuse(.paymentInProgress) }
        if let secondary { return activate(secondary) }

        var directory = policyURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try directory.setResourceValues(values)
        } catch {
            return refuse(.unreadable)
        }
        let policy = LocalPolicyStore(storageURL: policyURL)
        // A failed or incompatible read must never drop a user into fresh setup.
        if FileManager.default.fileExists(atPath: policyURL.path),
           policy.pocketConfig?.pocketMode != .smartAccountP256 {
            return refuse(.unreadable)
        }
        let ledger = makeSecondary(policy)
        secondary = ledger
        return activate(ledger)
    }

    @discardableResult
    func switchToPrimary() -> Bool {
        guard isSecondary else { return true }
        guard !container.isProcessingApproval else { return refuse(.paymentInProgress) }
        return activate(primary)
    }

    private func activate(_ target: AppContainer) -> Bool {
        container.stopLiveServices()
        container = target
        switchError = nil
        defaults.set(isSecondary, forKey: Self.selectionKey)
        return true
    }

    private func refuse(_ error: LedgerProfileError) -> Bool {
        switchError = error.localizedDescription
        return false
    }
}

extension EnvironmentValues {
    @Entry var ledgerProfile: LedgerProfile? = nil
}

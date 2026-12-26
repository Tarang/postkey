import Foundation
import Observation

public enum OnboardingStep: Equatable, Sendable {
    case welcome
    case setupStandardPassword
    case saveAndVerifyBackup
}

/// Local input checks for setup. Only the core can authenticate a backup.
enum BackupInput {
    static let recoveryWordsHint = "This looks like a wallet recovery phrase. Postkey creates a separate wallet. Choose a new password instead."

    static func looksLikeRecoveryWords(_ value: String) -> Bool {
        let words = value.split(maxSplits: 24) { $0.isWhitespace || $0 == "," || $0 == "、" }
        return [12, 15, 18, 21, 24].contains(words.count)
            && words.allSatisfy { $0.allSatisfy(\.isLetter) }
    }

    /// Only for new passwords. An older backup must open with its original password.
    static func newPasswordIssue(_ value: String) -> String? {
        if looksLikeRecoveryWords(value) { return recoveryWordsHint }
        guard value.count >= 12, value.contains(where: { !$0.isWhitespace }) else {
            return "Choose a backup password with at least 12 characters."
        }
        return nil
    }

    static func kitIssue(_ text: String) -> String? {
        guard text.utf8.count <= SafeBackupFileReader.maxBackupBytes else {
            return "This backup is too large. Choose the file you saved in Postkey."
        }
        guard let json = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
              json["format"] as? String == "postkey-recovery/v1",
              json["kdf"] as? String == "argon2id",
              let ciphertext = (json["ciphertext_b64u"] ?? json["ciphertext"]) as? String,
              !ciphertext.isEmpty else {
            return "Choose a Postkey backup file or its encrypted text. Postkey can’t import recovery words from another wallet."
        }
        return nil
    }
}

@MainActor
@Observable
public final class OnboardingViewModel {
    public var step: OnboardingStep = .welcome
    public var recoveryPassphrase: String = ""
    public var confirmPassphrase: String = ""
    public var generatedRecoveryKitJson: String?
    public var verificationPrompt: String?
    public var verificationReentryPassphrase: String = ""
    public var hasSavedBackupFile: Bool = false

    // Offline restore flow
    public var restoreKitJson: String = ""
    public var restoreFileName: String?
    public var restorePassphrase: String = ""

    public var statusMessage: String?
    public var errorMessage: String?
    public var isBusy: Bool = false

    private let container: AppContainer

    public init(container: AppContainer) {
        self.container = container
        if isStandardPocketPendingVerification {
            self.step = .saveAndVerifyBackup
        }
    }

    public var isStandardPocketPendingVerification: Bool {
        guard let config = container.policyStore.pocketConfig else { return false }
        return config.pocketMode == .standardEOA && !config.isBackupVerified
    }

    public var pendingWalletAddress: String? {
        container.policyStore.pocketConfig?.pocketAddress
    }

    public func proceedFromWelcome() {
        errorMessage = nil
        statusMessage = nil
        step = .setupStandardPassword
    }

    public func goBack() {
        errorMessage = nil
        statusMessage = nil
        switch step {
        case .welcome:
            break
        case .setupStandardPassword:
            recoveryPassphrase = ""
            confirmPassphrase = ""
            step = .welcome
        case .saveAndVerifyBackup:
            resetUnverifiedWalletAndGoBack()
        }
    }

    /// Safely clears an unfinished, unverified wallet (Receive QR was never unlocked)
    /// so the user is never trapped on the backup step if they want to change wallet type or password.
    public func resetUnverifiedWalletAndGoBack() {
        errorMessage = nil
        statusMessage = nil
        let pendingID = container.policyStore.pocketConfig?.standardVaultID
        do {
            try container.policyStore.clearUnverifiedStandardPocket()
        } catch {
            errorMessage = "Couldn’t remove the unfinished wallet. Your setup is unchanged."
            return
        }
        if let pendingID {
            container.spendingStore.selectStandardVault(nil)
            container.spendingStore.removeStandardVault(pendingID)
        }
        generatedRecoveryKitJson = nil
        verificationPrompt = nil
        verificationReentryPassphrase = ""
        hasSavedBackupFile = false
        step = .welcome
    }

    /// Runs 64 MiB Argon2id keygen + Recovery Kit sealing off `@MainActor` so the UI stays responsive.
    public func createStandardPocket() async {
        guard !isBusy, container.policyStore.pocketConfig == nil else { return }
        errorMessage = nil
        statusMessage = nil
        let passphrase = recoveryPassphrase
        let confirm = confirmPassphrase
        if let issue = BackupInput.newPasswordIssue(passphrase) {
            if BackupInput.looksLikeRecoveryWords(passphrase) {
                recoveryPassphrase = ""
                confirmPassphrase = ""
            }
            errorMessage = issue
            return
        }
        guard passphrase == confirm else {
            errorMessage = "Passwords don't match. Please re-enter to confirm."
            return
        }

        isBusy = true
        defer { isBusy = false }

        do {
            let service = container.recoveryService
            let (config, generated) = try await Task.detached(priority: .userInitiated) {
                try service.createStandardPocketAndRecoveryKit(passphrase: passphrase)
            }.value
            try container.commitStandardWallet(config, replacing: nil)
            container.biometricRecovery.recordCurrentBiometryDomainState()
            generatedRecoveryKitJson = generated.recoveryKitJson
            verificationPrompt = generated.verificationPrompt
            hasSavedBackupFile = false
            // Clear password fields from UI memory immediately after sealing
            recoveryPassphrase = ""
            confirmPassphrase = ""
            container.authLog.append(
                eventType: "STANDARD_POCKET_CREATED",
                summary: "Created Standard Wallet \(config.pocketAddress) — backup check pending"
            )
            step = .saveAndVerifyBackup
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Re-exports an encrypted backup kit off `@MainActor` if the app was force-quit during Step 3.
    public func regenerateUnverifiedBackupWithFaceID(passphrase: String) async {
        guard !isBusy else { return }
        errorMessage = nil
        if let issue = BackupInput.newPasswordIssue(passphrase) {
            errorMessage = issue
            return
        }
        isBusy = true
        defer { isBusy = false }
        do {
            let service = container.recoveryService
            generatedRecoveryKitJson = try await Task.detached(priority: .userInitiated) {
                try service.exportRecoveryKitWithBiometrics(passphrase: passphrase)
            }.value
            hasSavedBackupFile = false
            statusMessage = "Backup file ready to save."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Mandatory backup save + decryption verification gate BEFORE Receive/Deposit QR is ever unlocked!
    /// Requires `hasSavedBackupFile` (or an explicitly imported saved file) so the user cannot skip saving `.postkey`.
    public func verifyBackupBeforeFunding(overrideKitJson: String? = nil) async {
        guard !isBusy else { return }
        errorMessage = nil
        guard hasSavedBackupFile || overrideKitJson != nil else {
            errorMessage = "Save your backup before confirming your password."
            return
        }
        guard let config = container.policyStore.pocketConfig,
              let kitJson = overrideKitJson ?? generatedRecoveryKitJson else {
            errorMessage = "Save or re-export your backup file first, then confirm your password."
            return
        }
        if let issue = BackupInput.kitIssue(kitJson) {
            errorMessage = issue
            return
        }
        let enteredPassphrase = verificationReentryPassphrase
        guard !enteredPassphrase.isEmpty else {
            errorMessage = "Enter your backup password to confirm you can unlock your backup."
            return
        }

        isBusy = true
        defer { isBusy = false }

        do {
            let service = container.recoveryService
            let expectedAddr = config.pocketAddress
            let ok = try await Task.detached(priority: .userInitiated) {
                try service.verifyRecoveryKitBeforeFunding(
                    kitJson: kitJson,
                    reenteredPassphrase: enteredPassphrase,
                    expectedPocketAddress: expectedAddr
                )
            }.value
            verificationReentryPassphrase = ""
            if ok {
                try container.policyStore.markStandardBackupVerified(expectedAddr)
                // Purge plaintext backup kit from view-model memory once verified!
                generatedRecoveryKitJson = nil
                verificationPrompt = nil
                container.authLog.append(
                    eventType: "BACKUP_VERIFIED",
                    summary: "Verified offline wallet backup for \(config.pocketAddress)"
                )
                statusMessage = "Backup verified! Your wallet is ready."
            } else {
                errorMessage = "That password didn't unlock your backup file. Please try again."
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func loadBackupFileForRestore(url: URL) {
        errorMessage = nil
        restoreKitJson = ""
        restorePassphrase = ""
        restoreFileName = nil
        do {
            let text = try SafeBackupFileReader.readUtf8File(url: url)
            if let issue = BackupInput.kitIssue(text) {
                errorMessage = issue
                return
            }
            restoreKitJson = text
            restoreFileName = url.lastPathComponent
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Runs 64 MiB Argon2id offline restore off `@MainActor` so the UI never freezes.
    public func restoreOfflineFromKit() async {
        guard !isBusy else { return }
        let previous = container.policyStore.pocketConfig
        errorMessage = nil
        statusMessage = nil
        let kit = restoreKitJson
        let passphrase = restorePassphrase
        if let issue = BackupInput.kitIssue(kit) {
            errorMessage = issue
            restoreKitJson = ""
            restorePassphrase = ""
            restoreFileName = nil
            return
        }
        guard !passphrase.isEmpty else {
            errorMessage = "Enter your backup password."
            return
        }
        isBusy = true
        defer { isBusy = false }

        do {
            let service = container.recoveryService
            let config = try await Task.detached(priority: .userInitiated) {
                try service.restoreOfflineFromRecoveryKit(kitJson: kit, passphrase: passphrase)
            }.value
            try container.commitStandardWallet(config, replacing: previous)
            container.biometricRecovery.markRecoveredWithFreshHardwareKey()
            restorePassphrase = ""
            restoreKitJson = ""
            restoreFileName = nil
            container.authLog.append(
                eventType: "OFFLINE_RECOVERY_RESTORED",
                summary: "Restored wallet \(config.pocketAddress) offline and updated biometric protection"
            )
            statusMessage = "Wallet restored and locked with \(container.biometricRecovery.biometryDisplayName)."
        } catch let error as WalletCommitError {
            errorMessage = error.localizedDescription
        } catch {
            errorMessage = "Couldn't unlock that backup file. Double-check your backup password and try again."
        }
    }
}

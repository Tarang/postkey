import Foundation
import Observation

public enum OnboardingStep: Equatable, Sendable {
    case welcome
    case setupStandardPassword
    case setupSmartWallet
    case saveAndVerifyBackup
}

@MainActor
@Observable
public final class OnboardingViewModel {
    public var step: OnboardingStep = .welcome
    public var selectedMode: PocketMode = .standardEOA
    public var recoveryPassphrase: String = ""
    public var confirmPassphrase: String = ""
    public var generatedRecoveryKitJson: String?
    public var verificationPrompt: String?
    public var verificationReentryPassphrase: String = ""
    public var hasSavedBackupFile: Bool = false

    // Smart Wallet (Secure Enclave + Ledger backup) configuration — explicitly entered (never silent placeholder!)
    public var ledgerBackupOwnerAddress: String = ""
    public var smartAccountFactoryAddress: String = ""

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

    public var passwordStrengthLabel: String {
        let len = recoveryPassphrase.count
        if len == 0 { return "At least 12 characters" }
        if len < 12 { return "\(12 - len) more character\(12 - len == 1 ? "" : "s") needed" }
        let hasUpper = recoveryPassphrase.contains { $0.isUppercase }
        let hasDigitOrSymbol = recoveryPassphrase.contains { $0.isNumber || !$0.isLetter }
        if len >= 16 && hasUpper && hasDigitOrSymbol { return "Strong password" }
        return "Good password"
    }

    public var passwordStrengthProgress: Double {
        min(Double(recoveryPassphrase.count) / 16.0, 1.0)
    }

    public func proceedFromWelcome() {
        errorMessage = nil
        statusMessage = nil
        step = selectedMode == .standardEOA ? .setupStandardPassword : .setupSmartWallet
    }

    public func goBack() {
        errorMessage = nil
        statusMessage = nil
        switch step {
        case .welcome:
            break
        case .setupStandardPassword, .setupSmartWallet:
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
        container.policyStore.clearUnverifiedPocket()
        generatedRecoveryKitJson = nil
        verificationPrompt = nil
        verificationReentryPassphrase = ""
        hasSavedBackupFile = false
        step = .welcome
    }

    /// Runs 64 MiB Argon2id keygen + Recovery Kit sealing off `@MainActor` so the UI stays responsive.
    public func createStandardPocket() async {
        errorMessage = nil
        statusMessage = nil
        let passphrase = recoveryPassphrase
        let confirm = confirmPassphrase
        guard passphrase.count >= 12 else {
            errorMessage = "Please choose a backup password of at least 12 characters."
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
            container.policyStore.savePocketConfiguration(config)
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
        errorMessage = nil
        guard passphrase.count >= 12 else {
            errorMessage = "Enter a backup password of at least 12 characters."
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
        errorMessage = nil
        guard hasSavedBackupFile || overrideKitJson != nil else {
            errorMessage = "Please save your backup file first (Step 1) before confirming your password."
            return
        }
        guard let config = container.policyStore.pocketConfig,
              let kitJson = overrideKitJson ?? generatedRecoveryKitJson else {
            errorMessage = "Save or re-export your backup file first, then confirm your password."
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
                container.policyStore.markBackupVerified()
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

    /// Creates Smart Wallet (hardware Secure Enclave key + Ledger offline backup owner).
    public func createSmartPocket() {
        errorMessage = nil
        statusMessage = nil
        guard let checksumBackup = AddressFormatting.toChecksumAddress(ledgerBackupOwnerAddress),
              AddressFormatting.hasValidChecksum(ledgerBackupOwnerAddress) else {
            errorMessage = "Enter a valid 0x Ethereum address for your Ledger backup wallet."
            return
        }
        guard let checksumFactory = AddressFormatting.toChecksumAddress(smartAccountFactoryAddress),
              AddressFormatting.hasValidChecksum(smartAccountFactoryAddress) else {
            errorMessage = "Enter a valid 0x Account Factory contract address."
            return
        }

        isBusy = true
        defer { isBusy = false }

        do {
            let pubKeyRaw64 = try container.spendingStore.createSmartPocketP256Key()
            let pubKeyHex = WireEncoding.dataToHex(pubKeyRaw64)
            let saltHex = "0x" + String(repeating: "0", count: 64)
            let counterfactualAddress = try container.coreBridge.computeSmartAccountAddress(
                p256PubKeyRaw64Hex: pubKeyHex,
                backupOwnerAddress: checksumBackup,
                factoryAddress: checksumFactory,
                saltHex: saltHex,
                recoveryDelay: 0,
                initCodeHashHex: nil
            )

            let config = PocketConfiguration(
                pocketMode: .smartAccountP256,
                pocketAddress: counterfactualAddress,
                smartAccountP256PubKeyHex: pubKeyHex,
                ledgerBackupOwnerAddress: checksumBackup,
                smartAccountFactoryAddress: checksumFactory,
                smartAccountSaltHex: saltHex,
                isBackupVerified: true, // Ledger offline hardware owner explicitly configured!
                createdAt: Date()
            )
            container.policyStore.savePocketConfiguration(config)
            container.biometricRecovery.recordCurrentBiometryDomainState()

            try? container.policyStore.addAddressBookEntry(
                AddressBookEntry(
                    label: "Ledger Vault",
                    address: checksumBackup,
                    isExternalVault: true,
                    notes: "Smart Wallet Backup Owner"
                )
            )
            container.authLog.append(
                eventType: "SMART_POCKET_CREATED",
                summary: "Created Smart Wallet \(counterfactualAddress) with Ledger backup \(checksumBackup)"
            )
            statusMessage = "Smart Wallet is ready."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func loadBackupFileForRestore(url: URL) {
        errorMessage = nil
        do {
            restoreKitJson = try SafeBackupFileReader.readUtf8File(url: url)
            restoreFileName = url.lastPathComponent
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Runs 64 MiB Argon2id offline restore off `@MainActor` so the UI never freezes.
    public func restoreOfflineFromKit() async {
        errorMessage = nil
        statusMessage = nil
        let kit = restoreKitJson
        let passphrase = restorePassphrase
        guard !kit.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            errorMessage = "Choose your Postkey backup file (or paste backup text under Advanced) first."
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
            container.policyStore.savePocketConfiguration(config)
            container.biometricRecovery.markRecoveredWithFreshHardwareKey()
            restorePassphrase = ""
            restoreKitJson = ""
            restoreFileName = nil
            container.authLog.append(
                eventType: "OFFLINE_RECOVERY_RESTORED",
                summary: "Restored wallet \(config.pocketAddress) offline and updated biometric protection"
            )
            statusMessage = "Wallet restored and locked with \(container.biometricRecovery.biometryDisplayName)."
        } catch {
            errorMessage = "Couldn't unlock that backup file. Double-check your backup password and try again."
        }
    }
}

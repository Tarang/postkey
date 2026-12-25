import Foundation
import Observation

@MainActor
@Observable
public final class OnboardingViewModel {
    public var selectedMode: PocketMode = .standardEOA
    public var recoveryPassphrase: String = ""
    public var confirmPassphrase: String = ""
    public var generatedRecoveryKitJson: String?
    public var verificationPrompt: String?
    public var verificationReentryPassphrase: String = ""

    // Smart Pocket (Option A) configuration — explicitly entered (never silent placeholder fallback!)
    public var ledgerBackupOwnerAddress: String = ""
    public var smartAccountFactoryAddress: String = ""

    // Offline restore flow
    public var restoreKitJson: String = ""
    public var restorePassphrase: String = ""

    public var statusMessage: String?
    public var errorMessage: String?
    public var isBusy: Bool = false

    private let container: AppContainer

    public init(container: AppContainer) {
        self.container = container
    }

    public var isStandardPocketPendingVerification: Bool {
        guard let config = container.policyStore.pocketConfig else { return false }
        return config.pocketMode == .standardEOA && !config.isBackupVerified
    }

    public func createStandardPocket() {
        errorMessage = nil
        statusMessage = nil
        guard recoveryPassphrase.count >= 12 else {
            errorMessage = "Use a strong passphrase of at least 12 characters for Argon2id offline backup."
            return
        }
        guard recoveryPassphrase == confirmPassphrase else {
            errorMessage = "Passphrases do not match."
            return
        }

        isBusy = true
        defer { isBusy = false }

        do {
            let (config, generated) = try container.recoveryService.createStandardPocketAndRecoveryKit(passphrase: recoveryPassphrase)
            container.policyStore.savePocketConfiguration(config)
            container.biometricRecovery.recordCurrentBiometryDomainState()
            generatedRecoveryKitJson = generated.recoveryKitJson
            verificationPrompt = generated.verificationPrompt
            // Clear passphrase fields from UI memory after sealing
            recoveryPassphrase = ""
            confirmPassphrase = ""
            container.authLog.append(
                eventType: "STANDARD_POCKET_CREATED",
                summary: "Created Standard Pocket (EOA) \(config.pocketAddress) — backup verification pending"
            )
            statusMessage = "Standard Pocket created. Complete the mandatory Recovery Kit restore check below BEFORE funding!"
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Mandatory backup verification gate BEFORE Receive/Deposit QR is ever unlocked!
    public func verifyBackupBeforeFunding() {
        errorMessage = nil
        guard let config = container.policyStore.pocketConfig,
              let kitJson = generatedRecoveryKitJson else {
            errorMessage = "No Recovery Kit to verify."
            return
        }

        do {
            let ok = try container.recoveryService.verifyRecoveryKitBeforeFunding(
                kitJson: kitJson,
                reenteredPassphrase: verificationReentryPassphrase,
                expectedPocketAddress: config.pocketAddress
            )
            verificationReentryPassphrase = ""
            if ok {
                container.policyStore.markBackupVerified()
                // Purge plaintext Recovery Kit JSON from view-model memory once backup is verified!
                generatedRecoveryKitJson = nil
                verificationPrompt = nil
                container.authLog.append(
                    eventType: "BACKUP_VERIFIED",
                    summary: "Verified offline Argon2id Recovery Kit decryption for \(config.pocketAddress)"
                )
                statusMessage = "Backup verified! Receive/Deposit address is now unlocked."
            } else {
                errorMessage = "Verification failed — wrong passphrase or corrupted kit. Funding remains locked."
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Creates Smart Pocket (Option A): non-extractable Secure Enclave P-256 key + Ledger Stax backup owner!
    public func createSmartPocket() {
        errorMessage = nil
        statusMessage = nil
        guard let checksumBackup = AddressFormatting.toChecksumAddress(ledgerBackupOwnerAddress),
              AddressFormatting.hasValidChecksum(ledgerBackupOwnerAddress) else {
            errorMessage = "Enter a valid EVM address for your offline Ledger Stax backup recovery owner."
            return
        }
        guard let checksumFactory = AddressFormatting.toChecksumAddress(smartAccountFactoryAddress),
              AddressFormatting.hasValidChecksum(smartAccountFactoryAddress) else {
            errorMessage = "Enter a valid PostkeyAccountFactory EVM contract address."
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
                isBackupVerified: true, // Ledger Stax offline hardware owner explicitly configured!
                createdAt: Date()
            )
            container.policyStore.savePocketConfiguration(config)
            container.biometricRecovery.recordCurrentBiometryDomainState()

            // Register Ledger Stax automatically in local Address Book as External Vault for self-transfer badging
            try? container.policyStore.addAddressBookEntry(
                AddressBookEntry(
                    label: "Ledger Stax (External Vault)",
                    address: checksumBackup,
                    isExternalVault: true,
                    notes: "Smart Pocket Backup Recovery Owner"
                )
            )
            container.authLog.append(
                eventType: "SMART_POCKET_CREATED",
                summary: "Created Smart Pocket (SE P-256) \(counterfactualAddress) with Ledger Stax owner \(checksumBackup)"
            )
            statusMessage = "Smart Pocket initialized with Secure Enclave P-256 key and Ledger Stax backup owner."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    public func restoreOfflineFromKit() {
        errorMessage = nil
        statusMessage = nil
        isBusy = true
        defer { isBusy = false }

        do {
            let config = try container.recoveryService.restoreOfflineFromRecoveryKit(
                kitJson: restoreKitJson,
                passphrase: restorePassphrase
            )
            container.policyStore.savePocketConfiguration(config)
            container.biometricRecovery.markRecoveredWithFreshHardwareKey()
            restorePassphrase = ""
            restoreKitJson = ""
            container.authLog.append(
                eventType: "OFFLINE_RECOVERY_RESTORED",
                summary: "Restored Standard Pocket \(config.pocketAddress) offline and re-bound Secure Enclave biometryCurrentSet key"
            )
            statusMessage = "Pocket \(config.pocketAddress) restored offline with fresh Face ID binding."
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

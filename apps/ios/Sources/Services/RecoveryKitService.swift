import Foundation
import Security

/// Orchestrates Standard Pocket (Option B) Argon2id Recovery Kit creation,
/// mandatory pre-funding verification quiz, and 100% offline restore.
///
/// SECURITY GUARANTEES:
/// - `device-kem` and `device-auth` are NEVER included in any Recovery Kit export!
/// - Standard Pocket funds/Receive QR remain gated until `verifyRecoveryKitBeforeFunding` succeeds.
/// - Re-wraps restored spending handle into fresh `biometryCurrentSet` Secure Enclave ECIES key.
public final class RecoveryKitService: Sendable {
    private let coreBridge: PostkeyCoreBridging
    private let spendingStore: SpendingKeyStoreProtocol

    public init(coreBridge: PostkeyCoreBridging, spendingStore: SpendingKeyStoreProtocol) {
        self.coreBridge = coreBridge
        self.spendingStore = spendingStore
    }

    /// Generates a new Standard Pocket EOA inside `PostkeyCore`, seals it under a fresh
    /// Secure Enclave ECIES-wrapped 32-byte KEK (zeroizing KEK immediately via `memset_s`),
    /// and returns the Argon2id Recovery Kit JSON for offline storage & mandatory verification.
    public func createStandardPocketAndRecoveryKit(passphrase: String) throws -> (PocketConfiguration, GeneratedPocketResult) {
        let generated = try coreBridge.generateEoaPocketWithRecoveryKit(passphrase: passphrase)

        // Generate fresh SE ECIES wrapping keypair (`biometryCurrentSet`)
        try spendingStore.createStandardPocketWrappingKey()

        // Generate 32-byte ephemeral KEK, seal Rust vault, wrap KEK with SE ECIES, wipe KEK immediately!
        var rawKek = Data(count: 32)
        let rc = rawKek.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        guard rc == errSecSuccess else {
            throw SecurityError.keychainOperationFailed(rc)
        }
        defer { SecureMemory.zeroize(&rawKek) }

        let sealedVaultBlob = try coreBridge.sealSpendingKey(generated.handle, wrappingKey32: rawKek)
        let wrappedKek = try spendingStore.wrapVaultKeyWithSecureEnclave(rawKek)
        try spendingStore.storeSealedStandardVaultBlob(sealedVaultBlob, wrappedKek: wrappedKek)

        let config = PocketConfiguration(
            pocketMode: .standardEOA,
            pocketAddress: generated.handle.address,
            smartAccountP256PubKeyHex: nil,
            ledgerBackupOwnerAddress: nil,
            smartAccountFactoryAddress: nil,
            smartAccountSaltHex: nil,
            isBackupVerified: false, // Explicitly FALSE until mandatory restore test passes!
            createdAt: Date()
        )
        return (config, generated)
    }

    /// Mandatory pre-funding restore verification test (DESIGN.md §3.1).
    /// Independently decrypts the Argon2id Recovery Kit JSON with the user's re-entered passphrase
    /// and confirms the derived EOA address matches byte-for-byte.
    public func verifyRecoveryKitBeforeFunding(
        kitJson: String,
        reenteredPassphrase: String,
        expectedPocketAddress: String
    ) throws -> Bool {
        try coreBridge.verifyRecoveryKitRestore(
            kitJson: kitJson,
            passphrase: reenteredPassphrase,
            expectedAddress: expectedPocketAddress
        )
    }

    /// 100% offline Recovery Kit restore (also used to recover after `biometryCurrentSet` invalidation!).
    /// Works even if both the previous phone AND Cloudflare Worker are permanently gone.
    public func restoreOfflineFromRecoveryKit(
        kitJson: String,
        passphrase: String
    ) throws -> PocketConfiguration {
        let handle = try coreBridge.restoreEoaPocketFromRecoveryKit(kitJson: kitJson, passphrase: passphrase)

        // Bind restored pocket to a fresh Secure Enclave `biometryCurrentSet` keypair
        try spendingStore.createStandardPocketWrappingKey()
        var rawKek = Data(count: 32)
        let rc = rawKek.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        guard rc == errSecSuccess else {
            throw SecurityError.keychainOperationFailed(rc)
        }
        defer { SecureMemory.zeroize(&rawKek) }

        let sealedBlob = try coreBridge.sealSpendingKey(handle, wrappingKey32: rawKek)
        let wrappedKek = try spendingStore.wrapVaultKeyWithSecureEnclave(rawKek)
        try spendingStore.storeSealedStandardVaultBlob(sealedBlob, wrappedKek: wrappedKek)

        return PocketConfiguration(
            pocketMode: .standardEOA,
            pocketAddress: handle.address,
            smartAccountP256PubKeyHex: nil,
            ledgerBackupOwnerAddress: nil,
            smartAccountFactoryAddress: nil,
            smartAccountSaltHex: nil,
            isBackupVerified: true,
            createdAt: Date()
        )
    }

    /// Re-exports an Argon2id Recovery Kit from an existing Standard Pocket after fresh Face ID unlock.
    /// NEVER exports `device-kem` or `device-auth` keys.
    public func exportRecoveryKitWithBiometrics(passphrase: String) throws -> String {
        guard passphrase.count >= 12 else {
            throw CoreBridgeError.invalidRecoveryPassphrase
        }
        let (sealedBlob, wrappedKek) = try spendingStore.loadSealedStandardVault()
        var rawKek = try spendingStore.unwrapVaultKeyWithFreshBiometry(
            wrappedKek,
            localizedReason: "Authenticate to export your Argon2id Recovery Kit"
        )
        defer { SecureMemory.zeroize(&rawKek) }

        let handle = try coreBridge.unsealSpendingKey(sealedBlob: sealedBlob, wrappingKey32: rawKek)
        return try coreBridge.exportRecoveryKit(handle: handle, passphrase: passphrase)
    }
}

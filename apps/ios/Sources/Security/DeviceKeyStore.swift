import Foundation
import Security

// MARK: - Device Transport (device-kem) & Auth (device-auth) Key Store

public struct SealedDeviceIdentityRecord: Codable, Sendable, Equatable {
    public let deviceId: String
    public let kemKeyVersion: UInt32
    public let sealedIdentityBlob: Data
    public let createdAt: Date
    public let lastKemRotatedAt: Date?
}

public protocol DeviceKeyStoreProtocol: Sendable {
    var kemStorageAttributes: KeychainStorageAttributes { get }
    var authStorageAttributes: KeychainStorageAttributes { get }

    /// Loads or generates the 32-byte device-local wrapping key stored under
    /// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (NEVER backed up, NO biometry gate).
    func loadOrCreateDeviceWrappingKey32() throws -> Data

    /// Saves the sealed `DeviceIdentityHandle` blob (never included in Recovery Kit backups!).
    func saveSealedDeviceIdentity(_ record: SealedDeviceIdentityRecord) throws

    /// Loads the sealed `DeviceIdentityHandle` blob so inbox polling, Reject, Agent Mute,
    /// and Panic Freeze work cleanly without unlocking spending keys.
    func loadSealedDeviceIdentity() throws -> SealedDeviceIdentityRecord

    /// Permanently deletes per-device credentials (used on revoke/replace so a lost phone's identity is never reused).
    func wipeDeviceIdentity() throws
}

/// Production iOS Keychain store for non-spending device credentials (`device-kem` + `device-auth`).
///
/// Key Separation Guarantees (DESIGN.md §3.1):
/// - Accessibility: `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
/// - `kSecAttrSynchronizable = false` (NEVER synced to iCloud Keychain)
/// - `allowedInRecoveryBackup = false` (NEVER exported into Argon2id Recovery Kit)
/// - NO biometric gate (allows inbox polling, envelope decrypt, Reject, Agent Mute, and Panic Freeze
///   even if Face ID is locked or unavailable, with ZERO access to spending keys!)
public final class KeychainDeviceKeyStore: DeviceKeyStoreProtocol, Sendable {
    let service: String
    private static let wrappingKeyAccount = "org.postkey.device.wrapping-key.v1"
    private static let sealedRecordAccount = "org.postkey.device.sealed-identity.v1"

    public let kemStorageAttributes: KeychainStorageAttributes = .policy(for: .deviceKem)
    public let authStorageAttributes: KeychainStorageAttributes = .policy(for: .deviceAuth)

    public init(ledgerProfile: Bool = false, standardProfileID: UUID? = nil) {
        service = "org.postkey.wallet.device-identity" + LedgerProfile.keySuffix(ledgerProfile, standardProfileID)
    }

    public func loadOrCreateDeviceWrappingKey32() throws -> Data {
        do {
            let existing = try readData(account: Self.wrappingKeyAccount)
            guard existing.count == 32 else { throw SecurityError.keychainOperationFailed(errSecDecode) }
            return existing
        } catch SecurityError.deviceIdentityNotInitialized {
            // Never overwrite the only key that can open an existing identity.
            // Treat a temporary Keychain error as a retry, not first launch.
            do {
                _ = try readData(account: Self.sealedRecordAccount)
                throw SecurityError.keychainOperationFailed(errSecDecode)
            } catch SecurityError.deviceIdentityNotInitialized {
                // Both slots are empty. Only this case may generate a key.
            }
        }
        var raw = Data(count: 32)
        let status = raw.withUnsafeMutableBytes { buf in
            SecRandomCopyBytes(kSecRandomDefault, 32, buf.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw SecurityError.keychainOperationFailed(status)
        }
        try writeData(raw, account: Self.wrappingKeyAccount, replace: false)
        return raw
    }

    public func saveSealedDeviceIdentity(_ record: SealedDeviceIdentityRecord) throws {
        let encoded = try JSONEncoder().encode(record)
        try writeData(encoded, account: Self.sealedRecordAccount)
    }

    public func loadSealedDeviceIdentity() throws -> SealedDeviceIdentityRecord {
        let data = try readData(account: Self.sealedRecordAccount)
        return try JSONDecoder().decode(SealedDeviceIdentityRecord.self, from: data)
    }

    public func wipeDeviceIdentity() throws {
        deleteItem(account: Self.wrappingKeyAccount)
        deleteItem(account: Self.sealedRecordAccount)
    }

    private func writeData(_ data: Data, account: String, replace: Bool = true) throws {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse!
        ]
        if replace {
            let change = [kSecValueData as String: data]
            let status = SecItemUpdate(query as CFDictionary, change as CFDictionary)
            if status == errSecSuccess { return }
            guard status == errSecItemNotFound else { throw SecurityError.keychainOperationFailed(status) }
        }
        query[kSecAttrAccessible as String] = KeyDomain.deviceAuth.keychainAccessibility
        query[kSecValueData as String] = data
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw SecurityError.keychainOperationFailed(status)
        }
    }

    private func readData(account: String) throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse!,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            if status == errSecItemNotFound {
                throw SecurityError.deviceIdentityNotInitialized
            }
            throw SecurityError.keychainOperationFailed(status)
        }
        return data
    }

    private func deleteItem(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse!
        ]
        SecItemDelete(query as CFDictionary)
    }
}

import CryptoKit
import Foundation
import LocalAuthentication
import Security

// MARK: - P-256 Low-S Signature Normalization (EIP-7951 / Anti-Malleability)

public struct P256RawSignature: Sendable, Equatable {
    /// 32-byte big-endian `r`.
    public let r: Data
    /// 32-byte big-endian low-`s` (`1 <= s <= n/2`).
    public let s: Data

    public var rHex: String { "0x" + r.map { String(format: "%02x", $0) }.joined() }
    public var sHex: String { "0x" + s.map { String(format: "%02x", $0) }.joined() }
}

public enum P256SignatureNormalizer {
    /// NIST P-256 curve order `n`.
    static let curveOrderN: [UInt8] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
        0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
    ]

    /// `floor(n / 2)` for strict low-`s` malleability prevention (matches `PostkeySmartAccount.sol`).
    static let halfCurveOrderN: [UInt8] = [
        0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00,
        0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42,
        0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8
    ]

    /// Normalizes a 64-byte raw `(r || s)` P-256 signature to strictly low-`s` (`s <= n/2`).
    public static func normalizeRaw64(_ raw64: Data) throws -> P256RawSignature {
        guard raw64.count == 64 else {
            throw SecurityError.p256SigningFailed("Expected 64-byte raw P-256 signature, got \(raw64.count) bytes")
        }
        let rBytes = [UInt8](raw64.prefix(32))
        var sBytes = [UInt8](raw64.suffix(32))

        if isZero(rBytes) || isZero(sBytes) {
            throw SecurityError.p256SigningFailed("Zero r or s component in P-256 signature")
        }

        if compareBigEndian(sBytes, halfCurveOrderN) > 0 {
            sBytes = subtractBigEndian(curveOrderN, sBytes)
        }

        return P256RawSignature(r: Data(rBytes), s: Data(sBytes))
    }

    /// Parses an ASN.1 DER X9.62 ECDSA signature from `SecKeyCreateSignature` and normalizes to low-`s`.
    public static func normalizeDER(_ der: Data) throws -> P256RawSignature {
        let sig = try P256.Signing.ECDSASignature(derRepresentation: der)
        return try normalizeRaw64(sig.rawRepresentation)
    }

    public static func isLowS(_ s: Data) -> Bool {
        guard s.count == 32 else { return false }
        let bytes = [UInt8](s)
        return !isZero(bytes) && compareBigEndian(bytes, halfCurveOrderN) <= 0
    }

    private static func isZero(_ bytes: [UInt8]) -> Bool {
        bytes.allSatisfy { $0 == 0 }
    }

    private static func compareBigEndian(_ a: [UInt8], _ b: [UInt8]) -> Int {
        for i in 0..<32 {
            if a[i] < b[i] { return -1 }
            if a[i] > b[i] { return 1 }
        }
        return 0
    }

    private static func subtractBigEndian(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        var result = [UInt8](repeating: 0, count: 32)
        var borrow: Int = 0
        for i in stride(from: 31, through: 0, by: -1) {
            let diff = Int(a[i]) - Int(b[i]) - borrow
            if diff < 0 {
                result[i] = UInt8(diff + 256)
                borrow = 1
            } else {
                result[i] = UInt8(diff)
                borrow = 0
            }
        }
        return result
    }
}

// MARK: - Hardware Spending Key Store Protocol

public protocol SpendingKeyStoreProtocol: Sendable {
    var eciesAlgorithm: SecKeyAlgorithm { get }
    var storageAttributes: KeychainStorageAttributes { get }

    // Option B (Standard Pocket): Secure Enclave P-256 ECIES wrapping of 32-byte Rust vault KEK
    func createStandardPocketWrappingKey() throws
    func wrapVaultKeyWithSecureEnclave(_ rawKek32: Data) throws -> Data
    func unwrapVaultKeyWithFreshBiometry(_ wrappedKek: Data, localizedReason: String) throws -> Data
    func storeSealedStandardVaultBlob(_ blob: Data, wrappedKek: Data) throws
    func loadSealedStandardVault() throws -> (sealedBlob: Data, wrappedKek: Data)

    // Option A (Smart Pocket): Non-extractable Secure Enclave P-256 signing key
    func createSmartPocketP256Key() throws -> Data // Returns 64-byte raw public key (x || y)
    func loadSmartPocketP256PublicKey() throws -> Data
    func signSmartPocketDigest(_ digest32: Data, localizedReason: String) throws -> P256RawSignature
    func signSmartPocketMessageSHA256(_ message: Data, localizedReason: String) throws -> P256RawSignature

    // Lifecycle
    func hasInitializedSpendingKey(mode: PocketMode) -> Bool
    func deleteAllSpendingKeys() throws
}

// MARK: - Production Secure Enclave Spending Key Store

/// Production hardware spending key store implementing BOTH:
/// - **Standard Pocket (Option B):** `kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`
///   SE wrapper over a 32-byte Rust vault KEK, gated by fresh per-operation `LAContext` + `biometryCurrentSet`.
/// - **Smart Pocket (Option A):** Non-extractable `SecureEnclave.P256.Signing.PrivateKey` gated by
///   fresh per-operation `LAContext` + `biometryCurrentSet`, with low-`s` normalization.
///
/// NEVER silently downgrades away from `biometryCurrentSet`.
public final class SecureEnclaveSpendingKeyStore: SpendingKeyStoreProtocol, @unchecked Sendable {
    public static let standardSeTag = "org.postkey.spending.eoa.se-ecies-wrapper.v1"
    public static let standardWrappedKekAccount = "org.postkey.spending.eoa.wrapped-kek.v1"
    public static let standardSealedBlobAccount = "org.postkey.spending.eoa.sealed-vault.v1"
    public static let smartP256TokenAccount = "org.postkey.spending.smart.se-p256-token.v1"
    public static let smartP256PubKeyAccount = "org.postkey.spending.smart.se-p256-pubkey.v1"
    private static let keychainService = "org.postkey.wallet.spending"

    /// Exact mandated ECIES algorithm from DESIGN.md §3.1.
    public let eciesAlgorithm: SecKeyAlgorithm = .eciesEncryptionCofactorVariableIVX963SHA256AESGCM
    public let storageAttributes: KeychainStorageAttributes = .policy(for: .spendingKey)

    private let invalidationObserver: @Sendable (SecurityError) -> Void

    public init(invalidationObserver: @escaping @Sendable (SecurityError) -> Void = { _ in }) {
        self.invalidationObserver = invalidationObserver
    }

    /// Creates a brand-new, non-reusable `LAContext` for EVERY single spending operation.
    /// `touchIDAuthenticationAllowableReuseDuration = 0` enforces fresh biometry per approval.
    public static func makeFreshBiometricContext(localizedReason: String) -> LAContext {
        let context = LAContext()
        context.localizedReason = localizedReason
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.interactionNotAllowed = false
        return context
    }

    // MARK: Option B — Standard Pocket SE-ECIES Wrapper

    public func createStandardPocketWrappingKey() throws {
        guard SecureEnclave.isAvailable else {
            throw SecurityError.secureEnclaveUnavailable
        }
        // Delete any stale wrapper key before generating a fresh SE keypair.
        deleteSecKey(tag: Self.standardSeTag)

        let accessControl = try KeyDomain.spendingKey.makeSpendingAccessControl()
        let tagData = Data(Self.standardSeTag.utf8)

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tagData,
                kSecAttrAccessControl as String: accessControl,
                kSecAttrSynchronizable as String: kCFBooleanFalse!
            ]
        ]

        var cfError: Unmanaged<CFError>?
        guard SecKeyCreateRandomKey(attributes as CFDictionary, &cfError) != nil else {
            let err = cfError?.takeRetainedValue()
            let msg = err?.localizedDescription ?? "SecKeyCreateRandomKey failed"
            throw SecurityError.eciesWrapFailed(msg)
        }
    }

    public func wrapVaultKeyWithSecureEnclave(_ rawKek32: Data) throws -> Data {
        guard rawKek32.count == 32 else {
            throw SecurityError.invalidDigestLength(expected: 32, actual: rawKek32.count)
        }
        let privateKey = try loadStandardWrappingSecKey(context: nil)
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw SecurityError.eciesWrapFailed("Unable to copy SE public key")
        }
        guard SecKeyIsAlgorithmSupported(publicKey, .encrypt, eciesAlgorithm) else {
            throw SecurityError.eciesWrapFailed("ECIES algorithm not supported by SE key")
        }

        var cfError: Unmanaged<CFError>?
        guard let encrypted = SecKeyCreateEncryptedData(
            publicKey,
            eciesAlgorithm,
            rawKek32 as CFData,
            &cfError
        ) as Data? else {
            let msg = cfError?.takeRetainedValue().localizedDescription ?? "ECIES encryption failed"
            throw SecurityError.eciesWrapFailed(msg)
        }
        return encrypted
    }

    public func unwrapVaultKeyWithFreshBiometry(_ wrappedKek: Data, localizedReason: String) throws -> Data {
        let freshContext = Self.makeFreshBiometricContext(localizedReason: localizedReason)
        do {
            let privateKey = try loadStandardWrappingSecKey(context: freshContext)
            guard SecKeyIsAlgorithmSupported(privateKey, .decrypt, eciesAlgorithm) else {
                throw SecurityError.eciesUnwrapFailed("ECIES decrypt algorithm unsupported")
            }
            var cfError: Unmanaged<CFError>?
            guard let plaintext = SecKeyCreateDecryptedData(
                privateKey,
                eciesAlgorithm,
                wrappedKek as CFData,
                &cfError
            ) as Data? else {
                if let err = cfError?.takeRetainedValue() {
                    let classified = SecurityError.classifyBiometricOrKeychainError(err as Error)
                    if classified == .biometrySetChangedRequiresRecovery {
                        invalidationObserver(classified)
                    }
                    throw classified
                }
                throw SecurityError.biometrySetChangedRequiresRecovery
            }
            return plaintext
        } catch {
            let classified = SecurityError.classifyBiometricOrKeychainError(error)
            if classified == .biometrySetChangedRequiresRecovery {
                invalidationObserver(classified)
            }
            throw classified
        }
    }

    public func storeSealedStandardVaultBlob(_ blob: Data, wrappedKek: Data) throws {
        try storeKeychainData(blob, account: Self.standardSealedBlobAccount)
        try storeKeychainData(wrappedKek, account: Self.standardWrappedKekAccount)
    }

    public func loadSealedStandardVault() throws -> (sealedBlob: Data, wrappedKek: Data) {
        let blob = try readKeychainData(account: Self.standardSealedBlobAccount)
        let wrapped = try readKeychainData(account: Self.standardWrappedKekAccount)
        return (blob, wrapped)
    }

    // MARK: Option A — Smart Pocket Non-Extractable Secure Enclave P-256

    public func createSmartPocketP256Key() throws -> Data {
        guard SecureEnclave.isAvailable else {
            throw SecurityError.secureEnclaveUnavailable
        }
        let accessControl = try KeyDomain.spendingKey.makeSpendingAccessControl()
        let freshContext = Self.makeFreshBiometricContext(
            localizedReason: "Create hardware-isolated Secure Enclave key for your Smart Pocket"
        )
        let privateKey = try SecureEnclave.P256.Signing.PrivateKey(
            compactRepresentable: false,
            accessControl: accessControl,
            authenticationContext: freshContext
        )
        // Persist ONLY the Secure Enclave opaque hardware key token (`dataRepresentation`), NEVER raw key bytes.
        try storeKeychainData(privateKey.dataRepresentation, account: Self.smartP256TokenAccount)
        let pubRaw64 = privateKey.publicKey.rawRepresentation
        try storeKeychainData(pubRaw64, account: Self.smartP256PubKeyAccount)
        return pubRaw64
    }

    public func loadSmartPocketP256PublicKey() throws -> Data {
        try readKeychainData(account: Self.smartP256PubKeyAccount)
    }

    /// Signs a pre-hashed 32-byte digest (e.g., ERC-4337 `userOpHash`) directly inside Secure Enclave
    /// WITHOUT double-hashing, normalizing `(r, s)` to low-`s` for EIP-7951 / `PostkeySmartAccount.sol`.
    public func signSmartPocketDigest(_ digest32: Data, localizedReason: String) throws -> P256RawSignature {
        guard digest32.count == 32 else {
            throw SecurityError.invalidDigestLength(expected: 32, actual: digest32.count)
        }
        let token = try readKeychainData(account: Self.smartP256TokenAccount)
        let freshContext = Self.makeFreshBiometricContext(localizedReason: localizedReason)
        do {
            let privateKey = try SecureEnclave.P256.Signing.PrivateKey(
                dataRepresentation: token,
                authenticationContext: freshContext
            )
            let prehashed = Prehashed32Digest(bytes: digest32)
            let signature = try privateKey.signature(for: prehashed)
            return try P256SignatureNormalizer.normalizeRaw64(signature.rawRepresentation)
        } catch {
            let classified = SecurityError.classifyBiometricOrKeychainError(error)
            if classified == .biometrySetChangedRequiresRecovery {
                invalidationObserver(classified)
            }
            throw classified
        }
    }

    /// Signs an arbitrary message with SHA-256 + ECDSA inside Secure Enclave (used for `p256_sha256` pairing PoP).
    public func signSmartPocketMessageSHA256(_ message: Data, localizedReason: String) throws -> P256RawSignature {
        let token = try readKeychainData(account: Self.smartP256TokenAccount)
        let freshContext = Self.makeFreshBiometricContext(localizedReason: localizedReason)
        do {
            let privateKey = try SecureEnclave.P256.Signing.PrivateKey(
                dataRepresentation: token,
                authenticationContext: freshContext
            )
            let signature = try privateKey.signature(for: message)
            return try P256SignatureNormalizer.normalizeRaw64(signature.rawRepresentation)
        } catch {
            let classified = SecurityError.classifyBiometricOrKeychainError(error)
            if classified == .biometrySetChangedRequiresRecovery {
                invalidationObserver(classified)
            }
            throw classified
        }
    }

    // MARK: Lifecycle & Keychain Internals

    public func hasInitializedSpendingKey(mode: PocketMode) -> Bool {
        switch mode {
        case .standardEOA:
            return (try? loadSealedStandardVault()) != nil
        case .smartAccountP256:
            return (try? readKeychainData(account: Self.smartP256TokenAccount)) != nil
        }
    }

    public func deleteAllSpendingKeys() throws {
        deleteSecKey(tag: Self.standardSeTag)
        deleteKeychainItem(account: Self.standardWrappedKekAccount)
        deleteKeychainItem(account: Self.standardSealedBlobAccount)
        deleteKeychainItem(account: Self.smartP256TokenAccount)
        deleteKeychainItem(account: Self.smartP256PubKeyAccount)
    }

    private func loadStandardWrappingSecKey(context: LAContext?) throws -> SecKey {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(Self.standardSeTag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true
        ]
        if let context {
            query[kSecUseAuthenticationContext as String] = context
        }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess,
              let keyRef = item,
              CFGetTypeID(keyRef) == SecKeyGetTypeID() else {
            if status == errSecItemNotFound || status == errSecAuthFailed {
                throw SecurityError.biometrySetChangedRequiresRecovery
            }
            throw SecurityError.keychainOperationFailed(status)
        }
        // CoreFoundation SecKeyRef verified via CFGetTypeID == SecKeyGetTypeID().
        return (keyRef as! SecKey)
    }

    private func deleteSecKey(tag: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom
        ]
        SecItemDelete(query as CFDictionary)
    }

    private func storeKeychainData(_ data: Data, account: String) throws {
        deleteKeychainItem(account: account)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: KeyDomain.spendingKey.keychainAccessibility,
            kSecAttrSynchronizable as String: kCFBooleanFalse!,
            kSecValueData as String: data
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw SecurityError.keychainOperationFailed(status)
        }
    }

    private func readKeychainData(account: String) throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse!,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            if status == errSecItemNotFound {
                throw SecurityError.spendingKeyNotInitialized
            }
            throw SecurityError.keychainOperationFailed(status)
        }
        return data
    }

    private func deleteKeychainItem(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse!
        ]
        SecItemDelete(query as CFDictionary)
    }
}

/// CryptoKit `Digest` wrapper for signing a pre-hashed 32-byte digest with Secure Enclave P-256
/// without double-hashing.
struct Prehashed32Digest: Digest {
    static let byteCount: Int = 32
    private let bytes: Data

    init(bytes: Data) {
        precondition(bytes.count == 32)
        self.bytes = bytes
    }

    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try bytes.withUnsafeBytes(body)
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(bytes)
    }

    static func == (lhs: Prehashed32Digest, rhs: Prehashed32Digest) -> Bool {
        lhs.bytes == rhs.bytes
    }

    var description: String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }
}

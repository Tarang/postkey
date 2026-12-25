import Foundation
import LocalAuthentication
import Security

// MARK: - Strict Key Separation Domains (DESIGN.md §3.1)

/// Enforces zero cross-domain leakage between spending keys and non-spending device transport/auth keys.
public enum KeyDomain: String, Sendable, CaseIterable {
    /// Pocket spending key (Standard Pocket SE-ECIES wrapper OR Smart Pocket SE P-256 key).
    /// Gated by FRESH per-operation biometry (`biometryCurrentSet`) + `WhenUnlockedThisDeviceOnly`.
    case spendingKey = "org.postkey.key.spending"

    /// Per-device rotatable X-Wing (`X25519 + ML-KEM-768`) transport decryption key.
    /// NEVER backed up. Uses `AfterFirstUnlockThisDeviceOnly` with NO biometry gate so inbox polling
    /// decrypts requests before biometric approval prompt.
    case deviceKem = "org.postkey.key.device-kem"

    /// Per-device non-backed-up composite (`Ed25519 + ML-DSA-65`) HTTP/WS auth key.
    /// NEVER backed up. Uses `AfterFirstUnlockThisDeviceOnly` with NO biometry gate so Reject,
    /// Agent Mute, and Panic Freeze work without unlocking spending keys.
    case deviceAuth = "org.postkey.key.device-auth"

    public var requiresPerOperationBiometry: Bool {
        switch self {
        case .spendingKey: return true
        case .deviceKem, .deviceAuth: return false
        }
    }

    public var allowedInRecoveryBackup: Bool {
        switch self {
        case .spendingKey: return true // Only Standard Pocket master secret via Argon2id Recovery Kit (Smart Pocket uses Ledger Stax owner!)
        case .deviceKem, .deviceAuth: return false
        }
    }

    public var isRotatableIndependently: Bool {
        switch self {
        case .spendingKey: return false
        case .deviceKem, .deviceAuth: return true
        }
    }

    /// Strict iOS Keychain accessibility attribute.
    /// NEVER uses iCloud Keychain sync (`kSecAttrSynchronizable = kCFBooleanFalse`).
    public var keychainAccessibility: CFString {
        switch self {
        case .spendingKey:
            return kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        case .deviceKem, .deviceAuth:
            return kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        }
    }

    /// Builds `SecAccessControl` for Secure Enclave spending key operations.
    /// Strictly uses `.biometryCurrentSet` (NEVER `.biometryAny` or silent downgrade!).
    public func makeSpendingAccessControl() throws -> SecAccessControl {
        precondition(self == .spendingKey, "Biometric Secure Enclave access control applies only to spendingKey")
        var error: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &error
        ) else {
            let reason = error?.takeRetainedValue().localizedDescription ?? "Unknown SecAccessControl failure"
            throw SecurityError.accessControlCreationFailed(reason)
        }
        return acl
    }
}

// MARK: - Keychain Descriptor Policy (Auditable & Unit-Testable)

/// Declarative keychain policy snapshot verified by unit tests and audited against DESIGN.md §3.1.
public struct KeychainStorageAttributes: Sendable, Equatable {
    public let domain: KeyDomain
    public let accessibility: String
    public let synchronizable: Bool
    public let requiresBiometryCurrentSet: Bool
    public let allowsSilentDowngrade: Bool
    public let keychainSharingEnabled: Bool

    public static func policy(for domain: KeyDomain) -> KeychainStorageAttributes {
        KeychainStorageAttributes(
            domain: domain,
            accessibility: domain.keychainAccessibility as String,
            synchronizable: false,
            requiresBiometryCurrentSet: domain.requiresPerOperationBiometry,
            allowsSilentDowngrade: false,
            keychainSharingEnabled: false
        )
    }
}

// MARK: - Security Errors & Explicit Biometric Invalidation Recovery

public enum BiometricInvalidationState: Sendable, Equatable {
    case valid
    case biometryEnrollmentChanged(detectedAt: Date)
    case biometryLockedOut
    case biometryNotEnrolled
}

public enum SecurityError: Error, LocalizedError, Sendable, Equatable {
    case secureEnclaveUnavailable
    case accessControlCreationFailed(String)
    case biometrySetChangedRequiresRecovery
    case biometryAuthenticationFailedRetryable
    case biometryLockedOut
    case biometryCancelled
    case biometryNotEnrolled
    case keychainOperationFailed(OSStatus)
    case eciesWrapFailed(String)
    case eciesUnwrapFailed(String)
    case p256SigningFailed(String)
    case invalidDigestLength(expected: Int, actual: Int)
    case spendingKeyNotInitialized
    case deviceIdentityNotInitialized
    case rawSecretLeakPrevented

    public var errorDescription: String? {
        switch self {
        case .secureEnclaveUnavailable:
            return "Secure Enclave hardware is unavailable on this device."
        case .accessControlCreationFailed(let detail):
            return "Failed to construct strict biometryCurrentSet access control: \(detail)"
        case .biometrySetChangedRequiresRecovery:
            return "Face ID / Touch ID enrollment changed. Your hardware spending key was invalidated by biometryCurrentSet protection (no silent downgrade). Restore via your offline Recovery Kit or rotate device key with Ledger Stax."
        case .biometryAuthenticationFailedRetryable:
            return "Face ID / Touch ID did not recognize you. Please try authenticating again."
        case .biometryLockedOut:
            return "Biometrics are temporarily locked out. Unlock your device passcode in iOS Settings and retry."
        case .biometryCancelled:
            return "Biometric authorization was cancelled."
        case .biometryNotEnrolled:
            return "Face ID or Touch ID must be enrolled before creating or using a Postkey spending key."
        case .keychainOperationFailed(let status):
            return "Keychain operation failed with OSStatus \(status)."
        case .eciesWrapFailed(let msg):
            return "Secure Enclave ECIES wrap failed: \(msg)"
        case .eciesUnwrapFailed(let msg):
            return "Secure Enclave ECIES unwrap failed: \(msg)"
        case .p256SigningFailed(let msg):
            return "Secure Enclave P-256 signing failed: \(msg)"
        case .invalidDigestLength(let expected, let actual):
            return "Invalid digest length: expected \(expected) bytes, got \(actual)."
        case .spendingKeyNotInitialized:
            return "Pocket spending key has not been created yet."
        case .deviceIdentityNotInitialized:
            return "Device transport/auth identity has not been initialized."
        case .rawSecretLeakPrevented:
            return "Blocked attempt to expose raw private key bytes outside opaque core handle."
        }
    }

    /// Maps `OSStatus` / `LAError` / `NSError` into explicit recovery errors without ever silently downgrading.
    public static func classifyBiometricOrKeychainError(_ error: Error) -> SecurityError {
        if let secErr = error as? SecurityError {
            return secErr
        }
        let nsErr = error as NSError
        if nsErr.domain == LAError.errorDomain {
            switch LAError.Code(rawValue: nsErr.code) {
            case .userCancel, .appCancel, .systemCancel:
                return .biometryCancelled
            case .biometryLockout:
                return .biometryLockedOut
            case .biometryNotEnrolled, .biometryNotAvailable:
                return .biometryNotEnrolled
            case .authenticationFailed:
                // Normal failed Face ID scan — retryable! Do NOT falsely trigger permanent biometry invalidation recovery.
                return .biometryAuthenticationFailedRetryable
            case .invalidContext:
                return .biometryAuthenticationFailedRetryable
            default:
                break
            }
        }
        if nsErr.domain == NSOSStatusErrorDomain {
            let status = OSStatus(nsErr.code)
            if status == errSecItemNotFound || status == errSecAuthFailed || status == errSecDecode {
                return .biometrySetChangedRequiresRecovery
            }
            if status == errSecUserCanceled {
                return .biometryCancelled
            }
            return .keychainOperationFailed(status)
        }
        return .eciesUnwrapFailed(error.localizedDescription)
    }
}

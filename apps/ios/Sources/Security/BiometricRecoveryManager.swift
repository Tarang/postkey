import Foundation
import LocalAuthentication
import Observation

/// Tracks `biometryCurrentSet` validity and surfaces explicit recovery UX when biometric enrollment changes.
/// NEVER silently downgrades to `biometryAny`, device passcode, or non-biometric Keychain storage.
@MainActor
@Observable
public final class BiometricRecoveryManager {
    public private(set) var state: BiometricInvalidationState = .valid
    public private(set) var biometryDisplayName: String = "Face ID"

    let domainStateStorageKey: String
    private let defaults: UserDefaults

    public init(defaults: UserDefaults = .standard, ledgerProfile: Bool = false, standardProfileID: UUID? = nil) {
        self.defaults = defaults
        domainStateStorageKey = ledgerProfile
            ? "org.postkey.biometry.evaluatedDomainState.ledger.v2"
            : "org.postkey.biometry.evaluatedDomainState.v1" + LedgerProfile.keySuffix(false, standardProfileID)
        refreshBiometryCapability()
    }

    public var isSigningBlockedByBiometry: Bool {
        if case .valid = state { return false }
        return true
    }

    public func refreshBiometryCapability() {
        let context = LAContext()
        var error: NSError?
        let canEvaluate = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)

        switch context.biometryType {
        case .faceID: biometryDisplayName = "Face ID"
        case .touchID: biometryDisplayName = "Touch ID"
        case .opticID: biometryDisplayName = "Optic ID"
        default: biometryDisplayName = "Biometrics"
        }

        if !canEvaluate {
            if let nsErr = error, nsErr.domain == LAError.errorDomain {
                switch LAError.Code(rawValue: nsErr.code) {
                case .biometryLockout:
                    state = .biometryLockedOut
                    return
                case .biometryNotEnrolled, .biometryNotAvailable:
                    state = .biometryNotEnrolled
                    return
                default:
                    break
                }
            }
            return
        }

        // Detect Face ID / Touch ID enrollment change early via `evaluatedPolicyDomainState`
        // before the user even attempts an approval!
        if let currentDomainState = context.evaluatedPolicyDomainState {
            if let saved = defaults.data(forKey: domainStateStorageKey), saved != currentDomainState {
                state = .biometryEnrollmentChanged(detectedAt: Date())
            }
        }
    }

    /// Snapshots `evaluatedPolicyDomainState` when a new hardware spending key is created or recovered.
    public func recordCurrentBiometryDomainState() {
        let context = LAContext()
        var error: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error),
           let domainState = context.evaluatedPolicyDomainState {
            defaults.set(domainState, forKey: domainStateStorageKey)
            state = .valid
        }
    }

    /// Called by `SecureEnclaveSpendingKeyStore` whenever an SE key unwrap/sign reports
    /// `biometrySetChangedRequiresRecovery` (e.g., `errSecItemNotFound` / `errSecAuthFailed`).
    public func handleSecurityError(_ error: SecurityError) {
        switch error {
        case .biometrySetChangedRequiresRecovery:
            state = .biometryEnrollmentChanged(detectedAt: Date())
        case .biometryLockedOut:
            state = .biometryLockedOut
        case .biometryNotEnrolled:
            state = .biometryNotEnrolled
        default:
            break
        }
    }

    /// Called ONLY after the user completes explicit offline recovery (Argon2id/BIP-39 restore
    /// or Ledger Stax Smart Pocket key rotation) and creates a fresh `biometryCurrentSet` SE key.
    public func markRecoveredWithFreshHardwareKey() {
        recordCurrentBiometryDomainState()
        state = .valid
    }

    public var plainBannerTitle: String {
        switch state {
        case .valid:
            return ""
        case .biometryNotEnrolled:
            return "Enable \(biometryDisplayName) to approve payments"
        case .biometryLockedOut:
            return "\(biometryDisplayName) temporarily locked"
        case .biometryEnrollmentChanged:
            return "\(biometryDisplayName) changed. Restore your wallet."
        }
    }

    public func plainRecoveryGuidance(for mode: PocketMode) -> String {
        switch state {
        case .valid:
            return ""
        case .biometryNotEnrolled:
            return "Turn on \(biometryDisplayName) in iPhone Settings to approve and send transactions."
        case .biometryLockedOut:
            return "Unlock your iPhone with your passcode to re-enable \(biometryDisplayName)."
        case .biometryEnrollmentChanged:
            switch mode {
            case .standardEOA:
                return "Your \(biometryDisplayName) settings changed, so your wallet key was locked for safety. Open Settings → Wallet backup → Restore from backup with your backup file to unlock it with your current \(biometryDisplayName)."
            case .smartAccountP256:
                return "Your \(biometryDisplayName) settings changed, so your hardware wallet key was locked for safety. Use your offline Ledger backup wallet to link this iPhone again."
            }
        }
    }

    public func recoveryGuidance(for mode: PocketMode) -> String {
        switch mode {
        case .standardEOA:
            return "Changing Face ID or Touch ID invalidated this wallet’s biometryCurrentSet key. Restore your Postkey backup with its password to use the new biometric settings."
        case .smartAccountP256:
            return "Because Postkey uses strict biometryCurrentSet protection, changing Face ID/Touch ID permanently invalidated your Secure Enclave P-256 signing key. Use your offline Ledger Stax backup recovery owner to rotate to a new Secure Enclave P-256 key or sweep pocket funds safely."
        }
    }
}

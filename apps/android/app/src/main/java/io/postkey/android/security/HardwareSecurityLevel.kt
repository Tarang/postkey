package io.postkey.android.security

import io.postkey.android.bridge.PocketMode

/**
 * Verified hardware security level inspected directly from `android.security.keystore.KeyInfo`.
 *
 * Security invariant: Postkey NEVER silently downgrades from StrongBox to TEE or Software.
 * - `STRONGBOX`: Dedicated tamper-resistant HSM confirmed via `KeyInfo`.
 * - `TEE_FALLBACK`: Explicit hardware TEE fallback after `StrongBoxUnavailableException`;
 *   MUST render the persistent "TEE (No StrongBox)" security badge across the app UI.
 * - `SOFTWARE_REJECTED`: Software-backed keystore detected; strictly rejected for spending keys.
 */
enum class HardwareSecurityLevel(
    val badgeLabel: String,
    val requiresWarningBadge: Boolean
) {
    STRONGBOX(
        badgeLabel = "StrongBox HSM",
        requiresWarningBadge = false
    ),
    TEE_FALLBACK(
        badgeLabel = "TEE (No StrongBox)",
        requiresWarningBadge = true
    ),
    SOFTWARE_REJECTED(
        badgeLabel = "Software Keystore (Blocked)",
        requiresWarningBadge = true
    ),
    UNINITIALIZED(
        badgeLabel = "Not Provisioned",
        requiresWarningBadge = false
    )
}

data class P256PublicKeyCoords(
    val xHex: String,
    val yHex: String
) {
    /** Uncompressed SEC1 65-byte hex `0x04 || x(32B) || y(32B)` */
    fun uncompressedHex(): String = "0x04${xHex.removePrefix("0x")}${yHex.removePrefix("0x")}"
}

data class AesGcmCiphertext(
    val iv: ByteArray,
    val ciphertext: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is AesGcmCiphertext) return false
        return iv.contentEquals(other.iv) && ciphertext.contentEquals(other.ciphertext)
    }

    override fun hashCode(): Int = 31 * iv.contentHashCode() + ciphertext.contentHashCode()
}

data class NormalizedP256Signature(
    val rHex: String,
    val sHex: String
)

sealed class HardwareSecurityException(
    message: String,
    cause: Throwable? = null
) : Exception(message, cause) {
    class StrongBoxUnavailable(cause: Throwable? = null) :
        HardwareSecurityException("Dedicated StrongBox HSM is unavailable on this device", cause)

    class SoftwareKeystoreRejected(alias: String, reportedLevel: String) :
        HardwareSecurityException(
            "Refused to create or use spending key '$alias': device keystore reported insecure level '$reportedLevel' (hardware TEE or StrongBox required)"
        )

    class SpendingKeyPermanentlyInvalidated(
        val alias: String,
        val pocketMode: PocketMode,
        cause: Throwable? = null
    ) : HardwareSecurityException(
        "Spending key '$alias' was permanently invalidated after biometric enrollment change. Explicit recovery is required.",
        cause
    )

    class BiometricAuthenticationFailed(message: String, cause: Throwable? = null) :
        HardwareSecurityException(message, cause)

    class WalletLocallyFrozen(val freezeReason: String?) :
        HardwareSecurityException("Signing refused: local Panic Freeze is active${freezeReason?.let { " ($it)" } ?: ""}")

    class AgentLocallyMuted(val agentId: String) :
        HardwareSecurityException("Signing refused: agent '$agentId' is locally muted")

    class KeyNotProvisioned(alias: String) :
        HardwareSecurityException("Key '$alias' has not been provisioned on this device")

    class InvalidBackupOwnerAddress(address: String) :
        HardwareSecurityException("Invalid Ledger Stax / backup recovery owner address: '$address'")

    class P256SignatureEncodingError(message: String, cause: Throwable? = null) :
        HardwareSecurityException(message, cause)
}

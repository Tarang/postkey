package io.postkey.android.security

import io.postkey.android.bridge.DevicePublicKeys
import io.postkey.android.bridge.OpaqueDeviceIdentityHandle
import io.postkey.android.bridge.PostkeyCoreBridge
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.security.SecureRandom
import java.util.Arrays
import java.util.Base64
import java.util.UUID

@Serializable
data class DeviceIdentityRecord(
    val deviceId: String,
    val publicKeys: DevicePublicKeys,
    val wrappedKeyIvB64: String,
    val wrappedKeyCiphertextB64: String,
    val sealedDeviceBlobB64: String
)

/**
 * Manages per-device transport (`device-kem` X-Wing) and auth (`device-auth` Ed25519 + ML-DSA-65) keys.
 *
 * Strict Key Separation (DESIGN.md §3.1):
 * - Random per-device, rotatable, NEVER backed up (`allowBackup=false` + `data_extraction_rules.xml`).
 * - Stored under a separate device-bound AndroidKeyStore key (`postkey_device_storage_wrap_v1`)
 *   with `userAuthenticationRequired = false` and `unlockedDeviceRequired = true`.
 * - Because it has NO per-use biometric gate, inbox polling, envelope decryption, Reject,
 *   Agent Mute, OAuth consent, and Panic Freeze work without ever unlocking spending keys!
 */
class DeviceKeyManager(
    private val keystore: KeystoreBackend,
    private val storage: VaultBlobStorage,
    private val bridge: PostkeyCoreBridge,
    private val secureRandom: SecureRandom = SecureRandom(),
    private val json: Json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
) {
    companion object {
        const val DEVICE_WRAP_KEY_ALIAS = "postkey_device_storage_wrap_v1"
        private const val DEVICE_RECORD_KEY = "device_identity_record_v1"
    }

    @Volatile
    private var cachedRecord: DeviceIdentityRecord? = loadRecord()

    val currentPublicKeys: DevicePublicKeys?
        get() = cachedRecord?.publicKeys

    val deviceId: String?
        get() = cachedRecord?.deviceId

    /**
     * Ensures this device has a random, device-bound `device-kem` + `device-auth` identity.
     * Does NOT require biometric authentication and never touches spending keys.
     */
    @Synchronized
    fun ensureProvisioned(): DevicePublicKeys {
        cachedRecord?.let { return it.publicKeys }

        if (!keystore.hasKey(DEVICE_WRAP_KEY_ALIAS)) {
            keystore.generateDeviceBindingAesKey(DEVICE_WRAP_KEY_ALIAS)
        }

        val newDeviceId = "dev_" + UUID.randomUUID().toString().replace("-", "").take(20)
        val wrappingKey32 = ByteArray(32)
        secureRandom.nextBytes(wrappingKey32)
        return try {
            val (pubKeys, sealedBlob) = bridge.generateDeviceIdentity(newDeviceId, wrappingKey32)
            val wrapped = keystore.encryptWithDeviceKey(DEVICE_WRAP_KEY_ALIAS, wrappingKey32)
            val record = DeviceIdentityRecord(
                deviceId = newDeviceId,
                publicKeys = pubKeys,
                wrappedKeyIvB64 = Base64.getEncoder().encodeToString(wrapped.iv),
                wrappedKeyCiphertextB64 = Base64.getEncoder().encodeToString(wrapped.ciphertext),
                sealedDeviceBlobB64 = Base64.getEncoder().encodeToString(sealedBlob)
            )
            cachedRecord = record
            persistRecord(record)
            pubKeys
        } finally {
            Arrays.fill(wrappingKey32, 0)
        }
    }

    /**
     * Executes an operation using the opaque `OpaqueDeviceIdentityHandle` without touching spending keys
     * or prompting biometrics. Transient wrapping bytes are zeroed in `finally`.
     */
    fun <T> withDeviceIdentity(block: (OpaqueDeviceIdentityHandle) -> T): T {
        if (cachedRecord == null) {
            ensureProvisioned()
        }
        val rec = cachedRecord ?: throw HardwareSecurityException.KeyNotProvisioned(DEVICE_WRAP_KEY_ALIAS)
        val iv = Base64.getDecoder().decode(rec.wrappedKeyIvB64)
        val wrappedCt = Base64.getDecoder().decode(rec.wrappedKeyCiphertextB64)
        val sealedBlob = Base64.getDecoder().decode(rec.sealedDeviceBlobB64)

        val wrappingKey32 = keystore.decryptWithDeviceKey(
            DEVICE_WRAP_KEY_ALIAS,
            AesGcmCiphertext(iv = iv, ciphertext = wrappedCt)
        )
        return try {
            val handle = bridge.unsealDeviceIdentity(sealedBlob, wrappingKey32)
            Arrays.fill(wrappingKey32, 0)
            handle.use { block(it) }
        } finally {
            Arrays.fill(wrappingKey32, 0)
        }
    }

    /**
     * Rotates `device-kem` (X25519 + ML-KEM-768) for forward secrecy and persists the updated sealed identity.
     */
    @Synchronized
    fun rotateDeviceKem(): DevicePublicKeys {
        val nextWrapKey32 = ByteArray(32)
        secureRandom.nextBytes(nextWrapKey32)
        return try {
            val (updatedPubKeys, newSealedBlob) = withDeviceIdentity { handle ->
                val rotated = handle.rotateKem()
                val sealed = handle.sealForKeystore(nextWrapKey32)
                rotated to sealed
            }
            val wrapped = keystore.encryptWithDeviceKey(DEVICE_WRAP_KEY_ALIAS, nextWrapKey32)
            val updatedRecord = DeviceIdentityRecord(
                deviceId = updatedPubKeys.deviceId,
                publicKeys = updatedPubKeys,
                wrappedKeyIvB64 = Base64.getEncoder().encodeToString(wrapped.iv),
                wrappedKeyCiphertextB64 = Base64.getEncoder().encodeToString(wrapped.ciphertext),
                sealedDeviceBlobB64 = Base64.getEncoder().encodeToString(newSealedBlob)
            )
            cachedRecord = updatedRecord
            persistRecord(updatedRecord)
            updatedPubKeys
        } finally {
            Arrays.fill(nextWrapKey32, 0)
        }
    }

    /**
     * Permanently wipes this device's `device-kem` and `device-auth` keys (e.g. on revoke/replacement).
     * A newly paired replacement device always generates fresh device credentials.
     */
    @Synchronized
    fun wipeDeviceIdentity() {
        cachedRecord = null
        storage.remove(DEVICE_RECORD_KEY)
        keystore.deleteKey(DEVICE_WRAP_KEY_ALIAS)
    }

    private fun persistRecord(record: DeviceIdentityRecord) {
        storage.writeString(DEVICE_RECORD_KEY, json.encodeToString(DeviceIdentityRecord.serializer(), record))
    }

    private fun loadRecord(): DeviceIdentityRecord? {
        val raw = storage.readString(DEVICE_RECORD_KEY) ?: return null
        return runCatching {
            json.decodeFromString(DeviceIdentityRecord.serializer(), raw)
        }.getOrNull()
    }
}

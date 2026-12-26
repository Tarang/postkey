package io.postkey.android.security

import android.content.Context
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.util.Base64

/**
 * Simple persistent blob store for sealed metadata (NEVER holds raw unencrypted private keys).
 * App-private directory excluded from cloud/D2D backups via `allowBackup=false` + `data_extraction_rules.xml`.
 */
interface VaultBlobStorage {
    fun writeString(key: String, value: String)
    fun readString(key: String): String?
    fun remove(key: String)
    fun clearAll()
}

class FileVaultBlobStorage(private val rootDir: File) : VaultBlobStorage {
    constructor(context: Context) : this(File(context.noBackupFilesDir, "postkey_vault"))

    init {
        if (!rootDir.exists()) {
            rootDir.mkdirs()
        }
    }

    private fun fileFor(key: String): File {
        val safeName = key.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        return File(rootDir, safeName)
    }

    @Synchronized
    override fun writeString(key: String, value: String) {
        val target = fileFor(key)
        val tmp = File(rootDir, "${target.name}.tmp")
        tmp.writeText(value, Charsets.UTF_8)
        if (!tmp.renameTo(target)) {
            target.writeText(value, Charsets.UTF_8)
            tmp.delete()
        }
    }

    @Synchronized
    override fun readString(key: String): String? {
        val target = fileFor(key)
        return if (target.exists()) target.readText(Charsets.UTF_8) else null
    }

    @Synchronized
    override fun remove(key: String) {
        fileFor(key).delete()
    }

    @Synchronized
    override fun clearAll() {
        rootDir.listFiles()?.forEach { it.delete() }
    }
}

class InMemoryVaultBlobStorage : VaultBlobStorage {
    private val map = linkedMapOf<String, String>()
    @Synchronized
    override fun writeString(key: String, value: String) {
        map[key] = value
    }

    @Synchronized
    override fun readString(key: String): String? = map[key]
    @Synchronized
    override fun remove(key: String) {
        map.remove(key)
    }

    @Synchronized
    override fun clearAll() {
        map.clear()
    }
}

@Serializable
data class PendingBroadcastTx(
    val approvalId: String,
    val txHash: String,
    val chainId: Long,
    val nonce: Long,
    val state: String, // "SUBMITTED" | "SUBMISSION_UNKNOWN"
    val submittedAtEpochSec: Long
)

@Serializable
data class LocalSafetyState(
    val isLocallyFrozen: Boolean = false,
    val freezeReason: String? = null,
    val frozenAtEpochSec: Long? = null,
    val mutedAgentIds: Set<String> = emptySet(),
    val pendingBroadcastTxs: List<PendingBroadcastTx> = emptyList(),
    val policyStateJson: String = "{}"
)

/**
 * 100% offline-capable phone safety authority (DESIGN.md §5.2).
 *
 * Local Panic Freeze and per-agent Mute are persisted locally and checked BEFORE every biometric
 * prompt or signing call — they operate immediately even when the Worker is unreachable or hostile.
 */
class LocalSafetyStore(
    private val storage: VaultBlobStorage,
    private val keystoreBackend: KeystoreBackend? = null,
    private val deviceWrapKeyAlias: String = DeviceKeyManager.DEVICE_WRAP_KEY_ALIAS,
    private val json: Json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
) {
    companion object {
        private const val KEY_SAFETY_STATE = "local_safety_state_v1"
        private const val KEY_SAFETY_IV = "local_safety_state_v1_iv"
    }

    @Volatile
    private var cachedState: LocalSafetyState = loadState()

    val state: LocalSafetyState
        get() = cachedState

    val isLocallyFrozen: Boolean
        get() = cachedState.isLocallyFrozen

    fun isAgentMuted(agentId: String): Boolean = cachedState.mutedAgentIds.contains(agentId)

    @Synchronized
    fun engageLocalPanicFreeze(reason: String = "User initiated local Panic Freeze", nowEpochSec: Long = System.currentTimeMillis() / 1000): LocalSafetyState {
        cachedState = cachedState.copy(
            isLocallyFrozen = true,
            freezeReason = reason,
            frozenAtEpochSec = nowEpochSec
        )
        persistState(cachedState)
        return cachedState
    }

    @Synchronized
    fun clearLocalPanicFreeze(): LocalSafetyState {
        cachedState = cachedState.copy(
            isLocallyFrozen = false,
            freezeReason = null,
            frozenAtEpochSec = null
        )
        persistState(cachedState)
        return cachedState
    }

    @Synchronized
    fun setAgentMuted(agentId: String, muted: Boolean): LocalSafetyState {
        val next = if (muted) {
            cachedState.mutedAgentIds + agentId
        } else {
            cachedState.mutedAgentIds - agentId
        }
        cachedState = cachedState.copy(mutedAgentIds = next)
        persistState(cachedState)
        return cachedState
    }

    @Synchronized
    fun recordPendingBroadcastTx(tx: PendingBroadcastTx): LocalSafetyState {
        val filtered = cachedState.pendingBroadcastTxs.filterNot { it.approvalId == tx.approvalId }
        cachedState = cachedState.copy(pendingBroadcastTxs = filtered + tx)
        persistState(cachedState)
        return cachedState
    }

    @Synchronized
    fun markBroadcastTxFinalized(approvalId: String): LocalSafetyState {
        cachedState = cachedState.copy(
            pendingBroadcastTxs = cachedState.pendingBroadcastTxs.filterNot { it.approvalId == approvalId }
        )
        persistState(cachedState)
        return cachedState
    }

    @Synchronized
    fun updatePolicyStateJson(policyStateJson: String): LocalSafetyState {
        cachedState = cachedState.copy(policyStateJson = policyStateJson)
        persistState(cachedState)
        return cachedState
    }

    private fun persistState(state: LocalSafetyState) {
        val raw = json.encodeToString(LocalSafetyState.serializer(), state)
        val ks = keystoreBackend
        if (ks != null && ks.hasKey(deviceWrapKeyAlias)) {
            val enc = ks.encryptWithDeviceKey(deviceWrapKeyAlias, raw.toByteArray(Charsets.UTF_8))
            storage.writeString(KEY_SAFETY_IV, Base64.getEncoder().encodeToString(enc.iv))
            storage.writeString(KEY_SAFETY_STATE, Base64.getEncoder().encodeToString(enc.ciphertext))
        } else {
            storage.remove(KEY_SAFETY_IV)
            storage.writeString(KEY_SAFETY_STATE, raw)
        }
    }

    private fun loadState(): LocalSafetyState {
        val stored = storage.readString(KEY_SAFETY_STATE) ?: return LocalSafetyState()
        val ivB64 = storage.readString(KEY_SAFETY_IV)
        val ks = keystoreBackend
        return runCatching {
            val plaintext = if (ivB64 != null) {
                require(ks != null && ks.hasKey(deviceWrapKeyAlias)) {
                    "Device keystore key missing for encrypted local safety state"
                }
                val iv = Base64.getDecoder().decode(ivB64)
                val ct = Base64.getDecoder().decode(stored)
                String(ks.decryptWithDeviceKey(deviceWrapKeyAlias, AesGcmCiphertext(iv, ct)), Charsets.UTF_8)
            } else {
                stored
            }
            json.decodeFromString(LocalSafetyState.serializer(), plaintext)
        }.getOrElse {
            // FAIL CLOSED (#29 Finding 5d): if a persisted safety blob exists but fails decryption
            // or parsing (corruption/tampering), force Local Panic Freeze active!
            LocalSafetyState(
                isLocallyFrozen = true,
                freezeReason = "Local safety store integrity/decryption failure — fail-closed Panic Freeze engaged"
            )
        }
    }
}

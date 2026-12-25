package io.postkey.android.data

import io.postkey.android.bridge.AuthLogEntry
import io.postkey.android.bridge.AuthLogHead
import io.postkey.android.bridge.DeterministicCbor
import io.postkey.android.security.DeviceKeyManager
import io.postkey.android.security.VaultBlobStorage
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.security.MessageDigest

@Serializable
data class AuthorizationLogSnapshot(
    val entries: List<AuthLogEntry> = emptyList(),
    val lastVerifiedWorkerHead: AuthLogHead? = null,
    val workerHeadSyncVerified: Boolean = false
)

/**
 * Local append-only SHA-256 hash-chained authorization log + Worker signed head verifier (DESIGN.md §2 & §6.2).
 *
 * Every authorization event (APPROVE_SIGNED, BROADCAST_SUBMITTED, SUBMISSION_UNKNOWN, REJECTED,
 * PANIC_FREEZE, AGENT_MUTED, OAUTH_APPROVED, KEM_ROTATED) is chained to the previous entry's SHA-256
 * digest so any tampering or silent truncation is immediately detected.
 */
class AuthorizationLogStore(
    private val storage: VaultBlobStorage,
    private val json: Json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
) {
    companion object {
        const val GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"
        private const val STORAGE_KEY = "local_auth_log_v1"
    }

    @Volatile
    private var snapshot: AuthorizationLogSnapshot = load()

    val entries: List<AuthLogEntry>
        get() = snapshot.entries

    val lastVerifiedWorkerHead: AuthLogHead?
        get() = snapshot.lastVerifiedWorkerHead

    val isWorkerHeadVerified: Boolean
        get() = snapshot.workerHeadSyncVerified

    @Synchronized
    fun append(
        action: String,
        approvalId: String? = null,
        txHash: String? = null,
        chainId: Long? = null,
        details: String = "",
        timestampSec: Long = System.currentTimeMillis() / 1000
    ): AuthLogEntry {
        val prev = snapshot.entries.lastOrNull()
        val seq = (prev?.seq ?: 0L) + 1L
        val prevHash = prev?.entryHash ?: GENESIS_HASH
        val entryHash = computeEntryHash(
            seq = seq,
            timestampSec = timestampSec,
            action = action,
            approvalId = approvalId,
            txHash = txHash,
            chainId = chainId,
            prevHash = prevHash,
            details = details
        )
        val entry = AuthLogEntry(
            seq = seq,
            timestampSec = timestampSec,
            action = action,
            approvalId = approvalId,
            txHash = txHash,
            chainId = chainId,
            prevHash = prevHash,
            entryHash = entryHash,
            details = details
        )
        snapshot = snapshot.copy(entries = snapshot.entries + entry)
        persist()
        return entry
    }

    /**
     * Recomputes every SHA-256 link from genesis and verifies strict monotonic sequence numbering.
     */
    @Synchronized
    fun verifyChainIntegrity(): Boolean {
        var expectedPrev = GENESIS_HASH
        var expectedSeq = 1L
        for (entry in snapshot.entries) {
            if (entry.seq != expectedSeq) return false
            if (entry.prevHash != expectedPrev) return false
            val recomputed = computeEntryHash(
                seq = entry.seq,
                timestampSec = entry.timestampSec,
                action = entry.action,
                approvalId = entry.approvalId,
                txHash = entry.txHash,
                chainId = entry.chainId,
                prevHash = entry.prevHash,
                details = entry.details
            )
            if (recomputed != entry.entryHash) return false
            expectedPrev = entry.entryHash
            expectedSeq++
        }
        return true
    }

    /**
     * Verifies the Worker's signed event log head via LAMPS composite Ed25519+ML-DSA-65 AND enforces
     * monotonic sequence progression (detecting Worker rollback/fork attacks!).
     */
    @Synchronized
    fun verifyAndRecordWorkerHead(
        workerHead: AuthLogHead,
        workerId: String,
        workerEd25519Hex: String,
        workerMldsa65Hex: String,
        deviceKeyManager: DeviceKeyManager
    ): Boolean {
        val sig = workerHead.workerSignature ?: return false
        val previous = snapshot.lastVerifiedWorkerHead
        // Detect rollback / fork: same seq with different hash or backwards seq MUST fail!
        if (previous != null) {
            if (workerHead.seq < previous.seq) return false
            if (workerHead.seq == previous.seq && workerHead.eventHash != previous.eventHash) return false
        }

        // Canonical deterministic CBOR transcript matching crates/postkey-signer/src/auth_log.rs & Worker (#29 Finding 2b)
        val canonicalHeadTranscript = DeterministicCbor.buildEventHeadTranscriptCbor(
            workerId = workerId,
            seq = workerHead.seq,
            eventHash = workerHead.eventHash
        )
        val valid = deviceKeyManager.withDeviceIdentity { handle ->
            handle.verifyWorkerSignature(
                transcriptCbor = canonicalHeadTranscript,
                workerEd25519Hex = workerEd25519Hex,
                workerMldsa65Hex = workerMldsa65Hex,
                sigBase64Url = sig
            )
        }
        if (valid) {
            snapshot = snapshot.copy(
                lastVerifiedWorkerHead = workerHead,
                workerHeadSyncVerified = true
            )
            persist()
        } else {
            snapshot = snapshot.copy(workerHeadSyncVerified = false)
            persist()
        }
        return valid
    }

    fun exportReceiptsJson(): String =
        json.encodeToString(ListSerializer(AuthLogEntry.serializer()), snapshot.entries)

    fun latestLocalHead(): AuthLogHead {
        val last = snapshot.entries.lastOrNull()
        return AuthLogHead(
            seq = last?.seq ?: 0L,
            eventHash = last?.entryHash ?: GENESIS_HASH
        )
    }

    private fun computeEntryHash(
        seq: Long,
        timestampSec: Long,
        action: String,
        approvalId: String?,
        txHash: String?,
        chainId: Long?,
        prevHash: String,
        details: String
    ): String {
        val canonical = "postkey/v1/local-log|$seq|$timestampSec|$action|${approvalId.orEmpty()}|${txHash.orEmpty()}|${chainId?.toString().orEmpty()}|$prevHash|$details"
        val digest = MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun persist() {
        storage.writeString(STORAGE_KEY, json.encodeToString(AuthorizationLogSnapshot.serializer(), snapshot))
    }

    private fun load(): AuthorizationLogSnapshot {
        val raw = storage.readString(STORAGE_KEY) ?: return AuthorizationLogSnapshot()
        return runCatching {
            json.decodeFromString(AuthorizationLogSnapshot.serializer(), raw)
        }.getOrElse { AuthorizationLogSnapshot() }
    }
}

package io.postkey.android.data

import io.postkey.android.security.VaultBlobStorage
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class LocalNonceSlot(
    val pocketAddress: String,
    val chainId: Long,
    val nextExpectedNonce: Long,
    val pendingApprovalId: String? = null,
    val pendingTxHash: String? = null,
    val pendingNonce: Long? = null,
    val isSubmissionUnknown: Boolean = false
)

@Serializable
private data class NonceStoreSnapshot(
    val slots: Map<String, LocalNonceSlot> = emptyMap()
)

enum class ReconciliationAction {
    FINALIZED_RELEASE_NONCE,
    KEEP_WAITING_DO_NOT_RETRY,
    REVERTED_RELEASE_NONCE,
    NONCE_REPLACED_EXTERNALLY
}

/**
 * Phone-owned nonce tracker & reconciler (DESIGN.md §2 & §6.2).
 *
 * Security invariants:
 * - Phone broadcasts directly and owns nonce reservation until finalized or explicitly replaced.
 * - Never auto-retries a transaction in `SUBMISSION_UNKNOWN` state (prevents accidental double-spend!).
 * - Reconciles against on-chain receipt + `eth_getTransactionCount` before releasing a slot.
 */
class LocalNonceManager(
    private val storage: VaultBlobStorage,
    private val json: Json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
) {
    companion object {
        private const val STORAGE_KEY = "local_nonce_slots_v1"
    }

    @Volatile
    private var snapshot: NonceStoreSnapshot = load()

    private fun slotKey(pocketAddress: String, chainId: Long): String =
        "${pocketAddress.trim().lowercase()}:$chainId"

    @Synchronized
    fun getSlot(pocketAddress: String, chainId: Long): LocalNonceSlot? =
        snapshot.slots[slotKey(pocketAddress, chainId)]

    /**
     * Reserves the next safe nonce for `(pocketAddress, chainId)`.
     * Throws `IllegalStateException` if an unresolved `SUBMISSION_UNKNOWN` tx still holds the slot —
     * caller MUST reconcile on-chain before submitting another transaction on this chain!
     */
    @Synchronized
    fun reserveNonce(
        pocketAddress: String,
        chainId: Long,
        onChainPendingNonce: Long,
        approvalId: String
    ): Long {
        val key = slotKey(pocketAddress, chainId)
        val existing = snapshot.slots[key]
        if (existing != null && existing.isSubmissionUnknown) {
            throw IllegalStateException(
                "Cannot allocate new nonce on chain $chainId while approval ${existing.pendingApprovalId} " +
                    "is in SUBMISSION_UNKNOWN (DO NOT AUTO-RETRY — reconcile on-chain first)"
            )
        }
        val safeNonce = maxOf(onChainPendingNonce, existing?.nextExpectedNonce ?: 0L)
        val updated = LocalNonceSlot(
            pocketAddress = pocketAddress.trim().lowercase(),
            chainId = chainId,
            nextExpectedNonce = safeNonce,
            pendingApprovalId = approvalId,
            pendingNonce = safeNonce,
            isSubmissionUnknown = false
        )
        putSlot(key, updated)
        return safeNonce
    }

    @Synchronized
    fun markSubmitted(pocketAddress: String, chainId: Long, approvalId: String, nonce: Long, txHash: String) {
        val key = slotKey(pocketAddress, chainId)
        putSlot(
            key,
            LocalNonceSlot(
                pocketAddress = pocketAddress.trim().lowercase(),
                chainId = chainId,
                nextExpectedNonce = nonce + 1,
                pendingApprovalId = approvalId,
                pendingTxHash = txHash,
                pendingNonce = nonce,
                isSubmissionUnknown = false
            )
        )
    }

    @Synchronized
    fun markSubmissionUnknown(pocketAddress: String, chainId: Long, approvalId: String, nonce: Long, txHash: String?) {
        val key = slotKey(pocketAddress, chainId)
        putSlot(
            key,
            LocalNonceSlot(
                pocketAddress = pocketAddress.trim().lowercase(),
                chainId = chainId,
                nextExpectedNonce = nonce, // Holds nonce slot locked until reconciled!
                pendingApprovalId = approvalId,
                pendingTxHash = txHash,
                pendingNonce = nonce,
                isSubmissionUnknown = true
            )
        )
    }

    /**
     * Reconciles a pending or `SUBMISSION_UNKNOWN` transaction against observed chain state.
     */
    @Synchronized
    fun reconcileObservedChainState(
        pocketAddress: String,
        chainId: Long,
        receiptStatusHex: String?, // "0x1" success, "0x0" reverted, null = not yet mined
        onChainLatestNonce: Long
    ): ReconciliationAction {
        val key = slotKey(pocketAddress, chainId)
        val slot = snapshot.slots[key] ?: return ReconciliationAction.FINALIZED_RELEASE_NONCE
        val pNonce = slot.pendingNonce ?: return ReconciliationAction.FINALIZED_RELEASE_NONCE

        return when (receiptStatusHex?.lowercase()) {
            "0x1" -> {
                putSlot(
                    key,
                    slot.copy(
                        nextExpectedNonce = maxOf(pNonce + 1, onChainLatestNonce),
                        pendingApprovalId = null,
                        pendingTxHash = null,
                        pendingNonce = null,
                        isSubmissionUnknown = false
                    )
                )
                ReconciliationAction.FINALIZED_RELEASE_NONCE
            }
            "0x0" -> {
                putSlot(
                    key,
                    slot.copy(
                        nextExpectedNonce = maxOf(pNonce + 1, onChainLatestNonce),
                        pendingApprovalId = null,
                        pendingTxHash = null,
                        pendingNonce = null,
                        isSubmissionUnknown = false
                    )
                )
                ReconciliationAction.REVERTED_RELEASE_NONCE
            }
            else -> {
                if (onChainLatestNonce > pNonce) {
                    putSlot(
                        key,
                        slot.copy(
                            nextExpectedNonce = onChainLatestNonce,
                            pendingApprovalId = null,
                            pendingTxHash = null,
                            pendingNonce = null,
                            isSubmissionUnknown = false
                        )
                    )
                    ReconciliationAction.NONCE_REPLACED_EXTERNALLY
                } else {
                    ReconciliationAction.KEEP_WAITING_DO_NOT_RETRY
                }
            }
        }
    }

    @Synchronized
    fun allPendingUnknownSlots(): List<LocalNonceSlot> =
        snapshot.slots.values.filter { it.isSubmissionUnknown || it.pendingTxHash != null }

    private fun putSlot(key: String, slot: LocalNonceSlot) {
        snapshot = snapshot.copy(slots = snapshot.slots + (key to slot))
        storage.writeString(STORAGE_KEY, json.encodeToString(NonceStoreSnapshot.serializer(), snapshot))
    }

    private fun load(): NonceStoreSnapshot {
        val raw = storage.readString(STORAGE_KEY) ?: return NonceStoreSnapshot()
        return runCatching {
            json.decodeFromString(NonceStoreSnapshot.serializer(), raw)
        }.getOrElse { NonceStoreSnapshot() }
    }
}

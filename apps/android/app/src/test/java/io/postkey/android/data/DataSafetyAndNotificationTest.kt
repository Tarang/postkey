package io.postkey.android.data

import io.postkey.android.FakeKeystoreBackend
import io.postkey.android.FakePostkeyCoreBridge
import io.postkey.android.bridge.AuthLogHead
import io.postkey.android.security.DeviceKeyManager
import io.postkey.android.security.InMemoryVaultBlobStorage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class DataSafetyAndNotificationTest {

    @Test
    fun `FCM notification policy strips all sensitive fields and exposes ZERO Approve action buttons`() {
        val hostilePushData = mapOf(
            "title" to "Approve 5000 USDC to 0xEvil",
            "body" to "Click Approve Now!",
            "amount" to "5000 USDC",
            "recipient" to "0x1234567890abcdef1234567890abcdef12345678",
            "request_code" to "74-FOX-BLUE",
            "action" to "approve"
        )
        val spec = PushNotificationPolicy.buildGenericNotificationSpec(hostilePushData)

        assertEquals("Postkey", spec.title)
        assertEquals("New Postkey approval request", spec.body)
        assertTrue(spec.actionButtons.isEmpty())
        assertFalse(spec.body.contains("USDC"))
        assertFalse(spec.body.contains("0x"))
        assertFalse(spec.body.contains("74-FOX-BLUE"))
    }

    @Test
    fun `LocalNonceManager blocks auto-retry on SUBMISSION_UNKNOWN until reconciled on-chain`() {
        val storage = InMemoryVaultBlobStorage()
        val mgr = LocalNonceManager(storage)
        val pocket = "0x111122223333444455556666777788889999AaBb"

        val n0 = mgr.reserveNonce(pocket, 84532L, onChainPendingNonce = 5L, approvalId = "appr_1")
        assertEquals(5L, n0)

        mgr.markSubmissionUnknown(pocket, 84532L, "appr_1", nonce = 5L, txHash = "0x" + "aa".repeat(32))

        // Attempting to allocate a fresh nonce while SUBMISSION_UNKNOWN is active MUST fail!
        try {
            mgr.reserveNonce(pocket, 84532L, onChainPendingNonce = 5L, approvalId = "appr_2")
            fail("Expected IllegalStateException preventing double-spend retry during SUBMISSION_UNKNOWN")
        } catch (_: IllegalStateException) {
            // expected
        }

        // Still not mined -> keep waiting, do NOT retry!
        assertEquals(
            ReconciliationAction.KEEP_WAITING_DO_NOT_RETRY,
            mgr.reconcileObservedChainState(pocket, 84532L, receiptStatusHex = null, onChainLatestNonce = 5L)
        )

        // Receipt confirms inclusion ("0x1") -> releases slot and advances expected nonce to 6
        assertEquals(
            ReconciliationAction.FINALIZED_RELEASE_NONCE,
            mgr.reconcileObservedChainState(pocket, 84532L, receiptStatusHex = "0x1", onChainLatestNonce = 6L)
        )
        val n1 = mgr.reserveNonce(pocket, 84532L, onChainPendingNonce = 6L, approvalId = "appr_2")
        assertEquals(6L, n1)
    }

    @Test
    fun `AuthorizationLogStore verifies SHA-256 hash chain, detects tampering, and prevents Worker head rollback`() {
        val storage = InMemoryVaultBlobStorage()
        val store = AuthorizationLogStore(storage)
        val ks = FakeKeystoreBackend()
        val bridge = FakePostkeyCoreBridge()
        val devMgr = DeviceKeyManager(ks, storage, bridge)

        val e1 = store.append("APPROVAL_REJECTED", approvalId = "a_1", details = "USER_REJECTED", timestampSec = 1000L)
        val e2 = store.append("PANIC_FREEZE_LOCAL", details = "Lost phone", timestampSec = 1010L)

        assertEquals(AuthorizationLogStore.GENESIS_HASH, e1.prevHash)
        assertEquals(e1.entryHash, e2.prevHash)
        assertTrue(store.verifyChainIntegrity())

        // Verify valid Worker signed head seq 5
        assertTrue(
            store.verifyAndRecordWorkerHead(
                workerHead = AuthLogHead(seq = 5L, eventHash = "hash_5", workerSignature = "valid_lamps_sig"),
                workerId = "wrk_1",
                workerEd25519Hex = "ed_pub",
                workerMldsa65Hex = "ml_pub",
                deviceKeyManager = devMgr
            )
        )

        // Worker rollback attack (seq 4 < 5) MUST fail!
        assertFalse(
            store.verifyAndRecordWorkerHead(
                workerHead = AuthLogHead(seq = 4L, eventHash = "hash_4", workerSignature = "valid_lamps_sig"),
                workerId = "wrk_1",
                workerEd25519Hex = "ed_pub",
                workerMldsa65Hex = "ml_pub",
                deviceKeyManager = devMgr
            )
        )

        // Worker fork attack (same seq 5 with different hash) MUST fail!
        assertFalse(
            store.verifyAndRecordWorkerHead(
                workerHead = AuthLogHead(seq = 5L, eventHash = "forked_hash_5", workerSignature = "valid_lamps_sig"),
                workerId = "wrk_1",
                workerEd25519Hex = "ed_pub",
                workerMldsa65Hex = "ml_pub",
                deviceKeyManager = devMgr
            )
        )

        // Tamper with stored JSON on disk and reload -> verifyChainIntegrity() MUST return false!
        val raw = storage.readString("local_auth_log_v1")!!
        storage.writeString("local_auth_log_v1", raw.replace("USER_REJECTED", "TAMPERED_REASON"))
        val reloaded = AuthorizationLogStore(storage)
        assertFalse(reloaded.verifyChainIntegrity())
    }

    @Test
    fun `DirectBroadcastClient persists per-chain RPC and self-hosted SwapGuard config and rejects zero or EntryPoint addresses`() {
        val storage = InMemoryVaultBlobStorage()
        val client = DirectBroadcastClient(storage = storage)
        val baseCfg = client.getConfig(8453L)

        // Reject zero address as SwapGuard (#79 Finding 4)
        try {
            client.updateChainConfig(baseCfg.copy(swapGuardAddress = "0x0000000000000000000000000000000000000000"))
            fail("Expected zero SwapGuard address to be rejected")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        // Reject ERC-4337 EntryPoint v0.7 as SwapGuard (#79 Finding 4)
        try {
            client.updateChainConfig(baseCfg.copy(swapGuardAddress = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"))
            fail("Expected EntryPoint v0.7 SwapGuard address to be rejected")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        // Reject non-HTTPS RPC URL
        try {
            client.updateChainConfig(baseCfg.copy(primaryRpcUrl = "http://insecure.rpc.example"))
            fail("Expected cleartext RPC URL to be rejected")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        // Valid self-hosted RPC + SwapGuard persists across restarts
        val customGuard = "0x5555666677778888999900001111222233334444"
        client.updateChainConfig(
            baseCfg.copy(
                primaryRpcUrl = "https://my-selfhosted-base.example/rpc",
                swapGuardAddress = customGuard
            )
        )

        val reloadedClient = DirectBroadcastClient(storage = storage)
        val persisted = reloadedClient.getConfig(8453L)
        assertEquals("https://my-selfhosted-base.example/rpc", persisted.primaryRpcUrl)
        assertEquals(customGuard, persisted.swapGuardAddress)
    }
}

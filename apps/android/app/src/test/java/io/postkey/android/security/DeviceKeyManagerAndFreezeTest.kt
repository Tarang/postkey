package io.postkey.android.security

import io.postkey.android.FakeBiometricCryptoRunner
import io.postkey.android.FakeKeystoreBackend
import io.postkey.android.FakePostkeyCoreBridge
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class DeviceKeyManagerAndFreezeTest {

    @Test
    fun `device-kem and device-auth operate without biometric spending unlock and support forward-secret rotation`() {
        val ks = FakeKeystoreBackend(strongBoxAvailable = true)
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val deviceManager = DeviceKeyManager(ks, storage, bridge)

        val initialPubs = deviceManager.ensureProvisioned()
        assertEquals(1L, initialPubs.kemKeyVersion)
        assertTrue(ks.hasKey(DeviceKeyManager.DEVICE_WRAP_KEY_ALIAS))
        // Spending key alias was NEVER touched or created!
        assertFalse(ks.hasKey(SpendingKeyManager.EOA_SPENDING_WRAP_KEY_ALIAS))
        assertFalse(ks.hasKey(SpendingKeyManager.SMART_ACCOUNT_P256_KEY_ALIAS))

        // Signing HTTP device auth works without touching spending keys
        val sig = deviceManager.withDeviceIdentity { handle ->
            handle.signDeviceHttpRequest(
                method = "POST",
                pathAndQuery = "/v1/device/freeze",
                bodyBytes = """{"frozen":true}""".toByteArray(),
                workerId = "wrk_01",
                timestampSec = 1766620800L,
                nonce = "nonce1234567890abcdef"
            )
        }
        assertTrue(sig.startsWith("lamps_sig_POST"))

        // Rotate device-kem for forward secrecy
        val rotated = deviceManager.rotateDeviceKem()
        assertEquals(2L, rotated.kemKeyVersion)
        assertNotEquals(initialPubs.deviceKemPubX25519, rotated.deviceKemPubX25519)
        assertNotEquals(initialPubs.deviceKemPubMlkem768, rotated.deviceKemPubMlkem768)

        // Wipe device identity (for replacement/revocation) generates fresh deviceId on re-provision
        deviceManager.wipeDeviceIdentity()
        assertFalse(ks.hasKey(DeviceKeyManager.DEVICE_WRAP_KEY_ALIAS))
        val replacement = deviceManager.ensureProvisioned()
        assertNotEquals(initialPubs.deviceId, replacement.deviceId)
    }

    @Test
    fun `offline local Panic Freeze and Agent Mute refuse signing BEFORE biometric prompt`() = runTest {
        val ks = FakeKeystoreBackend(strongBoxAvailable = true)
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val bio = FakeBiometricCryptoRunner()
        val safety = LocalSafetyStore(storage)
        val manager = SpendingKeyManager(ks, storage, bridge)

        manager.provisionStandardEoaPocket("recovery-pass-offline-test".toCharArray(), bio)
        val promptsAfterProvision = bio.totalPrompts

        // Engage local Panic Freeze completely offline
        safety.engageLocalPanicFreeze("Lost laptop")
        assertTrue(safety.isLocallyFrozen)

        try {
            manager.withUnlockedEoaSpendingHandle(
                safetyStore = safety,
                agentId = "claude",
                promptTitle = "Approve",
                promptSubtitle = "Should be blocked",
                biometricRunner = bio
            ) { it.address() }
            fail("Expected WalletLocallyFrozen")
        } catch (_: HardwareSecurityException.WalletLocallyFrozen) {
            // Biometric prompt MUST NOT have been invoked while frozen!
            assertEquals(promptsAfterProvision, bio.totalPrompts)
        }

        // Lift freeze and mute specific agent offline
        safety.clearLocalPanicFreeze()
        safety.setAgentMuted("rogue-bot", muted = true)
        assertTrue(safety.isAgentMuted("rogue-bot"))

        try {
            manager.withUnlockedEoaSpendingHandle(
                safetyStore = safety,
                agentId = "rogue-bot",
                promptTitle = "Approve",
                promptSubtitle = "Should be blocked",
                biometricRunner = bio
            ) { it.address() }
            fail("Expected AgentLocallyMuted")
        } catch (_: HardwareSecurityException.AgentLocallyMuted) {
            assertEquals(promptsAfterProvision, bio.totalPrompts)
        }

        // Track pending broadcast tx for Residual Risk Warning during Panic Freeze
        safety.recordPendingBroadcastTx(
            PendingBroadcastTx(
                approvalId = "appr_1",
                txHash = "0x" + "ff".repeat(32),
                chainId = 84532L,
                nonce = 4L,
                state = "SUBMITTED",
                submittedAtEpochSec = 1766620800L
            )
        )
        assertEquals(1, safety.state.pendingBroadcastTxs.size)
        safety.markBroadcastTxFinalized("appr_1")
        assertTrue(safety.state.pendingBroadcastTxs.isEmpty())
    }

    @Test
    fun `LocalSafetyStore fails CLOSED into Panic Freeze when persisted blob is corrupted or tampered`() {
        val storage = InMemoryVaultBlobStorage()
        storage.writeString("local_safety_state_v1", "{corrupted_json_tamper")

        val reloaded = LocalSafetyStore(storage)
        assertTrue(reloaded.isLocallyFrozen)
        assertTrue(reloaded.state.freezeReason!!.contains("fail-closed"))
    }
}

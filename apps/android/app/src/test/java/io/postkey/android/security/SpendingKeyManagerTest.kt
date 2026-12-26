package io.postkey.android.security

import io.postkey.android.FakeBiometricCryptoRunner
import io.postkey.android.FakeKeystoreBackend
import io.postkey.android.FakePostkeyCoreBridge
import io.postkey.android.TestAssetLoader
import io.postkey.android.bridge.PocketMode
import io.postkey.android.bridge.SmartAccountCreate2
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.math.BigInteger

class SpendingKeyManagerTest {

    @Test
    fun `standard EOA uses StrongBox, locks Receive until backup verified, then purges plaintext recovery kit`() = runTest {
        val ks = FakeKeystoreBackend(strongBoxAvailable = true)
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val bio = FakeBiometricCryptoRunner()
        val manager = SpendingKeyManager(ks, storage, bridge)

        val pass = "correct-horse-battery-staple".toCharArray()
        val generated = manager.provisionStandardEoaPocket(pass, bio)

        assertTrue(pass.all { it == '\u0000' })
        assertEquals(HardwareSecurityLevel.STRONGBOX, manager.hardwareSecurityLevel)
        assertFalse(manager.shouldShowTeeFallbackBadge)
        assertEquals(1, bio.cipherPromptCount)
        assertFalse(manager.isFundingUnlocked)
        assertNotNull(manager.currentRecord!!.pendingRecoveryKitJson)

        // Wrong passphrase must NOT unlock funding
        assertFalse(manager.verifyStandardBackupBeforeFunding(generated.recoveryKitJson, "wrong-pass".toCharArray()))
        assertFalse(manager.isFundingUnlocked)

        // Correct passphrase unlocks funding AND immediately purges plaintext recoveryKitJson from disk!
        assertTrue(
            manager.verifyStandardBackupBeforeFunding(
                generated.recoveryKitJson,
                "correct-horse-battery-staple".toCharArray()
            )
        )
        assertTrue(manager.isFundingUnlocked)
        assertNull(manager.currentRecord!!.pendingRecoveryKitJson)

        // Biometric on-demand re-export still works without storing plaintext back to disk
        val safety = LocalSafetyStore(storage)
        val reExported = manager.exportRecoveryKitOnDemand("new-export-pass-123".toCharArray(), safety, bio)
        assertTrue(reExported.contains("postkey-recovery/v1"))
        assertNull(manager.currentRecord!!.pendingRecoveryKitJson)
    }

    @Test
    fun `StrongBoxUnavailable falls back explicitly to TEE and surfaces persistent TEE badge`() = runTest {
        val ks = FakeKeystoreBackend(strongBoxAvailable = false)
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val bio = FakeBiometricCryptoRunner()
        val manager = SpendingKeyManager(ks, storage, bridge)

        manager.provisionStandardEoaPocket("super-secret-recovery-123".toCharArray(), bio)

        assertEquals(HardwareSecurityLevel.TEE_FALLBACK, manager.hardwareSecurityLevel)
        assertTrue(manager.shouldShowTeeFallbackBadge)
        assertEquals("TEE (No StrongBox)", manager.hardwareSecurityLevel.badgeLabel)
        assertTrue(manager.hardwareSecurityLevel.requiresWarningBadge)
    }

    @Test
    fun `software-only keystore is strictly rejected and key is deleted`() = runTest {
        val ks = FakeKeystoreBackend(strongBoxAvailable = true, reportSoftwareOnly = true)
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val bio = FakeBiometricCryptoRunner()
        val manager = SpendingKeyManager(ks, storage, bridge)

        try {
            manager.provisionStandardEoaPocket("super-secret-recovery-123".toCharArray(), bio)
            fail("Expected SoftwareKeystoreRejected")
        } catch (_: HardwareSecurityException.SoftwareKeystoreRejected) {
            assertFalse(ks.hasKey(SpendingKeyManager.EOA_SPENDING_WRAP_KEY_ALIAS))
            assertFalse(manager.isProvisioned)
        }
    }

    @Test
    fun `KeyPermanentlyInvalidatedException triggers explicit recovery state and can restore from Recovery Kit`() = runTest {
        val ks = FakeKeystoreBackend(strongBoxAvailable = true)
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val bio = FakeBiometricCryptoRunner()
        val safety = LocalSafetyStore(storage)
        val manager = SpendingKeyManager(ks, storage, bridge)

        val generated = manager.provisionStandardEoaPocket("my-recovery-passphrase-99".toCharArray(), bio)
        assertTrue(
            manager.verifyStandardBackupBeforeFunding(
                generated.recoveryKitJson,
                "my-recovery-passphrase-99".toCharArray()
            )
        )

        ks.forceKeyInvalidated = true
        try {
            manager.withUnlockedEoaSpendingHandle(
                safetyStore = safety,
                agentId = "claude",
                promptTitle = "Approve",
                promptSubtitle = "Test",
                biometricRunner = bio
            ) { it.address() }
            fail("Expected SpendingKeyPermanentlyInvalidated")
        } catch (e: HardwareSecurityException.SpendingKeyPermanentlyInvalidated) {
            assertEquals(PocketMode.EOA, e.pocketMode)
            assertTrue(manager.currentRecord!!.isKeyPermanentlyInvalidated)
            assertFalse(manager.isFundingUnlocked)
        }

        ks.forceKeyInvalidated = false
        val recovered = manager.recoverStandardEoaFromRecoveryKit(
            recoveryKitJson = generated.recoveryKitJson,
            passphrase = "my-recovery-passphrase-99".toCharArray(),
            biometricRunner = bio
        )
        assertFalse(recovered.isKeyPermanentlyInvalidated)
        assertTrue(manager.isFundingUnlocked)
        assertEquals(generated.address, recovered.pocketAddress)
        assertNull(recovered.pendingRecoveryKitJson)
    }

    @Test
    fun `ephemeral wrappingKey32 is zeroed immediately after unsealing opaque handle`() = runTest {
        val ks = FakeKeystoreBackend(strongBoxAvailable = true)
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val bio = FakeBiometricCryptoRunner()
        val safety = LocalSafetyStore(storage)
        val manager = SpendingKeyManager(ks, storage, bridge)

        manager.provisionStandardEoaPocket("my-recovery-passphrase-99".toCharArray(), bio)

        val addr = manager.withUnlockedEoaSpendingHandle(
            safetyStore = safety,
            agentId = "agent-1",
            promptTitle = "Sign",
            promptSubtitle = "Test",
            biometricRunner = bio
        ) { handle ->
            val capturedKey = bridge.lastUnsealWrappingKeyRef
            assertNotNull(capturedKey)
            assertTrue(capturedKey!!.all { it == 0.toByte() })
            handle.address()
        }
        assertEquals(bridge.testPocketAddress, addr)
    }

    @Test
    fun `SmartAccountCreate2 matches #18 golden vector byte-for-byte and rejects placeholder factories`() {
        val creationCodeHex = TestAssetLoader.loadSmartAccountCreationCodeHex()
        val derived = SmartAccountCreate2.deriveCounterfactualAccount(
            creationCodeHex = creationCodeHex,
            factoryAddress = "0x1111111111111111111111111111111111111111",
            ownerQxHex = "0xf5f575814f8c325815314c6bbb0ede7a02b1f565f5ac06cd777d56e91f15b85e",
            ownerQyHex = "0xfe94d15003c6dc6eb197c4a6fb6ef8c00ded57c03610e58716dc3d3696e10edd",
            recoveryOwnerAddress = "0x1ED6e200000000000000000000000000000057a9",
            recoveryDelaySec = 0L,
            userSaltBytes32Hex = "0x0000000000000000000000000000000000000000000000000000000000000000"
        )
        assertEquals(
            "0x4d271253650435c767b3c8888365451b4fdcc1765bd12fb3a944a8ce2bb855db",
            derived.create2SaltHex
        )
        assertEquals(
            "0xa67c6b8c28b3eae94ce1379b55d5276176c0457b41e38c278bd069318cd1060c",
            derived.initCodeHashHex
        )
        assertEquals(
            "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1",
            derived.predictedAddress
        )

        // Placeholder factory addresses MUST be rejected!
        for (badFactory in listOf(
            "0x0000000000000000000000000000000000000000",
            "0x000000000000000000000000000000000000F4C7",
            "0x000000000000000000000000000000000000FACA"
        )) {
            try {
                SmartAccountCreate2.validateFactoryAddress(badFactory)
                fail("Expected IllegalArgumentException for placeholder factory $badFactory")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
    }

    @Test
    fun `smart pocket Option A derives CREATE2 address AFTER StrongBox P-256 keygen and signs 121B preimage with low-s`() = runTest {
        val ks = FakeKeystoreBackend(strongBoxAvailable = false)
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val bio = FakeBiometricCryptoRunner()
        val safety = LocalSafetyStore(storage)
        val manager = SpendingKeyManager(ks, storage, bridge)

        val validFactory = "0x1111111111111111111111111111111111111111"
        val validSalt = "0x0000000000000000000000000000000000000000000000000000000000000001"

        // Zero backup owner rejected
        try {
            manager.provisionSmartAccountPocket(
                backupOwnerLedgerAddress = "0x0000000000000000000000000000000000000000",
                factoryAddress = validFactory,
                recoveryDelaySec = 0L,
                accountSaltHex = validSalt
            )
            fail("Expected InvalidBackupOwnerAddress")
        } catch (_: HardwareSecurityException.InvalidBackupOwnerAddress) {
            // expected
        }

        // Short / non-bytes32 salt rejected
        try {
            manager.provisionSmartAccountPocket(
                backupOwnerLedgerAddress = "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01",
                factoryAddress = validFactory,
                recoveryDelaySec = 0L,
                accountSaltHex = "0x01"
            )
            fail("Expected IllegalArgumentException for non-bytes32 salt")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        val ledgerAddress = "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01"
        val rec = manager.provisionSmartAccountPocket(
            backupOwnerLedgerAddress = ledgerAddress,
            factoryAddress = validFactory,
            recoveryDelaySec = 3600L,
            accountSaltHex = validSalt
        )

        assertEquals(PocketMode.SMART_ACCOUNT, rec.pocketMode)
        assertEquals(HardwareSecurityLevel.TEE_FALLBACK, rec.hardwareSecurityLevel)
        assertTrue(manager.shouldShowTeeFallbackBadge)
        assertEquals(ledgerAddress, rec.backupOwnerAddress)
        assertEquals(3600L, rec.recoveryDelaySec)

        // Derived address MUST match deterministic CREATE2 of the generated P-256 (x, y)!
        val recomputed = bridge.computeSmartAccountAddress(
            factoryAddress = validFactory,
            ownerQxHex = rec.smartP256PubXHex!!,
            ownerQyHex = rec.smartP256PubYHex!!,
            recoveryOwnerAddress = ledgerAddress,
            recoveryDelaySec = 3600L,
            userSaltBytes32Hex = validSalt
        )
        assertEquals(recomputed.predictedAddress, rec.pocketAddress)

        // Sign exact 121-byte PostkeySmartAccount.sol UserOp preimage via SHA256withECDSA
        val preimage121 = P256SignatureCodec.buildUserOpSigningPreimage(
            chainId = 84532L,
            accountAddress = rec.pocketAddress,
            entryPointAddress = SmartAccountCreate2.CANONICAL_ENTRYPOINT_V07,
            userOpHashHex = "0x" + "ab".repeat(32)
        )
        assertEquals(121, preimage121.size)

        val sig = manager.signSmartAccountP256(
            preimageBytes = preimage121,
            safetyStore = safety,
            agentId = "claude",
            promptTitle = "Sign UserOp",
            promptSubtitle = "SwapGuard",
            biometricRunner = bio
        )
        assertEquals(1, bio.signaturePromptCount)
        assertEquals(66, sig.rHex.length)
        assertEquals(66, sig.sHex.length)

        val wireSigHex = P256SignatureCodec.encodeSmartAccountUserOpSignatureHex(sig)
        assertTrue(wireSigHex.startsWith("0x01"))
        assertEquals(2 + 65 * 2, wireSigHex.length)

        val sBig = BigInteger(sig.sHex.removePrefix("0x"), 16)
        assertTrue(sBig <= P256SignatureCodec.P256_HALF_N)
    }

    @Test
    fun `P256SignatureCodec flips high-s malleability scalar to canonical low-s`() {
        val highS = P256SignatureCodec.P256_N.subtract(BigInteger.valueOf(42))
        val norm = P256SignatureCodec.normalizeLowS(BigInteger.valueOf(12345), highS)
        val normalizedS = BigInteger(norm.sHex.removePrefix("0x"), 16)
        assertEquals(BigInteger.valueOf(42), normalizedS)
        assertTrue(normalizedS <= P256SignatureCodec.P256_HALF_N)
    }

    @Test
    fun `clearUnverifiedPocket resets unverified setup but strictly refuses to clear verified pocket`() = runTest {
        val ks = FakeKeystoreBackend(strongBoxAvailable = true)
        val storage = InMemoryVaultBlobStorage()
        val bridge = FakePostkeyCoreBridge()
        val bio = FakeBiometricCryptoRunner()
        val manager = SpendingKeyManager(ks, storage, bridge)

        manager.provisionStandardEoaPocket("strong-passphrase-123".toCharArray(), bio)
        assertFalse(manager.currentRecord!!.backupVerified)
        assertTrue(manager.isProvisioned)

        // Unverified pre-funding pocket can be cleared to Start Over (#144.2)
        assertTrue(manager.clearUnverifiedPocket())
        assertFalse(manager.isProvisioned)
        assertFalse(ks.hasKey(SpendingKeyManager.EOA_SPENDING_WRAP_KEY_ALIAS))

        // Once backup is verified, clearUnverifiedPocket MUST strictly refuse!
        val created = manager.provisionStandardEoaPocket("strong-passphrase-456".toCharArray(), bio)
        assertTrue(manager.verifyStandardBackupBeforeFunding(created.recoveryKitJson, "strong-passphrase-456".toCharArray()))
        assertTrue(manager.isFundingUnlocked)
        assertFalse(manager.clearUnverifiedPocket())
        assertTrue(manager.isProvisioned)
        assertTrue(ks.hasKey(SpendingKeyManager.EOA_SPENDING_WRAP_KEY_ALIAS))
    }
}

package io.postkey.android.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import io.postkey.android.bridge.PocketMode
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Abstraction over AndroidKeyStore operations so hardware security policy, StrongBox->TEE
 * fallback inspection, software keystore rejection, and `KeyPermanentlyInvalidatedException`
 * recovery flows can be exhaustively verified in deterministic JVM unit tests while delegating
 * directly to AndroidKeyStore on real devices.
 */
interface KeystoreBackend {
    fun generateSpendingAesKey(alias: String, requireStrongBox: Boolean): HardwareSecurityLevel
    fun generateSmartAccountP256Key(
        alias: String,
        requireStrongBox: Boolean
    ): Pair<P256PublicKeyCoords, HardwareSecurityLevel>

    fun generateDeviceBindingAesKey(alias: String): HardwareSecurityLevel
    fun inspectKeySecurityLevel(alias: String, isEcKey: Boolean): HardwareSecurityLevel

    fun initSpendingEncryptCipher(alias: String): Cipher
    fun initSpendingDecryptCipher(alias: String, iv: ByteArray): Cipher
    fun initSmartAccountSignSignature(alias: String): Signature

    fun encryptWithDeviceKey(alias: String, plaintext: ByteArray): AesGcmCiphertext
    fun decryptWithDeviceKey(alias: String, encrypted: AesGcmCiphertext): ByteArray

    fun hasKey(alias: String): Boolean
    fun deleteKey(alias: String)
}

class AndroidKeyStoreBackend : KeystoreBackend {

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORM = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
    }

    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    override fun generateSpendingAesKey(alias: String, requireStrongBox: Boolean): HardwareSecurityLevel {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            // Strict per-use biometric authentication (timeout = 0, STRONG biometry only)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setRandomizedEncryptionRequired(true)
            .setIsStrongBoxBacked(requireStrongBox)
            .build()

        val secretKey = try {
            keyGenerator.init(spec)
            keyGenerator.generateKey()
        } catch (e: StrongBoxUnavailableException) {
            throw HardwareSecurityException.StrongBoxUnavailable(e)
        } catch (e: Exception) {
            if (requireStrongBox && isStrongBoxUnavailableCause(e)) {
                throw HardwareSecurityException.StrongBoxUnavailable(e)
            }
            throw e
        }

        val verifiedLevel = inspectSecretKeyInfo(alias, secretKey, requestedStrongBox = requireStrongBox)
        if (verifiedLevel == HardwareSecurityLevel.SOFTWARE_REJECTED) {
            deleteKey(alias)
            throw HardwareSecurityException.SoftwareKeystoreRejected(alias, verifiedLevel.badgeLabel)
        }
        return verifiedLevel
    }

    override fun generateSmartAccountP256Key(
        alias: String,
        requireStrongBox: Boolean
    ): Pair<P256PublicKeyCoords, HardwareSecurityLevel> {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            // SHA-256 digest matches PostkeySmartAccount.sol (#15) 121-byte preimage + StrongBox KeyMint support
            .setDigests(KeyProperties.DIGEST_SHA256)
            // Strict per-use biometric authentication (timeout = 0, STRONG biometry only)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setIsStrongBoxBacked(requireStrongBox)
            .build()

        val keyPair = try {
            kpg.initialize(spec)
            kpg.generateKeyPair()
        } catch (e: StrongBoxUnavailableException) {
            throw HardwareSecurityException.StrongBoxUnavailable(e)
        } catch (e: Exception) {
            if (requireStrongBox && isStrongBoxUnavailableCause(e)) {
                throw HardwareSecurityException.StrongBoxUnavailable(e)
            }
            throw e
        }

        val verifiedLevel = inspectPrivateKeyInfo(alias, keyPair.private, requestedStrongBox = requireStrongBox)
        if (verifiedLevel == HardwareSecurityLevel.SOFTWARE_REJECTED) {
            deleteKey(alias)
            throw HardwareSecurityException.SoftwareKeystoreRejected(alias, verifiedLevel.badgeLabel)
        }

        val ecPub = keyPair.public as ECPublicKey
        val coords = P256PublicKeyCoords(
            xHex = "0x" + P256SignatureCodec.toFixed32BytesHex(ecPub.w.affineX),
            yHex = "0x" + P256SignatureCodec.toFixed32BytesHex(ecPub.w.affineY)
        )
        return coords to verifiedLevel
    }

    override fun generateDeviceBindingAesKey(alias: String): HardwareSecurityLevel {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        // Strict key separation: NO per-use biometric gate so inbox polling, Reject, Agent Mute,
        // and Panic Freeze execute immediately without touching spending keys.
        // Unlocked device required matches iOS AfterFirstUnlockThisDeviceOnly semantics.
        val specBuilder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(false)
            .setUnlockedDeviceRequired(true)
            .setRandomizedEncryptionRequired(true)

        return try {
            keyGenerator.init(specBuilder.setIsStrongBoxBacked(true).build())
            val key = keyGenerator.generateKey()
            inspectSecretKeyInfo(alias, key, requestedStrongBox = true)
        } catch (_: Exception) {
            keyGenerator.init(specBuilder.setIsStrongBoxBacked(false).build())
            val key = keyGenerator.generateKey()
            inspectSecretKeyInfo(alias, key, requestedStrongBox = false)
        }
    }

    override fun inspectKeySecurityLevel(alias: String, isEcKey: Boolean): HardwareSecurityLevel {
        val ks = loadKeyStore()
        if (!ks.containsAlias(alias)) return HardwareSecurityLevel.UNINITIALIZED
        return if (isEcKey) {
            val priv = ks.getKey(alias, null) as? PrivateKey ?: return HardwareSecurityLevel.UNINITIALIZED
            inspectPrivateKeyInfo(alias, priv, requestedStrongBox = false)
        } else {
            val secret = ks.getKey(alias, null) as? SecretKey ?: return HardwareSecurityLevel.UNINITIALIZED
            inspectSecretKeyInfo(alias, secret, requestedStrongBox = false)
        }
    }

    override fun initSpendingEncryptCipher(alias: String): Cipher {
        val ks = loadKeyStore()
        val key = ks.getKey(alias, null) as? SecretKey
            ?: throw HardwareSecurityException.KeyNotProvisioned(alias)
        return try {
            Cipher.getInstance(AES_GCM_TRANSFORM).apply {
                init(Cipher.ENCRYPT_MODE, key)
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw HardwareSecurityException.SpendingKeyPermanentlyInvalidated(alias, PocketMode.EOA, e)
        }
    }

    override fun initSpendingDecryptCipher(alias: String, iv: ByteArray): Cipher {
        val ks = loadKeyStore()
        val key = ks.getKey(alias, null) as? SecretKey
            ?: throw HardwareSecurityException.KeyNotProvisioned(alias)
        return try {
            Cipher.getInstance(AES_GCM_TRANSFORM).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw HardwareSecurityException.SpendingKeyPermanentlyInvalidated(alias, PocketMode.EOA, e)
        }
    }

    override fun initSmartAccountSignSignature(alias: String): Signature {
        val ks = loadKeyStore()
        val privateKey = ks.getKey(alias, null) as? PrivateKey
            ?: throw HardwareSecurityException.KeyNotProvisioned(alias)
        return try {
            // Always use SHA256withECDSA matching PostkeySmartAccount.sol (#15) & StrongBox KeyMint
            Signature.getInstance("SHA256withECDSA").apply {
                initSign(privateKey)
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw HardwareSecurityException.SpendingKeyPermanentlyInvalidated(alias, PocketMode.SMART_ACCOUNT, e)
        }
    }

    override fun encryptWithDeviceKey(alias: String, plaintext: ByteArray): AesGcmCiphertext {
        val ks = loadKeyStore()
        val key = ks.getKey(alias, null) as? SecretKey
            ?: throw HardwareSecurityException.KeyNotProvisioned(alias)
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val ct = cipher.doFinal(plaintext)
        return AesGcmCiphertext(iv = cipher.iv.copyOf(), ciphertext = ct)
    }

    override fun decryptWithDeviceKey(alias: String, encrypted: AesGcmCiphertext): ByteArray {
        val ks = loadKeyStore()
        val key = ks.getKey(alias, null) as? SecretKey
            ?: throw HardwareSecurityException.KeyNotProvisioned(alias)
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORM)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, encrypted.iv))
        return cipher.doFinal(encrypted.ciphertext)
    }

    override fun hasKey(alias: String): Boolean = loadKeyStore().containsAlias(alias)

    override fun deleteKey(alias: String) {
        val ks = loadKeyStore()
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias)
        }
    }

    private fun inspectSecretKeyInfo(
        alias: String,
        key: SecretKey,
        requestedStrongBox: Boolean
    ): HardwareSecurityLevel {
        val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
        val keyInfo = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
        return mapKeyInfoToLevel(keyInfo, requestedStrongBox)
    }

    private fun inspectPrivateKeyInfo(
        alias: String,
        key: PrivateKey,
        requestedStrongBox: Boolean
    ): HardwareSecurityLevel {
        val factory = KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
        val keyInfo = factory.getKeySpec(key, KeyInfo::class.java)
        return mapKeyInfoToLevel(keyInfo, requestedStrongBox)
    }

    @Suppress("DEPRECATION")
    private fun mapKeyInfoToLevel(keyInfo: KeyInfo, requestedStrongBox: Boolean): HardwareSecurityLevel {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (keyInfo.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> HardwareSecurityLevel.STRONGBOX
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> HardwareSecurityLevel.TEE_FALLBACK
                else -> HardwareSecurityLevel.SOFTWARE_REJECTED
            }
        } else {
            if (!keyInfo.isInsideSecureHardware) {
                HardwareSecurityLevel.SOFTWARE_REJECTED
            } else if (requestedStrongBox) {
                HardwareSecurityLevel.STRONGBOX
            } else {
                HardwareSecurityLevel.TEE_FALLBACK
            }
        }
    }

    private fun isStrongBoxUnavailableCause(t: Throwable?): Boolean {
        var cur = t
        while (cur != null) {
            if (cur is StrongBoxUnavailableException) return true
            if (cur.javaClass.simpleName.contains("StrongBoxUnavailable", ignoreCase = true)) return true
            cur = cur.cause
        }
        return false
    }
}

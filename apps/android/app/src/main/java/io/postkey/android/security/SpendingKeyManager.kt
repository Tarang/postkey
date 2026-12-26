package io.postkey.android.security

import io.postkey.android.bridge.AntiPoisoningFormatter
import io.postkey.android.bridge.GeneratedPocketResult
import io.postkey.android.bridge.OpaqueSpendingKeyHandle
import io.postkey.android.bridge.PocketMode
import io.postkey.android.bridge.PostkeyCoreBridge
import io.postkey.android.bridge.SignedTxResult
import io.postkey.android.bridge.SmartAccountCreate2
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.security.SecureRandom
import java.util.Arrays
import java.util.Base64

@Serializable
data class SpendingPocketRecord(
    val pocketMode: PocketMode,
    val pocketAddress: String,
    val hardwareSecurityLevel: HardwareSecurityLevel,
    val backupVerified: Boolean,
    val isKeyPermanentlyInvalidated: Boolean = false,
    // Option B (Standard Pocket EOA): StrongBox/TEE AES-256-GCM wrapped ephemeral key + Rust sealed blob
    val wrappedKeyIvB64: String? = null,
    val wrappedKeyCiphertextB64: String? = null,
    val sealedSpendingBlobB64: String? = null,
    /**
     * Temporarily held ONLY during initial pre-funding backup verification and PURGED (`null`)
     * immediately once `backupVerified == true` (re-exported on demand via biometrics).
     */
    val pendingRecoveryKitJson: String? = null,
    val verificationChallengeIndices: List<Int> = emptyList(),
    // Option A (Smart Pocket P-256): hardware-isolated P-256 public key + Ledger Stax backup owner
    val smartP256PubXHex: String? = null,
    val smartP256PubYHex: String? = null,
    val backupOwnerAddress: String? = null,
    val factoryAddress: String? = null,
    val recoveryDelaySec: Long? = null,
    val accountSaltHex: String? = null,
    val initCodeHashHex: String? = null
)

/**
 * Hardware-backed Spending Key Manager enforcing strict separation & zero silent downgrade.
 *
 * Supports BOTH Postkey modes:
 * 1. **Standard Pocket (Option B, EOA)**:
 *    - Master entropy stays inside `PostkeyCore` opaque handle (NEVER exposed as Kotlin `ByteArray`/`String`).
 *    - Single-shot `signEip1559TxSingleShot` unseals, policy-checks, signs, and immediately drops & zeroizes.
 *    - Mandatory verified Argon2id/BIP-39 backup restore test required BEFORE funding/receive unlocks;
 *      plaintext Recovery Kit JSON is purged from local storage immediately upon verification.
 * 2. **Smart Pocket (Option A, P-256 Smart Account)**:
 *    - Non-extractable P-256 EC key generated directly inside StrongBox/TEE bound to `BiometricPrompt.CryptoObject`
 *      using `SHA256withECDSA`.
 *    - Counterfactual CREATE2 address is derived deterministically AFTER P-256 keygen via `SmartAccountCreate2`
 *      with pinned `PostkeySmartAccount` `creationCodeHash` (`0x5e2a77c9...`) — never trusts user-supplied addresses!
 *    - Explicit **Ledger Stax** backup recovery owner configuration.
 */
class SpendingKeyManager(
    private val keystore: KeystoreBackend,
    private val storage: VaultBlobStorage,
    private val bridge: PostkeyCoreBridge,
    private val secureRandom: SecureRandom = SecureRandom(),
    private val json: Json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
) {
    companion object {
        const val EOA_SPENDING_WRAP_KEY_ALIAS = "postkey_spending_wrap_v1"
        const val SMART_ACCOUNT_P256_KEY_ALIAS = "postkey_smart_p256_v1"
        private const val RECORD_STORAGE_KEY = "spending_pocket_record_v1"
        private const val ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
    }

    @Volatile
    private var cachedRecord: SpendingPocketRecord? = loadRecord()

    val currentRecord: SpendingPocketRecord?
        get() = cachedRecord

    val isProvisioned: Boolean
        get() = cachedRecord != null

    val hardwareSecurityLevel: HardwareSecurityLevel
        get() = cachedRecord?.hardwareSecurityLevel ?: HardwareSecurityLevel.UNINITIALIZED

    /**
     * True whenever the spending key is backed by hardware TEE instead of dedicated StrongBox HSM.
     * UI MUST display the persistent "TEE (No StrongBox)" security badge whenever this is true.
     */
    val shouldShowTeeFallbackBadge: Boolean
        get() = cachedRecord?.hardwareSecurityLevel == HardwareSecurityLevel.TEE_FALLBACK

    /**
     * Funding / Receive QR is strictly locked until Standard Pocket completes mandatory backup test
     * (or Smart Pocket configures a verified Ledger Stax backup owner).
     */
    val isFundingUnlocked: Boolean
        get() = cachedRecord?.let { it.backupVerified && !it.isKeyPermanentlyInvalidated } == true

    @Synchronized
    fun refreshHardwareSecurityStatus(): HardwareSecurityLevel {
        val rec = cachedRecord ?: return HardwareSecurityLevel.UNINITIALIZED
        val isEc = rec.pocketMode == PocketMode.SMART_ACCOUNT
        val alias = if (isEc) SMART_ACCOUNT_P256_KEY_ALIAS else EOA_SPENDING_WRAP_KEY_ALIAS
        val inspected = keystore.inspectKeySecurityLevel(alias, isEcKey = isEc)
        if (inspected == HardwareSecurityLevel.SOFTWARE_REJECTED) {
            throw HardwareSecurityException.SoftwareKeystoreRejected(alias, inspected.badgeLabel)
        }
        if (inspected != HardwareSecurityLevel.UNINITIALIZED && inspected != rec.hardwareSecurityLevel) {
            cachedRecord = rec.copy(hardwareSecurityLevel = inspected)
            persistRecord(cachedRecord!!)
        }
        return cachedRecord!!.hardwareSecurityLevel
    }

    /**
     * Provisions Option B (Standard Pocket EOA) with StrongBox AES-256-GCM wrapping (explicit TEE fallback)
     * and generates an Argon2id Recovery Kit. `backupVerified` starts as `false` until the user passes
     * the mandatory restore verification test.
     */
    suspend fun provisionStandardEoaPocket(
        recoveryPassphrase: CharArray,
        biometricRunner: BiometricCryptoRunner
    ): GeneratedPocketResult {
        val wrappingKey32 = ByteArray(32)
        secureRandom.nextBytes(wrappingKey32)
        try {
            val actualLevel = createHardwareKeyWithExplicitTeeFallback(
                alias = EOA_SPENDING_WRAP_KEY_ALIAS,
                createStrongBox = { keystore.generateSpendingAesKey(EOA_SPENDING_WRAP_KEY_ALIAS, true) },
                createTee = { keystore.generateSpendingAesKey(EOA_SPENDING_WRAP_KEY_ALIAS, false) }
            )

            val rawCipher = keystore.initSpendingEncryptCipher(EOA_SPENDING_WRAP_KEY_ALIAS)
            val authedCipher = biometricRunner.authenticateCipher(
                title = "Create Postkey Pocket",
                subtitle = if (actualLevel == HardwareSecurityLevel.TEE_FALLBACK) {
                    "Hardware TEE protection (No StrongBox) — bind spending key to biometrics"
                } else {
                    "StrongBox HSM protection — bind spending key to biometrics"
                },
                negativeButtonText = "Cancel",
                cipher = rawCipher
            )

            val generated = bridge.generateEoaPocketWithRecoveryKit(recoveryPassphrase, wrappingKey32)
            val wrappedKeyCt = authedCipher.doFinal(wrappingKey32)
            val iv = authedCipher.iv.copyOf()

            val record = SpendingPocketRecord(
                pocketMode = PocketMode.EOA,
                pocketAddress = generated.address,
                hardwareSecurityLevel = actualLevel,
                backupVerified = false,
                isKeyPermanentlyInvalidated = false,
                wrappedKeyIvB64 = Base64.getEncoder().encodeToString(iv),
                wrappedKeyCiphertextB64 = Base64.getEncoder().encodeToString(wrappedKeyCt),
                sealedSpendingBlobB64 = Base64.getEncoder().encodeToString(generated.sealedSpendingBlob),
                pendingRecoveryKitJson = generated.recoveryKitJson,
                verificationChallengeIndices = generated.verificationChallengeIndices
            )
            synchronized(this) {
                cachedRecord = record
                persistRecord(record)
            }
            return generated
        } finally {
            Arrays.fill(wrappingKey32, 0)
            Arrays.fill(recoveryPassphrase, '\u0000')
        }
    }

    /**
     * Mandatory pre-funding backup test for Standard Pocket (Option B).
     * Verifies offline Argon2id restore produces the exact pocket address AND immediately
     * purges plaintext `pendingRecoveryKitJson` from device storage once verified!
     */
    @Synchronized
    fun verifyStandardBackupBeforeFunding(
        recoveryKitJson: String,
        passphrase: CharArray
    ): Boolean {
        val rec = cachedRecord ?: throw HardwareSecurityException.KeyNotProvisioned(EOA_SPENDING_WRAP_KEY_ALIAS)
        return try {
            val verified = bridge.verifyRecoveryKitRestore(recoveryKitJson, passphrase, rec.pocketAddress)
            if (verified) {
                // Purge plaintext Recovery Kit JSON once user has verified offline backup (#29 Finding 5c)
                cachedRecord = rec.copy(
                    backupVerified = true,
                    pendingRecoveryKitJson = null
                )
                persistRecord(cachedRecord!!)
            }
            verified
        } finally {
            Arrays.fill(passphrase, '\u0000')
        }
    }

    /**
     * Re-exports an Argon2id Recovery Kit on demand (biometric-gated) without retaining it on disk.
     */
    suspend fun exportRecoveryKitOnDemand(
        passphrase: CharArray,
        safetyStore: LocalSafetyStore,
        biometricRunner: BiometricCryptoRunner
    ): String {
        return try {
            withUnlockedEoaSpendingHandle(
                safetyStore = safetyStore,
                agentId = null,
                promptTitle = "Export Offline Recovery Kit",
                promptSubtitle = "Authenticate to encrypt a fresh Argon2id Recovery Kit",
                biometricRunner = biometricRunner
            ) { handle ->
                handle.exportRecoveryKit(passphrase)
            }
        } finally {
            Arrays.fill(passphrase, '\u0000')
        }
    }

    /**
     * Recovers a Standard Pocket (Option B) from an offline Argon2id Recovery Kit — including
     * explicit recovery after `KeyPermanentlyInvalidatedException`. Does NOT retain plaintext kit JSON on disk.
     */
    suspend fun recoverStandardEoaFromRecoveryKit(
        recoveryKitJson: String,
        passphrase: CharArray,
        biometricRunner: BiometricCryptoRunner
    ): SpendingPocketRecord {
        val wrappingKey32 = ByteArray(32)
        secureRandom.nextBytes(wrappingKey32)
        try {
            keystore.deleteKey(EOA_SPENDING_WRAP_KEY_ALIAS)
            val actualLevel = createHardwareKeyWithExplicitTeeFallback(
                alias = EOA_SPENDING_WRAP_KEY_ALIAS,
                createStrongBox = { keystore.generateSpendingAesKey(EOA_SPENDING_WRAP_KEY_ALIAS, true) },
                createTee = { keystore.generateSpendingAesKey(EOA_SPENDING_WRAP_KEY_ALIAS, false) }
            )

            val rawCipher = keystore.initSpendingEncryptCipher(EOA_SPENDING_WRAP_KEY_ALIAS)
            val authedCipher = biometricRunner.authenticateCipher(
                title = "Restore Spending Key",
                subtitle = "Re-bind recovered pocket to hardware biometrics",
                negativeButtonText = "Cancel",
                cipher = rawCipher
            )

            val (address, sealedBlob) = bridge.restoreEoaPocketFromRecoveryKit(
                kitJson = recoveryKitJson,
                passphrase = passphrase,
                wrappingKey32 = wrappingKey32
            )
            val wrappedCt = authedCipher.doFinal(wrappingKey32)
            val iv = authedCipher.iv.copyOf()

            val record = SpendingPocketRecord(
                pocketMode = PocketMode.EOA,
                pocketAddress = address,
                hardwareSecurityLevel = actualLevel,
                backupVerified = true,
                isKeyPermanentlyInvalidated = false,
                wrappedKeyIvB64 = Base64.getEncoder().encodeToString(iv),
                wrappedKeyCiphertextB64 = Base64.getEncoder().encodeToString(wrappedCt),
                sealedSpendingBlobB64 = Base64.getEncoder().encodeToString(sealedBlob),
                pendingRecoveryKitJson = null // Never retain plaintext recovery kit on disk!
            )
            synchronized(this) {
                cachedRecord = record
                persistRecord(record)
            }
            return record
        } finally {
            Arrays.fill(wrappingKey32, 0)
            Arrays.fill(passphrase, '\u0000')
        }
    }

    /**
     * Provisions Option A (Smart Pocket — P-256 inside StrongBox/TEE + Ledger Stax backup owner).
     *
     * Security invariant (#29 Finding 3a):
     * 1. Validates Ledger Stax backup owner, non-placeholder `factoryAddress`, `recoveryDelaySec <= 30d`,
     *    and strict 32-byte `accountSaltHex`.
     * 2. Generates non-extractable P-256 key `(ownerQx, ownerQy)` inside StrongBox/TEE FIRST.
     * 3. Deterministically derives the counterfactual CREATE2 address AFTER keygen from pinned
     *    `PostkeySmartAccount` `creationCode` — NEVER accepts an unverified caller-supplied address!
     */
    @Synchronized
    fun provisionSmartAccountPocket(
        backupOwnerLedgerAddress: String,
        factoryAddress: String,
        recoveryDelaySec: Long = 0L,
        accountSaltHex: String
    ): SpendingPocketRecord {
        val cleanBackup = backupOwnerLedgerAddress.trim()
        if (!AntiPoisoningFormatter.isValidEvmAddress(cleanBackup) ||
            cleanBackup.equals(ZERO_ADDRESS, ignoreCase = true)
        ) {
            throw HardwareSecurityException.InvalidBackupOwnerAddress(backupOwnerLedgerAddress)
        }
        val validFactory = SmartAccountCreate2.validateFactoryAddress(factoryAddress)
        val validSalt = SmartAccountCreate2.validateAccountSaltBytes32(accountSaltHex)
        SmartAccountCreate2.validateRecoveryDelay(recoveryDelaySec)

        // 1. Generate hardware-isolated P-256 keypair inside StrongBox (explicit TEE fallback badge)
        val (coords, actualLevel) = try {
            keystore.generateSmartAccountP256Key(SMART_ACCOUNT_P256_KEY_ALIAS, requireStrongBox = true)
        } catch (_: HardwareSecurityException.StrongBoxUnavailable) {
            val (teeCoords, teeLevel) = keystore.generateSmartAccountP256Key(
                SMART_ACCOUNT_P256_KEY_ALIAS,
                requireStrongBox = false
            )
            if (teeLevel == HardwareSecurityLevel.SOFTWARE_REJECTED) {
                keystore.deleteKey(SMART_ACCOUNT_P256_KEY_ALIAS)
                throw HardwareSecurityException.SoftwareKeystoreRejected(
                    SMART_ACCOUNT_P256_KEY_ALIAS,
                    teeLevel.badgeLabel
                )
            }
            teeCoords to HardwareSecurityLevel.TEE_FALLBACK
        }

        // 2. Deterministically compute counterfactual CREATE2 address AFTER P-256 keygen!
        val derived = try {
            bridge.computeSmartAccountAddress(
                factoryAddress = validFactory,
                ownerQxHex = coords.xHex,
                ownerQyHex = coords.yHex,
                recoveryOwnerAddress = cleanBackup,
                recoveryDelaySec = recoveryDelaySec,
                userSaltBytes32Hex = validSalt
            )
        } catch (e: Exception) {
            keystore.deleteKey(SMART_ACCOUNT_P256_KEY_ALIAS)
            throw e
        }

        val record = SpendingPocketRecord(
            pocketMode = PocketMode.SMART_ACCOUNT,
            pocketAddress = derived.predictedAddress,
            hardwareSecurityLevel = actualLevel,
            backupVerified = true,
            isKeyPermanentlyInvalidated = false,
            smartP256PubXHex = coords.xHex,
            smartP256PubYHex = coords.yHex,
            backupOwnerAddress = cleanBackup,
            factoryAddress = validFactory,
            recoveryDelaySec = recoveryDelaySec,
            accountSaltHex = validSalt,
            initCodeHashHex = derived.initCodeHashHex
        )
        cachedRecord = record
        persistRecord(record)
        return record
    }

    /**
     * Single-shot biometric-authorized EOA EIP-1559 transaction signing (#26, #29):
     * Unseals, policy-checks, signs, and immediately drops & zeroizes inside Rust in one FFI call.
     */
    suspend fun signEip1559TxSingleShot(
        unsignedTxRlp: ByteArray,
        policyStateJson: String,
        registryJson: String,
        contextJson: String,
        safetyStore: LocalSafetyStore,
        agentId: String?,
        promptTitle: String,
        promptSubtitle: String,
        biometricRunner: BiometricCryptoRunner
    ): SignedTxResult {
        enforceLocalSafetyPrechecks(safetyStore, agentId)
        val rec = requireActiveEoaRecord()
        val iv = Base64.getDecoder().decode(rec.wrappedKeyIvB64!!)
        val wrappedKey = Base64.getDecoder().decode(rec.wrappedKeyCiphertextB64!!)
        val sealedBlob = Base64.getDecoder().decode(rec.sealedSpendingBlobB64!!)

        val cipher = try {
            keystore.initSpendingDecryptCipher(EOA_SPENDING_WRAP_KEY_ALIAS, iv)
        } catch (e: HardwareSecurityException.SpendingKeyPermanentlyInvalidated) {
            markKeyPermanentlyInvalidated()
            throw e
        }

        val authedCipher = biometricRunner.authenticateCipher(
            title = promptTitle,
            subtitle = promptSubtitle,
            negativeButtonText = "Cancel",
            cipher = cipher
        )

        val wrappingKey32 = authedCipher.doFinal(wrappedKey)
        return try {
            bridge.unsealAndSignEip1559Tx(
                sealedBlob = sealedBlob,
                wrappingKey32 = wrappingKey32,
                unsignedTxRlp = unsignedTxRlp,
                policyStateJson = policyStateJson,
                registryJson = registryJson,
                contextJson = contextJson
            )
        } finally {
            Arrays.fill(wrappingKey32, 0)
        }
    }

    /**
     * Executes a single biometric-authorized operation against an opaque `OpaqueSpendingKeyHandle`
     * (used for pairing PoP & on-demand Recovery Kit export). Ephemeral `wrappingKey32` is zeroed
     * immediately before running `block` and handle is closed in `finally`.
     */
    suspend fun <T> withUnlockedEoaSpendingHandle(
        safetyStore: LocalSafetyStore,
        agentId: String?,
        promptTitle: String,
        promptSubtitle: String,
        biometricRunner: BiometricCryptoRunner,
        block: (OpaqueSpendingKeyHandle) -> T
    ): T {
        enforceLocalSafetyPrechecks(safetyStore, agentId)
        val rec = requireActiveEoaRecord()

        val iv = Base64.getDecoder().decode(rec.wrappedKeyIvB64!!)
        val wrappedKey = Base64.getDecoder().decode(rec.wrappedKeyCiphertextB64!!)
        val sealedBlob = Base64.getDecoder().decode(rec.sealedSpendingBlobB64!!)

        val cipher = try {
            keystore.initSpendingDecryptCipher(EOA_SPENDING_WRAP_KEY_ALIAS, iv)
        } catch (e: HardwareSecurityException.SpendingKeyPermanentlyInvalidated) {
            markKeyPermanentlyInvalidated()
            throw e
        }

        val authedCipher = biometricRunner.authenticateCipher(
            title = promptTitle,
            subtitle = promptSubtitle,
            negativeButtonText = "Cancel",
            cipher = cipher
        )

        val wrappingKey32 = authedCipher.doFinal(wrappedKey)
        try {
            val handle = bridge.unsealSpendingKey(sealedBlob, wrappingKey32)
            Arrays.fill(wrappingKey32, 0)
            return handle.use { block(it) }
        } finally {
            Arrays.fill(wrappingKey32, 0)
        }
    }

    /**
     * Signs raw preimage bytes (e.g., 121-byte `postkey.userop.v1` payload or pairing PoP CBOR)
     * directly inside StrongBox/TEE P-256 hardware using `SHA256withECDSA` (#15), normalizing
     * the DER ECDSA signature to strict low-`s`. Private key NEVER leaves hardware.
     */
    suspend fun signSmartAccountP256(
        preimageBytes: ByteArray,
        safetyStore: LocalSafetyStore,
        agentId: String?,
        promptTitle: String,
        promptSubtitle: String,
        biometricRunner: BiometricCryptoRunner
    ): NormalizedP256Signature {
        enforceLocalSafetyPrechecks(safetyStore, agentId)

        val rec = cachedRecord ?: throw HardwareSecurityException.KeyNotProvisioned(SMART_ACCOUNT_P256_KEY_ALIAS)
        require(rec.pocketMode == PocketMode.SMART_ACCOUNT) { "Active pocket is EOA, not Smart Account P-256" }
        if (rec.isKeyPermanentlyInvalidated) {
            throw HardwareSecurityException.SpendingKeyPermanentlyInvalidated(
                SMART_ACCOUNT_P256_KEY_ALIAS,
                PocketMode.SMART_ACCOUNT
            )
        }

        val signature = try {
            keystore.initSmartAccountSignSignature(SMART_ACCOUNT_P256_KEY_ALIAS)
        } catch (e: HardwareSecurityException.SpendingKeyPermanentlyInvalidated) {
            markKeyPermanentlyInvalidated()
            throw e
        }

        val authedSignature = biometricRunner.authenticateSignature(
            title = promptTitle,
            subtitle = promptSubtitle,
            negativeButtonText = "Cancel",
            signature = signature
        )

        authedSignature.update(preimageBytes)
        val der = authedSignature.sign()
        return P256SignatureCodec.decodeDerAndNormalizeLowS(der)
    }

    @Synchronized
    fun markKeyPermanentlyInvalidated() {
        val rec = cachedRecord ?: return
        cachedRecord = rec.copy(isKeyPermanentlyInvalidated = true)
        persistRecord(cachedRecord!!)
    }

    private fun requireActiveEoaRecord(): SpendingPocketRecord {
        val rec = cachedRecord ?: throw HardwareSecurityException.KeyNotProvisioned(EOA_SPENDING_WRAP_KEY_ALIAS)
        require(rec.pocketMode == PocketMode.EOA) { "Active pocket is Smart Account P-256, not EOA" }
        if (rec.isKeyPermanentlyInvalidated) {
            throw HardwareSecurityException.SpendingKeyPermanentlyInvalidated(
                EOA_SPENDING_WRAP_KEY_ALIAS,
                PocketMode.EOA
            )
        }
        return rec
    }

    private fun enforceLocalSafetyPrechecks(safetyStore: LocalSafetyStore, agentId: String?) {
        if (safetyStore.isLocallyFrozen) {
            throw HardwareSecurityException.WalletLocallyFrozen(safetyStore.state.freezeReason)
        }
        if (agentId != null && safetyStore.isAgentMuted(agentId)) {
            throw HardwareSecurityException.AgentLocallyMuted(agentId)
        }
    }

    private fun createHardwareKeyWithExplicitTeeFallback(
        alias: String,
        createStrongBox: () -> HardwareSecurityLevel,
        createTee: () -> HardwareSecurityLevel
    ): HardwareSecurityLevel {
        return try {
            val sbLevel = createStrongBox()
            if (sbLevel == HardwareSecurityLevel.SOFTWARE_REJECTED) {
                keystore.deleteKey(alias)
                throw HardwareSecurityException.SoftwareKeystoreRejected(alias, sbLevel.badgeLabel)
            }
            sbLevel
        } catch (_: HardwareSecurityException.StrongBoxUnavailable) {
            val teeLevel = createTee()
            if (teeLevel == HardwareSecurityLevel.SOFTWARE_REJECTED) {
                keystore.deleteKey(alias)
                throw HardwareSecurityException.SoftwareKeystoreRejected(alias, teeLevel.badgeLabel)
            }
            HardwareSecurityLevel.TEE_FALLBACK
        }
    }

    /**
     * Safely discards an UNVERIFIED pre-funding pocket so a user can go Back / Start Over during
     * onboarding (e.g., to pick Smart Wallet or a different backup password).
     *
     * Security invariant (#144.2): STRICTLY REFUSES to clear any pocket with `backupVerified == true`.
     */
    @Synchronized
    fun clearUnverifiedPocket(): Boolean {
        val rec = cachedRecord ?: return false
        if (rec.backupVerified) return false
        val alias = if (rec.pocketMode == PocketMode.SMART_ACCOUNT) {
            SMART_ACCOUNT_P256_KEY_ALIAS
        } else {
            EOA_SPENDING_WRAP_KEY_ALIAS
        }
        runCatching { keystore.deleteKey(alias) }
        storage.remove(RECORD_STORAGE_KEY)
        cachedRecord = null
        return true
    }

    private fun persistRecord(record: SpendingPocketRecord) {
        storage.writeString(RECORD_STORAGE_KEY, json.encodeToString(SpendingPocketRecord.serializer(), record))
    }

    private fun loadRecord(): SpendingPocketRecord? {
        val raw = storage.readString(RECORD_STORAGE_KEY) ?: return null
        return runCatching {
            json.decodeFromString(SpendingPocketRecord.serializer(), raw)
        }.getOrNull()
    }
}

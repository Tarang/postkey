package io.postkey.android

import io.postkey.android.bridge.AntiPoisoningFormatter
import io.postkey.android.bridge.AuthLogEntry
import io.postkey.android.bridge.AuthLogHead
import io.postkey.android.bridge.ChunkedAddressDisplayModel
import io.postkey.android.bridge.ClearSigningDisplayModel
import io.postkey.android.bridge.DecryptedApprovalPayload
import io.postkey.android.bridge.DeterministicCbor
import io.postkey.android.bridge.DevicePublicKeys
import io.postkey.android.bridge.EstimatedOutcomeAndChecks
import io.postkey.android.bridge.GeneratedPocketResult
import io.postkey.android.bridge.GuaranteedOnChainConstraints
import io.postkey.android.bridge.OpaqueAuthLogHandle
import io.postkey.android.bridge.OpaqueDeviceIdentityHandle
import io.postkey.android.bridge.OpaquePolicyEngineHandle
import io.postkey.android.bridge.OpaqueSpendingKeyHandle
import io.postkey.android.bridge.PocketMode
import io.postkey.android.bridge.PoisoningReport
import io.postkey.android.bridge.PolicyWarning
import io.postkey.android.bridge.PostkeyCoreBridge
import io.postkey.android.bridge.SignedTxResult
import io.postkey.android.bridge.SmartAccountCreate2
import io.postkey.android.bridge.SupportedIntent
import io.postkey.android.bridge.TokenRepresentation
import io.postkey.android.bridge.UnsignedUserOpForHw
import io.postkey.android.bridge.UntrustedAgentContext
import io.postkey.android.security.AesGcmCiphertext
import io.postkey.android.security.BiometricCryptoRunner
import io.postkey.android.security.HardwareSecurityException
import io.postkey.android.security.HardwareSecurityLevel
import io.postkey.android.security.KeystoreBackend
import io.postkey.android.security.P256PublicKeyCoords
import io.postkey.android.security.P256SignatureCodec
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class FakeKeystoreBackend(
    var strongBoxAvailable: Boolean = true,
    var reportSoftwareOnly: Boolean = false,
    var forceKeyInvalidated: Boolean = false
) : KeystoreBackend {

    private val aesKeys = mutableMapOf<String, SecretKey>()
    private val ecKeys = mutableMapOf<String, KeyPair>()
    private val keyLevels = mutableMapOf<String, HardwareSecurityLevel>()

    override fun generateSpendingAesKey(alias: String, requireStrongBox: Boolean): HardwareSecurityLevel {
        if (requireStrongBox && !strongBoxAvailable) {
            throw HardwareSecurityException.StrongBoxUnavailable()
        }
        if (reportSoftwareOnly) {
            return HardwareSecurityLevel.SOFTWARE_REJECTED
        }
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        aesKeys[alias] = key
        val level = if (requireStrongBox) HardwareSecurityLevel.STRONGBOX else HardwareSecurityLevel.TEE_FALLBACK
        keyLevels[alias] = level
        return level
    }

    override fun generateSmartAccountP256Key(
        alias: String,
        requireStrongBox: Boolean
    ): Pair<P256PublicKeyCoords, HardwareSecurityLevel> {
        if (requireStrongBox && !strongBoxAvailable) {
            throw HardwareSecurityException.StrongBoxUnavailable()
        }
        if (reportSoftwareOnly) {
            return P256PublicKeyCoords("0x" + "11".repeat(32), "0x" + "22".repeat(32)) to
                HardwareSecurityLevel.SOFTWARE_REJECTED
        }
        val kp = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        ecKeys[alias] = kp
        val level = if (requireStrongBox) HardwareSecurityLevel.STRONGBOX else HardwareSecurityLevel.TEE_FALLBACK
        keyLevels[alias] = level
        val ecPub = kp.public as ECPublicKey
        val coords = P256PublicKeyCoords(
            xHex = "0x" + P256SignatureCodec.toFixed32BytesHex(ecPub.w.affineX),
            yHex = "0x" + P256SignatureCodec.toFixed32BytesHex(ecPub.w.affineY)
        )
        return coords to level
    }

    override fun generateDeviceBindingAesKey(alias: String): HardwareSecurityLevel {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        aesKeys[alias] = key
        keyLevels[alias] = if (strongBoxAvailable) HardwareSecurityLevel.STRONGBOX else HardwareSecurityLevel.TEE_FALLBACK
        return keyLevels[alias]!!
    }

    override fun inspectKeySecurityLevel(alias: String, isEcKey: Boolean): HardwareSecurityLevel {
        if (reportSoftwareOnly) return HardwareSecurityLevel.SOFTWARE_REJECTED
        return keyLevels[alias] ?: HardwareSecurityLevel.UNINITIALIZED
    }

    override fun initSpendingEncryptCipher(alias: String): Cipher {
        if (forceKeyInvalidated) {
            throw HardwareSecurityException.SpendingKeyPermanentlyInvalidated(alias, PocketMode.EOA)
        }
        val key = aesKeys[alias] ?: throw HardwareSecurityException.KeyNotProvisioned(alias)
        return Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
    }

    override fun initSpendingDecryptCipher(alias: String, iv: ByteArray): Cipher {
        if (forceKeyInvalidated) {
            throw HardwareSecurityException.SpendingKeyPermanentlyInvalidated(alias, PocketMode.EOA)
        }
        val key = aesKeys[alias] ?: throw HardwareSecurityException.KeyNotProvisioned(alias)
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        }
    }

    override fun initSmartAccountSignSignature(alias: String): Signature {
        if (forceKeyInvalidated) {
            throw HardwareSecurityException.SpendingKeyPermanentlyInvalidated(alias, PocketMode.SMART_ACCOUNT)
        }
        val kp = ecKeys[alias] ?: throw HardwareSecurityException.KeyNotProvisioned(alias)
        return Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
    }

    override fun encryptWithDeviceKey(alias: String, plaintext: ByteArray): AesGcmCiphertext {
        val key = aesKeys[alias] ?: throw HardwareSecurityException.KeyNotProvisioned(alias)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
        return AesGcmCiphertext(cipher.iv.copyOf(), cipher.doFinal(plaintext))
    }

    override fun decryptWithDeviceKey(alias: String, encrypted: AesGcmCiphertext): ByteArray {
        val key = aesKeys[alias] ?: throw HardwareSecurityException.KeyNotProvisioned(alias)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, encrypted.iv))
        }
        return cipher.doFinal(encrypted.ciphertext)
    }

    override fun hasKey(alias: String): Boolean = aesKeys.containsKey(alias) || ecKeys.containsKey(alias)

    override fun deleteKey(alias: String) {
        aesKeys.remove(alias)
        ecKeys.remove(alias)
        keyLevels.remove(alias)
    }
}

class FakeBiometricCryptoRunner(
    var shouldFail: Boolean = false
) : BiometricCryptoRunner {
    var cipherPromptCount: Int = 0
    var signaturePromptCount: Int = 0
    val totalPrompts: Int get() = cipherPromptCount + signaturePromptCount

    override suspend fun authenticateCipher(
        title: String,
        subtitle: String,
        negativeButtonText: String,
        cipher: Cipher
    ): Cipher {
        cipherPromptCount++
        if (shouldFail) throw HardwareSecurityException.BiometricAuthenticationFailed("User cancelled")
        return cipher
    }

    override suspend fun authenticateSignature(
        title: String,
        subtitle: String,
        negativeButtonText: String,
        signature: Signature
    ): Signature {
        signaturePromptCount++
        if (shouldFail) throw HardwareSecurityException.BiometricAuthenticationFailed("User cancelled")
        return signature
    }
}

object TestAssetLoader {
    fun loadSmartAccountCreationCodeHex(): String {
        val candidates = listOf(
            File("src/main/assets/postkey_smart_account_creation_code.hex"),
            File("app/src/main/assets/postkey_smart_account_creation_code.hex")
        )
        val file = candidates.firstOrNull { it.exists() }
            ?: error("Could not locate postkey_smart_account_creation_code.hex from ${File(".").absolutePath}")
        return file.readText(Charsets.UTF_8).trim()
    }
}

class FakePostkeyCoreBridge : PostkeyCoreBridge {

    var lastSignedHttpPathAndQuery: String? = null
    var lastUnsealWrappingKeyRef: ByteArray? = null
    var lastExpectedWorkerIdChecked: String? = null
    var lastRecordedSpendCount: Int = 0
    var forceWorkerSigValid: Boolean = true
    var nextDecryptedApproval: DecryptedApprovalPayload? = null
    var forceDecodeFailure: String? = null
    var testPocketAddress: String = "0x111122223333444455556666777788889999AaBb"

    private val creationCodeHex: String by lazy { TestAssetLoader.loadSmartAccountCreationCodeHex() }

    private fun xorSeal(secretTag: String, wrappingKey32: ByteArray): ByteArray {
        val raw = secretTag.toByteArray(Charsets.UTF_8)
        return ByteArray(raw.size) { i -> (raw[i].toInt() xor wrappingKey32[i % 32].toInt()).toByte() }
    }

    override fun generateEoaPocketWithRecoveryKit(
        passphrase: CharArray,
        wrappingKey32: ByteArray
    ): GeneratedPocketResult {
        val kit = """{"format":"postkey-recovery/v1","kdf":"argon2id","m_cost_kib":65536,"t_cost":3,"p_cost":4,"pocket_address":"$testPocketAddress","pass_check":"${String(passphrase)}"}"""
        val sealed = xorSeal("eoa:$testPocketAddress", wrappingKey32)
        return GeneratedPocketResult(
            address = testPocketAddress,
            pocketMode = PocketMode.EOA,
            recoveryKitJson = kit,
            verificationChallengeIndices = listOf(3, 11, 22),
            sealedSpendingBlob = sealed
        )
    }

    override fun createEoaPocketFromMnemonic(mnemonic: CharArray, wrappingKey32: ByteArray): Pair<String, ByteArray> =
        testPocketAddress to xorSeal("eoa:$testPocketAddress", wrappingKey32)

    override fun restoreEoaPocketFromRecoveryKit(
        kitJson: String,
        passphrase: CharArray,
        wrappingKey32: ByteArray
    ): Pair<String, ByteArray> {
        require(kitJson.contains("\"pass_check\":\"${String(passphrase)}\"")) {
            "Invalid recovery passphrase"
        }
        return testPocketAddress to xorSeal("eoa:$testPocketAddress", wrappingKey32)
    }

    override fun verifyRecoveryKitRestore(
        kitJson: String,
        passphrase: CharArray,
        expectedAddress: String
    ): Boolean = kitJson.contains("\"pass_check\":\"${String(passphrase)}\"") &&
        kitJson.contains(expectedAddress, ignoreCase = true)

    override fun unsealSpendingKey(sealedBlob: ByteArray, wrappingKey32: ByteArray): OpaqueSpendingKeyHandle {
        lastUnsealWrappingKeyRef = wrappingKey32
        val tag = String(xorSealBytes(sealedBlob, wrappingKey32), Charsets.UTF_8)
        require(tag.startsWith("eoa:")) { "Failed to unseal spending key with provided wrappingKey32" }
        val addr = tag.removePrefix("eoa:")
        return object : OpaqueSpendingKeyHandle {
            override fun address(): String = addr
            override fun pocketMode(): PocketMode = PocketMode.EOA
            override fun signEip1559Tx(
                unsignedTxRlp: ByteArray,
                policyStateJson: String,
                registryJson: String,
                contextJson: String
            ): SignedTxResult = SignedTxResult(
                rawSignedTxHex = "0x02f865deadbeef",
                txHash = "0x" + "ab".repeat(32),
                nonce = 7L,
                chainId = 84532L
            )

            override fun signPairingPop(transcriptCbor: ByteArray): ByteArray =
                MessageDigest.getInstance("SHA-256").digest(transcriptCbor)

            override fun exportRecoveryKit(passphrase: CharArray): String =
                """{"format":"postkey-recovery/v1","pocket_address":"$addr","pass_check":"${String(passphrase)}"}"""

            override fun sealForKeystore(wrappingKey32: ByteArray): ByteArray =
                xorSeal("eoa:$addr", wrappingKey32)

            override fun close() = Unit
        }
    }

    override fun unsealAndSignEip1559Tx(
        sealedBlob: ByteArray,
        wrappingKey32: ByteArray,
        unsignedTxRlp: ByteArray,
        policyStateJson: String,
        registryJson: String,
        contextJson: String
    ): SignedTxResult = unsealSpendingKey(sealedBlob, wrappingKey32).use { handle ->
        handle.signEip1559Tx(unsignedTxRlp, policyStateJson, registryJson, contextJson)
    }

    override fun generateDeviceIdentity(
        deviceId: String,
        wrappingKey32: ByteArray
    ): Pair<DevicePublicKeys, ByteArray> {
        val pubs = DevicePublicKeys(
            deviceId = deviceId,
            deviceAuthPubEd25519 = "0x" + "01".repeat(32),
            deviceAuthPubMldsa65 = "0x" + "02".repeat(32),
            deviceKemPubX25519 = "0x" + "03".repeat(32),
            deviceKemPubMlkem768 = "0x" + "04".repeat(32),
            kemKeyVersion = 1L
        )
        return pubs to xorSeal("dev:$deviceId:1", wrappingKey32)
    }

    override fun unsealDeviceIdentity(sealedBlob: ByteArray, wrappingKey32: ByteArray): OpaqueDeviceIdentityHandle {
        val tag = String(xorSealBytes(sealedBlob, wrappingKey32), Charsets.UTF_8)
        require(tag.startsWith("dev:")) { "Corrupt device identity blob" }
        val parts = tag.split(":")
        val devId = parts[1]
        var version = parts[2].toLong()
        return object : OpaqueDeviceIdentityHandle {
            override fun deviceId(): String = devId
            override fun publicKeys(): DevicePublicKeys = DevicePublicKeys(
                deviceId = devId,
                deviceAuthPubEd25519 = "0x" + "01".repeat(32),
                deviceAuthPubMldsa65 = "0x" + "02".repeat(32),
                deviceKemPubX25519 = "0x" + "%02x".format(version.toInt() + 2).repeat(32),
                deviceKemPubMlkem768 = "0x" + "%02x".format(version.toInt() + 3).repeat(32),
                kemKeyVersion = version
            )

            override fun kemKeyVersion(): Long = version
            override fun rotateKem(): DevicePublicKeys {
                version++
                return publicKeys()
            }

            override fun decryptApprovalEnvelope(
                envelopeJson: String,
                expectedWorkerId: String,
                workerEd25519Hex: String,
                workerMldsa65Hex: String,
                nowUnix: Long
            ): DecryptedApprovalPayload {
                lastExpectedWorkerIdChecked = expectedWorkerId
                return nextDecryptedApproval
                    ?: throw IllegalStateException("No test DecryptedApprovalPayload configured")
            }

            override fun signDeviceHttpRequest(
                method: String,
                pathAndQuery: String,
                bodyBytes: ByteArray,
                workerId: String,
                timestampSec: Long,
                nonce: String
            ): String {
                lastSignedHttpPathAndQuery = pathAndQuery
                return "lamps_sig_${method}_${pathAndQuery.hashCode()}_$nonce"
            }

            override fun signCompositeTranscript(transcriptCbor: ByteArray): String =
                "lamps_cbor_sig_${transcriptCbor.size}"

            override fun verifyWorkerSignature(
                transcriptCbor: ByteArray,
                workerEd25519Hex: String,
                workerMldsa65Hex: String,
                sigBase64Url: String
            ): Boolean = forceWorkerSigValid && sigBase64Url.isNotBlank() && transcriptCbor.isNotEmpty()

            override fun sealForKeystore(wrappingKey32: ByteArray): ByteArray =
                xorSeal("dev:$devId:$version", wrappingKey32)

            override fun close() = Unit
        }
    }

    override fun createPolicyEngine(registryJson: String, policyStateJson: String): OpaquePolicyEngineHandle {
        return object : OpaquePolicyEngineHandle {
            private var frozen = false
            private val muted = mutableSetOf<String>()
            private var exportedState = policyStateJson

            override fun evaluateEoaTx(unsignedTxRlp: ByteArray, contextJson: String): ClearSigningDisplayModel {
                forceDecodeFailure?.let { throw IllegalArgumentException(it) }
                val payload = nextDecryptedApproval ?: throw IllegalStateException("No payload")
                val recipient = when (val intent = payload.proposedIntent) {
                    is SupportedIntent.NativeTransfer -> intent.recipient
                    is SupportedIntent.Erc20Transfer -> intent.recipient
                    is SupportedIntent.ExactInputSwap -> intent.recipient
                }
                val chunked = AntiPoisoningFormatter.formatMiddleHighlightAddress(recipient)
                return ClearSigningDisplayModel(
                    approvalId = payload.approvalId,
                    quoteId = payload.quoteId,
                    requestCode = payload.requestCode,
                    sequence = payload.sequence,
                    expiresAt = payload.expiresAt,
                    guaranteed = GuaranteedOnChainConstraints(
                        actionTitle = "ERC-20 Transfer",
                        chainId = payload.chainId,
                        chainName = "Base Sepolia",
                        outgoingSymbol = "USDC",
                        outgoingRepresentation = TokenRepresentation.NATIVE,
                        outgoingAmountFormatted = "50.00",
                        outgoingAmountAtomic = "50000000",
                        recipientAddress = recipient,
                        maxTotalFeeNativeFormatted = "0.0002",
                        maxTotalFeeNativeAtomic = "200000000000000",
                        decodedIntent = payload.proposedIntent
                    ),
                    estimated = EstimatedOutcomeAndChecks(
                        simulationBalanceDiff = "-50.00 USDC",
                        counterpartyStatus = "EOA",
                        warnings = listOf(PolicyWarning.NEW_RECIPIENT),
                        poisoningReport = PoisoningReport(isSuspicious = false),
                        chunkedRecipient = chunked
                    ),
                    untrustedContext = UntrustedAgentContext(
                        agentId = payload.agentId,
                        agentName = payload.agentName,
                        sanitizedStatedReason = payload.statedReason.orEmpty(),
                        collapsedByDefault = true
                    )
                )
            }

            override fun evaluateUserOp(userOpJson: String, contextJson: String): ClearSigningDisplayModel =
                evaluateEoaTx(userOpJson.toByteArray(), contextJson)

            override fun checkAddressPoisoning(candidateAddress: String, ensName: String?): PoisoningReport =
                PoisoningReport(isSuspicious = false)

            override fun formatMiddleHighlightAddress(address: String): ChunkedAddressDisplayModel =
                AntiPoisoningFormatter.formatMiddleHighlightAddress(address)

            override fun setPanicFreeze(frozen: Boolean, reason: String?, nowUnix: Long) {
                this.frozen = frozen
            }

            override fun isPanicFrozen(): Boolean = frozen
            override fun setAgentMuted(agentId: String, muted: Boolean) {
                if (muted) this.muted += agentId else this.muted -= agentId
            }

            override fun isAgentMuted(agentId: String): Boolean = muted.contains(agentId)

            override fun recordCommittedSpend(
                chainId: Long,
                assetId: String,
                amountAtomic: String,
                usdMicros: Long?,
                recipient: String?,
                timestampSec: Long
            ) {
                lastRecordedSpendCount++
                exportedState = """{"recorded_count":$lastRecordedSpendCount,"last_amount":"$amountAtomic"}"""
            }

            override fun exportStateJson(): String = exportedState
            override fun close() = Unit
        }
    }

    override fun createAuthLog(entriesJson: String?): OpaqueAuthLogHandle = object : OpaqueAuthLogHandle {
        override fun appendEntry(eventInputJson: String): AuthLogEntry =
            AuthLogEntry(1, 0, eventInputJson, null, null, null, "0".repeat(64), "1".repeat(64))
        override fun verifyChain(): Boolean = true
        override fun latestHead(): AuthLogHead = AuthLogHead(0, "0".repeat(64))
        override fun verifyWorkerHead(
            workerHeadJson: String,
            workerId: String,
            workerEd25519Hex: String,
            workerMldsa65Hex: String,
            lastSeenSeq: Long,
            lastSeenEventHash: String?
        ): Boolean = true
        override fun close() = Unit
    }

    override fun buildP256UserOpForHardwareSigning(
        userOpJson: String,
        registryJson: String,
        policyStateJson: String,
        contextJson: String
    ): UnsignedUserOpForHw {
        val dummyDisplay = createPolicyEngine(registryJson, policyStateJson).evaluateUserOp(userOpJson, contextJson)
        val preimage121 = P256SignatureCodec.buildUserOpSigningPreimage(
            chainId = 84532L,
            accountAddress = testPocketAddress,
            entryPointAddress = SmartAccountCreate2.CANONICAL_ENTRYPOINT_V07,
            userOpHashHex = "0x" + "12".repeat(32)
        )
        return UnsignedUserOpForHw(
            userOpJson = userOpJson,
            userOpHashHex = "0x" + "12".repeat(32),
            userOpSigningPayloadHex = "0x" + preimage121.joinToString("") { "%02x".format(it) },
            userOpDigestHex = "0x" + "34".repeat(32),
            displayModel = dummyDisplay,
            canSign = dummyDisplay.canApprove
        )
    }

    override fun finalizeP256UserOp(unsignedUserOpJson: String, rHex: String, sHex: String): String =
        """{"signed":true,"r":"$rHex","s":"$sHex"}"""

    override fun computeSmartAccountAddress(
        factoryAddress: String,
        ownerQxHex: String,
        ownerQyHex: String,
        recoveryOwnerAddress: String,
        recoveryDelaySec: Long,
        userSaltBytes32Hex: String,
        entryPointAddress: String
    ): SmartAccountCreate2.DerivedSmartAccount = SmartAccountCreate2.deriveCounterfactualAccount(
        creationCodeHex = creationCodeHex,
        factoryAddress = factoryAddress,
        ownerQxHex = ownerQxHex,
        ownerQyHex = ownerQyHex,
        recoveryOwnerAddress = recoveryOwnerAddress,
        recoveryDelaySec = recoveryDelaySec,
        userSaltBytes32Hex = userSaltBytes32Hex,
        entryPointAddress = entryPointAddress
    )

    override fun computePairingBootstrapMac(macKeyBase64Url: String, payloadJson: String): String =
        "mac_${payloadJson.hashCode()}"

    override fun computePairingCommitment(
        workerId: String,
        deviceId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        pocketAddress: String
    ): String = DeterministicCbor.computePairingCommitmentCode(
        workerId, deviceId, pairingNonce, workerChallengeNonce, pocketAddress
    )

    override fun verifyCanonicalRegistry(registryJson: String): Boolean = registryJson.contains("postkey-tokens/v1")
    override fun verifiedCanonicalRegistryJson(): String = """{"schema_version":"postkey-tokens/v1","tokens":[]}"""

    private fun xorSealBytes(input: ByteArray, key32: ByteArray): ByteArray =
        ByteArray(input.size) { i -> (input[i].toInt() xor key32[i % 32].toInt()).toByte() }
}

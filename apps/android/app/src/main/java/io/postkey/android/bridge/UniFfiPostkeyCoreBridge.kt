package io.postkey.android.bridge

import com.postkey.core.AuthLogHandle
import com.postkey.core.DeviceIdentityHandle
import com.postkey.core.FfiException
import com.postkey.core.PocketModeFfi
import com.postkey.core.PolicyEngineHandle
import com.postkey.core.SignedTxFfi
import com.postkey.core.SpendingKeyHandle
import com.postkey.core.buildP256UserOpForHardwareSigning as ffiBuildP256UserOpForHardwareSigning
import com.postkey.core.bundledCanonicalRegistryJson as ffiBundledCanonicalRegistryJson
import com.postkey.core.computePairingBootstrapMacB64u as ffiComputePairingBootstrapMacB64u
import com.postkey.core.computePairingCommitmentCode as ffiComputePairingCommitmentCode
import com.postkey.core.computeSmartAccountCreate2Address as ffiComputeSmartAccountCreate2Address
import com.postkey.core.computeSmartAccountInitCodeHash as ffiComputeSmartAccountInitCodeHash
import com.postkey.core.createAuthLog as ffiCreateAuthLog
import com.postkey.core.createEoaPocketFromMnemonic as ffiCreateEoaPocketFromMnemonic
import com.postkey.core.createPolicyEngine as ffiCreatePolicyEngine
import com.postkey.core.finalizeP256UserOp as ffiFinalizeP256UserOp
import com.postkey.core.generateDeviceIdentity as ffiGenerateDeviceIdentity
import com.postkey.core.generateEoaPocketWithRecoveryKit as ffiGenerateEoaPocketWithRecoveryKit
import com.postkey.core.restoreEoaPocketFromRecoveryKit as ffiRestoreEoaPocketFromRecoveryKit
import com.postkey.core.unsealAndSignEip1559Tx as ffiUnsealAndSignEip1559Tx
import com.postkey.core.unsealDeviceIdentity as ffiUnsealDeviceIdentity
import com.postkey.core.unsealSpendingKey as ffiUnsealSpendingKey
import com.postkey.core.verifyCanonicalRegistryJson as ffiVerifyCanonicalRegistryJson
import com.postkey.core.verifyRecoveryKitRestore as ffiVerifyRecoveryKitRestore
import kotlinx.serialization.json.Json
import java.math.BigInteger

/**
 * Exception raised if the native `libpostkey_ffi.so` library returns an error or cannot verify
 * the canonical token registry against the pinned root public key. Always fails closed.
 */
class PostkeyNativeBridgeException(
    message: String,
    cause: Throwable? = null
) : RuntimeException(message, cause)

/**
 * Production UniFFI bridge directly compiled against `crates/postkey-ffi/generated/kotlin/com/postkey/core/postkey_ffi.kt`
 * with ZERO reflection!
 *
 * Security invariants:
 * - Raw private key bytes NEVER cross this boundary.
 * - Single-shot `unsealAndSignEip1559Tx` unseals, policy-checks, signs, and immediately drops & zeroizes inside Rust.
 * - `verifiedCanonicalRegistryJson()` ALWAYS verifies the compile-time bundled signed `registry/tokens.v1.json`
 *   against the pinned Postkey root composite public key — NEVER accepts unsigned or self-signed registries!
 * - `buildP256UserOpForHardwareSigning` fails closed if `canSign == false` or `userOpSigningPayloadHex == null`.
 */
class UniFfiPostkeyCoreBridge(
    private val smartAccountCreationCodeHex: String? = null,
    private val pinnedRootEd25519Hex: String? = null,
    private val pinnedRootMldsa65Hex: String? = null,
    private val json: Json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }
) : PostkeyCoreBridge {

    private inline fun <T> guardFfi(op: String, block: () -> T): T = try {
        block()
    } catch (e: FfiException) {
        throw PostkeyNativeBridgeException("PostkeyCore '$op' failed: ${e.message}", e)
    } catch (e: UnsatisfiedLinkError) {
        throw PostkeyNativeBridgeException(
            "Native library libpostkey_ffi.so not loaded for '$op'. Build 16 KB aligned .so with scripts/build-rust-jni.sh.",
            e
        )
    }

    override fun generateEoaPocketWithRecoveryKit(
        passphrase: CharArray,
        wrappingKey32: ByteArray
    ): GeneratedPocketResult {
        require(wrappingKey32.size == 32) { "wrappingKey32 must be 32 bytes" }
        return guardFfi("generateEoaPocketWithRecoveryKit") {
            val result = ffiGenerateEoaPocketWithRecoveryKit(String(passphrase))
            val sealedBlob = result.handle.use { handle ->
                handle.sealForKeystore(wrappingKey32)
            }
            GeneratedPocketResult(
                address = result.address,
                pocketMode = PocketMode.EOA,
                recoveryKitJson = result.recoveryKitJson,
                verificationChallengeIndices = emptyList(),
                sealedSpendingBlob = sealedBlob
            )
        }
    }

    override fun createEoaPocketFromMnemonic(
        mnemonic: CharArray,
        wrappingKey32: ByteArray
    ): Pair<String, ByteArray> {
        require(wrappingKey32.size == 32) { "wrappingKey32 must be 32 bytes" }
        return guardFfi("createEoaPocketFromMnemonic") {
            ffiCreateEoaPocketFromMnemonic(String(mnemonic)).use { handle ->
                handle.address() to handle.sealForKeystore(wrappingKey32)
            }
        }
    }

    override fun restoreEoaPocketFromRecoveryKit(
        kitJson: String,
        passphrase: CharArray,
        wrappingKey32: ByteArray
    ): Pair<String, ByteArray> {
        require(wrappingKey32.size == 32) { "wrappingKey32 must be 32 bytes" }
        return guardFfi("restoreEoaPocketFromRecoveryKit") {
            ffiRestoreEoaPocketFromRecoveryKit(kitJson, String(passphrase)).use { handle ->
                handle.address() to handle.sealForKeystore(wrappingKey32)
            }
        }
    }

    override fun verifyRecoveryKitRestore(
        kitJson: String,
        passphrase: CharArray,
        expectedAddress: String
    ): Boolean = guardFfi("verifyRecoveryKitRestore") {
        ffiVerifyRecoveryKitRestore(kitJson, String(passphrase), expectedAddress)
    }

    override fun unsealSpendingKey(
        sealedBlob: ByteArray,
        wrappingKey32: ByteArray
    ): OpaqueSpendingKeyHandle {
        require(wrappingKey32.size == 32) { "wrappingKey32 must be 32 bytes" }
        return guardFfi("unsealSpendingKey") {
            NativeSpendingKeyHandle(ffiUnsealSpendingKey(sealedBlob, wrappingKey32))
        }
    }

    override fun unsealAndSignEip1559Tx(
        sealedBlob: ByteArray,
        wrappingKey32: ByteArray,
        unsignedTxRlp: ByteArray,
        policyStateJson: String,
        registryJson: String,
        contextJson: String
    ): SignedTxResult {
        require(wrappingKey32.size == 32) { "wrappingKey32 must be 32 bytes" }
        return guardFfi("unsealAndSignEip1559Tx") {
            val signed = ffiUnsealAndSignEip1559Tx(
                sealedBlob = sealedBlob,
                wrappingKey32 = wrappingKey32,
                unsignedTxRlp = unsignedTxRlp,
                policyStateJson = policyStateJson,
                registryJson = registryJson,
                contextJson = contextJson
            )
            mapSignedTxFfi(signed)
        }
    }

    override fun generateDeviceIdentity(
        deviceId: String,
        wrappingKey32: ByteArray
    ): Pair<DevicePublicKeys, ByteArray> {
        require(wrappingKey32.size == 32) { "wrappingKey32 must be 32 bytes" }
        return guardFfi("generateDeviceIdentity") {
            ffiGenerateDeviceIdentity(deviceId).use { handle ->
                val pubs = json.decodeFromString(DevicePublicKeys.serializer(), handle.publicKeysJson())
                pubs to handle.sealForKeystore(wrappingKey32)
            }
        }
    }

    override fun unsealDeviceIdentity(
        sealedBlob: ByteArray,
        wrappingKey32: ByteArray
    ): OpaqueDeviceIdentityHandle {
        require(wrappingKey32.size == 32) { "wrappingKey32 must be 32 bytes" }
        return guardFfi("unsealDeviceIdentity") {
            NativeDeviceIdentityHandle(ffiUnsealDeviceIdentity(sealedBlob, wrappingKey32), json)
        }
    }

    override fun createPolicyEngine(
        registryJson: String,
        policyStateJson: String
    ): OpaquePolicyEngineHandle = guardFfi("createPolicyEngine") {
        NativePolicyEngineHandle(ffiCreatePolicyEngine(registryJson, policyStateJson), json)
    }

    override fun createAuthLog(entriesJson: String?): OpaqueAuthLogHandle = guardFfi("createAuthLog") {
        NativeAuthLogHandle(ffiCreateAuthLog(entriesJson), json)
    }

    override fun buildP256UserOpForHardwareSigning(
        userOpJson: String,
        registryJson: String,
        policyStateJson: String,
        contextJson: String
    ): UnsignedUserOpForHw = guardFfi("buildP256UserOpForHardwareSigning") {
        val res = ffiBuildP256UserOpForHardwareSigning(
            userOpJson = userOpJson,
            registryJson = registryJson,
            policyStateJson = policyStateJson,
            contextJson = contextJson
        )
        val displayModel = RustFfiCodecs.parseRustDisplayModelJson(res.clearSigningDisplayJson)
        val payloadHex = res.userOpSigningPayloadHex.orEmpty()
        val digestHex = res.userOpDigestHex.orEmpty()
        UnsignedUserOpForHw(
            userOpJson = res.userOpJson,
            userOpHashHex = res.userOpHashHex,
            userOpSigningPayloadHex = payloadHex,
            userOpDigestHex = digestHex,
            displayModel = displayModel,
            canSign = res.canSign && displayModel.canApprove && payloadHex.isNotBlank()
        )
    }

    override fun finalizeP256UserOp(
        unsignedUserOpJson: String,
        rHex: String,
        sHex: String
    ): String = guardFfi("finalizeP256UserOp") {
        ffiFinalizeP256UserOp(unsignedUserOpJson, rHex, sHex)
    }

    override fun computeSmartAccountAddress(
        factoryAddress: String,
        ownerQxHex: String,
        ownerQyHex: String,
        recoveryOwnerAddress: String,
        recoveryDelaySec: Long,
        userSaltBytes32Hex: String,
        entryPointAddress: String
    ): SmartAccountCreate2.DerivedSmartAccount {
        val codeHex = smartAccountCreationCodeHex
            ?: throw PostkeyNativeBridgeException("PostkeySmartAccount creationCode asset missing")
        val derived = SmartAccountCreate2.deriveCounterfactualAccount(
            creationCodeHex = codeHex,
            factoryAddress = factoryAddress,
            ownerQxHex = ownerQxHex,
            ownerQyHex = ownerQyHex,
            recoveryOwnerAddress = recoveryOwnerAddress,
            recoveryDelaySec = recoveryDelaySec,
            userSaltBytes32Hex = userSaltBytes32Hex,
            entryPointAddress = entryPointAddress
        )
        // Cross-check counterfactual CREATE2 address & initCodeHash against Rust core
        val saltDecimal = BigInteger(userSaltBytes32Hex.removePrefix("0x"), 16).toString(10)
        val rustInitCodeHash = guardFfi("computeSmartAccountInitCodeHash") {
            ffiComputeSmartAccountInitCodeHash(
                ownerQxHex = ownerQxHex,
                ownerQyHex = ownerQyHex,
                recoveryOwner = recoveryOwnerAddress,
                recoveryDelay = recoveryDelaySec.toULong()
            )
        }
        if (!rustInitCodeHash.equals(derived.initCodeHashHex, ignoreCase = true)) {
            throw PostkeyNativeBridgeException(
                "Smart Account initCodeHash cross-check mismatch: Kotlin=${derived.initCodeHashHex} vs Rust=$rustInitCodeHash"
            )
        }
        val rustPredicted = guardFfi("computeSmartAccountCreate2Address") {
            ffiComputeSmartAccountCreate2Address(
                factoryAddress = factoryAddress,
                ownerQxHex = ownerQxHex,
                ownerQyHex = ownerQyHex,
                recoveryOwner = recoveryOwnerAddress,
                recoveryDelay = recoveryDelaySec.toULong(),
                saltDecimal = saltDecimal
            )
        }
        if (!rustPredicted.equals(derived.predictedAddress, ignoreCase = true)) {
            throw PostkeyNativeBridgeException(
                "Smart Account CREATE2 cross-check mismatch: Kotlin=${derived.predictedAddress} vs Rust=$rustPredicted"
            )
        }
        return derived
    }

    override fun computePairingBootstrapMac(
        macKeyBase64Url: String,
        payloadJson: String
    ): String = guardFfi("computePairingBootstrapMacB64u") {
        ffiComputePairingBootstrapMacB64u(macKeyBase64Url, payloadJson)
    }

    override fun computePairingCommitment(
        workerId: String,
        deviceId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        pocketAddress: String
    ): String = guardFfi("computePairingCommitmentCode") {
        ffiComputePairingCommitmentCode(
            workerId = workerId,
            deviceId = deviceId,
            pairingNonce = pairingNonce,
            workerChallengeNonce = workerChallengeNonce,
            pocketAddress = pocketAddress
        )
    }

    override fun verifyCanonicalRegistry(registryJson: String): Boolean = guardFfi("verifyCanonicalRegistryJson") {
        // When pinnedRootEd25519Hex/Mldsa65Hex are null, Rust verifies strictly against its compile-time pinned root pubkey!
        ffiVerifyCanonicalRegistryJson(registryJson, pinnedRootEd25519Hex, pinnedRootMldsa65Hex)
    }

    override fun verifiedCanonicalRegistryJson(): String = guardFfi("bundledCanonicalRegistryJson") {
        val regJson = ffiBundledCanonicalRegistryJson()
        if (!verifyCanonicalRegistry(regJson)) {
            throw PostkeyNativeBridgeException(
                "Canonical token registry failed composite root signature verification — failing closed!"
            )
        }
        regJson
    }

    private fun mapSignedTxFfi(res: SignedTxFfi): SignedTxResult {
        val parsedNonce = runCatching {
            val root = json.parseToJsonElement(res.clearSigningDisplayJson)
            val gc = (root as? kotlinx.serialization.json.JsonObject)?.get("guaranteed_constraints")
                as? kotlinx.serialization.json.JsonObject
            gc?.get("nonce")?.let {
                (it as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull()
            } ?: 0L
        }.getOrDefault(0L)
        val parsedChainId = runCatching {
            val root = json.parseToJsonElement(res.clearSigningDisplayJson)
            val gc = (root as? kotlinx.serialization.json.JsonObject)?.get("guaranteed_constraints")
                as? kotlinx.serialization.json.JsonObject
            gc?.get("chain_id")?.let {
                (it as? kotlinx.serialization.json.JsonPrimitive)?.content?.toLongOrNull()
            } ?: 0L
        }.getOrDefault(0L)
        return SignedTxResult(
            rawSignedTxHex = res.rawSignedTxHex,
            txHash = res.txHashHex,
            nonce = parsedNonce,
            chainId = parsedChainId
        )
    }

    private inner class NativeSpendingKeyHandle(
        private val nativeHandle: SpendingKeyHandle
    ) : OpaqueSpendingKeyHandle {
        override fun address(): String = nativeHandle.address()

        override fun pocketMode(): PocketMode = when (nativeHandle.pocketMode()) {
            PocketModeFfi.EOA -> PocketMode.EOA
            PocketModeFfi.SMART_ACCOUNT -> PocketMode.SMART_ACCOUNT
        }

        override fun signEip1559Tx(
            unsignedTxRlp: ByteArray,
            policyStateJson: String,
            registryJson: String,
            contextJson: String
        ): SignedTxResult = guardFfi("signEip1559Tx") {
            mapSignedTxFfi(
                nativeHandle.signEip1559Tx(unsignedTxRlp, policyStateJson, registryJson, contextJson)
            )
        }

        override fun signPairingPop(transcriptCbor: ByteArray): ByteArray = guardFfi("signPairingPop") {
            nativeHandle.signPairingPop(transcriptCbor)
        }

        override fun exportRecoveryKit(passphrase: CharArray): String = guardFfi("exportRecoveryKit") {
            nativeHandle.exportRecoveryKit(String(passphrase))
        }

        override fun sealForKeystore(wrappingKey32: ByteArray): ByteArray = guardFfi("sealForKeystore") {
            nativeHandle.sealForKeystore(wrappingKey32)
        }

        override fun close() = nativeHandle.close()
    }

    private inner class NativeDeviceIdentityHandle(
        private val nativeHandle: DeviceIdentityHandle,
        private val json: Json
    ) : OpaqueDeviceIdentityHandle {
        override fun deviceId(): String = guardFfi("deviceId") { nativeHandle.deviceId() }

        override fun publicKeys(): DevicePublicKeys = guardFfi("publicKeysJson") {
            json.decodeFromString(DevicePublicKeys.serializer(), nativeHandle.publicKeysJson())
        }

        override fun kemKeyVersion(): Long = guardFfi("kemKeyVersion") {
            nativeHandle.kemKeyVersion().toLong()
        }

        override fun rotateKem(): DevicePublicKeys = guardFfi("rotateKem") {
            json.decodeFromString(DevicePublicKeys.serializer(), nativeHandle.rotateKem())
        }

        override fun decryptApprovalEnvelope(
            envelopeJson: String,
            expectedWorkerId: String,
            workerEd25519Hex: String,
            workerMldsa65Hex: String,
            nowUnix: Long
        ): DecryptedApprovalPayload = guardFfi("decryptApprovalEnvelope") {
            val res = nativeHandle.decryptApprovalEnvelope(
                envelopeJson = envelopeJson,
                expectedWorkerId = expectedWorkerId,
                workerEd25519Hex = workerEd25519Hex,
                workerMldsa65Hex = workerMldsa65Hex,
                nowUnix = nowUnix.toULong()
            )
            json.decodeFromString(DecryptedApprovalPayload.serializer(), res.payloadJson)
        }

        override fun signDeviceHttpRequest(
            method: String,
            pathAndQuery: String,
            bodyBytes: ByteArray,
            workerId: String,
            timestampSec: Long,
            nonce: String
        ): String = guardFfi("signDeviceHttpRequest") {
            nativeHandle.signDeviceHttpRequest(
                method = method,
                pathAndQuery = pathAndQuery,
                bodyBytes = bodyBytes,
                workerId = workerId,
                timestamp = timestampSec.toULong(),
                nonce = nonce
            )
        }

        override fun signCompositeTranscript(transcriptCbor: ByteArray): String = guardFfi("signTranscriptCborB64u") {
            nativeHandle.signTranscriptCborB64u(transcriptCbor)
        }

        override fun verifyWorkerSignature(
            transcriptCbor: ByteArray,
            workerEd25519Hex: String,
            workerMldsa65Hex: String,
            sigBase64Url: String
        ): Boolean = guardFfi("verifyWorkerSignature") {
            nativeHandle.verifyWorkerSignature(transcriptCbor, workerEd25519Hex, workerMldsa65Hex, sigBase64Url)
        }

        override fun sealForKeystore(wrappingKey32: ByteArray): ByteArray = guardFfi("sealForKeystore") {
            nativeHandle.sealForKeystore(wrappingKey32)
        }

        override fun close() = nativeHandle.close()
    }

    private inner class NativePolicyEngineHandle(
        private val nativeHandle: PolicyEngineHandle,
        private val json: Json
    ) : OpaquePolicyEngineHandle {
        override fun evaluateEoaTx(unsignedTxRlp: ByteArray, contextJson: String): ClearSigningDisplayModel =
            guardFfi("evaluateEoaTx") {
                RustFfiCodecs.parseRustDisplayModelJson(
                    nativeHandle.evaluateEoaTx(unsignedTxRlp, contextJson)
                )
            }

        override fun evaluateUserOp(userOpJson: String, contextJson: String): ClearSigningDisplayModel =
            guardFfi("evaluateUserOp") {
                RustFfiCodecs.parseRustDisplayModelJson(
                    nativeHandle.evaluateUserOp(userOpJson, contextJson)
                )
            }

        override fun checkAddressPoisoning(candidateAddress: String, ensName: String?): PoisoningReport =
            guardFfi("checkAddressPoisoning") {
                val res = nativeHandle.checkAddressPoisoning(candidateAddress, ensName)
                PoisoningReport(
                    isSuspicious = res.poisoningAlertMessage != null || res.homoglyphOrConfusableName,
                    matchedReferenceLabel = res.trustedLabel,
                    homoglyphDetected = res.homoglyphOrConfusableName,
                    details = res.poisoningAlertMessage
                )
            }

        override fun formatMiddleHighlightAddress(address: String): ChunkedAddressDisplayModel =
            AntiPoisoningFormatter.formatMiddleHighlightAddress(address)

        override fun setPanicFreeze(frozen: Boolean, reason: String?, nowUnix: Long) = guardFfi("setPanicFreeze") {
            nativeHandle.setPanicFreeze(frozen, reason, nowUnix.toULong())
        }

        override fun isPanicFrozen(): Boolean = guardFfi("isPanicFrozen") { nativeHandle.isPanicFrozen() }

        override fun setAgentMuted(agentId: String, muted: Boolean) = guardFfi("setAgentMuted") {
            nativeHandle.setAgentMuted(agentId, muted)
        }

        override fun isAgentMuted(agentId: String): Boolean = guardFfi("isAgentMuted") {
            nativeHandle.isAgentMuted(agentId)
        }

        override fun recordCommittedSpend(
            chainId: Long,
            assetId: String,
            amountAtomic: String,
            usdMicros: Long?,
            recipient: String?,
            timestampSec: Long
        ) = guardFfi("recordCommittedSpend") {
            nativeHandle.recordCommittedSpend(
                chainId = chainId.toULong(),
                assetId = assetId,
                amountAtomic = amountAtomic,
                usdMicros = usdMicros?.toULong(),
                recipient = recipient,
                timestamp = timestampSec.toULong()
            )
        }

        override fun exportStateJson(): String = guardFfi("exportStateJson") { nativeHandle.exportStateJson() }

        override fun close() = nativeHandle.close()
    }

    private inner class NativeAuthLogHandle(
        private val nativeHandle: AuthLogHandle,
        private val json: Json
    ) : OpaqueAuthLogHandle {
        override fun appendEntry(eventInputJson: String): AuthLogEntry = guardFfi("appendEntry") {
            json.decodeFromString(AuthLogEntry.serializer(), nativeHandle.appendEntry(eventInputJson))
        }

        override fun verifyChain(): Boolean = guardFfi("verifyChain") { nativeHandle.verifyChain() }

        override fun latestHead(): AuthLogHead = guardFfi("latestHeadJson") {
            json.decodeFromString(AuthLogHead.serializer(), nativeHandle.latestHeadJson())
        }

        override fun verifyWorkerHead(
            workerHeadJson: String,
            workerId: String,
            workerEd25519Hex: String,
            workerMldsa65Hex: String,
            lastSeenSeq: Long,
            lastSeenEventHash: String?
        ): Boolean = guardFfi("verifyWorkerHead") {
            nativeHandle.verifyWorkerHead(
                workerHeadJson = workerHeadJson,
                workerId = workerId,
                workerEd25519Hex = workerEd25519Hex,
                workerMldsa65Hex = workerMldsa65Hex,
                lastSeenSeq = lastSeenSeq.toULong(),
                lastSeenEventHash = lastSeenEventHash
            )
        }

        override fun close() = nativeHandle.close()
    }
}

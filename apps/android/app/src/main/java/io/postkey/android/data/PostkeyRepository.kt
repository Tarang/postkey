package io.postkey.android.data

import io.postkey.android.bridge.AntiPoisoningFormatter
import io.postkey.android.bridge.ClearSigningDisplayModel
import io.postkey.android.bridge.DecryptedApprovalPayload
import io.postkey.android.bridge.DeterministicCbor
import io.postkey.android.bridge.PocketMode
import io.postkey.android.bridge.PolicyWarning
import io.postkey.android.bridge.PostkeyCoreBridge
import io.postkey.android.bridge.RustFfiCodecs
import io.postkey.android.bridge.SupportedIntent
import io.postkey.android.bridge.UntrustedAgentContext
import io.postkey.android.security.BiometricCryptoRunner
import io.postkey.android.security.DeviceKeyManager
import io.postkey.android.security.HardwareSecurityException
import io.postkey.android.security.LocalSafetyStore
import io.postkey.android.security.P256SignatureCodec
import io.postkey.android.security.PendingBroadcastTx
import io.postkey.android.security.SpendingKeyManager
import io.postkey.android.security.VaultBlobStorage
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.HttpUrl.Companion.toHttpUrl
import java.math.BigDecimal
import java.util.Base64

data class PendingPairingSession(
    val qr: PairingQrPayload,
    val challengeResponse: PairChallengeResponse,
    val verifiedCommitmentCode: String
)

data class DecodedInboxApproval(
    val dto: PendingApprovalDto,
    val decrypted: DecryptedApprovalPayload?,
    val displayModel: ClearSigningDisplayModel,
    val spendUsdMicros: Long? = null,
    val maxFeeUsdMicros: Long? = null,
    val oracleExpectedOutAtomic: String? = null,
    val secondaryChecksCompleted: Boolean = false
)

data class FreezeOperationResult(
    val localFrozen: Boolean,
    val coordinatorSynced: Boolean,
    val coordinatorError: String?,
    val residualPendingTxs: List<PendingBroadcastTx>
)

sealed class ApprovalExecutionResult {
    data class BroadcastSubmitted(val txHash: String, val nonce: Long, val workerNotified: Boolean) : ApprovalExecutionResult()
    data class SubmissionUnknown(val localTxHash: String?, val reason: String) : ApprovalExecutionResult()
    data class Failed(val message: String) : ApprovalExecutionResult()
}

/**
 * Coordinates phone-authoritative approval decoding, mutual pairing, push-independent inbox,
 * direct broadcast, rolling spend tracking, offline Panic Freeze, OAuth consent, and audit logging.
 */
class PostkeyRepository(
    val bridge: PostkeyCoreBridge,
    val spendingKeyManager: SpendingKeyManager,
    val deviceKeyManager: DeviceKeyManager,
    val safetyStore: LocalSafetyStore,
    val addressBookStore: AddressBookStore,
    val authLogStore: AuthorizationLogStore,
    val nonceManager: LocalNonceManager,
    val workerApi: WorkerApiClient,
    val broadcastClient: DirectBroadcastClient,
    private val storage: VaultBlobStorage,
    private val json: Json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
) {
    companion object {
        private const val PAIRED_WORKER_KEY = "paired_worker_config_v1"
    }

    @Volatile
    private var pairedConfig: PairedWorkerConfig? = loadPairedConfig()

    val currentPairedWorker: PairedWorkerConfig?
        get() = pairedConfig

    val isPaired: Boolean
        get() = pairedConfig != null

    /**
     * Step 1 of Mutually Authenticated Pairing (DESIGN.md §3.3, #10-#13, #29):
     * - Parses QR JSON, checks protocol version, `expires_at`, and HTTPS origin.
     * - Computes `bootstrap_mac` over canonical CBOR payload (including Smart Account CREATE2 fields).
     * - Verifies Worker's returned `(worker_pub_ed25519, worker_pub_mldsa65)` SHA-256 fingerprint
     *   in CONSTANT TIME against `qr.workerPubFingerprint` (prevents MITM key-substitution!).
     * - Verifies Worker's composite Ed25519+ML-DSA-65 signature over canonical deterministic CBOR
     *   `postkey/v1/pair-worker-challenge` transcript.
     * - Verifies local `XXX-XXX` pairing commitment code matches Worker's code before user review.
     */
    suspend fun initiatePairingChallenge(
        qrJson: String,
        deviceName: String = "Postkey Android",
        nowEpochSec: Long = System.currentTimeMillis() / 1000
    ): PendingPairingSession {
        val qr = json.decodeFromString(PairingQrPayload.serializer(), qrJson.trim())
        require(qr.v == "postkey/v1") { "Unsupported pairing protocol version: ${qr.v}" }
        require(nowEpochSec <= qr.expiresAt) { "Pairing QR code has expired" }
        workerApi.validateWorkerBaseUrl(qr.workerUrl)

        val pocket = spendingKeyManager.currentRecord
            ?: throw HardwareSecurityException.KeyNotProvisioned("pocket")
        val devicePubs = deviceKeyManager.ensureProvisioned()

        val pocketPubKeyHex = if (pocket.pocketMode == PocketMode.SMART_ACCOUNT &&
            pocket.smartP256PubXHex != null && pocket.smartP256PubYHex != null
        ) {
            "0x04${pocket.smartP256PubXHex.removePrefix("0x")}${pocket.smartP256PubYHex.removePrefix("0x")}"
        } else {
            null
        }
        val pocketPubKeyBytes = pocketPubKeyHex?.let { hexToBytes(it) } ?: ByteArray(0)
        val pocketPubKeyB64Url = if (pocketPubKeyBytes.isNotEmpty()) {
            Base64.getUrlEncoder().withoutPadding().encodeToString(pocketPubKeyBytes)
        } else {
            null
        }

        val bootstrapPayloadJson = RustFfiCodecs.buildPairingBootstrapPayloadJson(
            workerId = qr.workerId,
            pairingNonce = qr.pairingNonce,
            expiresAt = qr.expiresAt,
            deviceId = devicePubs.deviceId,
            deviceAuthPubEd25519 = decodeKeyBytes(devicePubs.deviceAuthPubEd25519),
            deviceAuthPubMldsa65 = decodeKeyBytes(devicePubs.deviceAuthPubMldsa65),
            deviceKemPubX25519 = decodeKeyBytes(devicePubs.deviceKemPubX25519),
            deviceKemPubMlkem768 = decodeKeyBytes(devicePubs.deviceKemPubMlkem768),
            pocketAddress = pocket.pocketAddress,
            pocketMode = pocket.pocketMode,
            pocketPubKey = pocketPubKeyBytes,
            factoryAddress = pocket.factoryAddress,
            backupOwnerAddress = pocket.backupOwnerAddress,
            recoveryDelaySec = pocket.recoveryDelaySec,
            accountSaltHex = pocket.accountSaltHex
        )

        val bootstrapMac = bridge.computePairingBootstrapMac(
            macKeyBase64Url = qr.macKey,
            payloadJson = bootstrapPayloadJson
        )

        val req = PairChallengeRequest(
            pairingNonce = qr.pairingNonce,
            expiresAt = qr.expiresAt,
            bootstrapMac = bootstrapMac,
            deviceId = devicePubs.deviceId,
            deviceName = deviceName,
            platform = "android",
            deviceAuthPubEd25519 = devicePubs.deviceAuthPubEd25519,
            deviceAuthPubMldsa65 = devicePubs.deviceAuthPubMldsa65,
            deviceKemPubX25519 = devicePubs.deviceKemPubX25519,
            deviceKemPubMlkem768 = devicePubs.deviceKemPubMlkem768,
            pocketAddress = pocket.pocketAddress.lowercase(),
            pocketMode = pocket.pocketMode,
            pocketPubKey = pocketPubKeyB64Url,
            backupOwner = pocket.backupOwnerAddress?.lowercase(),
            factoryAddress = pocket.factoryAddress?.lowercase(),
            recoveryDelay = pocket.recoveryDelaySec,
            accountSalt = pocket.accountSaltHex?.lowercase()
        )

        val challengeResp = workerApi.pairChallenge(qr.workerUrl, req)
        require(challengeResp.workerId == qr.workerId) {
            "Worker ID mismatch during pairing challenge"
        }

        // CRITICAL (#29 Finding 2a): Verify returned Worker public keys match QR fingerprint in constant time!
        val workerEdBytes = decodeKeyBytes(challengeResp.workerPubEd25519)
        val workerMldsaBytes = decodeKeyBytes(challengeResp.workerPubMldsa65)
        val fingerprintMatches = DeterministicCbor.verifyWorkerPubFingerprintConstantTime(
            expectedFingerprint = qr.workerPubFingerprint,
            ed25519PubBytes = workerEdBytes,
            mldsa65PubBytes = workerMldsaBytes
        )
        require(fingerprintMatches) {
            "MITM ALERT: Worker public key fingerprint does NOT match QR worker_pub_fingerprint — aborting pairing!"
        }

        // Verify Worker composite Ed25519+ML-DSA-65 signature over canonical CBOR challenge transcript (#29 Finding 2b)
        val challengeTranscriptCbor = DeterministicCbor.buildPairingWorkerChallengeTranscriptCbor(
            workerId = qr.workerId,
            deviceId = devicePubs.deviceId,
            pairingNonce = qr.pairingNonce,
            workerChallengeNonce = challengeResp.workerChallengeNonce,
            expiresAt = qr.expiresAt,
            deviceAuthPubEd25519 = decodeKeyBytes(devicePubs.deviceAuthPubEd25519),
            deviceAuthPubMldsa65 = decodeKeyBytes(devicePubs.deviceAuthPubMldsa65),
            deviceKemPubX25519 = decodeKeyBytes(devicePubs.deviceKemPubX25519),
            deviceKemPubMlkem768 = decodeKeyBytes(devicePubs.deviceKemPubMlkem768),
            pocketAddress = pocket.pocketAddress,
            pocketMode = pocket.pocketMode,
            pocketPubKey = pocketPubKeyBytes
        )
        val workerSigValid = deviceKeyManager.withDeviceIdentity { handle ->
            handle.verifyWorkerSignature(
                transcriptCbor = challengeTranscriptCbor,
                workerEd25519Hex = workerEdBytes.toHex(),
                workerMldsa65Hex = workerMldsaBytes.toHex(),
                sigBase64Url = challengeResp.workerSignature
            )
        }
        require(workerSigValid) { "Worker challenge signature verification FAILED — aborting pairing!" }

        val localCommitment = bridge.computePairingCommitment(
            workerId = qr.workerId,
            deviceId = devicePubs.deviceId,
            pairingNonce = qr.pairingNonce,
            workerChallengeNonce = challengeResp.workerChallengeNonce,
            pocketAddress = pocket.pocketAddress
        )
        require(localCommitment.equals(challengeResp.pairingCommitmentCode, ignoreCase = true)) {
            "Pairing commitment mismatch (local=$localCommitment vs worker=${challengeResp.pairingCommitmentCode})"
        }

        return PendingPairingSession(
            qr = qr,
            challengeResponse = challengeResp,
            verifiedCommitmentCode = localCommitment
        )
    }

    /**
     * Step 2 of Mutually Authenticated Pairing:
     * Signs canonical CBOR `postkey/v1/pair-device-confirm` via `device-auth` AND canonical CBOR
     * `postkey/v1/pair-pop` via wallet spending key (`secp256k1_eip191` or StrongBox `p256_sha256`).
     */
    suspend fun confirmPairing(
        session: PendingPairingSession,
        biometricRunner: BiometricCryptoRunner
    ): PairedWorkerConfig {
        val pocket = spendingKeyManager.currentRecord
            ?: throw HardwareSecurityException.KeyNotProvisioned("pocket")
        val deviceId = deviceKeyManager.deviceId ?: deviceKeyManager.ensureProvisioned().deviceId

        val popTranscriptCbor = DeterministicCbor.buildPairingPopTranscriptCbor(
            workerId = session.qr.workerId,
            deviceId = deviceId,
            pairingNonce = session.qr.pairingNonce,
            workerChallengeNonce = session.challengeResponse.workerChallengeNonce,
            pocketAddress = pocket.pocketAddress,
            pocketMode = pocket.pocketMode,
            factoryAddress = pocket.factoryAddress,
            backupOwnerAddress = pocket.backupOwnerAddress,
            recoveryDelaySec = pocket.recoveryDelaySec,
            accountSaltHex = pocket.accountSaltHex
        )

        val (walletPopSigB64Url, scheme) = when (pocket.pocketMode) {
            PocketMode.EOA -> {
                val sigBytes = spendingKeyManager.withUnlockedEoaSpendingHandle(
                    safetyStore = safetyStore,
                    agentId = null,
                    promptTitle = "Confirm Pocket Ownership",
                    promptSubtitle = "Sign pairing proof-of-possession for ${session.qr.workerId}",
                    biometricRunner = biometricRunner
                ) { handle ->
                    handle.signPairingPop(popTranscriptCbor)
                }
                Base64.getUrlEncoder().withoutPadding().encodeToString(sigBytes) to "secp256k1_eip191"
            }

            PocketMode.SMART_ACCOUNT -> {
                // StrongBox SHA256withECDSA hashes popTranscriptCbor inside hardware (wallet_pop_scheme: p256_sha256)
                val normSig = spendingKeyManager.signSmartAccountP256(
                    preimageBytes = popTranscriptCbor,
                    safetyStore = safetyStore,
                    agentId = null,
                    promptTitle = "Confirm Smart Pocket Ownership",
                    promptSubtitle = "Hardware P-256 pairing proof-of-possession for ${session.qr.workerId}",
                    biometricRunner = biometricRunner
                )
                val sig64 = hexToBytes(normSig.rHex) + hexToBytes(normSig.sHex)
                Base64.getUrlEncoder().withoutPadding().encodeToString(sig64) to "p256_sha256"
            }
        }

        // CRITICAL (#29 Finding 2c): Sign canonical CBOR `postkey/v1/pair-device-confirm` transcript!
        val deviceConfirmCbor = DeterministicCbor.buildPairingDeviceConfirmTranscriptCbor(
            workerId = session.qr.workerId,
            deviceId = deviceId,
            pairingNonce = session.qr.pairingNonce,
            workerChallengeNonce = session.challengeResponse.workerChallengeNonce,
            pocketAddress = pocket.pocketAddress,
            pocketMode = pocket.pocketMode
        )
        val deviceAuthSig = deviceKeyManager.withDeviceIdentity { handle ->
            handle.signCompositeTranscript(deviceConfirmCbor)
        }

        val resp = workerApi.pairConfirm(
            workerUrl = session.qr.workerUrl,
            request = PairConfirmRequest(
                pairingNonce = session.qr.pairingNonce,
                deviceId = deviceId,
                deviceAuthSignature = deviceAuthSig,
                walletPopSignature = walletPopSigB64Url,
                walletPopScheme = scheme
            )
        )

        val workerEdHex = decodeKeyBytes(session.challengeResponse.workerPubEd25519).toHex()
        val workerMldsaHex = decodeKeyBytes(session.challengeResponse.workerPubMldsa65).toHex()
        val config = PairedWorkerConfig(
            workerUrl = session.qr.workerUrl,
            workerId = session.qr.workerId,
            workerPubEd25519 = workerEdHex,
            workerPubMldsa65 = workerMldsaHex,
            workerPubFingerprint = session.qr.workerPubFingerprint,
            pocketId = resp.pocketId,
            deviceId = resp.deviceId
        )
        synchronized(this) {
            pairedConfig = config
            storage.writeString(PAIRED_WORKER_KEY, json.encodeToString(PairedWorkerConfig.serializer(), config))
        }
        authLogStore.append(
            action = "DEVICE_PAIRED",
            details = "Paired worker=${config.workerId} mode=${resp.pocketMode.name}"
        )
        resp.eventHead?.let {
            authLogStore.verifyAndRecordWorkerHead(
                workerHead = it,
                workerId = config.workerId,
                workerEd25519Hex = config.workerPubEd25519,
                workerMldsa65Hex = config.workerPubMldsa65,
                deviceKeyManager = deviceKeyManager
            )
        }
        return config
    }

    /**
     * Decodes a pending approval strictly on the phone from the verified HPKE/X-Wing envelope's
     * raw unsigned tx / UserOp bytes — NEVER trusting the Worker's summary!
     */
    suspend fun decodePendingApprovalLocally(
        dto: PendingApprovalDto,
        config: PairedWorkerConfig,
        runSecondaryRpcChecks: Boolean = false,
        nowEpochSec: Long = System.currentTimeMillis() / 1000
    ): DecodedInboxApproval {
        val envelope = dto.sealedEnvelope
        if (envelope == null) {
            return DecodedInboxApproval(
                dto = dto,
                decrypted = null,
                displayModel = hardBlockedDisplay(
                    dto = dto,
                    reason = "Missing HPKE/X-Wing sealed approval envelope — Worker summary is untrusted and cannot be signed"
                )
            )
        }

        // CRITICAL (#29 Finding 1a): Pin envelope AAD fields against paired config & DTO BEFORE decryption!
        if (envelope.workerId != config.workerId) {
            return DecodedInboxApproval(
                dto, null, hardBlockedDisplay(dto, "Envelope worker_id '${envelope.workerId}' does not match pinned worker '${config.workerId}'")
            )
        }
        if (envelope.deviceId != config.deviceId) {
            return DecodedInboxApproval(
                dto, null, hardBlockedDisplay(dto, "Envelope device_id '${envelope.deviceId}' does not match this device '${config.deviceId}'")
            )
        }
        if (envelope.approvalId != dto.approvalId) {
            return DecodedInboxApproval(
                dto, null, hardBlockedDisplay(dto, "Envelope approval_id mismatch")
            )
        }
        if (envelope.chainId != dto.chainId) {
            return DecodedInboxApproval(
                dto, null, hardBlockedDisplay(dto, "Envelope chain_id ${envelope.chainId} does not match DTO chain_id ${dto.chainId}")
            )
        }
        if (nowEpochSec > envelope.expiresAt) {
            return DecodedInboxApproval(
                dto, null, hardBlockedDisplay(dto, "Approval envelope has expired")
            )
        }

        // 1. Encrypt-then-Sign: verify Worker composite sig + pinned worker_id + nowUnix BEFORE X-Wing decapsulation
        val decrypted = runCatching {
            val envJson = json.encodeToString(SealedApprovalEnvelopeDto.serializer(), envelope)
            deviceKeyManager.withDeviceIdentity { handle ->
                handle.decryptApprovalEnvelope(
                    envelopeJson = envJson,
                    expectedWorkerId = config.workerId,
                    workerEd25519Hex = config.workerPubEd25519,
                    workerMldsa65Hex = config.workerPubMldsa65,
                    nowUnix = nowEpochSec
                )
            }
        }.getOrElse { err ->
            return DecodedInboxApproval(
                dto = dto,
                decrypted = null,
                displayModel = hardBlockedDisplay(
                    dto = dto,
                    reason = "Envelope verification/decryption failed: ${err.message}"
                )
            )
        }

        if (decrypted.approvalId != dto.approvalId ||
            decrypted.chainId != dto.chainId ||
            decrypted.sequence != envelope.sequence ||
            decrypted.expiresAt != envelope.expiresAt
        ) {
            return DecodedInboxApproval(
                dto = dto,
                decrypted = null,
                displayModel = hardBlockedDisplay(dto, "Decrypted payload metadata mismatches authenticated envelope AAD")
            )
        }

        // 2. Verify signed canonical token registry against pinned Postkey root pubkey (#29 Finding 1b)
        val registryJson = runCatching { bridge.verifiedCanonicalRegistryJson() }.getOrElse { err ->
            return DecodedInboxApproval(
                dto = dto,
                decrypted = decrypted,
                displayModel = hardBlockedDisplay(
                    dto = dto,
                    reason = "Canonical token registry verification failed: ${err.message}",
                    agentId = decrypted.agentId,
                    agentName = decrypted.agentName,
                    statedReason = decrypted.statedReason.orEmpty()
                )
            )
        }

        // 3. Decode raw unsigned tx / UserOp bytes strictly inside PostkeyCore policy engine
        val pocket = spendingKeyManager.currentRecord
        val pocketAddrForPolicy = pocket?.pocketAddress
            ?: "0x0000000000000000000000000000000000000000"
        val rustPolicyStateJson = RustFfiCodecs.buildRustPolicyStateJson(
            pocketAddress = pocketAddrForPolicy,
            safetyState = safetyStore.state,
            addressBookStore = addressBookStore,
            existingExportedPolicyStateJson = safetyStore.state.policyStateJson
        )
        var baseModel = runCatching {
            evaluateThroughPolicyEngine(
                registryJson = registryJson,
                rustPolicyStateJson = rustPolicyStateJson,
                decrypted = decrypted,
                nowEpochSec = nowEpochSec
            )
        }.getOrElse { err ->
            return DecodedInboxApproval(
                dto = dto,
                decrypted = null,
                displayModel = hardBlockedDisplay(
                    dto = dto,
                    reason = "Local transaction decoder rejected bytes: ${err.message}",
                    agentId = decrypted.agentId,
                    agentName = decrypted.agentName,
                    statedReason = decrypted.statedReason.orEmpty()
                )
            )
        }

        // 4. Independent secondary RPC + multi-asset USD & swap oracle checks (#29 Finding 5b, #73)
        var computedSpendUsdMicros: Long? = null
        var computedMaxFeeUsdMicros: Long? = null
        var computedOracleOutAtomic: String? = null
        var secChecksResult: IndependentCheckResult? = null

        var reEvalFailureReason: String? = null
        val initialRecipient = baseModel.guaranteed?.recipientAddress
        if (runSecondaryRpcChecks && initialRecipient != null && pocket != null) {
            val decodedIntent = baseModel.guaranteed?.decodedIntent
            val priceKey = resolveDefiLlamaPriceKey(decodedIntent)
            val minExpectedPrice = resolveMinExpectedUnitUsd(decodedIntent)
            val secChecks = broadcastClient.runIndependentSecondaryChecks(
                chainId = decrypted.chainId,
                fromAddress = pocket.pocketAddress,
                targetAddress = initialRecipient,
                priceLookupCoinKey = priceKey,
                minExpectedPriceUsd = minExpectedPrice
            )
            secChecksResult = secChecks

            // Fetch independent USD prices for outgoing asset, native gas, and swap output (BigDecimal, zero overflow)
            if (decodedIntent != null) {
                val (inAssetId, inAtomic, outAssetId) = when (decodedIntent) {
                    is SupportedIntent.NativeTransfer ->
                        Triple("eip155:${decodedIntent.chainId}/slip44:60", decodedIntent.amountAtomic, null)
                    is SupportedIntent.Erc20Transfer ->
                        Triple(decodedIntent.assetId, decodedIntent.amountAtomic, null)
                    is SupportedIntent.ExactInputSwap ->
                        Triple(decodedIntent.assetIn, decodedIntent.amountInAtomic, decodedIntent.assetOut)
                }
                val inKey = defillamaCoinKeyForAsset(decodedIntent.chainId, inAssetId)
                val outKey = outAssetId?.let { defillamaCoinKeyForAsset(decodedIntent.chainId, it) }
                val nativeKey = "coingecko:ethereum"
                val prices = broadcastClient.fetchIndependentPricesUsd(
                    listOfNotNull(inKey, outKey, nativeKey)
                )
                val inDecimals = lookupAssetDecimals(registryJson, inAssetId)
                val outDecimals = outAssetId?.let { lookupAssetDecimals(registryJson, it) }
                val inPrice = inKey?.let { prices[it] }
                val outPrice = outKey?.let { prices[it] }
                val nativePrice = prices[nativeKey]

                if (inDecimals != null && inPrice != null) {
                    computedSpendUsdMicros = RustFfiCodecs.computeUsdMicros(inAtomic, inDecimals, inPrice)
                }
                if (nativePrice != null) {
                    computedMaxFeeUsdMicros = RustFfiCodecs.computeUsdMicros(
                        decodedIntent.maxTotalFeeNativeAtomic,
                        18,
                        nativePrice
                    )
                }
                if (inDecimals != null && outDecimals != null && inPrice != null && outPrice != null) {
                    computedOracleOutAtomic = RustFfiCodecs.computeOracleExpectedOutAtomic(
                        amountInAtomic = inAtomic,
                        inDecimals = inDecimals,
                        inPriceUsd = inPrice,
                        outDecimals = outDecimals,
                        outPriceUsd = outPrice
                    )
                }

                // Re-evaluate through Rust PolicyEngine with real USD caps + oracle slippage evidence!
                if (computedSpendUsdMicros != null || computedMaxFeeUsdMicros != null || computedOracleOutAtomic != null) {
                    runCatching {
                        baseModel = evaluateThroughPolicyEngine(
                            registryJson = registryJson,
                            rustPolicyStateJson = rustPolicyStateJson,
                            decrypted = decrypted,
                            nowEpochSec = nowEpochSec,
                            spendUsdMicros = computedSpendUsdMicros,
                            maxFeeUsdMicros = computedMaxFeeUsdMicros,
                            oracleExpectedOutAtomic = computedOracleOutAtomic,
                            simulationBalanceDiff = secChecks.simulationSummary,
                            simulationBlockRef = secChecks.pinnedBlockHash
                        )
                    }.onFailure { err ->
                        reEvalFailureReason = "Policy re-evaluation with independent price data failed: ${err.message}"
                    }
                }
            }
        }

        // 5. Enforce local phone safety overlays (offline Panic Freeze, Agent Mute, Anti-Poisoning, Sanitization)
        val extraHardBlocks = baseModel.hardBlockedReasons.toMutableList()
        reEvalFailureReason?.let { extraHardBlocks += it }
        if (safetyStore.isLocallyFrozen) {
            extraHardBlocks += "Local Panic Freeze is active on this phone"
        }
        if (safetyStore.isAgentMuted(decrypted.agentId)) {
            extraHardBlocks += "Agent '${AntiPoisoningFormatter.sanitizeUntrustedText(decrypted.agentName, 40)}' is locally muted"
        }
        if (pocket != null && pocket.isKeyPermanentlyInvalidated) {
            extraHardBlocks += "Spending key was invalidated by biometric enrollment change — recovery required"
        }

        val recipientAddr = baseModel.guaranteed?.recipientAddress
        val localBookEntry = recipientAddr?.let { addressBookStore.lookupLabel(it) }
        val poisoningReport = recipientAddr?.let {
            AntiPoisoningFormatter.checkAddressPoisoning(
                candidateAddress = it,
                ensName = null,
                trustedReferences = addressBookStore.trustedAntiPoisoningReferences()
            )
        } ?: baseModel.estimated?.poisoningReport

        val enrichedWarnings = (baseModel.estimated?.warnings ?: emptyList()).toMutableList()
        if (poisoningReport?.isSuspicious == true && !enrichedWarnings.contains(PolicyWarning.ADDRESS_POISONING_SIMILAR)) {
            enrichedWarnings += PolicyWarning.ADDRESS_POISONING_SIMILAR
        }
        if (recipientAddr != null && !addressBookStore.isKnownOutboundOrBook(recipientAddr) &&
            !enrichedWarnings.contains(PolicyWarning.NEW_RECIPIENT)
        ) {
            enrichedWarnings += PolicyWarning.NEW_RECIPIENT
        }

        var updatedEstimated = baseModel.estimated?.copy(
            warnings = enrichedWarnings.distinct(),
            poisoningReport = poisoningReport ?: baseModel.estimated.poisoningReport,
            chunkedRecipient = recipientAddr?.let { AntiPoisoningFormatter.formatMiddleHighlightAddress(it) }
                ?: baseModel.estimated.chunkedRecipient
        )

        if (secChecksResult != null && updatedEstimated != null) {
            val combinedWarnings = (updatedEstimated.warnings + secChecksResult.additionalWarnings).distinct()
            if (secChecksResult.additionalWarnings.contains(PolicyWarning.PRICE_DEVIATION)) {
                extraHardBlocks += "Independent price sanity check failed: ${secChecksResult.priceCheckSummary}"
            }
            updatedEstimated = updatedEstimated.copy(
                simulationBalanceDiff = updatedEstimated.simulationBalanceDiff ?: secChecksResult.simulationSummary,
                simulationBlockPinned = secChecksResult.pinnedBlockHash ?: updatedEstimated.simulationBlockPinned,
                independentPriceCheckSummary = secChecksResult.priceCheckSummary,
                priceCheckPassed = secChecksResult.priceCheckPassed,
                warnings = combinedWarnings
            )
        }

        val updatedGuaranteed = baseModel.guaranteed?.copy(
            recipientLabel = localBookEntry?.label ?: baseModel.guaranteed.recipientLabel,
            isExternalVaultSelfTransfer = localBookEntry?.isExternalVault ?: baseModel.guaranteed.isExternalVaultSelfTransfer
        )

        val sanitizedUntrusted = UntrustedAgentContext(
            agentId = AntiPoisoningFormatter.sanitizeUntrustedText(decrypted.agentId, 64),
            agentName = AntiPoisoningFormatter.sanitizeUntrustedText(decrypted.agentName, 48),
            sanitizedStatedReason = AntiPoisoningFormatter.sanitizeUntrustedText(decrypted.statedReason.orEmpty(), 180),
            collapsedByDefault = true
        )

        val finalDisplay = baseModel.copy(
            approvalId = decrypted.approvalId,
            quoteId = decrypted.quoteId,
            requestCode = AntiPoisoningFormatter.sanitizeUntrustedText(decrypted.requestCode, 32),
            sequence = decrypted.sequence,
            expiresAt = decrypted.expiresAt,
            guaranteed = updatedGuaranteed,
            estimated = updatedEstimated,
            untrustedContext = sanitizedUntrusted,
            hardBlockedReasons = extraHardBlocks.distinct()
        )

        return DecodedInboxApproval(
            dto = dto,
            decrypted = decrypted,
            displayModel = finalDisplay,
            spendUsdMicros = computedSpendUsdMicros,
            maxFeeUsdMicros = computedMaxFeeUsdMicros,
            oracleExpectedOutAtomic = computedOracleOutAtomic,
            secondaryChecksCompleted = runSecondaryRpcChecks
        )
    }

    /**
     * Fetches a fresh quote via `POST /v1/device/approvals/:id/requote`, decodes its raw unsigned
     * transaction bytes strictly locally, and enforces that user bounds (`maxSpend`, `minGain`,
     * `recipient`, `asset`) were NOT silently mutated (#11, #13, #29 Finding 6b).
     */
    suspend fun requoteAndDecodeApproval(
        original: DecodedInboxApproval,
        nowEpochSec: Long = System.currentTimeMillis() / 1000
    ): DecodedInboxApproval {
        val cfg = pairedConfig ?: throw IllegalStateException("Worker not paired")
        val refreshedDto = workerApi.requoteApproval(cfg, original.dto.approvalId)
        val refreshedDecoded = decodePendingApprovalLocally(
            dto = refreshedDto,
            config = cfg,
            runSecondaryRpcChecks = true,
            nowEpochSec = nowEpochSec
        )
        if (!verifyRequotePreservesBounds(original.displayModel, refreshedDecoded.displayModel)) {
            return refreshedDecoded.copy(
                displayModel = refreshedDecoded.displayModel.copy(
                    hardBlockedReasons = (refreshedDecoded.displayModel.hardBlockedReasons +
                        "Re-quoted transaction mutated reviewed on-chain constraints or failed to increment sequence").distinct()
                )
            )
        }
        return refreshedDecoded
    }

    /**
     * Strictly compares LOCALLY DECODED `GuaranteedOnChainConstraints.decodedIntent` objects
     * (NEVER untrusted envelope `intent` metadata!) and verifies `sequence` strictly increased (#29 Finding 6b).
     */
    fun verifyRequotePreservesBounds(
        original: ClearSigningDisplayModel,
        refreshed: ClearSigningDisplayModel
    ): Boolean {
        if (refreshed.approvalId != original.approvalId) return false
        if (refreshed.sequence <= original.sequence) return false
        val oldGuaranteed = original.guaranteed ?: return false
        val newGuaranteed = refreshed.guaranteed ?: return false
        if (newGuaranteed.chainId != oldGuaranteed.chainId) return false

        val oldIntent = oldGuaranteed.decodedIntent
        val newIntent = newGuaranteed.decodedIntent
        return when {
            oldIntent is SupportedIntent.NativeTransfer && newIntent is SupportedIntent.NativeTransfer -> {
                val oldAmt = oldIntent.amountAtomic.toBigIntegerOrNull() ?: return false
                val newAmt = newIntent.amountAtomic.toBigIntegerOrNull() ?: return false
                val oldFee = oldIntent.maxTotalFeeNativeAtomic.toBigIntegerOrNull() ?: return false
                val newFee = newIntent.maxTotalFeeNativeAtomic.toBigIntegerOrNull() ?: return false
                oldIntent.recipient.equals(newIntent.recipient, ignoreCase = true) &&
                    newAmt <= oldAmt &&
                    newFee <= oldFee
            }

            oldIntent is SupportedIntent.Erc20Transfer && newIntent is SupportedIntent.Erc20Transfer -> {
                val oldAmt = oldIntent.amountAtomic.toBigIntegerOrNull() ?: return false
                val newAmt = newIntent.amountAtomic.toBigIntegerOrNull() ?: return false
                val oldFee = oldIntent.maxTotalFeeNativeAtomic.toBigIntegerOrNull() ?: return false
                val newFee = newIntent.maxTotalFeeNativeAtomic.toBigIntegerOrNull() ?: return false
                oldIntent.assetId == newIntent.assetId &&
                    oldIntent.recipient.equals(newIntent.recipient, ignoreCase = true) &&
                    newAmt <= oldAmt &&
                    newFee <= oldFee
            }

            oldIntent is SupportedIntent.ExactInputSwap && newIntent is SupportedIntent.ExactInputSwap -> {
                val oldIn = oldIntent.amountInAtomic.toBigIntegerOrNull() ?: return false
                val newIn = newIntent.amountInAtomic.toBigIntegerOrNull() ?: return false
                val oldMinOut = oldIntent.minimumOutAtomic.toBigIntegerOrNull() ?: return false
                val newMinOut = newIntent.minimumOutAtomic.toBigIntegerOrNull() ?: return false
                val oldFee = oldIntent.maxTotalFeeNativeAtomic.toBigIntegerOrNull() ?: return false
                val newFee = newIntent.maxTotalFeeNativeAtomic.toBigIntegerOrNull() ?: return false
                oldIntent.assetIn == newIntent.assetIn &&
                    oldIntent.assetOut == newIntent.assetOut &&
                    oldIntent.recipient.equals(newIntent.recipient, ignoreCase = true) &&
                    oldIntent.adapter.adapterId == newIntent.adapter.adapterId &&
                    oldIntent.adapter.routerAddress.equals(newIntent.adapter.routerAddress, ignoreCase = true) &&
                    newIn <= oldIn &&
                    newMinOut >= oldMinOut &&
                    newFee <= oldFee
            }

            else -> false
        }
    }

    /**
     * Approves a locally verified Clear-Signing request via BiometricPrompt.CryptoObject,
     * broadcasts DIRECTLY from the phone to EVM RPC / ERC-4337 Bundler, records committed spend
     * into rolling 24h limits, tracks local nonce, and reports ONLY tx hash / status back to Worker.
     */
    suspend fun approveAndDirectBroadcast(
        approval: DecodedInboxApproval,
        biometricRunner: BiometricCryptoRunner,
        nowEpochSec: Long = System.currentTimeMillis() / 1000
    ): ApprovalExecutionResult {
        val display = approval.displayModel
        val decrypted = approval.decrypted
            ?: return ApprovalExecutionResult.Failed("Missing locally decrypted payload")
        val guaranteed = display.guaranteed
            ?: return ApprovalExecutionResult.Failed("Missing locally decoded constraints")
        if (!approval.secondaryChecksCompleted) {
            return ApprovalExecutionResult.Failed(
                "Independent secondary RPC & price verification has not completed yet — please wait"
            )
        }
        if (!display.canApprove) {
            return ApprovalExecutionResult.Failed(
                display.hardBlockedReasons.joinToString("; ").ifBlank { "Approval is blocked by local policy" }
            )
        }
        if (nowEpochSec > decrypted.expiresAt) {
            return ApprovalExecutionResult.Failed("Approval quote has expired — tap Refresh Quote")
        }
        if (safetyStore.isLocallyFrozen) {
            return ApprovalExecutionResult.Failed("Local Panic Freeze is active")
        }
        if (safetyStore.isAgentMuted(decrypted.agentId)) {
            return ApprovalExecutionResult.Failed("Agent is locally muted")
        }
        val pocket = spendingKeyManager.currentRecord
            ?: return ApprovalExecutionResult.Failed("Pocket not provisioned")
        val config = pairedConfig

        if (config != null) {
            runCatching {
                workerApi.submitDecision(config, decrypted.approvalId, ApprovalDecisionRequest(decision = "signing"))
            }
        }

        val registryJson = runCatching { bridge.verifiedCanonicalRegistryJson() }
            .getOrElse { return ApprovalExecutionResult.Failed("Registry signature check failed: ${it.message}") }
        val rustPolicyStateJson = RustFfiCodecs.buildRustPolicyStateJson(
            pocketAddress = pocket.pocketAddress,
            safetyState = safetyStore.state,
            addressBookStore = addressBookStore,
            existingExportedPolicyStateJson = safetyStore.state.policyStateJson
        )
        val contextJson = buildEvalContextJson(
            decrypted = decrypted,
            nowEpochSec = nowEpochSec,
            spendUsdMicros = approval.spendUsdMicros,
            maxFeeUsdMicros = approval.maxFeeUsdMicros,
            oracleExpectedOutAtomic = approval.oracleExpectedOutAtomic
        )

        return try {
            when (pocket.pocketMode) {
                PocketMode.EOA -> {
                    val unsignedRlp = hexToBytes(decrypted.unsignedTxBytesHex)
                    // Single-shot unseal + policy check + sign + immediate zeroize (#26, #29)
                    val signed = spendingKeyManager.signEip1559TxSingleShot(
                        unsignedTxRlp = unsignedRlp,
                        policyStateJson = rustPolicyStateJson,
                        registryJson = registryJson,
                        contextJson = contextJson,
                        safetyStore = safetyStore,
                        agentId = decrypted.agentId,
                        promptTitle = "Approve ${guaranteed.actionTitle}",
                        promptSubtitle = "${guaranteed.outgoingAmountFormatted} ${guaranteed.outgoingSymbol} • Code ${display.requestCode}",
                        biometricRunner = biometricRunner
                    )

                    nonceManager.reserveNonce(
                        pocketAddress = pocket.pocketAddress,
                        chainId = decrypted.chainId,
                        onChainPendingNonce = signed.nonce,
                        approvalId = decrypted.approvalId
                    )

                    when (val outcome = broadcastClient.broadcastRawEip1559Transaction(
                        chainId = decrypted.chainId,
                        rawSignedTxHex = signed.rawSignedTxHex,
                        expectedLocalTxHash = signed.txHash
                    )) {
                        is BroadcastOutcome.Submitted -> {
                            recordCommittedSpendIntoLocalPolicy(registryJson, guaranteed, nowEpochSec, approval.spendUsdMicros)
                            handleSubmittedBroadcast(
                                config = config,
                                pocketAddress = pocket.pocketAddress,
                                approvalId = decrypted.approvalId,
                                chainId = decrypted.chainId,
                                nonce = signed.nonce,
                                txHash = outcome.txHash,
                                recipientAddress = guaranteed.recipientAddress
                            )
                        }

                        is BroadcastOutcome.SubmissionUnknown -> {
                            // Also reserve rolling spend budget on SUBMISSION_UNKNOWN (#29 Finding 5a)
                            recordCommittedSpendIntoLocalPolicy(registryJson, guaranteed, nowEpochSec, approval.spendUsdMicros)
                            handleSubmissionUnknown(
                                config = config,
                                pocketAddress = pocket.pocketAddress,
                                approvalId = decrypted.approvalId,
                                chainId = decrypted.chainId,
                                nonce = signed.nonce,
                                localTxHash = outcome.localTxHash,
                                reason = outcome.reason
                            )
                        }

                        is BroadcastOutcome.RejectedByRpc -> {
                            authLogStore.append(
                                action = "BROADCAST_REJECTED",
                                approvalId = decrypted.approvalId,
                                chainId = decrypted.chainId,
                                details = "RPC rejected (${outcome.code}): ${outcome.reason}"
                            )
                            ApprovalExecutionResult.Failed("RPC rejected transaction: ${outcome.reason}")
                        }
                    }
                }

                PocketMode.SMART_ACCOUNT -> {
                    val userOpJson = String(hexToBytes(decrypted.unsignedTxBytesHex), Charsets.UTF_8)
                    val hwPrep = bridge.buildP256UserOpForHardwareSigning(
                        userOpJson = userOpJson,
                        registryJson = registryJson,
                        policyStateJson = rustPolicyStateJson,
                        contextJson = contextJson
                    )
                    // CRITICAL (#29 Finding 3b): Verify canSign, canApprove, sender == pocketAddress, and real nonce!
                    if (!hwPrep.canSign || !hwPrep.displayModel.canApprove) {
                        return ApprovalExecutionResult.Failed(
                            "Smart Account UserOp blocked by local policy: ${hwPrep.displayModel.hardBlockedReasons.joinToString("; ")}"
                        )
                    }
                    val opObj = json.parseToJsonElement(hwPrep.userOpJson).jsonObject
                    val opSender = opObj["sender"]?.jsonPrimitive?.contentOrNull.orEmpty()
                    if (!opSender.equals(pocket.pocketAddress, ignoreCase = true)) {
                        return ApprovalExecutionResult.Failed(
                            "UserOp sender '$opSender' does not match active Smart Pocket '${pocket.pocketAddress}'"
                        )
                    }
                    val realUserOpNonce = parseUintNonce(opObj["nonce"]?.jsonPrimitive?.contentOrNull)

                    val preimage121 = if (hwPrep.userOpSigningPayloadHex.isNotBlank()) {
                        hexToBytes(hwPrep.userOpSigningPayloadHex)
                    } else {
                        val entryPoint = broadcastClient.getConfig(decrypted.chainId).entryPointV07
                        P256SignatureCodec.buildUserOpSigningPreimage(
                            chainId = decrypted.chainId,
                            accountAddress = pocket.pocketAddress,
                            entryPointAddress = entryPoint,
                            userOpHashHex = hwPrep.userOpHashHex
                        )
                    }
                    require(preimage121.size == 121) {
                        "Invalid Smart Account UserOp signing preimage length: ${preimage121.size} (expected 121)"
                    }

                    // StrongBox/TEE SHA256withECDSA computes sha256(121-byte preimage) inside hardware (#15)
                    val p256Sig = spendingKeyManager.signSmartAccountP256(
                        preimageBytes = preimage121,
                        safetyStore = safetyStore,
                        agentId = decrypted.agentId,
                        promptTitle = "Approve Smart Pocket ${guaranteed.actionTitle}",
                        promptSubtitle = "${guaranteed.outgoingAmountFormatted} ${guaranteed.outgoingSymbol} • Code ${display.requestCode}",
                        biometricRunner = biometricRunner
                    )
                    val signedUserOpJson = bridge.finalizeP256UserOp(
                        unsignedUserOpJson = hwPrep.userOpJson,
                        rHex = p256Sig.rHex,
                        sHex = p256Sig.sHex
                    )

                    nonceManager.reserveNonce(
                        pocketAddress = pocket.pocketAddress,
                        chainId = decrypted.chainId,
                        onChainPendingNonce = realUserOpNonce,
                        approvalId = decrypted.approvalId
                    )

                    when (val outcome = broadcastClient.broadcastUserOperation(
                        chainId = decrypted.chainId,
                        signedUserOpJson = signedUserOpJson,
                        expectedUserOpHash = hwPrep.userOpHashHex
                    )) {
                        is BroadcastOutcome.Submitted -> {
                            recordCommittedSpendIntoLocalPolicy(registryJson, guaranteed, nowEpochSec, approval.spendUsdMicros)
                            handleSubmittedBroadcast(
                                config = config,
                                pocketAddress = pocket.pocketAddress,
                                approvalId = decrypted.approvalId,
                                chainId = decrypted.chainId,
                                nonce = realUserOpNonce,
                                txHash = outcome.txHash,
                                recipientAddress = guaranteed.recipientAddress
                            )
                        }

                        is BroadcastOutcome.SubmissionUnknown -> {
                            recordCommittedSpendIntoLocalPolicy(registryJson, guaranteed, nowEpochSec, approval.spendUsdMicros)
                            handleSubmissionUnknown(
                                config = config,
                                pocketAddress = pocket.pocketAddress,
                                approvalId = decrypted.approvalId,
                                chainId = decrypted.chainId,
                                nonce = realUserOpNonce,
                                localTxHash = outcome.localTxHash,
                                reason = outcome.reason
                            )
                        }

                        is BroadcastOutcome.RejectedByRpc -> {
                            authLogStore.append(
                                action = "USEROP_REJECTED",
                                approvalId = decrypted.approvalId,
                                chainId = decrypted.chainId,
                                details = "Bundler rejected (${outcome.code}): ${outcome.reason}"
                            )
                            ApprovalExecutionResult.Failed("Bundler rejected UserOperation: ${outcome.reason}")
                        }
                    }
                }
            }
        } catch (e: Exception) {
            ApprovalExecutionResult.Failed(e.message ?: "Signing failed")
        }
    }

    /**
     * Rejects an approval using `device-auth` ONLY — NEVER touches spending keys or prompts biometrics!
     */
    suspend fun rejectApproval(approvalId: String, reasonCode: String = "USER_REJECTED") {
        authLogStore.append(
            action = "APPROVAL_REJECTED",
            approvalId = approvalId,
            details = reasonCode
        )
        pairedConfig?.let { cfg ->
            workerApi.submitDecision(
                cfg,
                approvalId,
                ApprovalDecisionRequest(decision = "rejected", reasonCode = reasonCode)
            )
        }
    }

    /**
     * Three-Layer Panic Freeze (DESIGN.md §5.2):
     * 1. Immediately engages Local Phone Signer Freeze (works 100% offline!).
     * 2. Attempts synchronous Coordinator Freeze on Worker (`device-auth`, zero spending key unlock!).
     * 3. Returns explicit list of any already-broadcast pending txs for the Residual Risk Warning.
     */
    suspend fun engagePanicFreeze(reason: String = "Manual Panic Freeze"): FreezeOperationResult {
        val localState = safetyStore.engageLocalPanicFreeze(reason)
        authLogStore.append(action = "PANIC_FREEZE_LOCAL", details = reason)

        var coordinatorSynced = false
        var coordinatorError: String? = null
        val residual = localState.pendingBroadcastTxs.toMutableList()

        val cfg = pairedConfig
        if (cfg != null) {
            runCatching {
                val resp = workerApi.setCoordinatorFreeze(cfg, frozen = true, reason = reason)
                coordinatorSynced = resp.frozen
                for (tx in resp.pendingSubmittedTxs) {
                    val txHashStr = tx.txHash?.takeIf { it.isNotBlank() } ?: "pending:${tx.approvalId}"
                    val resolvedChainId = tx.chainId ?: chainIdFromSlug(tx.chain)
                    if (residual.none { it.approvalId == tx.approvalId || it.txHash.equals(txHashStr, ignoreCase = true) }) {
                        residual += PendingBroadcastTx(
                            approvalId = tx.approvalId,
                            txHash = txHashStr,
                            chainId = resolvedChainId,
                            nonce = tx.nonce ?: 0L,
                            state = tx.state,
                            submittedAtEpochSec = resp.updatedAt
                        )
                    }
                }
                resp.eventHead?.let {
                    authLogStore.verifyAndRecordWorkerHead(
                        workerHead = it,
                        workerId = cfg.workerId,
                        workerEd25519Hex = cfg.workerPubEd25519,
                        workerMldsa65Hex = cfg.workerPubMldsa65,
                        deviceKeyManager = deviceKeyManager
                    )
                }
            }.onFailure { err ->
                coordinatorError = err.message ?: "Worker unreachable (local freeze still active)"
            }
        }

        return FreezeOperationResult(
            localFrozen = true,
            coordinatorSynced = coordinatorSynced,
            coordinatorError = coordinatorError,
            residualPendingTxs = residual
        )
    }

    suspend fun liftPanicFreeze(): FreezeOperationResult {
        safetyStore.clearLocalPanicFreeze()
        authLogStore.append(action = "PANIC_FREEZE_LIFTED", details = "User unfroze pocket")
        var synced = false
        var err: String? = null
        pairedConfig?.let { cfg ->
            runCatching {
                val resp = workerApi.setCoordinatorFreeze(cfg, frozen = false, reason = null)
                synced = !resp.frozen
            }.onFailure { err = it.message }
        }
        return FreezeOperationResult(
            localFrozen = false,
            coordinatorSynced = synced,
            coordinatorError = err,
            residualPendingTxs = safetyStore.state.pendingBroadcastTxs
        )
    }

    suspend fun setAgentMuted(agentId: String, muted: Boolean) {
        safetyStore.setAgentMuted(agentId, muted)
        authLogStore.append(
            action = if (muted) "AGENT_MUTED" else "AGENT_UNMUTED",
            details = "agent=$agentId"
        )
        pairedConfig?.let { cfg ->
            runCatching { workerApi.setAgentMutedOnWorker(cfg, agentId, muted) }
        }
    }

    /**
     * Approves or denies a pending OAuth `/authorize` agent consent request using `device-auth`.
     * Enforces (#29 Finding 6a):
     * - Non-empty scopes, all within `AllowedOAuthScopes.ALLOWED`
     * - Not expired (`nowEpochSec <= consent.expiresAt`)
     * - Valid `redirectUri` (HTTPS, or HTTP strictly on loopback `127.0.0.1`/`localhost`/`::1`)
     * - Parsed redirect host matches `consent.redirectHost` and passes homoglyph inspection!
     */
    suspend fun decideOAuthConsent(
        consent: PendingOAuthConsentDto,
        approve: Boolean,
        nowEpochSec: Long = System.currentTimeMillis() / 1000
    ) {
        if (approve) {
            val validationError = validateOAuthConsentForApproval(consent, nowEpochSec)
            require(validationError == null) { validationError!! }
        }
        val cfg = pairedConfig ?: throw IllegalStateException("Worker not paired")
        workerApi.decideOAuthConsent(cfg, consent.consentId, approve)
        val safeClient = AntiPoisoningFormatter.sanitizeUntrustedText(consent.clientName, 48)
        val rawEffectiveHost = consent.redirectHost.trim().ifBlank {
            runCatching { consent.redirectUri.trim().toHttpUrl().host }.getOrDefault("")
        }
        val safeHost = AntiPoisoningFormatter.sanitizeUntrustedText(rawEffectiveHost, 64)
        authLogStore.append(
            action = if (approve) "OAUTH_CONSENT_APPROVED" else "OAUTH_CONSENT_DENIED",
            details = "client=$safeClient host=$safeHost scopes=${consent.scopes.joinToString(",")}"
        )
    }

    fun validateOAuthConsentForApproval(
        consent: PendingOAuthConsentDto,
        nowEpochSec: Long = System.currentTimeMillis() / 1000
    ): String? {
        if (consent.scopes.isEmpty()) {
            return "OAuth consent requests zero scopes"
        }
        val forbidden = AllowedOAuthScopes.forbiddenScopesIn(consent.scopes)
        if (forbidden.isNotEmpty()) {
            return "Forbidden scope(s) requested: ${forbidden.joinToString(", ")}"
        }
        if (nowEpochSec > consent.expiresAt) {
            return "OAuth consent request has expired"
        }
        if (consent.redirectHost.isNotBlank() && AntiPoisoningFormatter.hasSuspiciousHomoglyph(consent.redirectHost)) {
            return "Redirect host contains suspicious Unicode/homoglyph characters"
        }
        if (AntiPoisoningFormatter.hasSuspiciousHomoglyph(consent.redirectUri)) {
            return "Redirect URI contains suspicious Unicode/homoglyph characters"
        }
        val parsedUri = runCatching { consent.redirectUri.trim().toHttpUrl() }.getOrNull()
            ?: return "Malformed OAuth redirect_uri"
        if (AntiPoisoningFormatter.hasSuspiciousHomoglyph(parsedUri.host)) {
            return "Parsed redirect host contains suspicious Unicode/homoglyph characters"
        }
        val isLoopback = parsedUri.host == "127.0.0.1" || parsedUri.host == "localhost" || parsedUri.host == "::1"
        if (parsedUri.scheme != "https" && !(parsedUri.scheme == "http" && isLoopback)) {
            return "OAuth redirect_uri must use HTTPS (or loopback HTTP)"
        }
        if (consent.redirectHost.isNotBlank() &&
            !parsedUri.host.equals(consent.redirectHost.trim(), ignoreCase = true)
        ) {
            return "OAuth redirect_uri host '${parsedUri.host}' does not match displayed redirect_host '${consent.redirectHost}'"
        }
        return null
    }

    private fun chainIdFromSlug(slug: String?): Long = when (slug?.trim()?.lowercase()) {
        "base" -> 8453L
        "base-sepolia" -> 84532L
        "arbitrum", "arbitrum-one" -> 42161L
        "arbitrum-sepolia" -> 421614L
        "ethereum", "mainnet" -> 1L
        else -> 0L
    }

    suspend fun rotateDeviceKemAndSync(): Long {
        val updatedPubs = deviceKeyManager.rotateDeviceKem()
        pairedConfig?.let { cfg ->
            workerApi.uploadRotatedKem(
                cfg,
                RotateKemRequest(
                    deviceKemPubX25519 = updatedPubs.deviceKemPubX25519,
                    deviceKemPubMlkem768 = updatedPubs.deviceKemPubMlkem768,
                    kemKeyVersion = updatedPubs.kemKeyVersion
                )
            )
        }
        authLogStore.append(
            action = "DEVICE_KEM_ROTATED",
            details = "kem_key_version=${updatedPubs.kemKeyVersion}"
        )
        return updatedPubs.kemKeyVersion
    }

    /**
     * Mints a scoped read/propose-only API key for an AI agent (Grok, Claude, OpenClaw, CLI)
     * via `POST /v1/device/tokens` using `device-auth` (NEVER touches spending keys or logs the raw token!).
     */
    suspend fun mintAgentToken(
        name: String,
        clientId: String? = null,
        scopes: List<String> = AllowedOAuthScopes.DEFAULT_AGENT_SCOPES,
        expiresInSeconds: Long? = 90L * 86_400L
    ): MintedAgentTokenResponse {
        val cfg = pairedConfig ?: throw IllegalStateException("Connect your server first")
        val cleanName = AntiPoisoningFormatter.sanitizeUntrustedText(name, 48).ifBlank { "AI Agent" }
        val cleanClientId = clientId
            ?.trim()
            ?.lowercase()
            ?.replace(Regex("[^a-z0-9._-]"), "-")
            ?.take(48)
            ?.takeIf { it.isNotBlank() }
        require(scopes.isNotEmpty()) { "At least one permission is required" }
        val forbidden = AllowedOAuthScopes.forbiddenScopesIn(scopes)
        require(forbidden.isEmpty()) { "Forbidden permission(s): ${forbidden.joinToString(", ")}" }

        val resp = workerApi.createAgentToken(
            config = cfg,
            request = CreateAgentTokenRequest(
                name = cleanName,
                clientId = cleanClientId,
                scopes = scopes.distinct(),
                expiresInSeconds = expiresInSeconds
            )
        )
        authLogStore.append(
            action = "AGENT_TOKEN_MINTED",
            details = "agent=$cleanName token_id=${resp.tokenId}"
        )
        return resp
    }

    suspend fun listAgentTokens(): List<AgentTokenSummaryDto> {
        val cfg = pairedConfig ?: return emptyList()
        return workerApi.listAgentTokens(cfg).tokens
    }

    suspend fun revokeAgentToken(tokenId: String) {
        val cfg = pairedConfig ?: throw IllegalStateException("Connect your server first")
        workerApi.revokeAgentToken(cfg, tokenId)
        authLogStore.append(
            action = "AGENT_TOKEN_REVOKED",
            details = "token_id=$tokenId"
        )
    }

    private fun recordCommittedSpendIntoLocalPolicy(
        registryJson: String,
        guaranteed: io.postkey.android.bridge.GuaranteedOnChainConstraints,
        nowEpochSec: Long,
        usdMicros: Long? = null
    ) {
        val (assetId, amountAtomic) = when (val intent = guaranteed.decodedIntent) {
            is SupportedIntent.NativeTransfer ->
                "eip155:${intent.chainId}/slip44:60" to intent.amountAtomic
            is SupportedIntent.Erc20Transfer ->
                intent.assetId to intent.amountAtomic
            is SupportedIntent.ExactInputSwap ->
                intent.assetIn to intent.amountInAtomic
        }
        runCatching {
            val pocketAddr = spendingKeyManager.currentRecord?.pocketAddress ?: return
            val fullPolicyJson = RustFfiCodecs.buildRustPolicyStateJson(
                pocketAddress = pocketAddr,
                safetyState = safetyStore.state,
                addressBookStore = addressBookStore,
                existingExportedPolicyStateJson = safetyStore.state.policyStateJson
            )
            bridge.createPolicyEngine(registryJson, fullPolicyJson).use { engine ->
                engine.recordCommittedSpend(
                    chainId = guaranteed.chainId,
                    assetId = assetId,
                    amountAtomic = amountAtomic,
                    usdMicros = usdMicros,
                    recipient = guaranteed.recipientAddress,
                    timestampSec = nowEpochSec
                )
                safetyStore.updatePolicyStateJson(engine.exportStateJson())
            }
        }
    }

    private fun evaluateThroughPolicyEngine(
        registryJson: String,
        rustPolicyStateJson: String,
        decrypted: DecryptedApprovalPayload,
        nowEpochSec: Long,
        spendUsdMicros: Long? = null,
        maxFeeUsdMicros: Long? = null,
        oracleExpectedOutAtomic: String? = null,
        simulationBalanceDiff: String? = null,
        simulationBlockRef: String? = null
    ): ClearSigningDisplayModel = bridge.createPolicyEngine(registryJson, rustPolicyStateJson).use { engine ->
        engine.setPanicFreeze(safetyStore.isLocallyFrozen, safetyStore.state.freezeReason, nowEpochSec)
        safetyStore.state.mutedAgentIds.forEach { engine.setAgentMuted(it, true) }
        val contextJson = buildEvalContextJson(
            decrypted = decrypted,
            nowEpochSec = nowEpochSec,
            spendUsdMicros = spendUsdMicros,
            maxFeeUsdMicros = maxFeeUsdMicros,
            oracleExpectedOutAtomic = oracleExpectedOutAtomic,
            simulationBalanceDiff = simulationBalanceDiff,
            simulationBlockRef = simulationBlockRef
        )
        if (decrypted.txKind == "erc4337_v07") {
            val userOpJson = String(hexToBytes(decrypted.unsignedTxBytesHex), Charsets.UTF_8)
            engine.evaluateUserOp(userOpJson, contextJson)
        } else {
            val unsignedRlp = hexToBytes(decrypted.unsignedTxBytesHex)
            engine.evaluateEoaTx(unsignedRlp, contextJson)
        }
    }

    private fun defillamaCoinKeyForAsset(chainId: Long, assetId: String): String? {
        if (assetId.endsWith("/slip44:60")) return "coingecko:ethereum"
        val contract = assetId.substringAfter("/erc20:", missingDelimiterValue = "")
        if (contract.isBlank()) return null
        val chainPrefix = when (chainId) {
            8453L -> "base"
            42161L -> "arbitrum"
            1L -> "ethereum"
            else -> return null
        }
        return "$chainPrefix:$contract"
    }

    private fun lookupAssetDecimals(registryJson: String, assetId: String): Int? {
        if (assetId.endsWith("/slip44:60")) return 18
        return runCatching {
            val root = json.parseToJsonElement(registryJson).jsonObject
            val tokens = root["tokens"] as? kotlinx.serialization.json.JsonArray ?: return null
            for (el in tokens) {
                val obj = el.jsonObject
                if (obj["asset_id"]?.jsonPrimitive?.contentOrNull.equals(assetId, ignoreCase = true)) {
                    return obj["decimals"]?.jsonPrimitive?.contentOrNull?.toIntOrNull()
                }
            }
            null
        }.getOrNull()
    }

    private fun resolveDefiLlamaPriceKey(intent: SupportedIntent?): String? {
        if (intent == null) return null
        val assetId = when (intent) {
            is SupportedIntent.NativeTransfer -> "eip155:${intent.chainId}/slip44:60"
            is SupportedIntent.Erc20Transfer -> intent.assetId
            is SupportedIntent.ExactInputSwap -> intent.assetOut
        }
        if (assetId.endsWith("/slip44:60")) return "coingecko:ethereum"
        val contract = assetId.substringAfter("/erc20:", missingDelimiterValue = "")
        if (contract.isBlank()) return null
        val chainPrefix = when (intent.chainId) {
            8453L -> "base"
            42161L -> "arbitrum"
            1L -> "ethereum"
            else -> return null
        }
        return "$chainPrefix:$contract"
    }

    private fun resolveMinExpectedUnitUsd(intent: SupportedIntent?): BigDecimal? {
        if (intent !is SupportedIntent.ExactInputSwap) return null
        // Stablecoin sanity floor (0.95 USD) when swapping into canonical USDC/USDT
        val outLower = intent.assetOut.lowercase()
        val isStable = outLower.contains("833589fcd6edb6e08f4c7c32d4f71b54bda02913") ||
            outLower.contains("af88d065e77c8cc2239327c5edb3a432268e5831") ||
            outLower.contains("fd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9") ||
            outLower.contains("fde4c96c8593536e31f229ea8f37b2ada2699bb2")
        return if (isStable) BigDecimal("0.95") else null
    }

    private suspend fun handleSubmittedBroadcast(
        config: PairedWorkerConfig?,
        pocketAddress: String,
        approvalId: String,
        chainId: Long,
        nonce: Long,
        txHash: String,
        recipientAddress: String?
    ): ApprovalExecutionResult.BroadcastSubmitted {
        nonceManager.markSubmitted(pocketAddress, chainId, approvalId, nonce, txHash)
        safetyStore.recordPendingBroadcastTx(
            PendingBroadcastTx(
                approvalId = approvalId,
                txHash = txHash,
                chainId = chainId,
                nonce = nonce,
                state = "SUBMITTED",
                submittedAtEpochSec = System.currentTimeMillis() / 1000
            )
        )
        recipientAddress?.let {
            addressBookStore.recordVerifiedOutboundRecipient(it, txHash, chainId = chainId)
        }
        authLogStore.append(
            action = "BROADCAST_SUBMITTED",
            approvalId = approvalId,
            txHash = txHash,
            chainId = chainId,
            details = "nonce=$nonce"
        )
        var notified = false
        if (config != null) {
            notified = runCatching {
                workerApi.submitDecision(
                    config,
                    approvalId,
                    ApprovalDecisionRequest(decision = "submitted", txHash = txHash, nonce = nonce)
                )
            }.isSuccess
        }
        return ApprovalExecutionResult.BroadcastSubmitted(txHash, nonce, notified)
    }

    private suspend fun handleSubmissionUnknown(
        config: PairedWorkerConfig?,
        pocketAddress: String,
        approvalId: String,
        chainId: Long,
        nonce: Long,
        localTxHash: String?,
        reason: String
    ): ApprovalExecutionResult.SubmissionUnknown {
        nonceManager.markSubmissionUnknown(pocketAddress, chainId, approvalId, nonce, localTxHash)
        safetyStore.recordPendingBroadcastTx(
            PendingBroadcastTx(
                approvalId = approvalId,
                txHash = localTxHash ?: "unknown",
                chainId = chainId,
                nonce = nonce,
                state = "SUBMISSION_UNKNOWN",
                submittedAtEpochSec = System.currentTimeMillis() / 1000
            )
        )
        authLogStore.append(
            action = "SUBMISSION_UNKNOWN",
            approvalId = approvalId,
            txHash = localTxHash,
            chainId = chainId,
            details = "DO NOT AUTO-RETRY: $reason"
        )
        if (config != null) {
            runCatching {
                workerApi.submitDecision(
                    config,
                    approvalId,
                    ApprovalDecisionRequest(
                        decision = "submission_unknown",
                        txHash = localTxHash,
                        nonce = nonce,
                        reasonCode = "BROADCAST_AMBIGUOUS"
                    )
                )
            }
        }
        return ApprovalExecutionResult.SubmissionUnknown(localTxHash, reason)
    }

    private fun hardBlockedDisplay(
        dto: PendingApprovalDto,
        reason: String,
        agentId: String = "unknown",
        agentName: String = "Unknown Agent",
        statedReason: String = ""
    ): ClearSigningDisplayModel = ClearSigningDisplayModel(
        approvalId = dto.approvalId,
        quoteId = dto.quoteId,
        requestCode = AntiPoisoningFormatter.sanitizeUntrustedText(dto.requestCode, 32),
        sequence = dto.sequence,
        expiresAt = dto.expiresAt,
        guaranteed = null,
        estimated = null,
        untrustedContext = UntrustedAgentContext(
            agentId = AntiPoisoningFormatter.sanitizeUntrustedText(agentId, 64),
            agentName = AntiPoisoningFormatter.sanitizeUntrustedText(agentName, 48),
            sanitizedStatedReason = AntiPoisoningFormatter.sanitizeUntrustedText(statedReason, 180),
            collapsedByDefault = true
        ),
        hardBlockedReasons = listOf(reason)
    )

    private fun buildEvalContextJson(
        decrypted: DecryptedApprovalPayload,
        nowEpochSec: Long,
        spendUsdMicros: Long? = null,
        maxFeeUsdMicros: Long? = null,
        oracleExpectedOutAtomic: String? = null,
        simulationBalanceDiff: String? = null,
        simulationBlockRef: String? = null
    ): String {
        val pocket = spendingKeyManager.currentRecord
        val swapGuard = runCatching { broadcastClient.getConfig(decrypted.chainId).swapGuardAddress }.getOrNull()
        return RustFfiCodecs.buildRustEvaluationContextJson(
            decrypted = decrypted,
            nowEpochSec = nowEpochSec,
            spendUsdMicros = spendUsdMicros,
            maxFeeUsdMicros = maxFeeUsdMicros,
            oracleExpectedOutAtomic = oracleExpectedOutAtomic,
            simulationBalanceDiff = simulationBalanceDiff,
            simulationBlockRef = simulationBlockRef,
            pocketAddress = pocket?.pocketAddress,
            expectedSwapGuard = swapGuard,
            pinnedFactory = pocket?.factoryAddress,
            expectedInitCodeHashHex = pocket?.initCodeHashHex
        )
    }

    private fun parseUintNonce(raw: String?): Long {
        if (raw.isNullOrBlank()) return 0L
        val clean = raw.trim()
        return if (clean.startsWith("0x", ignoreCase = true)) {
            clean.substring(2).toLongOrNull(16) ?: 0L
        } else {
            clean.toLongOrNull() ?: 0L
        }
    }

    private fun decodeKeyBytes(encoded: String): ByteArray {
        val trimmed = encoded.trim()
        return if (trimmed.startsWith("0x") || trimmed.matches(Regex("^[0-9a-fA-F]+$")) && trimmed.length % 2 == 0) {
            hexToBytes(trimmed)
        } else {
            Base64.getUrlDecoder().decode(trimmed)
        }
    }

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim().removePrefix("0x")
        require(clean.length % 2 == 0) { "Odd hex length" }
        return ByteArray(clean.length / 2) { idx ->
            clean.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
        }
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private fun loadPairedConfig(): PairedWorkerConfig? {
        val raw = storage.readString(PAIRED_WORKER_KEY) ?: return null
        return runCatching {
            json.decodeFromString(PairedWorkerConfig.serializer(), raw)
        }.getOrNull()
    }
}

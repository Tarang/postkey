package io.postkey.android.bridge

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonClassDiscriminator

@Serializable
enum class PocketMode {
    @SerialName("eoa")
    EOA,

    @SerialName("smart_account")
    SMART_ACCOUNT
}

@Serializable
enum class TokenRepresentation {
    @SerialName("native")
    NATIVE,

    @SerialName("bridged")
    BRIDGED,

    @SerialName("omnichain")
    OMNICHAIN
}

@Serializable
enum class TransferProfile {
    @SerialName("standard")
    STANDARD,

    @SerialName("usdt_legacy")
    USDT_LEGACY
}

@Serializable
enum class ApprovalState {
    QUOTED,
    PENDING_APPROVAL,
    REJECTED,
    CANCELLED,
    EXPIRED_UNSIGNED,
    SIGNING,
    SIGNED,
    SUBMITTED,
    SUBMISSION_UNKNOWN,
    INCLUDED,
    REVERTED,
    CONFIRMED,
    FINALIZED
}

@Serializable
data class ApprovedSwapAdapter(
    @SerialName("adapter_id") val adapterId: String,
    val protocol: String = "zero_ex_v2",
    @SerialName("router_address") val routerAddress: String,
    @SerialName("allowance_target") val allowanceTarget: String,
    @SerialName("swap_guard") val swapGuard: String? = null
)

/**
 * Closed typed authorization model (DESIGN.md §4.1 & crates/postkey-types/src/intent.rs).
 * Arbitrary calldata (`wallet_call`) is intentionally excluded from the type system.
 */
@OptIn(ExperimentalSerializationApi::class)
@Serializable
@JsonClassDiscriminator("kind")
sealed class SupportedIntent {
    abstract val chainId: Long
    abstract val maxTotalFeeNativeAtomic: String

    @Serializable
    @SerialName("native_transfer")
    data class NativeTransfer(
        @SerialName("chain_id") override val chainId: Long,
        val recipient: String,
        @SerialName("amount_atomic") val amountAtomic: String,
        @SerialName("max_total_fee_native_atomic") override val maxTotalFeeNativeAtomic: String
    ) : SupportedIntent()

    @Serializable
    @SerialName("erc20_transfer")
    data class Erc20Transfer(
        @SerialName("chain_id") override val chainId: Long,
        @SerialName("asset_id") val assetId: String,
        val recipient: String,
        @SerialName("amount_atomic") val amountAtomic: String,
        @SerialName("max_total_fee_native_atomic") override val maxTotalFeeNativeAtomic: String
    ) : SupportedIntent()

    @Serializable
    @SerialName("exact_input_swap")
    data class ExactInputSwap(
        @SerialName("chain_id") override val chainId: Long,
        @SerialName("asset_in") val assetIn: String,
        @SerialName("asset_out") val assetOut: String,
        @SerialName("amount_in_atomic") val amountInAtomic: String,
        @SerialName("minimum_out_atomic") val minimumOutAtomic: String,
        val recipient: String,
        val deadline: Long,
        val adapter: ApprovedSwapAdapter,
        @SerialName("max_total_fee_native_atomic") override val maxTotalFeeNativeAtomic: String
    ) : SupportedIntent()
}

@Serializable
data class CanonicalTokenEntry(
    @SerialName("asset_id") val assetId: String,
    @SerialName("chain_id") val chainId: Long,
    @SerialName("chain_slug") val chainSlug: String,
    val contract: String? = null,
    val decimals: Int,
    val symbol: String,
    val issuer: String,
    val representation: TokenRepresentation,
    @SerialName("transfer_profile") val transferProfile: TransferProfile = TransferProfile.STANDARD
)

@Serializable
data class CanonicalTokenRegistry(
    val version: String,
    @SerialName("issued_at") val issuedAt: Long = 0L,
    val tokens: List<CanonicalTokenEntry>,
    val signature: String? = null
)

@Serializable
enum class PolicyWarning {
    NEW_RECIPIENT,
    UNVERIFIED_CONTRACT,
    PRICE_UNAVAILABLE,
    PRICE_DEVIATION,
    HIGH_FEE,
    ADDRESS_POISONING_SIMILAR,
    HOMOGLYPH_SUSPECTED,
    UNPRICED_TOKEN,
    EXPIRED_DEADLINE,
    APPROVAL_EXCEEDS_EXACT_IN,
    UNKNOWN_TOKEN,
    UNSUPPORTED_OPERATION,
    WALLET_FROZEN,
    AGENT_MUTED,
    CUMULATIVE_LIMIT_EXCEEDED,
    SELF_TRANSFER_TO_EXTERNAL_VAULT,
    RESIDUAL_PENDING_TXS_ON_FREEZE,
    USDT_LEGACY_ZERO_RESET_REQUIRED
}

@Serializable
data class ChunkedAddressDisplayModel(
    val fullAddress: String,
    val prefixSegment: String,
    val middleHighlightedChunks: List<String>,
    val suffixSegment: String,
    val allChunks: List<String>
) {
    /**
     * Full formatted string with explicit spaces between 4-char hex groups.
     * Never truncates the middle characters.
     */
    fun formattedFull(): String = "0x " + allChunks.joinToString(" ")
}

@Serializable
data class PoisoningReport(
    val isSuspicious: Boolean,
    val matchedReferenceLabel: String? = null,
    val matchedReferenceAddress: String? = null,
    val homoglyphDetected: Boolean = false,
    val details: String? = null
)

/**
 * Section 1 of Clear-Signing Display: derived strictly from locally decoded unsigned tx / UserOp bytes.
 * NEVER populated from untrusted Worker summary JSON.
 */
@Serializable
data class GuaranteedOnChainConstraints(
    val actionTitle: String,
    val chainId: Long,
    val chainName: String,
    val outgoingSymbol: String,
    val outgoingRepresentation: TokenRepresentation,
    val outgoingAmountFormatted: String,
    val outgoingAmountAtomic: String,
    val recipientAddress: String,
    val recipientLabel: String? = null,
    val isExternalVaultSelfTransfer: Boolean = false,
    val incomingSymbol: String? = null,
    val minimumOutFormatted: String? = null,
    val minimumOutAtomic: String? = null,
    val deadlineEpochSeconds: Long? = null,
    val maxTotalFeeNativeFormatted: String,
    val maxTotalFeeNativeAtomic: String,
    val estimatedL1DataFeeWei: String = "0",
    val swapAdapter: String? = null,
    val decodedIntent: SupportedIntent
)

/**
 * Section 2 of Clear-Signing Display: independent phone-side verification checks.
 */
@Serializable
data class EstimatedOutcomeAndChecks(
    val simulationBalanceDiff: String? = null,
    val simulationBlockPinned: String? = null,
    val independentPriceCheckSummary: String? = null,
    val priceCheckPassed: Boolean? = null,
    val counterpartyStatus: String = "Unknown",
    val warnings: List<PolicyWarning> = emptyList(),
    val poisoningReport: PoisoningReport = PoisoningReport(isSuspicious = false),
    val chunkedRecipient: ChunkedAddressDisplayModel
)

/**
 * Section 3 of Clear-Signing Display: untrusted agent metadata.
 * Always rendered collapsed and visually muted at the bottom of the approval sheet.
 */
@Serializable
data class UntrustedAgentContext(
    val agentId: String,
    val agentName: String,
    val sanitizedStatedReason: String,
    val collapsedByDefault: Boolean = true
)

@Serializable
data class ClearSigningDisplayModel(
    val approvalId: String,
    val quoteId: String,
    /** Plain correlation code between chat card and phone screen. Zero security claim. */
    val requestCode: String,
    val sequence: Long,
    val expiresAt: Long,
    val guaranteed: GuaranteedOnChainConstraints?,
    val estimated: EstimatedOutcomeAndChecks?,
    val untrustedContext: UntrustedAgentContext,
    val hardBlockedReasons: List<String> = emptyList()
) {
    /**
     * Sign/Approve action is strictly forbidden unless local decode succeeded AND zero hard-block reasons exist.
     */
    val canApprove: Boolean
        get() = guaranteed != null && estimated != null && hardBlockedReasons.isEmpty()
}

@Serializable
data class DevicePublicKeys(
    @SerialName("device_id") val deviceId: String,
    @SerialName("device_auth_pub_ed25519") val deviceAuthPubEd25519: String,
    @SerialName("device_auth_pub_mldsa65") val deviceAuthPubMldsa65: String,
    @SerialName("device_kem_pub_x25519") val deviceKemPubX25519: String,
    @SerialName("device_kem_pub_mlkem768") val deviceKemPubMlkem768: String,
    @SerialName("kem_key_version") val kemKeyVersion: Long
)

@Serializable
data class DecryptedApprovalPayload(
    @SerialName("approval_id") val approvalId: String,
    @SerialName("quote_id") val quoteId: String,
    @SerialName("request_code") val requestCode: String,
    val sequence: Long,
    @SerialName("expires_at") val expiresAt: Long,
    @SerialName("chain_id") val chainId: Long,
    @SerialName("tx_kind") val txKind: String, // "eip1559" | "erc4337_v07"
    @SerialName("unsigned_tx_bytes_hex") val unsignedTxBytesHex: String,
    @SerialName("proposed_intent") val proposedIntent: SupportedIntent,
    @SerialName("agent_id") val agentId: String,
    @SerialName("agent_name") val agentName: String,
    @SerialName("stated_reason") val statedReason: String? = null,
    @SerialName("estimated_l1_data_fee_wei") val estimatedL1DataFeeWei: String = "0"
)

@Serializable
data class SignedTxResult(
    val rawSignedTxHex: String,
    val txHash: String,
    val nonce: Long,
    val chainId: Long
)

@Serializable
data class UnsignedUserOpForHw(
    val userOpJson: String,
    val userOpHashHex: String,
    /** Exact 121-byte preimage for StrongBox `SHA256withECDSA` (#15) */
    val userOpSigningPayloadHex: String,
    /** Exact 32-byte `sha256(userOpSigningPayload)` */
    val userOpDigestHex: String,
    val displayModel: ClearSigningDisplayModel,
    val canSign: Boolean = displayModel.canApprove
)

@Serializable
data class GeneratedPocketResult(
    val address: String,
    val pocketMode: PocketMode,
    val recoveryKitJson: String,
    /** 1-indexed mnemonic challenge word positions required for mandatory pre-funding restore verification */
    val verificationChallengeIndices: List<Int>,
    /** Sealed opaque spending blob encrypted with the caller's ephemeral 32-byte wrapping key */
    val sealedSpendingBlob: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is GeneratedPocketResult) return false
        return address == other.address &&
            pocketMode == other.pocketMode &&
            recoveryKitJson == other.recoveryKitJson &&
            verificationChallengeIndices == other.verificationChallengeIndices &&
            sealedSpendingBlob.contentEquals(other.sealedSpendingBlob)
    }

    override fun hashCode(): Int {
        var result = address.hashCode()
        result = 31 * result + pocketMode.hashCode()
        result = 31 * result + recoveryKitJson.hashCode()
        result = 31 * result + verificationChallengeIndices.hashCode()
        result = 31 * result + sealedSpendingBlob.contentHashCode()
        return result
    }
}

@Serializable
data class AuthLogHead(
    val seq: Long,
    @SerialName("event_hash") val eventHash: String,
    @SerialName("worker_signature") val workerSignature: String? = null
)

@Serializable
data class AuthLogEntry(
    val seq: Long,
    @SerialName("timestamp_sec") val timestampSec: Long,
    val action: String,
    @SerialName("approval_id") val approvalId: String? = null,
    @SerialName("tx_hash") val txHash: String? = null,
    @SerialName("chain_id") val chainId: Long? = null,
    @SerialName("prev_hash") val prevHash: String,
    @SerialName("entry_hash") val entryHash: String,
    val details: String = ""
)

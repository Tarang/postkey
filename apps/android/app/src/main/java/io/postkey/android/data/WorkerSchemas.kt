package io.postkey.android.data

import io.postkey.android.bridge.ApprovalState
import io.postkey.android.bridge.AuthLogHead
import io.postkey.android.bridge.PocketMode
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Wire DTOs aligned byte-for-byte with Worker contract (#10, #11, #12, #13).
 */
@Serializable
data class PairingQrPayload(
    val v: String = "postkey/v1",
    @SerialName("worker_url") val workerUrl: String,
    @SerialName("worker_id") val workerId: String,
    @SerialName("pairing_nonce") val pairingNonce: String,
    @SerialName("expires_at") val expiresAt: Long,
    @SerialName("worker_pub_fingerprint") val workerPubFingerprint: String,
    @SerialName("mac_key") val macKey: String
)

@Serializable
data class PairChallengeRequest(
    @SerialName("pairing_nonce") val pairingNonce: String,
    @SerialName("expires_at") val expiresAt: Long,
    @SerialName("bootstrap_mac") val bootstrapMac: String,
    @SerialName("device_id") val deviceId: String,
    @SerialName("device_name") val deviceName: String,
    val platform: String = "android",
    @SerialName("device_auth_pub_ed25519") val deviceAuthPubEd25519: String,
    @SerialName("device_auth_pub_mldsa65") val deviceAuthPubMldsa65: String,
    @SerialName("device_kem_pub_x25519") val deviceKemPubX25519: String,
    @SerialName("device_kem_pub_mlkem768") val deviceKemPubMlkem768: String,
    @SerialName("pocket_address") val pocketAddress: String,
    @SerialName("pocket_mode") val pocketMode: PocketMode,
    @SerialName("pocket_pub_key") val pocketPubKey: String? = null,
    @SerialName("backup_owner") val backupOwner: String? = null,
    @SerialName("factory_address") val factoryAddress: String? = null,
    @SerialName("recovery_delay") val recoveryDelay: Long? = null,
    @SerialName("account_salt") val accountSalt: String? = null
)

@Serializable
data class PairChallengeResponse(
    @SerialName("worker_id") val workerId: String,
    @SerialName("worker_pub_ed25519") val workerPubEd25519: String,
    @SerialName("worker_pub_mldsa65") val workerPubMldsa65: String,
    @SerialName("worker_challenge_nonce") val workerChallengeNonce: String,
    @SerialName("worker_signature") val workerSignature: String,
    @SerialName("pairing_commitment_code") val pairingCommitmentCode: String,
    @SerialName("expires_at") val expiresAt: Long
)

@Serializable
data class PairConfirmRequest(
    @SerialName("pairing_nonce") val pairingNonce: String,
    @SerialName("device_id") val deviceId: String,
    @SerialName("device_auth_signature") val deviceAuthSignature: String,
    @SerialName("wallet_pop_signature") val walletPopSignature: String,
    @SerialName("wallet_pop_scheme") val walletPopScheme: String // "secp256k1_eip191" | "p256_sha256"
)

@Serializable
data class PairConfirmResponse(
    @SerialName("device_id") val deviceId: String,
    @SerialName("pocket_id") val pocketId: String,
    @SerialName("pocket_address") val pocketAddress: String,
    @SerialName("pocket_mode") val pocketMode: PocketMode,
    val status: String,
    @SerialName("event_head") val eventHead: AuthLogHead? = null
)

@Serializable
data class PairedWorkerConfig(
    @SerialName("worker_url") val workerUrl: String,
    @SerialName("worker_id") val workerId: String,
    @SerialName("worker_pub_ed25519") val workerPubEd25519: String,
    @SerialName("worker_pub_mldsa65") val workerPubMldsa65: String,
    @SerialName("worker_pub_fingerprint") val workerPubFingerprint: String,
    @SerialName("pocket_id") val pocketId: String,
    @SerialName("device_id") val deviceId: String
)

@Serializable
data class SealedApprovalEnvelopeDto(
    val suite: String,
    val version: String,
    @SerialName("worker_id") val workerId: String,
    @SerialName("device_id") val deviceId: String,
    @SerialName("approval_id") val approvalId: String,
    @SerialName("chain_id") val chainId: Long,
    val sequence: Long,
    @SerialName("expires_at") val expiresAt: Long,
    @SerialName("kem_key_version") val kemKeyVersion: Long,
    @SerialName("envelope_salt") val envelopeSalt: String,
    @SerialName("enc_ct") val encCt: String,
    val ciphertext: String,
    @SerialName("worker_signature") val workerSignature: String
)

@Serializable
data class PendingApprovalDto(
    @SerialName("approval_id") val approvalId: String,
    @SerialName("quote_id") val quoteId: String,
    @SerialName("request_code") val requestCode: String,
    val state: ApprovalState,
    val chain: String,
    @SerialName("chain_id") val chainId: Long,
    val action: String,
    val sequence: Long = 1L,
    @SerialName("expires_at") val expiresAt: Long,
    @SerialName("sealed_envelope") val sealedEnvelope: SealedApprovalEnvelopeDto? = null
)

@Serializable
data class PendingOAuthConsentDto(
    @SerialName("consent_id") val consentId: String,
    @SerialName("client_id") val clientId: String,
    @SerialName("client_name") val clientName: String,
    @SerialName("redirect_uri") val redirectUri: String,
    @SerialName("redirect_host") val redirectHost: String = "",
    val scopes: List<String>,
    @SerialName("verification_code") val verificationCode: String? = null,
    @SerialName("created_at") val createdAt: Long = 0L,
    @SerialName("requested_at") val requestedAt: Long? = null,
    @SerialName("expires_at") val expiresAt: Long
)

@Serializable
data class DeviceInboxResponse(
    val frozen: Boolean,
    @SerialName("freeze_reason") val freezeReason: String? = null,
    @SerialName("pending_approvals") val pendingApprovals: List<PendingApprovalDto> = emptyList(),
    @SerialName("pending_consents") val pendingConsents: List<PendingOAuthConsentDto> = emptyList(),
    @SerialName("event_head") val eventHead: AuthLogHead? = null
)

/**
 * Phone decision report to Worker.
 * Security invariant (#11, #13): NEVER contains raw signed transaction bytes — phone broadcasts directly!
 */
@Serializable
data class ApprovalDecisionRequest(
    val decision: String, // "signing" | "signed" | "submitted" | "submission_unknown" | "rejected" | "cancelled"
    @SerialName("tx_hash") val txHash: String? = null,
    val nonce: Long? = null,
    @SerialName("reason_code") val reasonCode: String? = null
)

@Serializable
data class ApprovalReconcileRequest(
    val state: String, // "INCLUDED" | "CONFIRMED" | "FINALIZED" | "REVERTED"
    @SerialName("tx_hash") val txHash: String,
    @SerialName("block_number") val blockNumber: Long? = null,
    val confirmations: Int? = null
)

@Serializable
data class FreezeRequest(
    val frozen: Boolean,
    val reason: String? = null
)

@Serializable
data class SubmittedTxSummaryDto(
    @SerialName("approval_id") val approvalId: String,
    @SerialName("tx_hash") val txHash: String? = null,
    val chain: String? = null,
    @SerialName("chain_id") val chainId: Long? = null,
    val nonce: Long? = null,
    val state: String
)

@Serializable
data class FreezeResponse(
    val frozen: Boolean,
    @SerialName("updated_at") val updatedAt: Long,
    @SerialName("pending_submitted_txs") val pendingSubmittedTxs: List<SubmittedTxSummaryDto> = emptyList(),
    @SerialName("event_head") val eventHead: AuthLogHead? = null
)

@Serializable
data class MuteAgentRequest(
    val muted: Boolean
)

@Serializable
data class OAuthConsentDecisionRequest(
    val decision: String // "approve" | "deny"
)

@Serializable
data class PushTokenRequest(
    val platform: String = "fcm",
    @SerialName("push_token") val pushToken: String
)

@Serializable
data class RotateKemRequest(
    @SerialName("device_kem_pub_x25519") val deviceKemPubX25519: String,
    @SerialName("device_kem_pub_mlkem768") val deviceKemPubMlkem768: String,
    @SerialName("kem_key_version") val kemKeyVersion: Long
)

@Serializable
data class RevokeDeviceRequest(
    @SerialName("device_id") val deviceId: String,
    val reason: String? = null
)

@Serializable
data class WsTicketResponse(
    val ticket: String,
    @SerialName("expires_at") val expiresAt: Long,
    @SerialName("ws_url") val wsUrl: String
)

@Serializable
data class WsEventDto(
    val type: String, // "approval_updated" | "consent_pending" | "freeze_updated" | "pong"
    @SerialName("approval_id") val approvalId: String? = null,
    @SerialName("consent_id") val consentId: String? = null,
    val frozen: Boolean? = null
)

@Serializable
data class DeviceEventsResponse(
    val events: List<WorkerEventDto> = emptyList(),
    val head: AuthLogHead? = null
)

@Serializable
data class WorkerEventDto(
    val seq: Long,
    @SerialName("event_type") val eventType: String,
    @SerialName("created_at") val createdAt: Long,
    @SerialName("event_hash") val eventHash: String,
    @SerialName("prev_hash") val prevHash: String? = null,
    val actor: String? = null,
    @SerialName("payload_json") val payloadJson: String? = null,
    @SerialName("approval_id") val approvalId: String? = null
)

@Serializable
data class WorkerErrorEnvelope(
    val error: WorkerErrorBody
)

@Serializable
data class WorkerErrorBody(
    val code: String,
    val message: String,
    val retryable: Boolean? = null
)

@Serializable
data class CreateAgentTokenRequest(
    val name: String,
    @SerialName("client_id") val clientId: String? = null,
    val scopes: List<String>,
    @SerialName("expires_in_seconds") val expiresInSeconds: Long? = null
)

@Serializable
data class MintedAgentTokenResponse(
    @SerialName("token_id") val tokenId: String,
    @SerialName("client_id") val clientId: String,
    val token: String,
    val name: String,
    val scopes: List<String>,
    @SerialName("expires_at") val expiresAt: Long? = null,
    @SerialName("created_at") val createdAt: Long
)

@Serializable
data class AgentTokenSummaryDto(
    @SerialName("token_id") val tokenId: String,
    @SerialName("token_type") val tokenType: String = "static",
    @SerialName("client_id") val clientId: String,
    val name: String,
    val scopes: List<String> = emptyList(),
    val revoked: Boolean = false,
    @SerialName("expires_at") val expiresAt: Long? = null,
    @SerialName("created_at") val createdAt: Long = 0L,
    @SerialName("revoked_at") val revokedAt: Long? = null
)

@Serializable
data class ListAgentTokensResponse(
    val tokens: List<AgentTokenSummaryDto> = emptyList()
)

/**
 * Allowed OAuth scopes per DESIGN.md §7.1 & #10.
 * Signing, approval, policy mutation, device registration, and vault scopes are FORBIDDEN.
 */
object AllowedOAuthScopes {
    val ALLOWED: Set<String> = setOf(
        "portfolio:read",
        "inspect:read",
        "quote:create",
        "approval:request",
        "approval:read",
        "approval:cancel"
    )

    val DEFAULT_AGENT_SCOPES: List<String> = listOf(
        "portfolio:read",
        "inspect:read",
        "quote:create",
        "approval:request",
        "approval:read",
        "approval:cancel"
    )

    fun forbiddenScopesIn(requested: List<String>): List<String> =
        requested.filterNot { ALLOWED.contains(it) }
}

package io.postkey.android.data

import io.postkey.android.security.DeviceKeyManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.KSerializer
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.io.IOException
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit

class WorkerApiException(
    val statusCode: Int,
    val errorCode: String,
    override val message: String
) : IOException("Worker error [$statusCode/$errorCode]: $message")

/**
 * Authenticated HTTP + WebSocket client for Cloudflare Worker `/v1/device/` & `/v1/ws` endpoints.
 *
 * Security invariants (#10, #11, #12, #13):
 * - Enforces HTTPS / WSS in release; loopback cleartext permitted ONLY when explicitly enabled in debug.
 * - Signs every `/v1/device/` request with `device-auth` (LAMPS composite Ed25519 + ML-DSA-65) over
 *   canonical CBOR including full `path?query`, timestamp, and 24-byte single-use nonce —
 *   NEVER touching spending keys or prompting biometrics.
 * - Authenticates WebSockets strictly via single-use short-lived ticket from `POST /v1/ws/ticket`
 *   (NEVER passes bearer tokens in URL query params).
 */
class WorkerApiClient(
    private val deviceKeyManager: DeviceKeyManager,
    private val allowLocalhostCleartext: Boolean = false,
    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(12, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .pingInterval(25, TimeUnit.SECONDS)
        // Strictly disable HTTP/SSL redirects so signed X-Postkey-* headers can never leak cross-origin
        .followRedirects(false)
        .followSslRedirects(false)
        .build(),
    private val secureRandom: SecureRandom = SecureRandom(),
    private val json: Json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        explicitNulls = false
    }
) {
    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        const val HEADER_DEVICE_ID = "X-Postkey-Device-Id"
        const val HEADER_TIMESTAMP = "X-Postkey-Timestamp"
        const val HEADER_NONCE = "X-Postkey-Nonce"
        const val HEADER_SIGNATURE = "X-Postkey-Signature"
        private val SAFE_PATH_SEGMENT_REGEX = Regex("^[A-Za-z0-9._-]{1,128}$")
    }

    /**
     * Strictly validates untrusted Worker IDs before interpolating into signed device API paths,
     * preventing path traversal (`../freeze`) on `device-auth`-signed requests (#29 Finding 4c).
     */
    fun validatePathSegment(name: String, raw: String): String {
        val trimmed = raw.trim()
        require(
            SAFE_PATH_SEGMENT_REGEX.matches(trimmed) &&
                trimmed != "." &&
                trimmed != ".." &&
                !trimmed.contains("..")
        ) { "Unsafe URL path segment for $name: '$raw'" }
        return trimmed
    }

    /**
     * Validates that `wsUrl` returned by `POST /v1/ws/ticket` is strictly pinned to the paired
     * Worker's origin `(scheme, host, port)` and path `/v1/ws` (zero `startsWith` prefix bypasses!).
     */
    fun validatePinnedWebSocketUrl(config: PairedWorkerConfig, wsUrl: String) {
        val workerHttp = config.workerUrl.trim().toHttpUrl()
        val wsUri = java.net.URI(wsUrl.trim())
        val scheme = wsUri.scheme?.lowercase()
            ?: throw IllegalArgumentException("Missing WebSocket scheme")
        val wsHost = wsUri.host?.lowercase()
            ?: throw IllegalArgumentException("Missing WebSocket host")
        val isLocal = wsHost == "127.0.0.1" || wsHost == "localhost" || wsHost == "10.0.2.2"

        val expectedScheme = when (workerHttp.scheme) {
            "https" -> "wss"
            "http" -> {
                require(allowLocalhostCleartext && isLocal) { "Cleartext WebSocket is forbidden" }
                "ws"
            }
            else -> throw IllegalArgumentException("Unsupported worker scheme ${workerHttp.scheme}")
        }
        require(scheme == expectedScheme) {
            "WebSocket scheme mismatch: expected $expectedScheme, got $scheme"
        }
        require(wsHost == workerHttp.host.lowercase()) {
            "WebSocket host '$wsHost' does not match pinned Worker host '${workerHttp.host}'"
        }
        val effectiveWsPort = if (wsUri.port != -1) wsUri.port else if (scheme == "wss") 443 else 80
        require(effectiveWsPort == workerHttp.port) {
            "WebSocket port $effectiveWsPort does not match pinned Worker port ${workerHttp.port}"
        }
        val path = wsUri.rawPath ?: ""
        require(path == "/v1/ws") {
            "Unexpected WebSocket path '$path' (expected '/v1/ws')"
        }
    }

    fun validateWorkerBaseUrl(workerUrl: String) {
        val parsed = workerUrl.trim().toHttpUrl()
        val isLocal = parsed.host == "127.0.0.1" || parsed.host == "localhost" || parsed.host == "10.0.2.2"
        if (parsed.scheme != "https" && !(allowLocalhostCleartext && isLocal && parsed.scheme == "http")) {
            throw IllegalArgumentException(
                "Worker URL must use HTTPS (got '${parsed.scheme}://${parsed.host}')"
            )
        }
    }

    /**
     * Builds signed Device Auth headers per #10/#11/#12/#13.
     * Note: `pathAndQuery` MUST include canonical `?query` whenever query parameters are present.
     */
    fun buildSignedDeviceHeaders(
        method: String,
        pathAndQuery: String,
        bodyBytes: ByteArray,
        workerId: String,
        nowEpochSec: Long = System.currentTimeMillis() / 1000
    ): Map<String, String> {
        val nonceBytes = ByteArray(24)
        secureRandom.nextBytes(nonceBytes)
        val nonceB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(nonceBytes)

        val (deviceId, signature) = deviceKeyManager.withDeviceIdentity { handle ->
            val sig = handle.signDeviceHttpRequest(
                method = method.uppercase(),
                pathAndQuery = pathAndQuery,
                bodyBytes = bodyBytes,
                workerId = workerId,
                timestampSec = nowEpochSec,
                nonce = nonceB64Url
            )
            handle.deviceId() to sig
        }

        return mapOf(
            HEADER_DEVICE_ID to deviceId,
            HEADER_TIMESTAMP to nowEpochSec.toString(),
            HEADER_NONCE to nonceB64Url,
            HEADER_SIGNATURE to signature
        )
    }

    suspend fun pairChallenge(
        workerUrl: String,
        request: PairChallengeRequest
    ): PairChallengeResponse {
        validateWorkerBaseUrl(workerUrl)
        val bodyStr = json.encodeToString(PairChallengeRequest.serializer(), request)
        val fullUrl = workerUrl.trimEnd('/') + "/v1/device/pair/challenge"
        val httpReq = Request.Builder()
            .url(fullUrl)
            .post(bodyStr.toRequestBody(JSON_MEDIA_TYPE))
            .header("Accept", "application/json")
            .build()
        return executeAndParse(httpReq, PairChallengeResponse.serializer())
    }

    suspend fun pairConfirm(
        workerUrl: String,
        request: PairConfirmRequest
    ): PairConfirmResponse {
        validateWorkerBaseUrl(workerUrl)
        val bodyStr = json.encodeToString(PairConfirmRequest.serializer(), request)
        val fullUrl = workerUrl.trimEnd('/') + "/v1/device/pair/confirm"
        val httpReq = Request.Builder()
            .url(fullUrl)
            .post(bodyStr.toRequestBody(JSON_MEDIA_TYPE))
            .header("Accept", "application/json")
            .build()
        return executeAndParse(httpReq, PairConfirmResponse.serializer())
    }

    suspend fun fetchInbox(config: PairedWorkerConfig): DeviceInboxResponse =
        executeSignedGet(config, "/v1/device/inbox", DeviceInboxResponse.serializer())

    suspend fun fetchApproval(config: PairedWorkerConfig, approvalId: String): PendingApprovalDto {
        val safeId = validatePathSegment("approvalId", approvalId)
        return executeSignedGet(config, "/v1/device/approvals/$safeId", PendingApprovalDto.serializer())
    }

    suspend fun requoteApproval(config: PairedWorkerConfig, approvalId: String): PendingApprovalDto {
        val safeId = validatePathSegment("approvalId", approvalId)
        return executeSignedPost(config, "/v1/device/approvals/$safeId/requote", "{}", PendingApprovalDto.serializer())
    }

    suspend fun submitDecision(
        config: PairedWorkerConfig,
        approvalId: String,
        decision: ApprovalDecisionRequest
    ) {
        val safeId = validatePathSegment("approvalId", approvalId)
        val body = json.encodeToString(ApprovalDecisionRequest.serializer(), decision)
        executeSignedPostUnit(config, "/v1/device/approvals/$safeId/decision", body)
    }

    suspend fun reportReconciliation(
        config: PairedWorkerConfig,
        approvalId: String,
        reconcile: ApprovalReconcileRequest
    ) {
        val safeId = validatePathSegment("approvalId", approvalId)
        val body = json.encodeToString(ApprovalReconcileRequest.serializer(), reconcile)
        executeSignedPostUnit(config, "/v1/device/approvals/$safeId/reconcile", body)
    }

    suspend fun setCoordinatorFreeze(
        config: PairedWorkerConfig,
        frozen: Boolean,
        reason: String? = null
    ): FreezeResponse {
        val body = json.encodeToString(FreezeRequest.serializer(), FreezeRequest(frozen, reason))
        return executeSignedPost(config, "/v1/device/freeze", body, FreezeResponse.serializer())
    }

    suspend fun setAgentMutedOnWorker(
        config: PairedWorkerConfig,
        clientId: String,
        muted: Boolean
    ) {
        val encodedClient = encodeClientIdPathSegment(clientId)
        val body = json.encodeToString(MuteAgentRequest.serializer(), MuteAgentRequest(muted))
        executeSignedPostUnit(config, "/v1/device/agents/$encodedClient/mute", body)
    }

    /**
     * Percent-encodes an agent `client_id` (including OAuth CIMD `https://...` URLs) as a single
     * URL path segment matching Worker's `decodeURIComponent`, rejecting empty/control chars/len > 256 (#130.3).
     */
    internal fun encodeClientIdPathSegment(clientId: String): String {
        val trimmed = clientId.trim()
        require(trimmed.isNotEmpty() && trimmed.length <= 256) {
            "Invalid agent clientId length"
        }
        require(trimmed.none { it.code < 0x20 || it.code == 0x7F }) {
            "Invalid control character in agent clientId"
        }
        val sb = StringBuilder(trimmed.length * 2)
        for (b in trimmed.toByteArray(Charsets.UTF_8)) {
            val u = b.toInt() and 0xFF
            val isUnreserved = (u in 'A'.code..'Z'.code) ||
                (u in 'a'.code..'z'.code) ||
                (u in '0'.code..'9'.code) ||
                u == '-'.code || u == '.'.code || u == '_'.code || u == '~'.code
            if (isUnreserved) {
                sb.append(u.toChar())
            } else {
                sb.append("%%%02X".format(u))
            }
        }
        return sb.toString()
    }

    suspend fun decideOAuthConsent(
        config: PairedWorkerConfig,
        consentId: String,
        approve: Boolean
    ) {
        val safeConsent = validatePathSegment("consentId", consentId)
        val body = json.encodeToString(
            OAuthConsentDecisionRequest.serializer(),
            OAuthConsentDecisionRequest(if (approve) "approve" else "deny")
        )
        executeSignedPostUnit(config, "/v1/device/oauth/consents/$safeConsent/decision", body)
    }

    suspend fun registerPushToken(config: PairedWorkerConfig, fcmToken: String) {
        val body = json.encodeToString(PushTokenRequest.serializer(), PushTokenRequest("fcm", fcmToken))
        executeSignedPostUnit(config, "/v1/device/push-token", body)
    }

    suspend fun uploadRotatedKem(config: PairedWorkerConfig, req: RotateKemRequest) {
        val body = json.encodeToString(RotateKemRequest.serializer(), req)
        executeSignedPostUnit(config, "/v1/device/rotate-kem", body)
    }

    suspend fun revokeDevice(config: PairedWorkerConfig, deviceId: String, reason: String? = null) {
        val body = json.encodeToString(RevokeDeviceRequest.serializer(), RevokeDeviceRequest(deviceId, reason))
        executeSignedPostUnit(config, "/v1/device/revoke", body)
    }

    suspend fun createAgentToken(
        config: PairedWorkerConfig,
        request: CreateAgentTokenRequest
    ): MintedAgentTokenResponse {
        require(request.scopes.isNotEmpty()) { "At least one permission scope is required" }
        val forbidden = AllowedOAuthScopes.forbiddenScopesIn(request.scopes)
        require(forbidden.isEmpty()) { "Forbidden agent scope(s): ${forbidden.joinToString(", ")}" }
        val body = json.encodeToString(CreateAgentTokenRequest.serializer(), request)
        return executeSignedPost(config, "/v1/device/tokens", body, MintedAgentTokenResponse.serializer())
    }

    suspend fun listAgentTokens(config: PairedWorkerConfig): ListAgentTokensResponse =
        executeSignedGet(config, "/v1/device/tokens", ListAgentTokensResponse.serializer())

    suspend fun revokeAgentToken(config: PairedWorkerConfig, tokenId: String) {
        val safeId = validatePathSegment("tokenId", tokenId)
        executeSignedDeleteUnit(config, "/v1/device/tokens/$safeId")
    }

    suspend fun fetchEvents(
        config: PairedWorkerConfig,
        sinceSeq: Long = 0,
        limit: Int = 100
    ): DeviceEventsResponse =
        executeSignedGet(
            config,
            "/v1/device/events?since_seq=$sinceSeq&limit=$limit",
            DeviceEventsResponse.serializer()
        )

    suspend fun requestWsTicket(config: PairedWorkerConfig): WsTicketResponse =
        executeSignedPost(config, "/v1/ws/ticket", "{}", WsTicketResponse.serializer())

    /**
     * Opens a foreground WebSocket authenticated strictly with the single-use short-lived WS ticket
     * returned by `POST /v1/ws/ticket`, pinning `(scheme, host, port)` to `config.workerUrl` (#29 Finding 4a).
     */
    fun openWebSocketWithTicket(
        config: PairedWorkerConfig,
        ticketResponse: WsTicketResponse,
        onEvent: (WsEventDto) -> Unit,
        onStateChanged: (connected: Boolean, error: String?) -> Unit
    ): WebSocket {
        validatePinnedWebSocketUrl(config, ticketResponse.wsUrl)
        val request = Request.Builder().url(ticketResponse.wsUrl.trim()).build()
        return httpClient.newWebSocket(
            request,
            object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    onStateChanged(true, null)
                }

                override fun onMessage(webSocket: WebSocket, text: String) {
                    runCatching {
                        json.decodeFromString(WsEventDto.serializer(), text)
                    }.onSuccess(onEvent)
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    onStateChanged(false, t.message ?: "WebSocket connection failed")
                }

                override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                    onStateChanged(false, null)
                }
            }
        )
    }

    private suspend fun <T> executeSignedGet(
        config: PairedWorkerConfig,
        pathAndQuery: String,
        serializer: KSerializer<T>
    ): T {
        validateWorkerBaseUrl(config.workerUrl)
        val headers = buildSignedDeviceHeaders(
            method = "GET",
            pathAndQuery = pathAndQuery,
            bodyBytes = ByteArray(0),
            workerId = config.workerId
        )
        val reqBuilder = Request.Builder()
            .url(config.workerUrl.trimEnd('/') + pathAndQuery)
            .get()
            .header("Accept", "application/json")
        headers.forEach { (k, v) -> reqBuilder.header(k, v) }
        return executeAndParse(reqBuilder.build(), serializer)
    }

    private suspend fun <T> executeSignedPost(
        config: PairedWorkerConfig,
        pathAndQuery: String,
        jsonBody: String,
        serializer: KSerializer<T>
    ): T {
        validateWorkerBaseUrl(config.workerUrl)
        val bodyBytes = jsonBody.toByteArray(Charsets.UTF_8)
        val headers = buildSignedDeviceHeaders(
            method = "POST",
            pathAndQuery = pathAndQuery,
            bodyBytes = bodyBytes,
            workerId = config.workerId
        )
        val reqBuilder = Request.Builder()
            .url(config.workerUrl.trimEnd('/') + pathAndQuery)
            .post(bodyBytes.toRequestBody(JSON_MEDIA_TYPE))
            .header("Accept", "application/json")
        headers.forEach { (k, v) -> reqBuilder.header(k, v) }
        return executeAndParse(reqBuilder.build(), serializer)
    }

    private suspend fun executeSignedPostUnit(
        config: PairedWorkerConfig,
        pathAndQuery: String,
        jsonBody: String
    ) {
        validateWorkerBaseUrl(config.workerUrl)
        val bodyBytes = jsonBody.toByteArray(Charsets.UTF_8)
        val headers = buildSignedDeviceHeaders(
            method = "POST",
            pathAndQuery = pathAndQuery,
            bodyBytes = bodyBytes,
            workerId = config.workerId
        )
        val reqBuilder = Request.Builder()
            .url(config.workerUrl.trimEnd('/') + pathAndQuery)
            .post(bodyBytes.toRequestBody(JSON_MEDIA_TYPE))
            .header("Accept", "application/json")
        headers.forEach { (k, v) -> reqBuilder.header(k, v) }
        withContext(Dispatchers.IO) {
            httpClient.newCall(reqBuilder.build()).execute().use { resp ->
                if (!resp.isSuccessful) {
                    throw parseWorkerError(resp.code, resp.body?.string().orEmpty())
                }
            }
        }
    }

    private suspend fun executeSignedDeleteUnit(
        config: PairedWorkerConfig,
        pathAndQuery: String
    ) {
        validateWorkerBaseUrl(config.workerUrl)
        val headers = buildSignedDeviceHeaders(
            method = "DELETE",
            pathAndQuery = pathAndQuery,
            bodyBytes = ByteArray(0),
            workerId = config.workerId
        )
        val reqBuilder = Request.Builder()
            .url(config.workerUrl.trimEnd('/') + pathAndQuery)
            .delete()
            .header("Accept", "application/json")
        headers.forEach { (k, v) -> reqBuilder.header(k, v) }
        withContext(Dispatchers.IO) {
            httpClient.newCall(reqBuilder.build()).execute().use { resp ->
                if (!resp.isSuccessful) {
                    throw parseWorkerError(resp.code, resp.body?.string().orEmpty())
                }
            }
        }
    }

    private suspend fun <T> executeAndParse(request: Request, serializer: KSerializer<T>): T =
        withContext(Dispatchers.IO) {
            httpClient.newCall(request).execute().use { resp ->
                val raw = resp.body?.string().orEmpty()
                if (!resp.isSuccessful) {
                    throw parseWorkerError(resp.code, raw)
                }
                json.decodeFromString(serializer, raw)
            }
        }

    private fun parseWorkerError(statusCode: Int, rawBody: String): WorkerApiException {
        val parsed = runCatching {
            json.decodeFromString(WorkerErrorEnvelope.serializer(), rawBody).error
        }.getOrNull()
        return WorkerApiException(
            statusCode = statusCode,
            errorCode = parsed?.code ?: "HTTP_$statusCode",
            message = parsed?.message ?: rawBody.take(200).ifBlank { "HTTP $statusCode" }
        )
    }
}

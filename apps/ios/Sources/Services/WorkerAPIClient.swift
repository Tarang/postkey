import Foundation
import Security

public enum WorkerAPIError: Error, LocalizedError, Sendable {
    case insecureWorkerOrigin(String)
    case notPaired
    case invalidResponse
    case httpError(statusCode: Int, code: String?, message: String)
    case transportError(String)

    public var errorDescription: String? {
        switch self {
        case .insecureWorkerOrigin(let url):
            return "Refused insecure Worker origin (HTTPS required): \(url)"
        case .notPaired:
            return "Phone is not paired with a Postkey Worker yet."
        case .invalidResponse:
            return "Unexpected response format from Postkey Worker."
        case .httpError(let status, let code, let message):
            return "Worker error \(status) [\(code ?? "UNKNOWN")]: \(message)"
        case .transportError(let msg):
            return "Network error reaching Worker: \(msg)"
        }
    }
}

/// Blocks ALL HTTP 30x redirects so `X-Postkey-*` auth headers and RPC requests are never redirected.
public final class NoRedirectSessionDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Authenticated HTTPS client for the self-hosted Cloudflare Worker (`postkey/v1`).
///
/// Security Properties:
/// - Strictly enforces HTTPS origins (loopback HTTP allowed ONLY in DEBUG builds for local dev).
/// - Disables HTTP redirects (`NoRedirectSessionDelegate`) so `X-Postkey-*` headers can never leak.
/// - Signs every `/v1/device/*` request with `device-auth` (LAMPS Ed25519 + ML-DSA-65) over canonical CBOR
///   including `path?query`, `body_sha256`, `timestamp`, and 24-byte single-use `nonce` —
///   NEVER unlocking spending keys for inbox polling, Reject, Agent Mute, or Panic Freeze!
/// - NEVER transmits raw signed on-chain transaction bytes to the Worker.
public final class WorkerAPIClient: Sendable {
    private let session: URLSession
    private let coreBridge: PostkeyCoreBridging
    private let allowLoopbackHttpInDebug: Bool

    public static func makeHardenedNoRedirectSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.urlCache = nil
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 30
        return URLSession(configuration: config, delegate: NoRedirectSessionDelegate(), delegateQueue: nil)
    }

    public init(
        session: URLSession? = nil,
        coreBridge: PostkeyCoreBridging,
        allowLoopbackHttpInDebug: Bool = false
    ) {
        self.session = session ?? Self.makeHardenedNoRedirectSession()
        self.coreBridge = coreBridge
        self.allowLoopbackHttpInDebug = allowLoopbackHttpInDebug
    }

    public func validateWorkerOrigin(_ url: URL) throws {
        guard let scheme = url.scheme?.lowercased(), let host = url.host?.lowercased(), !host.isEmpty else {
            throw WorkerAPIError.insecureWorkerOrigin(url.absoluteString)
        }
        if scheme == "https" {
            return
        }
        #if DEBUG
        if allowLoopbackHttpInDebug && scheme == "http" && (host == "127.0.0.1" || host == "localhost") {
            return
        }
        #endif
        throw WorkerAPIError.insecureWorkerOrigin(url.absoluteString)
    }

    // MARK: - Pairing Handshake (Unauthenticated + Bootstrap MAC / PoP)

    public func pairChallenge(workerURL: URL, request: PairChallengeRequest) async throws -> PairChallengeResponse {
        try validateWorkerOrigin(workerURL)
        return try await sendUnauthenticated(
            baseURL: workerURL,
            method: "POST",
            pathAndQuery: "/v1/device/pair/challenge",
            body: request
        )
    }

    public func pairConfirm(workerURL: URL, request: PairConfirmRequest) async throws -> PairConfirmResponse {
        try validateWorkerOrigin(workerURL)
        return try await sendUnauthenticated(
            baseURL: workerURL,
            method: "POST",
            pathAndQuery: "/v1/device/pair/confirm",
            body: request
        )
    }

    // MARK: - Authenticated Device Endpoints (device-auth Composite Signature)

    public func fetchDeviceInbox(
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws -> DeviceInboxResponse {
        try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "GET",
            pathAndQuery: "/v1/device/inbox",
            body: Optional<EmptyBody>.none
        )
    }

    public static func validatePathSegment(_ value: String, field: String) throws -> String {
        guard !value.isEmpty, value.count <= 128, !value.contains("..") else {
            throw WorkerAPIError.httpError(statusCode: 400, code: "INVALID_PATH_SEGMENT", message: "Invalid \(field)")
        }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
        guard value.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            throw WorkerAPIError.httpError(statusCode: 400, code: "INVALID_PATH_SEGMENT", message: "Invalid characters in \(field)")
        }
        return value
    }

    public func fetchDeviceApproval(
        approvalId: String,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws -> PendingApprovalWireItem {
        let safeId = try Self.validatePathSegment(approvalId, field: "approval_id")
        return try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "GET",
            pathAndQuery: "/v1/device/approvals/\(safeId)",
            body: Optional<EmptyBody>.none
        )
    }

    public func requoteApproval(
        approvalId: String,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws -> PendingApprovalWireItem {
        let safeId = try Self.validatePathSegment(approvalId, field: "approval_id")
        return try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "POST",
            pathAndQuery: "/v1/device/approvals/\(safeId)/requote",
            body: EmptyBody()
        )
    }

    /// Reports approval decision (`rejected`, `signing`, `signed`, `submitted`, `submission_unknown`)
    /// and tx hash back to Worker. Raw signed transaction bytes are NEVER sent here.
    public func submitApprovalDecision(
        approvalId: String,
        request: ApprovalDecisionRequest,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws {
        let safeId = try Self.validatePathSegment(approvalId, field: "approval_id")
        let _: EmptyResponse = try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "POST",
            pathAndQuery: "/v1/device/approvals/\(safeId)/decision",
            body: request
        )
    }

    public func reconcileApproval(
        approvalId: String,
        request: ApprovalReconcileRequest,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws {
        let safeId = try Self.validatePathSegment(approvalId, field: "approval_id")
        let _: EmptyResponse = try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "POST",
            pathAndQuery: "/v1/device/approvals/\(safeId)/reconcile",
            body: request
        )
    }

    public func setCoordinatorFreeze(
        frozen: Bool,
        reason: String?,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws -> FreezeResponse {
        try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "POST",
            pathAndQuery: "/v1/device/freeze",
            body: FreezeRequest(frozen: frozen, reason: reason)
        )
    }

    /// Percent-encodes an arbitrary `client_id` (including OAuth CIMD `https://...` URLs) into a single
    /// safe URL path segment matching Worker's `decodeURIComponent`, rejecting empty/control chars or >256 chars.
    public static func encodeClientIdPathSegment(_ clientId: String) throws -> String {
        guard !clientId.isEmpty, clientId.count <= 256 else {
            throw WorkerAPIError.httpError(statusCode: 400, code: "INVALID_PATH_SEGMENT", message: "Invalid client_id length")
        }
        guard !clientId.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) else {
            throw WorkerAPIError.httpError(statusCode: 400, code: "INVALID_PATH_SEGMENT", message: "Control character in client_id")
        }
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-")
        guard let encoded = clientId.addingPercentEncoding(withAllowedCharacters: unreserved), !encoded.isEmpty else {
            throw WorkerAPIError.httpError(statusCode: 400, code: "INVALID_PATH_SEGMENT", message: "Could not encode client_id")
        }
        return encoded
    }

    public func setAgentMuted(
        clientId: String,
        muted: Bool,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws {
        let encodedId = try Self.encodeClientIdPathSegment(clientId)
        let _: EmptyResponse = try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "POST",
            pathAndQuery: "/v1/device/agents/\(encodedId)/mute",
            body: AgentMuteRequest(muted: muted)
        )
    }

    /// An already paired phone claims the browser request using its own device identity.
    /// The code stays in the signed request body and never goes into a URL.
    public func reviewLink(
        pairingNonce: String,
        macKey: String,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws -> PendingOAuthConsentDTO {
        try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "POST",
            pathAndQuery: "/v1/device/links",
            body: ["pairing_nonce": pairingNonce, "mac_key": macKey]
        )
    }

    public func fetchPendingOAuthConsents(
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws -> [PendingOAuthConsentDTO] {
        struct ConsentsEnvelope: Codable {
            let consents: [PendingOAuthConsentDTO]?
            let pendingConsents: [PendingOAuthConsentDTO]?
            enum CodingKeys: String, CodingKey {
                case consents
                case pendingConsents = "pending_consents"
            }
        }
        let res: ConsentsEnvelope = try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "GET",
            pathAndQuery: "/v1/device/oauth/consents",
            body: Optional<EmptyBody>.none
        )
        return res.consents ?? res.pendingConsents ?? []
    }

    public func decideOAuthConsent(
        consentId: String,
        approve: Bool,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws {
        let safeId = try Self.validatePathSegment(consentId, field: "consent_id")
        let _: EmptyResponse = try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "POST",
            pathAndQuery: "/v1/device/oauth/consents/\(safeId)/decision",
            body: OAuthConsentDecisionRequest(decision: approve ? "approve" : "deny")
        )
    }

    public func listScopedTokens(
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws -> [ScopedBearerTokenInfo] {
        struct ListResponse: Codable { let tokens: [ScopedBearerTokenInfo] }
        let res: ListResponse = try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "GET",
            pathAndQuery: "/v1/device/tokens",
            body: Optional<EmptyBody>.none
        )
        return res.tokens
    }

    public func mintScopedToken(
        label: String,
        scopes: [AllowedAgentScope],
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws -> MintTokenResponse {
        try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "POST",
            pathAndQuery: "/v1/device/tokens",
            body: MintTokenRequest(name: label, scopes: scopes.map(\.rawValue))
        )
    }

    public func revokeScopedToken(
        tokenId: String,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws {
        let safeId = try Self.validatePathSegment(tokenId, field: "token_id")
        let _: EmptyResponse = try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "DELETE",
            pathAndQuery: "/v1/device/tokens/\(safeId)",
            body: Optional<EmptyBody>.none
        )
    }

    public func registerPushToken(
        apnsHexToken: String,
        sandbox: Bool,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws {
        let _: EmptyResponse = try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "POST",
            pathAndQuery: "/v1/device/push-token",
            body: PushTokenRegisterRequest(platform: "apns", pushToken: apnsHexToken, sandbox: sandbox)
        )
    }

    public func rotateDeviceKem(
        request: RotateKemRequest,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws {
        let _: EmptyResponse = try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "POST",
            pathAndQuery: "/v1/device/rotate-kem",
            body: request
        )
    }

    public func fetchAuditEvents(
        sinceSeq: UInt64,
        limit: Int = 100,
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws -> WorkerEventsResponse {
        // Query string is explicitly bound into X-Postkey-Signature path_and_query!
        try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "GET",
            pathAndQuery: "/v1/device/events?since_seq=\(sinceSeq)&limit=\(limit)",
            body: Optional<EmptyBody>.none
        )
    }

    /// Requests a single-use 30-second WebSocket ticket authenticated via `device-auth` header.
    /// NEVER passes a bearer token in URL query parameters!
    public func requestWebSocketTicket(
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle
    ) async throws -> WsTicketResponse {
        try await sendDeviceSigned(
            worker: worker,
            deviceHandle: deviceHandle,
            method: "POST",
            pathAndQuery: "/v1/device/ws-ticket",
            body: EmptyBody()
        )
    }

    // MARK: - Request Construction & Signing

    public func buildSignedDeviceURLRequest(
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle,
        method: String,
        pathAndQuery: String,
        bodyBytes: Data
    ) throws -> URLRequest {
        try validateWorkerOrigin(worker.workerURL)
        guard let targetURL = URL(string: pathAndQuery, relativeTo: worker.workerURL)?.absoluteURL else {
            throw WorkerAPIError.invalidResponse
        }

        let timestamp = Int64(Date().timeIntervalSince1970)
        var nonceBytes = Data(count: 24)
        _ = nonceBytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 24, $0.baseAddress!) }
        let nonce = WireEncoding.base64UrlEncode(nonceBytes)

        let signature = try coreBridge.signDeviceHttpRequest(
            handle: deviceHandle,
            method: method.uppercased(),
            pathAndQuery: pathAndQuery,
            bodyBytes: bodyBytes,
            workerId: worker.workerId + (worker.walletRoute.map { "/" + $0 } ?? ""),
            timestamp: timestamp,
            nonce: nonce
        )

        var req = URLRequest(url: targetURL)
        req.httpMethod = method.uppercased()
        req.timeoutInterval = 15
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue(deviceHandle.deviceId, forHTTPHeaderField: "X-Postkey-Device-Id")
        if let route = worker.walletRoute {
            guard PairedWorkerConfig.isValidWalletRoute(route) else { throw WorkerAPIError.invalidResponse }
            req.setValue(route, forHTTPHeaderField: "X-Postkey-Wallet")
        }
        req.setValue(String(timestamp), forHTTPHeaderField: "X-Postkey-Timestamp")
        req.setValue(nonce, forHTTPHeaderField: "X-Postkey-Nonce")
        req.setValue(signature, forHTTPHeaderField: "X-Postkey-Signature")
        if !bodyBytes.isEmpty {
            req.httpBody = bodyBytes
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return req
    }

    private func sendDeviceSigned<Req: Encodable, Res: Decodable>(
        worker: PairedWorkerConfig,
        deviceHandle: OpaqueDeviceIdentityHandle,
        method: String,
        pathAndQuery: String,
        body: Req?
    ) async throws -> Res {
        let bodyBytes: Data
        if let body {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            bodyBytes = try encoder.encode(body)
        } else {
            bodyBytes = Data()
        }

        let req = try buildSignedDeviceURLRequest(
            worker: worker,
            deviceHandle: deviceHandle,
            method: method,
            pathAndQuery: pathAndQuery,
            bodyBytes: bodyBytes
        )
        return try await execute(req)
    }

    private func sendUnauthenticated<Req: Encodable, Res: Decodable>(
        baseURL: URL,
        method: String,
        pathAndQuery: String,
        body: Req
    ) async throws -> Res {
        guard let targetURL = URL(string: pathAndQuery, relativeTo: baseURL)?.absoluteURL else {
            throw WorkerAPIError.invalidResponse
        }
        var req = URLRequest(url: targetURL)
        req.httpMethod = method
        req.timeoutInterval = 15
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        req.httpBody = try encoder.encode(body)
        return try await execute(req)
    }

    private func execute<Res: Decodable>(_ request: URLRequest) async throws -> Res {
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw WorkerAPIError.transportError(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else {
            throw WorkerAPIError.invalidResponse
        }
        guard (200...299).contains(http.statusCode) else {
            if let errEnv = try? JSONDecoder().decode(WorkerErrorEnvelope.self, from: data) {
                throw WorkerAPIError.httpError(
                    statusCode: http.statusCode,
                    code: errEnv.error.code,
                    message: errEnv.error.message
                )
            }
            let text = String(data: data, encoding: .utf8) ?? "HTTP \(http.statusCode)"
            throw WorkerAPIError.httpError(statusCode: http.statusCode, code: nil, message: text)
        }
        if Res.self == EmptyResponse.self {
            return EmptyResponse() as! Res
        }
        return try JSONDecoder().decode(Res.self, from: data)
    }
}

private struct EmptyBody: Encodable {}
private struct EmptyResponse: Decodable {}

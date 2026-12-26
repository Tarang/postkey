import Foundation

// MARK: - Pairing QR & Handshake Wire Models (postkey/v1)

/// Parsed from QR printed by `postkey-admin init` / pairing CLI.
/// Note: The raw bootstrap secret is NEVER present in this QR payload.
public struct PairingQRPayload: Codable, Sendable, Equatable {
    public let v: String
    public let workerUrl: String
    public let workerId: String
    public let pairingNonce: String
    public let expiresAt: Int64
    public let workerPubFingerprint: String
    public let macKey: String

    enum CodingKeys: String, CodingKey {
        case v
        case workerUrl = "worker_url"
        case workerId = "worker_id"
        case pairingNonce = "pairing_nonce"
        case expiresAt = "expires_at"
        case workerPubFingerprint = "worker_pub_fingerprint"
        case macKey = "mac_key"
    }
}

public struct PairChallengeRequest: Codable, Sendable {
    public let pairingNonce: String
    public let expiresAt: Int64
    public let bootstrapMac: String
    public let deviceId: String
    public let deviceName: String
    public let platform: String
    public let deviceAuthPubEd25519: String
    public let deviceAuthPubMlDsa65: String
    public let deviceKemPubX25519: String
    public let deviceKemPubMlKem768: String
    public let pocketAddress: String
    public let pocketMode: String
    public let pocketPubKey: String?
    public let backupOwner: String?
    public let factoryAddress: String?
    public let accountSalt: String?
    public let initCodeHash: String?

    enum CodingKeys: String, CodingKey {
        case pairingNonce = "pairing_nonce"
        case expiresAt = "expires_at"
        case bootstrapMac = "bootstrap_mac"
        case deviceId = "device_id"
        case deviceName = "device_name"
        case platform
        case deviceAuthPubEd25519 = "device_auth_pub_ed25519"
        case deviceAuthPubMlDsa65 = "device_auth_pub_mldsa65"
        case deviceKemPubX25519 = "device_kem_pub_x25519"
        case deviceKemPubMlKem768 = "device_kem_pub_mlkem768"
        case pocketAddress = "pocket_address"
        case pocketMode = "pocket_mode"
        case pocketPubKey = "pocket_pub_key"
        case backupOwner = "backup_owner"
        case factoryAddress = "factory_address"
        case accountSalt = "account_salt"
        case initCodeHash = "init_code_hash"
    }
}

public struct PairChallengeResponse: Codable, Sendable, Equatable {
    public let workerId: String
    public let workerPubEd25519: String
    public let workerPubMlDsa65: String
    public let workerChallengeNonce: String
    public let workerSignature: String
    public let pairingCommitmentCode: String
    public let expiresAt: Int64

    enum CodingKeys: String, CodingKey {
        case workerId = "worker_id"
        case workerPubEd25519 = "worker_pub_ed25519"
        case workerPubMlDsa65 = "worker_pub_mldsa65"
        case workerChallengeNonce = "worker_challenge_nonce"
        case workerSignature = "worker_signature"
        case pairingCommitmentCode = "pairing_commitment_code"
        case expiresAt = "expires_at"
    }
}

public struct PairConfirmRequest: Codable, Sendable {
    public let pairingNonce: String
    public let deviceId: String
    public let deviceAuthSignature: String
    public let walletPopSignature: String
    public let walletPopScheme: String // "secp256k1_eip191" | "p256_sha256"

    enum CodingKeys: String, CodingKey {
        case pairingNonce = "pairing_nonce"
        case deviceId = "device_id"
        case deviceAuthSignature = "device_auth_signature"
        case walletPopSignature = "wallet_pop_signature"
        case walletPopScheme = "wallet_pop_scheme"
    }
}

public struct PairConfirmResponse: Codable, Sendable {
    public let deviceId: String
    public let pocketId: String
    public let pocketAddress: String
    public let pocketMode: String
    public let status: String
    public let eventHead: WorkerEventHead?

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case pocketId = "pocket_id"
        case pocketAddress = "pocket_address"
        case pocketMode = "pocket_mode"
        case status
        case eventHead = "event_head"
    }
}

// MARK: - Device Inbox, Encrypted Approval Envelope & Requote

public struct WorkerEventHead: Codable, Sendable, Equatable {
    public let seq: UInt64
    public let eventHash: String
    public let workerSignature: String?

    enum CodingKeys: String, CodingKey {
        case seq
        case eventHash = "event_hash"
        case workerSignature = "worker_signature"
    }
}

/// HPKE/X-Wing (`xwing-hpke-sha256-aes256gcm-v1`) sealed approval envelope delivered by Worker.
/// Phone decrypts via `device-kem`, verifies `worker_signature` (Ed25519 + ML-DSA-65),
/// and decodes exact unsigned EIP-1559 tx / ERC-4337 PackedUserOperation bytes strictly locally via `PostkeyCore`.
public struct SealedApprovalEnvelopeDTO: Codable, Sendable, Equatable {
    public let suite: String
    public let version: String
    public let workerId: String
    public let deviceId: String
    public let approvalId: String
    public let chainId: UInt64
    public let sequence: UInt64
    public let expiresAt: Int64
    public let kemKeyVersion: UInt32
    public let envelopeSalt: String
    public let encCt: String
    public let ciphertext: String
    public let workerSignature: String

    enum CodingKeys: String, CodingKey {
        case suite
        case version
        case workerId = "worker_id"
        case deviceId = "device_id"
        case approvalId = "approval_id"
        case chainId = "chain_id"
        case sequence
        case expiresAt = "expires_at"
        case kemKeyVersion = "kem_key_version"
        case envelopeSalt = "envelope_salt"
        case encCt = "enc_ct"
        case ciphertext
        case workerSignature = "worker_signature"
    }
}

public struct PendingApprovalWireItem: Codable, Sendable, Equatable, Identifiable {
    public let approvalId: String
    public let quoteId: String
    public let requestCode: String
    public let state: ApprovalState
    public let chainId: UInt64
    public let sequence: UInt64
    public let expiresAt: Int64
    public let createdAt: Int64?
    public let clientId: String
    public let clientName: String?
    public let agentName: String?
    public let statedReason: String?
    /// HPKE/X-Wing sealed envelope containing raw unsigned tx / PackedUserOperation bytes.
    public let sealedEnvelope: SealedApprovalEnvelopeDTO?
    /// Hex-encoded raw unsigned transaction bytes (only used if locally decrypted / fixture tests;
    /// production inbox requires valid `sealed_envelope` verified against Worker composite key).
    public let unsignedPayloadHex: String?
    public let executionPayloadFormat: ExecutionPayloadFormat?
    public let workerPayloadSignature: String?
    public let estimatedL1DataFeeAtomic: String?

    public var id: String { approvalId }
    public var displayAgentName: String? { clientName ?? agentName }

    enum CodingKeys: String, CodingKey {
        case approvalId = "approval_id"
        case quoteId = "quote_id"
        case requestCode = "request_code"
        case state
        case chainId = "chain_id"
        case sequence
        case expiresAt = "expires_at"
        case createdAt = "created_at"
        case clientId = "client_id"
        case clientName = "client_name"
        case agentName = "agent_name"
        case statedReason = "stated_reason"
        case sealedEnvelope = "sealed_envelope"
        case unsignedPayloadHex = "unsigned_payload_hex"
        case executionPayloadFormat = "execution_payload_format"
        case workerPayloadSignature = "worker_payload_signature"
        case estimatedL1DataFeeAtomic = "estimated_l1_data_fee_atomic"
    }
}

public struct PendingOAuthConsentDTO: Codable, Sendable, Equatable, Identifiable {
    public let consentId: String
    public let clientId: String
    public let clientName: String
    public let redirectUri: String
    public let scopes: [String]
    public let verificationCode: String?
    public let createdAt: Int64?
    public let requestedAt: Int64?
    public let expiresAt: Int64

    public var id: String { consentId }

    public var redirectHost: String {
        URL(string: redirectUri)?.host ?? "invalid-host"
    }

    enum CodingKeys: String, CodingKey {
        case consentId = "consent_id"
        case clientId = "client_id"
        case clientName = "client_name"
        case redirectUri = "redirect_uri"
        case scopes
        case verificationCode = "verification_code"
        case createdAt = "created_at"
        case requestedAt = "requested_at"
        case expiresAt = "expires_at"
    }
}

public struct DeviceInboxResponse: Codable, Sendable {
    public let frozen: Bool
    public let freezeReason: String?
    public let pendingApprovals: [PendingApprovalWireItem]
    public let pendingConsents: [PendingOAuthConsentDTO]
    public let eventHead: WorkerEventHead?

    enum CodingKeys: String, CodingKey {
        case frozen
        case freezeReason = "freeze_reason"
        case pendingApprovals = "pending_approvals"
        case pendingConsents = "pending_consents"
        case eventHead = "event_head"
    }
}

// MARK: - Decisions, Reconcile, Freeze, Push, KEM Rotation, Tokens, WS

public struct ApprovalDecisionRequest: Codable, Sendable {
    /// Allowed values: "signing" | "signed" | "submitted" | "submission_unknown" | "rejected" | "cancelled"
    /// NOTE: Raw signed transaction bytes are NEVER sent to Worker; phone broadcasts directly!
    public let decision: String
    public let txHash: String?
    public let nonce: UInt64?
    public let reasonCode: String?

    enum CodingKeys: String, CodingKey {
        case decision
        case txHash = "tx_hash"
        case nonce
        case reasonCode = "reason_code"
    }
}

public struct ApprovalReconcileRequest: Codable, Sendable {
    public let state: String // "INCLUDED" | "CONFIRMED" | "FINALIZED" | "REVERTED"
    public let txHash: String
    public let blockNumber: UInt64?
    public let confirmations: UInt64?

    enum CodingKeys: String, CodingKey {
        case state
        case txHash = "tx_hash"
        case blockNumber = "block_number"
        case confirmations
    }
}

public struct FreezeRequest: Codable, Sendable {
    public let frozen: Bool
    public let reason: String?
}

public struct FreezeResponse: Codable, Sendable {
    public let frozen: Bool
    public let updatedAt: Int64
    public let pendingSubmittedTxs: [WorkerPendingSubmittedTx]
    public let eventHead: WorkerEventHead?

    enum CodingKeys: String, CodingKey {
        case frozen
        case updatedAt = "updated_at"
        case pendingSubmittedTxs = "pending_submitted_txs"
        case eventHead = "event_head"
    }
}

public struct WorkerPendingSubmittedTx: Codable, Sendable, Equatable, Identifiable {
    public let approvalId: String
    public let chain: String?
    public let chainId: UInt64?
    public let txHash: String?
    public let state: ApprovalState
    public let nonce: UInt64?

    public var id: String { approvalId }

    public var displayChain: String {
        if let chain, !chain.isEmpty { return chain }
        if let chainId { return "Chain \(chainId)" }
        return "EVM"
    }

    enum CodingKeys: String, CodingKey {
        case approvalId = "approval_id"
        case chain
        case chainId = "chain_id"
        case txHash = "tx_hash"
        case state
        case nonce
    }
}

public struct PushTokenRegisterRequest: Codable, Sendable {
    public let platform: String // "apns"
    public let pushToken: String
    public let sandbox: Bool

    enum CodingKeys: String, CodingKey {
        case platform
        case pushToken = "push_token"
        case sandbox
    }
}

public struct RotateKemRequest: Codable, Sendable {
    public let deviceKemPubX25519: String
    public let deviceKemPubMlKem768: String
    public let kemKeyVersion: UInt32

    enum CodingKeys: String, CodingKey {
        case deviceKemPubX25519 = "device_kem_pub_x25519"
        case deviceKemPubMlKem768 = "device_kem_pub_mlkem768"
        case kemKeyVersion = "kem_key_version"
    }
}

public struct AgentMuteRequest: Codable, Sendable {
    public let muted: Bool
}

public struct OAuthConsentDecisionRequest: Codable, Sendable {
    public let decision: String // "approve" | "deny"
}

public struct ScopedBearerTokenInfo: Codable, Sendable, Equatable, Identifiable {
    public let tokenId: String
    public let clientId: String?
    public let tokenType: String?
    public let label: String
    public let scopes: [String]
    public let createdAt: Int64
    public let expiresAt: Int64?
    public let lastUsedAt: Int64?
    public let revoked: Bool
    public let revokedAt: Int64?

    public var id: String { tokenId }

    /// Canonical `client_id` used by Worker mute & approval policies (never raw `token_id`!).
    public var effectiveClientId: String {
        if let cid = clientId, !cid.isEmpty { return cid }
        return "static_\(tokenId)"
    }

    /// True for active user-facing agents (excludes revoked tokens and internal `oauth_refresh` tokens).
    public var isActiveDisplayAgent: Bool {
        !revoked && tokenType != "oauth_refresh"
    }

    public init(
        tokenId: String,
        clientId: String? = nil,
        tokenType: String? = "static",
        label: String,
        scopes: [String],
        createdAt: Int64,
        expiresAt: Int64? = nil,
        lastUsedAt: Int64? = nil,
        revoked: Bool,
        revokedAt: Int64? = nil
    ) {
        self.tokenId = tokenId
        self.clientId = clientId
        self.tokenType = tokenType
        self.label = label
        self.scopes = scopes
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.lastUsedAt = lastUsedAt
        self.revoked = revoked
        self.revokedAt = revokedAt
    }

    enum CodingKeys: String, CodingKey {
        case tokenId = "token_id"
        case clientId = "client_id"
        case tokenType = "token_type"
        case name
        case label
        case scopes
        case createdAt = "created_at"
        case expiresAt = "expires_at"
        case lastUsedAt = "last_used_at"
        case revoked
        case revokedAt = "revoked_at"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.tokenId = try c.decode(String.self, forKey: .tokenId)
        self.clientId = try c.decodeIfPresent(String.self, forKey: .clientId)
        self.tokenType = try c.decodeIfPresent(String.self, forKey: .tokenType)
        self.label = try c.decodeIfPresent(String.self, forKey: .name)
            ?? c.decodeIfPresent(String.self, forKey: .label)
            ?? "Connected Agent"
        self.scopes = try c.decodeIfPresent([String].self, forKey: .scopes) ?? []
        self.createdAt = try c.decodeIfPresent(Int64.self, forKey: .createdAt) ?? 0
        self.expiresAt = try c.decodeIfPresent(Int64.self, forKey: .expiresAt)
        self.lastUsedAt = try c.decodeIfPresent(Int64.self, forKey: .lastUsedAt)
        self.revoked = try c.decodeIfPresent(Bool.self, forKey: .revoked) ?? false
        self.revokedAt = try c.decodeIfPresent(Int64.self, forKey: .revokedAt)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(tokenId, forKey: .tokenId)
        try c.encodeIfPresent(clientId, forKey: .clientId)
        try c.encodeIfPresent(tokenType, forKey: .tokenType)
        try c.encode(label, forKey: .name)
        try c.encode(scopes, forKey: .scopes)
        try c.encode(createdAt, forKey: .createdAt)
        try c.encodeIfPresent(expiresAt, forKey: .expiresAt)
        try c.encodeIfPresent(lastUsedAt, forKey: .lastUsedAt)
        try c.encode(revoked, forKey: .revoked)
        try c.encodeIfPresent(revokedAt, forKey: .revokedAt)
    }
}

public struct MintTokenRequest: Codable, Sendable {
    public let name: String
    public let scopes: [String]

    public init(name: String, scopes: [String]) {
        self.name = name
        self.scopes = scopes
    }
}

public struct MintTokenResponse: Codable, Sendable {
    public let tokenId: String
    public let token: String
    public let scopes: [String]

    enum CodingKeys: String, CodingKey {
        case tokenId = "token_id"
        case token
        case scopes
    }
}

public struct WsTicketResponse: Codable, Sendable {
    public let ticket: String
    public let expiresAt: Int64
    public let wsUrl: String

    enum CodingKeys: String, CodingKey {
        case ticket
        case expiresAt = "expires_at"
        case wsUrl = "ws_url"
    }
}

public struct WorkerWsEvent: Codable, Sendable {
    public let type: String // "approval_updated" | "consent_pending" | "freeze_updated" | "pong"
    public let approvalId: String?
    public let consentId: String?
    public let frozen: Bool?

    enum CodingKeys: String, CodingKey {
        case type
        case approvalId = "approval_id"
        case consentId = "consent_id"
        case frozen
    }
}

public struct WorkerAuditEvent: Codable, Sendable, Equatable, Identifiable {
    public let seq: UInt64
    public let eventType: String
    public let actor: String?
    public let approvalId: String?
    public let timestamp: Int64
    public let prevHash: String
    public let eventHash: String

    public var id: UInt64 { seq }

    enum CodingKeys: String, CodingKey {
        case seq
        case eventType = "event_type"
        case actor
        case approvalId = "approval_id"
        case createdAt = "created_at"
        case timestamp
        case prevHash = "prev_hash"
        case eventHash = "event_hash"
    }

    public init(
        seq: UInt64,
        eventType: String,
        actor: String? = nil,
        approvalId: String? = nil,
        timestamp: Int64,
        prevHash: String,
        eventHash: String
    ) {
        self.seq = seq
        self.eventType = eventType
        self.actor = actor
        self.approvalId = approvalId
        self.timestamp = timestamp
        self.prevHash = prevHash
        self.eventHash = eventHash
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.seq = try c.decode(UInt64.self, forKey: .seq)
        self.eventType = try c.decode(String.self, forKey: .eventType)
        self.actor = try c.decodeIfPresent(String.self, forKey: .actor)
        self.approvalId = try c.decodeIfPresent(String.self, forKey: .approvalId)
        self.timestamp = try c.decodeIfPresent(Int64.self, forKey: .createdAt)
            ?? c.decodeIfPresent(Int64.self, forKey: .timestamp)
            ?? 0
        self.prevHash = try c.decode(String.self, forKey: .prevHash)
        self.eventHash = try c.decode(String.self, forKey: .eventHash)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(seq, forKey: .seq)
        try c.encode(eventType, forKey: .eventType)
        try c.encodeIfPresent(actor, forKey: .actor)
        try c.encodeIfPresent(approvalId, forKey: .approvalId)
        try c.encode(timestamp, forKey: .createdAt)
        try c.encode(prevHash, forKey: .prevHash)
        try c.encode(eventHash, forKey: .eventHash)
    }
}

public struct WorkerEventsResponse: Codable, Sendable {
    public let events: [WorkerAuditEvent]
    public let head: WorkerEventHead?
}

public struct WorkerErrorEnvelope: Codable, Sendable {
    public struct ErrorBody: Codable, Sendable {
        public let code: String
        public let message: String
        public let retryable: Bool?
    }
    public let error: ErrorBody
}

import Foundation

// MARK: - Pocket Account Mode

/// Explicit user-chosen pocket custody architecture (DESIGN.md §4.2).
public enum PocketMode: String, Codable, Sendable, CaseIterable, Identifiable {
    /// Option B: secp256k1 BIP-39/BIP-44 EOA wrapped by Secure Enclave ECIES.
    case standardEOA = "eoa"
    /// Option A: Non-extractable Secure Enclave P-256 Smart Account + Ledger Stax backup owner.
    case smartAccountP256 = "smart_account"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .standardEOA:
            return "Standard Pocket (EOA)"
        case .smartAccountP256:
            return "Smart Pocket (P-256 + Ledger Stax)"
        }
    }

    public var hardwareGuaranteeSummary: String {
        switch self {
        case .standardEOA:
            return "Hardware-protected, software-executed secp256k1 signing inside PostkeyCore Rust boundary. Master entropy wrapped by Secure Enclave ECIES + biometric approval for each use."
        case .smartAccountP256:
            return "Hardware-isolated P-256 key generated inside Secure Enclave (never enters RAM) + offline Ledger Stax backup recovery owner + atomic on-chain SwapGuard."
        }
    }
}

// MARK: - Supported Chains

public struct SupportedChain: Codable, Sendable, Hashable, Identifiable {
    public let chainId: UInt64
    public let slug: String
    public let displayName: String
    public let nativeSymbol: String
    public let isTestnet: Bool
    public let defaultPrimaryRpcURL: URL
    public let defaultSecondaryRpcURL: URL
    public let defaultBundlerURL: URL?
    public let explorerBaseURL: URL
    public let entryPointV07: String

    public var id: UInt64 { chainId }

    public func explorerTransactionURL(txHash: String) -> URL? {
        explorerBaseURL.appendingPathComponent("tx").appendingPathComponent(txHash)
    }

    public static let baseSepolia = SupportedChain(
        chainId: 84532,
        slug: "base-sepolia",
        displayName: "Base Sepolia",
        nativeSymbol: "ETH",
        isTestnet: true,
        defaultPrimaryRpcURL: URL(string: "https://sepolia.base.org")!,
        defaultSecondaryRpcURL: URL(string: "https://base-sepolia-rpc.publicnode.com")!,
        defaultBundlerURL: URL(string: "https://public.pimlico.io/v2/84532/rpc")!,
        explorerBaseURL: URL(string: "https://sepolia.basescan.org")!,
        entryPointV07: "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
    )

    public static let arbitrumSepolia = SupportedChain(
        chainId: 421614,
        slug: "arbitrum-sepolia",
        displayName: "Arbitrum Sepolia",
        nativeSymbol: "ETH",
        isTestnet: true,
        defaultPrimaryRpcURL: URL(string: "https://sepolia-rollup.arbitrum.io/rpc")!,
        defaultSecondaryRpcURL: URL(string: "https://arbitrum-sepolia-rpc.publicnode.com")!,
        defaultBundlerURL: URL(string: "https://public.pimlico.io/v2/421614/rpc")!,
        explorerBaseURL: URL(string: "https://sepolia.arbiscan.io")!,
        entryPointV07: "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
    )

    public static let baseMainnet = SupportedChain(
        chainId: 8453,
        slug: "base",
        displayName: "Base",
        nativeSymbol: "ETH",
        isTestnet: false,
        defaultPrimaryRpcURL: URL(string: "https://mainnet.base.org")!,
        defaultSecondaryRpcURL: URL(string: "https://base-rpc.publicnode.com")!,
        defaultBundlerURL: URL(string: "https://public.pimlico.io/v2/8453/rpc")!,
        explorerBaseURL: URL(string: "https://basescan.org")!,
        entryPointV07: "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
    )

    public static let arbitrumOne = SupportedChain(
        chainId: 42161,
        slug: "arbitrum",
        displayName: "Arbitrum One",
        nativeSymbol: "ETH",
        isTestnet: false,
        defaultPrimaryRpcURL: URL(string: "https://arb1.arbitrum.io/rpc")!,
        defaultSecondaryRpcURL: URL(string: "https://arbitrum-one-rpc.publicnode.com")!,
        defaultBundlerURL: URL(string: "https://public.pimlico.io/v2/42161/rpc")!,
        explorerBaseURL: URL(string: "https://arbiscan.io")!,
        entryPointV07: "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
    )

    public static let ethereumMainnet = SupportedChain(
        chainId: 1,
        slug: "ethereum",
        displayName: "Ethereum",
        nativeSymbol: "ETH",
        isTestnet: false,
        defaultPrimaryRpcURL: URL(string: "https://eth.llamarpc.com")!,
        defaultSecondaryRpcURL: URL(string: "https://ethereum-rpc.publicnode.com")!,
        defaultBundlerURL: URL(string: "https://public.pimlico.io/v2/1/rpc")!,
        explorerBaseURL: URL(string: "https://etherscan.io")!,
        entryPointV07: "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
    )

    public static let allSupported: [SupportedChain] = [
        .baseSepolia,
        .arbitrumSepolia,
        .baseMainnet,
        .arbitrumOne,
        .ethereumMainnet
    ]

    public static func byChainId(_ chainId: UInt64) -> SupportedChain? {
        allSupported.first { $0.chainId == chainId }
    }

    public static func bySlug(_ slug: String) -> SupportedChain? {
        let lower = slug.lowercased()
        if lower == "arb" { return .arbitrumOne }
        if lower == "arb-sepolia" { return .arbitrumSepolia }
        return allSupported.first { $0.slug == lower }
    }
}

// MARK: - Canonical Token Registry

public enum AssetRepresentation: String, Codable, Sendable {
    case native
    case bridged
    case omnichain
}

public enum TokenTransferProfile: String, Codable, Sendable {
    case standard
    case usdtLegacy = "usdt_legacy"
}

public struct CanonicalAsset: Codable, Sendable, Hashable, Identifiable {
    public let assetId: String
    public let chainId: UInt64
    /// `nil` for native gas currency (ETH).
    public let contractAddress: String?
    public let decimals: UInt8
    public let symbol: String
    public let issuer: String
    public let representation: AssetRepresentation
    public let transferProfile: TokenTransferProfile

    public var id: String { assetId }

    public var disambiguatedBadge: String {
        switch representation {
        case .native:
            return "\(symbol) (Native · \(issuer))"
        case .bridged:
            return "\(symbol) (Bridged · \(issuer))"
        case .omnichain:
            return "\(symbol) (Omnichain · \(issuer))"
        }
    }
}

// MARK: - Approval State Machine (DESIGN.md §6.2)

public enum ApprovalState: String, Codable, Sendable {
    case quoted = "QUOTED"
    case pendingApproval = "PENDING_APPROVAL"
    case rejected = "REJECTED"
    case cancelled = "CANCELLED"
    case expiredUnsigned = "EXPIRED_UNSIGNED"
    case signing = "SIGNING"
    case signed = "SIGNED"
    case submitted = "SUBMITTED"
    case submissionUnknown = "SUBMISSION_UNKNOWN"
    case included = "INCLUDED"
    case reverted = "REVERTED"
    case confirmed = "CONFIRMED"
    case finalized = "FINALIZED"

    public var isActionableInInbox: Bool {
        self == .pendingApproval
    }

    public var isResidualOnChainRisk: Bool {
        self == .submitted || self == .submissionUnknown || self == .signed
    }
}

// MARK: - Closed Supported Intents (NO wallet_call!)

public enum ApprovedSwapAdapter: String, Codable, Sendable {
    case zeroExV2 = "0x_v2"
    case swapGuardZeroExV2 = "swap_guard_0x_v2"

    public var displayName: String {
        switch self {
        case .zeroExV2: return "0x v2 Exact-Input Router"
        case .swapGuardZeroExV2: return "SwapGuard (EIP-1153) + 0x v2"
        }
    }
}

/// Closed enum matching Rust `postkey_types::SupportedIntent`.
/// Anything not decoding into these three variants is hard-rejected with NO Sign button.
public enum SupportedIntent: Codable, Sendable, Equatable {
    case nativeTransfer(
        chainId: UInt64,
        recipient: String,
        amountAtomic: String,
        amountFormatted: String,
        maxTotalFeeNativeAtomic: String,
        maxTotalFeeNativeFormatted: String
    )
    case erc20Transfer(
        chainId: UInt64,
        asset: CanonicalAsset,
        recipient: String,
        amountAtomic: String,
        amountFormatted: String,
        maxTotalFeeNativeAtomic: String,
        maxTotalFeeNativeFormatted: String
    )
    case exactInputSwap(
        chainId: UInt64,
        assetIn: CanonicalAsset,
        assetOut: CanonicalAsset,
        amountInAtomic: String,
        amountInFormatted: String,
        minimumOutAtomic: String,
        minimumOutFormatted: String,
        recipient: String,
        deadline: Date,
        adapter: ApprovedSwapAdapter,
        maxTotalFeeNativeAtomic: String,
        maxTotalFeeNativeFormatted: String
    )

    public var chainId: UInt64 {
        switch self {
        case .nativeTransfer(let chainId, _, _, _, _, _): return chainId
        case .erc20Transfer(let chainId, _, _, _, _, _, _): return chainId
        case .exactInputSwap(let chainId, _, _, _, _, _, _, _, _, _, _, _): return chainId
        }
    }

    public var recipientAddress: String {
        switch self {
        case .nativeTransfer(_, let recipient, _, _, _, _): return recipient
        case .erc20Transfer(_, _, let recipient, _, _, _, _): return recipient
        case .exactInputSwap(_, _, _, _, _, _, _, let recipient, _, _, _, _): return recipient
        }
    }

    public var actionTitle: String {
        switch self {
        case .nativeTransfer: return "Native Transfer"
        case .erc20Transfer: return "Token Transfer"
        case .exactInputSwap: return "Exact-Input Swap"
        }
    }
}

// MARK: - Policy & Clear-Signing Display Model (Strict 3-Section Separation)

public enum PolicyWarningCode: String, Codable, Sendable, Hashable {
    case newRecipient = "NEW_RECIPIENT"
    case unverifiedContract = "UNVERIFIED_CONTRACT"
    case priceUnavailable = "PRICE_UNAVAILABLE"
    case secondaryRpcUnavailable = "SECONDARY_RPC_UNAVAILABLE"
    case poisoningSuspected = "POISONING_SUSPECTED"
    case highFeeRatio = "HIGH_FEE_RATIO"
    case selfTransferExternalVault = "SELF_TRANSFER_EXTERNAL_VAULT"
    case quoteStaleRequoteRequired = "QUOTE_STALE_REQUOTE_REQUIRED"
    case homoglyphDetected = "HOMOGLYPH_DETECTED"
    case priceSlippageExceeded = "PRICE_SLIPPAGE_EXCEEDED"
    case usdtLegacyZeroReset = "USDT_LEGACY_ZERO_RESET"
}

public enum PolicyDecision: Codable, Sendable, Equatable {
    case allow
    case allowWithFriction(reasons: [String])
    case hardBlock(reasons: [String])

    public var isBlocked: Bool {
        if case .hardBlock = self { return true }
        return false
    }
}

public enum RecipientTrustStatus: Codable, Sendable, Equatable {
    case ownPocket
    case externalVault(label: String)
    case addressBook(label: String)
    case knownOutboundHistory
    case newRecipient
}

public struct AntiPoisoningMatch: Codable, Sendable, Equatable {
    public let similarAddress: String
    public let similarLabel: String
    public let source: String // "Address Book" | "External Vault" | "Outbound History"
    public let sharedPrefixCount: Int
    public let sharedSuffixCount: Int
}

/// Section 1: Derived STRICTLY from locally decoded raw EIP-1559 tx / ERC-4337 PackedUserOperation bytes.
/// NEVER populated from Worker summary JSON.
public struct GuaranteedConstraintsSection: Codable, Sendable, Equatable {
    public let chainId: UInt64
    public let chainName: String
    public let intent: SupportedIntent
    public let spendAssetLabel: String
    public let spendAmountDisplay: String
    public let spendAmountAtomic: String
    public let recipientAddressChecksummed: String
    public let recipientTrust: RecipientTrustStatus
    public let minimumReceiveAssetLabel: String?
    public let minimumReceiveDisplay: String?
    public let onChainDeadline: Date?
    public let swapAdapterLabel: String?
    public let maxTotalFeeNativeDisplay: String
    public let maxTotalFeeNativeAtomic: String
    public let l2GasFeeNativeDisplay: String
    public let estimatedL1DataFeeNativeDisplay: String
    public let estimatedL1DataFeeWeiAtomic: String
    public let maxTotalFeeUsdEstimate: String?
    public let unsignedPayloadSha256: String
    public let nonce: UInt64
}

/// Section 2: Independently re-verified on phone (secondary RPC simulation + price feed + anti-poisoning).
public struct EstimatedOutcomeSection: Codable, Sendable, Equatable {
    public let simulationStatus: String
    public let simulationBlockHash: String?
    public let balanceDiffs: [BalanceDiffLine]
    public let independentPriceCheckSummary: String?
    /// Independent USD value estimate of the SPEND amount (NOT gas fee!) for rolling USD spend tracking.
    public let estimatedSpendUsd: String?
    /// Exact base-10 micro-USD string for `spend_usd_micros` forwarded into Rust `EvaluationContext`.
    public let spendUsdMicros: String?
    /// Exact base-10 micro-USD string for `max_fee_usd_micros` forwarded into Rust `EvaluationContext`.
    public let maxFeeUsdMicros: String?
    /// Independent oracle expected swap output in atomic units (for `<= 5%` slippage check).
    public let oracleExpectedOutAtomic: String?
    public let warnings: [PolicyWarningCode]
    public let antiPoisoningMatch: AntiPoisoningMatch?
    public let counterpartyIsContract: Bool?
    public let counterpartyVerified: Bool?
}

public struct BalanceDiffLine: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let assetSymbol: String
    public let deltaDisplay: String
    public let isOutflow: Bool

    public init(id: String = UUID().uuidString, assetSymbol: String, deltaDisplay: String, isOutflow: Bool) {
        self.id = id
        self.assetSymbol = assetSymbol
        self.deltaDisplay = deltaDisplay
        self.isOutflow = isOutflow
    }
}

/// Section 3: Untrusted Agent Context (ALWAYS collapsed by default and visually muted at bottom).
public struct UntrustedAgentContextSection: Codable, Sendable, Equatable {
    public let clientId: String
    public let sanitizedAgentName: String
    public let sanitizedStatedReason: String?
    public let createdAt: Date
}

/// Complete phone-authoritative Clear-Signing model.
public struct ClearSigningDisplayModel: Codable, Sendable, Equatable, Identifiable {
    public let approvalId: String
    public let quoteId: String
    /// Plain UX correlation code (e.g. "74-FOX-BLUE"). NEVER rendered with a green security shield.
    public let requestCode: String
    public let sequence: UInt64
    public let expiresAt: Date
    public let guaranteed: GuaranteedConstraintsSection
    public let estimated: EstimatedOutcomeSection
    public let untrustedContext: UntrustedAgentContextSection
    public let policyDecision: PolicyDecision
    /// Raw verified unsigned EIP-1559 tx bytes or ERC-4337 UserOp canonical bytes (passed back to PostkeyCore for signing).
    public let verifiedUnsignedPayload: Data
    public let executionPayloadFormat: ExecutionPayloadFormat

    public var id: String { approvalId }

    /// Sign button MUST ONLY be enabled when policy allows, quote is not expired, and local decode succeeded.
    public func canSign(now: Date = Date(), isLocallyFrozen: Bool, isBiometryInvalidated: Bool) -> Bool {
        if isLocallyFrozen || isBiometryInvalidated { return false }
        if policyDecision.isBlocked { return false }
        if now >= expiresAt { return false }
        return !verifiedUnsignedPayload.isEmpty
    }
}

public enum ExecutionPayloadFormat: String, Codable, Sendable {
    case eip1559UnsignedRlp = "eip1559_unsigned_rlp"
    case erc4337PackedUserOp = "erc4337_packed_user_op"
}

// MARK: - Local Policy, Address Book, Freeze & Broadcast Tracking

public struct AddressBookEntry: Codable, Sendable, Equatable, Identifiable {
    public let id: UUID
    public var label: String
    public var address: String
    public var isExternalVault: Bool
    public var notes: String?
    public let addedAt: Date

    public init(
        id: UUID = UUID(),
        label: String,
        address: String,
        isExternalVault: Bool = false,
        notes: String? = nil,
        addedAt: Date = Date()
    ) {
        self.id = id
        self.label = label
        self.address = address
        self.isExternalVault = isExternalVault
        self.notes = notes
        self.addedAt = addedAt
    }
}

public struct OutboundRecipientRecord: Codable, Sendable, Equatable {
    public let address: String
    public let chainId: UInt64
    public let lastSentAt: Date
    public let txHash: String
}

public struct CumulativeSpendLimit: Codable, Sendable, Equatable {
    /// Rolling 24h cap in native atomic units per canonical asset ID (decimal string to avoid floating-point).
    public var rolling24hAssetCapsAtomic: [String: String]
    /// Supplementary rolling 24h USD cap (decimal string, e.g., "500.00").
    public var rolling24hUsdCap: String
    /// Hard maximum total gas fee per tx in native wei (decimal string, e.g. 0.01 ETH = "10000000000000000").
    public var maxFeePerTxWei: String
    /// Hard maximum fee USD estimate per tx (decimal string, e.g., "15.00").
    public var maxFeePerTxUsd: String

    public static let `default` = CumulativeSpendLimit(
        rolling24hAssetCapsAtomic: [
            "eip155:84532/slip44:60": "500000000000000000",   // 0.5 ETH
            "eip155:421614/slip44:60": "500000000000000000",  // 0.5 ETH
            "eip155:8453/slip44:60": "200000000000000000",    // 0.2 ETH
            "eip155:42161/slip44:60": "200000000000000000",   // 0.2 ETH
            "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913": "500000000",  // 500 USDC
            "eip155:42161/erc20:0xaf88d065e77c8cC2239327C5EDb3A432268e5831": "500000000", // 500 USDC
            "eip155:42161/erc20:0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9": "500000000"  // 500 USDT0
        ],
        rolling24hUsdCap: "500.00",
        maxFeePerTxWei: "10000000000000000", // 0.01 ETH
        maxFeePerTxUsd: "15.00"
    )
}

public struct SpendHistoryEntry: Codable, Sendable, Equatable {
    public let approvalId: String
    public let assetId: String
    public let amountAtomic: String
    public let usdEstimate: String?
    public let timestamp: Date
}

public struct PendingBroadcastRecord: Codable, Sendable, Equatable, Identifiable {
    public let approvalId: String
    public let chainId: UInt64
    public let pocketAddress: String
    public let nonce: UInt64
    public let txHash: String?
    public let state: ApprovalState
    public let broadcastAt: Date
    public let rpcEndpointHost: String

    public var id: String { approvalId }
}

public struct AuthorizationLogEntry: Codable, Sendable, Equatable, Identifiable {
    public let seq: UInt64
    public let timestamp: Date
    public let eventType: String
    public let approvalId: String?
    public let summary: String
    public let prevHashHex: String
    public let entryHashHex: String

    public var id: UInt64 { seq }
}

public struct PocketConfiguration: Codable, Sendable, Equatable {
    public let pocketMode: PocketMode
    public let pocketAddress: String
    /// Uncompressed or raw 64-byte P-256 public key hex for Smart Pocket (Option A).
    public let smartAccountP256PubKeyHex: String?
    /// Configured offline Ledger Stax backup recovery owner address (Option A).
    public let ledgerBackupOwnerAddress: String?
    /// Pinned `PostkeyAccountFactory` contract address configured at Smart Pocket onboarding (Option A).
    public let smartAccountFactoryAddress: String?
    /// Counterfactual CREATE2 salt hex (Option A).
    public let smartAccountSaltHex: String?
    /// Only set for v2. Older accounts retain their original factory and signing flow.
    public var ledgerChainID: UInt64? = nil
    /// Identifies a fully written Standard vault. A missing value selects the original Keychain slots.
    public var standardVaultID: UUID? = nil
    /// Mandatory verified backup gate before showing Receive / Deposit address.
    public var isBackupVerified: Bool
    public let createdAt: Date
}

public struct PairedWorkerConfig: Codable, Sendable, Equatable {
    public let workerURL: URL
    public let workerId: String
    public let workerPubEd25519Base64Url: String
    public let workerPubMlDsa65Base64Url: String
    public let workerPubFingerprint: String
    public let deviceId: String
    public let pocketId: String
    public let pairedAt: Date
    /// Public coordinator identifier for a browser-linked wallet. Older pairings use the default coordinator.
    public var walletRoute: String? = nil

    public static func isValidWalletRoute(_ value: String) -> Bool {
        value.utf8.count == 32 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
}

public struct RpcPreferences: Codable, Sendable, Equatable {
    public var customPrimaryRpcByChain: [UInt64: URL]
    public var customSecondaryRpcByChain: [UInt64: URL]
    public var customBundlerByChain: [UInt64: URL]
    /// User-pinned self-hosted `SwapGuard` contract address per chainId (EIP-55 checksummed).
    public var swapGuardByChain: [UInt64: String]

    public init(
        customPrimaryRpcByChain: [UInt64: URL] = [:],
        customSecondaryRpcByChain: [UInt64: URL] = [:],
        customBundlerByChain: [UInt64: URL] = [:],
        swapGuardByChain: [UInt64: String] = [:]
    ) {
        self.customPrimaryRpcByChain = customPrimaryRpcByChain
        self.customSecondaryRpcByChain = customSecondaryRpcByChain
        self.customBundlerByChain = customBundlerByChain
        self.swapGuardByChain = swapGuardByChain
    }

    enum CodingKeys: String, CodingKey {
        case customPrimaryRpcByChain
        case customSecondaryRpcByChain
        case customBundlerByChain
        case swapGuardByChain
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.customPrimaryRpcByChain = try c.decodeIfPresent([UInt64: URL].self, forKey: .customPrimaryRpcByChain) ?? [:]
        self.customSecondaryRpcByChain = try c.decodeIfPresent([UInt64: URL].self, forKey: .customSecondaryRpcByChain) ?? [:]
        self.customBundlerByChain = try c.decodeIfPresent([UInt64: URL].self, forKey: .customBundlerByChain) ?? [:]
        self.swapGuardByChain = try c.decodeIfPresent([UInt64: String].self, forKey: .swapGuardByChain) ?? [:]
    }

    public func primaryRpc(for chain: SupportedChain) -> URL {
        customPrimaryRpcByChain[chain.chainId] ?? chain.defaultPrimaryRpcURL
    }

    public func secondaryRpc(for chain: SupportedChain) -> URL {
        customSecondaryRpcByChain[chain.chainId] ?? chain.defaultSecondaryRpcURL
    }

    public func bundlerRpc(for chain: SupportedChain) -> URL? {
        customBundlerByChain[chain.chainId] ?? chain.defaultBundlerURL
    }

    public func swapGuardAddress(for chainId: UInt64) -> String? {
        swapGuardByChain[chainId]
    }
}

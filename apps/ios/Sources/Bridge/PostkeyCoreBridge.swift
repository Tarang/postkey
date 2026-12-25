import CryptoKit
import Foundation

// MARK: - Canonical Token Registry (Bundled + Verified)

public struct CanonicalTokenRegistry: Codable, Sendable, Equatable {
    public let version: String
    public let assets: [CanonicalAsset]

    public func asset(byId assetId: String) -> CanonicalAsset? {
        let target = assetId.lowercased()
        return assets.first { $0.assetId.lowercased() == target }
    }

    public func asset(chainId: UInt64, contractAddress: String) -> CanonicalAsset? {
        guard let norm = AddressFormatting.normalizeLowercase(contractAddress) else { return nil }
        return assets.first {
            $0.chainId == chainId && ($0.contractAddress.flatMap(AddressFormatting.normalizeLowercase) == norm)
        }
    }

    public func nativeAsset(chainId: UInt64) -> CanonicalAsset? {
        assets.first { $0.chainId == chainId && $0.contractAddress == nil }
    }

    /// Bundled v1 canonical registry matching `registry/tokens.v1.json` (board #12).
    public static let bundledV1 = CanonicalTokenRegistry(
        version: "1",
        assets: [
            // Base Mainnet (8453)
            CanonicalAsset(assetId: "eip155:8453/slip44:60", chainId: 8453, contractAddress: nil, decimals: 18, symbol: "ETH", issuer: "Ethereum", representation: .native, transferProfile: .standard),
            CanonicalAsset(assetId: "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chainId: 8453, contractAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", decimals: 6, symbol: "USDC", issuer: "Circle", representation: .native, transferProfile: .standard),
            CanonicalAsset(assetId: "eip155:8453/erc20:0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA", chainId: 8453, contractAddress: "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA", decimals: 6, symbol: "USDC.e", issuer: "Coinbase Bridge", representation: .bridged, transferProfile: .standard),
            CanonicalAsset(assetId: "eip155:8453/erc20:0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2", chainId: 8453, contractAddress: "0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2", decimals: 6, symbol: "USDT", issuer: "Tether (Bridged)", representation: .bridged, transferProfile: .standard),

            // Arbitrum One (42161)
            CanonicalAsset(assetId: "eip155:42161/slip44:60", chainId: 42161, contractAddress: nil, decimals: 18, symbol: "ETH", issuer: "Ethereum", representation: .native, transferProfile: .standard),
            CanonicalAsset(assetId: "eip155:42161/erc20:0xaf88d065e77c8cC2239327C5EDb3A432268e5831", chainId: 42161, contractAddress: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", decimals: 6, symbol: "USDC", issuer: "Circle", representation: .native, transferProfile: .standard),
            CanonicalAsset(assetId: "eip155:42161/erc20:0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8", chainId: 42161, contractAddress: "0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8", decimals: 6, symbol: "USDC.e", issuer: "Arbitrum Bridge", representation: .bridged, transferProfile: .standard),
            CanonicalAsset(assetId: "eip155:42161/erc20:0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", chainId: 42161, contractAddress: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", decimals: 6, symbol: "USDT0", issuer: "Tether Omnichain", representation: .omnichain, transferProfile: .standard),

            // Base Sepolia (84532)
            CanonicalAsset(assetId: "eip155:84532/slip44:60", chainId: 84532, contractAddress: nil, decimals: 18, symbol: "ETH", issuer: "Ethereum Sepolia", representation: .native, transferProfile: .standard),
            CanonicalAsset(assetId: "eip155:84532/erc20:0x036CbD53842c5426634e7929541eC2318f3dCF7e", chainId: 84532, contractAddress: "0x036CbD53842c5426634e7929541eC2318f3dCF7e", decimals: 6, symbol: "USDC", issuer: "Circle Testnet", representation: .native, transferProfile: .standard),
            CanonicalAsset(assetId: "eip155:84532/erc20:0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238", chainId: 84532, contractAddress: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238", decimals: 6, symbol: "USDT", issuer: "Testnet Bridged", representation: .bridged, transferProfile: .standard),

            // Arbitrum Sepolia (421614)
            CanonicalAsset(assetId: "eip155:421614/slip44:60", chainId: 421614, contractAddress: nil, decimals: 18, symbol: "ETH", issuer: "Ethereum Sepolia", representation: .native, transferProfile: .standard),
            CanonicalAsset(assetId: "eip155:421614/erc20:0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d", chainId: 421614, contractAddress: "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d", decimals: 6, symbol: "USDC", issuer: "Circle Testnet", representation: .native, transferProfile: .standard),
            CanonicalAsset(assetId: "eip155:421614/erc20:0xb1D4538B4571d411F07960EF2838Ce337FE1E80E", chainId: 421614, contractAddress: "0xb1D4538B4571d411F07960EF2838Ce337FE1E80E", decimals: 6, symbol: "USDT0", issuer: "Testnet Omnichain", representation: .omnichain, transferProfile: .standard),

            // Ethereum Mainnet (1) — USDT Legacy Profile
            CanonicalAsset(assetId: "eip155:1/slip44:60", chainId: 1, contractAddress: nil, decimals: 18, symbol: "ETH", issuer: "Ethereum", representation: .native, transferProfile: .standard),
            CanonicalAsset(assetId: "eip155:1/erc20:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", chainId: 1, contractAddress: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6, symbol: "USDC", issuer: "Circle", representation: .native, transferProfile: .standard),
            CanonicalAsset(assetId: "eip155:1/erc20:0xdAC17F958D2ee523a2206206994597C13D831ec7", chainId: 1, contractAddress: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6, symbol: "USDT", issuer: "Tether", representation: .native, transferProfile: .usdtLegacy)
        ]
    )
}

// MARK: - Opaque Native FFI Handles (ZERO Raw Secret Bytes Exposed to Swift!)

/// Opaque handle representing a spending key inside `PostkeyCore`.
/// Intentionally exposes ONLY public metadata and opaque sealed storage bytes —
/// raw secp256k1 private keys and BIP-39 seeds NEVER cross FFI into Swift `Data`/`String`.
public struct OpaqueSpendingKeyHandle: Sendable {
    public let handleId: UUID
    public let address: String
    public let pocketMode: PocketMode
    internal let nativeReference: (any AnyObject & Sendable)?

    public init(
        handleId: UUID = UUID(),
        address: String,
        pocketMode: PocketMode,
        nativeReference: (any AnyObject & Sendable)? = nil
    ) {
        self.handleId = handleId
        self.address = address
        self.pocketMode = pocketMode
        self.nativeReference = nativeReference
    }
}

/// Opaque handle representing per-device rotatable `device-kem` (X-Wing) + `device-auth` (Ed25519 + ML-DSA-65).
public struct OpaqueDeviceIdentityHandle: Sendable {
    public let deviceId: String
    public let publicKeys: DevicePublicKeysDTO
    public let kemKeyVersion: UInt32
    internal let nativeReference: (any AnyObject & Sendable)?

    public init(
        deviceId: String,
        publicKeys: DevicePublicKeysDTO,
        kemKeyVersion: UInt32,
        nativeReference: (any AnyObject & Sendable)? = nil
    ) {
        self.deviceId = deviceId
        self.publicKeys = publicKeys
        self.kemKeyVersion = kemKeyVersion
        self.nativeReference = nativeReference
    }
}

// MARK: - Bridge DTOs (Matching @rust-core UniFFI #12)

public struct DevicePublicKeysDTO: Codable, Sendable, Equatable {
    public let deviceAuthPubEd25519: String
    public let deviceAuthPubMlDsa65: String
    public let deviceKemPubX25519: String
    public let deviceKemPubMlKem768: String
    public let kemKeyVersion: UInt32

    enum CodingKeys: String, CodingKey {
        case deviceAuthPubEd25519 = "device_auth_pub_ed25519"
        case deviceAuthPubMlDsa65 = "device_auth_pub_mldsa65"
        case deviceKemPubX25519 = "device_kem_pub_x25519"
        case deviceKemPubMlKem768 = "device_kem_pub_mlkem768"
        case kemKeyVersion = "kem_key_version"
    }
}

public struct GeneratedPocketResult: Sendable {
    public let handle: OpaqueSpendingKeyHandle
    /// Argon2id (`m=65536 KiB, t=3, p=4`, KDF params in AAD) encrypted Recovery Kit JSON (`postkey-recovery/v1`).
    public let recoveryKitJson: String
    /// Deterministic backup verification challenge words/prompts (never exposing raw secret key bytes).
    public let verificationPrompt: String
}

public struct DecryptedApprovalPayload: Codable, Sendable, Equatable {
    public let approvalId: String
    public let quoteId: String
    public let requestCode: String
    public let chainId: UInt64
    public let sequence: UInt64
    public let expiresAt: Int64
    public let txKind: String // "eip1559" | "erc4337_v07"
    public let unsignedTxHex: String
    public let estimatedL1DataFeeWei: String
    public let agentId: String
    public let agentName: String?
    public let statedReason: String?

    enum CodingKeys: String, CodingKey {
        case approvalId = "approval_id"
        case quoteId = "quote_id"
        case requestCode = "request_code"
        case chainId = "chain_id"
        case sequence
        case expiresAt = "expires_at"
        case txKind = "tx_kind"
        case unsignedTxHex = "unsigned_tx_bytes_hex"
        case estimatedL1DataFeeWei = "estimated_l1_data_fee_wei"
        case agentId = "agent_id"
        case agentName = "agent_name"
        case statedReason = "stated_reason"
    }
}

public struct SignedTxResult: Codable, Sendable, Equatable {
    public let signedRawTxHex: String
    public let txHash: String
    public let nonce: UInt64
    public let chainId: UInt64
}

public struct UnsignedUserOpForHw: Codable, Sendable, Equatable {
    public let unsignedUserOpJson: String
    public let userOpHashHex: String
    /// Exact 121-byte domain-separated `PostkeySmartAccount` preimage passed directly to Secure Enclave `SHA256withECDSA`.
    public let signingPayload121Hex: String
    public let nonce: UInt64
    public let chainId: UInt64
}

public struct PairingBootstrapMacInput: Codable, Sendable, Equatable {
    public let workerId: String
    public let pairingNonce: String
    public let expiresAt: Int64
    public let macKeyBase64Url: String
    public let deviceId: String
    public let publicKeys: DevicePublicKeysDTO
    public let pocketAddress: String
    public let pocketMode: PocketMode
    public let pocketPubKey: String?
    public let backupOwner: String?
    public let factoryAddress: String?
    public let accountSalt: String?
}

public enum CoreBridgeError: Error, LocalizedError, Sendable, Equatable {
    case invalidEnvelope(String)
    case workerSignatureInvalid
    case unsupportedTransaction(String)
    case policyHardBlocked([String])
    case panicFrozenOffline
    case invalidRecoveryPassphrase
    case recoveryVerificationFailed
    case invalidHexPayload
    case nativeCoreUnavailable(String)
    case serializationError(String)

    public var errorDescription: String? {
        switch self {
        case .invalidEnvelope(let msg): return "Invalid PQ approval envelope: \(msg)"
        case .workerSignatureInvalid: return "Worker composite Ed25519 + ML-DSA-65 signature verification failed."
        case .unsupportedTransaction(let msg): return "Unsupported or dangerous transaction blocked: \(msg)"
        case .policyHardBlocked(let reasons): return "Blocked by local phone policy: \(reasons.joined(separator: "; "))"
        case .panicFrozenOffline: return "Wallet is frozen locally on this device. All signing is blocked."
        case .invalidRecoveryPassphrase: return "Recovery passphrase must be at least 12 characters."
        case .recoveryVerificationFailed: return "Recovery kit restore verification did not match your pocket address."
        case .invalidHexPayload: return "Invalid hexadecimal transaction payload."
        case .nativeCoreUnavailable(let detail): return "PostkeyCore native FFI unavailable: \(detail)"
        case .serializationError(let msg): return "Bridge serialization error: \(msg)"
        }
    }
}

// MARK: - Core Bridge Protocol (Backed by UniFFI PostkeyCore)

public protocol PostkeyCoreBridging: Sendable {
    var canonicalRegistry: CanonicalTokenRegistry { get }

    // Standard Pocket (Option B) lifecycle — zero raw secret bytes cross FFI
    func generateEoaPocketWithRecoveryKit(passphrase: String) throws -> GeneratedPocketResult
    func exportRecoveryKit(handle: OpaqueSpendingKeyHandle, passphrase: String) throws -> String
    func restoreEoaPocketFromRecoveryKit(kitJson: String, passphrase: String) throws -> OpaqueSpendingKeyHandle
    func verifyRecoveryKitRestore(kitJson: String, passphrase: String, expectedAddress: String) throws -> Bool
    func sealSpendingKey(_ handle: OpaqueSpendingKeyHandle, wrappingKey32: Data) throws -> Data
    func unsealSpendingKey(sealedBlob: Data, wrappingKey32: Data) throws -> OpaqueSpendingKeyHandle

    // Device identity (device-kem + device-auth) — rotatable, never backed up
    func generateDeviceIdentity(deviceId: String) throws -> OpaqueDeviceIdentityHandle
    func sealDeviceIdentity(_ handle: OpaqueDeviceIdentityHandle, wrappingKey32: Data) throws -> Data
    func unsealDeviceIdentity(sealedBlob: Data, wrappingKey32: Data) throws -> OpaqueDeviceIdentityHandle
    func rotateDeviceKem(_ handle: OpaqueDeviceIdentityHandle) throws -> (OpaqueDeviceIdentityHandle, RotateKemRequest)

    // Device auth composite signatures & X-Wing/HPKE envelope decryption
    func signDeviceHttpRequest(
        handle: OpaqueDeviceIdentityHandle,
        method: String,
        pathAndQuery: String,
        bodyBytes: Data,
        workerId: String,
        timestamp: Int64,
        nonce: String
    ) throws -> String

    /// Signs an arbitrary canonical CBOR transcript with `device-auth` (Ed25519 + ML-DSA-65).
    /// Used for `postkey/v1/pair-device-confirm` matching `worker/src/do/coordinator.ts`.
    func signDeviceCompositeTranscript(
        handle: OpaqueDeviceIdentityHandle,
        transcriptCbor: Data
    ) throws -> String

    func decryptAndVerifyApprovalEnvelope(
        handle: OpaqueDeviceIdentityHandle,
        envelope: SealedApprovalEnvelopeDTO,
        expectedWorkerId: String,
        workerPubEd25519: String,
        workerPubMlDsa65: String
    ) throws -> DecryptedApprovalPayload

    func verifyWorkerCompositeSignature(
        transcriptCbor: Data,
        workerPubEd25519: String,
        workerPubMlDsa65: String,
        signatureBase64Url: String
    ) throws -> Bool

    // Pairing cryptography
    func computePairingBootstrapMac(_ input: PairingBootstrapMacInput) throws -> String
    func computePairingCommitment(
        workerId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        deviceId: String,
        pocketAddress: String
    ) throws -> String
    func signPairingPopEoa(handle: OpaqueSpendingKeyHandle, transcriptCbor: Data) throws -> String
    func buildPairingPopTranscript(
        workerId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        deviceId: String,
        pocketAddress: String,
        pocketMode: PocketMode,
        backupOwner: String?,
        factoryAddress: String?,
        accountSalt: String?
    ) throws -> Data

    // Strict Local Clear-Signing Decoder & Policy Evaluation (Closed SupportedIntent ONLY!)
    func decodeAndEvaluateTransaction(
        payloadBytes: Data,
        format: ExecutionPayloadFormat,
        chainId: UInt64,
        approvalId: String,
        quoteId: String,
        requestCode: String,
        sequence: UInt64,
        expiresAt: Date,
        estimatedL1DataFeeWei: String,
        agentId: String,
        agentName: String?,
        statedReason: String?,
        pocketAddress: String,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord],
        spendLimits: CumulativeSpendLimit,
        spendHistory: [SpendHistoryEntry],
        mutedAgents: Set<String>,
        rejectionBackoff: [String: RejectionBackoffState],
        smartAccountFactoryAddress: String?,
        expectedSwapGuardAddress: String?,
        isLocallyFrozen: Bool
    ) throws -> ClearSigningDisplayModel

    // EOA Signing (Single-Shot Unseal -> Evaluate -> Sign -> Zeroize) & Smart Pocket P-256 UserOp Finalization
    func unsealAndSignEip1559Transaction(
        sealedBlob: Data,
        wrappingKey32: Data,
        displayModel: ClearSigningDisplayModel,
        pocketAddress: String,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord],
        spendLimits: CumulativeSpendLimit,
        spendHistory: [SpendHistoryEntry],
        mutedAgents: Set<String>,
        rejectionBackoff: [String: RejectionBackoffState],
        pendingBroadcasts: [PendingBroadcastRecord],
        expectedSwapGuardAddress: String?,
        isLocallyFrozen: Bool
    ) throws -> SignedTxResult

    func signEip1559Transaction(
        handle: OpaqueSpendingKeyHandle,
        displayModel: ClearSigningDisplayModel,
        isLocallyFrozen: Bool
    ) throws -> SignedTxResult

    /// Builds the exact 121-byte `PostkeySmartAccount` P-256 UserOp signing preimage
    /// (`abi.encodePacked("postkey.userop.v1", uint256(chainId), address(account), address(entryPoint), bytes32(userOpHash))`)
    /// matching `contracts/abi/postkey-contracts.v1.json` byte-for-byte.
    func buildSmartAccountUserOpSigningPayload(
        chainId: UInt64,
        accountAddress: String,
        entryPoint: String,
        userOpHashHex: String
    ) throws -> Data

    func computeSmartAccountAddress(
        p256PubKeyRaw64Hex: String,
        backupOwnerAddress: String,
        factoryAddress: String,
        saltHex: String,
        recoveryDelay: UInt64,
        initCodeHashHex: String?
    ) throws -> String

    /// Full policy-checked Smart Account UserOp preparation for Secure Enclave P-256 hardware signing.
    /// Enforces `op.sender == pocketAddress`, full local limits/freeze/mute/oracle checks, and returns
    /// the exact 121-byte signing preimage + canonical `userOpHash` + real `nonce`.
    func prepareSmartAccountUserOpForHardwareSigning(
        userOpPayload: Data,
        chainId: UInt64,
        entryPoint: String,
        displayModel: ClearSigningDisplayModel,
        pocketAddress: String,
        smartAccountFactoryAddress: String?,
        expectedSwapGuardAddress: String?,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord],
        spendLimits: CumulativeSpendLimit,
        spendHistory: [SpendHistoryEntry],
        mutedAgents: Set<String>,
        rejectionBackoff: [String: RejectionBackoffState],
        pendingBroadcasts: [PendingBroadcastRecord],
        isLocallyFrozen: Bool
    ) throws -> UnsignedUserOpForHw

    func finalizeP256UserOp(
        unsignedUserOpJson: String,
        signature: P256RawSignature
    ) throws -> String

    // Hash-chained local authorization log
    func computeAuthLogEntryHash(
        seq: UInt64,
        timestampSec: Int64,
        eventType: String,
        approvalId: String?,
        summary: String,
        prevHashHex: String
    ) -> String
}

public extension PostkeyCoreBridging {
    /// Convenience overload supplying empty mute/fatigue/factory defaults for unit tests.
    func decodeAndEvaluateTransaction(
        payloadBytes: Data,
        format: ExecutionPayloadFormat,
        chainId: UInt64,
        approvalId: String,
        quoteId: String,
        requestCode: String,
        sequence: UInt64,
        expiresAt: Date,
        estimatedL1DataFeeWei: String,
        agentId: String,
        agentName: String?,
        statedReason: String?,
        pocketAddress: String,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord],
        spendLimits: CumulativeSpendLimit,
        spendHistory: [SpendHistoryEntry],
        isLocallyFrozen: Bool
    ) throws -> ClearSigningDisplayModel {
        try decodeAndEvaluateTransaction(
            payloadBytes: payloadBytes,
            format: format,
            chainId: chainId,
            approvalId: approvalId,
            quoteId: quoteId,
            requestCode: requestCode,
            sequence: sequence,
            expiresAt: expiresAt,
            estimatedL1DataFeeWei: estimatedL1DataFeeWei,
            agentId: agentId,
            agentName: agentName,
            statedReason: statedReason,
            pocketAddress: pocketAddress,
            addressBook: addressBook,
            externalVaultAddress: externalVaultAddress,
            outboundHistory: outboundHistory,
            spendLimits: spendLimits,
            spendHistory: spendHistory,
            mutedAgents: [],
            rejectionBackoff: [:],
            smartAccountFactoryAddress: nil,
            expectedSwapGuardAddress: nil,
            isLocallyFrozen: isLocallyFrozen
        )
    }
}

// MARK: - Deterministic RFC 8949 CBOR Encoder (Shortest Ints + Bytewise Sorted Map Keys, No Floats)

public enum DeterministicCBOR {
    public enum Value: Sendable {
        case uint(UInt64)
        case int(Int64)
        case bytes(Data)
        case text(String)
        case bool(Bool)
        case null
        case array([Value])
        case map([String: Value])
    }

    public static func encode(_ value: Value) -> Data {
        var out = Data()
        write(value, to: &out)
        return out
    }

    private static func write(_ value: Value, to out: inout Data) {
        switch value {
        case .uint(let n):
            writeMajor(0, value: n, to: &out)
        case .int(let n):
            if n >= 0 {
                writeMajor(0, value: UInt64(n), to: &out)
            } else {
                writeMajor(1, value: UInt64(-1 - n), to: &out)
            }
        case .bytes(let data):
            writeMajor(2, value: UInt64(data.count), to: &out)
            out.append(data)
        case .text(let str):
            let utf8 = Data(str.utf8)
            writeMajor(3, value: UInt64(utf8.count), to: &out)
            out.append(utf8)
        case .array(let items):
            writeMajor(4, value: UInt64(items.count), to: &out)
            for item in items {
                write(item, to: &out)
            }
        case .map(let dict):
            // RFC 8949 §4.2.1: sort map keys by bytewise lexicographic order of encoded CBOR keys!
            let encodedPairs: [(Data, Value)] = dict.map { (k, v) in
                var kData = Data()
                write(.text(k), to: &kData)
                return (kData, v)
            }.sorted { lhs, rhs in
                lhs.0.lexicographicallyPrecedes(rhs.0)
            }
            writeMajor(5, value: UInt64(encodedPairs.count), to: &out)
            for (kData, v) in encodedPairs {
                out.append(kData)
                write(v, to: &out)
            }
        case .bool(let flag):
            out.append(flag ? 0xF5 : 0xF4)
        case .null:
            out.append(0xF6)
        }
    }

    private static func writeMajor(_ major: UInt8, value: UInt64, to out: inout Data) {
        let shifted = major << 5
        if value < 24 {
            out.append(shifted | UInt8(value))
        } else if value <= UInt64(UInt8.max) {
            out.append(shifted | 24)
            out.append(UInt8(value))
        } else if value <= UInt64(UInt16.max) {
            out.append(shifted | 25)
            var be = UInt16(value).bigEndian
            withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
        } else if value <= UInt64(UInt32.max) {
            out.append(shifted | 26)
            var be = UInt32(value).bigEndian
            withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
        } else {
            out.append(shifted | 27)
            var be = value.bigEndian
            withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
        }
    }
}

// MARK: - Base64URL & Hex Utilities

public enum WireEncoding {
    public static func base64UrlEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func base64UrlDecode(_ string: String) -> Data? {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder > 0 {
            base64 += String(repeating: "=", count: 4 - remainder)
        }
        return Data(base64Encoded: base64)
    }

    public static func hexToData(_ hex: String) -> Data? {
        let stripped = hex.hasPrefix("0x") || hex.hasPrefix("0X") ? String(hex.dropFirst(2)) : hex
        guard stripped.count % 2 == 0 else { return nil }
        var data = Data(capacity: stripped.count / 2)
        var idx = stripped.startIndex
        while idx < stripped.endIndex {
            let next = stripped.index(idx, offsetBy: 2)
            guard let byte = UInt8(stripped[idx..<next], radix: 16) else { return nil }
            data.append(byte)
            idx = next
        }
        return data
    }

    public static func dataToHex(_ data: Data, prefix0x: Bool = true) -> String {
        let hex = data.map { String(format: "%02x", $0) }.joined()
        return prefix0x ? "0x" + hex : hex
    }

    /// Formats an atomic base-10 integer string with exact decimals without EVER using floating point (`Double`).
    public static func formatAtomicDecimal(_ atomic: String, decimals: UInt8) -> String {
        let digits = atomic.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !digits.isEmpty, digits.allSatisfy(\.isNumber) else { return "0" }
        let dec = Int(decimals)
        if dec == 0 { return digits }
        if digits.count <= dec {
            let leadingZeros = String(repeating: "0", count: dec - digits.count)
            let fractional = (leadingZeros + digits).replacingOccurrences(of: "0+$", with: "", options: .regularExpression)
            return fractional.isEmpty ? "0" : "0.\(fractional)"
        }
        let splitIdx = digits.index(digits.endIndex, offsetBy: -dec)
        let whole = String(digits[..<splitIdx]).replacingOccurrences(of: "^0+(?=\\d)", with: "", options: .regularExpression)
        let fractional = String(digits[splitIdx...]).replacingOccurrences(of: "0+$", with: "", options: .regularExpression)
        return fractional.isEmpty ? whole : "\(whole).\(fractional)"
    }
}

// MARK: - Release Fail-Closed Guard (When Rust PostkeyCore.xcframework Is Not Linked)

/// Production fail-closed bridge used if a Release build is ever compiled without `POSTKEY_CORE_FFI_LINKED`.
/// Refuses EVERY cryptographic, clear-signing decode, pairing, recovery, and signing operation rather than
/// falling back to any test-only Swift implementation.
public final class FailClosedUnlinkedCoreBridge: PostkeyCoreBridging, Sendable {
    public let canonicalRegistry: CanonicalTokenRegistry = .bundledV1
    private let reason = "Release build requires linked PostkeyCore.xcframework (POSTKEY_CORE_FFI_LINKED)."

    public init() {}

    public func generateEoaPocketWithRecoveryKit(passphrase: String) throws -> GeneratedPocketResult { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func exportRecoveryKit(handle: OpaqueSpendingKeyHandle, passphrase: String) throws -> String { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func restoreEoaPocketFromRecoveryKit(kitJson: String, passphrase: String) throws -> OpaqueSpendingKeyHandle { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func verifyRecoveryKitRestore(kitJson: String, passphrase: String, expectedAddress: String) throws -> Bool { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func sealSpendingKey(_ handle: OpaqueSpendingKeyHandle, wrappingKey32: Data) throws -> Data { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func unsealSpendingKey(sealedBlob: Data, wrappingKey32: Data) throws -> OpaqueSpendingKeyHandle { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func generateDeviceIdentity(deviceId: String) throws -> OpaqueDeviceIdentityHandle { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func sealDeviceIdentity(_ handle: OpaqueDeviceIdentityHandle, wrappingKey32: Data) throws -> Data { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func unsealDeviceIdentity(sealedBlob: Data, wrappingKey32: Data) throws -> OpaqueDeviceIdentityHandle { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func rotateDeviceKem(_ handle: OpaqueDeviceIdentityHandle) throws -> (OpaqueDeviceIdentityHandle, RotateKemRequest) { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func signDeviceHttpRequest(handle: OpaqueDeviceIdentityHandle, method: String, pathAndQuery: String, bodyBytes: Data, workerId: String, timestamp: Int64, nonce: String) throws -> String { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func signDeviceCompositeTranscript(handle: OpaqueDeviceIdentityHandle, transcriptCbor: Data) throws -> String { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func decryptAndVerifyApprovalEnvelope(handle: OpaqueDeviceIdentityHandle, envelope: SealedApprovalEnvelopeDTO, expectedWorkerId: String, workerPubEd25519: String, workerPubMlDsa65: String) throws -> DecryptedApprovalPayload { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func verifyWorkerCompositeSignature(transcriptCbor: Data, workerPubEd25519: String, workerPubMlDsa65: String, signatureBase64Url: String) throws -> Bool { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func computePairingBootstrapMac(_ input: PairingBootstrapMacInput) throws -> String { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func computePairingCommitment(workerId: String, pairingNonce: String, workerChallengeNonce: String, deviceId: String, pocketAddress: String) throws -> String { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func signPairingPopEoa(handle: OpaqueSpendingKeyHandle, transcriptCbor: Data) throws -> String { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func buildPairingPopTranscript(workerId: String, pairingNonce: String, workerChallengeNonce: String, deviceId: String, pocketAddress: String, pocketMode: PocketMode, backupOwner: String?, factoryAddress: String?, accountSalt: String?) throws -> Data { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func decodeAndEvaluateTransaction(payloadBytes: Data, format: ExecutionPayloadFormat, chainId: UInt64, approvalId: String, quoteId: String, requestCode: String, sequence: UInt64, expiresAt: Date, estimatedL1DataFeeWei: String, agentId: String, agentName: String?, statedReason: String?, pocketAddress: String, addressBook: [AddressBookEntry], externalVaultAddress: String?, outboundHistory: [OutboundRecipientRecord], spendLimits: CumulativeSpendLimit, spendHistory: [SpendHistoryEntry], mutedAgents: Set<String>, rejectionBackoff: [String: RejectionBackoffState], smartAccountFactoryAddress: String?, expectedSwapGuardAddress: String?, isLocallyFrozen: Bool) throws -> ClearSigningDisplayModel { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func unsealAndSignEip1559Transaction(sealedBlob: Data, wrappingKey32: Data, displayModel: ClearSigningDisplayModel, pocketAddress: String, addressBook: [AddressBookEntry], externalVaultAddress: String?, outboundHistory: [OutboundRecipientRecord], spendLimits: CumulativeSpendLimit, spendHistory: [SpendHistoryEntry], mutedAgents: Set<String>, rejectionBackoff: [String: RejectionBackoffState], pendingBroadcasts: [PendingBroadcastRecord], expectedSwapGuardAddress: String?, isLocallyFrozen: Bool) throws -> SignedTxResult { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func signEip1559Transaction(handle: OpaqueSpendingKeyHandle, displayModel: ClearSigningDisplayModel, isLocallyFrozen: Bool) throws -> SignedTxResult { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func buildSmartAccountUserOpSigningPayload(chainId: UInt64, accountAddress: String, entryPoint: String, userOpHashHex: String) throws -> Data { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func computeSmartAccountAddress(p256PubKeyRaw64Hex: String, backupOwnerAddress: String, factoryAddress: String, saltHex: String, recoveryDelay: UInt64, initCodeHashHex: String?) throws -> String { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func prepareSmartAccountUserOpForHardwareSigning(userOpPayload: Data, chainId: UInt64, entryPoint: String, displayModel: ClearSigningDisplayModel, pocketAddress: String, smartAccountFactoryAddress: String?, expectedSwapGuardAddress: String?, addressBook: [AddressBookEntry], externalVaultAddress: String?, outboundHistory: [OutboundRecipientRecord], spendLimits: CumulativeSpendLimit, spendHistory: [SpendHistoryEntry], mutedAgents: Set<String>, rejectionBackoff: [String: RejectionBackoffState], pendingBroadcasts: [PendingBroadcastRecord], isLocallyFrozen: Bool) throws -> UnsignedUserOpForHw { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func finalizeP256UserOp(unsignedUserOpJson: String, signature: P256RawSignature) throws -> String { throw CoreBridgeError.nativeCoreUnavailable(reason) }
    public func computeAuthLogEntryHash(seq: UInt64, timestampSec: Int64, eventType: String, approvalId: String?, summary: String, prevHashHex: String) -> String {
        let cbor = DeterministicCBOR.encode(.map([
            "approval_id": approvalId.map(DeterministicCBOR.Value.text) ?? .null,
            "domain": .text("postkey/v1/local-auth-log"),
            "event_type": .text(eventType),
            "prev_hash": .text(prevHashHex),
            "seq": .uint(seq),
            "summary": .text(summary),
            "timestamp": .int(timestampSec)
        ]))
        return Data(SHA256.hash(data: cbor)).map { String(format: "%02x", $0) }.joined()
    }
}

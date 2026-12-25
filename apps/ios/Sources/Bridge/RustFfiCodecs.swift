import Foundation

// MARK: - Exact Rust Serde JSON Codecs (`crates/postkey-types`, `crates/postkey-policy`, `crates/postkey-evm`)

/// Exact JSON codecs matching Rust `serde` structs byte-for-byte so `UniFFIPostkeyCoreBridge`
/// and unit tests share a single verified serialization layer.
public enum RustFfiCodecs {

    /// Converts a decimal USD string (e.g. `"500.00"` or `"12.345678"`) into an exact base-10
    /// `UsdMicros` JSON string (e.g. `"500000000"`), NEVER encoding as a JSON number!
    /// Matches `crates/postkey-types/src/amount.rs::UsdMicros` (strict string deserializer).
    public static func decimalUsdToMicrosString(_ decimalUsd: String) -> String? {
        let trimmed = decimalUsd.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("-") else { return nil }
        let parts = trimmed.split(separator: ".", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count <= 2 else { return nil }
        let wholePart = String(parts[0])
        let fracPart = parts.count == 2 ? String(parts[1]) : ""
        guard !wholePart.isEmpty, wholePart.allSatisfy(\.isNumber), fracPart.allSatisfy(\.isNumber) else {
            return nil
        }
        let paddedFrac: String
        if fracPart.count >= 6 {
            paddedFrac = String(fracPart.prefix(6))
        } else {
            paddedFrac = fracPart + String(repeating: "0", count: 6 - fracPart.count)
        }
        let combined = (wholePart + paddedFrac).drop { $0 == "0" }
        return combined.isEmpty ? "0" : String(combined)
    }

    // MARK: - `postkey_types::PairingBootstrapPayload` (`#[serde(deny_unknown_fields)]`)

    public struct RustPairingBootstrapPayload: Encodable, Sendable {
        public let account_salt: String?
        public let backup_owner: String?
        public let device_auth_pub_ed25519: [UInt8]
        public let device_auth_pub_mldsa65: [UInt8]
        public let device_id: String
        public let device_kem_pub_mlkem768: [UInt8]
        public let device_kem_pub_x25519: [UInt8]
        public let domain: String
        public let expires_at: UInt64
        public let factory_address: String?
        public let pairing_nonce: String
        public let pocket_address: String
        public let pocket_mode: String
        public let pocket_pub_key: [UInt8]
        public let recovery_delay: UInt64?
        public let worker_id: String

        public init(from input: PairingBootstrapMacInput, recoveryDelay: UInt64? = nil) throws {
            guard let edPub = WireEncoding.base64UrlDecode(input.publicKeys.deviceAuthPubEd25519),
                  let dsaPub = WireEncoding.base64UrlDecode(input.publicKeys.deviceAuthPubMlDsa65),
                  let xPub = WireEncoding.base64UrlDecode(input.publicKeys.deviceKemPubX25519),
                  let kemPub = WireEncoding.base64UrlDecode(input.publicKeys.deviceKemPubMlKem768) else {
                throw CoreBridgeError.serializationError("Invalid base64url device public keys")
            }
            let pocketPubBytes: Data = input.pocketPubKey.flatMap {
                WireEncoding.base64UrlDecode($0) ?? WireEncoding.hexToData($0)
            } ?? Data()
            self.account_salt = input.accountSalt?.lowercased()
            self.backup_owner = input.backupOwner?.lowercased()
            self.device_auth_pub_ed25519 = [UInt8](edPub)
            self.device_auth_pub_mldsa65 = [UInt8](dsaPub)
            self.device_id = input.deviceId
            self.device_kem_pub_mlkem768 = [UInt8](kemPub)
            self.device_kem_pub_x25519 = [UInt8](xPub)
            self.domain = "postkey/v1/pair-bootstrap"
            self.expires_at = UInt64(max(0, input.expiresAt))
            self.factory_address = input.factoryAddress?.lowercased()
            self.pairing_nonce = input.pairingNonce
            self.pocket_address = input.pocketAddress.lowercased()
            self.pocket_mode = input.pocketMode.rawValue
            self.pocket_pub_key = [UInt8](pocketPubBytes)
            self.recovery_delay = recoveryDelay
            self.worker_id = input.workerId
        }
    }

    // MARK: - `postkey_types::PairingPopTranscript` (`#[serde(deny_unknown_fields)]`)

    public struct RustPairingPopTranscript: Encodable, Sendable {
        public let account_salt: String?
        public let backup_owner: String?
        public let device_id: String
        public let domain: String
        public let factory_address: String?
        public let pairing_nonce: String
        public let pocket_address: String
        public let pocket_mode: String
        public let recovery_delay: UInt64?
        public let worker_challenge_nonce: String
        public let worker_id: String

        public init(
            workerId: String,
            pairingNonce: String,
            workerChallengeNonce: String,
            deviceId: String,
            pocketAddress: String,
            pocketMode: PocketMode,
            backupOwner: String?,
            factoryAddress: String?,
            accountSalt: String?,
            recoveryDelay: UInt64? = nil
        ) {
            self.account_salt = pocketMode == .smartAccountP256 ? accountSalt?.lowercased() : nil
            self.backup_owner = pocketMode == .smartAccountP256 ? backupOwner?.lowercased() : nil
            self.device_id = deviceId
            self.domain = "postkey/v1/pair-pop"
            self.factory_address = pocketMode == .smartAccountP256 ? factoryAddress?.lowercased() : nil
            self.pairing_nonce = pairingNonce
            self.pocket_address = pocketAddress.lowercased()
            self.pocket_mode = pocketMode.rawValue
            self.recovery_delay = pocketMode == .smartAccountP256 ? recoveryDelay : nil
            self.worker_challenge_nonce = workerChallengeNonce
            self.worker_id = workerId
        }
    }

    // MARK: - `postkey_policy::PolicyState` & `EvaluationContext`

    public struct RustAddressBookEntry: Encodable, Sendable {
        public let address: String
        public let label: String
        public let ens_name: String?
        public let added_at: UInt64
    }

    public struct RustOutboundHistoryEntry: Encodable, Sendable {
        public let chain_id: UInt64
        public let recipient: String
        public let last_sent_at: UInt64
        public let tx_count: UInt64
    }

    public struct RustSpendRecord: Encodable, Sendable {
        public let chain_id: UInt64
        public let asset_id: String
        public let amount_atomic: String
        /// Base-10 micro-USD string matching `postkey_types::UsdMicros`!
        public let usd_micros: String?
        public let timestamp: UInt64
    }

    public struct RustLimitConfig: Encodable, Sendable {
        public let rolling_window_secs: UInt64
        public let rolling_native_limits: [String: String]
        /// Base-10 micro-USD string matching `postkey_types::UsdMicros`!
        public let rolling_usd_limit: String
        /// Base-10 micro-USD string matching `postkey_types::UsdMicros`!
        public let single_tx_usd_limit: String
        /// Base-10 micro-USD string matching `postkey_types::UsdMicros`!
        public let max_fee_usd_limit: String
        public let per_chain_max_fee_wei: [String: String]
        public let block_unpriced_tokens: Bool
    }

    public struct RustPendingBroadcastTx: Encodable, Sendable {
        public let chain_id: UInt64
        public let tx_hash: String
        public let nonce: UInt64
        public let broadcast_at: UInt64
    }

    public struct RustFreezeState: Encodable, Sendable {
        public let frozen: Bool
        public let reason: String?
        public let frozen_at: UInt64?
        public let pending_broadcast_txs: [RustPendingBroadcastTx]
    }

    public struct RustAgentFatigueState: Encodable, Sendable {
        public let consecutive_rejections: UInt32
        public let cooldown_until_unix: UInt64
        public let auto_suspended: Bool
    }

    public struct RustPolicyState: Encodable, Sendable {
        public let pocket_address: String
        public let external_vault_address: String?
        public let address_book: [RustAddressBookEntry]
        public let outbound_history: [RustOutboundHistoryEntry]
        public let limits: RustLimitConfig
        public let spend_history: [RustSpendRecord]
        public let freeze: RustFreezeState
        public let muted_agents: [String]
        public let agent_fatigue: [String: RustAgentFatigueState]
        public let max_oracle_deviation_bps: UInt32
    }

    public struct RustEoaSwapContext: Encodable, Sendable {
        public let pocket_address: String
        public let asset_in: String
        public let amount_in_atomic: String
        public let now_unix: UInt64
        public let expected_swap_guard: String?
    }

    public struct RustSmartAccountSwapContext: Encodable, Sendable {
        public let now_unix: UInt64
        public let expected_swap_guard: String?
        public let pinned_factory: String?
        public let expected_init_code_hash_hex: String?
    }

    public struct RustEvaluationContext: Encodable, Sendable {
        public let now_unix: UInt64
        public let agent_id: String
        public let agent_name: String
        public let stated_reason: String?
        public let request_code: String
        public let estimated_l1_data_fee_wei: String
        /// Base-10 micro-USD string matching `postkey_types::UsdMicros`!
        public let spend_usd_micros: String?
        /// Base-10 micro-USD string matching `postkey_types::UsdMicros`!
        public let max_fee_usd_micros: String?
        public let oracle_expected_out_atomic: String?
        public let recipient_ens: String?
        public let simulation_balance_diff: String?
        public let simulation_block_ref: String?
        public let counterparty_is_contract: Bool?
        public let counterparty_verified: Bool?
        public let counterparty_age_days: UInt64?
        public let eoa_swap_context: RustEoaSwapContext?
        public let smart_account_swap_context: RustSmartAccountSwapContext?
    }

    public static func encodePolicyStateJson(
        pocketAddress: String,
        addressBook: [AddressBookEntry],
        externalVaultAddress: String?,
        outboundHistory: [OutboundRecipientRecord],
        spendLimits: CumulativeSpendLimit,
        spendHistory: [SpendHistoryEntry],
        mutedAgents: Set<String>,
        rejectionBackoff: [String: RejectionBackoffState],
        pendingBroadcasts: [PendingBroadcastRecord],
        isLocallyFrozen: Bool,
        freezeReason: String? = nil
    ) throws -> String {
        let rollingUsdMicros = decimalUsdToMicrosString(spendLimits.rolling24hUsdCap) ?? "500000000"
        let maxFeeUsdMicros = decimalUsdToMicrosString(spendLimits.maxFeePerTxUsd) ?? "15000000"
        var perChainMaxFee: [String: String] = [:]
        for chain in SupportedChain.allSupported {
            perChainMaxFee[String(chain.chainId)] = spendLimits.maxFeePerTxWei
        }

        let fatigueMap: [String: RustAgentFatigueState] = rejectionBackoff.mapValues { state in
            RustAgentFatigueState(
                consecutive_rejections: UInt32(max(0, state.consecutiveRejections)),
                cooldown_until_unix: UInt64(max(0, state.cooldownUntil?.timeIntervalSince1970 ?? 0)),
                auto_suspended: state.autoSuspended
            )
        }

        let pendingTxs = pendingBroadcasts.map { rec in
            RustPendingBroadcastTx(
                chain_id: rec.chainId,
                tx_hash: rec.txHash ?? "unknown",
                nonce: rec.nonce,
                broadcast_at: UInt64(max(0, rec.broadcastAt.timeIntervalSince1970))
            )
        }

        let state = RustPolicyState(
            pocket_address: pocketAddress,
            external_vault_address: externalVaultAddress,
            address_book: addressBook.map {
                RustAddressBookEntry(
                    address: $0.address,
                    label: $0.label,
                    ens_name: nil,
                    added_at: UInt64(max(0, $0.addedAt.timeIntervalSince1970))
                )
            },
            outbound_history: outboundHistory.map {
                RustOutboundHistoryEntry(
                    chain_id: $0.chainId,
                    recipient: $0.address,
                    last_sent_at: UInt64(max(0, $0.lastSentAt.timeIntervalSince1970)),
                    tx_count: 1
                )
            },
            limits: RustLimitConfig(
                rolling_window_secs: 86_400,
                rolling_native_limits: spendLimits.rolling24hAssetCapsAtomic,
                rolling_usd_limit: rollingUsdMicros,
                single_tx_usd_limit: rollingUsdMicros,
                max_fee_usd_limit: maxFeeUsdMicros,
                per_chain_max_fee_wei: perChainMaxFee,
                block_unpriced_tokens: false
            ),
            spend_history: spendHistory.compactMap { entry in
                let parts = entry.assetId.split(separator: ":")
                let chainPart = parts.count >= 2 ? UInt64(parts[1].split(separator: "/").first ?? "") : nil
                guard let cid = chainPart else { return nil }
                return RustSpendRecord(
                    chain_id: cid,
                    asset_id: entry.assetId,
                    amount_atomic: entry.amountAtomic,
                    usd_micros: entry.usdEstimate.flatMap(decimalUsdToMicrosString),
                    timestamp: UInt64(max(0, entry.timestamp.timeIntervalSince1970))
                )
            },
            freeze: RustFreezeState(
                frozen: isLocallyFrozen,
                reason: isLocallyFrozen ? (freezeReason ?? "Local offline Panic Freeze active") : nil,
                frozen_at: isLocallyFrozen ? UInt64(Date().timeIntervalSince1970) : nil,
                pending_broadcast_txs: pendingTxs
            ),
            muted_agents: Array(mutedAgents).sorted(),
            agent_fatigue: fatigueMap,
            max_oracle_deviation_bps: 500
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return String(decoding: try encoder.encode(state), as: UTF8.self)
    }

    public static func encodeEvaluationContextJson(
        nowUnix: UInt64 = UInt64(Date().timeIntervalSince1970),
        agentId: String,
        agentName: String,
        statedReason: String?,
        requestCode: String,
        estimatedL1DataFeeWei: String,
        spendUsdMicros: String? = nil,
        maxFeeUsdMicros: String? = nil,
        oracleExpectedOutAtomic: String? = nil,
        eoaSwapContext: RustEoaSwapContext? = nil,
        smartAccountSwapContext: RustSmartAccountSwapContext? = nil
    ) throws -> String {
        let ctx = RustEvaluationContext(
            now_unix: nowUnix,
            agent_id: agentId,
            agent_name: agentName,
            stated_reason: statedReason,
            request_code: requestCode,
            estimated_l1_data_fee_wei: estimatedL1DataFeeWei,
            spend_usd_micros: spendUsdMicros,
            max_fee_usd_micros: maxFeeUsdMicros,
            oracle_expected_out_atomic: oracleExpectedOutAtomic,
            recipient_ens: nil,
            simulation_balance_diff: nil,
            simulation_block_ref: nil,
            counterparty_is_contract: nil,
            counterparty_verified: nil,
            counterparty_age_days: nil,
            eoa_swap_context: eoaSwapContext,
            smart_account_swap_context: smartAccountSwapContext
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return String(decoding: try encoder.encode(ctx), as: UTF8.self)
    }

    public static func encodePairingBootstrapJson(
        _ input: PairingBootstrapMacInput,
        recoveryDelay: UInt64? = nil
    ) throws -> String {
        let payload = try RustPairingBootstrapPayload(from: input, recoveryDelay: recoveryDelay)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return String(decoding: try encoder.encode(payload), as: UTF8.self)
    }

    public static func encodePairingPopJson(
        workerId: String,
        pairingNonce: String,
        workerChallengeNonce: String,
        deviceId: String,
        pocketAddress: String,
        pocketMode: PocketMode,
        backupOwner: String?,
        factoryAddress: String?,
        accountSalt: String?,
        recoveryDelay: UInt64? = nil
    ) throws -> String {
        let payload = RustPairingPopTranscript(
            workerId: workerId,
            pairingNonce: pairingNonce,
            workerChallengeNonce: workerChallengeNonce,
            deviceId: deviceId,
            pocketAddress: pocketAddress,
            pocketMode: pocketMode,
            backupOwner: backupOwner,
            factoryAddress: factoryAddress,
            accountSalt: accountSalt,
            recoveryDelay: recoveryDelay
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return String(decoding: try encoder.encode(payload), as: UTF8.self)
    }
}

// MARK: - ERC-4337 v0.7 Bundler JSON-RPC Translator (Snake-Case Rust -> Standard CamelCase RPC)

/// Translates Rust/Worker `PackedUserOperation` JSON (`snake_case` + internal `chain_id`/`entry_point`)
/// into the strict ERC-4337 v0.7 `eth_sendUserOperation` JSON-RPC camelCase payload (stripping internal fields).
public enum Erc4337BundlerRpcTranslator {
    public static func toBundlerRpcObject(finalizedUserOpJson: String) throws -> [String: Any] {
        guard let data = finalizedUserOpJson.data(using: .utf8),
              let raw = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw DirectBroadcastError.invalidRpcResponse
        }

        func pickString(_ snake: String, _ camel: String) -> String? {
            (raw[snake] as? String) ?? (raw[camel] as? String)
        }

        func toQuantityHex(_ value: Any?) throws -> String {
            if let str = value as? String {
                if str.hasPrefix("0x") || str.hasPrefix("0X") { return str.lowercased() }
                if let u = UInt64(str) { return "0x" + String(u, radix: 16) }
                // Arbitrary decimal string -> hex quantity
                if let hex = decimalStringToHexQuantity(str) { return hex }
            }
            if let num = value as? NSNumber {
                return "0x" + String(num.uint64Value, radix: 16)
            }
            throw DirectBroadcastError.invalidRpcResponse
        }

        guard let sender = pickString("sender", "sender"),
              let callData = pickString("call_data_hex", "callData"),
              let accountGasLimits = pickString("account_gas_limits_hex", "accountGasLimits"),
              let gasFees = pickString("gas_fees_hex", "gasFees"),
              let signature = pickString("signature_hex", "signature") else {
            throw DirectBroadcastError.invalidRpcResponse
        }

        let initCode = pickString("init_code_hex", "initCode") ?? "0x"
        let paymasterAndData = pickString("paymaster_and_data_hex", "paymasterAndData") ?? "0x"
        let nonceHex = try toQuantityHex(raw["nonce"])
        let preVerGasHex = try toQuantityHex(raw["pre_verification_gas"] ?? raw["preVerificationGas"])

        // Standard ERC-4337 v0.7 Bundler JSON-RPC format (internal `chain_id` & `entry_point` strictly stripped!)
        return [
            "sender": sender,
            "nonce": nonceHex,
            "initCode": initCode,
            "callData": callData,
            "accountGasLimits": accountGasLimits,
            "preVerificationGas": preVerGasHex,
            "gasFees": gasFees,
            "paymasterAndData": paymasterAndData,
            "signature": signature
        ]
    }

    private static func decimalStringToHexQuantity(_ decimal: String) -> String? {
        let trimmed = decimal.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.allSatisfy(\.isNumber) else { return nil }
        var bytes: [UInt8] = [0]
        for ch in trimmed {
            guard let digit = ch.wholeNumberValue else { return nil }
            var carry = digit
            for i in 0..<bytes.count {
                let val = Int(bytes[i]) * 10 + carry
                bytes[i] = UInt8(val & 0xFF)
                carry = val >> 8
            }
            while carry > 0 {
                bytes.append(UInt8(carry & 0xFF))
                carry >>= 8
            }
        }
        while bytes.count > 1 && bytes.last == 0 {
            bytes.removeLast()
        }
        let hex = bytes.reversed().map { String(format: "%02x", $0) }.joined()
        let stripped = hex.drop { $0 == "0" }
        return "0x" + (stripped.isEmpty ? "0" : String(stripped))
    }
}

package io.postkey.android.bridge

import io.postkey.android.data.AddressBookStore
import io.postkey.android.security.LocalSafetyState
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.math.BigDecimal
import java.math.RoundingMode

/**
 * Exact byte-for-byte JSON codecs matching `crates/postkey-types`, `crates/postkey-policy`,
 * `crates/postkey-evm`, and standard ERC-4337 v0.7 JSON-RPC bundlers (#26, #29, #51, #63).
 */
object RustFfiCodecs {

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    /**
     * Builds exact `postkey_types::PairingBootstrapPayload` JSON where `serde_bytes_vec` fields
     * serialize as JSON `[u8]` byte arrays (matching `crates/postkey-types/src/wire.rs:64-92`).
     */
    fun buildPairingBootstrapPayloadJson(
        workerId: String,
        pairingNonce: String,
        expiresAt: Long,
        deviceId: String,
        deviceAuthPubEd25519: ByteArray,
        deviceAuthPubMldsa65: ByteArray,
        deviceKemPubX25519: ByteArray,
        deviceKemPubMlkem768: ByteArray,
        pocketAddress: String,
        pocketMode: PocketMode,
        pocketPubKey: ByteArray,
        factoryAddress: String? = null,
        backupOwnerAddress: String? = null,
        recoveryDelaySec: Long? = null,
        accountSaltHex: String? = null
    ): String = buildJsonObject {
        put("domain", "postkey/v1/pair-bootstrap")
        put("worker_id", workerId)
        put("pairing_nonce", pairingNonce)
        put("expires_at", expiresAt)
        put("device_id", deviceId)
        put("device_auth_pub_ed25519", bytesToJsonU8Array(deviceAuthPubEd25519))
        put("device_auth_pub_mldsa65", bytesToJsonU8Array(deviceAuthPubMldsa65))
        put("device_kem_pub_x25519", bytesToJsonU8Array(deviceKemPubX25519))
        put("device_kem_pub_mlkem768", bytesToJsonU8Array(deviceKemPubMlkem768))
        put("pocket_address", pocketAddress.trim().lowercase())
        put("pocket_mode", if (pocketMode == PocketMode.EOA) "eoa" else "smart_account")
        put("pocket_pub_key", bytesToJsonU8Array(pocketPubKey))
        if (pocketMode == PocketMode.SMART_ACCOUNT) {
            factoryAddress?.takeIf { it.isNotBlank() }?.let { put("factory_address", it.trim().lowercase()) }
            backupOwnerAddress?.takeIf { it.isNotBlank() }?.let { put("backup_owner", it.trim().lowercase()) }
            recoveryDelaySec?.let { put("recovery_delay", it) }
            accountSaltHex?.takeIf { it.isNotBlank() }?.let { put("account_salt", it.trim().lowercase()) }
        }
    }.toString()

    /**
     * Builds exact `postkey_policy::PolicyState` JSON matching `crates/postkey-policy/src/lib.rs:58-72`
     * with `UsdMicros` encoded strictly as base-10 JSON strings (e.g. `"500000000"` = $500).
     */
    fun buildRustPolicyStateJson(
        pocketAddress: String,
        safetyState: LocalSafetyState,
        addressBookStore: AddressBookStore,
        existingExportedPolicyStateJson: String? = null
    ): String {
        val existingObj = existingExportedPolicyStateJson
            ?.takeIf { it.trim().startsWith("{") && it.contains("pocket_address") }
            ?.let { runCatching { json.parseToJsonElement(it).jsonObject }.getOrNull() }

        val spendHistory: JsonElement = existingObj?.get("spend_history") ?: buildJsonArray { }
        val agentFatigue: JsonElement = existingObj?.get("agent_fatigue") ?: buildJsonObject { }
        val existingLimits: JsonElement = existingObj?.get("limits") ?: buildJsonObject {
            put("rolling_window_secs", 86_400L)
            put("rolling_native_limits", buildJsonObject { })
            put("rolling_usd_limit", "500000000") // $500 in micro-USD base-10 string
            put("single_tx_usd_limit", "250000000") // $250 in micro-USD base-10 string
            put("max_fee_usd_limit", "15000000") // $15 in micro-USD base-10 string
            put("per_chain_max_fee_wei", buildJsonObject { })
            put("block_unpriced_tokens", false)
        }

        return buildJsonObject {
            put("pocket_address", pocketAddress.trim())
            val vaultAddr = addressBookStore.externalVault?.address
            if (vaultAddr != null) put("external_vault_address", vaultAddr) else put("external_vault_address", JsonNull)
            put(
                "address_book",
                buildJsonArray {
                    addressBookStore.contacts.filterNot { it.isExternalVault }.forEach { c ->
                        add(
                            buildJsonObject {
                                put("address", c.address)
                                put("label", c.label)
                                put("ens_name", JsonNull)
                                put("added_at", c.addedAtEpochSec)
                            }
                        )
                    }
                }
            )
            put(
                "outbound_history",
                buildJsonArray {
                    addressBookStore.outboundHistory.forEach { out ->
                        add(
                            buildJsonObject {
                                put("chain_id", out.chainId)
                                put("recipient", out.address)
                                put("last_sent_at", out.lastSentAtEpochSec)
                                put("tx_count", 1L)
                            }
                        )
                    }
                }
            )
            put("limits", existingLimits)
            put("spend_history", spendHistory)
            put(
                "freeze",
                buildJsonObject {
                    put("frozen", safetyState.isLocallyFrozen)
                    if (safetyState.freezeReason != null) put("reason", safetyState.freezeReason) else put("reason", JsonNull)
                    if (safetyState.frozenAtEpochSec != null) put("frozen_at", safetyState.frozenAtEpochSec) else put("frozen_at", JsonNull)
                    put(
                        "pending_broadcast_txs",
                        buildJsonArray {
                            safetyState.pendingBroadcastTxs.forEach { tx ->
                                add(
                                    buildJsonObject {
                                        put("chain_id", tx.chainId)
                                        put("tx_hash", tx.txHash)
                                        put("nonce", tx.nonce)
                                        put("broadcast_at", tx.submittedAtEpochSec)
                                    }
                                )
                            }
                        }
                    )
                }
            )
            put(
                "muted_agents",
                buildJsonArray {
                    safetyState.mutedAgentIds.sorted().forEach { add(JsonPrimitive(it)) }
                }
            )
            put("agent_fatigue", agentFatigue)
            put("max_oracle_deviation_bps", 500)
        }.toString()
    }

    /**
     * Builds exact `postkey_policy::EvaluationContext` JSON matching `crates/postkey-policy/src/lib.rs:94-116`,
     * including `eoa_swap_context` (`EoaSwapContext`) and `smart_account_swap_context` (`SmartAccountSwapContext`)
     * for self-hosted `SwapGuard` and counterfactual `init_code` verification (#73).
     */
    fun buildRustEvaluationContextJson(
        decrypted: DecryptedApprovalPayload,
        nowEpochSec: Long,
        spendUsdMicros: Long? = null,
        maxFeeUsdMicros: Long? = null,
        oracleExpectedOutAtomic: String? = null,
        simulationBalanceDiff: String? = null,
        simulationBlockRef: String? = null,
        pocketAddress: String? = null,
        expectedSwapGuard: String? = null,
        pinnedFactory: String? = null,
        expectedInitCodeHashHex: String? = null
    ): String = buildJsonObject {
        put("now_unix", nowEpochSec)
        put("agent_id", AntiPoisoningFormatter.sanitizeUntrustedText(decrypted.agentId, 64))
        put("agent_name", AntiPoisoningFormatter.sanitizeUntrustedText(decrypted.agentName, 48))
        val cleanReason = decrypted.statedReason?.let { AntiPoisoningFormatter.sanitizeUntrustedText(it, 180) }
        if (cleanReason != null) put("stated_reason", cleanReason) else put("stated_reason", JsonNull)
        put("request_code", AntiPoisoningFormatter.sanitizeUntrustedText(decrypted.requestCode, 32))
        put("estimated_l1_data_fee_wei", decrypted.estimatedL1DataFeeWei.ifBlank { "0" })
        if (spendUsdMicros != null) put("spend_usd_micros", spendUsdMicros.toString()) else put("spend_usd_micros", JsonNull)
        if (maxFeeUsdMicros != null) put("max_fee_usd_micros", maxFeeUsdMicros.toString()) else put("max_fee_usd_micros", JsonNull)
        if (oracleExpectedOutAtomic != null) put("oracle_expected_out_atomic", oracleExpectedOutAtomic) else put("oracle_expected_out_atomic", JsonNull)
        put("recipient_ens", JsonNull)
        if (simulationBalanceDiff != null) put("simulation_balance_diff", simulationBalanceDiff) else put("simulation_balance_diff", JsonNull)
        if (simulationBlockRef != null) put("simulation_block_ref", simulationBlockRef) else put("simulation_block_ref", JsonNull)
        put("counterparty_is_contract", JsonNull)
        put("counterparty_verified", JsonNull)
        put("counterparty_age_days", JsonNull)

        val proposedSwap = decrypted.proposedIntent as? SupportedIntent.ExactInputSwap
        // CRITICAL (#79 Finding 1): NEVER trust Worker-supplied `proposedIntent.adapter.swapGuard`!
        // `expected_swap_guard` MUST come strictly from local phone-pinned config (`ChainRpcConfig.swapGuardAddress`).
        val resolvedGuard = expectedSwapGuard?.trim()?.takeIf { it.isNotBlank() }

        if (decrypted.txKind != "erc4337_v07" && proposedSwap != null && !pocketAddress.isNullOrBlank()) {
            put(
                "eoa_swap_context",
                buildJsonObject {
                    put("pocket_address", pocketAddress.trim())
                    put("asset_in", proposedSwap.assetIn)
                    put("amount_in_atomic", proposedSwap.amountInAtomic)
                    put("now_unix", nowEpochSec)
                    if (resolvedGuard != null) put("expected_swap_guard", resolvedGuard) else put("expected_swap_guard", JsonNull)
                }
            )
        } else {
            put("eoa_swap_context", JsonNull)
        }

        if (decrypted.txKind == "erc4337_v07") {
            put(
                "smart_account_swap_context",
                buildJsonObject {
                    put("now_unix", nowEpochSec)
                    if (resolvedGuard != null) put("expected_swap_guard", resolvedGuard) else put("expected_swap_guard", JsonNull)
                    if (!pinnedFactory.isNullOrBlank()) put("pinned_factory", pinnedFactory.trim()) else put("pinned_factory", JsonNull)
                    if (!expectedInitCodeHashHex.isNullOrBlank()) {
                        put("expected_init_code_hash_hex", expectedInitCodeHashHex.trim())
                    } else {
                        put("expected_init_code_hash_hex", JsonNull)
                    }
                }
            )
        } else {
            put("smart_account_swap_context", JsonNull)
        }
    }.toString()

    /**
     * Exact arbitrary-precision micro-USD (`10^-6 USD`) calculation using `BigDecimal` (zero overflow).
     */
    fun computeUsdMicros(amountAtomic: String, decimals: Int, unitPriceUsd: BigDecimal): Long? {
        if (decimals < 0 || decimals > 36 || unitPriceUsd <= BigDecimal.ZERO) return null
        val atomicDec = amountAtomic.trim().toBigDecimalOrNull() ?: return null
        if (atomicDec < BigDecimal.ZERO) return null
        val human = atomicDec.movePointLeft(decimals)
        val micros = human.multiply(unitPriceUsd).movePointRight(6).setScale(0, RoundingMode.UP)
        return runCatching { micros.toBigIntegerExact().longValueExact() }.getOrNull()
    }

    /**
     * Exact arbitrary-precision swap fair-market expected output in atomic units using `BigDecimal`
     * (never overflows `Long`/`ULong`, even for 18-decimal outputs >= 18.45 ETH — #73 item 3).
     */
    fun computeOracleExpectedOutAtomic(
        amountInAtomic: String,
        inDecimals: Int,
        inPriceUsd: BigDecimal,
        outDecimals: Int,
        outPriceUsd: BigDecimal
    ): String? {
        if (inDecimals < 0 || outDecimals < 0 || inPriceUsd <= BigDecimal.ZERO || outPriceUsd <= BigDecimal.ZERO) {
            return null
        }
        val inAtomicDec = amountInAtomic.trim().toBigDecimalOrNull() ?: return null
        if (inAtomicDec <= BigDecimal.ZERO) return null
        val inHuman = inAtomicDec.movePointLeft(inDecimals)
        val outHuman = inHuman.multiply(inPriceUsd).divide(outPriceUsd, outDecimals + 8, RoundingMode.DOWN)
        val outAtomic = outHuman.movePointRight(outDecimals).setScale(0, RoundingMode.DOWN).toBigInteger()
        return if (outAtomic.signum() > 0) outAtomic.toString(10) else null
    }

    /**
     * Decodes Rust `postkey_policy::ClearSigningDisplayModel` JSON (`guaranteed_constraints`,
     * `estimated_checks`, `untrusted_context`) into Android's `ClearSigningDisplayModel`.
     */
    fun parseRustDisplayModelJson(
        rawJson: String,
        approvalId: String = "",
        quoteId: String = "",
        sequence: Long = 1L,
        expiresAt: Long = 0L,
        fallbackIntent: SupportedIntent? = null
    ): ClearSigningDisplayModel {
        val root = json.parseToJsonElement(rawJson).jsonObject
        // Support Android's own JSON format if already serialized directly
        if (root.containsKey("guaranteed") && !root.containsKey("guaranteed_constraints")) {
            return json.decodeFromString(ClearSigningDisplayModel.serializer(), rawJson)
        }

        val gc = requireNotNull(root["guaranteed_constraints"] as? JsonObject) {
            "Missing guaranteed_constraints in Rust display model"
        }
        val ec = requireNotNull(root["estimated_checks"] as? JsonObject) {
            "Missing estimated_checks in Rust display model"
        }
        val uc = requireNotNull(root["untrusted_context"] as? JsonObject) {
            "Missing untrusted_context in Rust display model"
        }

        val recipient = requireNotNull(gc["recipient_address"]?.jsonPrimitive?.contentOrNull) {
            "Missing recipient_address in Rust display model"
        }
        val chainId = requireNotNull(gc["chain_id"]?.jsonPrimitive?.longOrNull) {
            "Missing chain_id in Rust display model"
        }
        val assetInId = requireNotNull(gc["asset_in_id"]?.jsonPrimitive?.contentOrNull) {
            "Missing asset_in_id in Rust display model"
        }
        val amountInAtomic = requireNotNull(gc["amount_in_atomic"]?.jsonPrimitive?.contentOrNull) {
            "Missing amount_in_atomic in Rust display model"
        }
        val maxFeeAtomic = requireNotNull(gc["max_total_fee_native_atomic"]?.jsonPrimitive?.contentOrNull) {
            "Missing max_total_fee_native_atomic in Rust display model"
        }
        val assetOutId = gc["asset_out_id"]?.jsonPrimitive?.contentOrNull
        val minOutAtomic = gc["minimum_out_atomic"]?.jsonPrimitive?.contentOrNull
        val deadline = gc["deadline_unix"]?.jsonPrimitive?.longOrNull

        val decodedIntent: SupportedIntent = when {
            assetOutId != null && minOutAtomic != null -> SupportedIntent.ExactInputSwap(
                chainId = chainId,
                assetIn = assetInId,
                assetOut = assetOutId,
                amountInAtomic = amountInAtomic,
                minimumOutAtomic = minOutAtomic,
                recipient = recipient,
                deadline = deadline ?: 0L,
                adapter = (fallbackIntent as? SupportedIntent.ExactInputSwap)?.adapter
                    ?: ApprovedSwapAdapter(
                        adapterId = gc["swap_adapter_id"]?.jsonPrimitive?.contentOrNull ?: "0x_v2",
                        protocol = "zero_ex_v2",
                        routerAddress = recipient,
                        allowanceTarget = recipient
                    ),
                maxTotalFeeNativeAtomic = maxFeeAtomic
            )
            assetInId.endsWith("/slip44:60") -> SupportedIntent.NativeTransfer(
                chainId = chainId,
                recipient = recipient,
                amountAtomic = amountInAtomic,
                maxTotalFeeNativeAtomic = maxFeeAtomic
            )
            else -> SupportedIntent.Erc20Transfer(
                chainId = chainId,
                assetId = assetInId,
                recipient = recipient,
                amountAtomic = amountInAtomic,
                maxTotalFeeNativeAtomic = maxFeeAtomic
            )
        }

        val blockReasons = ec["block_reasons"]?.jsonArray?.map { el ->
            val obj = el.jsonObject
            val code = obj["code"]?.jsonPrimitive?.contentOrNull ?: "POLICY_BLOCKED"
            val reason = obj["reason"]?.jsonPrimitive?.contentOrNull
            if (reason != null) "$code: $reason" else code
        } ?: emptyList()

        val rawWarningStrings = ec["warnings"]?.jsonArray?.mapNotNull { it.jsonPrimitive.contentOrNull } ?: emptyList()
        val warnings = rawWarningStrings.mapNotNull { code ->
            when (code) {
                "NEW_RECIPIENT" -> PolicyWarning.NEW_RECIPIENT
                "UNVERIFIED_CONTRACT" -> PolicyWarning.UNVERIFIED_CONTRACT
                "PRICE_UNAVAILABLE_FAIL_CLOSED" -> PolicyWarning.PRICE_UNAVAILABLE
                "HIGH_SLIPPAGE_VS_ORACLE" -> PolicyWarning.PRICE_DEVIATION
                "ADDRESS_POISONING_SUSPECTED" -> PolicyWarning.ADDRESS_POISONING_SIMILAR
                "HOMOGLYPH_OR_CONFUSABLE_NAME" -> PolicyWarning.HOMOGLYPH_SUSPECTED
                "HIGH_GAS_FEE" -> PolicyWarning.HIGH_FEE
                "SELF_TRANSFER_TO_EXTERNAL_VAULT" -> PolicyWarning.SELF_TRANSFER_TO_EXTERNAL_VAULT
                "RESIDUAL_PENDING_TRANSACTIONS_ON_FREEZE" -> PolicyWarning.RESIDUAL_PENDING_TXS_ON_FREEZE
                "USDT_LEGACY_ZERO_RESET_REQUIRED" -> PolicyWarning.USDT_LEGACY_ZERO_RESET_REQUIRED
                else -> null
            }
        }

        val poisonObj = ec["poisoning_report"] as? JsonObject
        val poisonAlert = (poisonObj?.get("poisoning_alert") as? JsonObject)?.get("message")?.jsonPrimitive?.contentOrNull
        val homoglyph = poisonObj?.get("homoglyph_or_confusable_name")?.jsonPrimitive?.booleanOrNull ?: false
        val canSign = ec["can_sign"]?.jsonPrimitive?.booleanOrNull ?: false
        val finalBlockReasons = if (!canSign && blockReasons.isEmpty()) {
            listOf("Policy engine denied signing")
        } else {
            blockReasons
        }

        val recipientLabel = gc["recipient_label"]?.jsonPrimitive?.contentOrNull
        val isVaultSelf = rawWarningStrings.contains("SELF_TRANSFER_TO_EXTERNAL_VAULT") ||
            (warnings.contains(PolicyWarning.NEW_RECIPIENT).not() &&
                recipientLabel?.contains("Vault", ignoreCase = true) == true)

        return ClearSigningDisplayModel(
            approvalId = approvalId,
            quoteId = quoteId,
            requestCode = uc["request_code"]?.jsonPrimitive?.contentOrNull.orEmpty(),
            sequence = sequence,
            expiresAt = expiresAt,
            guaranteed = GuaranteedOnChainConstraints(
                actionTitle = gc["action_label"]!!.jsonPrimitive.content,
                chainId = chainId,
                chainName = gc["chain_name"]!!.jsonPrimitive.content,
                outgoingSymbol = gc["asset_in_symbol"]!!.jsonPrimitive.content,
                outgoingRepresentation = TokenRepresentation.NATIVE,
                outgoingAmountFormatted = gc["amount_in_formatted"]!!.jsonPrimitive.content,
                outgoingAmountAtomic = amountInAtomic,
                recipientAddress = recipient,
                recipientLabel = recipientLabel,
                isExternalVaultSelfTransfer = isVaultSelf,
                incomingSymbol = gc["asset_out_symbol"]?.jsonPrimitive?.contentOrNull,
                minimumOutFormatted = gc["minimum_out_formatted"]?.jsonPrimitive?.contentOrNull,
                minimumOutAtomic = minOutAtomic,
                deadlineEpochSeconds = deadline,
                maxTotalFeeNativeFormatted = gc["max_total_fee_native_formatted"]!!.jsonPrimitive.content,
                maxTotalFeeNativeAtomic = maxFeeAtomic,
                estimatedL1DataFeeWei = gc["estimated_l1_data_fee_formatted"]?.jsonPrimitive?.contentOrNull ?: "0",
                swapAdapter = gc["swap_adapter_id"]?.jsonPrimitive?.contentOrNull,
                decodedIntent = decodedIntent
            ),
            estimated = EstimatedOutcomeAndChecks(
                simulationBalanceDiff = ec["simulation_balance_diff"]?.jsonPrimitive?.contentOrNull,
                simulationBlockPinned = ec["simulation_block_ref"]?.jsonPrimitive?.contentOrNull,
                independentPriceCheckSummary = ec["price_sanity_status"]?.jsonPrimitive?.contentOrNull,
                priceCheckPassed = when (ec["price_sanity_status"]?.jsonPrimitive?.contentOrNull) {
                    "VERIFIED_WITHIN_BOUNDS" -> true
                    "EXCESSIVE_SLIPPAGE", "PRICE_UNAVAILABLE_FAIL_CLOSED" -> false
                    else -> null
                },
                counterpartyStatus = if (ec["counterparty"]?.jsonObject?.get("is_known_trusted")?.jsonPrimitive?.booleanOrNull == true) {
                    "Trusted"
                } else {
                    "New / Unverified"
                },
                warnings = warnings,
                poisoningReport = PoisoningReport(
                    isSuspicious = poisonAlert != null || homoglyph,
                    homoglyphDetected = homoglyph,
                    details = poisonAlert
                ),
                chunkedRecipient = AntiPoisoningFormatter.formatMiddleHighlightAddress(recipient)
            ),
            untrustedContext = UntrustedAgentContext(
                agentId = uc["agent_id"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                agentName = uc["agent_name_sanitized"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                sanitizedStatedReason = uc["stated_reason_sanitized"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                collapsedByDefault = true
            ),
            hardBlockedReasons = finalBlockReasons
        )
    }

    /**
     * Translates finalized Rust snake_case `PackedUserOperation` JSON (`crates/postkey-evm/src/userop.rs`)
     * into standard ERC-4337 v0.7 JSON-RPC camelCase object for `eth_sendUserOperation`,
     * stripping internal fields (`chain_id`, `entry_point`) (#63 item 4).
     */
    fun toErc4337V07BundlerRpcObject(rustPackedUserOpJson: String): JsonObject {
        val obj = json.parseToJsonElement(rustPackedUserOpJson).jsonObject
        val sender = obj["sender"]?.jsonPrimitive?.content
            ?: throw IllegalArgumentException("Missing UserOp sender")
        val nonceRaw = obj["nonce"]?.jsonPrimitive?.content ?: "0x0"
        val nonceHex = if (nonceRaw.startsWith("0x", ignoreCase = true)) {
            nonceRaw
        } else {
            "0x" + nonceRaw.toBigInteger().toString(16)
        }
        val callData = obj["call_data_hex"]?.jsonPrimitive?.contentOrNull
            ?: obj["callData"]?.jsonPrimitive?.contentOrNull
            ?: "0x"
        val initCode = obj["init_code_hex"]?.jsonPrimitive?.contentOrNull
            ?: obj["initCode"]?.jsonPrimitive?.contentOrNull
            ?: "0x"
        val accountGasLimits = obj["account_gas_limits_hex"]?.jsonPrimitive?.contentOrNull
            ?: obj["accountGasLimits"]?.jsonPrimitive?.contentOrNull
            ?: throw IllegalArgumentException("Missing accountGasLimits")
        val preVerificationGasRaw = obj["pre_verification_gas"]?.jsonPrimitive?.contentOrNull
            ?: obj["preVerificationGas"]?.jsonPrimitive?.contentOrNull
            ?: "0x0"
        val preVerificationGasHex = if (preVerificationGasRaw.startsWith("0x", ignoreCase = true)) {
            preVerificationGasRaw
        } else {
            "0x" + preVerificationGasRaw.toBigInteger().toString(16)
        }
        val gasFees = obj["gas_fees_hex"]?.jsonPrimitive?.contentOrNull
            ?: obj["gasFees"]?.jsonPrimitive?.contentOrNull
            ?: throw IllegalArgumentException("Missing gasFees")
        val paymasterAndData = obj["paymaster_and_data_hex"]?.jsonPrimitive?.contentOrNull
            ?: obj["paymasterAndData"]?.jsonPrimitive?.contentOrNull
            ?: "0x"
        val signature = obj["signature_hex"]?.jsonPrimitive?.contentOrNull
            ?: obj["signature"]?.jsonPrimitive?.contentOrNull
            ?: throw IllegalArgumentException("Missing signature")

        // Unpack bytes32 accountGasLimits = verificationGasLimit(16B) || callGasLimit(16B)
        val aglClean = accountGasLimits.removePrefix("0x").padStart(64, '0')
        val verificationGasLimitHex = "0x" + aglClean.substring(0, 32).toBigInteger(16).toString(16)
        val callGasLimitHex = "0x" + aglClean.substring(32, 64).toBigInteger(16).toString(16)

        // Unpack bytes32 gasFees = maxPriorityFeePerGas(16B) || maxFeePerGas(16B)
        val gfClean = gasFees.removePrefix("0x").padStart(64, '0')
        val maxPriorityFeeHex = "0x" + gfClean.substring(0, 32).toBigInteger(16).toString(16)
        val maxFeePerGasHex = "0x" + gfClean.substring(32, 64).toBigInteger(16).toString(16)

        return buildJsonObject {
            put("sender", sender)
            put("nonce", nonceHex)
            put("callData", callData)
            put("callGasLimit", callGasLimitHex)
            put("verificationGasLimit", verificationGasLimitHex)
            put("preVerificationGas", preVerificationGasHex)
            put("maxFeePerGas", maxFeePerGasHex)
            put("maxPriorityFeePerGas", maxPriorityFeeHex)
            put("signature", signature)
            val initClean = initCode.removePrefix("0x")
            if (initClean.length >= 40) {
                put("factory", "0x" + initClean.substring(0, 40))
                put("factoryData", "0x" + initClean.substring(40))
            }
            val pmClean = paymasterAndData.removePrefix("0x")
            if (pmClean.length >= 104) {
                put("paymaster", "0x" + pmClean.substring(0, 40))
                put("paymasterVerificationGasLimit", "0x" + pmClean.substring(40, 72).toBigInteger(16).toString(16))
                put("paymasterPostOpGasLimit", "0x" + pmClean.substring(72, 104).toBigInteger(16).toString(16))
                put("paymasterData", "0x" + pmClean.substring(104))
            }
        }
    }

    private fun bytesToJsonU8Array(bytes: ByteArray): JsonArray = buildJsonArray {
        for (b in bytes) add(JsonPrimitive(b.toInt() and 0xFF))
    }
}

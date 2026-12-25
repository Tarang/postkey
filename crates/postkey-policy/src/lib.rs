//! Deterministic, phone-authoritative policy engine, cumulative rolling spend
//! limits (native units + USD cap), hard gas fee ceilings, anti-address-poisoning
//! checker, offline Panic Freeze + per-agent mute, and 3-section
//! `ClearSigningDisplayModel` builder.
//!
//! Privilege separation invariant: `postkey-policy` NEVER holds private keys.

pub mod display;
pub mod freeze;
pub mod limits;
pub mod poisoning;

pub use display::{
    ClearSigningDisplayModel, CounterpartyStatus, EstimatedOutcomeAndChecks,
    GuaranteedOnChainConstraints, PriceSanityStatus, UntrustedAgentContext,
};
pub use freeze::{AgentFatigueState, FreezeState, PendingBroadcastTx};
pub use limits::{GasCeilingCheck, LimitConfig, SpendRecord};
pub use poisoning::{
    check_address_poisoning, format_middle_highlight_address, AddressChunk,
    AddressPoisoningAlert, AddressPoisoningReport, ChunkedAddress, PoisoningSeverity,
    TrustedAddressSource,
};

use postkey_evm::{
    DecodedAction, DecodedTransaction, EoaDriver, EoaSwapContext, PackedUserOperation,
    SmartAccountDriver, SmartAccountSwapContext,
};
use postkey_types::{
    Address, AtomicAmount, CanonicalAssetId, CanonicalTokenRegistry, ChainId, SupportedIntent,
    UsdMicros,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("EVM decode error: {0}")]
    Evm(#[from] postkey_evm::EvmError),

    #[error("invalid policy configuration: {0}")]
    InvalidConfig(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressBookEntry {
    pub address: Address,
    pub label: String,
    pub ens_name: Option<String>,
    pub added_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundHistoryEntry {
    pub chain_id: ChainId,
    pub recipient: Address,
    pub last_sent_at: u64,
    pub tx_count: u64,
}

/// Persistent phone-local policy state (stored encrypted on device).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyState {
    pub pocket_address: Address,
    /// User's main vault public address (NEVER inside Postkey custody) for self-transfer badging.
    pub external_vault_address: Option<Address>,
    pub address_book: Vec<AddressBookEntry>,
    /// Strictly confirmed OUTBOUND transfers ONLY (never incoming dust spam!).
    pub outbound_history: Vec<OutboundHistoryEntry>,
    pub limits: LimitConfig,
    pub spend_history: Vec<SpendRecord>,
    pub freeze: FreezeState,
    pub muted_agents: BTreeSet<String>,
    pub agent_fatigue: BTreeMap<String, AgentFatigueState>,
    /// Maximum allowed price slippage gap between independent phone price check and `minimum_out` in bps (default 500 = 5%).
    pub max_oracle_deviation_bps: u32,
}

impl PolicyState {
    pub fn new(pocket_address: Address) -> Self {
        Self {
            pocket_address,
            external_vault_address: None,
            address_book: Vec::new(),
            outbound_history: Vec::new(),
            limits: LimitConfig::default(),
            spend_history: Vec::new(),
            freeze: FreezeState::default(),
            muted_agents: BTreeSet::new(),
            agent_fatigue: BTreeMap::new(),
            max_oracle_deviation_bps: 500,
        }
    }
}

/// Supporting (non-authoritative) evidence gathered independently by the phone before display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationContext {
    pub now_unix: u64,
    pub agent_id: String,
    pub agent_name: String,
    pub stated_reason: Option<String>,
    pub request_code: String,
    pub estimated_l1_data_fee_wei: AtomicAmount,
    /// Independently fetched USD value of the outgoing asset amount (`None` -> fail-closed highest friction!).
    pub spend_usd_micros: Option<UsdMicros>,
    /// Independently fetched USD value of the maximum total gas fee (`None` -> warning).
    pub max_fee_usd_micros: Option<UsdMicros>,
    /// For swaps: independently fetched expected output atomic units at fair market oracle price.
    pub oracle_expected_out_atomic: Option<AtomicAmount>,
    /// Optional ENS name associated with recipient for Unicode/homoglyph validation.
    pub recipient_ens: Option<String>,
    /// Optional EIP-1898 block-pinned simulation summary gathered by phone RPC.
    pub simulation_balance_diff: Option<String>,
    pub simulation_block_ref: Option<String>,
    /// Counterparty contract verification / age evidence from independent RPC/risk check.
    pub counterparty_is_contract: Option<bool>,
    pub counterparty_verified: Option<bool>,
    pub counterparty_age_days: Option<u64>,
    /// Optional expected swap context for EOA decode.
    pub eoa_swap_context: Option<EoaSwapContext>,
    /// Optional expected SwapGuard context for Smart Account decode.
    pub smart_account_swap_context: Option<SmartAccountSwapContext>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskWarning {
    NewRecipient,
    UnverifiedContract,
    PriceUnavailableFailClosed,
    AddressPoisoningSuspected,
    HomoglyphOrConfusableName,
    HighSlippageVsOracle,
    ResidualPendingTransactionsOnFreeze,
    HighGasFee,
    SelfTransferToExternalVault,
    UsdtLegacyZeroResetRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyBlockReason {
    PanicFreezeActive {
        reason: Option<String>,
        pending_broadcast_count: usize,
    },
    AgentMuted {
        agent_id: String,
    },
    AgentCooldownActive {
        agent_id: String,
        retry_after_unix: u64,
    },
    AgentAutoSuspended {
        agent_id: String,
        consecutive_rejections: u32,
    },
    RollingNativeLimitExceeded {
        asset_id: CanonicalAssetId,
        projected_atomic: AtomicAmount,
        limit_atomic: AtomicAmount,
    },
    RollingUsdLimitExceeded {
        projected_usd_micros: UsdMicros,
        limit_usd_micros: UsdMicros,
    },
    SingleTxUsdLimitExceeded {
        amount_usd_micros: UsdMicros,
        limit_usd_micros: UsdMicros,
    },
    GasCeilingNativeExceeded {
        total_max_fee_wei: AtomicAmount,
        ceiling_wei: AtomicAmount,
    },
    GasCeilingUsdExceeded {
        fee_usd_micros: UsdMicros,
        ceiling_usd_micros: UsdMicros,
    },
    SwapRecipientNotOwnPocket {
        recipient: Address,
        pocket: Address,
    },
    SwapDeadlineExpired {
        deadline: u64,
        now: u64,
    },
    ApprovalExceedsExactInput {
        requested: AtomicAmount,
        expected_max: AtomicAmount,
    },
    OracleSlippageHardBlocked {
        minimum_out_atomic: AtomicAmount,
        oracle_expected_out_atomic: AtomicAmount,
    },
    UnpricedTokenBlocked,
    DecodeRejected {
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FrictionLevel {
    /// Standard per-operation biometric approval.
    StandardBiometric,
    /// Elevated confirmation (new recipient, unpriced token fail-closed, poisoning warning, etc.).
    ElevatedConfirmBiometric,
    /// Hard blocked — UI MUST NOT render a Sign button (`can_sign == false`).
    HardBlocked,
}

/// Phone-authoritative policy engine combining strict local decoding, limits,
/// anti-poisoning, offline freeze, and 3-section clear-signing display building.
pub struct PolicyEngine {
    registry: CanonicalTokenRegistry,
    state: PolicyState,
}

impl PolicyEngine {
    pub fn new(registry: CanonicalTokenRegistry, state: PolicyState) -> Self {
        Self { registry, state }
    }

    pub fn registry(&self) -> &CanonicalTokenRegistry {
        &self.registry
    }

    pub fn state(&self) -> &PolicyState {
        &self.state
    }

    pub fn state_mut(&mut self) -> &mut PolicyState {
        &mut self.state
    }

    /// Activate or deactivate local offline Panic Freeze (works 100% offline!).
    pub fn set_panic_freeze(&mut self, frozen: bool, reason: Option<String>, now_unix: u64) {
        self.state.freeze.set_frozen(frozen, reason, now_unix);
    }

    pub fn is_panic_frozen(&self) -> bool {
        self.state.freeze.frozen
    }

    /// Track an already-broadcast pending tx so Panic Freeze shows an explicit residual risk warning.
    pub fn record_pending_broadcast_tx(&mut self, tx: PendingBroadcastTx) {
        self.state.freeze.record_pending_tx(tx);
    }

    pub fn clear_pending_broadcast_tx(&mut self, tx_hash: &str) {
        self.state.freeze.clear_pending_tx(tx_hash);
    }

    pub fn set_agent_muted(&mut self, agent_id: &str, muted: bool) {
        if muted {
            self.state.muted_agents.insert(agent_id.to_string());
        } else {
            self.state.muted_agents.remove(agent_id);
        }
    }

    pub fn is_agent_muted(&self, agent_id: &str) -> bool {
        self.state.muted_agents.contains(agent_id)
    }

    /// Record a user rejection to enforce exponential anti-fatigue cooldown + auto-suspend.
    pub fn record_agent_rejection(&mut self, agent_id: &str, now_unix: u64) -> AgentFatigueState {
        let entry = self
            .state
            .agent_fatigue
            .entry(agent_id.to_string())
            .or_default();
        entry.record_rejection(now_unix);
        entry.clone()
    }

    /// Reset consecutive rejection streak after an approved/completed action.
    pub fn reset_agent_rejections(&mut self, agent_id: &str) {
        if let Some(entry) = self.state.agent_fatigue.get_mut(agent_id) {
            entry.reset();
        }
    }

    /// Record a committed spend in local phone rolling ledger AND outbound history (for transfers).
    pub fn record_committed_spend(
        &mut self,
        chain_id: ChainId,
        asset_id: CanonicalAssetId,
        amount_atomic: AtomicAmount,
        usd_micros: Option<UsdMicros>,
        recipient: Option<Address>,
        timestamp: u64,
    ) {
        self.state.spend_history.push(SpendRecord {
            chain_id,
            asset_id,
            amount_atomic,
            usd_micros,
            timestamp,
        });
        if let Some(addr) = recipient {
            if addr != self.state.pocket_address {
                if let Some(existing) = self
                    .state
                    .outbound_history
                    .iter_mut()
                    .find(|e| e.chain_id == chain_id && e.recipient == addr)
                {
                    existing.last_sent_at = timestamp;
                    existing.tx_count = existing.tx_count.saturating_add(1);
                } else {
                    self.state.outbound_history.push(OutboundHistoryEntry {
                        chain_id,
                        recipient: addr,
                        last_sent_at: timestamp,
                        tx_count: 1,
                    });
                }
            }
        }
    }

    /// Evaluate an unsigned EIP-1559 transaction strictly from raw bytes (Stage 1 EOA).
    pub fn evaluate_eoa_tx(
        &self,
        unsigned_tx_rlp: &[u8],
        ctx: &EvaluationContext,
    ) -> Result<ClearSigningDisplayModel, PolicyError> {
        let decoded = EoaDriver::decode_strict(
            unsigned_tx_rlp,
            &self.registry,
            ctx.estimated_l1_data_fee_wei,
            ctx.eoa_swap_context.as_ref(),
        )?;
        Ok(self.evaluate_decoded(&decoded, ctx))
    }

    /// Evaluate an ERC-4337 v0.7 `PackedUserOperation` strictly from its decoded bytes (Stage 2 Smart Pocket).
    pub fn evaluate_user_op(
        &self,
        op: &PackedUserOperation,
        ctx: &EvaluationContext,
    ) -> Result<ClearSigningDisplayModel, PolicyError> {
        if op.sender != self.state.pocket_address {
            return Err(PolicyError::InvalidConfig(format!(
                "UserOp sender {} does not match local pocket address {}",
                op.sender, self.state.pocket_address
            )));
        }
        let decoded = SmartAccountDriver::decode_user_op_strict(
            op,
            &self.registry,
            ctx.estimated_l1_data_fee_wei,
            ctx.smart_account_swap_context.as_ref(),
        )?;
        Ok(self.evaluate_decoded(&decoded, ctx))
    }

    /// Evaluate an already-decoded transaction against ALL local policy rules and build
    /// the 3-section `ClearSigningDisplayModel`.
    pub fn evaluate_decoded(
        &self,
        decoded: &DecodedTransaction,
        ctx: &EvaluationContext,
    ) -> ClearSigningDisplayModel {
        let mut blocks: Vec<PolicyBlockReason> = Vec::new();
        let mut warnings: Vec<RiskWarning> = Vec::new();

        // 1. Offline Local Panic Freeze check (highest priority — works 100% offline!)
        if self.state.freeze.frozen {
            if !self.state.freeze.pending_broadcast_txs.is_empty() {
                warnings.push(RiskWarning::ResidualPendingTransactionsOnFreeze);
            }
            blocks.push(PolicyBlockReason::PanicFreezeActive {
                reason: self.state.freeze.reason.clone(),
                pending_broadcast_count: self.state.freeze.pending_broadcast_txs.len(),
            });
        }

        // 2. Per-agent local Mute & anti-fatigue cooldown/auto-suspend checks
        if self.is_agent_muted(&ctx.agent_id) {
            blocks.push(PolicyBlockReason::AgentMuted {
                agent_id: ctx.agent_id.clone(),
            });
        }
        if let Some(fatigue) = self.state.agent_fatigue.get(&ctx.agent_id) {
            if fatigue.auto_suspended {
                blocks.push(PolicyBlockReason::AgentAutoSuspended {
                    agent_id: ctx.agent_id.clone(),
                    consecutive_rejections: fatigue.consecutive_rejections,
                });
            } else if ctx.now_unix < fatigue.cooldown_until_unix {
                blocks.push(PolicyBlockReason::AgentCooldownActive {
                    agent_id: ctx.agent_id.clone(),
                    retry_after_unix: fatigue.cooldown_until_unix,
                });
            }
        }

        // 3. Hard Gas Fee Ceiling check (L2 max fee + estimated L1 data fee)
        let chain_entry = self.registry.find_chain(decoded.chain_id);
        let gas_check = limits::check_gas_ceiling(
            &decoded.gas,
            chain_entry.map(|c| c.max_total_fee_native_wei),
            &self.state.limits,
            decoded.chain_id,
            ctx.max_fee_usd_micros,
        );
        if let Some(block) = gas_check.block_reason {
            blocks.push(block);
        }
        if gas_check.high_gas_warning {
            warnings.push(RiskWarning::HighGasFee);
        }

        // 4. Intent-specific invariants, cumulative rolling limits, and anti-poisoning
        let mut poisoning_report: Option<AddressPoisoningReport> = None;
        let mut price_status = PriceSanityStatus::NotApplicable;

        match &decoded.action {
            DecodedAction::Intent(intent) => {
                // Swap-specific invariants
                if let SupportedIntent::ExactInputSwap {
                    recipient,
                    deadline,
                    minimum_out_atomic,
                    ..
                } = intent
                {
                    if *recipient != self.state.pocket_address {
                        blocks.push(PolicyBlockReason::SwapRecipientNotOwnPocket {
                            recipient: *recipient,
                            pocket: self.state.pocket_address,
                        });
                    }
                    if *deadline == 0 || *deadline <= ctx.now_unix {
                        blocks.push(PolicyBlockReason::SwapDeadlineExpired {
                            deadline: *deadline,
                            now: ctx.now_unix,
                        });
                    }
                    // Independent price-feed sanity check vs minimum_out
                    match ctx.oracle_expected_out_atomic {
                        None => {
                            price_status = PriceSanityStatus::PriceUnavailableFailClosed;
                            warnings.push(RiskWarning::PriceUnavailableFailClosed);
                            if self.state.limits.block_unpriced_tokens {
                                blocks.push(PolicyBlockReason::UnpricedTokenBlocked);
                            }
                        }
                        Some(oracle_out) => {
                            // Hard-clamp max_oracle_deviation_bps <= 5000 (50%) so misconfiguration
                            // can NEVER set min_acceptable = 0 and disable slippage protection!
                            let max_dev_bps = u128::from(self.state.max_oracle_deviation_bps.min(5_000));
                            let factor = 10_000u128.saturating_sub(max_dev_bps);
                            let min_acceptable = oracle_out
                                .as_u256()
                                .checked_mul(postkey_types::U256::from(factor))
                                .map(|v| AtomicAmount::from_u256(v / postkey_types::U256::from(10_000u64)))
                                .unwrap_or_else(|| {
                                    // Overflow-safe fail-closed fallback (NEVER drops to 0!)
                                    AtomicAmount::from_u256(
                                        (oracle_out.as_u256() / postkey_types::U256::from(10_000u64))
                                            .saturating_mul(postkey_types::U256::from(factor)),
                                    )
                                });
                            if *minimum_out_atomic < min_acceptable {
                                price_status = PriceSanityStatus::ExcessiveSlippage;
                                warnings.push(RiskWarning::HighSlippageVsOracle);
                                blocks.push(PolicyBlockReason::OracleSlippageHardBlocked {
                                    minimum_out_atomic: *minimum_out_atomic,
                                    oracle_expected_out_atomic: oracle_out,
                                });
                            } else {
                                price_status = PriceSanityStatus::VerifiedWithinBounds;
                            }
                        }
                    }
                }

                // Rolling cumulative limits in native asset units + supplementary USD cap
                let asset_in = intent.asset_in_id();
                let spend_amt = intent.spend_amount_atomic();
                limits::check_spend_limits(
                    &self.state.limits,
                    &self.state.spend_history,
                    decoded.chain_id,
                    &asset_in,
                    spend_amt,
                    ctx.spend_usd_micros,
                    ctx.now_unix,
                    &mut blocks,
                    &mut warnings,
                );

                // Anti-address-poisoning check for transfer recipients
                let recipient = intent.recipient();
                if matches!(
                    intent,
                    SupportedIntent::NativeTransfer { .. } | SupportedIntent::Erc20Transfer { .. }
                ) {
                    if self.state.external_vault_address == Some(recipient) {
                        warnings.push(RiskWarning::SelfTransferToExternalVault);
                    }
                    let report = poisoning::check_address_poisoning(
                        recipient,
                        ctx.recipient_ens.as_deref(),
                        &self.state.address_book,
                        self.state.external_vault_address,
                        &self.state.outbound_history,
                    );
                    if report.is_new_recipient {
                        warnings.push(RiskWarning::NewRecipient);
                    }
                    if report.poisoning_alert.is_some() {
                        warnings.push(RiskWarning::AddressPoisoningSuspected);
                    }
                    if report.homoglyph_or_confusable_name {
                        warnings.push(RiskWarning::HomoglyphOrConfusableName);
                    }
                    poisoning_report = Some(report);
                }
            }
            DecodedAction::ExactErc20Approve {
                asset_id,
                amount_atomic,
                is_zero_reset,
                ..
            } => {
                if !is_zero_reset {
                    if let Some(swap_ctx) = &ctx.eoa_swap_context {
                        if *amount_atomic > swap_ctx.amount_in_atomic {
                            blocks.push(PolicyBlockReason::ApprovalExceedsExactInput {
                                requested: *amount_atomic,
                                expected_max: swap_ctx.amount_in_atomic,
                            });
                        }
                    }
                    // Enforce single-tx + cumulative rolling spend limits on non-zero approvals too!
                    limits::check_spend_limits(
                        &self.state.limits,
                        &self.state.spend_history,
                        decoded.chain_id,
                        asset_id,
                        *amount_atomic,
                        ctx.spend_usd_micros,
                        ctx.now_unix,
                        &mut blocks,
                        &mut warnings,
                    );
                } else {
                    warnings.push(RiskWarning::UsdtLegacyZeroResetRequired);
                }
                if let Some(tok) = self.registry.find_token_by_asset_id(asset_id) {
                    if tok.transfer_profile == postkey_types::TransferProfile::UsdtLegacy
                        && !warnings.contains(&RiskWarning::UsdtLegacyZeroResetRequired)
                    {
                        warnings.push(RiskWarning::UsdtLegacyZeroResetRequired);
                    }
                }
            }
        }

        // Counterparty unverified contract warning
        if ctx.counterparty_is_contract == Some(true) && ctx.counterparty_verified == Some(false) {
            warnings.push(RiskWarning::UnverifiedContract);
        }

        // Deduplicate warnings cleanly while preserving order
        let mut dedup_warnings = Vec::new();
        for w in warnings {
            if !dedup_warnings.contains(&w) {
                dedup_warnings.push(w);
            }
        }

        display::build_display_model(
            &self.registry,
            &self.state,
            decoded,
            ctx,
            poisoning_report,
            price_status,
            dedup_warnings,
            blocks,
        )
    }
}

//! Three-Section Clear-Signing Display Model Builder (DESIGN.md §5.1).
//!
//! Strictly separates:
//! 1. `guaranteed_constraints` — derived SOLELY from locally decoded transaction bytes & signed registry.
//! 2. `estimated_checks` — simulation balance diff, independent price sanity check, poisoning & warnings.
//! 3. `untrusted_context` — agent name & sanitized `stated_reason`, visually muted & collapsed by default,
//!    plus plain `request_code` (explicitly marked `is_security_badge: false`).

use crate::poisoning::{format_middle_highlight_address, AddressPoisoningReport, ChunkedAddress};
use crate::{EvaluationContext, FrictionLevel, PolicyBlockReason, PolicyState, RiskWarning};
use postkey_evm::{DecodedAction, DecodedTransaction};
use postkey_types::{CanonicalTokenRegistry, SupportedIntent};
use serde::{Deserialize, Serialize};

/// Section 1: Guaranteed on-chain constraints derived strictly from local byte decoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuaranteedOnChainConstraints {
    pub action_label: String,
    pub chain_id: u64,
    pub chain_name: String,
    pub asset_in_symbol: String,
    pub asset_in_id: String,
    pub amount_in_formatted: String,
    pub amount_in_atomic: String,
    pub recipient_address: String,
    pub recipient_chunked: ChunkedAddress,
    pub recipient_label: String,
    pub asset_out_symbol: Option<String>,
    pub asset_out_id: Option<String>,
    pub minimum_out_formatted: Option<String>,
    pub minimum_out_atomic: Option<String>,
    pub deadline_unix: Option<u64>,
    pub swap_adapter_id: Option<String>,
    pub max_total_fee_native_formatted: String,
    pub max_total_fee_native_atomic: String,
    pub estimated_l1_data_fee_formatted: String,
    pub exact_approval_enforced: bool,
    pub swap_guard_enforced: bool,
    /// Full decimal string representation of 256-bit EVM / ERC-4337 nonce.
    pub nonce: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PriceSanityStatus {
    NotApplicable,
    VerifiedWithinBounds,
    PriceUnavailableFailClosed,
    ExcessiveSlippage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterpartyStatus {
    pub is_known_trusted: bool,
    pub is_new_recipient: bool,
    pub is_contract: Option<bool>,
    pub contract_verified: Option<bool>,
    pub age_days: Option<u64>,
}

/// Section 2: Estimated outcome & independent phone-side verification checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstimatedOutcomeAndChecks {
    pub simulation_balance_diff: Option<String>,
    pub simulation_block_ref: Option<String>,
    pub price_sanity_status: PriceSanityStatus,
    pub counterparty: CounterpartyStatus,
    pub poisoning_report: Option<AddressPoisoningReport>,
    pub warnings: Vec<RiskWarning>,
    pub block_reasons: Vec<PolicyBlockReason>,
    pub friction_level: FrictionLevel,
    /// Strictly `false` when ANY block reason exists — mobile UI MUST hide/disable Sign!
    pub can_sign: bool,
    pub residual_freeze_warning: Option<String>,
}

/// Section 3: Untrusted context from the proposing agent (collapsed & muted at bottom).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrustedAgentContext {
    pub agent_id: String,
    pub agent_name_sanitized: String,
    pub stated_reason_sanitized: Option<String>,
    /// Always `true` so UI renders agent text collapsed and visually muted.
    pub collapsed_by_default: bool,
    /// Plain UX correlation code between chat card and phone screen (ZERO security claims).
    pub request_code: String,
    /// Always `false` — never render a green security shield on the Request Code!
    pub is_security_badge: bool,
}

/// Complete 3-section clear-signing model sent over UniFFI to iOS SwiftUI & Android Compose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearSigningDisplayModel {
    pub guaranteed_constraints: GuaranteedOnChainConstraints,
    pub estimated_checks: EstimatedOutcomeAndChecks,
    pub untrusted_context: UntrustedAgentContext,
}

#[allow(clippy::too_many_arguments)]
pub fn build_display_model(
    registry: &CanonicalTokenRegistry,
    state: &PolicyState,
    decoded: &DecodedTransaction,
    ctx: &EvaluationContext,
    poisoning_report: Option<AddressPoisoningReport>,
    price_sanity_status: PriceSanityStatus,
    warnings: Vec<RiskWarning>,
    block_reasons: Vec<PolicyBlockReason>,
) -> ClearSigningDisplayModel {
    let chain_name = registry
        .find_chain(decoded.chain_id)
        .map(|c| c.name.clone())
        .unwrap_or_else(|| decoded.chain_id.display_name().to_string());
    let native_decimals = registry
        .find_native(decoded.chain_id)
        .map(|t| t.decimals)
        .unwrap_or(18);
    let native_symbol = registry
        .find_native(decoded.chain_id)
        .map(|t| t.symbol.clone())
        .unwrap_or_else(|| "ETH".to_string());

    let max_fee_fmt = format!(
        "{} {native_symbol}",
        decoded.gas.total_max_fee_wei.format_human(native_decimals)
    );
    let l1_fee_fmt = format!(
        "{} {native_symbol}",
        decoded
            .gas
            .estimated_l1_data_fee_wei
            .format_human(native_decimals)
    );

    let guaranteed = match &decoded.action {
        DecodedAction::Intent(SupportedIntent::NativeTransfer {
            chain_id,
            recipient,
            amount_atomic,
            ..
        }) => {
            let label = resolve_recipient_label(state, *recipient, false);
            GuaranteedOnChainConstraints {
                action_label: format!("Send {native_symbol}"),
                chain_id: chain_id.as_u64(),
                chain_name,
                asset_in_symbol: native_symbol.clone(),
                asset_in_id: postkey_types::CanonicalAssetId::native(*chain_id).to_string(),
                amount_in_formatted: amount_atomic.format_human(native_decimals),
                amount_in_atomic: amount_atomic.to_string(),
                recipient_address: recipient.to_checksum_hex(),
                recipient_chunked: format_middle_highlight_address(*recipient),
                recipient_label: label,
                asset_out_symbol: None,
                asset_out_id: None,
                minimum_out_formatted: None,
                minimum_out_atomic: None,
                deadline_unix: None,
                swap_adapter_id: None,
                max_total_fee_native_formatted: max_fee_fmt,
                max_total_fee_native_atomic: decoded.gas.total_max_fee_wei.to_string(),
                estimated_l1_data_fee_formatted: l1_fee_fmt,
                exact_approval_enforced: decoded.exact_approval_enforced,
                swap_guard_enforced: decoded.swap_guard_enforced,
                nonce: decoded.nonce.to_string(),
            }
        }
        DecodedAction::Intent(SupportedIntent::Erc20Transfer {
            chain_id,
            asset_id,
            recipient,
            amount_atomic,
            ..
        }) => {
            let tok = registry.find_token_by_asset_id(asset_id);
            let sym = tok.map(|t| t.symbol.clone()).unwrap_or_else(|| "UNKNOWN".into());
            let dec = tok.map(|t| t.decimals).unwrap_or(6);
            let label = resolve_recipient_label(state, *recipient, false);
            GuaranteedOnChainConstraints {
                action_label: format!("Send {sym}"),
                chain_id: chain_id.as_u64(),
                chain_name,
                asset_in_symbol: sym,
                asset_in_id: asset_id.to_string(),
                amount_in_formatted: amount_atomic.format_human(dec),
                amount_in_atomic: amount_atomic.to_string(),
                recipient_address: recipient.to_checksum_hex(),
                recipient_chunked: format_middle_highlight_address(*recipient),
                recipient_label: label,
                asset_out_symbol: None,
                asset_out_id: None,
                minimum_out_formatted: None,
                minimum_out_atomic: None,
                deadline_unix: None,
                swap_adapter_id: None,
                max_total_fee_native_formatted: max_fee_fmt,
                max_total_fee_native_atomic: decoded.gas.total_max_fee_wei.to_string(),
                estimated_l1_data_fee_formatted: l1_fee_fmt,
                exact_approval_enforced: decoded.exact_approval_enforced,
                swap_guard_enforced: decoded.swap_guard_enforced,
                nonce: decoded.nonce.to_string(),
            }
        }
        DecodedAction::Intent(SupportedIntent::ExactInputSwap {
            chain_id,
            asset_in,
            asset_out,
            amount_in_atomic,
            minimum_out_atomic,
            recipient,
            deadline,
            adapter,
            ..
        }) => {
            let tok_in = registry.find_token_by_asset_id(asset_in);
            let tok_out = registry.find_token_by_asset_id(asset_out);
            let sym_in = tok_in
                .map(|t| t.symbol.clone())
                .unwrap_or_else(|| "UNKNOWN".into());
            let dec_in = tok_in.map(|t| t.decimals).unwrap_or(6);
            let sym_out = tok_out
                .map(|t| t.symbol.clone())
                .unwrap_or_else(|| "UNKNOWN".into());
            let dec_out = tok_out.map(|t| t.decimals).unwrap_or(18);
            let label = resolve_recipient_label(state, *recipient, true);
            GuaranteedOnChainConstraints {
                action_label: format!("Swap {sym_in} → {sym_out}"),
                chain_id: chain_id.as_u64(),
                chain_name,
                asset_in_symbol: sym_in,
                asset_in_id: asset_in.to_string(),
                amount_in_formatted: amount_in_atomic.format_human(dec_in),
                amount_in_atomic: amount_in_atomic.to_string(),
                recipient_address: recipient.to_checksum_hex(),
                recipient_chunked: format_middle_highlight_address(*recipient),
                recipient_label: label,
                asset_out_symbol: Some(sym_out),
                asset_out_id: Some(asset_out.to_string()),
                minimum_out_formatted: Some(minimum_out_atomic.format_human(dec_out)),
                minimum_out_atomic: Some(minimum_out_atomic.to_string()),
                deadline_unix: Some(*deadline),
                swap_adapter_id: Some(adapter.adapter_id.clone()),
                max_total_fee_native_formatted: max_fee_fmt,
                max_total_fee_native_atomic: decoded.gas.total_max_fee_wei.to_string(),
                estimated_l1_data_fee_formatted: l1_fee_fmt,
                exact_approval_enforced: decoded.exact_approval_enforced,
                swap_guard_enforced: decoded.swap_guard_enforced,
                nonce: decoded.nonce.to_string(),
            }
        }
        DecodedAction::ExactErc20Approve {
            chain_id,
            asset_id,
            spender,
            amount_atomic,
            is_zero_reset,
            ..
        } => {
            let tok = registry.find_token_by_asset_id(asset_id);
            let sym = tok.map(|t| t.symbol.clone()).unwrap_or_else(|| "UNKNOWN".into());
            let dec = tok.map(|t| t.decimals).unwrap_or(6);
            let action_label = if *is_zero_reset {
                format!("Reset {sym} Allowance to 0 (USDT Safety)")
            } else {
                format!("Exact Approve {sym} for Swap")
            };
            GuaranteedOnChainConstraints {
                action_label,
                chain_id: chain_id.as_u64(),
                chain_name,
                asset_in_symbol: sym,
                asset_in_id: asset_id.to_string(),
                amount_in_formatted: amount_atomic.format_human(dec),
                amount_in_atomic: amount_atomic.to_string(),
                recipient_address: spender.to_checksum_hex(),
                recipient_chunked: format_middle_highlight_address(*spender),
                recipient_label: "Pinned Swap Adapter Allowance Target".to_string(),
                asset_out_symbol: None,
                asset_out_id: None,
                minimum_out_formatted: None,
                minimum_out_atomic: None,
                deadline_unix: None,
                swap_adapter_id: None,
                max_total_fee_native_formatted: max_fee_fmt,
                max_total_fee_native_atomic: decoded.gas.total_max_fee_wei.to_string(),
                estimated_l1_data_fee_formatted: l1_fee_fmt,
                exact_approval_enforced: true,
                swap_guard_enforced: false,
                nonce: decoded.nonce.to_string(),
            }
        }
    };

    let can_sign = block_reasons.is_empty();
    let friction_level = if !can_sign {
        FrictionLevel::HardBlocked
    } else if warnings.iter().any(|w| {
        matches!(
            w,
            RiskWarning::NewRecipient
                | RiskWarning::UnverifiedContract
                | RiskWarning::PriceUnavailableFailClosed
                | RiskWarning::AddressPoisoningSuspected
                | RiskWarning::HomoglyphOrConfusableName
                | RiskWarning::HighSlippageVsOracle
                | RiskWarning::HighGasFee
        )
    }) {
        FrictionLevel::ElevatedConfirmBiometric
    } else {
        FrictionLevel::StandardBiometric
    };

    let is_known_trusted = poisoning_report
        .as_ref()
        .map(|r| r.is_known_trusted)
        .unwrap_or(true);
    let is_new_recipient = poisoning_report
        .as_ref()
        .map(|r| r.is_new_recipient)
        .unwrap_or(false);

    let estimated_checks = EstimatedOutcomeAndChecks {
        simulation_balance_diff: ctx
            .simulation_balance_diff
            .as_deref()
            .map(|s| sanitize_untrusted_text(s, 240))
            .filter(|s| !s.is_empty()),
        simulation_block_ref: ctx
            .simulation_block_ref
            .as_deref()
            .map(|s| sanitize_untrusted_text(s, 96))
            .filter(|s| !s.is_empty()),
        price_sanity_status,
        counterparty: CounterpartyStatus {
            is_known_trusted,
            is_new_recipient,
            is_contract: ctx.counterparty_is_contract,
            contract_verified: ctx.counterparty_verified,
            age_days: ctx.counterparty_age_days,
        },
        poisoning_report,
        warnings,
        block_reasons,
        friction_level,
        can_sign,
        residual_freeze_warning: state.freeze.residual_risk_warning(),
    };

    let untrusted_context = UntrustedAgentContext {
        agent_id: sanitize_untrusted_text(&ctx.agent_id, 64),
        agent_name_sanitized: sanitize_untrusted_text(&ctx.agent_name, 64),
        stated_reason_sanitized: ctx
            .stated_reason
            .as_deref()
            .map(|r| sanitize_untrusted_text(r, 160))
            .filter(|s| !s.is_empty()),
        collapsed_by_default: true,
        request_code: sanitize_untrusted_text(&ctx.request_code, 32),
        is_security_badge: false,
    };

    ClearSigningDisplayModel {
        guaranteed_constraints: guaranteed,
        estimated_checks,
        untrusted_context,
    }
}

fn resolve_recipient_label(
    state: &PolicyState,
    recipient: postkey_types::Address,
    is_swap: bool,
) -> String {
    if recipient == state.pocket_address {
        return if is_swap {
            "Own Agent Pocket (Swap Return)".to_string()
        } else {
            "Own Agent Pocket".to_string()
        };
    }
    if state.external_vault_address == Some(recipient) {
        return "Own External Vault (Self-Transfer)".to_string();
    }
    if let Some(entry) = state.address_book.iter().find(|e| e.address == recipient) {
        return entry.label.clone();
    }
    if state
        .outbound_history
        .iter()
        .any(|h| h.recipient == recipient)
    {
        return "Previous Outbound Recipient".to_string();
    }
    "New Unsaved Address".to_string()
}

/// Sanitize untrusted agent strings (name, `stated_reason`, etc.) so they can NEVER
/// inject BiDi overrides, control chars, newlines, or mimic system security alerts.
pub fn sanitize_untrusted_text(input: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(input.len().min(max_chars));
    let mut char_count = 0usize;
    let mut prev_space = true;
    for ch in input.chars() {
        // Strip control characters, BiDi overrides, zero-width chars, Unicode Tag smuggling block,
        // variation selectors, and alert/status emojis so agent text cannot mimic system UI badges.
        if ch.is_control()
            || matches!(
                ch,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{2600}'..='\u{27BF}' // misc symbols & dingbats (⚠️, ✅, ❌, etc.)
                    | '\u{FE00}'..='\u{FE0F}' // variation selectors
                    | '\u{FEFF}'
                    | '\u{1F300}'..='\u{1FAFF}' // emoji blocks (🛡️, 🚨, 🔒, etc.)
                    | '\u{E0000}'..='\u{E007F}' // Unicode Tags smuggling block
                    | '\u{E0100}'..='\u{E01EF}' // variation selectors supplement
            )
        {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                cleaned.push(' ');
                char_count += 1;
                prev_space = true;
            }
        } else {
            cleaned.push(ch);
            char_count += 1;
            prev_space = false;
        }
        if char_count >= max_chars {
            break;
        }
    }
    cleaned.trim().to_string()
}

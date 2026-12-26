//! Cumulative rolling spend limits (native asset units + supplementary USD cap)
//! and hard gas fee ceiling verification (L2 execution + estimated L1 data fee).

use crate::{PolicyBlockReason, RiskWarning};
use postkey_evm::EvmGasBreakdown;
use postkey_types::{AtomicAmount, CanonicalAssetId, ChainId, UsdMicros};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Record of an approved/committed spend tracked locally on the phone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendRecord {
    pub chain_id: ChainId,
    pub asset_id: CanonicalAssetId,
    pub amount_atomic: AtomicAmount,
    pub usd_micros: Option<UsdMicros>,
    pub timestamp: u64,
}

/// Phone-authoritative spending and gas ceiling configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitConfig {
    /// Rolling window duration in seconds (default 86,400 = 24 hours).
    pub rolling_window_secs: u64,
    /// Per-asset cumulative rolling limit in NATIVE atomic units (oracle-independent!).
    pub rolling_native_limits: BTreeMap<CanonicalAssetId, AtomicAmount>,
    /// Supplementary cumulative rolling USD cap across all assets (prevents `$49 x 20` smurfing).
    pub rolling_usd_limit: UsdMicros,
    /// Single-transaction USD ceiling.
    pub single_tx_usd_limit: UsdMicros,
    /// Hard USD ceiling on total max gas fee (L2 + L1 data fee).
    pub max_fee_usd_limit: UsdMicros,
    /// Optional per-chain override for hard native gas fee ceiling in wei.
    pub per_chain_max_fee_wei: BTreeMap<ChainId, AtomicAmount>,
    /// If true, unpriced tokens are hard-blocked; if false (default), fail-closed to highest friction.
    pub block_unpriced_tokens: bool,
}

impl Default for LimitConfig {
    fn default() -> Self {
        Self {
            rolling_window_secs: 86_400,
            rolling_native_limits: BTreeMap::new(),
            rolling_usd_limit: UsdMicros::from_whole_usd(500),
            single_tx_usd_limit: UsdMicros::from_whole_usd(250),
            max_fee_usd_limit: UsdMicros::from_whole_usd(15),
            per_chain_max_fee_wei: BTreeMap::new(),
            block_unpriced_tokens: false,
        }
    }
}

pub struct GasCeilingCheck {
    pub block_reason: Option<PolicyBlockReason>,
    pub high_gas_warning: bool,
}

/// Enforce hard gas fee ceiling over `(L2 max fee + estimated L1 data fee)` in BOTH
/// native wei and USD.
pub fn check_gas_ceiling(
    gas: &EvmGasBreakdown,
    registry_chain_ceiling_wei: Option<AtomicAmount>,
    limits: &LimitConfig,
    chain_id: ChainId,
    fee_usd_micros: Option<UsdMicros>,
) -> GasCeilingCheck {
    // Pick the STRICTEST native ceiling between registry default and user local override
    let effective_ceiling_wei = match (
        registry_chain_ceiling_wei,
        limits.per_chain_max_fee_wei.get(&chain_id).copied(),
    ) {
        (Some(reg), Some(user)) => Some(reg.min(user)),
        (Some(reg), None) => Some(reg),
        (None, Some(user)) => Some(user),
        (None, None) => None,
    };

    if let Some(ceiling) = effective_ceiling_wei {
        if gas.total_max_fee_wei > ceiling {
            return GasCeilingCheck {
                block_reason: Some(PolicyBlockReason::GasCeilingNativeExceeded {
                    total_max_fee_wei: gas.total_max_fee_wei,
                    ceiling_wei: ceiling,
                }),
                high_gas_warning: true,
            };
        }
    }

    let mut high_gas_warning = false;
    if let Some(fee_usd) = fee_usd_micros {
        if fee_usd > limits.max_fee_usd_limit {
            return GasCeilingCheck {
                block_reason: Some(PolicyBlockReason::GasCeilingUsdExceeded {
                    fee_usd_micros: fee_usd,
                    ceiling_usd_micros: limits.max_fee_usd_limit,
                }),
                high_gas_warning: true,
            };
        }
        // Warn if fee exceeds 50% of ceiling (overflow-safe; avoid false alert on $0 ceiling)
        if limits.max_fee_usd_limit > UsdMicros::ZERO
            && fee_usd.as_u128().saturating_mul(2) >= limits.max_fee_usd_limit.as_u128()
        {
            high_gas_warning = true;
        }
    }

    GasCeilingCheck {
        block_reason: None,
        high_gas_warning,
    }
}

/// Check cumulative rolling limits in native asset units AND supplementary USD cap.
#[allow(clippy::too_many_arguments)]
pub fn check_spend_limits(
    limits: &LimitConfig,
    history: &[SpendRecord],
    chain_id: ChainId,
    asset_id: &CanonicalAssetId,
    proposed_atomic: AtomicAmount,
    proposed_usd: Option<UsdMicros>,
    now_unix: u64,
    blocks: &mut Vec<PolicyBlockReason>,
    warnings: &mut Vec<RiskWarning>,
) {
    let cutoff = now_unix.saturating_sub(limits.rolling_window_secs);

    // 1. Cumulative rolling limit in NATIVE asset units (works even with zero price oracle!)
    if let Some(&native_limit) = limits.rolling_native_limits.get(asset_id) {
        let mut rolling_native = AtomicAmount::ZERO;
        for rec in history {
            if rec.timestamp >= cutoff && rec.chain_id == chain_id && &rec.asset_id == asset_id {
                rolling_native = rolling_native
                    .checked_add(rec.amount_atomic)
                    .unwrap_or(AtomicAmount::MAX);
            }
        }
        let projected = rolling_native
            .checked_add(proposed_atomic)
            .unwrap_or(AtomicAmount::MAX);
        if projected > native_limit {
            blocks.push(PolicyBlockReason::RollingNativeLimitExceeded {
                asset_id: asset_id.clone(),
                projected_atomic: projected,
                limit_atomic: native_limit,
            });
        }
    }

    // 2. Supplementary USD single-tx + cumulative rolling USD cap (blocks `$49 x 20` smurfing)
    match proposed_usd {
        None => {
            // Unpriced/illiquid token -> ALWAYS fail closed to highest friction (or block if configured)
            warnings.push(RiskWarning::PriceUnavailableFailClosed);
            if limits.block_unpriced_tokens {
                blocks.push(PolicyBlockReason::UnpricedTokenBlocked);
            }
        }
        Some(usd) => {
            if usd > limits.single_tx_usd_limit {
                blocks.push(PolicyBlockReason::SingleTxUsdLimitExceeded {
                    amount_usd_micros: usd,
                    limit_usd_micros: limits.single_tx_usd_limit,
                });
            }
            let mut rolling_usd = UsdMicros::ZERO;
            for rec in history {
                if rec.timestamp >= cutoff {
                    if let Some(rec_usd) = rec.usd_micros {
                        rolling_usd = rolling_usd
                            .checked_add(rec_usd)
                            .unwrap_or(UsdMicros::from_micros(u128::MAX));
                    }
                }
            }
            let projected_usd = rolling_usd
                .checked_add(usd)
                .unwrap_or(UsdMicros::from_micros(u128::MAX));
            if projected_usd > limits.rolling_usd_limit {
                blocks.push(PolicyBlockReason::RollingUsdLimitExceeded {
                    projected_usd_micros: projected_usd,
                    limit_usd_micros: limits.rolling_usd_limit,
                });
            }
        }
    }
}

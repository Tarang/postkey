//! Offline-capable Local Panic Freeze, residual risk tracking for already-broadcast
//! transactions, and per-agent anti-fatigue exponential cooldown / auto-suspend.

use postkey_types::ChainId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingBroadcastTx {
    pub chain_id: ChainId,
    pub tx_hash: String,
    pub nonce: u64,
    pub broadcast_at: u64,
}

/// Phone-local Panic Freeze state (enforced 100% offline before any signing!).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FreezeState {
    pub frozen: bool,
    pub reason: Option<String>,
    pub frozen_at: Option<u64>,
    /// Already-broadcast pending transactions that CANNOT be recalled by freezing alone
    /// without on-chain nonce replacement — surfaced as an explicit residual risk warning!
    pub pending_broadcast_txs: Vec<PendingBroadcastTx>,
}

impl FreezeState {
    pub fn set_frozen(&mut self, frozen: bool, reason: Option<String>, now_unix: u64) {
        self.frozen = frozen;
        if frozen {
            self.reason = reason;
            self.frozen_at = Some(now_unix);
        } else {
            self.reason = None;
            self.frozen_at = None;
        }
    }

    pub fn record_pending_tx(&mut self, tx: PendingBroadcastTx) {
        if !self
            .pending_broadcast_txs
            .iter()
            .any(|p| p.tx_hash.eq_ignore_ascii_case(&tx.tx_hash))
        {
            self.pending_broadcast_txs.push(tx);
        }
    }

    pub fn clear_pending_tx(&mut self, tx_hash: &str) {
        self.pending_broadcast_txs
            .retain(|p| !p.tx_hash.eq_ignore_ascii_case(tx_hash));
    }

    pub fn residual_risk_warning(&self) -> Option<String> {
        if self.frozen && !self.pending_broadcast_txs.is_empty() {
            Some(format!(
                "Wallet is frozen for new approvals, but {} already-broadcast transaction(s) remain pending on-chain and require manual nonce replacement to cancel.",
                self.pending_broadcast_txs.len()
            ))
        } else {
            None
        }
    }
}

/// Anti-fatigue state tracking consecutive user rejections per agent client.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AgentFatigueState {
    pub consecutive_rejections: u32,
    pub cooldown_until_unix: u64,
    pub auto_suspended: bool,
}

impl AgentFatigueState {
    /// Base cooldown after 1st rejection: 30 seconds, doubling each rejection up to 1 hour.
    pub const BASE_COOLDOWN_SECS: u64 = 30;
    pub const MAX_COOLDOWN_SECS: u64 = 3600;
    /// Auto-suspend client after 3 consecutive rejections until owner manually unmutes/resets.
    pub const AUTO_SUSPEND_THRESHOLD: u32 = 3;

    pub fn record_rejection(&mut self, now_unix: u64) {
        self.consecutive_rejections = self.consecutive_rejections.saturating_add(1);
        let shift = self.consecutive_rejections.saturating_sub(1).min(10);
        let backoff = Self::BASE_COOLDOWN_SECS
            .saturating_mul(1u64 << shift)
            .min(Self::MAX_COOLDOWN_SECS);
        self.cooldown_until_unix = now_unix.saturating_add(backoff);
        if self.consecutive_rejections >= Self::AUTO_SUSPEND_THRESHOLD {
            self.auto_suspended = true;
        }
    }

    pub fn reset(&mut self) {
        self.consecutive_rejections = 0;
        self.cooldown_until_unix = 0;
        self.auto_suspended = false;
    }
}

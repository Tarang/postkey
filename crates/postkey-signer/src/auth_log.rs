//! Hash-chained local authorization log & Worker signed-head sync verifier.

use crate::composite_sig::{verify_composite_signature_b64u, CompositePublicKey};
use crate::SignerError;
use postkey_types::{
    domain, to_canonical_cbor, ApprovalState, AuthLogEntry, SignedLogHead, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 32 zero bytes hex-encoded as the genesis `prev_hash_hex`.
pub const GENESIS_PREV_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthLogEventInput {
    pub timestamp: u64,
    pub device_id: String,
    pub event_type: String,
    pub approval_id: Option<String>,
    pub chain_id: Option<u64>,
    pub tx_hash: Option<String>,
    pub state: Option<ApprovalState>,
    pub detail: Option<String>,
}

#[derive(Debug, Serialize)]
struct AuthLogHashPreimage<'a> {
    approval_id: &'a Option<String>,
    chain_id: Option<u64>,
    detail: &'a Option<String>,
    device_id: &'a str,
    domain: &'a str,
    event_type: &'a str,
    prev_hash_hex: &'a str,
    seq: u64,
    state: Option<ApprovalState>,
    timestamp: u64,
    tx_hash: &'a Option<String>,
    version: &'a str,
}

#[derive(Debug, Serialize)]
struct WorkerLogHeadTranscript<'a> {
    domain: &'a str,
    event_hash: &'a str,
    seq: u64,
    version: &'a str,
    worker_id: &'a str,
}

/// Append-only hash-chained local authorization log stored on the phone.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthLog {
    entries: Vec<AuthLogEntry>,
}

impl AuthLog {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn from_entries(entries: Vec<AuthLogEntry>) -> Result<Self, SignerError> {
        verify_auth_log_chain(&entries)?;
        Ok(Self { entries })
    }

    pub fn entries(&self) -> &[AuthLogEntry] {
        &self.entries
    }

    pub fn latest_entry(&self) -> Option<&AuthLogEntry> {
        self.entries.last()
    }

    pub fn append(&mut self, input: AuthLogEventInput) -> Result<AuthLogEntry, SignerError> {
        let (seq, prev_hash_hex) = match self.entries.last() {
            Some(last) => {
                let next_seq = last
                    .seq
                    .checked_add(1)
                    .ok_or_else(|| SignerError::AuthLogIntegrity("auth log sequence overflow".into()))?;
                (next_seq, last.entry_hash_hex.clone())
            }
            None => (1, GENESIS_PREV_HASH_HEX.to_string()),
        };
        let entry_hash_hex = compute_entry_hash(seq, &prev_hash_hex, &input)?;
        let entry = AuthLogEntry {
            seq,
            timestamp: input.timestamp,
            device_id: input.device_id,
            event_type: input.event_type,
            approval_id: input.approval_id,
            chain_id: input.chain_id,
            tx_hash: input.tx_hash,
            state: input.state,
            detail: input.detail,
            prev_hash_hex,
            entry_hash_hex,
        };
        self.entries.push(entry.clone());
        Ok(entry)
    }

    pub fn verify_chain(&self) -> Result<(), SignerError> {
        verify_auth_log_chain(&self.entries)
    }

    /// Verify a Worker `SignedLogHead` using the pinned Worker composite public key,
    /// enforcing monotonic sequence (no rollback) AND same-sequence fork/equivocation rejection!
    pub fn verify_worker_head(
        head: &SignedLogHead,
        worker_id: &str,
        worker_pk: &CompositePublicKey,
        last_seen_worker_seq: u64,
        last_seen_event_hash: Option<&str>,
    ) -> Result<(), SignerError> {
        if head.seq < last_seen_worker_seq {
            return Err(SignerError::AuthLogIntegrity(format!(
                "Worker log head rollback detected: head.seq={} < last_seen={last_seen_worker_seq}",
                head.seq
            )));
        }
        if head.seq == last_seen_worker_seq {
            if let Some(prev_hash) = last_seen_event_hash {
                if !prev_hash.eq_ignore_ascii_case(&head.event_hash) {
                    return Err(SignerError::AuthLogIntegrity(format!(
                        "Worker log head equivocation/fork detected at seq {}: expected {prev_hash}, got {}",
                        head.seq, head.event_hash
                    )));
                }
            }
        }
        let transcript = WorkerLogHeadTranscript {
            domain: domain::AUTH_LOG_HEAD,
            event_hash: &head.event_hash,
            seq: head.seq,
            version: PROTOCOL_VERSION,
            worker_id,
        };
        let cbor = to_canonical_cbor(&transcript)?;
        verify_composite_signature_b64u(worker_pk, &cbor, &head.worker_signature)
    }
}

pub fn verify_auth_log_chain(entries: &[AuthLogEntry]) -> Result<(), SignerError> {
    let mut expected_prev = GENESIS_PREV_HASH_HEX.to_string();
    for (idx, entry) in entries.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if entry.seq != expected_seq {
            return Err(SignerError::AuthLogIntegrity(format!(
                "non-monotonic sequence at index {idx}: expected {expected_seq}, got {}",
                entry.seq
            )));
        }
        if entry.prev_hash_hex != expected_prev {
            return Err(SignerError::AuthLogIntegrity(format!(
                "broken prev_hash link at seq {}",
                entry.seq
            )));
        }
        let input = AuthLogEventInput {
            timestamp: entry.timestamp,
            device_id: entry.device_id.clone(),
            event_type: entry.event_type.clone(),
            approval_id: entry.approval_id.clone(),
            chain_id: entry.chain_id,
            tx_hash: entry.tx_hash.clone(),
            state: entry.state,
            detail: entry.detail.clone(),
        };
        let recomputed = compute_entry_hash(entry.seq, &entry.prev_hash_hex, &input)?;
        if recomputed != entry.entry_hash_hex {
            return Err(SignerError::AuthLogIntegrity(format!(
                "tampered entry_hash at seq {}",
                entry.seq
            )));
        }
        expected_prev = entry.entry_hash_hex.clone();
    }
    Ok(())
}

fn compute_entry_hash(
    seq: u64,
    prev_hash_hex: &str,
    input: &AuthLogEventInput,
) -> Result<String, SignerError> {
    let preimage = AuthLogHashPreimage {
        approval_id: &input.approval_id,
        chain_id: input.chain_id,
        detail: &input.detail,
        device_id: &input.device_id,
        domain: domain::AUTH_LOG_ENTRY,
        event_type: &input.event_type,
        prev_hash_hex,
        seq,
        state: input.state,
        timestamp: input.timestamp,
        tx_hash: &input.tx_hash,
        version: PROTOCOL_VERSION,
    };
    let cbor = to_canonical_cbor(&preimage)?;
    Ok(hex::encode(Sha256::digest(&cbor)))
}

//! Canonical `postkey/v1` wire messages, transcripts, envelopes, and REST DTOs.

use crate::{Address, ApprovalState, AtomicAmount, ChainId, PocketMode, SupportedIntent};
use serde::{Deserialize, Serialize};

/// Canonical AAD bound into every HPKE/X-Wing approval envelope (deterministic CBOR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeAad {
    pub approval_id: String,
    pub device_id: String,
    pub domain: String,
    pub expires_at: u64,
    pub sequence: u64,
    pub version: String,
    pub worker_id: String,
}

/// Canonical transcript signed by the device (`X-Postkey-Signature`) for `/v1/device/*` HTTP calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceHttpTranscript {
    #[serde(with = "serde_bytes_vec")]
    pub body_sha256: Vec<u8>,
    pub device_id: String,
    pub domain: String,
    pub method: String,
    pub nonce: String,
    /// Canonical path including query string (`pathname + search`, e.g. `/v1/device/events?since_seq=0`).
    pub path_and_query: String,
    pub ts: u64,
    pub version: String,
    pub worker_id: String,
}

/// Canonical transcript signed by the Worker for approval payloads sent to the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerApprovalTranscript {
    pub approval_id: String,
    pub chain_id: u64,
    pub device_id: String,
    pub domain: String,
    pub expires_at: u64,
    #[serde(with = "serde_bytes_vec")]
    pub payload_sha256: Vec<u8>,
    pub sequence: u64,
    pub version: String,
    pub worker_id: String,
}

/// Canonical salt object for deriving the Pairing QR `mac_key` (authenticates `expires_at` & `worker_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingMacSalt {
    pub expires_at: u64,
    pub pairing_nonce: String,
    pub worker_id: String,
}

/// Canonical payload MACed by `bootstrap_mac` in `POST /v1/device/pair/challenge`.
/// Aligned byte-for-byte with Worker (`worker/src/crypto/pq.ts`):
/// - Pubkeys are CBOR byte strings (`Uint8Array` / major type 2)
/// - EVM addresses & salt are lowercase hex strings
/// - Optional Smart Account fields omitted from CBOR when `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingBootstrapPayload {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub account_salt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub backup_owner: Option<String>,
    #[serde(with = "serde_bytes_vec")]
    pub device_auth_pub_ed25519: Vec<u8>,
    #[serde(with = "serde_bytes_vec")]
    pub device_auth_pub_mldsa65: Vec<u8>,
    pub device_id: String,
    #[serde(with = "serde_bytes_vec")]
    pub device_kem_pub_mlkem768: Vec<u8>,
    #[serde(with = "serde_bytes_vec")]
    pub device_kem_pub_x25519: Vec<u8>,
    pub domain: String,
    pub expires_at: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub factory_address: Option<String>,
    pub pairing_nonce: String,
    /// Lowercase `0x`-prefixed hex address.
    pub pocket_address: String,
    pub pocket_mode: PocketMode,
    #[serde(with = "serde_bytes_vec")]
    pub pocket_pub_key: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub recovery_delay: Option<u64>,
    pub worker_id: String,
}

/// Canonical Worker challenge transcript signed during `/v1/device/pair/challenge`
/// (`domain: "postkey/v1/pair-worker-challenge"`, aligned byte-for-byte with Worker).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingChallengeTranscript {
    pub device_id: String,
    #[serde(with = "serde_bytes_vec")]
    pub device_pub_bundle_sha256: Vec<u8>,
    pub domain: String,
    pub expires_at: u64,
    pub pairing_nonce: String,
    pub version: String,
    pub worker_challenge_nonce: String,
    pub worker_id: String,
}

/// Canonical wallet Proof-of-Possession transcript signed by the pocket spending key
/// during `/v1/device/pair/confirm` (`domain: "postkey/v1/pair-pop"`, aligned byte-for-byte with Worker).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingPopTranscript {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub account_salt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub backup_owner: Option<String>,
    pub device_id: String,
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub factory_address: Option<String>,
    pub pairing_nonce: String,
    /// Lowercase `0x`-prefixed hex address.
    pub pocket_address: String,
    pub pocket_mode: PocketMode,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub recovery_delay: Option<u64>,
    pub worker_challenge_nonce: String,
    pub worker_id: String,
}

/// HPKE/X-Wing sealed approval envelope delivered to the phone via inbox / approval fetch.
/// Field names aligned byte-for-byte with Worker (`#10`/`#24`/`#25`), iOS, and Android.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedApprovalEnvelope {
    pub suite: String,
    pub version: String,
    pub worker_id: String,
    pub device_id: String,
    pub approval_id: String,
    pub chain_id: u64,
    pub sequence: u64,
    pub expires_at: u64,
    pub kem_key_version: u32,
    /// 16-byte CSPRNG per-envelope salt (base64url no-pad) bound into HPKE `info`.
    pub envelope_salt: String,
    /// 1120-byte X-Wing ciphertext `mlkem768_ct(1088) || x25519_eph_pk(32)` (base64url no-pad).
    pub enc_ct: String,
    /// AES-256-GCM ciphertext + 16B tag (base64url no-pad) over canonical CBOR `DecryptedApprovalPayload`.
    pub ciphertext: String,
    /// 3373-byte Worker LAMPS composite signature (base64url no-pad) over Encrypt-then-Sign `WorkerApprovalTranscript`.
    pub worker_signature: String,
}

/// Transaction payload kind contained inside a decrypted approval envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxEnvelopeKind {
    Eip1559,
    Erc4337V07,
}

/// Plaintext payload decrypted inside the phone's `DeviceIdentityHandle`.
///
/// The phone MUST decode `unsigned_tx_bytes_hex` locally to build the clear-signing
/// display model — `stated_reason` and `agent_name` are strictly untrusted context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecryptedApprovalPayload {
    pub approval_id: String,
    pub quote_id: String,
    pub request_code: String,
    pub chain_id: ChainId,
    pub tx_kind: TxEnvelopeKind,
    /// Exact unsigned EIP-1559 RLP bytes (hex `0x...`) or canonical JSON/CBOR `PackedUserOperation` bytes (hex `0x...`).
    pub unsigned_tx_bytes_hex: String,
    /// Worker-proposed intent (cross-checked against locally decoded bytes; never trusted blindly!).
    pub proposed_intent: SupportedIntent,
    /// Estimated L1 rollup data fee in native wei (added to L2 max gas fee).
    pub estimated_l1_data_fee_wei: AtomicAmount,
    /// Untrusted agent identity metadata (collapsed & muted in clear-signing UI).
    pub agent_id: String,
    pub agent_name: String,
    pub stated_reason: Option<String>,
    pub sequence: u64,
    pub expires_at: u64,
}

/// Offline Recovery Kit (`postkey-recovery/v1`) format with Argon2id KDF parameters authenticated in AAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryKitV1 {
    pub format: String,
    pub kdf: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64u: String,
    pub nonce_b64u: String,
    pub pocket_address: Address,
    pub pocket_mode: PocketMode,
    pub ciphertext_b64u: String,
}

/// Canonical CBOR AAD bound into AES-256-GCM encryption of `RecoveryKitV1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryAad {
    pub domain: String,
    pub format: String,
    pub kdf: String,
    pub m_cost_kib: u32,
    pub p_cost: u32,
    pub pocket_address: Address,
    pub pocket_mode: PocketMode,
    #[serde(with = "serde_bytes_vec")]
    pub salt: Vec<u8>,
    pub t_cost: u32,
}

/// Hash-chained operational / authorization log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthLogEntry {
    pub seq: u64,
    pub timestamp: u64,
    pub device_id: String,
    pub event_type: String,
    pub approval_id: Option<String>,
    pub chain_id: Option<u64>,
    pub tx_hash: Option<String>,
    pub state: Option<ApprovalState>,
    pub detail: Option<String>,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
}

/// Signed head of a hash-chained event log (for Worker <-> Phone head sync).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedLogHead {
    pub seq: u64,
    pub event_hash: String,
    pub worker_signature: String,
}

// ---------------------------------------------------------------------------
// Agent / CLI REST DTOs (aligned with Worker contract #10 / #13)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerErrorBody {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub retryable: Option<bool>,
    #[serde(default)]
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerErrorEnvelope {
    pub error: WorkerErrorBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortfolioTokenBalance {
    pub asset_id: String,
    pub symbol: String,
    pub decimals: u8,
    pub balance: String,
    pub balance_atomic: String,
    #[serde(default, alias = "usd_estimate")]
    pub usd_value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortfolioChainEntry {
    pub chain: String,
    pub chain_id: u64,
    pub native: PortfolioTokenBalance,
    pub tokens: Vec<PortfolioTokenBalance>,
    pub dust_token_count: u64,
    pub unknown_token_count: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortfolioResponse {
    #[serde(default)]
    pub pocket_id: Option<String>,
    #[serde(default)]
    pub pocket_address: Option<String>,
    #[serde(default)]
    pub pocket_mode: Option<PocketMode>,
    pub frozen: bool,
    pub chains: Vec<PortfolioChainEntry>,
}

fn deserialize_opt_contract_verified<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{Error, Visitor};
    use std::fmt;

    struct OptContractVerifiedVisitor;

    impl<'de> Visitor<'de> for OptContractVerifiedVisitor {
        type Value = Option<String>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a string enum, boolean, or null for contract_verified")
        }

        fn visit_none<E: Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> Result<Self::Value, D2::Error> {
            deserializer.deserialize_any(self)
        }

        fn visit_bool<E: Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Some(if v { "verified" } else { "unverified" }.to_string()))
        }

        fn visit_str<E: Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_string<E: Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(Some(v))
        }
    }

    deserializer.deserialize_option(OptContractVerifiedVisitor)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectResponse {
    pub chain: String,
    pub chain_id: u64,
    pub target: String,
    pub recipient_type: String,
    #[serde(default)]
    pub recipient_status: Option<String>,
    pub in_address_book: bool,
    pub is_external_vault: bool,
    #[serde(default)]
    pub is_self_pocket: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_contract_verified")]
    pub contract_verified: Option<String>,
    #[serde(default)]
    pub canonical_token_symbol: Option<String>,
    #[serde(default)]
    pub sanitized_label: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteRequest {
    pub action: String, // "transfer" | "swap"
    pub chain: String,
    pub asset_in: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_out: Option<String>,
    pub amount_in: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slippage_bps: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteResponse {
    pub quote_id: String,
    pub action: String,
    pub chain: String,
    pub chain_id: u64,
    pub pocket_address: String,
    pub intent: SupportedIntent,
    pub amount_in: String,
    pub amount_in_atomic: String,
    #[serde(default)]
    pub expected_out: Option<String>,
    #[serde(default)]
    pub expected_out_atomic: Option<String>,
    #[serde(default)]
    pub minimum_out: Option<String>,
    #[serde(default)]
    pub minimum_out_atomic: Option<String>,
    pub estimated_fee_native: String,
    pub estimated_fee_native_atomic: String,
    pub estimated_fee_usd: String,
    pub max_total_fee_native_atomic: String,
    #[serde(default)]
    pub swap_adapter: Option<String>,
    #[serde(default)]
    pub deadline: Option<u64>,
    pub expires_at: u64,
    pub expires_in: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub execution_payload_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalCreateRequest {
    pub quote_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalResponse {
    pub approval_id: String,
    pub quote_id: String,
    pub request_code: String,
    pub state: ApprovalState,
    pub chain: String,
    pub chain_id: u64,
    pub action: String,
    #[serde(default)]
    pub summary: Option<serde_json::Value>,
    pub poll_after_ms: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub tx_hash: Option<String>,
    #[serde(default)]
    pub explorer_url: Option<String>,
    #[serde(default)]
    pub block_number: Option<u64>,
    #[serde(default)]
    pub confirmations: Option<u64>,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub updated_at: Option<u64>,
    #[serde(default)]
    pub event_seq: Option<u64>,
}

/// Helper module so `Vec<u8>` serializes as CBOR byte string (`major type 2`) instead of array of u8.
pub mod serde_bytes_vec {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct BytesVisitor;

        impl<'de> serde::de::Visitor<'de> for BytesVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a byte string")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_bytes(BytesVisitor)
    }
}

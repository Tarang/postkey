//! UniFFI mobile bindings (`PostkeyCore` for Swift / `com.postkey.core` for Kotlin).
//!
//! SECURITY INVARIANTS:
//! - Raw private key bytes NEVER cross this FFI boundary.
//! - Canonical Token Registry verification ALWAYS verifies against the compile-time
//!   pinned Postkey root composite public key (NEVER self-signed!).
//! - Single-shot `unseal_and_sign_eip1559_tx` unseals, enforces policy, signs, and
//!   immediately drops & zeroizes the spending key + wrapping key in one call.
//! - `build_p256_user_op_for_hardware_signing` returns `None` for signing payload/digest
//!   whenever `can_sign == false` or `op.sender != policy_state.pocket_address`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use postkey_evm::{Eip1559UnsignedTx, PackedUserOperation, SmartAccountDriver};
use postkey_policy::{
    check_address_poisoning, format_middle_highlight_address, EvaluationContext, PolicyEngine,
    PolicyState,
};
use postkey_signer::{
    build_device_confirm_transcript_cbor, build_wallet_pop_transcript_cbor,
    build_worker_challenge_transcript_cbor, compute_pairing_bootstrap_mac,
    compute_pairing_commitment, compute_worker_pub_fingerprint, export_eoa_recovery_kit,
    pack_user_op_p256_signature, restore_eoa_from_recovery_kit, verify_canonical_registry,
    verify_canonical_registry_pinned, verify_composite_signature,
    verify_recovery_kit_restore as signer_verify_recovery, AuthLog, AuthLogEventInput,
    CompositePublicKey, DeviceIdentity, EoaSpendingKey, SpendingKeyVault,
};
use postkey_types::{
    Address, AtomicAmount, AuthLogEntry, CanonicalAssetId, CanonicalTokenRegistry, ChainId,
    PairingBootstrapPayload, PairingPopTranscript, PocketMode, RecoveryKitV1,
    SealedApprovalEnvelope, SignedLogHead, UsdMicros, U256,
};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

/// Bundled signed `registry/tokens.v1.json` embedded at compile time.
const BUNDLED_REGISTRY_JSON: &str = include_str!("../../../registry/tokens.v1.json");

#[derive(Debug, Error, uniffi::Error)]
pub enum FfiError {
    #[error("invalid argument: {detail}")]
    InvalidArgument { detail: String },
    #[error("decode or policy error: {detail}")]
    PolicyOrDecode { detail: String },
    #[error("policy blocked signing: {detail}")]
    PolicyBlocked { detail: String },
    #[error("cryptography error: {detail}")]
    Crypto { detail: String },
    #[error("internal lock poisoned")]
    LockPoisoned,
}

impl FfiError {
    fn invalid(e: impl std::fmt::Display) -> Self {
        Self::InvalidArgument {
            detail: e.to_string(),
        }
    }

    fn crypto(e: impl std::fmt::Display) -> Self {
        Self::Crypto {
            detail: e.to_string(),
        }
    }

    fn policy(e: impl std::fmt::Display) -> Self {
        Self::PolicyOrDecode {
            detail: e.to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PocketModeFfi {
    Eoa,
    SmartAccount,
}

impl From<PocketMode> for PocketModeFfi {
    fn from(value: PocketMode) -> Self {
        match value {
            PocketMode::Eoa => Self::Eoa,
            PocketMode::SmartAccount => Self::SmartAccount,
        }
    }
}

impl From<PocketModeFfi> for PocketMode {
    fn from(value: PocketModeFfi) -> Self {
        match value {
            PocketModeFfi::Eoa => Self::Eoa,
            PocketModeFfi::SmartAccount => Self::SmartAccount,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SignedTxFfi {
    pub raw_signed_tx_hex: String,
    pub tx_hash_hex: String,
    pub clear_signing_display_json: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GeneratedPocketFfi {
    pub handle: Arc<SpendingKeyHandle>,
    pub address: String,
    pub recovery_kit_json: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DecryptedApprovalFfi {
    pub payload_json: String,
    pub unsigned_tx_bytes: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AddressChunkFfi {
    pub index: u32,
    pub text: String,
    pub highlighted: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ChunkedAddressFfi {
    pub full_checksum_address: String,
    pub prefix: String,
    pub chunks: Vec<AddressChunkFfi>,
    pub middle_highlight_range_start: u32,
    pub middle_highlight_range_end: u32,
    pub verification_hint: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PoisoningReportFfi {
    pub is_known_trusted: bool,
    pub is_new_recipient: bool,
    pub trusted_label: Option<String>,
    pub poisoning_alert_message: Option<String>,
    pub homoglyph_or_confusable_name: bool,
    pub name_issues: Vec<String>,
    pub chunked_address: ChunkedAddressFfi,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct UnsignedUserOpForHwFfi {
    pub user_op_json: String,
    pub user_op_hash_hex: String,
    /// `Some(121-byte preimage hex)` ONLY when `can_sign == true`; strictly `None` when policy-blocked!
    pub user_op_signing_payload_hex: Option<String>,
    /// `Some(32-byte sha256 digest hex)` ONLY when `can_sign == true`; strictly `None` when policy-blocked!
    pub user_op_digest_hex: Option<String>,
    pub clear_signing_display_json: String,
    pub can_sign: bool,
}

fn map_chunked(c: postkey_policy::ChunkedAddress) -> ChunkedAddressFfi {
    ChunkedAddressFfi {
        full_checksum_address: c.full_checksum_address,
        prefix: c.prefix,
        chunks: c
            .chunks
            .into_iter()
            .map(|ch| AddressChunkFfi {
                index: ch.index as u32,
                text: ch.text,
                highlighted: ch.highlighted,
            })
            .collect(),
        middle_highlight_range_start: c.middle_highlight_range_start as u32,
        middle_highlight_range_end: c.middle_highlight_range_end as u32,
        verification_hint: c.verification_hint,
    }
}

fn parse_and_verify_pinned_registry(
    registry_json: &str,
) -> Result<CanonicalTokenRegistry, FfiError> {
    let registry: CanonicalTokenRegistry =
        serde_json::from_str(registry_json).map_err(FfiError::invalid)?;
    verify_canonical_registry_pinned(&registry).map_err(FfiError::crypto)?;
    Ok(registry)
}

fn sign_eip1559_with_vault(
    vault: &SpendingKeyVault,
    unsigned_tx_rlp: &[u8],
    policy_state_json: &str,
    registry_json: &str,
    context_json: &str,
) -> Result<SignedTxFfi, FfiError> {
    let registry = parse_and_verify_pinned_registry(registry_json)?;
    let policy_state: PolicyState =
        serde_json::from_str(policy_state_json).map_err(FfiError::invalid)?;
    if policy_state.pocket_address != vault.address() {
        return Err(FfiError::PolicyBlocked {
            detail: "policy_state.pocket_address does not match spending key address".into(),
        });
    }
    let ctx: EvaluationContext = serde_json::from_str(context_json).map_err(FfiError::invalid)?;

    let engine = PolicyEngine::new(registry, policy_state);
    let display = engine
        .evaluate_eoa_tx(unsigned_tx_rlp, &ctx)
        .map_err(FfiError::policy)?;
    if !display.estimated_checks.can_sign {
        return Err(FfiError::PolicyBlocked {
            detail: format!(
                "signing refused by phone policy engine: {:?}",
                display.estimated_checks.block_reasons
            ),
        });
    }

    let unsigned_tx =
        Eip1559UnsignedTx::decode_unsigned_eip1559(unsigned_tx_rlp).map_err(FfiError::policy)?;
    let signed = vault
        .eoa()
        .sign_eip1559(&unsigned_tx)
        .map_err(FfiError::crypto)?;
    let raw_signed = signed.encode_signed_eip1559().map_err(FfiError::policy)?;
    let tx_hash = signed.tx_hash().map_err(FfiError::policy)?;
    let display_json = serde_json::to_string(&display).map_err(FfiError::invalid)?;

    Ok(SignedTxFfi {
        raw_signed_tx_hex: format!("0x{}", hex::encode(raw_signed)),
        tx_hash_hex: format!("0x{}", hex::encode(tx_hash)),
        clear_signing_display_json: display_json,
    })
}

// ---------------------------------------------------------------------------
// 1. Opaque Spending Key Handle (NEVER exposes raw private key bytes!)
// ---------------------------------------------------------------------------

#[derive(uniffi::Object)]
pub struct SpendingKeyHandle {
    vault: SpendingKeyVault,
}

impl std::fmt::Debug for SpendingKeyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpendingKeyHandle")
            .field("address", &self.vault.address().to_checksum_hex())
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
impl SpendingKeyHandle {
    pub fn address(&self) -> String {
        self.vault.address().to_checksum_hex()
    }

    pub fn pocket_mode(&self) -> PocketModeFfi {
        self.vault.pocket_mode().into()
    }

    pub fn uncompressed_public_key_hex(&self) -> Result<String, FfiError> {
        let pk = self
            .vault
            .eoa()
            .uncompressed_public_key()
            .map_err(FfiError::crypto)?;
        Ok(format!("0x{}", hex::encode(pk)))
    }

    pub fn sign_eip1559_tx(
        &self,
        unsigned_tx_rlp: Vec<u8>,
        policy_state_json: String,
        registry_json: String,
        context_json: String,
    ) -> Result<SignedTxFfi, FfiError> {
        sign_eip1559_with_vault(
            &self.vault,
            &unsigned_tx_rlp,
            &policy_state_json,
            &registry_json,
            &context_json,
        )
    }

    pub fn sign_pairing_pop(&self, transcript_cbor: Vec<u8>) -> Result<Vec<u8>, FfiError> {
        let sig = self
            .vault
            .eoa()
            .sign_eip191_pop(&transcript_cbor)
            .map_err(FfiError::crypto)?;
        Ok(sig.to_vec())
    }

    pub fn export_recovery_kit(&self, passphrase: String) -> Result<String, FfiError> {
        let passphrase = Zeroizing::new(passphrase);
        let kit = export_eoa_recovery_kit(self.vault.eoa(), &passphrase).map_err(FfiError::crypto)?;
        serde_json::to_string_pretty(&kit).map_err(FfiError::invalid)
    }

    pub fn seal_for_keystore(&self, wrapping_key_32: Vec<u8>) -> Result<Vec<u8>, FfiError> {
        let wrap = Zeroizing::new(wrapping_key_32);
        self.vault
            .seal_for_keystore(&wrap)
            .map_err(FfiError::crypto)
    }
}

// ---------------------------------------------------------------------------
// 2. Opaque Device Identity Handle (`device-kem` + `device-auth`, no spending key!)
// ---------------------------------------------------------------------------

#[derive(uniffi::Object)]
pub struct DeviceIdentityHandle {
    inner: Mutex<DeviceIdentity>,
}

#[uniffi::export]
impl DeviceIdentityHandle {
    pub fn device_id(&self) -> Result<String, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        Ok(guard.device_id().to_string())
    }

    pub fn kem_key_version(&self) -> Result<u32, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        Ok(guard.kem_key_version())
    }

    pub fn public_keys_json(&self) -> Result<String, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        serde_json::to_string(&guard.public_keys()).map_err(FfiError::invalid)
    }

    pub fn rotate_kem(&self) -> Result<String, FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        let pks = guard.rotate_kem().map_err(FfiError::crypto)?;
        serde_json::to_string(&pks).map_err(FfiError::invalid)
    }

    pub fn decrypt_approval_envelope(
        &self,
        envelope_json: String,
        expected_worker_id: String,
        worker_ed25519_hex: String,
        worker_mldsa65_hex: String,
        now_unix: u64,
    ) -> Result<DecryptedApprovalFfi, FfiError> {
        let envelope: SealedApprovalEnvelope =
            serde_json::from_str(&envelope_json).map_err(FfiError::invalid)?;
        let worker_pk = CompositePublicKey::from_hex(&worker_ed25519_hex, &worker_mldsa65_hex)
            .map_err(FfiError::crypto)?;
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        let payload = guard
            .open_envelope(&envelope, &expected_worker_id, &worker_pk, now_unix)
            .map_err(FfiError::crypto)?;
        let raw_tx_hex = payload
            .unsigned_tx_bytes_hex
            .strip_prefix("0x")
            .unwrap_or(&payload.unsigned_tx_bytes_hex);
        let unsigned_tx_bytes = hex::decode(raw_tx_hex).map_err(FfiError::invalid)?;
        let payload_json = serde_json::to_string(&payload).map_err(FfiError::invalid)?;
        Ok(DecryptedApprovalFfi {
            payload_json,
            unsigned_tx_bytes,
        })
    }

    pub fn sign_device_http_request(
        &self,
        method: String,
        path_and_query: String,
        body_bytes: Vec<u8>,
        worker_id: String,
        timestamp: u64,
        nonce: String,
    ) -> Result<String, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        guard
            .sign_http_request(
                &method,
                &path_and_query,
                &body_bytes,
                &worker_id,
                timestamp,
                &nonce,
            )
            .map_err(FfiError::crypto)
    }

    /// Sign an arbitrary canonical CBOR transcript (e.g. `pair-device-confirm`) with `device-auth`.
    pub fn sign_transcript_cbor_b64u(&self, transcript_cbor: Vec<u8>) -> Result<String, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        guard
            .auth_keypair()
            .sign_transcript_b64u(&transcript_cbor)
            .map_err(FfiError::crypto)
    }

    pub fn verify_worker_signature(
        &self,
        transcript_cbor: Vec<u8>,
        worker_ed25519_hex: String,
        worker_mldsa65_hex: String,
        sig_b64u: String,
    ) -> Result<bool, FfiError> {
        let worker_pk = CompositePublicKey::from_hex(&worker_ed25519_hex, &worker_mldsa65_hex)
            .map_err(FfiError::crypto)?;
        let raw_sig = URL_SAFE_NO_PAD
            .decode(&sig_b64u)
            .map_err(FfiError::invalid)?;
        Ok(verify_composite_signature(&worker_pk, &transcript_cbor, &raw_sig).is_ok())
    }

    pub fn seal_for_keystore(&self, wrapping_key_32: Vec<u8>) -> Result<Vec<u8>, FfiError> {
        let wrap = Zeroizing::new(wrapping_key_32);
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        guard.seal_for_keystore(&wrap).map_err(FfiError::crypto)
    }
}

// ---------------------------------------------------------------------------
// 3. Opaque Phone-Authoritative Policy Engine Handle
// ---------------------------------------------------------------------------

#[derive(uniffi::Object)]
pub struct PolicyEngineHandle {
    inner: Mutex<PolicyEngine>,
}

#[uniffi::export]
impl PolicyEngineHandle {
    pub fn evaluate_eoa_tx(
        &self,
        unsigned_tx_rlp: Vec<u8>,
        context_json: String,
    ) -> Result<String, FfiError> {
        let ctx: EvaluationContext =
            serde_json::from_str(&context_json).map_err(FfiError::invalid)?;
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        let display = guard
            .evaluate_eoa_tx(&unsigned_tx_rlp, &ctx)
            .map_err(FfiError::policy)?;
        serde_json::to_string(&display).map_err(FfiError::invalid)
    }

    pub fn evaluate_user_op(
        &self,
        user_op_json: String,
        context_json: String,
    ) -> Result<String, FfiError> {
        let op: PackedUserOperation =
            serde_json::from_str(&user_op_json).map_err(FfiError::invalid)?;
        let ctx: EvaluationContext =
            serde_json::from_str(&context_json).map_err(FfiError::invalid)?;
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        let display = guard
            .evaluate_user_op(&op, &ctx)
            .map_err(FfiError::policy)?;
        serde_json::to_string(&display).map_err(FfiError::invalid)
    }

    pub fn check_address_poisoning(
        &self,
        candidate_address: String,
        ens_name: Option<String>,
    ) -> Result<PoisoningReportFfi, FfiError> {
        let addr = Address::parse_strict(&candidate_address).map_err(FfiError::invalid)?;
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        let st = guard.state();
        let report = check_address_poisoning(
            addr,
            ens_name.as_deref(),
            &st.address_book,
            st.external_vault_address,
            &st.outbound_history,
        );
        Ok(PoisoningReportFfi {
            is_known_trusted: report.is_known_trusted,
            is_new_recipient: report.is_new_recipient,
            trusted_label: report.trusted_label,
            poisoning_alert_message: report.poisoning_alert.map(|a| a.message),
            homoglyph_or_confusable_name: report.homoglyph_or_confusable_name,
            name_issues: report.name_issues,
            chunked_address: map_chunked(report.chunked_address),
        })
    }

    pub fn format_middle_highlight_address(
        &self,
        address: String,
    ) -> Result<ChunkedAddressFfi, FfiError> {
        format_middle_highlight_evm_address(address)
    }

    pub fn set_panic_freeze(
        &self,
        frozen: bool,
        reason: Option<String>,
        now_unix: u64,
    ) -> Result<(), FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        guard.set_panic_freeze(frozen, reason, now_unix);
        Ok(())
    }

    pub fn is_panic_frozen(&self) -> Result<bool, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        Ok(guard.is_panic_frozen())
    }

    pub fn set_agent_muted(&self, agent_id: String, muted: bool) -> Result<(), FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        guard.set_agent_muted(&agent_id, muted);
        Ok(())
    }

    pub fn is_agent_muted(&self, agent_id: String) -> Result<bool, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        Ok(guard.is_agent_muted(&agent_id))
    }

    pub fn record_committed_spend(
        &self,
        chain_id: u64,
        asset_id: String,
        amount_atomic: String,
        usd_micros: Option<u64>,
        recipient: Option<String>,
        timestamp: u64,
    ) -> Result<(), FfiError> {
        let asset = CanonicalAssetId::parse(&asset_id).map_err(FfiError::invalid)?;
        let amt = AtomicAmount::parse_decimal_atomic(&amount_atomic).map_err(FfiError::invalid)?;
        let recip = match recipient {
            Some(r) => Some(Address::parse_strict(&r).map_err(FfiError::invalid)?),
            None => None,
        };
        let mut guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        guard.record_committed_spend(
            ChainId(chain_id),
            asset,
            amt,
            usd_micros.map(|u| UsdMicros::from_micros(u128::from(u))),
            recip,
            timestamp,
        );
        Ok(())
    }

    pub fn export_state_json(&self) -> Result<String, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        serde_json::to_string(guard.state()).map_err(FfiError::invalid)
    }
}

// ---------------------------------------------------------------------------
// 4. Opaque Hash-Chained Local Authorization Log Handle
// ---------------------------------------------------------------------------

#[derive(uniffi::Object)]
pub struct AuthLogHandle {
    inner: Mutex<AuthLog>,
}

#[uniffi::export]
impl AuthLogHandle {
    pub fn append_entry(&self, event_input_json: String) -> Result<String, FfiError> {
        let input: AuthLogEventInput =
            serde_json::from_str(&event_input_json).map_err(FfiError::invalid)?;
        let mut guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        let entry = guard.append(input).map_err(FfiError::crypto)?;
        serde_json::to_string(&entry).map_err(FfiError::invalid)
    }

    pub fn verify_chain(&self) -> Result<bool, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        Ok(guard.verify_chain().is_ok())
    }

    pub fn latest_head_json(&self) -> Result<String, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        serde_json::to_string(&guard.latest_entry()).map_err(FfiError::invalid)
    }

    pub fn export_entries_json(&self) -> Result<String, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::LockPoisoned)?;
        serde_json::to_string(guard.entries()).map_err(FfiError::invalid)
    }

    pub fn verify_worker_head(
        &self,
        worker_head_json: String,
        worker_id: String,
        worker_ed25519_hex: String,
        worker_mldsa65_hex: String,
        last_seen_seq: u64,
        last_seen_event_hash: Option<String>,
    ) -> Result<bool, FfiError> {
        let head: SignedLogHead =
            serde_json::from_str(&worker_head_json).map_err(FfiError::invalid)?;
        let pk = CompositePublicKey::from_hex(&worker_ed25519_hex, &worker_mldsa65_hex)
            .map_err(FfiError::crypto)?;
        Ok(AuthLog::verify_worker_head(
            &head,
            &worker_id,
            &pk,
            last_seen_seq,
            last_seen_event_hash.as_deref(),
        )
        .is_ok())
    }
}

// ---------------------------------------------------------------------------
// Top-level UniFFI Functions
// ---------------------------------------------------------------------------

/// Return the compile-time bundled signed `registry/tokens.v1.json`.
#[uniffi::export]
pub fn bundled_canonical_registry_json() -> String {
    BUNDLED_REGISTRY_JSON.to_string()
}

/// Single-shot per-operation biometric EOA signing entrypoint:
/// unseals the spending key, verifies pinned registry + policy, signs the EIP-1559 tx,
/// and IMMEDIATELY drops & zeroizes both the spending key and `wrapping_key_32` before returning!
#[uniffi::export]
pub fn unseal_and_sign_eip1559_tx(
    sealed_blob: Vec<u8>,
    wrapping_key_32: Vec<u8>,
    unsigned_tx_rlp: Vec<u8>,
    policy_state_json: String,
    registry_json: String,
    context_json: String,
) -> Result<SignedTxFfi, FfiError> {
    let wrap = Zeroizing::new(wrapping_key_32);
    let vault =
        SpendingKeyVault::unseal_from_keystore(&sealed_blob, &wrap).map_err(FfiError::crypto)?;
    sign_eip1559_with_vault(
        &vault,
        &unsigned_tx_rlp,
        &policy_state_json,
        &registry_json,
        &context_json,
    )
}

#[uniffi::export]
pub fn generate_eoa_pocket_with_recovery_kit(
    passphrase: String,
) -> Result<GeneratedPocketFfi, FfiError> {
    let passphrase = Zeroizing::new(passphrase);
    let (eoa, _mnemonic_zeroized_on_drop) =
        EoaSpendingKey::generate_fresh().map_err(FfiError::crypto)?;
    let kit = export_eoa_recovery_kit(&eoa, &passphrase).map_err(FfiError::crypto)?;
    let kit_json = serde_json::to_string_pretty(&kit).map_err(FfiError::invalid)?;
    let addr = eoa.address().to_checksum_hex();
    let handle = Arc::new(SpendingKeyHandle {
        vault: SpendingKeyVault::from_eoa(eoa),
    });
    Ok(GeneratedPocketFfi {
        handle,
        address: addr,
        recovery_kit_json: kit_json,
    })
}

#[uniffi::export]
pub fn create_eoa_pocket_from_mnemonic(
    mnemonic: String,
) -> Result<Arc<SpendingKeyHandle>, FfiError> {
    let mnemonic = Zeroizing::new(mnemonic);
    let eoa = EoaSpendingKey::from_bip39_mnemonic(&mnemonic, "").map_err(FfiError::crypto)?;
    Ok(Arc::new(SpendingKeyHandle {
        vault: SpendingKeyVault::from_eoa(eoa),
    }))
}

/// Import only the explicitly selected EVM account. The first account is index zero.
#[uniffi::export]
pub fn import_eoa_account(
    mnemonic: String,
    account_index: u32,
) -> Result<Arc<SpendingKeyHandle>, FfiError> {
    let mut mnemonic = Zeroizing::new(mnemonic);
    mnemonic.make_ascii_lowercase();
    let eoa = EoaSpendingKey::import_evm_account(&mnemonic, account_index)
        .map_err(|_| FfiError::invalid("Check your recovery words and account number."))?;
    Ok(Arc::new(SpendingKeyHandle {
        vault: SpendingKeyVault::from_eoa(eoa),
    }))
}

#[uniffi::export]
pub fn restore_eoa_pocket_from_recovery_kit(
    kit_json: String,
    passphrase: String,
) -> Result<Arc<SpendingKeyHandle>, FfiError> {
    let passphrase = Zeroizing::new(passphrase);
    let kit: RecoveryKitV1 = serde_json::from_str(&kit_json).map_err(FfiError::invalid)?;
    let eoa = restore_eoa_from_recovery_kit(&kit, &passphrase).map_err(FfiError::crypto)?;
    Ok(Arc::new(SpendingKeyHandle {
        vault: SpendingKeyVault::from_eoa(eoa),
    }))
}

#[uniffi::export]
pub fn verify_recovery_kit_restore(
    kit_json: String,
    passphrase: String,
    expected_address: String,
) -> Result<bool, FfiError> {
    let passphrase = Zeroizing::new(passphrase);
    let kit: RecoveryKitV1 = serde_json::from_str(&kit_json).map_err(FfiError::invalid)?;
    let addr = Address::parse_strict(&expected_address).map_err(FfiError::invalid)?;
    signer_verify_recovery(&kit, &passphrase, addr).map_err(FfiError::crypto)
}

#[uniffi::export]
pub fn unseal_spending_key(
    sealed_blob: Vec<u8>,
    wrapping_key_32: Vec<u8>,
) -> Result<Arc<SpendingKeyHandle>, FfiError> {
    let wrap = Zeroizing::new(wrapping_key_32);
    let vault =
        SpendingKeyVault::unseal_from_keystore(&sealed_blob, &wrap).map_err(FfiError::crypto)?;
    Ok(Arc::new(SpendingKeyHandle { vault }))
}

#[uniffi::export]
pub fn generate_device_identity(device_id: String) -> Result<Arc<DeviceIdentityHandle>, FfiError> {
    let ident = DeviceIdentity::generate(device_id).map_err(FfiError::crypto)?;
    Ok(Arc::new(DeviceIdentityHandle {
        inner: Mutex::new(ident),
    }))
}

#[uniffi::export]
pub fn unseal_device_identity(
    sealed_blob: Vec<u8>,
    wrapping_key_32: Vec<u8>,
) -> Result<Arc<DeviceIdentityHandle>, FfiError> {
    let wrap = Zeroizing::new(wrapping_key_32);
    let ident =
        DeviceIdentity::unseal_from_keystore(&sealed_blob, &wrap).map_err(FfiError::crypto)?;
    Ok(Arc::new(DeviceIdentityHandle {
        inner: Mutex::new(ident),
    }))
}

#[uniffi::export]
pub fn create_policy_engine(
    registry_json: String,
    policy_state_json: String,
) -> Result<Arc<PolicyEngineHandle>, FfiError> {
    let registry = parse_and_verify_pinned_registry(&registry_json)?;
    let state: PolicyState =
        serde_json::from_str(&policy_state_json).map_err(FfiError::invalid)?;
    Ok(Arc::new(PolicyEngineHandle {
        inner: Mutex::new(PolicyEngine::new(registry, state)),
    }))
}

#[uniffi::export]
pub fn create_auth_log(entries_json: Option<String>) -> Result<Arc<AuthLogHandle>, FfiError> {
    let log = match entries_json {
        Some(json) if !json.trim().is_empty() => {
            let entries: Vec<AuthLogEntry> =
                serde_json::from_str(&json).map_err(FfiError::invalid)?;
            AuthLog::from_entries(entries).map_err(FfiError::crypto)?
        }
        _ => AuthLog::new(),
    };
    Ok(Arc::new(AuthLogHandle {
        inner: Mutex::new(log),
    }))
}

/// Evaluate an ERC-4337 v0.7 `PackedUserOperation` strictly inside Rust against the
/// pinned registry and `policy_state.pocket_address`.
///
/// SECURITY INVARIANT: `user_op_signing_payload_hex` and `user_op_digest_hex` are
/// strictly `None` whenever `can_sign == false`, preventing hardware signing of blocked UserOps!
#[uniffi::export]
pub fn build_p256_user_op_for_hardware_signing(
    user_op_json: String,
    registry_json: String,
    policy_state_json: String,
    context_json: String,
) -> Result<UnsignedUserOpForHwFfi, FfiError> {
    let registry = parse_and_verify_pinned_registry(&registry_json)?;
    let state: PolicyState =
        serde_json::from_str(&policy_state_json).map_err(FfiError::invalid)?;
    let ctx: EvaluationContext = serde_json::from_str(&context_json).map_err(FfiError::invalid)?;
    let op: PackedUserOperation =
        serde_json::from_str(&user_op_json).map_err(FfiError::invalid)?;
    if op.sender != state.pocket_address {
        return Err(FfiError::PolicyBlocked {
            detail: format!(
                "UserOp sender {} does not match local pocket address {}",
                op.sender, state.pocket_address
            ),
        });
    }

    let engine = PolicyEngine::new(registry, state);
    let display = engine.evaluate_user_op(&op, &ctx).map_err(FfiError::policy)?;
    let user_op_hash = op.compute_user_op_hash().map_err(FfiError::policy)?;
    let display_json = serde_json::to_string(&display).map_err(FfiError::invalid)?;
    let canonical_op_json = serde_json::to_string(&op).map_err(FfiError::invalid)?;

    let (signing_payload_hex, digest_hex) = if display.estimated_checks.can_sign {
        let signing_payload = op
            .compute_p256_signing_payload()
            .map_err(FfiError::policy)?;
        let digest = op.compute_p256_digest().map_err(FfiError::policy)?;
        (
            Some(format!("0x{}", hex::encode(signing_payload))),
            Some(format!("0x{}", hex::encode(digest))),
        )
    } else {
        (None, None)
    };

    Ok(UnsignedUserOpForHwFfi {
        user_op_json: canonical_op_json,
        user_op_hash_hex: format!("0x{}", hex::encode(user_op_hash)),
        user_op_signing_payload_hex: signing_payload_hex,
        user_op_digest_hex: digest_hex,
        clear_signing_display_json: display_json,
        can_sign: display.estimated_checks.can_sign,
    })
}

/// Attach a hardware-produced P-256 `(r, s)` signature to a `PackedUserOperation`,
/// enforcing strict low-`s` canonicalization and packing `0x01 || r(32) || s(32)` (65B)!
#[uniffi::export]
pub fn finalize_p256_user_op(
    unsigned_user_op_json: String,
    r_hex: String,
    s_hex: String,
) -> Result<String, FfiError> {
    let mut op: PackedUserOperation =
        serde_json::from_str(&unsigned_user_op_json).map_err(FfiError::invalid)?;
    let r = decode_hex32(&r_hex, "P-256 r")?;
    let s = decode_hex32(&s_hex, "P-256 s")?;
    let packed = pack_user_op_p256_signature(r, s).map_err(FfiError::crypto)?;
    op.signature_hex = format!("0x{}", hex::encode(packed));
    serde_json::to_string(&op).map_err(FfiError::invalid)
}

/// Derive exact `PostkeySmartAccount` CREATE2 `initCodeHash` directly from canonical
/// `contracts/abi/postkey-contracts.v1.json` bytecode + constructor arguments.
#[uniffi::export]
pub fn compute_smart_account_init_code_hash(
    owner_qx_hex: String,
    owner_qy_hex: String,
    recovery_owner: String,
    recovery_delay: u64,
) -> Result<String, FfiError> {
    let qx = decode_hex32(&owner_qx_hex, "owner_qx")?;
    let qy = decode_hex32(&owner_qy_hex, "owner_qy")?;
    let recovery = Address::parse_strict(&recovery_owner).map_err(FfiError::invalid)?;
    let hash =
        SmartAccountDriver::compute_smart_account_init_code_hash(qx, qy, recovery, recovery_delay)
            .map_err(FfiError::policy)?;
    Ok(format!("0x{}", hex::encode(hash)))
}

/// Compute exact counterfactual `PostkeySmartAccount` CREATE2 address matching
/// `PostkeyAccountFactory.getAddress(ownerQx, ownerQy, recoveryOwner, recoveryDelay, salt)`.
/// Derives `initCodeHash` directly from canonical `PostkeySmartAccount.creationCode` inside Rust!
#[uniffi::export]
pub fn compute_smart_account_create2_address(
    factory_address: String,
    owner_qx_hex: String,
    owner_qy_hex: String,
    recovery_owner: String,
    recovery_delay: u64,
    salt_decimal: String,
) -> Result<String, FfiError> {
    let factory = Address::parse_strict(&factory_address).map_err(FfiError::invalid)?;
    let qx = decode_hex32(&owner_qx_hex, "owner_qx")?;
    let qy = decode_hex32(&owner_qy_hex, "owner_qy")?;
    let recovery = Address::parse_strict(&recovery_owner).map_err(FfiError::invalid)?;
    let salt = U256::from_str_radix(&salt_decimal, 10)
        .map_err(|e| FfiError::invalid(format!("invalid salt_decimal: {e}")))?;
    let init_code_hash =
        SmartAccountDriver::compute_smart_account_init_code_hash(qx, qy, recovery, recovery_delay)
            .map_err(FfiError::policy)?;
    let create2_salt =
        SmartAccountDriver::compute_factory_create2_salt(qx, qy, recovery, recovery_delay, salt);
    Ok(
        SmartAccountDriver::compute_create2_address(factory, create2_salt, init_code_hash)
            .to_checksum_hex(),
    )
}

#[uniffi::export]
pub fn compute_worker_public_key_fingerprint_b64u(
    worker_ed25519_b64u: String,
    worker_mldsa65_b64u: String,
) -> Result<String, FfiError> {
    let ed = URL_SAFE_NO_PAD
        .decode(&worker_ed25519_b64u)
        .map_err(FfiError::invalid)?;
    let ml = URL_SAFE_NO_PAD
        .decode(&worker_mldsa65_b64u)
        .map_err(FfiError::invalid)?;
    compute_worker_pub_fingerprint(&ed, &ml).map_err(FfiError::crypto)
}

#[uniffi::export]
pub fn compute_pairing_bootstrap_mac_b64u(
    mac_key_b64u: String,
    payload_json: String,
) -> Result<String, FfiError> {
    let mac_key_b64u = Zeroizing::new(mac_key_b64u);
    let mac_key_vec = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(mac_key_b64u.as_str())
            .map_err(FfiError::invalid)?,
    );
    let mac_key_arr: [u8; 32] = mac_key_vec
        .as_slice()
        .try_into()
        .map_err(|_| FfiError::invalid("mac_key must be 32 bytes"))?;
    let mac_key = Zeroizing::new(mac_key_arr);
    let payload: PairingBootstrapPayload =
        serde_json::from_str(&payload_json).map_err(FfiError::invalid)?;
    let mac = compute_pairing_bootstrap_mac(&mac_key, &payload).map_err(FfiError::crypto)?;
    Ok(URL_SAFE_NO_PAD.encode(mac))
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn build_pairing_worker_challenge_cbor(
    worker_id: String,
    device_id: String,
    pairing_nonce: String,
    worker_challenge_nonce: String,
    expires_at: u64,
    device_auth_pub_ed25519_b64u: String,
    device_auth_pub_mldsa65_b64u: String,
    device_kem_pub_x25519_b64u: String,
    device_kem_pub_mlkem768_b64u: String,
    pocket_address: String,
    pocket_mode: PocketModeFfi,
    pocket_pub_key_b64u: String,
) -> Result<Vec<u8>, FfiError> {
    let addr = Address::parse_strict(&pocket_address).map_err(FfiError::invalid)?;
    build_worker_challenge_transcript_cbor(
        &worker_id,
        &device_id,
        &pairing_nonce,
        &worker_challenge_nonce,
        expires_at,
        &URL_SAFE_NO_PAD
            .decode(&device_auth_pub_ed25519_b64u)
            .map_err(FfiError::invalid)?,
        &URL_SAFE_NO_PAD
            .decode(&device_auth_pub_mldsa65_b64u)
            .map_err(FfiError::invalid)?,
        &URL_SAFE_NO_PAD
            .decode(&device_kem_pub_x25519_b64u)
            .map_err(FfiError::invalid)?,
        &URL_SAFE_NO_PAD
            .decode(&device_kem_pub_mlkem768_b64u)
            .map_err(FfiError::invalid)?,
        addr,
        pocket_mode.into(),
        &URL_SAFE_NO_PAD
            .decode(&pocket_pub_key_b64u)
            .map_err(FfiError::invalid)?,
    )
    .map_err(FfiError::crypto)
}

#[uniffi::export]
pub fn build_pairing_device_confirm_cbor(
    worker_id: String,
    device_id: String,
    pairing_nonce: String,
    worker_challenge_nonce: String,
    pocket_address: String,
    pocket_mode: PocketModeFfi,
) -> Result<Vec<u8>, FfiError> {
    let addr = Address::parse_strict(&pocket_address).map_err(FfiError::invalid)?;
    build_device_confirm_transcript_cbor(
        &worker_id,
        &device_id,
        &pairing_nonce,
        &worker_challenge_nonce,
        addr,
        pocket_mode.into(),
    )
    .map_err(FfiError::crypto)
}

#[uniffi::export]
pub fn build_pairing_pop_cbor(transcript_json: String) -> Result<Vec<u8>, FfiError> {
    let tr: PairingPopTranscript =
        serde_json::from_str(&transcript_json).map_err(FfiError::invalid)?;
    build_wallet_pop_transcript_cbor(&tr).map_err(FfiError::crypto)
}

#[uniffi::export]
pub fn compute_pairing_commitment_code(
    worker_id: String,
    device_id: String,
    pairing_nonce: String,
    worker_challenge_nonce: String,
    pocket_address: String,
) -> Result<String, FfiError> {
    let addr = Address::parse_strict(&pocket_address).map_err(FfiError::invalid)?;
    compute_pairing_commitment(
        &worker_id,
        &device_id,
        &pairing_nonce,
        &worker_challenge_nonce,
        addr,
    )
    .map_err(FfiError::crypto)
}

/// Verify a `CanonicalTokenRegistry` JSON strictly against either an explicitly supplied
/// root public key OR (when both are `None`) the compile-time pinned Postkey root public key.
/// NEVER trusts a self-signed embedded public key!
#[uniffi::export]
pub fn verify_canonical_registry_json(
    registry_json: String,
    expected_ed25519_hex: Option<String>,
    expected_mldsa65_hex: Option<String>,
) -> Result<bool, FfiError> {
    let registry: CanonicalTokenRegistry =
        serde_json::from_str(&registry_json).map_err(FfiError::invalid)?;
    let res = match (expected_ed25519_hex, expected_mldsa65_hex) {
        (Some(ed), Some(ml)) => {
            let pk = CompositePublicKey::from_hex(&ed, &ml).map_err(FfiError::crypto)?;
            verify_canonical_registry(&registry, &pk)
        }
        (None, None) => verify_canonical_registry_pinned(&registry),
        _ => {
            return Err(FfiError::invalid(
                "provide both expected_ed25519_hex and expected_mldsa65_hex, or neither",
            ));
        }
    };
    Ok(res.is_ok())
}

#[uniffi::export]
pub fn format_middle_highlight_evm_address(address: String) -> Result<ChunkedAddressFfi, FfiError> {
    let addr = Address::parse_strict(&address).map_err(FfiError::invalid)?;
    Ok(map_chunked(format_middle_highlight_address(addr)))
}

fn decode_hex32(s: &str, label: &str) -> Result<[u8; 32], FfiError> {
    let raw = hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(FfiError::invalid)?;
    raw.try_into()
        .map_err(|_| FfiError::invalid(format!("{label} must be exactly 32 bytes")))
}

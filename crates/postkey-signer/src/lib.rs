//! Hardware-protected key management, BIP-39/BIP-44 `secp256k1` EOA signing,
//! P-256 hardware signing interface, X-Wing/HPKE (`X25519 + ML-KEM-768`)
//! application envelopes, LAMPS composite (`Ed25519 + ML-DSA-65`) signatures,
//! Argon2id offline Recovery Kit, and hash-chained local authorization log.
//!
//! STRICT PRIVILEGE SEPARATION INVARIANT:
//! - NEVER imported by `postkey-cli` or the Cloudflare Worker.
//! - Raw private key bytes MUST NEVER cross FFI boundaries.

pub mod auth_log;
pub mod bip32_eoa;
pub mod composite_sig;
pub mod device_keys;
pub mod p256_hw;
pub mod pairing;
pub mod recovery;
pub mod xwing_hpke;

pub use auth_log::{AuthLog, AuthLogEventInput};
pub use bip32_eoa::EoaSpendingKey;
pub use composite_sig::{
    pinned_registry_root_public_key, sign_canonical_registry, verify_canonical_registry,
    verify_canonical_registry_pinned, verify_composite_signature, CompositeKeypair,
    CompositePublicKey, COMPOSITE_SIG_LEN, ED25519_PK_LEN, MLDSA65_PK_LEN,
};
pub use device_keys::{DeviceIdentity, DevicePublicKeys, SpendingKeyVault};
pub use p256_hw::{
    pack_user_op_p256_signature, verify_p256_signature_strict, P256HardwareSigner,
    P256PublicKeyXY, SoftwareP256Signer,
};
pub use pairing::{
    build_device_confirm_transcript_cbor, build_wallet_pop_transcript_cbor,
    build_worker_challenge_transcript_cbor, compute_pairing_bootstrap_mac,
    compute_pairing_commitment, compute_worker_pub_fingerprint, derive_pairing_mac_key,
    verify_pairing_bootstrap_mac,
};
pub use recovery::{
    export_eoa_recovery_kit, restore_eoa_from_recovery_kit, verify_recovery_kit_restore,
    ARGON2_M_COST_KIB, ARGON2_P_COST, ARGON2_T_COST,
};
pub use xwing_hpke::{
    open_approval_envelope, seal_approval_envelope, xwing_decapsulate, xwing_encapsulate,
    xwing_encapsulate_deterministic, XWingKeypair, XWingPublicKey, XWING_CT_LEN, XWING_LABEL,
    XWING_PK_LEN,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SignerError {
    #[error("types error: {0}")]
    Types(#[from] postkey_types::TypesError),

    #[error("EVM error: {0}")]
    Evm(#[from] postkey_evm::EvmError),

    #[error("policy error: {0}")]
    Policy(#[from] postkey_policy::PolicyError),

    #[error("CSPRNG failure: {0}")]
    Rng(String),

    #[error("mnemonic error: {0}")]
    Mnemonic(String),

    #[error("key derivation error: {0}")]
    KeyDerivation(String),

    #[error("invalid key material or length: {0}")]
    InvalidKey(String),

    #[error("signing error: {0}")]
    Signing(String),

    #[error("signature verification failed: {0}")]
    VerificationFailed(String),

    #[error("KEM encapsulation/decapsulation failed: {0}")]
    Kem(String),

    #[error("AEAD encryption/decryption failed (authentication tag mismatch)")]
    AeadFailed,

    #[error("Argon2id KDF error: {0}")]
    Kdf(String),

    #[error("recovery kit parameter policy violation: {0}")]
    RecoveryPolicyViolation(String),

    #[error("envelope expired or metadata mismatch: {0}")]
    EnvelopeInvalid(String),

    #[error("policy blocked signing: {0}")]
    PolicyBlocked(String),

    #[error("authorization log integrity error: {0}")]
    AuthLogIntegrity(String),

    #[error("encoding error: {0}")]
    Encoding(String),
}

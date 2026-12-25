//! Core domain types, canonical RFC 8949 deterministic CBOR serialization,
//! closed `SupportedIntent` model, canonical token registry schema, approval
//! state machine, and `postkey/v1` wire/REST contracts.
//!
//! Privilege separation invariant: `postkey-types` contains ZERO private key
//! material and ZERO signing logic.

pub mod address;
pub mod amount;
pub mod cbor;
pub mod chain;
pub mod intent;
pub mod registry;
pub mod state;
pub mod wire;

pub use address::Address;
pub use amount::{AtomicAmount, DecimalAmount, UsdMicros, U256};
pub use cbor::{from_canonical_cbor, to_canonical_cbor, validate_canonical_cbor};
pub use chain::{ChainId, ENTRY_POINT_V07};
pub use intent::{
    ApprovedSwapAdapter, CanonicalAssetId, PocketMode, SupportedIntent, SwapProtocol,
};
pub use registry::{
    ApprovedSwapAdapterEntry, AssetRepresentation, CanonicalTokenRegistry, ChainEntry,
    RegistrySignature, RegistrySignerPublicKey, TokenEntry, TransferProfile,
};
pub use state::{ApprovalState, CliExitCode};
pub use wire::*;

use thiserror::Error;

/// Canonical Postkey wire protocol version.
pub const PROTOCOL_VERSION: &str = "postkey/v1";

/// Canonical token registry schema version.
pub const REGISTRY_SCHEMA_VERSION: &str = "postkey-registry/v1";

/// Offline recovery kit format version.
pub const RECOVERY_FORMAT_VERSION: &str = "postkey-recovery/v1";

/// Standardized PQ envelope suite identifier.
pub const ENVELOPE_SUITE_ID: &str = "xwing-hpke-sha256-aes256gcm-v1";

/// Standardized LAMPS-style composite signature suite identifier.
pub const COMPOSITE_SIG_SUITE_ID: &str = "lamps-ed25519-mldsa65-v1";

/// Domain separation tags used in deterministic CBOR transcripts & AADs.
pub mod domain {
    pub const ENVELOPE_AAD: &str = "postkey/v1/envelope-aad";
    pub const ENVELOPE_INFO: &[u8] = b"postkey/v1/envelope";
    pub const COMPOSITE_SIG_LABEL: &[u8] = b"postkey/v1/lamps-ed25519-mldsa65";
    pub const COMPOSITE_SIG_CTX: &[u8] = b"postkey/v1";
    pub const DEVICE_HTTP: &str = "postkey/v1/device-http";
    pub const WORKER_APPROVAL: &str = "postkey/v1/worker-approval";
    pub const PAIR_MAC_INFO: &[u8] = b"postkey/v1/pair-mac";
    pub const PAIR_BOOTSTRAP: &str = "postkey/v1/pair-bootstrap";
    pub const PAIR_CHALLENGE: &str = "postkey/v1/pair-worker-challenge";
    pub const PAIR_POP: &str = "postkey/v1/pair-pop";
    pub const PAIR_CONFIRM: &str = "postkey/v1/pair-device-confirm";
    pub const REGISTRY_SIG: &str = "postkey/v1/registry-sig";
    pub const AUTH_LOG_ENTRY: &str = "postkey/v1/auth-log-entry";
    pub const AUTH_LOG_HEAD: &str = "postkey/v1/event-head";
    pub const RECOVERY_AAD: &str = "postkey/v1/recovery-aad";
}

#[derive(Debug, Error)]
pub enum TypesError {
    #[error("invalid address: {0}")]
    InvalidAddress(String),

    #[error("invalid EIP-55 checksum for address: {0}")]
    InvalidAddressChecksum(String),

    #[error("invalid atomic amount: {0}")]
    InvalidAmount(String),

    #[error("amount arithmetic overflow")]
    AmountOverflow,

    #[error("amount precision exceeds token decimals ({decimals}): {input}")]
    PrecisionExceeded { input: String, decimals: u8 },

    #[error("unsupported or unknown chain: {0}")]
    UnknownChain(String),

    #[error("canonical CBOR encoding error: {0}")]
    CborEncode(String),

    #[error("non-canonical or invalid CBOR: {0}")]
    CborDecode(String),

    #[error("floating-point value forbidden in canonical Postkey CBOR")]
    FloatForbidden,

    #[error("duplicate CBOR map key")]
    DuplicateCborMapKey,

    #[error("invalid state transition from {from:?} to {to:?}")]
    InvalidStateTransition {
        from: ApprovalState,
        to: ApprovalState,
    },

    #[error("invalid canonical asset id: {0}")]
    InvalidAssetId(String),
}

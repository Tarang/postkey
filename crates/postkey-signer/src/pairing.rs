//! Mutually authenticated bootstrap pairing cryptography (DESIGN.md §3.3, #11, #13, #25, #26).
//!
//! Aligned byte-for-byte with Worker (`worker/src/crypto/pq.ts` & `worker/src/do/coordinator.ts`):
//! - Zero TOFU: raw `BOOTSTRAP_SECRET` is NEVER put in the QR code.
//! - QR carries `mac_key = HKDF-SHA256(BOOTSTRAP_SECRET, salt=cbor({ expires_at, pairing_nonce, worker_id }), info="postkey/v1/pair-mac")`.
//! - `compute_worker_pub_fingerprint` authenticates the Worker's `(Ed25519, ML-DSA-65)` public keys against the QR.
//! - Deterministic CBOR transcripts for `pair-bootstrap`, `pair-worker-challenge`, `pair-device-confirm`, and `pair-pop`.
//! - 6-digit `XXX-XXX` pairing commitment code binding `worker_challenge_nonce`.

use crate::SignerError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use postkey_types::{
    domain, serde_bytes_vec, to_canonical_cbor, Address, PairingBootstrapPayload, PairingMacSalt,
    PairingPopTranscript, PocketMode, PROTOCOL_VERSION,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Compute `base64url(SHA-256(canonical_cbor({ domain: "postkey/v1/worker-pub-fingerprint", ed25519, ml_dsa_65 })))`
/// matching `worker/src/crypto/pq.ts::computeWorkerPubFingerprint` byte-for-byte.
pub fn compute_worker_pub_fingerprint(
    ed25519_pub: &[u8],
    mldsa65_pub: &[u8],
) -> Result<String, SignerError> {
    #[derive(Serialize)]
    struct FingerprintPayload<'a> {
        domain: &'a str,
        #[serde(with = "serde_bytes_vec")]
        ed25519: Vec<u8>,
        #[serde(with = "serde_bytes_vec")]
        ml_dsa_65: Vec<u8>,
    }
    let cbor = to_canonical_cbor(&FingerprintPayload {
        domain: "postkey/v1/worker-pub-fingerprint",
        ed25519: ed25519_pub.to_vec(),
        ml_dsa_65: mldsa65_pub.to_vec(),
    })?;
    Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(&cbor)))
}

/// Derive the 32-byte QR `mac_key` binding `pairing_nonce`, `expires_at`, and `worker_id`.
pub fn derive_pairing_mac_key(
    bootstrap_secret: &[u8],
    worker_id: &str,
    pairing_nonce: &str,
    expires_at: u64,
) -> Result<Zeroizing<[u8; 32]>, SignerError> {
    if bootstrap_secret.len() < 16 {
        return Err(SignerError::InvalidKey(
            "bootstrap_secret must be at least 16 bytes".into(),
        ));
    }
    let salt_cbor = to_canonical_cbor(&PairingMacSalt {
        expires_at,
        pairing_nonce: pairing_nonce.to_string(),
        worker_id: worker_id.to_string(),
    })?;
    let hkdf = Hkdf::<Sha256>::new(Some(&salt_cbor), bootstrap_secret);
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf.expand(domain::PAIR_MAC_INFO, out.as_mut())
        .map_err(|_| SignerError::Kdf("pairing mac_key HKDF failed".into()))?;
    Ok(out)
}

/// Compute `HMAC-SHA256(mac_key, canonical_cbor(PairingBootstrapPayload))`.
pub fn compute_pairing_bootstrap_mac(
    mac_key: &[u8; 32],
    payload: &PairingBootstrapPayload,
) -> Result<[u8; 32], SignerError> {
    let cbor = to_canonical_cbor(payload)?;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(mac_key)
        .map_err(|e| SignerError::InvalidKey(e.to_string()))?;
    mac.update(&cbor);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    Ok(out)
}

/// Constant-time verification of `bootstrap_mac`.
pub fn verify_pairing_bootstrap_mac(
    mac_key: &[u8; 32],
    payload: &PairingBootstrapPayload,
    provided_mac: &[u8],
) -> Result<(), SignerError> {
    let cbor = to_canonical_cbor(payload)?;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(mac_key)
        .map_err(|e| SignerError::InvalidKey(e.to_string()))?;
    mac.update(&cbor);
    mac.verify_slice(provided_mac)
        .map_err(|_| SignerError::VerificationFailed("pairing bootstrap_mac mismatch".into()))
}

/// Build the canonical CBOR transcript signed by Worker in `/v1/device/pair/challenge`
/// (`domain: "postkey/v1/pair-worker-challenge"`).
#[allow(clippy::too_many_arguments)]
pub fn build_worker_challenge_transcript_cbor(
    worker_id: &str,
    device_id: &str,
    pairing_nonce: &str,
    worker_challenge_nonce: &str,
    expires_at: u64,
    device_auth_pub_ed25519: &[u8],
    device_auth_pub_mldsa65: &[u8],
    device_kem_pub_x25519: &[u8],
    device_kem_pub_mlkem768: &[u8],
    pocket_address: Address,
    pocket_mode: PocketMode,
    pocket_pub_key: &[u8],
) -> Result<Vec<u8>, SignerError> {
    #[derive(Serialize)]
    struct PubBundle {
        #[serde(with = "serde_bytes_vec")]
        device_auth_pub_ed25519: Vec<u8>,
        #[serde(with = "serde_bytes_vec")]
        device_auth_pub_mldsa65: Vec<u8>,
        #[serde(with = "serde_bytes_vec")]
        device_kem_pub_mlkem768: Vec<u8>,
        #[serde(with = "serde_bytes_vec")]
        device_kem_pub_x25519: Vec<u8>,
        pocket_address: String,
        pocket_mode: PocketMode,
        #[serde(with = "serde_bytes_vec")]
        pocket_pub_key: Vec<u8>,
    }
    #[derive(Serialize)]
    struct WorkerChallengeTr<'a> {
        device_id: &'a str,
        #[serde(with = "serde_bytes_vec")]
        device_pub_bundle_sha256: Vec<u8>,
        domain: &'a str,
        expires_at: u64,
        pairing_nonce: &'a str,
        version: &'a str,
        worker_challenge_nonce: &'a str,
        worker_id: &'a str,
    }
    let bundle_cbor = to_canonical_cbor(&PubBundle {
        device_auth_pub_ed25519: device_auth_pub_ed25519.to_vec(),
        device_auth_pub_mldsa65: device_auth_pub_mldsa65.to_vec(),
        device_kem_pub_mlkem768: device_kem_pub_mlkem768.to_vec(),
        device_kem_pub_x25519: device_kem_pub_x25519.to_vec(),
        pocket_address: pocket_address.to_lower_hex(),
        pocket_mode,
        pocket_pub_key: pocket_pub_key.to_vec(),
    })?;
    let bundle_sha = Sha256::digest(&bundle_cbor).to_vec();
    Ok(to_canonical_cbor(&WorkerChallengeTr {
        device_id,
        device_pub_bundle_sha256: bundle_sha,
        domain: "postkey/v1/pair-worker-challenge",
        expires_at,
        pairing_nonce,
        version: PROTOCOL_VERSION,
        worker_challenge_nonce,
        worker_id,
    })?)
}

/// Build the canonical CBOR transcript signed by `device-auth` in `/v1/device/pair/confirm`
/// (`domain: "postkey/v1/pair-device-confirm"`).
pub fn build_device_confirm_transcript_cbor(
    worker_id: &str,
    device_id: &str,
    pairing_nonce: &str,
    worker_challenge_nonce: &str,
    pocket_address: Address,
    pocket_mode: PocketMode,
) -> Result<Vec<u8>, SignerError> {
    #[derive(Serialize)]
    struct DeviceConfirmTr<'a> {
        device_id: &'a str,
        domain: &'a str,
        pairing_nonce: &'a str,
        pocket_address: String,
        pocket_mode: PocketMode,
        version: &'a str,
        worker_challenge_nonce: &'a str,
        worker_id: &'a str,
    }
    Ok(to_canonical_cbor(&DeviceConfirmTr {
        device_id,
        domain: "postkey/v1/pair-device-confirm",
        pairing_nonce,
        pocket_address: pocket_address.to_lower_hex(),
        pocket_mode,
        version: PROTOCOL_VERSION,
        worker_challenge_nonce,
        worker_id,
    })?)
}

/// Build the canonical CBOR Wallet Proof-of-Possession transcript (`domain: "postkey/v1/pair-pop"`).
pub fn build_wallet_pop_transcript_cbor(
    transcript: &PairingPopTranscript,
) -> Result<Vec<u8>, SignerError> {
    Ok(to_canonical_cbor(transcript)?)
}

/// Compute a 6-digit human-comparable pairing commitment code (`XXX-XXX`) matching
/// Worker (`worker/src/crypto/pq.ts`), binding `worker_challenge_nonce` via canonical CBOR.
pub fn compute_pairing_commitment(
    worker_id: &str,
    device_id: &str,
    pairing_nonce: &str,
    worker_challenge_nonce: &str,
    pocket_address: Address,
) -> Result<String, SignerError> {
    #[derive(Serialize)]
    struct CommitmentTranscript<'a> {
        device_id: &'a str,
        domain: &'a str,
        pairing_nonce: &'a str,
        pocket_address: String,
        worker_challenge_nonce: &'a str,
        worker_id: &'a str,
    }
    let cbor = to_canonical_cbor(&CommitmentTranscript {
        device_id,
        domain: "postkey/v1/pair-commitment",
        pairing_nonce,
        pocket_address: pocket_address.to_lower_hex(),
        worker_challenge_nonce,
        worker_id,
    })?;
    let digest = Sha256::digest(&cbor);
    let num = (((digest[0] as u32) << 16) | ((digest[1] as u32) << 8) | (digest[2] as u32))
        % 1_000_000;
    Ok(format!("{:03}-{:03}", num / 1000, num % 1000))
}

//! Strict key separation (DESIGN.md §3.1):
//! 1. `SpendingKeyVault`: Pocket Spending Key (biometrically gated, backed up via Recovery Kit)
//! 2. `DeviceIdentity`: Rotatable `device-kem` (`X25519 + ML-KEM-768`) + `device-auth`
//!    (`Ed25519 + ML-DSA-65`) — random per device, NEVER backed up, usable for inbox
//!    polling / Reject / Mute / Panic Freeze without unlocking spending keys!
//!
//! Includes domain-separated AES-256-GCM keystore sealing so OS Keychain / Keystore
//! stores only opaque encrypted blobs and raw secret bytes NEVER cross UniFFI.

use crate::bip32_eoa::EoaSpendingKey;
use crate::composite_sig::{CompositeKeypair, CompositePublicKey};
use crate::xwing_hpke::{open_approval_envelope, XWingKeypair};
use crate::SignerError;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use postkey_types::{
    domain, from_canonical_cbor, to_canonical_cbor, Address, DecryptedApprovalPayload,
    DeviceHttpTranscript, PocketMode, SealedApprovalEnvelope, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const KEYSTORE_SPENDING_AAD: &[u8] = b"postkey/v1/keystore-spending";
const KEYSTORE_DEVICE_AAD: &[u8] = b"postkey/v1/keystore-device";
const SEALED_BLOB_MAGIC: &[u8; 4] = b"PKB1";

/// Serializable public keys exported by `DeviceIdentity` for pairing & KEM rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePublicKeys {
    pub device_id: String,
    pub kem_key_version: u32,
    pub device_auth_pub_ed25519: String,
    pub device_auth_pub_mldsa65: String,
    pub device_kem_pub_x25519: String,
    pub device_kem_pub_mlkem768: String,
}

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
struct SealedSpendingPayload {
    secret_bytes: Vec<u8>,
    mnemonic_entropy: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
struct SealedDevicePayload {
    #[zeroize(skip)]
    device_id: String,
    #[zeroize(skip)]
    kem_key_version: u32,
    auth_ed25519_seed: Vec<u8>,
    auth_mldsa65_seed: Vec<u8>,
    kem_mlkem768_seed: Vec<u8>,
    kem_x25519_secret: Vec<u8>,
}

/// Opaque wrapper around the Stage 1 EOA Spending Key with keystore sealing.
pub struct SpendingKeyVault {
    eoa: EoaSpendingKey,
}

impl SpendingKeyVault {
    pub fn from_eoa(eoa: EoaSpendingKey) -> Self {
        Self { eoa }
    }

    pub fn eoa(&self) -> &EoaSpendingKey {
        &self.eoa
    }

    pub fn address(&self) -> Address {
        self.eoa.address()
    }

    pub fn pocket_mode(&self) -> PocketMode {
        PocketMode::Eoa
    }

    /// Encrypt the spending key for OS hardware-wrapped storage (e.g., iOS SE ECIES / Android StrongBox AES-GCM).
    /// Format: `b"PKB1" || nonce(12B) || aes256gcm_ciphertext(canonical_cbor)`.
    pub fn seal_for_keystore(&self, wrapping_key_32: &[u8]) -> Result<Vec<u8>, SignerError> {
        let payload = SealedSpendingPayload {
            secret_bytes: self.eoa.secret_bytes_internal().to_vec(),
            mnemonic_entropy: self.eoa.mnemonic_entropy_internal().map(|e| e.to_vec()),
        };
        let mut pt = Zeroizing::new(to_canonical_cbor(&payload)?);
        let blob = seal_blob(wrapping_key_32, KEYSTORE_SPENDING_AAD, &pt)?;
        pt.zeroize();
        Ok(blob)
    }

    pub fn unseal_from_keystore(
        sealed_blob: &[u8],
        wrapping_key_32: &[u8],
    ) -> Result<Self, SignerError> {
        let pt = Zeroizing::new(unseal_blob(
            wrapping_key_32,
            KEYSTORE_SPENDING_AAD,
            sealed_blob,
        )?);
        let mut payload: SealedSpendingPayload = from_canonical_cbor(&pt)?;
        let secret: [u8; 32] = payload
            .secret_bytes
            .as_slice()
            .try_into()
            .map_err(|_| SignerError::InvalidKey("invalid sealed spending key len".into()))?;
        let entropy: Option<[u8; 32]> = match &payload.mnemonic_entropy {
            Some(v) => Some(
                v.as_slice()
                    .try_into()
                    .map_err(|_| SignerError::InvalidKey("invalid sealed entropy len".into()))?,
            ),
            None => None,
        };
        payload.secret_bytes.zeroize();
        if let Some(ref mut e) = payload.mnemonic_entropy {
            e.zeroize();
        }
        let eoa = EoaSpendingKey::from_secret_and_entropy(secret, entropy)?;
        Ok(Self { eoa })
    }
}

/// Strictly separated per-device transport (`device-kem`) and authentication (`device-auth`) keys.
///
/// SECURITY INVARIANT:
/// - NEVER holds spending keys.
/// - NEVER included in offline Recovery Kits (lost devices are replaced with fresh identities!).
/// - `device-kem` can be rotated independently for forward secrecy.
pub struct DeviceIdentity {
    device_id: String,
    kem_key_version: u32,
    auth: CompositeKeypair,
    kem: XWingKeypair,
}

impl DeviceIdentity {
    pub fn generate(device_id: String) -> Result<Self, SignerError> {
        if device_id.trim().is_empty() {
            return Err(SignerError::InvalidKey("device_id cannot be empty".into()));
        }
        Ok(Self {
            device_id,
            kem_key_version: 1,
            auth: CompositeKeypair::generate()?,
            kem: XWingKeypair::generate()?,
        })
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn kem_key_version(&self) -> u32 {
        self.kem_key_version
    }

    pub fn auth_keypair(&self) -> &CompositeKeypair {
        &self.auth
    }

    pub fn kem_keypair(&self) -> &XWingKeypair {
        &self.kem
    }

    pub fn public_keys(&self) -> DevicePublicKeys {
        DevicePublicKeys {
            device_id: self.device_id.clone(),
            kem_key_version: self.kem_key_version,
            device_auth_pub_ed25519: self.auth.public_key().ed25519_b64u(),
            device_auth_pub_mldsa65: self.auth.public_key().ml_dsa_65_b64u(),
            device_kem_pub_x25519: self.kem.public_key().x25519_b64u(),
            device_kem_pub_mlkem768: self.kem.public_key().ml_kem_768_b64u(),
        }
    }

    /// Rotate `device-kem` (`X25519 + ML-KEM-768`) for forward secrecy while keeping `device-auth`.
    pub fn rotate_kem(&mut self) -> Result<DevicePublicKeys, SignerError> {
        let new_kem = XWingKeypair::generate()?;
        self.kem = new_kem;
        self.kem_key_version = self.kem_key_version.saturating_add(1);
        Ok(self.public_keys())
    }

    /// Decrypt and authenticate a Worker `SealedApprovalEnvelope` without unlocking spending keys!
    pub fn open_envelope(
        &self,
        envelope: &SealedApprovalEnvelope,
        expected_worker_id: &str,
        worker_auth_pk: &CompositePublicKey,
        now_unix: u64,
    ) -> Result<DecryptedApprovalPayload, SignerError> {
        open_approval_envelope(
            envelope,
            expected_worker_id,
            &self.device_id,
            worker_auth_pk,
            &self.kem,
            now_unix,
        )
    }

    /// Sign an HTTP request to `/v1/device/*` (including canonical `path_and_query` per #11/#13).
    /// Returns base64url (no pad) of the 3373-byte LAMPS composite signature for `X-Postkey-Signature`.
    pub fn sign_http_request(
        &self,
        method: &str,
        path_and_query: &str,
        body_bytes: &[u8],
        worker_id: &str,
        ts: u64,
        nonce: &str,
    ) -> Result<String, SignerError> {
        let body_sha256 = Sha256::digest(body_bytes).to_vec();
        let transcript = DeviceHttpTranscript {
            body_sha256,
            device_id: self.device_id.clone(),
            domain: domain::DEVICE_HTTP.to_string(),
            method: method.to_ascii_uppercase(),
            nonce: nonce.to_string(),
            path_and_query: path_and_query.to_string(),
            ts,
            version: PROTOCOL_VERSION.to_string(),
            worker_id: worker_id.to_string(),
        };
        let cbor = to_canonical_cbor(&transcript)?;
        self.auth.sign_transcript_b64u(&cbor)
    }

    /// Seal device identity keys into an opaque encrypted blob for OS Keychain/Keystore
    /// (`AfterFirstUnlockThisDeviceOnly` — never backed up!).
    pub fn seal_for_keystore(&self, wrapping_key_32: &[u8]) -> Result<Vec<u8>, SignerError> {
        let (ed_seed, mldsa_seed) = self.auth.seeds_internal();
        let (mlkem_seed, x_sec) = self.kem.seeds_internal();
        let payload = SealedDevicePayload {
            device_id: self.device_id.clone(),
            kem_key_version: self.kem_key_version,
            auth_ed25519_seed: ed_seed.to_vec(),
            auth_mldsa65_seed: mldsa_seed.to_vec(),
            kem_mlkem768_seed: mlkem_seed.to_vec(),
            kem_x25519_secret: x_sec.to_vec(),
        };
        let mut pt = Zeroizing::new(to_canonical_cbor(&payload)?);
        let blob = seal_blob(wrapping_key_32, KEYSTORE_DEVICE_AAD, &pt)?;
        pt.zeroize();
        Ok(blob)
    }

    pub fn unseal_from_keystore(
        sealed_blob: &[u8],
        wrapping_key_32: &[u8],
    ) -> Result<Self, SignerError> {
        let pt = Zeroizing::new(unseal_blob(
            wrapping_key_32,
            KEYSTORE_DEVICE_AAD,
            sealed_blob,
        )?);
        let mut payload: SealedDevicePayload = from_canonical_cbor(&pt)?;
        let ed_seed: [u8; 32] = payload
            .auth_ed25519_seed
            .as_slice()
            .try_into()
            .map_err(|_| SignerError::InvalidKey("invalid sealed ed25519 seed".into()))?;
        let mldsa_seed: [u8; 32] = payload
            .auth_mldsa65_seed
            .as_slice()
            .try_into()
            .map_err(|_| SignerError::InvalidKey("invalid sealed mldsa65 seed".into()))?;
        let mlkem_seed: [u8; 64] = payload
            .kem_mlkem768_seed
            .as_slice()
            .try_into()
            .map_err(|_| SignerError::InvalidKey("invalid sealed mlkem768 seed".into()))?;
        let x_sec: [u8; 32] = payload
            .kem_x25519_secret
            .as_slice()
            .try_into()
            .map_err(|_| SignerError::InvalidKey("invalid sealed x25519 secret".into()))?;

        payload.auth_ed25519_seed.zeroize();
        payload.auth_mldsa65_seed.zeroize();
        payload.kem_mlkem768_seed.zeroize();
        payload.kem_x25519_secret.zeroize();

        Ok(Self {
            device_id: payload.device_id.clone(),
            kem_key_version: payload.kem_key_version,
            auth: CompositeKeypair::from_seeds(ed_seed, mldsa_seed)?,
            kem: XWingKeypair::from_seeds(mlkem_seed, x_sec)?,
        })
    }
}

fn seal_blob(wrapping_key_32: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SignerError> {
    if wrapping_key_32.len() != 32 {
        return Err(SignerError::InvalidKey(
            "keystore wrapping key must be exactly 32 bytes".into(),
        ));
    }
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|e| SignerError::Rng(e.to_string()))?;
    let cipher = Aes256Gcm::new_from_slice(wrapping_key_32).map_err(|_| SignerError::AeadFailed)?;
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| SignerError::AeadFailed)?;
    let mut out = Vec::with_capacity(4 + 12 + ct.len());
    out.extend_from_slice(SEALED_BLOB_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn unseal_blob(wrapping_key_32: &[u8], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, SignerError> {
    if wrapping_key_32.len() != 32 {
        return Err(SignerError::InvalidKey(
            "keystore wrapping key must be exactly 32 bytes".into(),
        ));
    }
    if blob.len() < 4 + 12 + 16 || &blob[..4] != SEALED_BLOB_MAGIC {
        return Err(SignerError::AeadFailed);
    }
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&blob[4..16]);
    let cipher = Aes256Gcm::new_from_slice(wrapping_key_32).map_err(|_| SignerError::AeadFailed)?;
    cipher
        .decrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: &blob[16..],
                aad,
            },
        )
        .map_err(|_| SignerError::AeadFailed)
}

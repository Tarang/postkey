//! Standardized Hybrid Post-Quantum Application Envelope:
//! **X-Wing KEM (`ML-KEM-768 + X25519`, `draft-connolly-cfrg-xwing-kem`, `kem_id = 0x647a`)**
//! and **RFC 9180 HPKE Base Mode (`HKDF-SHA256`, `AES-256-GCM`)**
//! (`suite = "xwing-hpke-sha256-aes256gcm-v1"`).
//!
//! Security properties:
//! - Hybrid PQ KEM combining ML-KEM-768 (FIPS 203) and X25519 (RFC 7748) via exact X-Wing SHA3-256 combiner.
//! - Rejects non-contributory low-order X25519 points (`was_contributory()`).
//! - RFC 9180 KeySchedule derives both AES-256-GCM key and 12-byte `base_nonce` from fresh
//!   ephemeral KEM shared secret + per-envelope 16-byte CSPRNG `envelope_salt` (ZERO static zero nonces!).
//! - Binds `(version, worker_id, device_id, approval_id, sequence, expires_at, domain)` in canonical CBOR AAD.
//! - Requires valid Worker LAMPS composite signature (`Ed25519 + ML-DSA-65`) BEFORE decryption.

use crate::composite_sig::{
    verify_composite_signature_b64u, CompositeKeypair, CompositePublicKey,
};
use crate::SignerError;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, KeyExport, TryKeyInit};
use ml_kem::{
    Ciphertext as MlKemCiphertext, DecapsulationKey768, EncapsulationKey768, MlKem768,
    Seed as MlKemSeed, B32,
};
use postkey_types::{
    domain, from_canonical_cbor, to_canonical_cbor, DecryptedApprovalPayload, EnvelopeAad,
    SealedApprovalEnvelope, WorkerApprovalTranscript, ENVELOPE_SUITE_ID, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Exact 6-byte X-Wing combiner label (`\./ /^\`) per `draft-connolly-cfrg-xwing-kem`.
pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const X25519_LEN: usize = 32;
pub const XWING_PK_LEN: usize = MLKEM768_EK_LEN + X25519_LEN; // 1216 bytes
pub const XWING_CT_LEN: usize = MLKEM768_CT_LEN + X25519_LEN; // 1120 bytes

/// RFC 9180 HPKE Suite ID: `b"HPKE" || kem_id(0x647a X-Wing) || kdf_id(0x0001 HKDF-SHA256) || aead_id(0x0002 AES-256-GCM)`.
const HPKE_SUITE_ID: [u8; 10] = [b'H', b'P', b'K', b'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02];
const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XWingPublicKey {
    pub ml_kem_768: Vec<u8>,
    pub x25519: [u8; 32],
}

impl XWingPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(XWING_PK_LEN);
        out.extend_from_slice(&self.ml_kem_768);
        out.extend_from_slice(&self.x25519);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SignerError> {
        if bytes.len() != XWING_PK_LEN {
            return Err(SignerError::InvalidKey(format!(
                "X-Wing public key must be {XWING_PK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut x25519 = [0u8; 32];
        x25519.copy_from_slice(&bytes[MLKEM768_EK_LEN..]);
        Ok(Self {
            ml_kem_768: bytes[..MLKEM768_EK_LEN].to_vec(),
            x25519,
        })
    }

    pub fn ml_kem_768_b64u(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.ml_kem_768)
    }

    pub fn x25519_b64u(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.x25519)
    }
}

/// Rotatable per-device X-Wing (`ML-KEM-768 + X25519`) decapsulation keypair (`device-kem`).
/// Never backed up; zeroized on drop.
#[derive(ZeroizeOnDrop)]
pub struct XWingKeypair {
    mlkem768_seed: [u8; 64],
    x25519_secret: [u8; 32],
    #[zeroize(skip)]
    public_key: XWingPublicKey,
}

impl XWingKeypair {
    pub fn generate() -> Result<Self, SignerError> {
        let mut ml_seed = [0u8; 64];
        let mut x_secret = [0u8; 32];
        getrandom::fill(&mut ml_seed).map_err(|e| SignerError::Rng(e.to_string()))?;
        getrandom::fill(&mut x_secret).map_err(|e| SignerError::Rng(e.to_string()))?;
        Self::from_seeds(ml_seed, x_secret)
    }

    pub fn from_seeds(mlkem768_seed: [u8; 64], x25519_secret: [u8; 32]) -> Result<Self, SignerError> {
        let seed_arr: MlKemSeed = mlkem768_seed.into();
        let dk = DecapsulationKey768::from_seed(seed_arr);
        let ek_bytes = dk.encapsulation_key().to_bytes().to_vec();

        let x_sk = X25519StaticSecret::from(x25519_secret);
        let x_pk = X25519PublicKey::from(&x_sk).to_bytes();

        debug_assert_eq!(ek_bytes.len(), MLKEM768_EK_LEN);

        Ok(Self {
            mlkem768_seed,
            x25519_secret,
            public_key: XWingPublicKey {
                ml_kem_768: ek_bytes,
                x25519: x_pk,
            },
        })
    }

    pub(crate) fn seeds_internal(&self) -> ([u8; 64], [u8; 32]) {
        (self.mlkem768_seed, self.x25519_secret)
    }

    pub fn public_key(&self) -> &XWingPublicKey {
        &self.public_key
    }
}

/// X-Wing KEM combiner: `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL)`.
fn xwing_combine(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    hasher.update(ss_m);
    hasher.update(ss_x);
    hasher.update(ct_x);
    hasher.update(pk_x);
    hasher.update(XWING_LABEL);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

/// Deterministic X-Wing encapsulation (for reproducible cross-language fixtures).
pub fn xwing_encapsulate_deterministic(
    recipient_pk: &XWingPublicKey,
    ml_kem_m: &[u8; 32],
    x25519_eph_sk_bytes: [u8; 32],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), SignerError> {
    let ek = EncapsulationKey768::new_from_slice(&recipient_pk.ml_kem_768)
        .map_err(|_| SignerError::Kem("invalid ML-KEM-768 encapsulation key".into()))?;
    let m_arr: B32 = (*ml_kem_m).into();
    let (ct_m, ss_m_arr) = ek.encapsulate_deterministic(&m_arr);
    let mut ss_m = Zeroizing::new([0u8; 32]);
    ss_m.copy_from_slice(ss_m_arr.as_slice());

    let eph_sk = X25519StaticSecret::from(x25519_eph_sk_bytes);
    let ct_x = X25519PublicKey::from(&eph_sk).to_bytes();
    let recip_x_pk = X25519PublicKey::from(recipient_pk.x25519);
    let ss_x_raw = eph_sk.diffie_hellman(&recip_x_pk);
    if !ss_x_raw.was_contributory() {
        return Err(SignerError::Kem(
            "non-contributory low-order X25519 public key rejected".into(),
        ));
    }
    let ss_x = Zeroizing::new(*ss_x_raw.as_bytes());

    let combined = xwing_combine(&ss_m, &ss_x, &ct_x, &recipient_pk.x25519);

    let mut ct = Vec::with_capacity(XWING_CT_LEN);
    ct.extend_from_slice(ct_m.as_slice());
    ct.extend_from_slice(&ct_x);
    debug_assert_eq!(ct.len(), XWING_CT_LEN);
    Ok((ct, combined))
}

/// Randomized X-Wing encapsulation using OS CSPRNG.
pub fn xwing_encapsulate(
    recipient_pk: &XWingPublicKey,
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), SignerError> {
    let mut m = Zeroizing::new([0u8; 32]);
    let mut x_eph = Zeroizing::new([0u8; 32]);
    getrandom::fill(m.as_mut()).map_err(|e| SignerError::Rng(e.to_string()))?;
    getrandom::fill(x_eph.as_mut()).map_err(|e| SignerError::Rng(e.to_string()))?;
    xwing_encapsulate_deterministic(recipient_pk, &m, *x_eph)
}

/// X-Wing decapsulation using recipient's `XWingKeypair`.
pub fn xwing_decapsulate(
    kp: &XWingKeypair,
    enc_ct: &[u8],
) -> Result<Zeroizing<[u8; 32]>, SignerError> {
    if enc_ct.len() != XWING_CT_LEN {
        return Err(SignerError::Kem(format!(
            "X-Wing ciphertext must be {XWING_CT_LEN} bytes, got {}",
            enc_ct.len()
        )));
    }
    let seed_arr: MlKemSeed = kp.mlkem768_seed.into();
    let dk = DecapsulationKey768::from_seed(seed_arr);
    let ct_m = MlKemCiphertext::<MlKem768>::try_from(&enc_ct[..MLKEM768_CT_LEN])
        .map_err(|_| SignerError::Kem("invalid ML-KEM-768 ciphertext slice".into()))?;
    let ss_m_arr = dk.decapsulate(&ct_m);
    let mut ss_m = Zeroizing::new([0u8; 32]);
    ss_m.copy_from_slice(ss_m_arr.as_slice());

    let mut ct_x = [0u8; 32];
    ct_x.copy_from_slice(&enc_ct[MLKEM768_CT_LEN..]);
    let x_sk = X25519StaticSecret::from(kp.x25519_secret);
    let eph_pk = X25519PublicKey::from(ct_x);
    let ss_x_raw = x_sk.diffie_hellman(&eph_pk);
    if !ss_x_raw.was_contributory() {
        return Err(SignerError::Kem(
            "non-contributory X25519 ephemeral key in ciphertext rejected".into(),
        ));
    }
    let ss_x = Zeroizing::new(*ss_x_raw.as_bytes());

    Ok(xwing_combine(&ss_m, &ss_x, &ct_x, &kp.public_key.x25519))
}

// ---------------------------------------------------------------------------
// RFC 9180 HPKE Base Mode KeySchedule (HKDF-SHA256 + AES-256-GCM)
// ---------------------------------------------------------------------------

fn hpke_labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut labeled_ikm =
        Vec::with_capacity(HPKE_VERSION_LABEL.len() + HPKE_SUITE_ID.len() + label.len() + ikm.len());
    labeled_ikm.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_ikm.extend_from_slice(&HPKE_SUITE_ID);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled_ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

fn hpke_labeled_expand(
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, SignerError> {
    let out_len_u16 = u16::try_from(out_len)
        .map_err(|_| SignerError::Kdf("HPKE LabeledExpand out_len exceeds u16".into()))?;
    let mut labeled_info = Vec::with_capacity(
        2 + HPKE_VERSION_LABEL.len() + HPKE_SUITE_ID.len() + label.len() + info.len(),
    );
    labeled_info.extend_from_slice(&out_len_u16.to_be_bytes());
    labeled_info.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_info.extend_from_slice(&HPKE_SUITE_ID);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);

    let hkdf = Hkdf::<Sha256>::from_prk(prk).map_err(|_| SignerError::Kdf("invalid PRK".into()))?;
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    hkdf.expand(&labeled_info, &mut out)
        .map_err(|_| SignerError::Kdf("HPKE LabeledExpand failed".into()))?;
    Ok(out)
}

/// Derive `(aes256_key, aes_gcm_base_nonce)` via RFC 9180 Base mode KeySchedule.
/// `envelope_salt` (16B random) is bound into `info` so every envelope gets a fresh key+nonce pair.
pub fn hpke_key_schedule_base(
    shared_secret: &[u8; 32],
    envelope_salt: &[u8; 16],
) -> Result<(Zeroizing<[u8; 32]>, [u8; 12]), SignerError> {
    let mut info = Vec::with_capacity(domain::ENVELOPE_INFO.len() + 16);
    info.extend_from_slice(domain::ENVELOPE_INFO);
    info.extend_from_slice(envelope_salt);

    let psk_id_hash = Zeroizing::new(hpke_labeled_extract(b"", b"psk_id_hash", b""));
    let info_hash = Zeroizing::new(hpke_labeled_extract(b"", b"info_hash", &info));

    let mut key_schedule_context = Zeroizing::new(Vec::with_capacity(1 + 32 + 32));
    key_schedule_context.push(0x00); // mode_base
    key_schedule_context.extend_from_slice(psk_id_hash.as_ref());
    key_schedule_context.extend_from_slice(info_hash.as_ref());

    let secret = Zeroizing::new(hpke_labeled_extract(shared_secret, b"secret", b""));
    let key_vec = hpke_labeled_expand(&secret, b"key", &key_schedule_context, 32)?;
    let nonce_vec = hpke_labeled_expand(&secret, b"base_nonce", &key_schedule_context, 12)?;

    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&key_vec);
    let mut base_nonce = [0u8; 12];
    base_nonce.copy_from_slice(&nonce_vec);
    Ok((key, base_nonce))
}

/// Seal a `DecryptedApprovalPayload` into a `SealedApprovalEnvelope` using X-Wing/HPKE
/// and sign the authenticated transcript with the Worker's LAMPS composite identity key.
#[allow(clippy::too_many_arguments)]
pub fn seal_approval_envelope(
    worker_id: &str,
    device_id: &str,
    kem_key_version: u32,
    device_kem_pk: &XWingPublicKey,
    worker_auth_kp: &CompositeKeypair,
    payload: &DecryptedApprovalPayload,
) -> Result<SealedApprovalEnvelope, SignerError> {
    let mut envelope_salt = [0u8; 16];
    getrandom::fill(&mut envelope_salt).map_err(|e| SignerError::Rng(e.to_string()))?;
    let (enc_ct, shared_secret) = xwing_encapsulate(device_kem_pk)?;
    seal_approval_envelope_with_ephemeral(
        worker_id,
        device_id,
        kem_key_version,
        worker_auth_kp,
        payload,
        envelope_salt,
        enc_ct,
        &shared_secret,
    )
}

/// Deterministic sealing helper (used by both `seal_approval_envelope` and cross-language fixture generation).
#[allow(clippy::too_many_arguments)]
pub fn seal_approval_envelope_with_ephemeral(
    worker_id: &str,
    device_id: &str,
    kem_key_version: u32,
    worker_auth_kp: &CompositeKeypair,
    payload: &DecryptedApprovalPayload,
    envelope_salt: [u8; 16],
    enc_ct: Vec<u8>,
    shared_secret: &[u8; 32],
) -> Result<SealedApprovalEnvelope, SignerError> {
    let plaintext_cbor = Zeroizing::new(to_canonical_cbor(payload)?);
    let aad = EnvelopeAad {
        approval_id: payload.approval_id.clone(),
        device_id: device_id.to_string(),
        domain: domain::ENVELOPE_AAD.to_string(),
        expires_at: payload.expires_at,
        sequence: payload.sequence,
        version: PROTOCOL_VERSION.to_string(),
        worker_id: worker_id.to_string(),
    };
    let aad_cbor = to_canonical_cbor(&aad)?;

    let (aes_key, base_nonce) = hpke_key_schedule_base(shared_secret, &envelope_salt)?;
    let cipher = Aes256Gcm::new_from_slice(aes_key.as_ref())
        .map_err(|_| SignerError::AeadFailed)?;
    let nonce = Nonce::from(base_nonce);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext_cbor.as_ref(),
                aad: &aad_cbor,
            },
        )
        .map_err(|_| SignerError::AeadFailed)?;

    // Encrypt-then-Sign: Worker signs canonical transcript binding salt + enc_ct + ciphertext
    let payload_sha256 = envelope_signature_payload_hash(&envelope_salt, &enc_ct, &ciphertext);
    let transcript = WorkerApprovalTranscript {
        approval_id: payload.approval_id.clone(),
        chain_id: payload.chain_id.as_u64(),
        device_id: device_id.to_string(),
        domain: domain::WORKER_APPROVAL.to_string(),
        expires_at: payload.expires_at,
        payload_sha256: payload_sha256.to_vec(),
        sequence: payload.sequence,
        version: PROTOCOL_VERSION.to_string(),
        worker_id: worker_id.to_string(),
    };
    let transcript_cbor = to_canonical_cbor(&transcript)?;
    let worker_sig_b64u = worker_auth_kp.sign_transcript_b64u(&transcript_cbor)?;

    Ok(SealedApprovalEnvelope {
        suite: ENVELOPE_SUITE_ID.to_string(),
        version: PROTOCOL_VERSION.to_string(),
        worker_id: worker_id.to_string(),
        device_id: device_id.to_string(),
        approval_id: payload.approval_id.clone(),
        chain_id: payload.chain_id.as_u64(),
        sequence: payload.sequence,
        expires_at: payload.expires_at,
        kem_key_version,
        envelope_salt: URL_SAFE_NO_PAD.encode(envelope_salt),
        enc_ct: URL_SAFE_NO_PAD.encode(&enc_ct),
        ciphertext: URL_SAFE_NO_PAD.encode(&ciphertext),
        worker_signature: worker_sig_b64u,
    })
}

/// Open and authenticate a `SealedApprovalEnvelope` on the phone:
/// 1. Validates protocol version, suite ID, expected `worker_id`, expected `device_id`, and `now_unix <= expires_at`.
/// 2. Verifies the Worker's LAMPS composite signature (`Ed25519 + ML-DSA-65`) BEFORE decrypting.
/// 3. Decapsulates X-Wing KEM and decrypts AES-256-GCM with canonical CBOR AAD.
/// 4. Validates canonical CBOR plaintext and cross-checks inner metadata against outer authenticated headers!
pub fn open_approval_envelope(
    envelope: &SealedApprovalEnvelope,
    expected_worker_id: &str,
    expected_device_id: &str,
    worker_auth_pk: &CompositePublicKey,
    device_kem_kp: &XWingKeypair,
    now_unix: u64,
) -> Result<DecryptedApprovalPayload, SignerError> {
    if envelope.suite != ENVELOPE_SUITE_ID {
        return Err(SignerError::EnvelopeInvalid(format!(
            "unsupported suite: {}",
            envelope.suite
        )));
    }
    if envelope.version != PROTOCOL_VERSION {
        return Err(SignerError::EnvelopeInvalid(format!(
            "unsupported protocol version: {}",
            envelope.version
        )));
    }
    if envelope.worker_id != expected_worker_id {
        return Err(SignerError::EnvelopeInvalid("worker_id mismatch".into()));
    }
    if envelope.device_id != expected_device_id {
        return Err(SignerError::EnvelopeInvalid("device_id mismatch".into()));
    }
    if now_unix == 0 {
        return Err(SignerError::EnvelopeInvalid(
            "now_unix must be > 0 to enforce envelope expiration".into(),
        ));
    }
    if now_unix > envelope.expires_at {
        return Err(SignerError::EnvelopeInvalid(format!(
            "envelope expired (now={now_unix} > expires_at={})",
            envelope.expires_at
        )));
    }

    let salt_vec = URL_SAFE_NO_PAD
        .decode(&envelope.envelope_salt)
        .map_err(|e| SignerError::Encoding(format!("envelope_salt: {e}")))?;
    let envelope_salt: [u8; 16] = salt_vec
        .try_into()
        .map_err(|_| SignerError::EnvelopeInvalid("envelope_salt must be 16 bytes".into()))?;
    let enc_ct = URL_SAFE_NO_PAD
        .decode(&envelope.enc_ct)
        .map_err(|e| SignerError::Encoding(format!("enc_ct: {e}")))?;
    let ciphertext = URL_SAFE_NO_PAD
        .decode(&envelope.ciphertext)
        .map_err(|e| SignerError::Encoding(format!("ciphertext: {e}")))?;

    // Encrypt-then-Sign: verify Worker composite signature BEFORE decapsulation/decryption
    let payload_sha256 = envelope_signature_payload_hash(&envelope_salt, &enc_ct, &ciphertext);
    let transcript = WorkerApprovalTranscript {
        approval_id: envelope.approval_id.clone(),
        chain_id: envelope.chain_id,
        device_id: envelope.device_id.clone(),
        domain: domain::WORKER_APPROVAL.to_string(),
        expires_at: envelope.expires_at,
        payload_sha256: payload_sha256.to_vec(),
        sequence: envelope.sequence,
        version: envelope.version.clone(),
        worker_id: envelope.worker_id.clone(),
    };
    let transcript_cbor = to_canonical_cbor(&transcript)?;
    verify_composite_signature_b64u(worker_auth_pk, &transcript_cbor, &envelope.worker_signature)?;

    // Decapsulate X-Wing KEM and decrypt with AAD
    let shared_secret = xwing_decapsulate(device_kem_kp, &enc_ct)?;
    let (aes_key, base_nonce) = hpke_key_schedule_base(&shared_secret, &envelope_salt)?;

    let aad = EnvelopeAad {
        approval_id: envelope.approval_id.clone(),
        device_id: envelope.device_id.clone(),
        domain: domain::ENVELOPE_AAD.to_string(),
        expires_at: envelope.expires_at,
        sequence: envelope.sequence,
        version: envelope.version.clone(),
        worker_id: envelope.worker_id.clone(),
    };
    let aad_cbor = to_canonical_cbor(&aad)?;

    let cipher = Aes256Gcm::new_from_slice(aes_key.as_ref())
        .map_err(|_| SignerError::AeadFailed)?;
    let nonce = Nonce::from(base_nonce);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &aad_cbor,
                },
            )
            .map_err(|_| SignerError::AeadFailed)?,
    );

    let payload: DecryptedApprovalPayload = from_canonical_cbor(&plaintext)?;

    // Cross-check inner decrypted fields against authenticated outer envelope header
    if payload.approval_id != envelope.approval_id
        || payload.sequence != envelope.sequence
        || payload.expires_at != envelope.expires_at
        || payload.chain_id.as_u64() != envelope.chain_id
    {
        return Err(SignerError::EnvelopeInvalid(
            "inner decrypted payload metadata does not match authenticated envelope header".into(),
        ));
    }

    Ok(payload)
}

fn envelope_signature_payload_hash(
    envelope_salt: &[u8; 16],
    enc_ct: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(envelope_salt);
    h.update((enc_ct.len() as u64).to_be_bytes());
    h.update(enc_ct);
    h.update((ciphertext.len() as u64).to_be_bytes());
    h.update(ciphertext);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

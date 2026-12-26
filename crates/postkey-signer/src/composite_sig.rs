//! LAMPS-style hybrid composite signatures (`Ed25519 + ML-DSA-65`, suite
//! `lamps-ed25519-mldsa65-v1`) with strict AND-combiner verification.
//!
//! Cross-language wire profile (Rust <-> Cloudflare WebCrypto `ML-DSA-65`):
//! - `M' = b"postkey/v1/lamps-ed25519-mldsa65" || 0x00 || 0x0a || b"postkey/v1" || SHA-512(transcript_cbor)`
//! - Signed by BOTH Ed25519 (64B) AND ML-DSA-65 (3309B, empty FIPS-204 internal ctx `b""`)
//! - Wire signature = exact 3373 bytes `ed25519_sig(64) || mldsa65_sig(3309)`
//! - Verification fails closed unless BOTH halves succeed (`verify_strict` for Ed25519 + ML-DSA-65).

use crate::SignerError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature as EdSignature, Signer as EdSigner, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, Seed as MlDsaSeed,
    Signature as MlSignature, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey,
};
use postkey_types::{
    domain, CanonicalTokenRegistry, RegistrySignature, RegistrySignerPublicKey,
    COMPOSITE_SIG_SUITE_ID,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::ZeroizeOnDrop;

pub const ED25519_PK_LEN: usize = 32;
pub const MLDSA65_PK_LEN: usize = 1952;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const COMPOSITE_SIG_LEN: usize = ED25519_SIG_LEN + MLDSA65_SIG_LEN; // 3373 bytes

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositePublicKey {
    pub ed25519: Vec<u8>,
    pub ml_dsa_65: Vec<u8>,
}

impl CompositePublicKey {
    pub fn from_hex(ed25519_hex: &str, ml_dsa_65_hex: &str) -> Result<Self, SignerError> {
        let ed = hex::decode(ed25519_hex.strip_prefix("0x").unwrap_or(ed25519_hex))
            .map_err(|e| SignerError::InvalidKey(format!("ed25519 pk hex: {e}")))?;
        let ml = hex::decode(ml_dsa_65_hex.strip_prefix("0x").unwrap_or(ml_dsa_65_hex))
            .map_err(|e| SignerError::InvalidKey(format!("mldsa65 pk hex: {e}")))?;
        if ed.len() != ED25519_PK_LEN {
            return Err(SignerError::InvalidKey(format!(
                "expected {ED25519_PK_LEN}B Ed25519 pk, got {}",
                ed.len()
            )));
        }
        if ml.len() != MLDSA65_PK_LEN {
            return Err(SignerError::InvalidKey(format!(
                "expected {MLDSA65_PK_LEN}B ML-DSA-65 pk, got {}",
                ml.len()
            )));
        }
        Ok(Self {
            ed25519: ed,
            ml_dsa_65: ml,
        })
    }

    pub fn ed25519_hex(&self) -> String {
        hex::encode(&self.ed25519)
    }

    pub fn ml_dsa_65_hex(&self) -> String {
        hex::encode(&self.ml_dsa_65)
    }

    pub fn ed25519_b64u(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.ed25519)
    }

    pub fn ml_dsa_65_b64u(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.ml_dsa_65)
    }
}

/// Hybrid `Ed25519 + ML-DSA-65` signing keypair (`device-auth` or Worker identity).
/// Seeds are zeroized on drop and never exposed raw over FFI.
#[derive(ZeroizeOnDrop)]
pub struct CompositeKeypair {
    ed25519_seed: [u8; 32],
    mldsa65_seed: [u8; 32],
    #[zeroize(skip)]
    public_key: CompositePublicKey,
}

impl CompositeKeypair {
    pub fn generate() -> Result<Self, SignerError> {
        let mut ed_seed = [0u8; 32];
        let mut ml_seed = [0u8; 32];
        getrandom::fill(&mut ed_seed).map_err(|e| SignerError::Rng(e.to_string()))?;
        getrandom::fill(&mut ml_seed).map_err(|e| SignerError::Rng(e.to_string()))?;
        Self::from_seeds(ed_seed, ml_seed)
    }

    pub fn from_seeds(ed25519_seed: [u8; 32], mldsa65_seed: [u8; 32]) -> Result<Self, SignerError> {
        let ed_sk = EdSigningKey::from_bytes(&ed25519_seed);
        let ed_pk = ed_sk.verifying_key().to_bytes().to_vec();

        let ml_seed_arr: MlDsaSeed = mldsa65_seed.into();
        let ml_sk = MlSigningKey::<MlDsa65>::from_seed(&ml_seed_arr);
        let ml_pk = ml_sk.verifying_key().encode().to_vec();

        debug_assert_eq!(ed_pk.len(), ED25519_PK_LEN);
        debug_assert_eq!(ml_pk.len(), MLDSA65_PK_LEN);

        Ok(Self {
            ed25519_seed,
            mldsa65_seed,
            public_key: CompositePublicKey {
                ed25519: ed_pk,
                ml_dsa_65: ml_pk,
            },
        })
    }

    pub(crate) fn seeds_internal(&self) -> ([u8; 32], [u8; 32]) {
        (self.ed25519_seed, self.mldsa65_seed)
    }

    pub fn public_key(&self) -> &CompositePublicKey {
        &self.public_key
    }

    /// Sign canonical CBOR transcript bytes with BOTH Ed25519 and ML-DSA-65.
    /// Returns exact 3373-byte `ed25519_sig(64) || mldsa65_sig(3309)`.
    pub fn sign_transcript(&self, transcript_cbor: &[u8]) -> Result<Vec<u8>, SignerError> {
        let m_prime = build_composite_prehash(transcript_cbor);

        let ed_sk = EdSigningKey::from_bytes(&self.ed25519_seed);
        let ed_sig = ed_sk.sign(&m_prime);

        let ml_seed_arr: MlDsaSeed = self.mldsa65_seed.into();
        let ml_sk = MlSigningKey::<MlDsa65>::from_seed(&ml_seed_arr);
        let ml_sig = ml_sk
            .expanded_key()
            .sign_deterministic(&m_prime, b"")
            .map_err(|e| SignerError::Signing(format!("ML-DSA-65 sign failed: {e}")))?;
        let ml_sig_bytes = ml_sig.encode();

        let mut out = Vec::with_capacity(COMPOSITE_SIG_LEN);
        out.extend_from_slice(&ed_sig.to_bytes());
        out.extend_from_slice(&ml_sig_bytes);
        debug_assert_eq!(out.len(), COMPOSITE_SIG_LEN);
        Ok(out)
    }

    pub fn sign_transcript_b64u(&self, transcript_cbor: &[u8]) -> Result<String, SignerError> {
        let raw = self.sign_transcript(transcript_cbor)?;
        Ok(URL_SAFE_NO_PAD.encode(raw))
    }
}

/// Build the LAMPS-style pre-hashed domain-separated message `M'`:
/// `b"postkey/v1/lamps-ed25519-mldsa65" || 0x00 || 0x0a || b"postkey/v1" || SHA-512(transcript_cbor)`
pub fn build_composite_prehash(transcript_cbor: &[u8]) -> Vec<u8> {
    let digest = Sha512::digest(transcript_cbor);
    let mut out = Vec::with_capacity(
        domain::COMPOSITE_SIG_LABEL.len() + 2 + domain::COMPOSITE_SIG_CTX.len() + 64,
    );
    out.extend_from_slice(domain::COMPOSITE_SIG_LABEL);
    out.push(0x00);
    out.push(domain::COMPOSITE_SIG_CTX.len() as u8);
    out.extend_from_slice(domain::COMPOSITE_SIG_CTX);
    out.extend_from_slice(&digest);
    out
}

/// Strict AND-combiner verification: BOTH `Ed25519` (`verify_strict`) AND `ML-DSA-65`
/// MUST verify cleanly. Never short-circuits to accept partial/downgraded signatures!
pub fn verify_composite_signature(
    pk: &CompositePublicKey,
    transcript_cbor: &[u8],
    composite_sig: &[u8],
) -> Result<(), SignerError> {
    if composite_sig.len() != COMPOSITE_SIG_LEN {
        return Err(SignerError::VerificationFailed(format!(
            "composite signature must be {COMPOSITE_SIG_LEN} bytes, got {}",
            composite_sig.len()
        )));
    }
    if pk.ed25519.len() != ED25519_PK_LEN || pk.ml_dsa_65.len() != MLDSA65_PK_LEN {
        return Err(SignerError::InvalidKey(
            "composite public key has invalid component length".into(),
        ));
    }

    let m_prime = build_composite_prehash(transcript_cbor);

    // Half 1: Ed25519 strict verification (rejects small-subgroup / malleable signatures)
    let ed_pk_arr: [u8; 32] = pk
        .ed25519
        .as_slice()
        .try_into()
        .map_err(|_| SignerError::InvalidKey("Ed25519 pk must be 32 bytes".into()))?;
    let ed_vk = EdVerifyingKey::from_bytes(&ed_pk_arr)
        .map_err(|e| SignerError::InvalidKey(format!("invalid Ed25519 pk: {e}")))?;
    let ed_sig_arr: [u8; 64] = composite_sig[..ED25519_SIG_LEN]
        .try_into()
        .map_err(|_| SignerError::VerificationFailed("Ed25519 sig must be 64 bytes".into()))?;
    let ed_sig = EdSignature::from_bytes(&ed_sig_arr);
    let ed_ok = ed_vk.verify_strict(&m_prime, &ed_sig).is_ok();

    // Half 2: ML-DSA-65 (FIPS 204) verification with empty internal context (WebCrypto parity)
    let ml_pk_enc = EncodedVerifyingKey::<MlDsa65>::try_from(pk.ml_dsa_65.as_slice())
        .map_err(|_| SignerError::InvalidKey("invalid ML-DSA-65 pk encoding".into()))?;
    let ml_vk = MlVerifyingKey::<MlDsa65>::decode(&ml_pk_enc);
    let ml_sig_enc = EncodedSignature::<MlDsa65>::try_from(&composite_sig[ED25519_SIG_LEN..])
        .map_err(|_| SignerError::VerificationFailed("invalid ML-DSA-65 sig length".into()))?;
    let ml_ok = MlSignature::<MlDsa65>::decode(&ml_sig_enc)
        .map(|sig| ml_vk.verify_with_context(&m_prime, b"", &sig))
        .unwrap_or(false);

    // Strict AND-combiner: fail closed if EITHER half fails!
    if ed_ok && ml_ok {
        Ok(())
    } else if !ed_ok && !ml_ok {
        Err(SignerError::VerificationFailed(
            "both Ed25519 and ML-DSA-65 signatures failed".into(),
        ))
    } else if !ed_ok {
        Err(SignerError::VerificationFailed(
            "Ed25519 half of composite signature failed (AND-combiner rejected)".into(),
        ))
    } else {
        Err(SignerError::VerificationFailed(
            "ML-DSA-65 half of composite signature failed (AND-combiner rejected)".into(),
        ))
    }
}

pub fn verify_composite_signature_b64u(
    pk: &CompositePublicKey,
    transcript_cbor: &[u8],
    sig_b64u: &str,
) -> Result<(), SignerError> {
    let raw = URL_SAFE_NO_PAD
        .decode(sig_b64u)
        .map_err(|e| SignerError::VerificationFailed(format!("invalid base64url sig: {e}")))?;
    verify_composite_signature(pk, transcript_cbor, &raw)
}

/// Sign a `CanonicalTokenRegistry` in place with a composite keypair.
pub fn sign_canonical_registry(
    registry: &mut CanonicalTokenRegistry,
    signer: &CompositeKeypair,
) -> Result<(), SignerError> {
    let transcript = registry.signing_transcript_cbor()?;
    let sig_b64u = signer.sign_transcript_b64u(&transcript)?;
    registry.signer_public_key = RegistrySignerPublicKey {
        ed25519_hex: signer.public_key().ed25519_hex(),
        ml_dsa_65_hex: signer.public_key().ml_dsa_65_hex(),
    };
    registry.signature = RegistrySignature {
        suite: COMPOSITE_SIG_SUITE_ID.to_string(),
        composite_sig_b64u: sig_b64u,
    };
    Ok(())
}

/// Verify a `CanonicalTokenRegistry` signature strictly against an explicit
/// pinned root public key (`expected_root_pk`). NEVER trusts a self-signed key!
pub fn verify_canonical_registry(
    registry: &CanonicalTokenRegistry,
    expected_root_pk: &CompositePublicKey,
) -> Result<(), SignerError> {
    if registry.signature.suite != COMPOSITE_SIG_SUITE_ID {
        return Err(SignerError::VerificationFailed(format!(
            "unsupported registry signature suite: {}",
            registry.signature.suite
        )));
    }
    let embedded_pk = CompositePublicKey::from_hex(
        &registry.signer_public_key.ed25519_hex,
        &registry.signer_public_key.ml_dsa_65_hex,
    )?;
    if &embedded_pk != expected_root_pk {
        return Err(SignerError::VerificationFailed(
            "registry signer public key does not match pinned root key".into(),
        ));
    }
    let transcript = registry.signing_transcript_cbor()?;
    verify_composite_signature_b64u(
        expected_root_pk,
        &transcript,
        &registry.signature.composite_sig_b64u,
    )
}

/// Compile-time pinned Ed25519 + ML-DSA-65 public key for the bundled `registry/tokens.v1.json`.
/// Only PUBLIC key material is embedded here — zero private keys exist in library code.
pub const PINNED_REGISTRY_ROOT_ED25519_HEX: &str =
    include_str!("pinned_registry_root_ed25519.hex");
pub const PINNED_REGISTRY_ROOT_MLDSA65_HEX: &str =
    include_str!("pinned_registry_root_mldsa65.hex");

pub fn pinned_registry_root_public_key() -> Result<CompositePublicKey, SignerError> {
    CompositePublicKey::from_hex(
        PINNED_REGISTRY_ROOT_ED25519_HEX.trim(),
        PINNED_REGISTRY_ROOT_MLDSA65_HEX.trim(),
    )
}

/// Verify a `CanonicalTokenRegistry` strictly against the compile-time pinned Postkey root public key.
pub fn verify_canonical_registry_pinned(
    registry: &CanonicalTokenRegistry,
) -> Result<(), SignerError> {
    let pinned = pinned_registry_root_public_key()?;
    verify_canonical_registry(registry, &pinned)
}

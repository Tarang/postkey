//! Stage 2 Smart Pocket (`P-256` / `secp256r1`) hardware-isolated signing interface,
//! strict low-`s` normalization, `0x01 || r || s` 65-byte `PostkeySmartAccount` wire
//! packing, and verifier (aligned with `contracts/abi/postkey-contracts.v1.json`).

use crate::SignerError;
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use postkey_evm::userop::P256_SIG_TYPE_PREFIX;
use postkey_evm::SmartAccountDriver;
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

/// Uncompressed NIST P-256 public key `(x, y)` coordinates (32 bytes each)
/// used as the owner key on `PostkeySmartAccount`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct P256PublicKeyXY {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

impl P256PublicKeyXY {
    pub fn to_uncompressed_sec1(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&self.x);
        out[33..65].copy_from_slice(&self.y);
        out
    }

    pub fn from_uncompressed_sec1(bytes: &[u8]) -> Result<Self, SignerError> {
        if bytes.len() != 65 || bytes[0] != 0x04 {
            return Err(SignerError::InvalidKey(
                "P-256 uncompressed SEC1 pubkey must be 65 bytes starting with 0x04".into(),
            ));
        }
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(&bytes[1..33]);
        y.copy_from_slice(&bytes[33..65]);
        let _ = VerifyingKey::from_sec1_bytes(bytes)
            .map_err(|e| SignerError::InvalidKey(format!("invalid P-256 curve point: {e}")))?;
        Ok(Self { x, y })
    }
}

/// Hardware-isolated P-256 signing interface implemented by iOS Secure Enclave
/// and Android StrongBox (private key NEVER enters RAM or crosses FFI!).
pub trait P256HardwareSigner {
    fn public_key_xy(&self) -> P256PublicKeyXY;
    fn sign_prehash(&self, digest32: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), SignerError>;
}

/// Software P-256 signer strictly for Rust unit/integration testing and vector generation.
#[derive(ZeroizeOnDrop)]
pub struct SoftwareP256Signer {
    secret: [u8; 32],
    #[zeroize(skip)]
    pub_xy: P256PublicKeyXY,
}

impl SoftwareP256Signer {
    pub fn generate() -> Result<Self, SignerError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| SignerError::Rng(e.to_string()))?;
        Self::from_secret_bytes(seed)
    }

    pub fn from_secret_bytes(secret: [u8; 32]) -> Result<Self, SignerError> {
        let sk = SigningKey::from_bytes((&secret).into())
            .map_err(|e| SignerError::InvalidKey(e.to_string()))?;
        let point = sk.verifying_key().to_sec1_point(false);
        let pub_xy = P256PublicKeyXY::from_uncompressed_sec1(point.as_bytes())?;
        Ok(Self { secret, pub_xy })
    }
}

impl P256HardwareSigner for SoftwareP256Signer {
    fn public_key_xy(&self) -> P256PublicKeyXY {
        self.pub_xy
    }

    fn sign_prehash(&self, digest32: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), SignerError> {
        let sk = SigningKey::from_bytes((&self.secret).into())
            .map_err(|e| SignerError::InvalidKey(e.to_string()))?;
        let sig: Signature = sk
            .sign_prehash(digest32)
            .map_err(|e| SignerError::Signing(e.to_string()))?;
        let raw = sig.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&raw[..32]);
        s.copy_from_slice(&raw[32..64]);
        let (r_norm, s_norm) = SmartAccountDriver::normalize_p256_low_s(r, s)?;
        Ok((r_norm, s_norm))
    }
}

/// Normalize `(r, s)` to low-`s` and pack into exact 65-byte `PostkeySmartAccount` wire format:
/// `0x01 || r (32B BE) || s (32B BE)` (per `contracts/abi/postkey-contracts.v1.json`).
pub fn pack_user_op_p256_signature(r: [u8; 32], s: [u8; 32]) -> Result<[u8; 65], SignerError> {
    let (rn, sn) = SmartAccountDriver::normalize_p256_low_s(r, s)?;
    let mut out = [0u8; 65];
    out[0] = P256_SIG_TYPE_PREFIX;
    out[1..33].copy_from_slice(&rn);
    out[33..65].copy_from_slice(&sn);
    Ok(out)
}

/// Verify a P-256 signature over a 32-byte digest with STRICT low-`s` malleability rejection.
pub fn verify_p256_signature_strict(
    pubkey: &P256PublicKeyXY,
    digest32: &[u8; 32],
    r: [u8; 32],
    s: [u8; 32],
) -> Result<(), SignerError> {
    SmartAccountDriver::assert_p256_low_s(r, s)?;
    let sec1 = pubkey.to_uncompressed_sec1();
    let vk = VerifyingKey::from_sec1_bytes(&sec1)
        .map_err(|e| SignerError::InvalidKey(format!("invalid P-256 verifying key: {e}")))?;
    let mut sig_bytes = [0u8; 64];
    sig_bytes[..32].copy_from_slice(&r);
    sig_bytes[32..64].copy_from_slice(&s);
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| SignerError::VerificationFailed(e.to_string()))?;
    vk.verify_prehash(digest32, &sig)
        .map_err(|e| SignerError::VerificationFailed(format!("P-256 verify failed: {e}")))?;
    Ok(())
}

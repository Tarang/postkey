//! Standard Pocket (`secp256k1`): BIP-39 mnemonic, BIP-32/BIP-44
//! (`m/44'/60'/0'/0/index`) derivation, EIP-1559 signing, and EIP-191 pairing PoP.
//!
//! All secret material is zeroized on drop and NEVER exposed across FFI.

use crate::SignerError;
use bip39::{Language, Mnemonic};
use hmac::{Hmac, KeyInit, Mac};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use k256::elliptic_curve::PrimeField;
use k256::Scalar;
use postkey_evm::{keccak256, Eip1559SignedTx, Eip1559UnsignedTx};
use postkey_types::Address;
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha512 = Hmac<Sha512>;

/// Standard Ethereum BIP-44 derivation path: `m/44'/60'/0'/0/0`.
const ETH_BIP44_PATH: [u32; 5] = [
    44 | 0x8000_0000,
    60 | 0x8000_0000,
    0x8000_0000,
    0,
    0,
];

/// Hardware-protected software `secp256k1` EOA spending key.
/// Private scalar bytes stay strictly inside Rust and are zeroized on drop.
#[derive(ZeroizeOnDrop)]
pub struct EoaSpendingKey {
    secret_bytes: [u8; 32],
    /// Optional 256-bit BIP-39 entropy (kept inside Rust solely for Recovery Kit export / keystore seal).
    mnemonic_entropy: Option<[u8; 32]>,
    #[zeroize(skip)]
    address: Address,
}

impl EoaSpendingKey {
    /// Generate a fresh 24-word BIP-39 pocket key using OS CSPRNG.
    /// Returns the opaque key plus the 24-word mnemonic wrapped in `Zeroizing<String>`
    /// (for mandatory offline backup test — never logged!).
    pub fn generate_fresh() -> Result<(Self, Zeroizing<String>), SignerError> {
        let mut entropy = Zeroizing::new([0u8; 32]);
        getrandom::fill(entropy.as_mut()).map_err(|e| SignerError::Rng(e.to_string()))?;
        let mnemonic = Mnemonic::from_entropy_in(Language::English, entropy.as_ref())
            .map_err(|e| SignerError::Mnemonic(e.to_string()))?;
        let phrase = Zeroizing::new(mnemonic.words().collect::<Vec<_>>().join(" "));
        let key = Self::from_bip39_mnemonic(&phrase, "")?;
        Ok((key, phrase))
    }

    /// Derive Stage 1 EOA spending key from a BIP-39 mnemonic at `m/44'/60'/0'/0/0`.
    pub fn from_bip39_mnemonic(phrase: &str, bip39_passphrase: &str) -> Result<Self, SignerError> {
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
            .map_err(|e| SignerError::Mnemonic(e.to_string()))?;
        let seed = Zeroizing::new(mnemonic.to_seed(bip39_passphrase));
        let derived = derive_bip32_secp256k1(seed.as_ref(), &ETH_BIP44_PATH)?;

        let entropy_vec = Zeroizing::new(mnemonic.to_entropy());
        let mnemonic_entropy = if entropy_vec.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&entropy_vec);
            Some(arr)
        } else {
            None
        };

        let mut key = Self::from_secret_bytes(*derived)?;
        key.mnemonic_entropy = mnemonic_entropy;
        Ok(key)
    }

    /// Import one externally managed EVM account at m/44'/60'/0'/0/index.
    /// Keep only the selected account key so neither a Postkey backup nor the
    /// sealed device vault contains the original wallet's recovery words.
    pub fn import_evm_account(phrase: &str, account_index: u32) -> Result<Self, SignerError> {
        if account_index >= 0x8000_0000 {
            return Err(SignerError::KeyDerivation("invalid account index".into()));
        }
        if !matches!(phrase.split_whitespace().count(), 12 | 24) {
            return Err(SignerError::Mnemonic("expected 12 or 24 words".into()));
        }
        // bip39's zeroize feature clears the parsed words when dropped.
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
            .map_err(|_| SignerError::Mnemonic("invalid recovery phrase".into()))?;
        let seed = Zeroizing::new(mnemonic.to_seed_normalized(""));
        let mut path = ETH_BIP44_PATH;
        path[4] = account_index;
        let derived = derive_bip32_secp256k1(seed.as_ref(), &path)?;
        Self::from_secret_bytes(*derived)
    }

    /// Construct directly from 32-byte `secp256k1` scalar (crate-internal / recovery / keystore unseal).
    pub(crate) fn from_secret_bytes(secret_bytes: [u8; 32]) -> Result<Self, SignerError> {
        let sk = SigningKey::from_bytes((&secret_bytes).into())
            .map_err(|e| SignerError::InvalidKey(format!("invalid secp256k1 key: {e}")))?;
        let address = eth_address_from_verifying_key(sk.verifying_key());
        Ok(Self {
            secret_bytes,
            mnemonic_entropy: None,
            address,
        })
    }

    pub(crate) fn from_secret_and_entropy(
        secret_bytes: [u8; 32],
        mnemonic_entropy: Option<[u8; 32]>,
    ) -> Result<Self, SignerError> {
        let mut k = Self::from_secret_bytes(secret_bytes)?;
        k.mnemonic_entropy = mnemonic_entropy;
        Ok(k)
    }

    pub(crate) fn secret_bytes_internal(&self) -> &[u8; 32] {
        &self.secret_bytes
    }

    pub(crate) fn mnemonic_entropy_internal(&self) -> Option<&[u8; 32]> {
        self.mnemonic_entropy.as_ref()
    }

    /// Export mnemonic words internally for Recovery Kit encryption (never exposed raw over FFI).
    pub(crate) fn mnemonic_phrase_internal(&self) -> Result<Option<Zeroizing<String>>, SignerError> {
        match &self.mnemonic_entropy {
            Some(ent) => {
                let m = Mnemonic::from_entropy_in(Language::English, ent)
                    .map_err(|e| SignerError::Mnemonic(e.to_string()))?;
                Ok(Some(Zeroizing::new(
                    m.words().collect::<Vec<_>>().join(" "),
                )))
            }
            None => Ok(None),
        }
    }

    pub fn address(&self) -> Address {
        self.address
    }

    /// Uncompressed 65-byte SEC1 public key (`0x04 || X || Y`).
    pub fn uncompressed_public_key(&self) -> Result<[u8; 65], SignerError> {
        let sk = SigningKey::from_bytes((&self.secret_bytes).into())
            .map_err(|e| SignerError::InvalidKey(e.to_string()))?;
        let point = sk.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        if bytes.len() != 65 {
            return Err(SignerError::InvalidKey(
                "unexpected secp256k1 public key length".into(),
            ));
        }
        let mut out = [0u8; 65];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    /// Sign an unsigned EIP-1559 transaction, enforcing canonical low-`s`.
    pub fn sign_eip1559(&self, tx: &Eip1559UnsignedTx) -> Result<Eip1559SignedTx, SignerError> {
        let sighash = tx.signing_hash()?;
        let sk = SigningKey::from_bytes((&self.secret_bytes).into())
            .map_err(|e| SignerError::InvalidKey(e.to_string()))?;
        let (raw_sig, rec_id): (Signature, RecoveryId) = sk.sign_prehash_recoverable(&sighash);
        let sig = raw_sig.normalize_s();
        let flipped = sig != raw_sig;
        let sig_bytes = sig.to_bytes();
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&sig_bytes[..32]);
        s.copy_from_slice(&sig_bytes[32..64]);

        Ok(Eip1559SignedTx {
            tx: tx.clone(),
            y_parity: (rec_id.to_byte() & 1) ^ u8::from(flipped),
            r,
            s,
        })
    }

    /// Sign a pairing Proof-of-Possession transcript using EIP-191 (`\x19Ethereum Signed Message:\n32` + SHA256(transcript_cbor)).
    /// Returns 65-byte signature `r(32) || s(32) || v(1)` where `v = 27 + y_parity`.
    pub fn sign_eip191_pop(&self, transcript_cbor: &[u8]) -> Result<[u8; 65], SignerError> {
        let digest = eip191_pop_digest(transcript_cbor);
        let sk = SigningKey::from_bytes((&self.secret_bytes).into())
            .map_err(|e| SignerError::InvalidKey(e.to_string()))?;
        let (raw_sig, rec_id): (Signature, RecoveryId) = sk.sign_prehash_recoverable(&digest);
        let sig = raw_sig.normalize_s();
        let flipped = sig != raw_sig;
        let sig_bytes = sig.to_bytes();
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig_bytes);
        out[64] = 27 + ((rec_id.to_byte() & 1) ^ u8::from(flipped));
        Ok(out)
    }
}

/// Compute EIP-191 personal_sign digest matching Worker (`worker/src/crypto/pq.ts`):
/// `keccak256("\x19Ethereum Signed Message:\n" || decimal(transcript_cbor.len()) || transcript_cbor)`.
pub fn eip191_pop_digest(transcript_cbor: &[u8]) -> [u8; 32] {
    let prefix = format!("\x19Ethereum Signed Message:\n{}", transcript_cbor.len());
    let mut preimage = Vec::with_capacity(prefix.len() + transcript_cbor.len());
    preimage.extend_from_slice(prefix.as_bytes());
    preimage.extend_from_slice(transcript_cbor);
    keccak256(&preimage)
}

/// Verify a 65-byte EIP-191 Proof-of-Possession signature against `expected_address`.
pub fn verify_eip191_pop(
    transcript_cbor: &[u8],
    sig_65: &[u8],
    expected_address: Address,
) -> Result<(), SignerError> {
    if sig_65.len() != 65 {
        return Err(SignerError::VerificationFailed(
            "EIP-191 signature must be 65 bytes".into(),
        ));
    }
    let sig = Signature::from_slice(&sig_65[..64])
        .map_err(|e| SignerError::VerificationFailed(e.to_string()))?;
    if sig.normalize_s() != sig {
        return Err(SignerError::VerificationFailed(
            "non-canonical high-s secp256k1 signature".into(),
        ));
    }
    let v = sig_65[64];
    let rec_byte = match v {
        0 | 1 => v,
        27 | 28 => v - 27,
        _ => {
            return Err(SignerError::VerificationFailed(format!(
                "invalid recovery v={v}"
            )));
        }
    };
    let rec_id = RecoveryId::from_byte(rec_byte)
        .ok_or_else(|| SignerError::VerificationFailed("invalid recovery id".into()))?;
    let digest = eip191_pop_digest(transcript_cbor);
    let vk = VerifyingKey::recover_from_prehash(&digest, &sig, rec_id)
        .map_err(|e| SignerError::VerificationFailed(e.to_string()))?;
    let recovered = eth_address_from_verifying_key(&vk);
    if recovered != expected_address {
        return Err(SignerError::VerificationFailed(format!(
            "recovered address {recovered} != expected {expected_address}"
        )));
    }
    Ok(())
}

fn eth_address_from_verifying_key(vk: &VerifyingKey) -> Address {
    let encoded = vk.to_sec1_point(false);
    let bytes = encoded.as_bytes(); // 65 bytes: 0x04 || X(32) || Y(32)
    let hash = keccak256(&bytes[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Address::new(addr)
}

/// Standard BIP-32 hierarchical deterministic derivation for `secp256k1`.
fn derive_bip32_secp256k1(
    seed: &[u8],
    path: &[u32],
) -> Result<Zeroizing<[u8; 32]>, SignerError> {
    let mut mac = <HmacSha512 as KeyInit>::new_from_slice(b"Bitcoin seed")
        .map_err(|e| SignerError::KeyDerivation(e.to_string()))?;
    mac.update(seed);
    let mut i = Zeroizing::new([0u8; 64]);
    i.copy_from_slice(&mac.finalize().into_bytes());

    let mut key = Zeroizing::new([0u8; 32]);
    let mut chain_code = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&i[..32]);
    chain_code.copy_from_slice(&i[32..64]);

    // Ensure master key is valid non-zero scalar < n
    let _ = SigningKey::from_bytes((&*key).into())
        .map_err(|e| SignerError::KeyDerivation(format!("invalid master key: {e}")))?;

    for &index in path {
        let mut child_mac = <HmacSha512 as KeyInit>::new_from_slice(chain_code.as_ref())
            .map_err(|e| SignerError::KeyDerivation(e.to_string()))?;
        if index & 0x8000_0000 != 0 {
            // Hardened child: 0x00 || ser256(k_par) || ser32(i)
            child_mac.update(&[0u8]);
            child_mac.update(key.as_ref());
        } else {
            // Normal child: serP(point(k_par)) || ser32(i) (compressed 33B pubkey)
            let parent_sk = SigningKey::from_bytes((&*key).into())
                .map_err(|e| SignerError::KeyDerivation(e.to_string()))?;
            let pub_compressed = parent_sk.verifying_key().to_sec1_point(true);
            child_mac.update(pub_compressed.as_bytes());
        }
        child_mac.update(&index.to_be_bytes());
        let mut out = Zeroizing::new([0u8; 64]);
        out.copy_from_slice(&child_mac.finalize().into_bytes());

        let mut il = Zeroizing::new([0u8; 32]);
        il.copy_from_slice(&out[..32]);
        // Strict BIP-32: parse256(IL) MUST be strictly less than secp256k1 order n (no mod reduction) and non-zero.
        let il_scalar: Scalar = Option::from(Scalar::from_repr((*il).into()))
            .ok_or_else(|| SignerError::KeyDerivation("BIP-32 IL >= curve order n".into()))?;
        if bool::from(il_scalar.is_zero()) {
            return Err(SignerError::KeyDerivation("zero BIP-32 tweak".into()));
        }

        let parent_scalar: Scalar = Option::from(Scalar::from_repr((*key).into()))
            .ok_or_else(|| SignerError::KeyDerivation("invalid parent scalar".into()))?;
        let child_scalar = parent_scalar + il_scalar;
        if bool::from(child_scalar.is_zero()) {
            return Err(SignerError::KeyDerivation("zero BIP-32 child key".into()));
        }

        let child_bytes = child_scalar.to_bytes();
        key.copy_from_slice(&child_bytes);
        chain_code.copy_from_slice(&out[32..64]);
        il.zeroize();
    }

    Ok(key)
}

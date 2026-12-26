//! Offline Recovery Kit (`postkey-recovery/v1`):
//! Argon2id (`m = 64 MiB = 65536 KiB, t = 3, p = 4`) + AES-256-GCM with ALL KDF
//! parameters, salt, format version, pocket mode, and pocket address authenticated in AAD!

use crate::bip32_eoa::EoaSpendingKey;
use crate::SignerError;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use postkey_types::{
    domain, from_canonical_cbor, to_canonical_cbor, Address, PocketMode, RecoveryAad,
    RecoveryKitV1, RECOVERY_FORMAT_VERSION,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Production Argon2id parameters mandated by DESIGN.md §3.1: `m=64 MiB, t=3, p=4`.
pub const ARGON2_M_COST_KIB: u32 = 65_536;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 4;
/// Upper bounds to prevent OOM / CPU freeze DoS when importing crafted recovery kits on mobile.
pub const ARGON2_MAX_M_COST_KIB: u32 = 262_144; // 256 MiB
pub const ARGON2_MAX_T_COST: u32 = 16;
pub const ARGON2_MAX_P_COST: u32 = 16;
pub const RECOVERY_SALT_LEN: usize = 32;
pub const RECOVERY_NONCE_LEN: usize = 12;

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
struct RecoverySecretPayload {
    /// 24-word BIP-39 mnemonic (if pocket was created from BIP-39) or raw secp256k1 scalar fallback.
    mnemonic: Option<String>,
    secret_bytes: Vec<u8>,
}

/// Export an EOA Spending Key into an encrypted offline Recovery Kit (`postkey-recovery/v1`)
/// using Argon2id (`m=64MiB, t=3, p=4`) + AES-256-GCM with KDF params authenticated in AAD.
pub fn export_eoa_recovery_kit(
    key: &EoaSpendingKey,
    passphrase: &str,
) -> Result<RecoveryKitV1, SignerError> {
    export_eoa_recovery_kit_with_params(
        key,
        passphrase,
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )
}

/// Internal parameterized exporter enforcing minimum production security floor (`m >= 64MiB, t >= 3, p >= 4`).
pub(crate) fn export_eoa_recovery_kit_with_params(
    key: &EoaSpendingKey,
    passphrase: &str,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<RecoveryKitV1, SignerError> {
    if passphrase.chars().count() < 12 {
        return Err(SignerError::RecoveryPolicyViolation(
            "recovery passphrase must be at least 12 characters".into(),
        ));
    }
    enforce_argon2_params(m_cost_kib, t_cost, p_cost)?;

    let mut salt = [0u8; RECOVERY_SALT_LEN];
    let mut nonce_bytes = [0u8; RECOVERY_NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|e| SignerError::Rng(e.to_string()))?;
    getrandom::fill(&mut nonce_bytes).map_err(|e| SignerError::Rng(e.to_string()))?;

    let derived_key = derive_argon2id_key(passphrase.as_bytes(), &salt, m_cost_kib, t_cost, p_cost)?;

    let aad = RecoveryAad {
        domain: domain::RECOVERY_AAD.to_string(),
        format: RECOVERY_FORMAT_VERSION.to_string(),
        kdf: "argon2id".to_string(),
        m_cost_kib,
        p_cost,
        pocket_address: key.address(),
        pocket_mode: PocketMode::Eoa,
        salt: salt.to_vec(),
        t_cost,
    };
    let aad_cbor = to_canonical_cbor(&aad)?;

    let mnemonic_opt = key.mnemonic_phrase_internal()?;
    let payload = RecoverySecretPayload {
        mnemonic: mnemonic_opt.as_ref().map(|z| (**z).clone()),
        secret_bytes: key.secret_bytes_internal().to_vec(),
    };
    let mut pt_cbor = Zeroizing::new(to_canonical_cbor(&payload)?);

    let cipher = Aes256Gcm::new_from_slice(derived_key.as_ref())
        .map_err(|_| SignerError::AeadFailed)?;
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: &pt_cbor,
                aad: &aad_cbor,
            },
        )
        .map_err(|_| SignerError::AeadFailed)?;
    pt_cbor.zeroize();

    Ok(RecoveryKitV1 {
        format: RECOVERY_FORMAT_VERSION.to_string(),
        kdf: "argon2id".to_string(),
        m_cost_kib,
        t_cost,
        p_cost,
        salt_b64u: URL_SAFE_NO_PAD.encode(salt),
        nonce_b64u: URL_SAFE_NO_PAD.encode(nonce_bytes),
        pocket_address: key.address(),
        pocket_mode: PocketMode::Eoa,
        ciphertext_b64u: URL_SAFE_NO_PAD.encode(ciphertext),
    })
}

/// Restore an EOA Spending Key from an offline `RecoveryKitV1`.
///
/// Security guarantees:
/// - Rejects any format != `postkey-recovery/v1` or KDF != `argon2id`.
/// - Rejects any downgraded KDF parameters (`m < 64MiB`, `t < 3`, `p < 4`).
/// - Rebuilds canonical CBOR AAD from the kit's KDF parameters, salt, pocket address, and mode;
///   ANY tampering with KDF params or metadata fails AES-256-GCM authentication!
/// - Verifies recovered key's Ethereum address matches `kit.pocket_address`.
pub fn restore_eoa_from_recovery_kit(
    kit: &RecoveryKitV1,
    passphrase: &str,
) -> Result<EoaSpendingKey, SignerError> {
    if kit.format != RECOVERY_FORMAT_VERSION {
        return Err(SignerError::RecoveryPolicyViolation(format!(
            "unsupported recovery kit format: {}",
            kit.format
        )));
    }
    if kit.kdf != "argon2id" {
        return Err(SignerError::RecoveryPolicyViolation(format!(
            "unsupported KDF: {}",
            kit.kdf
        )));
    }
    if kit.pocket_mode != PocketMode::Eoa {
        return Err(SignerError::RecoveryPolicyViolation(
            "expected EOA recovery kit".into(),
        ));
    }
    enforce_argon2_params(kit.m_cost_kib, kit.t_cost, kit.p_cost)?;

    let salt_vec = URL_SAFE_NO_PAD
        .decode(&kit.salt_b64u)
        .map_err(|e| SignerError::Encoding(format!("salt: {e}")))?;
    if salt_vec.len() != RECOVERY_SALT_LEN {
        return Err(SignerError::RecoveryPolicyViolation(
            "salt must be 32 bytes".into(),
        ));
    }
    let nonce_vec = URL_SAFE_NO_PAD
        .decode(&kit.nonce_b64u)
        .map_err(|e| SignerError::Encoding(format!("nonce: {e}")))?;
    let nonce_arr: [u8; RECOVERY_NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| SignerError::RecoveryPolicyViolation("nonce must be 12 bytes".into()))?;
    let ciphertext = URL_SAFE_NO_PAD
        .decode(&kit.ciphertext_b64u)
        .map_err(|e| SignerError::Encoding(format!("ciphertext: {e}")))?;

    let derived_key = derive_argon2id_key(
        passphrase.as_bytes(),
        &salt_vec,
        kit.m_cost_kib,
        kit.t_cost,
        kit.p_cost,
    )?;

    let aad = RecoveryAad {
        domain: domain::RECOVERY_AAD.to_string(),
        format: kit.format.clone(),
        kdf: kit.kdf.clone(),
        m_cost_kib: kit.m_cost_kib,
        p_cost: kit.p_cost,
        pocket_address: kit.pocket_address,
        pocket_mode: kit.pocket_mode,
        salt: salt_vec,
        t_cost: kit.t_cost,
    };
    let aad_cbor = to_canonical_cbor(&aad)?;

    let cipher = Aes256Gcm::new_from_slice(derived_key.as_ref())
        .map_err(|_| SignerError::AeadFailed)?;
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce_arr),
                Payload {
                    msg: &ciphertext,
                    aad: &aad_cbor,
                },
            )
            .map_err(|_| SignerError::AeadFailed)?,
    );

    let mut payload: RecoverySecretPayload = from_canonical_cbor(&pt)?;
    let restored = if let Some(ref phrase) = payload.mnemonic {
        EoaSpendingKey::from_bip39_mnemonic(phrase, "")?
    } else {
        let sec: [u8; 32] = payload
            .secret_bytes
            .as_slice()
            .try_into()
            .map_err(|_| SignerError::InvalidKey("invalid recovery secret len".into()))?;
        EoaSpendingKey::from_secret_bytes(sec)?
    };

    if let Some(ref mut m) = payload.mnemonic {
        m.zeroize();
    }
    payload.secret_bytes.zeroize();

    if restored.address() != kit.pocket_address {
        return Err(SignerError::RecoveryPolicyViolation(
            "recovered key address does not match kit pocket_address".into(),
        ));
    }
    Ok(restored)
}

/// Mandatory pre-funding restore verification check (DESIGN.md §3.1):
/// decrypts the Recovery Kit and confirms it restores the exact expected pocket address.
pub fn verify_recovery_kit_restore(
    kit: &RecoveryKitV1,
    passphrase: &str,
    expected_address: Address,
) -> Result<bool, SignerError> {
    let key = restore_eoa_from_recovery_kit(kit, passphrase)?;
    Ok(key.address() == expected_address)
}

fn enforce_argon2_params(
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<(), SignerError> {
    if m_cost_kib < ARGON2_M_COST_KIB {
        return Err(SignerError::RecoveryPolicyViolation(format!(
            "Argon2id m_cost_kib ({m_cost_kib}) below required minimum {ARGON2_M_COST_KIB}"
        )));
    }
    if m_cost_kib > ARGON2_MAX_M_COST_KIB {
        return Err(SignerError::RecoveryPolicyViolation(format!(
            "Argon2id m_cost_kib ({m_cost_kib}) exceeds safe maximum {ARGON2_MAX_M_COST_KIB}"
        )));
    }
    if t_cost < ARGON2_T_COST {
        return Err(SignerError::RecoveryPolicyViolation(format!(
            "Argon2id t_cost ({t_cost}) below required minimum {ARGON2_T_COST}"
        )));
    }
    if t_cost > ARGON2_MAX_T_COST {
        return Err(SignerError::RecoveryPolicyViolation(format!(
            "Argon2id t_cost ({t_cost}) exceeds safe maximum {ARGON2_MAX_T_COST}"
        )));
    }
    if p_cost < ARGON2_P_COST {
        return Err(SignerError::RecoveryPolicyViolation(format!(
            "Argon2id p_cost ({p_cost}) below required minimum {ARGON2_P_COST}"
        )));
    }
    if p_cost > ARGON2_MAX_P_COST {
        return Err(SignerError::RecoveryPolicyViolation(format!(
            "Argon2id p_cost ({p_cost}) exceeds safe maximum {ARGON2_MAX_P_COST}"
        )));
    }
    Ok(())
}

fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, SignerError> {
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| SignerError::Kdf(format!("invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| SignerError::Kdf(format!("Argon2id hash failed: {e}")))?;
    Ok(key)
}

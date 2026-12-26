use postkey_evm::{EoaDriver, PackedUserOperation, SmartAccountDriver, P256_HALF_N, P256_N};
use postkey_signer::bip32_eoa::verify_eip191_pop;
use postkey_signer::composite_sig::verify_composite_signature;
use postkey_signer::xwing_hpke::{
    open_approval_envelope, seal_approval_envelope, xwing_decapsulate,
    xwing_encapsulate_deterministic, XWingKeypair,
};
use postkey_signer::{
    compute_pairing_bootstrap_mac, compute_pairing_commitment, derive_pairing_mac_key,
    export_eoa_recovery_kit, pack_user_op_p256_signature, restore_eoa_from_recovery_kit,
    verify_p256_signature_strict, verify_pairing_bootstrap_mac, verify_recovery_kit_restore,
    AuthLog, AuthLogEventInput, CompositeKeypair, DeviceIdentity, EoaSpendingKey,
    P256HardwareSigner, SignerError, SoftwareP256Signer, SpendingKeyVault,
};
use postkey_types::{
    domain, to_canonical_cbor, Address, ApprovalState, AtomicAmount, ChainId,
    DecryptedApprovalPayload, PairingBootstrapPayload, PocketMode, SignedLogHead, SupportedIntent,
    TxEnvelopeKind, ENTRY_POINT_V07, PROTOCOL_VERSION, U256,
};

#[test]
fn bip39_bip44_known_test_vector_eip1559_and_eip191_pop() {
    // Standard BIP-39 test mnemonic ("abandon ... about") -> known Ethereum m/44'/60'/0'/0/0 address:
    // 0x9858EfFD232B4033E47d90003D41EC34EcaEda94
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let key = EoaSpendingKey::from_bip39_mnemonic(phrase, "").unwrap();
    assert_eq!(
        key.address().to_checksum_hex(),
        "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    );

    // Sign EIP-1559 tx
    let tx = EoaDriver::build_native_transfer(
        ChainId::BASE_SEPOLIA,
        0,
        Address::new([0x22; 20]),
        AtomicAmount::parse_human_decimal("0.01", 18).unwrap(),
        AtomicAmount::from_u64(1_000_000),
        AtomicAmount::from_u64(2_000_000),
        21_000,
    )
    .unwrap();
    let signed = key.sign_eip1559(&tx).unwrap();
    let raw = signed.encode_signed_eip1559().unwrap();
    assert_eq!(raw[0], 0x02);
    assert_eq!(signed.tx_hash().unwrap().len(), 32);

    // Sign & verify EIP-191 pairing PoP
    let transcript = b"canonical-pairing-transcript";
    let mut pop = key.sign_eip191_pop(transcript).unwrap();
    verify_eip191_pop(transcript, &pop, key.address()).unwrap();
    // Wrong address fails
    assert!(verify_eip191_pop(transcript, &pop, Address::new([0x99; 20])).is_err());
    // Bit-flip fails
    pop[10] ^= 0x01;
    assert!(verify_eip191_pop(transcript, &pop, key.address()).is_err());
}

#[test]
fn p256_smart_account_digest_and_low_s_enforcement() {
    let signer = SoftwareP256Signer::from_secret_bytes([0x42u8; 32]).unwrap();
    let op = PackedUserOperation {
        sender: Address::new([0xaa; 20]),
        nonce: AtomicAmount::from_u64(0),
        init_code_hex: "0x".into(),
        call_data_hex: format!(
            "0x{}",
            hex::encode(
                SmartAccountDriver::build_native_transfer_calldata(
                    Address::new([0xbb; 20]),
                    AtomicAmount::from_u64(1000)
                )
                .unwrap()
            )
        ),
        account_gas_limits_hex: PackedUserOperation::pack_u128_pair(150_000, 100_000),
        pre_verification_gas: AtomicAmount::from_u64(50_000),
        gas_fees_hex: PackedUserOperation::pack_u128_pair(1_000_000, 2_000_000),
        paymaster_and_data_hex: "0x".into(),
        signature_hex: "0x".into(),
        entry_point: ENTRY_POINT_V07,
        chain_id: ChainId::BASE_SEPOLIA,
    };

    let payload = op.compute_p256_signing_payload().unwrap();
    assert_eq!(payload.len(), 121);
    assert_eq!(&payload[..17], b"postkey.userop.v1");

    let digest = op.compute_p256_digest().unwrap();
    let (r, s) = signer.sign_prehash(&digest).unwrap();
    verify_p256_signature_strict(&signer.public_key_xy(), &digest, r, s).unwrap();

    // Wire format must be exact 65 bytes: 0x01 || r(32) || s(32)
    let packed = pack_user_op_p256_signature(r, s).unwrap();
    assert_eq!(packed.len(), 65);
    assert_eq!(packed[0], 0x01);

    // Malleated high-s signature MUST be rejected by strict verifier!
    let high_s = (U256::from_be_bytes(P256_N) - U256::from_be_bytes(s)).to_be_bytes::<32>();
    assert!(U256::from_be_bytes(high_s) > U256::from_be_bytes(P256_HALF_N));
    assert!(verify_p256_signature_strict(&signer.public_key_xy(), &digest, r, high_s).is_err());
}

#[test]
fn lamps_composite_signature_is_strict_and_combiner() {
    let kp = CompositeKeypair::from_seeds([0x11; 32], [0x22; 32]).unwrap();
    let transcript = to_canonical_cbor(&serde_json::json!({
        "domain": domain::DEVICE_HTTP,
        "seq": 1,
        "version": PROTOCOL_VERSION,
    }))
    .unwrap();

    let sig = kp.sign_transcript(&transcript).unwrap();
    assert_eq!(sig.len(), 3373);
    verify_composite_signature(kp.public_key(), &transcript, &sig).unwrap();

    // Corrupt Ed25519 half ONLY (ML-DSA-65 still valid) -> MUST FAIL!
    let mut bad_ed = sig.clone();
    bad_ed[0] ^= 0xff;
    assert!(verify_composite_signature(kp.public_key(), &transcript, &bad_ed).is_err());

    // Corrupt ML-DSA-65 half ONLY (Ed25519 still valid) -> MUST FAIL!
    let mut bad_ml = sig.clone();
    bad_ml[100] ^= 0xff;
    assert!(verify_composite_signature(kp.public_key(), &transcript, &bad_ml).is_err());

    // Truncated / downgraded signature -> MUST FAIL!
    assert!(verify_composite_signature(kp.public_key(), &transcript, &sig[..64]).is_err());
}

#[test]
fn xwing_hpke_envelope_aad_binding_rotation_and_tamper_rejection() {
    let worker_kp = CompositeKeypair::from_seeds([0x31; 32], [0x32; 32]).unwrap();
    let mut device = DeviceIdentity::generate("dev_01".into()).unwrap();

    // Deterministic X-Wing KEM roundtrip check
    let xw_kp = XWingKeypair::from_seeds([0x55; 64], [0x66; 32]).unwrap();
    let (ct, ss_enc) = xwing_encapsulate_deterministic(xw_kp.public_key(), &[0x77; 32], [0x88; 32]).unwrap();
    let ss_dec = xwing_decapsulate(&xw_kp, &ct).unwrap();
    assert_eq!(*ss_enc, *ss_dec);

    let payload = DecryptedApprovalPayload {
        approval_id: "a_01KTEST".into(),
        quote_id: "q_01KTEST".into(),
        request_code: "74-FOX-BLUE".into(),
        chain_id: ChainId::BASE_SEPOLIA,
        tx_kind: TxEnvelopeKind::Eip1559,
        unsigned_tx_bytes_hex: "0x02c0".into(),
        proposed_intent: SupportedIntent::NativeTransfer {
            chain_id: ChainId::BASE_SEPOLIA,
            recipient: Address::new([0x22; 20]),
            amount_atomic: AtomicAmount::from_u64(1_000_000_000_000_000),
            max_total_fee_native_atomic: AtomicAmount::from_u64(500_000_000_000),
        },
        estimated_l1_data_fee_wei: AtomicAmount::from_u64(10_000),
        agent_id: "grok-bot".into(),
        agent_name: "Grok".into(),
        stated_reason: Some("Test transfer".into()),
        sequence: 1,
        expires_at: 1_800_000_000,
    };

    let env = seal_approval_envelope(
        "worker_prod_01",
        device.device_id(),
        device.kem_key_version(),
        device.kem_keypair().public_key(),
        &worker_kp,
        &payload,
    )
    .unwrap();

    // Valid decrypt WITHOUT touching spending key!
    let opened = device
        .open_envelope(&env, "worker_prod_01", worker_kp.public_key(), 1_799_999_900)
        .unwrap();
    assert_eq!(opened, payload);

    // Expired envelope rejected AND now_unix == 0 bypass rejected!
    assert!(matches!(
        device.open_envelope(&env, "worker_prod_01", worker_kp.public_key(), 1_800_000_001),
        Err(SignerError::EnvelopeInvalid(_))
    ));
    assert!(matches!(
        device.open_envelope(&env, "worker_prod_01", worker_kp.public_key(), 0),
        Err(SignerError::EnvelopeInvalid(_))
    ));

    // Tampered sequence (AAD mismatch + signature mismatch) rejected
    let mut bad_seq = env.clone();
    bad_seq.sequence = 2;
    assert!(open_approval_envelope(
        &bad_seq,
        "worker_prod_01",
        device.device_id(),
        worker_kp.public_key(),
        device.kem_keypair(),
        1_799_999_900,
    )
    .is_err());

    // After rotating device-kem, old envelopes can no longer be decrypted (forward secrecy!)
    device.rotate_kem().unwrap();
    assert_eq!(device.kem_key_version(), 2);
    assert!(device
        .open_envelope(&env, "worker_prod_01", worker_kp.public_key(), 1_799_999_900)
        .is_err());
}

#[test]
fn strict_key_separation_keystore_domain_isolation_and_pairing_expires_binding() {
    let (eoa, _) = EoaSpendingKey::generate_fresh().unwrap();
    let spending_vault = SpendingKeyVault::from_eoa(eoa);
    let device = DeviceIdentity::generate("dev_sep_01".into()).unwrap();
    let wrap_key = [0x99u8; 32];

    let sealed_spending = spending_vault.seal_for_keystore(&wrap_key).unwrap();
    let sealed_device = device.seal_for_keystore(&wrap_key).unwrap();

    // Cross-domain unseal MUST fail due to distinct AADs!
    assert!(DeviceIdentity::unseal_from_keystore(&sealed_spending, &wrap_key).is_err());
    assert!(SpendingKeyVault::unseal_from_keystore(&sealed_device, &wrap_key).is_err());

    // Same-domain roundtrip succeeds
    let unsealed_spending = SpendingKeyVault::unseal_from_keystore(&sealed_spending, &wrap_key).unwrap();
    assert_eq!(unsealed_spending.address(), spending_vault.address());
    let unsealed_device = DeviceIdentity::unseal_from_keystore(&sealed_device, &wrap_key).unwrap();
    assert_eq!(unsealed_device.public_keys(), device.public_keys());

    // Pairing mac_key binds expires_at & worker_id (forging expires_at changes mac_key!)
    let secret = [0xab; 32];
    let mac_key_1 = derive_pairing_mac_key(&secret, "worker-1", "nonce-123", 1_800_000_000).unwrap();
    let mac_key_forged =
        derive_pairing_mac_key(&secret, "worker-1", "nonce-123", 1_999_999_999).unwrap();
    assert_ne!(*mac_key_1, *mac_key_forged);

    let pks = device.public_keys();
    let payload = PairingBootstrapPayload {
        account_salt: None,
        backup_owner: None,
        device_auth_pub_ed25519: device.auth_keypair().public_key().ed25519.clone(),
        device_auth_pub_mldsa65: device.auth_keypair().public_key().ml_dsa_65.clone(),
        device_id: pks.device_id,
        device_kem_pub_mlkem768: device.kem_keypair().public_key().ml_kem_768.clone(),
        device_kem_pub_x25519: device.kem_keypair().public_key().x25519.to_vec(),
        domain: domain::PAIR_BOOTSTRAP.into(),
        expires_at: 1_800_000_000,
        factory_address: None,
        pairing_nonce: "nonce-123".into(),
        pocket_address: spending_vault.address().to_lower_hex(),
        pocket_mode: PocketMode::Eoa,
        pocket_pub_key: spending_vault.eoa().uncompressed_public_key().unwrap().to_vec(),
        recovery_delay: None,
        worker_id: "worker-1".into(),
    };
    let tag = compute_pairing_bootstrap_mac(&mac_key_1, &payload).unwrap();
    verify_pairing_bootstrap_mac(&mac_key_1, &payload, &tag).unwrap();
    assert!(verify_pairing_bootstrap_mac(&mac_key_forged, &payload, &tag).is_err());

    let code = compute_pairing_commitment(
        "worker-1",
        "dev_sep_01",
        "nonce-123",
        "chal-456",
        spending_vault.address(),
    )
    .unwrap();
    assert_eq!(code.len(), 7); // XXX-XXX
    assert_eq!(&code[3..4], "-");
}

#[test]
fn argon2id_recovery_kit_authenticates_kdf_params_in_aad() {
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let key = EoaSpendingKey::from_bip39_mnemonic(phrase, "").unwrap();
    let passphrase = "correct-horse-battery-staple-postkey-2026";

    let kit = export_eoa_recovery_kit(&key, passphrase).unwrap();
    assert_eq!(kit.m_cost_kib, 65_536);
    assert_eq!(kit.t_cost, 3);
    assert_eq!(kit.p_cost, 4);

    // Valid restore succeeds and matches exact pocket address
    assert!(verify_recovery_kit_restore(&kit, passphrase, key.address()).unwrap());

    // Wrong passphrase fails AEAD auth
    assert!(restore_eoa_from_recovery_kit(&kit, "wrong-passphrase-12345").is_err());

    // Downgrading m_cost_kib rejected by policy floor
    let mut downgraded = kit.clone();
    downgraded.m_cost_kib = 1024;
    assert!(matches!(
        restore_eoa_from_recovery_kit(&downgraded, passphrase),
        Err(SignerError::RecoveryPolicyViolation(_))
    ));

    // OOM/CPU DoS upper bounds: huge m_cost_kib / t_cost / p_cost rejected immediately!
    let mut oom_kit = kit.clone();
    oom_kit.m_cost_kib = 4_000_000;
    assert!(matches!(
        restore_eoa_from_recovery_kit(&oom_kit, passphrase),
        Err(SignerError::RecoveryPolicyViolation(_))
    ));
    let mut cpu_dos_kit = kit.clone();
    cpu_dos_kit.t_cost = 100;
    assert!(matches!(
        restore_eoa_from_recovery_kit(&cpu_dos_kit, passphrase),
        Err(SignerError::RecoveryPolicyViolation(_))
    ));
    let mut lane_dos_kit = kit.clone();
    lane_dos_kit.p_cost = 64;
    assert!(matches!(
        restore_eoa_from_recovery_kit(&lane_dos_kit, passphrase),
        Err(SignerError::RecoveryPolicyViolation(_))
    ));

    // Tampering t_cost upward (passing floor check!) still FAILS because KDF params are in AAD!
    let mut tampered_t = kit.clone();
    tampered_t.t_cost = 4;
    assert!(restore_eoa_from_recovery_kit(&tampered_t, passphrase).is_err());

    // Tampering pocket_address in header FAILS AEAD AAD authentication!
    let mut tampered_addr = kit.clone();
    tampered_addr.pocket_address = Address::new([0x99; 20]);
    assert!(restore_eoa_from_recovery_kit(&tampered_addr, passphrase).is_err());
}

#[test]
fn hash_chained_auth_log_detects_tampering_and_worker_head_rollback() {
    let mut log = AuthLog::new();
    let e1 = log
        .append(AuthLogEventInput {
            timestamp: 1_770_000_001,
            device_id: "dev_01".into(),
            event_type: "APPROVAL_SIGNED".into(),
            approval_id: Some("a_1".into()),
            chain_id: Some(84532),
            tx_hash: Some("0xaaa".into()),
            state: Some(ApprovalState::Submitted),
            detail: None,
        })
        .unwrap();
    let e2 = log
        .append(AuthLogEventInput {
            timestamp: 1_770_000_010,
            device_id: "dev_01".into(),
            event_type: "APPROVAL_CONFIRMED".into(),
            approval_id: Some("a_1".into()),
            chain_id: Some(84532),
            tx_hash: Some("0xaaa".into()),
            state: Some(ApprovalState::Confirmed),
            detail: None,
        })
        .unwrap();
    assert_eq!(e2.prev_hash_hex, e1.entry_hash_hex);
    log.verify_chain().unwrap();

    // Tamper middle entry -> chain integrity check fails!
    let mut entries = log.entries().to_vec();
    entries[0].tx_hash = Some("0xbbb".into());
    assert!(AuthLog::from_entries(entries).is_err());

    // Verify Worker signed head + rollback rejection
    let worker_kp = CompositeKeypair::from_seeds([0x41; 32], [0x42; 32]).unwrap();
    #[derive(serde::Serialize)]
    struct HeadTr<'a> {
        domain: &'a str,
        event_hash: &'a str,
        seq: u64,
        version: &'a str,
        worker_id: &'a str,
    }
    let tr = to_canonical_cbor(&HeadTr {
        domain: domain::AUTH_LOG_HEAD,
        event_hash: &e2.entry_hash_hex,
        seq: 5,
        version: PROTOCOL_VERSION,
        worker_id: "worker-1",
    })
    .unwrap();
    let head = SignedLogHead {
        seq: 5,
        event_hash: e2.entry_hash_hex.clone(),
        worker_signature: worker_kp.sign_transcript_b64u(&tr).unwrap(),
    };
    AuthLog::verify_worker_head(&head, "worker-1", worker_kp.public_key(), 4, None).unwrap();
    // Same-seq matching hash passes
    AuthLog::verify_worker_head(
        &head,
        "worker-1",
        worker_kp.public_key(),
        5,
        Some(&e2.entry_hash_hex),
    )
    .unwrap();
    // Same-seq equivocation/fork (same seq, DIFFERENT hash!) MUST fail!
    assert!(AuthLog::verify_worker_head(
        &head,
        "worker-1",
        worker_kp.public_key(),
        5,
        Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    )
    .is_err());
    // Rollback (last_seen_seq = 6 > head.seq = 5) MUST fail!
    assert!(AuthLog::verify_worker_head(&head, "worker-1", worker_kp.public_key(), 6, None).is_err());
}

#[test]
fn bundled_registry_and_all_fixtures_are_present_and_cryptographically_valid() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    // 1. Signed canonical registry verifies against compile-time pinned root pubkey
    let reg_str = std::fs::read_to_string(root.join("registry/tokens.v1.json")).unwrap();
    let reg: postkey_types::CanonicalTokenRegistry = serde_json::from_str(&reg_str).unwrap();
    postkey_signer::verify_canonical_registry_pinned(&reg).unwrap();

    // 2. All 8 cross-language fixture suites exist and parse as valid JSON
    for name in [
        "cbor_canonical.v1.json",
        "crypto_composite_sig.v1.json",
        "crypto_xwing_hpke.v1.json",
        "pairing.v1.json",
        "intents_and_txs.v1.json",
        "swap_guard_userops.v1.json",
        "recovery_kit.v1.json",
        "adversarial_policy.v1.json",
    ] {
        let p = root.join("fixtures").join(name);
        let raw = std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("missing fixture {}: {e}", p.display()));
        let _: serde_json::Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", p.display()));
    }
}

use postkey_evm::{EoaDriver, PackedUserOperation, SmartAccountDriver};
use postkey_policy::{EvaluationContext, PolicyState};
use postkey_signer::composite_sig::sign_canonical_registry;
use postkey_signer::{CompositeKeypair, P256HardwareSigner, SoftwareP256Signer};
use postkey_types::{
    Address, AtomicAmount, CanonicalTokenRegistry, ChainId, UsdMicros, ENTRY_POINT_V07,
};

#[test]
fn ffi_rejects_self_signed_rogue_registry_and_enforces_pinned_root() {
    // 1. Bundled canonical registry verifies against compile-time pinned root key!
    let bundled = postkey_ffi::bundled_canonical_registry_json();
    assert!(
        postkey_ffi::verify_canonical_registry_json(bundled.clone(), None, None).unwrap(),
        "bundled registry/tokens.v1.json MUST verify against pinned root key"
    );

    // 2. Attacker-forged self-signed registry with a throwaway Ed25519+ML-DSA-65 key MUST FAIL!
    let mut rogue_reg: CanonicalTokenRegistry = serde_json::from_str(&bundled).unwrap();
    let attacker_kp = CompositeKeypair::from_seeds([0xde; 32], [0xad; 32]).unwrap();
    sign_canonical_registry(&mut rogue_reg, &attacker_kp).unwrap();
    let rogue_json = serde_json::to_string(&rogue_reg).unwrap();
    assert!(
        !postkey_ffi::verify_canonical_registry_json(rogue_json.clone(), None, None).unwrap(),
        "self-signed rogue registry MUST be rejected by pinned root key verification!"
    );

    let state = PolicyState::new(Address::new([0xaa; 20]));
    assert!(
        postkey_ffi::create_policy_engine(rogue_json, serde_json::to_string(&state).unwrap())
            .is_err(),
        "create_policy_engine MUST reject self-signed rogue registry!"
    );
}

#[test]
fn ffi_single_shot_biometric_signing_and_blocked_userop_withholds_signing_payload() {
    let reg_json = postkey_ffi::bundled_canonical_registry_json();

    let handle = postkey_ffi::create_eoa_pocket_from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
            .into(),
    )
    .unwrap();
    let pocket_addr = Address::parse_strict(&handle.address()).unwrap();
    assert_eq!(
        handle.address(),
        "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    );

    // Seal for hardware keystore and test single-shot unseal_and_sign_eip1559_tx
    let wrap_key = vec![0x77u8; 32];
    let sealed = handle.seal_for_keystore(wrap_key.clone()).unwrap();

    // Device identity works independently (KEM rotation + HTTP auth signing)
    let dev = postkey_ffi::generate_device_identity("ios-device-1".into()).unwrap();
    assert_eq!(dev.kem_key_version().unwrap(), 1);
    let _rotated = dev.rotate_kem().unwrap();
    assert_eq!(dev.kem_key_version().unwrap(), 2);
    let http_sig = dev
        .sign_device_http_request(
            "GET".into(),
            "/v1/device/inbox?limit=10".into(),
            vec![],
            "worker-1".into(),
            1_770_000_000,
            "nonce-abc".into(),
        )
        .unwrap();
    assert!(!http_sig.is_empty());

    let tx_rlp = EoaDriver::build_native_transfer(
        ChainId::BASE_SEPOLIA,
        0,
        Address::new([0x22; 20]),
        AtomicAmount::parse_human_decimal("0.01", 18).unwrap(),
        AtomicAmount::from_u64(1_000_000),
        AtomicAmount::from_u64(2_000_000),
        21_000,
    )
    .unwrap()
    .encode_unsigned_eip1559()
    .unwrap();

    let ctx = EvaluationContext {
        now_unix: 1_770_000_000,
        agent_id: "grok".into(),
        agent_name: "Grok".into(),
        stated_reason: Some("Test send".into()),
        request_code: "74-FOX-BLUE".into(),
        estimated_l1_data_fee_wei: AtomicAmount::from_u64(50_000),
        spend_usd_micros: Some(UsdMicros::from_whole_usd(25)),
        max_fee_usd_micros: Some(UsdMicros::parse_usd_decimal("0.02").unwrap()),
        oracle_expected_out_atomic: None,
        recipient_ens: None,
        simulation_balance_diff: None,
        simulation_block_ref: None,
        counterparty_is_contract: Some(false),
        counterparty_verified: None,
        counterparty_age_days: Some(30),
        eoa_swap_context: None,
        smart_account_swap_context: None,
    };
    let ctx_json = serde_json::to_string(&ctx).unwrap();

    // 1. Frozen wallet MUST refuse single-shot unseal_and_sign_eip1559_tx
    let mut frozen_state = PolicyState::new(pocket_addr);
    frozen_state
        .freeze
        .set_frozen(true, Some("Panic!".into()), 1_770_000_000);
    assert!(postkey_ffi::unseal_and_sign_eip1559_tx(
        sealed.clone(),
        wrap_key.clone(),
        tx_rlp.clone(),
        serde_json::to_string(&frozen_state).unwrap(),
        reg_json.clone(),
        ctx_json.clone(),
    )
    .is_err());

    // 2. Allowed wallet signs cleanly via single-shot unseal_and_sign_eip1559_tx
    let ok_state = PolicyState::new(pocket_addr);
    let signed = postkey_ffi::unseal_and_sign_eip1559_tx(
        sealed,
        wrap_key,
        tx_rlp,
        serde_json::to_string(&ok_state).unwrap(),
        reg_json.clone(),
        ctx_json.clone(),
    )
    .unwrap();
    assert!(signed.raw_signed_tx_hex.starts_with("0x02"));
    assert_eq!(signed.tx_hash_hex.len(), 66);

    // 3. Stage 2 Smart Pocket UserOp:
    //    (a) Wrong op.sender != pocket_address MUST fail!
    let wrong_sender_op = PackedUserOperation {
        sender: Address::new([0x99; 20]),
        nonce: AtomicAmount::from_u64(0),
        init_code_hex: "0x".into(),
        call_data_hex: format!(
            "0x{}",
            hex::encode(
                SmartAccountDriver::build_native_transfer_calldata(
                    Address::new([0x22; 20]),
                    AtomicAmount::parse_human_decimal("0.01", 18).unwrap()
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
    assert!(postkey_ffi::build_p256_user_op_for_hardware_signing(
        serde_json::to_string(&wrong_sender_op).unwrap(),
        reg_json.clone(),
        serde_json::to_string(&ok_state).unwrap(),
        ctx_json.clone(),
    )
    .is_err());

    //    (b) Frozen policy -> can_sign == false AND signing payload/digest MUST be None!
    let op = PackedUserOperation {
        sender: pocket_addr,
        ..wrong_sender_op
    };
    let blocked_hw = postkey_ffi::build_p256_user_op_for_hardware_signing(
        serde_json::to_string(&op).unwrap(),
        reg_json.clone(),
        serde_json::to_string(&frozen_state).unwrap(),
        ctx_json.clone(),
    )
    .unwrap();
    assert!(!blocked_hw.can_sign);
    assert!(blocked_hw.user_op_signing_payload_hex.is_none());
    assert!(blocked_hw.user_op_digest_hex.is_none());

    //    (c) Allowed policy -> returns 121-byte payload & 32-byte digest and packs 65-byte 0x01||r||s
    let hw_prep = postkey_ffi::build_p256_user_op_for_hardware_signing(
        serde_json::to_string(&op).unwrap(),
        reg_json,
        serde_json::to_string(&ok_state).unwrap(),
        ctx_json,
    )
    .unwrap();
    assert!(hw_prep.can_sign);
    let payload_hex = hw_prep.user_op_signing_payload_hex.unwrap();
    assert_eq!(payload_hex.len(), 2 + 121 * 2);

    let digest_hex = hw_prep.user_op_digest_hex.unwrap();
    let digest: [u8; 32] = hex::decode(digest_hex.strip_prefix("0x").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let p256_signer = SoftwareP256Signer::from_secret_bytes([0x42; 32]).unwrap();
    let (r, s) = p256_signer.sign_prehash(&digest).unwrap();
    let finalized = postkey_ffi::finalize_p256_user_op(
        hw_prep.user_op_json,
        hex::encode(r),
        hex::encode(s),
    )
    .unwrap();
    let parsed_op: PackedUserOperation = serde_json::from_str(&finalized).unwrap();
    assert_eq!(parsed_op.signature_hex.len(), 2 + 65 * 2);
    assert!(parsed_op.signature_hex.starts_with("0x01"));

    // 4. CREATE2 + initCodeHash helpers derive directly from canonical PostkeySmartAccount.creationCode (#18)
    let init_hash = postkey_ffi::compute_smart_account_init_code_hash(
        "0xf5f575814f8c325815314c6bbb0ede7a02b1f565f5ac06cd777d56e91f15b85e".into(),
        "0xfe94d15003c6dc6eb197c4a6fb6ef8c00ded57c03610e58716dc3d3696e10edd".into(),
        "0x1ED6e200000000000000000000000000000057a9".into(),
        0,
    )
    .unwrap();
    assert_eq!(
        init_hash,
        "0xa67c6b8c28b3eae94ce1379b55d5276176c0457b41e38c278bd069318cd1060c"
    );
    let predicted = postkey_ffi::compute_smart_account_create2_address(
        "0x1111111111111111111111111111111111111111".into(),
        "0xf5f575814f8c325815314c6bbb0ede7a02b1f565f5ac06cd777d56e91f15b85e".into(),
        "0xfe94d15003c6dc6eb197c4a6fb6ef8c00ded57c03610e58716dc3d3696e10edd".into(),
        "0x1ED6e200000000000000000000000000000057a9".into(),
        0,
        "0".into(),
    )
    .unwrap();
    assert_eq!(predicted, "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1");

    // 5. AuthLogHandle append & chain verification
    let log = postkey_ffi::create_auth_log(None).unwrap();
    let _e1 = log
        .append_entry(
            serde_json::json!({
                "timestamp": 1770000001,
                "device_id": "ios-device-1",
                "event_type": "SIGNED",
                "approval_id": "a_1",
                "chain_id": 84532,
                "tx_hash": signed.tx_hash_hex,
                "state": "SUBMITTED",
                "detail": null
            })
            .to_string(),
        )
        .unwrap();
    assert!(log.verify_chain().unwrap());
}

use postkey_evm::abi::{
    encode_account_execute, encode_account_execute_batch, encode_erc20_approve,
    encode_swap_guard_close, encode_swap_guard_open, selectors, BatchCall, SwapGuardOpenArgs,
};
use postkey_evm::{
    DecodedAction, Eip1559UnsignedTx, EoaDriver, EoaSwapContext, EvmError, PackedUserOperation,
    SmartAccountDriver, SmartAccountSwapContext, P256_HALF_N, P256_N,
};
use postkey_types::{
    Address, ApprovedSwapAdapterEntry, AssetRepresentation, AtomicAmount, CanonicalAssetId,
    CanonicalTokenRegistry, ChainEntry, ChainId, RegistrySignature, RegistrySignerPublicKey,
    SupportedIntent, SwapProtocol, TokenEntry, TransferProfile, COMPOSITE_SIG_SUITE_ID,
    ENTRY_POINT_V07, REGISTRY_SCHEMA_VERSION, U256,
};

fn test_registry() -> CanonicalTokenRegistry {
    let usdc_base = Address::parse_strict("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap();
    let usdt_eth = Address::parse_strict("0xdAC17F958D2ee523a2206206994597C13D831ec7").unwrap();
    let router = Address::parse_strict("0x0000000000001fF3684f28c67538d4D072C22734").unwrap();
    let swap_guard = Address::parse_strict("0x5555555555555555555555555555555555555555").unwrap();

    CanonicalTokenRegistry {
        schema_version: REGISTRY_SCHEMA_VERSION.to_string(),
        registry_version: 1,
        issued_at: 1_770_000_000,
        chains: vec![
            ChainEntry {
                chain_id: ChainId::BASE,
                slug: "base".into(),
                name: "Base".into(),
                is_testnet: false,
                native_asset_id: CanonicalAssetId::native(ChainId::BASE),
                explorer_tx_url_template: "https://basescan.org/tx/{tx_hash}".into(),
                entry_point_v07: ENTRY_POINT_V07,
                max_total_fee_native_wei: AtomicAmount::parse_human_decimal("0.02", 18).unwrap(),
            },
            ChainEntry {
                chain_id: ChainId::ETHEREUM,
                slug: "ethereum".into(),
                name: "Ethereum".into(),
                is_testnet: false,
                native_asset_id: CanonicalAssetId::native(ChainId::ETHEREUM),
                explorer_tx_url_template: "https://etherscan.io/tx/{tx_hash}".into(),
                entry_point_v07: ENTRY_POINT_V07,
                max_total_fee_native_wei: AtomicAmount::parse_human_decimal("0.05", 18).unwrap(),
            },
        ],
        tokens: vec![
            TokenEntry {
                asset_id: CanonicalAssetId::native(ChainId::BASE),
                chain_id: ChainId::BASE,
                contract: None,
                decimals: 18,
                symbol: "ETH".into(),
                name: "Ether".into(),
                issuer: "Ethereum".into(),
                representation: AssetRepresentation::Native,
                transfer_profile: TransferProfile::Native,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::erc20(ChainId::BASE, usdc_base),
                chain_id: ChainId::BASE,
                contract: Some(usdc_base),
                decimals: 6,
                symbol: "USDC".into(),
                name: "USD Coin".into(),
                issuer: "Circle".into(),
                representation: AssetRepresentation::Native,
                transfer_profile: TransferProfile::Standard,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::native(ChainId::ETHEREUM),
                chain_id: ChainId::ETHEREUM,
                contract: None,
                decimals: 18,
                symbol: "ETH".into(),
                name: "Ether".into(),
                issuer: "Ethereum".into(),
                representation: AssetRepresentation::Native,
                transfer_profile: TransferProfile::Native,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::erc20(ChainId::ETHEREUM, usdt_eth),
                chain_id: ChainId::ETHEREUM,
                contract: Some(usdt_eth),
                decimals: 6,
                symbol: "USDT".into(),
                name: "Tether USD".into(),
                issuer: "Tether".into(),
                representation: AssetRepresentation::Native,
                transfer_profile: TransferProfile::UsdtLegacy,
            },
        ],
        approved_swap_adapters: vec![
            ApprovedSwapAdapterEntry {
                adapter_id: "zeroex-v2-base".into(),
                protocol: SwapProtocol::ZeroExV2,
                chain_id: ChainId::BASE,
                router_address: router,
                allowance_target: router,
                swap_guard: Some(swap_guard),
            },
            ApprovedSwapAdapterEntry {
                adapter_id: "zeroex-v2-eth".into(),
                protocol: SwapProtocol::ZeroExV2,
                chain_id: ChainId::ETHEREUM,
                router_address: router,
                allowance_target: router,
                swap_guard: Some(swap_guard),
            },
        ],
        signer_public_key: RegistrySignerPublicKey {
            ed25519_hex: "00".repeat(32),
            ml_dsa_65_hex: "00".repeat(1952),
        },
        signature: RegistrySignature {
            suite: COMPOSITE_SIG_SUITE_ID.into(),
            composite_sig_b64u: String::new(),
        },
    }
}

#[test]
fn eoa_native_and_erc20_transfer_roundtrip() {
    let reg = test_registry();
    let recip = Address::parse_strict("0x1111111111111111111111111111111111111111").unwrap();

    // Native transfer
    let tx = EoaDriver::build_native_transfer(
        ChainId::BASE,
        7,
        recip,
        AtomicAmount::parse_human_decimal("0.1", 18).unwrap(),
        AtomicAmount::from_u64(1_000_000),
        AtomicAmount::from_u64(2_000_000),
        21_000,
    )
    .unwrap();
    let rlp = tx.encode_unsigned_eip1559().unwrap();
    let decoded = EoaDriver::decode_strict(&rlp, &reg, AtomicAmount::from_u64(50_000), None).unwrap();
    match decoded.action {
        DecodedAction::Intent(SupportedIntent::NativeTransfer {
            chain_id,
            recipient,
            amount_atomic,
            ..
        }) => {
            assert_eq!(chain_id, ChainId::BASE);
            assert_eq!(recipient, recip);
            assert_eq!(amount_atomic, AtomicAmount::parse_human_decimal("0.1", 18).unwrap());
        }
        other => panic!("unexpected decoded action: {other:?}"),
    }

    // ERC-20 transfer
    let usdc_id = CanonicalAssetId::erc20(
        ChainId::BASE,
        Address::parse_strict("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap(),
    );
    let erc_tx = EoaDriver::build_erc20_transfer(
        &reg,
        ChainId::BASE,
        &usdc_id,
        8,
        recip,
        AtomicAmount::parse_human_decimal("50", 6).unwrap(),
        AtomicAmount::from_u64(1_000_000),
        AtomicAmount::from_u64(2_000_000),
        65_000,
    )
    .unwrap();
    let erc_rlp = erc_tx.encode_unsigned_eip1559().unwrap();
    let decoded_erc = EoaDriver::decode_strict(&erc_rlp, &reg, AtomicAmount::ZERO, None).unwrap();
    assert!(matches!(
        decoded_erc.action,
        DecodedAction::Intent(SupportedIntent::Erc20Transfer { .. })
    ));
}

#[test]
fn eoa_usdt_legacy_requires_zero_reset_and_rejects_excessive_approval() {
    let reg = test_registry();
    let usdt_id = CanonicalAssetId::erc20(
        ChainId::ETHEREUM,
        Address::parse_strict("0xdAC17F958D2ee523a2206206994597C13D831ec7").unwrap(),
    );
    let router = Address::parse_strict("0x0000000000001fF3684f28c67538d4D072C22734").unwrap();
    let exact_in = AtomicAmount::parse_human_decimal("50", 6).unwrap();

    // Non-zero existing allowance on Ethereum Mainnet USDT -> MUST produce 2-tx zero-reset sequence!
    let seq = EoaDriver::build_exact_erc20_approve_sequence(
        &reg,
        ChainId::ETHEREUM,
        &usdt_id,
        router,
        exact_in,
        exact_in,
        AtomicAmount::from_u64(1),
        10,
        AtomicAmount::from_u64(1_000_000_000),
        AtomicAmount::from_u64(20_000_000_000),
        60_000,
    )
    .unwrap();
    assert_eq!(seq.len(), 2);
    assert_eq!(seq[0].nonce, 10);
    assert_eq!(seq[1].nonce, 11);

    let swap_ctx = EoaSwapContext {
        pocket_address: Address::new([0xaa; 20]),
        asset_in: usdt_id.clone(),
        amount_in_atomic: exact_in,
        now_unix: 1_900_000_000,
        expected_swap_guard: None,
    };

    let d0 = EoaDriver::decode_strict(
        &seq[0].encode_unsigned_eip1559().unwrap(),
        &reg,
        AtomicAmount::ZERO,
        Some(&swap_ctx),
    )
    .unwrap();
    assert!(matches!(
        d0.action,
        DecodedAction::ExactErc20Approve {
            is_zero_reset: true,
            ..
        }
    ));

    // Excessive approval (`amount_in + 1`) MUST be rejected (not just MAX_UINT256!)
    let over_by_one = exact_in.checked_add(AtomicAmount::from_u64(1)).unwrap();
    assert!(matches!(
        EoaDriver::build_exact_erc20_approve_sequence(
            &reg,
            ChainId::ETHEREUM,
            &usdt_id,
            router,
            over_by_one,
            exact_in,
            AtomicAmount::ZERO,
            10,
            AtomicAmount::from_u64(1_000_000_000),
            AtomicAmount::from_u64(20_000_000_000),
            60_000,
        ),
        Err(EvmError::ExcessiveApproval { .. })
    ));

    // Also verify decoder rejects raw unsigned approve tx with `amount_in + 1` and `MAX_UINT256`
    let hostile_approve = Eip1559UnsignedTx {
        chain_id: ChainId::ETHEREUM,
        nonce: 10,
        max_priority_fee_per_gas: AtomicAmount::from_u64(1_000_000_000),
        max_fee_per_gas: AtomicAmount::from_u64(20_000_000_000),
        gas_limit: 60_000,
        to: Address::parse_strict("0xdAC17F958D2ee523a2206206994597C13D831ec7").unwrap(),
        value: AtomicAmount::ZERO,
        data: encode_erc20_approve(router, over_by_one),
    };
    assert!(matches!(
        EoaDriver::decode_strict(
            &hostile_approve.encode_unsigned_eip1559().unwrap(),
            &reg,
            AtomicAmount::ZERO,
            Some(&swap_ctx),
        ),
        Err(EvmError::ExcessiveApproval { .. })
    ));

    let max_approve = Eip1559UnsignedTx {
        data: encode_erc20_approve(router, AtomicAmount::MAX),
        ..hostile_approve
    };
    assert!(matches!(
        EoaDriver::decode_strict(
            &max_approve.encode_unsigned_eip1559().unwrap(),
            &reg,
            AtomicAmount::ZERO,
            Some(&swap_ctx),
        ),
        Err(EvmError::UnlimitedApprovalForbidden)
    ));
}

#[test]
fn eoa_adversarial_rejects_eip7702_set_approval_for_all_unknown_contract_and_rogue_swap_recipient() {
    let reg = test_registry();
    let usdc_base = Address::parse_strict("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap();
    let router = Address::parse_strict("0x0000000000001fF3684f28c67538d4D072C22734").unwrap();

    // 1. EIP-7702 type 0x04 MUST be hard-rejected
    assert!(matches!(
        EoaDriver::decode_strict(&[0x04, 0xc0], &reg, AtomicAmount::ZERO, None),
        Err(EvmError::Eip7702Forbidden)
    ));

    // 2. setApprovalForAll selector MUST be rejected
    let mut set_all_data = selectors::SET_APPROVAL_FOR_ALL.to_vec();
    set_all_data.extend_from_slice(&[0u8; 64]);
    let tx_set_all = Eip1559UnsignedTx {
        chain_id: ChainId::BASE,
        nonce: 1,
        max_priority_fee_per_gas: AtomicAmount::from_u64(100),
        max_fee_per_gas: AtomicAmount::from_u64(200),
        gas_limit: 50_000,
        to: usdc_base,
        value: AtomicAmount::ZERO,
        data: set_all_data,
    };
    assert!(matches!(
        EoaDriver::decode_strict(
            &tx_set_all.encode_unsigned_eip1559().unwrap(),
            &reg,
            AtomicAmount::ZERO,
            None,
        ),
        Err(EvmError::ForbiddenSelector(_, "setApprovalForAll"))
    ));

    // 3. Unknown contract calldata (wallet_call attempt) MUST be hard-rejected
    let tx_unknown = Eip1559UnsignedTx {
        to: Address::new([0x99; 20]),
        data: vec![0x12, 0x34, 0x56, 0x78],
        ..tx_set_all.clone()
    };
    assert!(matches!(
        EoaDriver::decode_strict(
            &tx_unknown.encode_unsigned_eip1559().unwrap(),
            &reg,
            AtomicAmount::ZERO,
            None,
        ),
        Err(EvmError::UnknownTarget(_))
    ));

    // 4. Opaque unverified router calldata in EOA mode MUST be hard-rejected!
    let tx_opaque_swap = Eip1559UnsignedTx {
        to: router,
        data: vec![0xde, 0xad, 0xbe, 0xef],
        ..tx_set_all.clone()
    };
    let eoa_ctx = EoaSwapContext {
        pocket_address: Address::new([0xaa; 20]),
        asset_in: CanonicalAssetId::erc20(ChainId::BASE, usdc_base),
        amount_in_atomic: AtomicAmount::from_u64(1_000_000),
        now_unix: 1_900_000_000,
        expected_swap_guard: None,
    };
    assert!(matches!(
        EoaDriver::decode_strict(
            &tx_opaque_swap.encode_unsigned_eip1559().unwrap(),
            &reg,
            AtomicAmount::ZERO,
            Some(&eoa_ctx),
        ),
        Err(EvmError::UnknownTarget(_))
    ));

    // 5. Pinned SwapGuard.executeGuardedSwap(GuardedSwapParams) decodes strictly from tx.data!
    let swap_guard = Address::parse_strict("0x5555555555555555555555555555555555555555").unwrap();
    let guarded_tx = EoaDriver::build_guarded_swap_tx(
        &reg,
        ChainId::BASE,
        Address::new([0xaa; 20]),
        swap_guard,
        &CanonicalAssetId::erc20(ChainId::BASE, usdc_base),
        &CanonicalAssetId::native(ChainId::BASE),
        AtomicAmount::from_u64(1_000_000),
        AtomicAmount::from_u64(1_000),
        2_000_000_000,
        router,
        router,
        vec![0xde, 0xad, 0xbe, 0xef],
        2,
        AtomicAmount::from_u64(100),
        AtomicAmount::from_u64(200),
        250_000,
    )
    .unwrap();
    let decoded_guarded = EoaDriver::decode_strict(
        &guarded_tx.encode_unsigned_eip1559().unwrap(),
        &reg,
        AtomicAmount::ZERO,
        Some(&eoa_ctx),
    )
    .unwrap();
    assert!(decoded_guarded.swap_guard_enforced);
    assert!(matches!(
        decoded_guarded.action,
        DecodedAction::Intent(SupportedIntent::ExactInputSwap { .. })
    ));

    // 6. Self-hosted EOA ERC-20 approve(selfHostedSwapGuard, exactIn) when registry swap_guard is None
    let mut self_hosted_reg = reg.clone();
    self_hosted_reg.approved_swap_adapters[0].swap_guard = None;
    let self_hosted_guard = Address::parse_strict("0x6666666666666666666666666666666666666666").unwrap();
    let self_hosted_approve = Eip1559UnsignedTx {
        chain_id: ChainId::BASE,
        nonce: 3,
        max_priority_fee_per_gas: AtomicAmount::from_u64(100),
        max_fee_per_gas: AtomicAmount::from_u64(200),
        gas_limit: 65_000,
        to: usdc_base,
        value: AtomicAmount::ZERO,
        data: encode_erc20_approve(self_hosted_guard, AtomicAmount::from_u64(1_000_000)),
    };
    let self_hosted_ctx = EoaSwapContext {
        pocket_address: Address::new([0xaa; 20]),
        asset_in: CanonicalAssetId::erc20(ChainId::BASE, usdc_base),
        amount_in_atomic: AtomicAmount::from_u64(1_000_000),
        now_unix: 1_900_000_000,
        expected_swap_guard: Some(self_hosted_guard),
    };
    let dec_sh = EoaDriver::decode_strict(
        &self_hosted_approve.encode_unsigned_eip1559().unwrap(),
        &self_hosted_reg,
        AtomicAmount::ZERO,
        Some(&self_hosted_ctx),
    )
    .unwrap();
    assert!(matches!(
        dec_sh.action,
        DecodedAction::ExactErc20Approve { spender, .. } if spender == self_hosted_guard
    ));

    // Misconfigured expected_swap_guard = address(0) or ENTRY_POINT_V07 MUST STILL be rejected!
    for bad_guard in [Address::ZERO, ENTRY_POINT_V07] {
        let bad_approve = Eip1559UnsignedTx {
            data: encode_erc20_approve(bad_guard, AtomicAmount::from_u64(1_000_000)),
            ..self_hosted_approve.clone()
        };
        let bad_ctx = EoaSwapContext {
            expected_swap_guard: Some(bad_guard),
            ..self_hosted_ctx.clone()
        };
        assert!(EoaDriver::decode_strict(
            &bad_approve.encode_unsigned_eip1559().unwrap(),
            &self_hosted_reg,
            AtomicAmount::ZERO,
            Some(&bad_ctx),
        )
        .is_err());
    }
}

#[test]
fn smart_account_swap_guard_batch_and_single_call_roundtrip_plus_adversarial_rejections() {
    let reg = test_registry();
    let account = Address::new([0xaa; 20]);
    let swap_guard = Address::parse_strict("0x5555555555555555555555555555555555555555").unwrap();
    let router = Address::parse_strict("0x0000000000001fF3684f28c67538d4D072C22734").unwrap();
    let usdc_base = Address::parse_strict("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap();
    let usdc_id = CanonicalAssetId::erc20(ChainId::BASE, usdc_base);
    let eth_id = CanonicalAssetId::native(ChainId::BASE);

    let batch_cd = SmartAccountDriver::build_guarded_swap_batch_calldata(
        &reg,
        ChainId::BASE,
        account,
        swap_guard,
        &usdc_id,
        &eth_id,
        AtomicAmount::parse_human_decimal("100", 6).unwrap(),
        AtomicAmount::parse_human_decimal("0.025", 18).unwrap(),
        2_000_000_000,
        router,
        router,
        vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02],
    )
    .unwrap();

    let make_op = |call_data: Vec<u8>, entry_point: Address, paymaster: &str| PackedUserOperation {
        sender: account,
        nonce: AtomicAmount::from_u64(1),
        init_code_hex: "0x".into(),
        call_data_hex: format!("0x{}", hex::encode(call_data)),
        account_gas_limits_hex: PackedUserOperation::pack_u128_pair(150_000, 350_000),
        pre_verification_gas: AtomicAmount::from_u64(50_000),
        gas_fees_hex: PackedUserOperation::pack_u128_pair(1_000_000, 5_000_000),
        paymaster_and_data_hex: paymaster.into(),
        signature_hex: "0x".into(),
        entry_point,
        chain_id: ChainId::BASE,
    };

    let ctx = SmartAccountSwapContext {
        now_unix: 1_900_000_000,
        expected_swap_guard: None,
        pinned_factory: None,
        expected_init_code_hash_hex: None,
    };

    // Valid executeBatch guarded swap decodes with swap_guard_enforced = true
    let op = make_op(batch_cd, ENTRY_POINT_V07, "0x");
    let decoded = SmartAccountDriver::decode_user_op_strict(
        &op,
        &reg,
        AtomicAmount::from_u64(100_000),
        Some(&ctx),
    )
    .unwrap();
    assert!(decoded.swap_guard_enforced);
    assert!(decoded.exact_approval_enforced);
    assert!(matches!(
        decoded.action,
        DecodedAction::Intent(SupportedIntent::ExactInputSwap { .. })
    ));

    // Also verify single-call PostkeySmartAccount.executeGuardedSwap(guard, params)
    let single_cd = SmartAccountDriver::build_account_guarded_swap_calldata(
        &reg,
        ChainId::BASE,
        account,
        swap_guard,
        &usdc_id,
        &eth_id,
        AtomicAmount::parse_human_decimal("100", 6).unwrap(),
        AtomicAmount::parse_human_decimal("0.025", 18).unwrap(),
        2_000_000_000,
        router,
        router,
        vec![0xde, 0xad, 0xbe, 0xef],
    )
    .unwrap();
    let op_single = make_op(single_cd, ENTRY_POINT_V07, "0x");
    let dec_single = SmartAccountDriver::decode_user_op_strict(
        &op_single,
        &reg,
        AtomicAmount::ZERO,
        Some(&ctx),
    )
    .unwrap();
    assert!(dec_single.swap_guard_enforced);

    // Adversarial 1: Unknown EntryPoint -> rejected
    let bad_ep_op = make_op(
        SmartAccountDriver::build_native_transfer_calldata(
            Address::new([0x22; 20]),
            AtomicAmount::from_u64(1),
        )
        .unwrap(),
        Address::new([0xee; 20]),
        "0x",
    );
    assert!(matches!(
        SmartAccountDriver::decode_user_op_strict(&bad_ep_op, &reg, AtomicAmount::ZERO, None),
        Err(EvmError::UnknownEntryPoint { .. })
    ));

    // Adversarial 2: installModule / delegatecall / upgradeTo / rotateOwner / freeze / cancelRecoveryOwnerProposal -> rejected
    for (sel, expected_name) in [
        (selectors::INSTALL_MODULE, "installModule"),
        (selectors::ERC7579_EXECUTE, "ERC-7579 execute(bytes32,bytes) / delegatecall mode"),
        (selectors::UPGRADE_TO_AND_CALL, "upgradeToAndCall"),
        (selectors::ADD_OWNER_ADDRESS, "addOwnerAddress"),
        (selectors::ROTATE_OWNER, "rotateOwner"),
        (selectors::FREEZE, "freeze"),
        (selectors::CANCEL_OWNER_ROTATION, "cancelOwnerRotation"),
        (selectors::RECOVER_ENTRY_POINT_DEPOSIT, "recoverEntryPointDeposit"),
        (selectors::CANCEL_RECOVERY_OWNER_PROPOSAL, "cancelRecoveryOwnerProposal"),
    ] {
        let mut cd = sel.to_vec();
        cd.extend_from_slice(&[0u8; 64]);
        let evil_op = make_op(cd, ENTRY_POINT_V07, "0x");
        assert!(matches!(
            SmartAccountDriver::decode_user_op_strict(&evil_op, &reg, AtomicAmount::ZERO, None),
            Err(EvmError::ForbiddenSelector(_, name)) if name == expected_name
        ));
    }

    // Adversarial 2b: Missing/zero now_unix MUST NOT bypass swap deadline check!
    assert!(matches!(
        SmartAccountDriver::decode_user_op_strict(&op, &reg, AtomicAmount::ZERO, None),
        Err(EvmError::SwapDeadlineInvalid { .. })
    ));

    // Adversarial 2c: Unapproved non-empty initCode MUST be rejected!
    let mut rogue_init_op = op.clone();
    rogue_init_op.init_code_hex = format!("0x{}", hex::encode([0x99u8; 24]));
    assert!(matches!(
        SmartAccountDriver::decode_user_op_strict(&rogue_init_op, &reg, AtomicAmount::ZERO, Some(&ctx)),
        Err(EvmError::InvalidInitCode(_))
    ));

    // Adversarial 2d: Native ETH executeGuardedSwap with non-zero allowanceTarget MUST be rejected!
    let bad_eth_swap_cd = postkey_evm::abi::encode_account_execute_guarded_swap(
        swap_guard,
        &postkey_evm::abi::GuardedSwapParams {
            deadline: 2_000_000_000,
            token_in: Address::ZERO,
            token_out: usdc_base,
            amount_in: AtomicAmount::parse_human_decimal("0.1", 18).unwrap(),
            max_spend: AtomicAmount::parse_human_decimal("0.1", 18).unwrap(),
            min_gain: AtomicAmount::parse_human_decimal("100", 6).unwrap(),
            router,
            allowance_target: router, // MUST be Address::ZERO for native ETH!
            router_calldata: vec![0xde, 0xad, 0xbe, 0xef],
        },
    );
    assert!(matches!(
        SmartAccountDriver::decode_user_op_strict(
            &make_op(bad_eth_swap_cd, ENTRY_POINT_V07, "0x"),
            &reg,
            AtomicAmount::ZERO,
            Some(&ctx),
        ),
        Err(EvmError::InvalidSwapGuardBatch(_))
    ));

    // Adversarial 3: executeBatch missing zero-allowance cleanup (leaves residual allowance!)
    let bad_batch = encode_account_execute_batch(&[
        BatchCall {
            target: swap_guard,
            value: AtomicAmount::ZERO,
            data: encode_swap_guard_open(&SwapGuardOpenArgs {
                deadline: 2_000_000_000,
                token_in: usdc_base,
                token_out: Address::ZERO,
                max_spend: AtomicAmount::from_u64(100),
                min_gain: AtomicAmount::from_u64(10),
            }),
        },
        BatchCall {
            target: usdc_base,
            value: AtomicAmount::ZERO,
            data: encode_erc20_approve(router, AtomicAmount::from_u64(100)),
        },
        BatchCall {
            target: router,
            value: AtomicAmount::ZERO,
            data: vec![0xde, 0xad, 0xbe, 0xef],
        },
        BatchCall {
            target: usdc_base,
            value: AtomicAmount::ZERO,
            data: encode_erc20_approve(router, AtomicAmount::from_u64(1)), // non-zero residual!
        },
        BatchCall {
            target: swap_guard,
            value: AtomicAmount::ZERO,
            data: encode_swap_guard_close(router, router),
        },
    ]);
    let bad_batch_op = make_op(bad_batch, ENTRY_POINT_V07, "0x");
    assert!(matches!(
        SmartAccountDriver::decode_user_op_strict(&bad_batch_op, &reg, AtomicAmount::ZERO, Some(&ctx)),
        Err(EvmError::InvalidSwapGuardBatch(_))
    ));

    // Adversarial 4: Self-call inside execute() -> rejected
    let self_call = encode_account_execute(&BatchCall {
        target: account,
        value: AtomicAmount::ZERO,
        data: vec![0xaa, 0xbb, 0xcc, 0xdd],
    });
    assert!(matches!(
        SmartAccountDriver::decode_user_op_strict(
            &make_op(self_call, ENTRY_POINT_V07, "0x"),
            &reg,
            AtomicAmount::ZERO,
            None,
        ),
        Err(EvmError::HostileRouterTarget(_))
    ));

    // Adversarial 5: High-s P-256 signature malleability check
    let r = [0x11u8; 32];
    let high_s = (U256::from_be_bytes(P256_HALF_N) + U256::from(1u64)).to_be_bytes::<32>();
    assert!(SmartAccountDriver::assert_p256_low_s(r, high_s).is_err());
    let (_, norm_s) = SmartAccountDriver::normalize_p256_low_s(r, high_s).unwrap();
    assert!(SmartAccountDriver::assert_p256_low_s(r, norm_s).is_ok());
    assert_eq!(
        U256::from_be_bytes(high_s) + U256::from_be_bytes(norm_s),
        U256::from_be_bytes(P256_N)
    );
}

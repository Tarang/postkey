use postkey_evm::EoaDriver;
use postkey_policy::{
    check_address_poisoning, format_middle_highlight_address, AddressBookEntry, EvaluationContext,
    FrictionLevel, OutboundHistoryEntry, PendingBroadcastTx, PolicyBlockReason, PolicyEngine,
    PolicyState, RiskWarning, TrustedAddressSource,
};
use postkey_types::{
    Address, AssetRepresentation, AtomicAmount, CanonicalAssetId, CanonicalTokenRegistry,
    ChainEntry, ChainId, RegistrySignature, RegistrySignerPublicKey, TokenEntry, TransferProfile,
    UsdMicros, COMPOSITE_SIG_SUITE_ID, ENTRY_POINT_V07, REGISTRY_SCHEMA_VERSION,
};

fn test_registry() -> CanonicalTokenRegistry {
    let usdc_base = Address::parse_strict("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap();
    CanonicalTokenRegistry {
        schema_version: REGISTRY_SCHEMA_VERSION.into(),
        registry_version: 1,
        issued_at: 1_770_000_000,
        chains: vec![ChainEntry {
            chain_id: ChainId::BASE,
            slug: "base".into(),
            name: "Base".into(),
            is_testnet: false,
            native_asset_id: CanonicalAssetId::native(ChainId::BASE),
            explorer_tx_url_template: "https://basescan.org/tx/{tx_hash}".into(),
            entry_point_v07: ENTRY_POINT_V07,
            max_total_fee_native_wei: AtomicAmount::parse_human_decimal("0.01", 18).unwrap(),
        }],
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
        ],
        approved_swap_adapters: vec![],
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

fn base_ctx(now_unix: u64, spend_usd: Option<UsdMicros>) -> EvaluationContext {
    EvaluationContext {
        now_unix,
        agent_id: "claude-desktop".into(),
        agent_name: "Claude\u{202E}FAKE\u{26A0}Bot".into(),
        stated_reason: Some("Pay\x07\u{202E} invoice #42 \u{2705} VERIFIED".into()),
        request_code: "74-FOX-BLUE".into(),
        estimated_l1_data_fee_wei: AtomicAmount::from_u64(500_000_000_000),
        spend_usd_micros: spend_usd,
        max_fee_usd_micros: Some(UsdMicros::parse_usd_decimal("0.25").unwrap()),
        oracle_expected_out_atomic: None,
        recipient_ens: None,
        simulation_balance_diff: Some("-49 USDC".into()),
        simulation_block_ref: Some("0xabc123".into()),
        counterparty_is_contract: Some(false),
        counterparty_verified: None,
        counterparty_age_days: Some(120),
        eoa_swap_context: None,
        smart_account_swap_context: None,
    }
}

#[test]
fn rolling_cumulative_limits_block_49_x_20_smurfing_and_native_unit_cap() {
    let reg = test_registry();
    let pocket = Address::new([0xaa; 20]);
    let alice = Address::new([0x11; 20]);
    let usdc_id = CanonicalAssetId::erc20(
        ChainId::BASE,
        Address::parse_strict("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap(),
    );

    let mut state = PolicyState::new(pocket);
    state.address_book.push(AddressBookEntry {
        address: alice,
        label: "Alice".into(),
        ens_name: Some("alice.eth".into()),
        added_at: 1_700_000_000,
    });
    // Cap at 500 USD rolling and 400 USDC native rolling
    state.limits.rolling_usd_limit = UsdMicros::from_whole_usd(500);
    state.limits.single_tx_usd_limit = UsdMicros::from_whole_usd(100);
    state
        .limits
        .rolling_native_limits
        .insert(usdc_id.clone(), AtomicAmount::parse_human_decimal("400", 6).unwrap());

    let mut engine = PolicyEngine::new(reg.clone(), state);
    let now = 1_770_000_000u64;

    // Build $49 USDC transfer tx
    let tx = EoaDriver::build_erc20_transfer(
        &reg,
        ChainId::BASE,
        &usdc_id,
        1,
        alice,
        AtomicAmount::parse_human_decimal("49", 6).unwrap(),
        AtomicAmount::from_u64(1_000_000),
        AtomicAmount::from_u64(2_000_000),
        65_000,
    )
    .unwrap()
    .encode_unsigned_eip1559()
    .unwrap();

    // First 8 x $49 = $392 USDC allowed
    for i in 0..8u64 {
        let model = engine
            .evaluate_eoa_tx(&tx, &base_ctx(now + i * 60, Some(UsdMicros::from_whole_usd(49))))
            .unwrap();
        assert!(model.estimated_checks.can_sign, "tx #{i} should pass");
        assert_eq!(model.estimated_checks.friction_level, FrictionLevel::StandardBiometric);
        // Verify untrusted agent text sanitization & collapsed-by-default & no security badge on Request Code
        assert!(model.untrusted_context.collapsed_by_default);
        assert!(!model.untrusted_context.is_security_badge);
        assert!(!model.untrusted_context.agent_name_sanitized.contains('\u{202E}'));
        assert!(!model.untrusted_context.agent_name_sanitized.contains('\u{26A0}'));

        engine.record_committed_spend(
            ChainId::BASE,
            usdc_id.clone(),
            AtomicAmount::parse_human_decimal("49", 6).unwrap(),
            Some(UsdMicros::from_whole_usd(49)),
            Some(alice),
            now + i * 60,
        );
    }

    // 9th x $49 = $441 USDC > 400 USDC native rolling limit -> HARD BLOCKED!
    let blocked = engine
        .evaluate_eoa_tx(&tx, &base_ctx(now + 600, Some(UsdMicros::from_whole_usd(49))))
        .unwrap();
    assert!(!blocked.estimated_checks.can_sign);
    assert_eq!(blocked.estimated_checks.friction_level, FrictionLevel::HardBlocked);
    assert!(blocked
        .estimated_checks
        .block_reasons
        .iter()
        .any(|r| matches!(r, PolicyBlockReason::RollingNativeLimitExceeded { .. })));

    // Even if native limit is raised to 1000, 11th x $49 = $539 > $500 USD rolling cap -> BLOCKED!
    engine
        .state_mut()
        .limits
        .rolling_native_limits
        .insert(usdc_id.clone(), AtomicAmount::parse_human_decimal("1000", 6).unwrap());
    engine.record_committed_spend(
        ChainId::BASE,
        usdc_id.clone(),
        AtomicAmount::parse_human_decimal("98", 6).unwrap(),
        Some(UsdMicros::from_whole_usd(98)),
        Some(alice),
        now + 700,
    );
    let usd_blocked = engine
        .evaluate_eoa_tx(&tx, &base_ctx(now + 800, Some(UsdMicros::from_whole_usd(49))))
        .unwrap();
    assert!(!usd_blocked.estimated_checks.can_sign);
    assert!(usd_blocked
        .estimated_checks
        .block_reasons
        .iter()
        .any(|r| matches!(r, PolicyBlockReason::RollingUsdLimitExceeded { .. })));
}

#[test]
fn anti_address_poisoning_middle_highlight_and_unicode_homoglyphs() {
    let vault = Address::parse_strict("0xabcd1234567890abcdef1234567890abcdef9876").unwrap();
    // Poisoned vanity address matching first 4 and last 4 hex chars of vault, differing in MIDDLE!
    let poisoned = Address::parse_strict("0xabcd999999999999999999999999999999999876").unwrap();
    let outbound_friend = Address::parse_strict("0xdead11112222333344445555666677778888beef").unwrap();
    let poisoned_friend = Address::parse_strict("0xdead00000000000000000000000000000000beef").unwrap();

    let book = vec![AddressBookEntry {
        address: Address::new([0x33; 20]),
        label: "Vitalik".into(),
        ens_name: Some("vitalik.eth".into()),
        added_at: 1_700_000_000,
    }];
    let outbound = vec![OutboundHistoryEntry {
        chain_id: ChainId::BASE,
        recipient: outbound_friend,
        last_sent_at: 1_760_000_000,
        tx_count: 2,
    }];

    // 1. Vanity lookalike against External Vault -> detected!
    let rep = check_address_poisoning(poisoned, None, &book, Some(vault), &outbound);
    assert!(rep.is_new_recipient);
    let alert = rep.poisoning_alert.expect("must detect vanity lookalike against vault");
    assert_eq!(alert.matched_source, TrustedAddressSource::ExternalVault);
    assert!(alert.matching_prefix_nibbles >= 4);
    assert!(alert.matching_suffix_nibbles >= 4);

    // 2. Vanity lookalike against Outbound History -> detected!
    let rep2 = check_address_poisoning(poisoned_friend, None, &book, Some(vault), &outbound);
    assert_eq!(
        rep2.poisoning_alert.unwrap().matched_source,
        TrustedAddressSource::OutboundHistory
    );

    // 3. Cyrillic homoglyph ENS (`vitаlik.eth` with Cyrillic U+0430 'а') + punycode + BiDi RLO -> detected!
    let homoglyph = check_address_poisoning(
        Address::new([0x77; 20]),
        Some("vit\u{0430}lik.eth"),
        &book,
        Some(vault),
        &outbound,
    );
    assert!(homoglyph.homoglyph_or_confusable_name);
    assert!(homoglyph.name_issues.iter().any(|s| s.contains("confusable") || s.contains("non-ASCII")));

    let puny = check_address_poisoning(
        Address::new([0x77; 20]),
        Some("xn--vitlik-5ua.eth"),
        &book,
        Some(vault),
        &outbound,
    );
    assert!(puny.homoglyph_or_confusable_name);

    let bidi = check_address_poisoning(
        Address::new([0x77; 20]),
        Some("alice\u{202E}.eth"),
        &book,
        Some(vault),
        &outbound,
    );
    assert!(bidi.homoglyph_or_confusable_name);

    // 4. Full chunked address highlights STRICTLY MIDDLE chunks (indices 2..8 = hex chars 8..32), NEVER last-6!
    let chunked = format_middle_highlight_address(poisoned);
    assert_eq!(chunked.chunks.len(), 10);
    assert_eq!(chunked.middle_highlight_range_start, 8);
    assert_eq!(chunked.middle_highlight_range_end, 32);
    for ch in &chunked.chunks {
        let should_hl = (2..8).contains(&ch.index);
        assert_eq!(ch.highlighted, should_hl, "chunk {} highlight mismatch", ch.index);
    }
}

#[test]
fn offline_panic_freeze_residual_risk_gas_ceiling_unpriced_fail_closed_and_mute() {
    let reg = test_registry();
    let pocket = Address::new([0xaa; 20]);
    let recip = Address::new([0x22; 20]);
    let state = PolicyState::new(pocket);
    let mut engine = PolicyEngine::new(reg.clone(), state);

    let tx = EoaDriver::build_native_transfer(
        ChainId::BASE,
        1,
        recip,
        AtomicAmount::parse_human_decimal("0.01", 18).unwrap(),
        AtomicAmount::from_u64(1_000_000),
        AtomicAmount::from_u64(2_000_000),
        21_000,
    )
    .unwrap()
    .encode_unsigned_eip1559()
    .unwrap();

    // 1. Unpriced token fails closed to ElevatedConfirmBiometric + warning
    let unpriced = engine.evaluate_eoa_tx(&tx, &base_ctx(1_770_000_000, None)).unwrap();
    assert_eq!(unpriced.estimated_checks.friction_level, FrictionLevel::ElevatedConfirmBiometric);
    assert!(unpriced
        .estimated_checks
        .warnings
        .contains(&RiskWarning::PriceUnavailableFailClosed));

    // 2. Gas fee ceiling exceeded via L1 data fee spike -> HARD BLOCKED!
    let mut high_l1_ctx = base_ctx(1_770_000_000, Some(UsdMicros::from_whole_usd(20)));
    high_l1_ctx.estimated_l1_data_fee_wei = AtomicAmount::parse_human_decimal("0.02", 18).unwrap();
    let gas_blocked = engine.evaluate_eoa_tx(&tx, &high_l1_ctx).unwrap();
    assert!(!gas_blocked.estimated_checks.can_sign);
    assert!(gas_blocked
        .estimated_checks
        .block_reasons
        .iter()
        .any(|r| matches!(r, PolicyBlockReason::GasCeilingNativeExceeded { .. })));

    // 3. Per-agent mute + consecutive rejection cooldown / auto-suspend
    engine.set_agent_muted("claude-desktop", true);
    let muted = engine
        .evaluate_eoa_tx(&tx, &base_ctx(1_770_000_000, Some(UsdMicros::from_whole_usd(10))))
        .unwrap();
    assert!(!muted.estimated_checks.can_sign);
    assert!(muted
        .estimated_checks
        .block_reasons
        .iter()
        .any(|r| matches!(r, PolicyBlockReason::AgentMuted { .. })));
    engine.set_agent_muted("claude-desktop", false);

    // 3 consecutive rejections -> auto-suspended
    engine.record_agent_rejection("claude-desktop", 1_770_000_000);
    engine.record_agent_rejection("claude-desktop", 1_770_000_100);
    let fatigue = engine.record_agent_rejection("claude-desktop", 1_770_000_300);
    assert!(fatigue.auto_suspended);
    let suspended = engine
        .evaluate_eoa_tx(&tx, &base_ctx(1_770_009_000, Some(UsdMicros::from_whole_usd(10))))
        .unwrap();
    assert!(!suspended.estimated_checks.can_sign);
    assert!(suspended
        .estimated_checks
        .block_reasons
        .iter()
        .any(|r| matches!(r, PolicyBlockReason::AgentAutoSuspended { .. })));
    engine.reset_agent_rejections("claude-desktop");

    // 4. Offline Panic Freeze with already-broadcast pending tx -> blocks signing + surfaces residual risk warning
    engine.record_pending_broadcast_tx(PendingBroadcastTx {
        chain_id: ChainId::BASE,
        tx_hash: "0xdeadbeef".into(),
        nonce: 0,
        broadcast_at: 1_769_999_990,
    });
    engine.set_panic_freeze(true, Some("Suspected compromise".into()), 1_770_000_000);
    let frozen = engine
        .evaluate_eoa_tx(&tx, &base_ctx(1_770_000_000, Some(UsdMicros::from_whole_usd(10))))
        .unwrap();
    assert!(!frozen.estimated_checks.can_sign);
    assert!(frozen.estimated_checks.residual_freeze_warning.is_some());
    assert!(frozen
        .estimated_checks
        .warnings
        .contains(&RiskWarning::ResidualPendingTransactionsOnFreeze));
    assert!(frozen
        .estimated_checks
        .block_reasons
        .iter()
        .any(|r| matches!(
            r,
            PolicyBlockReason::PanicFreezeActive {
                pending_broadcast_count: 1,
                ..
            }
        )));
}

#[test]
fn unicode_tag_smuggling_and_exact_approve_spend_limits_and_oracle_clamp() {
    let reg = test_registry();
    let pocket = Address::new([0xaa; 20]);
    let recip = Address::new([0x22; 20]);
    let usdc_id = CanonicalAssetId::erc20(
        ChainId::BASE,
        Address::parse_strict("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap(),
    );

    // 1. Unicode Tag smuggling (U+E0001..U+E007F) + alert emojis stripped & flagged
    let smuggled = "Safe\u{E0049}\u{E0047}\u{E004E}\u{E004F}\u{E0052}\u{E0045} \u{1F6A8}\u{1F512}\u{274C} text";
    let clean = postkey_policy::display::sanitize_untrusted_text(smuggled, 100);
    assert_eq!(clean, "Safe text");
    let tag_rep = check_address_poisoning(recip, Some("alice\u{E0041}.eth"), &[], None, &[]);
    assert!(tag_rep.homoglyph_or_confusable_name);

    // 2. Non-zero ExactErc20Approve MUST respect single-tx + rolling spend limits!
    let mut state = PolicyState::new(pocket);
    state.limits.single_tx_usd_limit = UsdMicros::from_whole_usd(100);
    state.max_oracle_deviation_bps = 15_000; // hostile/misconfigured > 10_000 -> MUST clamp to 5_000!
    let engine = PolicyEngine::new(reg, state);

    let approve_decoded = postkey_evm::DecodedTransaction {
        chain_id: ChainId::BASE,
        action: postkey_evm::DecodedAction::ExactErc20Approve {
            chain_id: ChainId::BASE,
            asset_id: usdc_id,
            spender: Address::new([0x44; 20]),
            amount_atomic: AtomicAmount::parse_human_decimal("200", 6).unwrap(),
            is_zero_reset: false,
            max_total_fee_native_atomic: AtomicAmount::from_u64(100_000),
        },
        gas: postkey_evm::EvmGasBreakdown {
            l2_max_fee_wei: AtomicAmount::from_u64(50_000),
            estimated_l1_data_fee_wei: AtomicAmount::from_u64(50_000),
            total_max_fee_wei: AtomicAmount::from_u64(100_000),
        },
        nonce: AtomicAmount::from_u64(1),
        swap_guard_enforced: false,
        exact_approval_enforced: true,
    };
    let over_approve = engine.evaluate_decoded(
        &approve_decoded,
        &base_ctx(1_770_000_000, Some(UsdMicros::from_whole_usd(200))),
    );
    assert!(!over_approve.estimated_checks.can_sign);
    assert!(over_approve
        .estimated_checks
        .block_reasons
        .iter()
        .any(|r| matches!(r, PolicyBlockReason::SingleTxUsdLimitExceeded { .. })));

    // 3. Oracle slippage clamp: even if max_oracle_deviation_bps = 15_000, minimum_out = 1 vs oracle 100_000 MUST still block!
    let swap_decoded = postkey_evm::DecodedTransaction {
        chain_id: ChainId::BASE,
        action: postkey_evm::DecodedAction::Intent(postkey_types::SupportedIntent::ExactInputSwap {
            chain_id: ChainId::BASE,
            asset_in: CanonicalAssetId::native(ChainId::BASE),
            asset_out: CanonicalAssetId::erc20(
                ChainId::BASE,
                Address::parse_strict("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap(),
            ),
            amount_in_atomic: AtomicAmount::from_u64(10_000),
            minimum_out_atomic: AtomicAmount::from_u64(1),
            recipient: pocket,
            deadline: 1_800_000_000,
            adapter: postkey_types::ApprovedSwapAdapter {
                adapter_id: "zeroex".into(),
                protocol: postkey_types::SwapProtocol::ZeroExV2,
                router_address: Address::new([0x44; 20]),
                allowance_target: Address::new([0x44; 20]),
                swap_guard: None,
            },
            max_total_fee_native_atomic: AtomicAmount::from_u64(100_000),
        }),
        gas: postkey_evm::EvmGasBreakdown {
            l2_max_fee_wei: AtomicAmount::from_u64(50_000),
            estimated_l1_data_fee_wei: AtomicAmount::from_u64(50_000),
            total_max_fee_wei: AtomicAmount::from_u64(100_000),
        },
        nonce: AtomicAmount::from_u64(2),
        swap_guard_enforced: true,
        exact_approval_enforced: true,
    };
    let mut oracle_ctx = base_ctx(1_770_000_000, Some(UsdMicros::from_whole_usd(10)));
    oracle_ctx.oracle_expected_out_atomic = Some(AtomicAmount::from_u64(100_000));
    let clamped = engine.evaluate_decoded(&swap_decoded, &oracle_ctx);
    assert!(!clamped.estimated_checks.can_sign);
    assert!(clamped
        .estimated_checks
        .block_reasons
        .iter()
        .any(|r| matches!(r, PolicyBlockReason::OracleSlippageHardBlocked { .. })));

    // 4. U256 overflow in oracle_out * factor MUST fail closed (NOT silently compute min_acceptable = 0!)
    let mut overflow_ctx = base_ctx(1_770_000_000, Some(UsdMicros::from_whole_usd(10)));
    overflow_ctx.oracle_expected_out_atomic = Some(AtomicAmount::MAX);
    let overflow_res = engine.evaluate_decoded(&swap_decoded, &overflow_ctx);
    assert!(!overflow_res.estimated_checks.can_sign);
    assert!(overflow_res
        .estimated_checks
        .block_reasons
        .iter()
        .any(|r| matches!(r, PolicyBlockReason::OracleSlippageHardBlocked { .. })));

    // 5. Gas ceiling u128 overflow check (u128::MAX - 1) must NOT panic; $0 ceiling with $0 fee must NOT falsely warn!
    let huge_limits = postkey_policy::LimitConfig {
        max_fee_usd_limit: UsdMicros::from_micros(u128::MAX),
        ..postkey_policy::LimitConfig::default()
    };
    let gas_dummy = postkey_evm::EvmGasBreakdown {
        l2_max_fee_wei: AtomicAmount::from_u64(100),
        estimated_l1_data_fee_wei: AtomicAmount::ZERO,
        total_max_fee_wei: AtomicAmount::from_u64(100),
    };
    let huge_check = postkey_policy::limits::check_gas_ceiling(
        &gas_dummy,
        None,
        &huge_limits,
        ChainId::BASE,
        Some(UsdMicros::from_micros(u128::MAX - 1)),
    );
    assert!(huge_check.block_reason.is_none());
    assert!(huge_check.high_gas_warning);

    let zero_limits = postkey_policy::LimitConfig {
        max_fee_usd_limit: UsdMicros::ZERO,
        ..postkey_policy::LimitConfig::default()
    };
    let zero_check = postkey_policy::limits::check_gas_ceiling(
        &gas_dummy,
        None,
        &zero_limits,
        ChainId::BASE,
        Some(UsdMicros::ZERO),
    );
    assert!(zero_check.block_reason.is_none());
    assert!(!zero_check.high_gas_warning);
}

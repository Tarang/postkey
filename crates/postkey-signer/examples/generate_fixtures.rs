//! Deterministically generates signed `registry/tokens.v1.json` and all cross-language
//! protocol/crypto/tx/SwapGuard/recovery/adversarial fixtures under `fixtures/`.
//!
//! Run with: `cargo run -p postkey-signer --example generate_fixtures`

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use postkey_evm::abi::{
    encode_account_execute_batch, encode_erc20_approve, encode_swap_guard_close,
    encode_swap_guard_open, selectors, BatchCall, SwapGuardOpenArgs,
};
use postkey_evm::{
    Eip1559UnsignedTx, EoaDriver, EoaSwapContext, PackedUserOperation, SmartAccountDriver,
    SmartAccountSwapContext, P256_N,
};
use postkey_policy::{
    check_address_poisoning, format_middle_highlight_address, AddressBookEntry, EvaluationContext,
    OutboundHistoryEntry, PendingBroadcastTx, PolicyEngine, PolicyState,
};
use postkey_signer::composite_sig::{
    build_composite_prehash, sign_canonical_registry, verify_canonical_registry,
};
use postkey_signer::xwing_hpke::{
    hpke_key_schedule_base, open_approval_envelope, seal_approval_envelope_with_ephemeral,
    xwing_decapsulate, xwing_encapsulate_deterministic, XWingKeypair,
};
use postkey_signer::{
    compute_pairing_bootstrap_mac, compute_pairing_commitment, derive_pairing_mac_key,
    export_eoa_recovery_kit, pack_user_op_p256_signature, verify_recovery_kit_restore,
    CompositeKeypair, EoaSpendingKey, P256HardwareSigner, SoftwareP256Signer,
};
use postkey_types::{
    domain, to_canonical_cbor, Address, ApprovedSwapAdapterEntry, AssetRepresentation,
    AtomicAmount, CanonicalAssetId, CanonicalTokenRegistry, ChainEntry, ChainId,
    DecryptedApprovalPayload, DeviceHttpTranscript, EnvelopeAad, PairingBootstrapPayload,
    PairingMacSalt, PairingPopTranscript, PocketMode, RegistrySignature, RegistrySignerPublicKey,
    SupportedIntent, SwapProtocol, TokenEntry, TransferProfile, TxEnvelopeKind, UsdMicros,
    COMPOSITE_SIG_SUITE_ID, ENTRY_POINT_V07, ENVELOPE_SUITE_ID, PROTOCOL_VERSION,
    REGISTRY_SCHEMA_VERSION, U256,
};
use serde_json::json;
use std::fs;
use std::path::PathBuf;

/// Deterministic dev/v1 root signing seeds for `registry/tokens.v1.json`.
/// Production release builds replace this with an offline hardware-backed root signing ceremony.
const REGISTRY_ROOT_ED25519_SEED: [u8; 32] = [
    0x50, 0x4b, 0x52, 0x45, 0x47, 0x56, 0x31, 0x45, 0x44, 0x32, 0x35, 0x35, 0x31, 0x39, 0x53,
    0x45, 0x45, 0x44, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d,
];
const REGISTRY_ROOT_MLDSA65_SEED: [u8; 32] = [
    0x50, 0x4b, 0x52, 0x45, 0x47, 0x56, 0x31, 0x4d, 0x4c, 0x44, 0x53, 0x41, 0x36, 0x35, 0x53,
    0x45, 0x45, 0x44, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
    0x1c, 0x1d,
];

fn addr(s: &str) -> Address {
    Address::parse_strict(s).unwrap_or_else(|e| panic!("bad addr {s}: {e}"))
}

fn build_signed_registry() -> (CanonicalTokenRegistry, CompositeKeypair) {
    let zeroex_allowance_holder = addr("0x0000000000001fF3684f28c67538d4D072C22734");

    let base_usdc = addr("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let base_usdce = addr("0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA");
    let base_usdt = addr("0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2");

    let arb_usdc = addr("0xaf88d065e77c8cC2239327C5EDb3A432268e5831");
    let arb_usdce = addr("0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8");
    let arb_usdt0 = addr("0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9");

    let base_sep_usdc = addr("0x036CbD53842c5426634e7929541eC2318f3dCF7e");
    let base_sep_usdt = addr("0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238");

    let arb_sep_usdc = addr("0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d");
    let arb_sep_usdt0 = addr("0xb1D4538B4571d411F07960EF2838Ce337FE1E80E");

    let eth_usdc = addr("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
    let eth_usdt = addr("0xdAC17F958D2ee523a2206206994597C13D831ec7");

    let mut reg = CanonicalTokenRegistry {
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
                chain_id: ChainId::ARBITRUM,
                slug: "arbitrum".into(),
                name: "Arbitrum One".into(),
                is_testnet: false,
                native_asset_id: CanonicalAssetId::native(ChainId::ARBITRUM),
                explorer_tx_url_template: "https://arbiscan.io/tx/{tx_hash}".into(),
                entry_point_v07: ENTRY_POINT_V07,
                max_total_fee_native_wei: AtomicAmount::parse_human_decimal("0.02", 18).unwrap(),
            },
            ChainEntry {
                chain_id: ChainId::BASE_SEPOLIA,
                slug: "base-sepolia".into(),
                name: "Base Sepolia".into(),
                is_testnet: true,
                native_asset_id: CanonicalAssetId::native(ChainId::BASE_SEPOLIA),
                explorer_tx_url_template: "https://sepolia.basescan.org/tx/{tx_hash}".into(),
                entry_point_v07: ENTRY_POINT_V07,
                max_total_fee_native_wei: AtomicAmount::parse_human_decimal("0.02", 18).unwrap(),
            },
            ChainEntry {
                chain_id: ChainId::ARBITRUM_SEPOLIA,
                slug: "arbitrum-sepolia".into(),
                name: "Arbitrum Sepolia".into(),
                is_testnet: true,
                native_asset_id: CanonicalAssetId::native(ChainId::ARBITRUM_SEPOLIA),
                explorer_tx_url_template: "https://sepolia.arbiscan.io/tx/{tx_hash}".into(),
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
            // Base Mainnet (8453)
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
                asset_id: CanonicalAssetId::erc20(ChainId::BASE, base_usdc),
                chain_id: ChainId::BASE,
                contract: Some(base_usdc),
                decimals: 6,
                symbol: "USDC".into(),
                name: "USD Coin".into(),
                issuer: "Circle".into(),
                representation: AssetRepresentation::Native,
                transfer_profile: TransferProfile::Standard,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::erc20(ChainId::BASE, base_usdce),
                chain_id: ChainId::BASE,
                contract: Some(base_usdce),
                decimals: 6,
                symbol: "USDC.e".into(),
                name: "USD Base Coin (Bridged)".into(),
                issuer: "Coinbase Bridge".into(),
                representation: AssetRepresentation::Bridged,
                transfer_profile: TransferProfile::Standard,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::erc20(ChainId::BASE, base_usdt),
                chain_id: ChainId::BASE,
                contract: Some(base_usdt),
                decimals: 6,
                symbol: "USDT".into(),
                name: "Tether USD (Bridged)".into(),
                issuer: "Tether / Superchain Bridge".into(),
                representation: AssetRepresentation::Bridged,
                transfer_profile: TransferProfile::Standard,
            },
            // Arbitrum One (42161)
            TokenEntry {
                asset_id: CanonicalAssetId::native(ChainId::ARBITRUM),
                chain_id: ChainId::ARBITRUM,
                contract: None,
                decimals: 18,
                symbol: "ETH".into(),
                name: "Ether".into(),
                issuer: "Ethereum".into(),
                representation: AssetRepresentation::Native,
                transfer_profile: TransferProfile::Native,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::erc20(ChainId::ARBITRUM, arb_usdc),
                chain_id: ChainId::ARBITRUM,
                contract: Some(arb_usdc),
                decimals: 6,
                symbol: "USDC".into(),
                name: "USD Coin".into(),
                issuer: "Circle".into(),
                representation: AssetRepresentation::Native,
                transfer_profile: TransferProfile::Standard,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::erc20(ChainId::ARBITRUM, arb_usdce),
                chain_id: ChainId::ARBITRUM,
                contract: Some(arb_usdce),
                decimals: 6,
                symbol: "USDC.e".into(),
                name: "Bridged USD Coin (Arb1)".into(),
                issuer: "Arbitrum Bridge".into(),
                representation: AssetRepresentation::Bridged,
                transfer_profile: TransferProfile::Standard,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::erc20(ChainId::ARBITRUM, arb_usdt0),
                chain_id: ChainId::ARBITRUM,
                contract: Some(arb_usdt0),
                decimals: 6,
                symbol: "USDT0".into(),
                name: "Tether USD (USDT0 Omnichain)".into(),
                issuer: "Tether / LayerZero OFT".into(),
                representation: AssetRepresentation::Omnichain,
                transfer_profile: TransferProfile::Standard,
            },
            // Base Sepolia (84532)
            TokenEntry {
                asset_id: CanonicalAssetId::native(ChainId::BASE_SEPOLIA),
                chain_id: ChainId::BASE_SEPOLIA,
                contract: None,
                decimals: 18,
                symbol: "ETH".into(),
                name: "Sepolia Ether".into(),
                issuer: "Ethereum".into(),
                representation: AssetRepresentation::Native,
                transfer_profile: TransferProfile::Native,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::erc20(ChainId::BASE_SEPOLIA, base_sep_usdc),
                chain_id: ChainId::BASE_SEPOLIA,
                contract: Some(base_sep_usdc),
                decimals: 6,
                symbol: "USDC".into(),
                name: "USD Coin (Base Sepolia)".into(),
                issuer: "Circle".into(),
                representation: AssetRepresentation::Native,
                transfer_profile: TransferProfile::Standard,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::erc20(ChainId::BASE_SEPOLIA, base_sep_usdt),
                chain_id: ChainId::BASE_SEPOLIA,
                contract: Some(base_sep_usdt),
                decimals: 6,
                symbol: "USDT".into(),
                name: "Testnet Tether USD (Base Sepolia)".into(),
                issuer: "Testnet Bridge".into(),
                representation: AssetRepresentation::Bridged,
                transfer_profile: TransferProfile::Standard,
            },
            // Arbitrum Sepolia (421614)
            TokenEntry {
                asset_id: CanonicalAssetId::native(ChainId::ARBITRUM_SEPOLIA),
                chain_id: ChainId::ARBITRUM_SEPOLIA,
                contract: None,
                decimals: 18,
                symbol: "ETH".into(),
                name: "Sepolia Ether".into(),
                issuer: "Ethereum".into(),
                representation: AssetRepresentation::Native,
                transfer_profile: TransferProfile::Native,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::erc20(ChainId::ARBITRUM_SEPOLIA, arb_sep_usdc),
                chain_id: ChainId::ARBITRUM_SEPOLIA,
                contract: Some(arb_sep_usdc),
                decimals: 6,
                symbol: "USDC".into(),
                name: "USD Coin (Arbitrum Sepolia)".into(),
                issuer: "Circle".into(),
                representation: AssetRepresentation::Native,
                transfer_profile: TransferProfile::Standard,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::erc20(ChainId::ARBITRUM_SEPOLIA, arb_sep_usdt0),
                chain_id: ChainId::ARBITRUM_SEPOLIA,
                contract: Some(arb_sep_usdt0),
                decimals: 6,
                symbol: "USDT0".into(),
                name: "Testnet USDT0 (Arbitrum Sepolia)".into(),
                issuer: "Testnet OFT".into(),
                representation: AssetRepresentation::Omnichain,
                transfer_profile: TransferProfile::Standard,
            },
            // Ethereum Mainnet (1) — USDT Legacy Profile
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
                asset_id: CanonicalAssetId::erc20(ChainId::ETHEREUM, eth_usdc),
                chain_id: ChainId::ETHEREUM,
                contract: Some(eth_usdc),
                decimals: 6,
                symbol: "USDC".into(),
                name: "USD Coin".into(),
                issuer: "Circle".into(),
                representation: AssetRepresentation::Native,
                transfer_profile: TransferProfile::Standard,
            },
            TokenEntry {
                asset_id: CanonicalAssetId::erc20(ChainId::ETHEREUM, eth_usdt),
                chain_id: ChainId::ETHEREUM,
                contract: Some(eth_usdt),
                decimals: 6,
                symbol: "USDT".into(),
                name: "Tether USD (Legacy)".into(),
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
                router_address: zeroex_allowance_holder,
                allowance_target: zeroex_allowance_holder,
                swap_guard: None,
            },
            ApprovedSwapAdapterEntry {
                adapter_id: "zeroex-v2-arbitrum".into(),
                protocol: SwapProtocol::ZeroExV2,
                chain_id: ChainId::ARBITRUM,
                router_address: zeroex_allowance_holder,
                allowance_target: zeroex_allowance_holder,
                swap_guard: None,
            },
            ApprovedSwapAdapterEntry {
                adapter_id: "zeroex-v2-base-sepolia".into(),
                protocol: SwapProtocol::ZeroExV2,
                chain_id: ChainId::BASE_SEPOLIA,
                router_address: zeroex_allowance_holder,
                allowance_target: zeroex_allowance_holder,
                swap_guard: None,
            },
            ApprovedSwapAdapterEntry {
                adapter_id: "zeroex-v2-arbitrum-sepolia".into(),
                protocol: SwapProtocol::ZeroExV2,
                chain_id: ChainId::ARBITRUM_SEPOLIA,
                router_address: zeroex_allowance_holder,
                allowance_target: zeroex_allowance_holder,
                swap_guard: None,
            },
            ApprovedSwapAdapterEntry {
                adapter_id: "zeroex-v2-ethereum".into(),
                protocol: SwapProtocol::ZeroExV2,
                chain_id: ChainId::ETHEREUM,
                router_address: zeroex_allowance_holder,
                allowance_target: zeroex_allowance_holder,
                swap_guard: None,
            },
        ],
        signer_public_key: RegistrySignerPublicKey {
            ed25519_hex: String::new(),
            ml_dsa_65_hex: String::new(),
        },
        signature: RegistrySignature {
            suite: COMPOSITE_SIG_SUITE_ID.into(),
            composite_sig_b64u: String::new(),
        },
    };

    let signer = CompositeKeypair::from_seeds(REGISTRY_ROOT_ED25519_SEED, REGISTRY_ROOT_MLDSA65_SEED)
        .expect("root composite keypair");
    sign_canonical_registry(&mut reg, &signer).expect("sign registry");
    verify_canonical_registry(&reg, signer.public_key()).expect("self-verify registry");
    (reg, signer)
}

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let registry_dir = root.join("registry");
    let fixtures_dir = root.join("fixtures");
    fs::create_dir_all(&registry_dir).unwrap();
    fs::create_dir_all(&fixtures_dir).unwrap();

    // 1. registry/tokens.v1.json + compile-time pinned public key hex files (PUBLIC keys only!)
    let (registry, root_signer) = build_signed_registry();
    let registry_json = serde_json::to_string_pretty(&registry).unwrap();
    fs::write(registry_dir.join("tokens.v1.json"), format!("{registry_json}\n")).unwrap();
    fs::write(
        root.join("crates/postkey-signer/src/pinned_registry_root_ed25519.hex"),
        format!("{}\n", root_signer.public_key().ed25519_hex()),
    )
    .unwrap();
    fs::write(
        root.join("crates/postkey-signer/src/pinned_registry_root_mldsa65.hex"),
        format!("{}\n", root_signer.public_key().ml_dsa_65_hex()),
    )
    .unwrap();
    println!("Wrote registry/tokens.v1.json and pinned root public key hex files");

    // 2. fixtures/cbor_canonical.v1.json
    let sample_http = DeviceHttpTranscript {
        body_sha256: vec![0xab; 32],
        device_id: "dev_fixture_01".into(),
        domain: domain::DEVICE_HTTP.into(),
        method: "GET".into(),
        nonce: "bm9uY2VfMTIzNDU2Nzg5MA".into(),
        path_and_query: "/v1/device/events?since_seq=0&limit=100".into(),
        ts: 1_770_000_123,
        version: PROTOCOL_VERSION.into(),
        worker_id: "worker_fixture_01".into(),
    };
    let sample_http_cbor = to_canonical_cbor(&sample_http).unwrap();
    let sample_aad = EnvelopeAad {
        approval_id: "a_01KFIXTURE001".into(),
        device_id: "dev_fixture_01".into(),
        domain: domain::ENVELOPE_AAD.into(),
        expires_at: 1_770_000_600,
        sequence: 1,
        version: PROTOCOL_VERSION.into(),
        worker_id: "worker_fixture_01".into(),
    };
    let sample_aad_cbor = to_canonical_cbor(&sample_aad).unwrap();
    let cbor_fixture = json!({
        "schema_version": "postkey-fixture-cbor/v1",
        "protocol_version": PROTOCOL_VERSION,
        "valid_vectors": [
            {
                "name": "device_http_transcript_with_query",
                "value": sample_http,
                "canonical_cbor_hex": hex::encode(&sample_http_cbor)
            },
            {
                "name": "envelope_aad",
                "value": sample_aad,
                "canonical_cbor_hex": hex::encode(&sample_aad_cbor)
            }
        ],
        "invalid_non_canonical_hex": [
            { "name": "non_minimal_int_5", "hex": "1805" },
            { "name": "indefinite_length_map", "hex": "bfff" },
            { "name": "unsorted_map_keys", "hex": "a2626262f56161626869" },
            { "name": "duplicate_map_keys", "hex": "a2616101616102" },
            { "name": "forbidden_float64", "hex": "fb3ff8000000000000" },
            { "name": "trailing_garbage_byte", "hex": "0500" }
        ]
    });
    fs::write(
        fixtures_dir.join("cbor_canonical.v1.json"),
        format!("{}\n", serde_json::to_string_pretty(&cbor_fixture).unwrap()),
    )
    .unwrap();

    // 3. fixtures/crypto_composite_sig.v1.json
    let comp_ed_seed = [0x11u8; 32];
    let comp_ml_seed = [0x22u8; 32];
    let comp_kp = CompositeKeypair::from_seeds(comp_ed_seed, comp_ml_seed).unwrap();
    let comp_prehash = build_composite_prehash(&sample_http_cbor);
    let comp_sig = comp_kp.sign_transcript(&sample_http_cbor).unwrap();
    let mut bad_ed_sig = comp_sig.clone();
    bad_ed_sig[0] ^= 0x01;
    let mut bad_ml_sig = comp_sig.clone();
    bad_ml_sig[128] ^= 0x01;
    let comp_fixture = json!({
        "schema_version": "postkey-fixture-composite-sig/v1",
        "suite": COMPOSITE_SIG_SUITE_ID,
        "ed25519_seed_hex": hex::encode(comp_ed_seed),
        "mldsa65_seed_hex": hex::encode(comp_ml_seed),
        "public_key": {
            "ed25519_hex": comp_kp.public_key().ed25519_hex(),
            "ed25519_b64u": comp_kp.public_key().ed25519_b64u(),
            "ml_dsa_65_hex": comp_kp.public_key().ml_dsa_65_hex(),
            "ml_dsa_65_b64u": comp_kp.public_key().ml_dsa_65_b64u(),
        },
        "transcript_cbor_hex": hex::encode(&sample_http_cbor),
        "m_prime_hex": hex::encode(&comp_prehash),
        "signature_len_bytes": comp_sig.len(),
        "signature_b64u": URL_SAFE_NO_PAD.encode(&comp_sig),
        "adversarial_must_reject": [
            { "name": "corrupted_ed25519_half_only", "signature_b64u": URL_SAFE_NO_PAD.encode(&bad_ed_sig) },
            { "name": "corrupted_mldsa65_half_only", "signature_b64u": URL_SAFE_NO_PAD.encode(&bad_ml_sig) },
            { "name": "ed25519_only_downgrade", "signature_b64u": URL_SAFE_NO_PAD.encode(&comp_sig[..64]) }
        ]
    });
    fs::write(
        fixtures_dir.join("crypto_composite_sig.v1.json"),
        format!("{}\n", serde_json::to_string_pretty(&comp_fixture).unwrap()),
    )
    .unwrap();

    // 4. fixtures/crypto_xwing_hpke.v1.json
    let xw_ml_seed = [0x33u8; 64];
    let xw_x_secret = [0x44u8; 32];
    let xw_kp = XWingKeypair::from_seeds(xw_ml_seed, xw_x_secret).unwrap();
    let eph_m = [0x55u8; 32];
    let eph_x = [0x66u8; 32];
    let (enc_ct, ss) = xwing_encapsulate_deterministic(xw_kp.public_key(), &eph_m, eph_x).unwrap();
    assert_eq!(*xwing_decapsulate(&xw_kp, &enc_ct).unwrap(), *ss);

    let env_salt = [0x77u8; 16];
    let (aes_key, base_nonce) = hpke_key_schedule_base(&ss, &env_salt).unwrap();

    let recipient = addr("0x1111111111111111111111111111111111111111");
    let usdc_base_sep = addr("0x036CbD53842c5426634e7929541eC2318f3dCF7e");
    let usdc_base_sep_id = CanonicalAssetId::erc20(ChainId::BASE_SEPOLIA, usdc_base_sep);
    let sample_tx = EoaDriver::build_erc20_transfer(
        &registry,
        ChainId::BASE_SEPOLIA,
        &usdc_base_sep_id,
        0,
        recipient,
        AtomicAmount::parse_human_decimal("25", 6).unwrap(),
        AtomicAmount::from_u64(1_000_000),
        AtomicAmount::from_u64(2_000_000),
        65_000,
    )
    .unwrap();
    let sample_tx_rlp = sample_tx.encode_unsigned_eip1559().unwrap();
    let payload = DecryptedApprovalPayload {
        approval_id: "a_01KFIXTURE001".into(),
        quote_id: "q_01KFIXTURE001".into(),
        request_code: "74-FOX-BLUE".into(),
        chain_id: ChainId::BASE_SEPOLIA,
        tx_kind: TxEnvelopeKind::Eip1559,
        unsigned_tx_bytes_hex: format!("0x{}", hex::encode(&sample_tx_rlp)),
        proposed_intent: SupportedIntent::Erc20Transfer {
            chain_id: ChainId::BASE_SEPOLIA,
            asset_id: usdc_base_sep_id.clone(),
            recipient,
            amount_atomic: AtomicAmount::parse_human_decimal("25", 6).unwrap(),
            max_total_fee_native_atomic: AtomicAmount::from_u64(65_000 * 2_000_000 + 50_000),
        },
        estimated_l1_data_fee_wei: AtomicAmount::from_u64(50_000),
        agent_id: "claude-desktop".into(),
        agent_name: "Claude".into(),
        stated_reason: Some("Pay invoice #42".into()),
        sequence: 1,
        expires_at: 1_770_000_600,
    };
    let sealed = seal_approval_envelope_with_ephemeral(
        "worker_fixture_01",
        "dev_fixture_01",
        1,
        &comp_kp,
        &payload,
        env_salt,
        enc_ct.clone(),
        &ss,
    )
    .unwrap();
    let opened = open_approval_envelope(
        &sealed,
        "worker_fixture_01",
        "dev_fixture_01",
        comp_kp.public_key(),
        &xw_kp,
        1_770_000_100,
    )
    .unwrap();
    assert_eq!(opened, payload);

    let xwing_fixture = json!({
        "schema_version": "postkey-fixture-xwing-hpke/v1",
        "suite": ENVELOPE_SUITE_ID,
        "recipient_mlkem768_seed_hex": hex::encode(xw_ml_seed),
        "recipient_x25519_secret_hex": hex::encode(xw_x_secret),
        "recipient_public_key": {
            "ml_kem_768_b64u": xw_kp.public_key().ml_kem_768_b64u(),
            "x25519_b64u": xw_kp.public_key().x25519_b64u(),
            "combined_len_bytes": xw_kp.public_key().to_bytes().len()
        },
        "ephemeral_mlkem_m_hex": hex::encode(eph_m),
        "ephemeral_x25519_secret_hex": hex::encode(eph_x),
        "enc_ct_b64u": URL_SAFE_NO_PAD.encode(&enc_ct),
        "xwing_shared_secret_hex": hex::encode(*ss),
        "envelope_salt_hex": hex::encode(env_salt),
        "hpke_aes256_key_hex": hex::encode(*aes_key),
        "hpke_base_nonce_hex": hex::encode(base_nonce),
        "aad_cbor_hex": hex::encode(&sample_aad_cbor),
        "worker_public_key": {
            "ed25519_hex": comp_kp.public_key().ed25519_hex(),
            "ml_dsa_65_hex": comp_kp.public_key().ml_dsa_65_hex(),
        },
        "sealed_envelope": sealed,
        "expected_decrypted_payload": payload,
    });
    fs::write(
        fixtures_dir.join("crypto_xwing_hpke.v1.json"),
        format!("{}\n", serde_json::to_string_pretty(&xwing_fixture).unwrap()),
    )
    .unwrap();

    // 5. fixtures/pairing.v1.json
    let test_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let eoa = EoaSpendingKey::from_bip39_mnemonic(test_mnemonic, "").unwrap();
    let bootstrap_secret = [0x99u8; 32];
    let pair_nonce = "pair_nonce_fixture_01";
    let pair_expires = 1_770_000_900u64;
    let mac_key = derive_pairing_mac_key(&bootstrap_secret, "worker_fixture_01", pair_nonce, pair_expires).unwrap();
    let mac_salt_cbor = to_canonical_cbor(&PairingMacSalt {
        expires_at: pair_expires,
        pairing_nonce: pair_nonce.into(),
        worker_id: "worker_fixture_01".into(),
    })
    .unwrap();
    let pair_payload = PairingBootstrapPayload {
        account_salt: None,
        backup_owner: None,
        device_auth_pub_ed25519: comp_kp.public_key().ed25519.clone(),
        device_auth_pub_mldsa65: comp_kp.public_key().ml_dsa_65.clone(),
        device_id: "dev_fixture_01".into(),
        device_kem_pub_mlkem768: xw_kp.public_key().ml_kem_768.clone(),
        device_kem_pub_x25519: xw_kp.public_key().x25519.to_vec(),
        domain: domain::PAIR_BOOTSTRAP.into(),
        expires_at: pair_expires,
        factory_address: None,
        pairing_nonce: pair_nonce.into(),
        pocket_address: eoa.address().to_lower_hex(),
        pocket_mode: PocketMode::Eoa,
        pocket_pub_key: eoa.uncompressed_public_key().unwrap().to_vec(),
        recovery_delay: None,
        worker_id: "worker_fixture_01".into(),
    };
    let bootstrap_mac = compute_pairing_bootstrap_mac(&mac_key, &pair_payload).unwrap();
    let pop_transcript = PairingPopTranscript {
        account_salt: None,
        backup_owner: None,
        device_id: "dev_fixture_01".into(),
        domain: domain::PAIR_POP.into(),
        factory_address: None,
        pairing_nonce: pair_nonce.into(),
        pocket_address: eoa.address().to_lower_hex(),
        pocket_mode: PocketMode::Eoa,
        recovery_delay: None,
        worker_challenge_nonce: "worker_chal_01".into(),
        worker_id: "worker_fixture_01".into(),
    };
    let pop_cbor = to_canonical_cbor(&pop_transcript).unwrap();
    let pop_sig = eoa.sign_eip191_pop(&pop_cbor).unwrap();
    let commitment = compute_pairing_commitment(
        "worker_fixture_01",
        "dev_fixture_01",
        pair_nonce,
        "worker_chal_01",
        eoa.address(),
    )
    .unwrap();
    let worker_pub_fingerprint = postkey_signer::compute_worker_pub_fingerprint(
        &comp_kp.public_key().ed25519,
        &comp_kp.public_key().ml_dsa_65,
    )
    .unwrap();
    let pairing_fixture = json!({
        "schema_version": "postkey-fixture-pairing/v1",
        "bootstrap_secret_hex": hex::encode(bootstrap_secret),
        "worker_pub_fingerprint_b64u": worker_pub_fingerprint,
        "mac_salt_cbor_hex": hex::encode(mac_salt_cbor),
        "mac_key_b64u": URL_SAFE_NO_PAD.encode(*mac_key),
        "bootstrap_payload_cbor_hex": hex::encode(to_canonical_cbor(&pair_payload).unwrap()),
        "bootstrap_mac_b64u": URL_SAFE_NO_PAD.encode(bootstrap_mac),
        "pop_transcript": pop_transcript,
        "pop_transcript_cbor_hex": hex::encode(&pop_cbor),
        "wallet_pop_sig_hex": format!("0x{}", hex::encode(pop_sig)),
        "pairing_commitment_code": commitment,
    });
    fs::write(
        fixtures_dir.join("pairing.v1.json"),
        format!("{}\n", serde_json::to_string_pretty(&pairing_fixture).unwrap()),
    )
    .unwrap();

    // 6. fixtures/intents_and_txs.v1.json
    let eth_usdt = addr("0xdAC17F958D2ee523a2206206994597C13D831ec7");
    let eth_usdt_id = CanonicalAssetId::erc20(ChainId::ETHEREUM, eth_usdt);
    let zeroex = addr("0x0000000000001fF3684f28c67538d4D072C22734");
    let usdt_approve_seq = EoaDriver::build_exact_erc20_approve_sequence(
        &registry,
        ChainId::ETHEREUM,
        &eth_usdt_id,
        zeroex,
        AtomicAmount::parse_human_decimal("50", 6).unwrap(),
        AtomicAmount::parse_human_decimal("50", 6).unwrap(),
        AtomicAmount::from_u64(5),
        42,
        AtomicAmount::from_u64(1_000_000_000),
        AtomicAmount::from_u64(25_000_000_000),
        60_000,
    )
    .unwrap();
    let signed_sample = eoa.sign_eip1559(&sample_tx).unwrap();
    let excess_approve_tx = Eip1559UnsignedTx {
        chain_id: ChainId::ETHEREUM,
        nonce: 42,
        max_priority_fee_per_gas: AtomicAmount::from_u64(1_000_000_000),
        max_fee_per_gas: AtomicAmount::from_u64(25_000_000_000),
        gas_limit: 60_000,
        to: eth_usdt,
        value: AtomicAmount::ZERO,
        data: encode_erc20_approve(zeroex, AtomicAmount::parse_human_decimal("50.000001", 6).unwrap()),
    };
    let max_approve_tx = Eip1559UnsignedTx {
        data: encode_erc20_approve(zeroex, AtomicAmount::MAX),
        ..excess_approve_tx.clone()
    };
    let tx_fixture = json!({
        "schema_version": "postkey-fixture-intents-txs/v1",
        "test_mnemonic_address": eoa.address(),
        "valid_erc20_transfer": {
            "unsigned_eip1559_rlp_hex": format!("0x{}", hex::encode(&sample_tx_rlp)),
            "signing_hash_hex": format!("0x{}", hex::encode(sample_tx.signing_hash().unwrap())),
            "signed_eip1559_rlp_hex": format!("0x{}", hex::encode(signed_sample.encode_signed_eip1559().unwrap())),
            "tx_hash_hex": format!("0x{}", hex::encode(signed_sample.tx_hash().unwrap())),
        },
        "usdt_legacy_zero_reset_sequence": [
            {
                "step": "approve_zero_reset",
                "nonce": usdt_approve_seq[0].nonce,
                "unsigned_eip1559_rlp_hex": format!("0x{}", hex::encode(usdt_approve_seq[0].encode_unsigned_eip1559().unwrap())),
            },
            {
                "step": "approve_exact_50_usdt",
                "nonce": usdt_approve_seq[1].nonce,
                "unsigned_eip1559_rlp_hex": format!("0x{}", hex::encode(usdt_approve_seq[1].encode_unsigned_eip1559().unwrap())),
            }
        ],
        "adversarial_must_reject": [
            { "name": "eip7702_type_0x04", "raw_hex": "0x04c0" },
            {
                "name": "excessive_approval_amount_in_plus_1",
                "raw_hex": format!("0x{}", hex::encode(excess_approve_tx.encode_unsigned_eip1559().unwrap())),
                "swap_context": EoaSwapContext {
                    pocket_address: eoa.address(),
                    asset_in: eth_usdt_id.clone(),
                    amount_in_atomic: AtomicAmount::parse_human_decimal("50", 6).unwrap(),
                    now_unix: 1_770_000_000,
                    expected_swap_guard: None,
                }
            },
            {
                "name": "unlimited_max_uint256_approval",
                "raw_hex": format!("0x{}", hex::encode(max_approve_tx.encode_unsigned_eip1559().unwrap())),
            }
        ]
    });
    fs::write(
        fixtures_dir.join("intents_and_txs.v1.json"),
        format!("{}\n", serde_json::to_string_pretty(&tx_fixture).unwrap()),
    )
    .unwrap();

    // 7. fixtures/swap_guard_userops.v1.json
    let smart_account = addr("0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1");
    let swap_guard = addr("0x5555555555555555555555555555555555555555");
    let batch_cd = SmartAccountDriver::build_guarded_swap_batch_calldata(
        &registry,
        ChainId::BASE_SEPOLIA,
        smart_account,
        swap_guard,
        &usdc_base_sep_id,
        &CanonicalAssetId::native(ChainId::BASE_SEPOLIA),
        AtomicAmount::parse_human_decimal("100", 6).unwrap(),
        AtomicAmount::parse_human_decimal("0.025", 18).unwrap(),
        1_800_000_000,
        zeroex,
        zeroex,
        vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02],
    )
    .unwrap();
    let single_cd = SmartAccountDriver::build_account_guarded_swap_calldata(
        &registry,
        ChainId::BASE_SEPOLIA,
        smart_account,
        swap_guard,
        &usdc_base_sep_id,
        &CanonicalAssetId::native(ChainId::BASE_SEPOLIA),
        AtomicAmount::parse_human_decimal("100", 6).unwrap(),
        AtomicAmount::parse_human_decimal("0.025", 18).unwrap(),
        1_800_000_000,
        zeroex,
        zeroex,
        vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02],
    )
    .unwrap();
    let mut op = PackedUserOperation {
        sender: smart_account,
        nonce: AtomicAmount::from_u64(0),
        init_code_hex: "0x".into(),
        call_data_hex: format!("0x{}", hex::encode(&batch_cd)),
        account_gas_limits_hex: PackedUserOperation::pack_u128_pair(200_000, 400_000),
        pre_verification_gas: AtomicAmount::from_u64(60_000),
        gas_fees_hex: PackedUserOperation::pack_u128_pair(1_000_000, 5_000_000),
        paymaster_and_data_hex: "0x".into(),
        signature_hex: "0x".into(),
        entry_point: ENTRY_POINT_V07,
        chain_id: ChainId::BASE_SEPOLIA,
    };
    let uo_hash = op.compute_user_op_hash().unwrap();
    let p256_payload = op.compute_p256_signing_payload().unwrap();
    let p256_digest = op.compute_p256_digest().unwrap();
    let p256_signer = SoftwareP256Signer::from_secret_bytes([0x42u8; 32]).unwrap();
    let (r, s) = p256_signer.sign_prehash(&p256_digest).unwrap();
    let packed_sig = pack_user_op_p256_signature(r, s).unwrap();
    op.signature_hex = format!("0x{}", hex::encode(packed_sig));
    let high_s = (U256::from_be_bytes(P256_N) - U256::from_be_bytes(s)).to_be_bytes::<32>();

    // Verify strict decode passes on fixture op
    let _ = SmartAccountDriver::decode_user_op_strict(
        &op,
        &registry,
        AtomicAmount::from_u64(50_000),
        Some(&SmartAccountSwapContext {
            now_unix: 1_770_000_000,
            expected_swap_guard: Some(swap_guard),
            pinned_factory: None,
            expected_init_code_hash_hex: None,
        }),
    )
    .unwrap();

    // Adversarial batch leaving residual allowance = 1
    let bad_residual_batch = encode_account_execute_batch(&[
        BatchCall {
            target: swap_guard,
            value: AtomicAmount::ZERO,
            data: encode_swap_guard_open(&SwapGuardOpenArgs {
                deadline: 1_800_000_000,
                token_in: usdc_base_sep,
                token_out: Address::ZERO,
                max_spend: AtomicAmount::from_u64(100_000_000),
                min_gain: AtomicAmount::from_u64(1_000),
            }),
        },
        BatchCall {
            target: usdc_base_sep,
            value: AtomicAmount::ZERO,
            data: encode_erc20_approve(zeroex, AtomicAmount::from_u64(100_000_000)),
        },
        BatchCall {
            target: zeroex,
            value: AtomicAmount::ZERO,
            data: vec![0xde, 0xad, 0xbe, 0xef],
        },
        BatchCall {
            target: usdc_base_sep,
            value: AtomicAmount::ZERO,
            data: encode_erc20_approve(zeroex, AtomicAmount::from_u64(1)),
        },
        BatchCall {
            target: swap_guard,
            value: AtomicAmount::ZERO,
            data: encode_swap_guard_close(zeroex, zeroex),
        },
    ]);

    let swap_guard_fixture = json!({
        "schema_version": "postkey-fixture-swap-guard-userop/v1",
        "entry_point_v07": ENTRY_POINT_V07,
        "contracts_create2_golden": {
            "factory": "0x1111111111111111111111111111111111111111",
            "owner_qx": "0xf5f575814f8c325815314c6bbb0ede7a02b1f565f5ac06cd777d56e91f15b85e",
            "owner_qy": "0xfe94d15003c6dc6eb197c4a6fb6ef8c00ded57c03610e58716dc3d3696e10edd",
            "recovery_owner": "0x1ED6e200000000000000000000000000000057a9",
            "recovery_delay": 0,
            "salt": 0,
            "create2_salt": "0x4d271253650435c767b3c8888365451b4fdcc1765bd12fb3a944a8ce2bb855db",
            "init_code_hash": "0xa67c6b8c28b3eae94ce1379b55d5276176c0457b41e38c278bd069318cd1060c",
            "predicted_address": "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1"
        },
        "selectors": {
            "execute": format!("0x{}", hex::encode(selectors::ACCOUNT_EXECUTE)),
            "executeBatch": format!("0x{}", hex::encode(selectors::ACCOUNT_EXECUTE_BATCH)),
            "executeGuardedSwap": format!("0x{}", hex::encode(selectors::ACCOUNT_EXECUTE_GUARDED_SWAP)),
            "swapGuardOpen": format!("0x{}", hex::encode(selectors::SWAP_GUARD_OPEN)),
            "swapGuardClose": format!("0x{}", hex::encode(selectors::SWAP_GUARD_CLOSE)),
            "cancelRecoveryOwnerProposal": format!("0x{}", hex::encode(selectors::CANCEL_RECOVERY_OWNER_PROPOSAL))
        },
        "valid_batch_user_op": op,
        "valid_single_call_guarded_swap_calldata_hex": format!("0x{}", hex::encode(&single_cd)),
        "user_op_hash_hex": format!("0x{}", hex::encode(uo_hash)),
        "p256_signing_payload_121b_hex": format!("0x{}", hex::encode(p256_payload)),
        "p256_digest_sha256_hex": format!("0x{}", hex::encode(p256_digest)),
        "p256_pubkey_qx_hex": format!("0x{}", hex::encode(p256_signer.public_key_xy().x)),
        "p256_pubkey_qy_hex": format!("0x{}", hex::encode(p256_signer.public_key_xy().y)),
        "p256_wire_sig_65b_hex": format!("0x{}", hex::encode(packed_sig)),
        "adversarial_must_reject": {
            "high_s_malleated_hex": format!("0x{}", hex::encode(high_s)),
            "residual_allowance_batch_calldata_hex": format!("0x{}", hex::encode(bad_residual_batch)),
            "forbidden_install_module_selector_hex": format!("0x{}", hex::encode(selectors::INSTALL_MODULE)),
            "forbidden_erc7579_delegatecall_selector_hex": format!("0x{}", hex::encode(selectors::ERC7579_EXECUTE)),
            "forbidden_upgrade_to_selector_hex": format!("0x{}", hex::encode(selectors::UPGRADE_TO)),
            "forbidden_rotate_owner_selector_hex": format!("0x{}", hex::encode(selectors::ROTATE_OWNER))
        }
    });
    fs::write(
        fixtures_dir.join("swap_guard_userops.v1.json"),
        format!("{}\n", serde_json::to_string_pretty(&swap_guard_fixture).unwrap()),
    )
    .unwrap();

    // 8. fixtures/recovery_kit.v1.json (real Argon2id m=65536, t=3, p=4!)
    let recovery_pass = "postkey-fixture-offline-recovery-2026";
    let kit = export_eoa_recovery_kit(&eoa, recovery_pass).unwrap();
    assert!(verify_recovery_kit_restore(&kit, recovery_pass, eoa.address()).unwrap());
    let mut tampered_kdf = kit.clone();
    tampered_kdf.t_cost = 4;
    let recovery_fixture = json!({
        "schema_version": "postkey-fixture-recovery/v1",
        "passphrase": recovery_pass,
        "expected_pocket_address": eoa.address(),
        "valid_recovery_kit": kit,
        "adversarial_tampered_kdf_aad_kit": tampered_kdf,
    });
    fs::write(
        fixtures_dir.join("recovery_kit.v1.json"),
        format!("{}\n", serde_json::to_string_pretty(&recovery_fixture).unwrap()),
    )
    .unwrap();

    // 9. fixtures/adversarial_policy.v1.json
    let vault = addr("0xabcd1234567890abcdef1234567890abcdef9876");
    let poisoned = addr("0xabcd999999999999999999999999999999999876");
    let book = vec![AddressBookEntry {
        address: addr("0x3333333333333333333333333333333333333333"),
        label: "Vitalik".into(),
        ens_name: Some("vitalik.eth".into()),
        added_at: 1_700_000_000,
    }];
    let outbound = vec![OutboundHistoryEntry {
        chain_id: ChainId::BASE,
        recipient: addr("0xdead11112222333344445555666677778888beef"),
        last_sent_at: 1_760_000_000,
        tx_count: 1,
    }];
    let poison_rep = check_address_poisoning(poisoned, Some("vit\u{0430}lik.eth"), &book, Some(vault), &outbound);
    let chunked = format_middle_highlight_address(poisoned);

    let mut frozen_state = PolicyState::new(eoa.address());
    frozen_state.external_vault_address = Some(vault);
    frozen_state.freeze.record_pending_tx(PendingBroadcastTx {
        chain_id: ChainId::BASE_SEPOLIA,
        tx_hash: "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".into(),
        nonce: 0,
        broadcast_at: 1_769_999_995,
    });
    frozen_state
        .freeze
        .set_frozen(true, Some("Offline panic test".into()), 1_770_000_000);
    let frozen_engine = PolicyEngine::new(registry.clone(), frozen_state);
    let frozen_display = frozen_engine
        .evaluate_eoa_tx(
            &sample_tx_rlp,
            &EvaluationContext {
                now_unix: 1_770_000_010,
                agent_id: "grok-bot".into(),
                agent_name: "Grok".into(),
                stated_reason: Some("Pay invoice \u{202E}SPOOF".into()),
                request_code: "74-FOX-BLUE".into(),
                estimated_l1_data_fee_wei: AtomicAmount::from_u64(50_000),
                spend_usd_micros: Some(UsdMicros::from_whole_usd(25)),
                max_fee_usd_micros: Some(UsdMicros::parse_usd_decimal("0.05").unwrap()),
                oracle_expected_out_atomic: None,
                recipient_ens: None,
                simulation_balance_diff: Some("-25 USDC".into()),
                simulation_block_ref: Some("0xblock1".into()),
                counterparty_is_contract: Some(false),
                counterparty_verified: None,
                counterparty_age_days: Some(10),
                eoa_swap_context: None,
                smart_account_swap_context: None,
            },
        )
        .unwrap();

    let policy_fixture = json!({
        "schema_version": "postkey-fixture-adversarial-policy/v1",
        "address_poisoning_report": poison_rep,
        "middle_highlight_chunked_address": chunked,
        "offline_frozen_clear_signing_display": frozen_display,
    });
    fs::write(
        fixtures_dir.join("adversarial_policy.v1.json"),
        format!("{}\n", serde_json::to_string_pretty(&policy_fixture).unwrap()),
    )
    .unwrap();

    println!("Generated all 8 fixture suites in fixtures/ successfully!");
}

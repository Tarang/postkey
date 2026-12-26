//! Stage 2 `SmartAccountDriver`: ERC-4337 v0.7 `PackedUserOperation`,
//! P-256 hardware-isolated owner (low-`s` enforcement + `postkey.userop.v1` domain
//! signing payload), counterfactual CREATE2 factory calculation, `SwapGuard` atomic
//! `executeBatch` & `executeGuardedSwap` builders, and strict default-deny decoder.
//!
//! Aligned byte-for-byte with `contracts/abi/postkey-contracts.v1.json`.

use crate::abi::{
    check_forbidden_selector, decode_account_execute, decode_account_execute_batch,
    decode_account_execute_guarded_swap, decode_erc20_approve, decode_erc20_transfer,
    decode_factory_create_account, decode_swap_guard_close, decode_swap_guard_open,
    encode_account_execute, encode_account_execute_batch, encode_account_execute_guarded_swap,
    encode_address_word, encode_erc20_approve, encode_erc20_transfer, encode_swap_guard_close,
    encode_swap_guard_open, encode_u256_word, encode_u64_word, selectors, BatchCall,
    GuardedSwapParams, SwapGuardOpenArgs,
};
use crate::{keccak256, DecodedAction, DecodedTransaction, EvmError, EvmGasBreakdown};
use postkey_types::{
    Address, ApprovedSwapAdapter, AtomicAmount, CanonicalAssetId, CanonicalTokenRegistry, ChainId,
    SupportedIntent, ENTRY_POINT_V07, U256,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// NIST P-256 (`secp256r1`) curve order `n`.
pub const P256_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
    0x25, 0x51,
];

/// `floor(P256_N / 2)` for strict low-`s` signature malleability enforcement.
pub const P256_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31,
    0x92, 0xa8,
];

/// P-256 wire signature type prefix for `PostkeySmartAccount` (`0x01 || r(32) || s(32)` = 65B).
pub const P256_SIG_TYPE_PREFIX: u8 = 0x01;

/// Embedded canonical contracts ABI & creationCode manifest (`contracts/abi/postkey-contracts.v1.json`).
const CONTRACTS_MANIFEST_JSON: &str =
    include_str!("../../../contracts/abi/postkey-contracts.v1.json");

/// Domain prefix for `PostkeySmartAccount.getUserOpSigningPayload`.
pub const USEROP_P256_DOMAIN_PREFIX: &[u8] = b"postkey.userop.v1";

/// ERC-4337 v0.7 `PackedUserOperation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackedUserOperation {
    pub sender: Address,
    pub nonce: AtomicAmount,
    pub init_code_hex: String,
    pub call_data_hex: String,
    /// Packed `verificationGasLimit (uint128) || callGasLimit (uint128)` (32 bytes, `0x`-prefixed).
    pub account_gas_limits_hex: String,
    pub pre_verification_gas: AtomicAmount,
    /// Packed `maxPriorityFeePerGas (uint128) || maxFeePerGas (uint128)` (32 bytes, `0x`-prefixed).
    pub gas_fees_hex: String,
    pub paymaster_and_data_hex: String,
    pub signature_hex: String,
    pub entry_point: Address,
    pub chain_id: ChainId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackedGasLimits {
    pub verification_gas_limit: u128,
    pub call_gas_limit: u128,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub pre_verification_gas: u128,
}

impl PackedUserOperation {
    pub fn pack_u128_pair(high: u128, low: u128) -> String {
        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&high.to_be_bytes());
        out[16..].copy_from_slice(&low.to_be_bytes());
        format!("0x{}", hex::encode(out))
    }

    pub fn unpack_gas_limits(&self) -> Result<UnpackedGasLimits, EvmError> {
        let agl = decode_fixed_hex32(&self.account_gas_limits_hex)?;
        let gf = decode_fixed_hex32(&self.gas_fees_hex)?;
        let agl_hi: [u8; 16] = agl[..16]
            .try_into()
            .map_err(|_| EvmError::InvalidGasParams("invalid account_gas_limits high word".into()))?;
        let agl_lo: [u8; 16] = agl[16..]
            .try_into()
            .map_err(|_| EvmError::InvalidGasParams("invalid account_gas_limits low word".into()))?;
        let gf_hi: [u8; 16] = gf[..16]
            .try_into()
            .map_err(|_| EvmError::InvalidGasParams("invalid gas_fees high word".into()))?;
        let gf_lo: [u8; 16] = gf[16..]
            .try_into()
            .map_err(|_| EvmError::InvalidGasParams("invalid gas_fees low word".into()))?;
        let verification_gas_limit = u128::from_be_bytes(agl_hi);
        let call_gas_limit = u128::from_be_bytes(agl_lo);
        let max_priority_fee_per_gas = u128::from_be_bytes(gf_hi);
        let max_fee_per_gas = u128::from_be_bytes(gf_lo);
        let pre_verification_gas: u128 = self
            .pre_verification_gas
            .as_u256()
            .try_into()
            .map_err(|_| EvmError::InvalidGasParams("preVerificationGas exceeds u128".into()))?;

        if verification_gas_limit == 0 || call_gas_limit == 0 || max_fee_per_gas == 0 {
            return Err(EvmError::InvalidGasParams(
                "UserOp gas limits / maxFeePerGas cannot be 0".into(),
            ));
        }
        if max_priority_fee_per_gas > max_fee_per_gas {
            return Err(EvmError::InvalidGasParams(
                "UserOp maxPriorityFeePerGas exceeds maxFeePerGas".into(),
            ));
        }
        Ok(UnpackedGasLimits {
            verification_gas_limit,
            call_gas_limit,
            max_priority_fee_per_gas,
            max_fee_per_gas,
            pre_verification_gas,
        })
    }

    pub fn gas_breakdown(
        &self,
        estimated_l1_data_fee_wei: AtomicAmount,
    ) -> Result<EvmGasBreakdown, EvmError> {
        let g = self.unpack_gas_limits()?;
        let total_gas = U256::from(g.pre_verification_gas)
            .checked_add(U256::from(g.verification_gas_limit))
            .and_then(|v| v.checked_add(U256::from(g.call_gas_limit)))
            .ok_or(EvmError::Overflow)?;
        let l2_max = total_gas
            .checked_mul(U256::from(g.max_fee_per_gas))
            .ok_or(EvmError::Overflow)?;
        let total = l2_max
            .checked_add(estimated_l1_data_fee_wei.as_u256())
            .ok_or(EvmError::Overflow)?;
        Ok(EvmGasBreakdown {
            l2_max_fee_wei: AtomicAmount::from_u256(l2_max),
            estimated_l1_data_fee_wei,
            total_max_fee_wei: AtomicAmount::from_u256(total),
        })
    }

    /// Compute canonical ERC-4337 v0.7 `userOpHash`.
    /// Hard-rejects any EntryPoint != pinned `ENTRY_POINT_V07`.
    pub fn compute_user_op_hash(&self) -> Result<[u8; 32], EvmError> {
        if self.entry_point != ENTRY_POINT_V07 {
            return Err(EvmError::UnknownEntryPoint {
                actual: self.entry_point,
                expected: ENTRY_POINT_V07,
            });
        }
        let init_code = decode_hex_bytes(&self.init_code_hex)?;
        let call_data = decode_hex_bytes(&self.call_data_hex)?;
        let paymaster = decode_hex_bytes(&self.paymaster_and_data_hex)?;
        let agl = decode_fixed_hex32(&self.account_gas_limits_hex)?;
        let gf = decode_fixed_hex32(&self.gas_fees_hex)?;

        let mut packed = Vec::with_capacity(8 * 32);
        packed.extend_from_slice(&encode_address_word(self.sender));
        packed.extend_from_slice(&encode_u256_word(self.nonce.as_u256()));
        packed.extend_from_slice(&keccak256(&init_code));
        packed.extend_from_slice(&keccak256(&call_data));
        packed.extend_from_slice(&agl);
        packed.extend_from_slice(&encode_u256_word(self.pre_verification_gas.as_u256()));
        packed.extend_from_slice(&gf);
        packed.extend_from_slice(&keccak256(&paymaster));
        let packed_hash = keccak256(&packed);

        let mut outer = Vec::with_capacity(3 * 32);
        outer.extend_from_slice(&packed_hash);
        outer.extend_from_slice(&encode_address_word(self.entry_point));
        outer.extend_from_slice(&encode_u64_word(self.chain_id.as_u64()));
        Ok(keccak256(&outer))
    }

    /// Compute exact 121-byte P-256 hardware signing preimage matching
    /// `PostkeySmartAccount.getUserOpSigningPayload(userOpHash)`:
    /// `abi.encodePacked("postkey.userop.v1", uint256(chainId), address(account), address(entryPoint), bytes32(userOpHash))`
    ///
    /// Pass directly to iOS Secure Enclave / Android StrongBox `SHA256withECDSA`!
    pub fn compute_p256_signing_payload(&self) -> Result<[u8; 121], EvmError> {
        let user_op_hash = self.compute_user_op_hash()?;
        let mut out = [0u8; 121];
        // 17 bytes: "postkey.userop.v1"
        out[0..17].copy_from_slice(USEROP_P256_DOMAIN_PREFIX);
        // 32 bytes: uint256(chainId)
        out[17..49].copy_from_slice(&encode_u64_word(self.chain_id.as_u64()));
        // 20 bytes: address(account)
        out[49..69].copy_from_slice(self.sender.as_bytes());
        // 20 bytes: address(entryPoint)
        out[69..89].copy_from_slice(self.entry_point.as_bytes());
        // 32 bytes: bytes32(userOpHash)
        out[89..121].copy_from_slice(&user_op_hash);
        Ok(out)
    }

    /// Compute `sha256(compute_p256_signing_payload())` matching `PostkeySmartAccount.getUserOpDigest(userOpHash)`.
    pub fn compute_p256_digest(&self) -> Result<[u8; 32], EvmError> {
        let payload = self.compute_p256_signing_payload()?;
        let digest = Sha256::digest(payload);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }
}

/// Verification context for decoding a Stage 2 Smart Account `PackedUserOperation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartAccountSwapContext {
    /// Current device Unix timestamp (MUST be > 0 for any deadline-bearing swap!).
    pub now_unix: u64,
    pub expected_swap_guard: Option<Address>,
    /// Pinned `PostkeyAccountFactory` address required if `op.init_code_hex` is non-empty.
    #[serde(default)]
    pub pinned_factory: Option<Address>,
    /// Expected CREATE2 `init_code_hash` (`0x...`, 32 bytes) required if `op.init_code_hex` is non-empty.
    #[serde(default)]
    pub expected_init_code_hash_hex: Option<String>,
}

/// Stage 2 Smart Pocket (`ERC-4337 v0.7` + P-256 + `SwapGuard`) builder & strict default-deny decoder.
pub struct SmartAccountDriver;

impl SmartAccountDriver {
    /// Enforce P-256 low-`s` canonicalization (`1 <= r < n`, `1 <= s <= n/2`).
    pub fn normalize_p256_low_s(r: [u8; 32], s: [u8; 32]) -> Result<([u8; 32], [u8; 32]), EvmError> {
        let r_u = U256::from_be_bytes(r);
        let s_u = U256::from_be_bytes(s);
        let n_u = U256::from_be_bytes(P256_N);
        let half_n_u = U256::from_be_bytes(P256_HALF_N);

        if r_u.is_zero() || r_u >= n_u || s_u.is_zero() || s_u >= n_u {
            return Err(EvmError::InvalidP256Signature);
        }
        let norm_s = if s_u > half_n_u { n_u - s_u } else { s_u };
        Ok((r, norm_s.to_be_bytes::<32>()))
    }

    /// Verify a P-256 `(r, s)` pair is already strictly low-`s`.
    pub fn assert_p256_low_s(r: [u8; 32], s: [u8; 32]) -> Result<(), EvmError> {
        let r_u = U256::from_be_bytes(r);
        let s_u = U256::from_be_bytes(s);
        let n_u = U256::from_be_bytes(P256_N);
        let half_n_u = U256::from_be_bytes(P256_HALF_N);

        if r_u.is_zero() || r_u >= n_u || s_u.is_zero() || s_u > half_n_u {
            return Err(EvmError::InvalidP256Signature);
        }
        Ok(())
    }

    /// Compute `PostkeyAccountFactory.computeSalt(ownerQx, ownerQy, recoveryOwner, recoveryDelay, salt)`:
    /// `keccak256(abi.encode(bytes32(ownerQx), bytes32(ownerQy), address(recoveryOwner), uint64(recoveryDelay), uint256(salt)))`.
    pub fn compute_factory_create2_salt(
        owner_qx: [u8; 32],
        owner_qy: [u8; 32],
        recovery_owner: Address,
        recovery_delay: u64,
        salt: U256,
    ) -> [u8; 32] {
        let mut encoded = Vec::with_capacity(5 * 32);
        encoded.extend_from_slice(&owner_qx);
        encoded.extend_from_slice(&owner_qy);
        encoded.extend_from_slice(&encode_address_word(recovery_owner));
        encoded.extend_from_slice(&encode_u64_word(recovery_delay));
        encoded.extend_from_slice(&encode_u256_word(salt));
        keccak256(&encoded)
    }

    /// Derive `initCodeHash` directly from the canonical `PostkeySmartAccount.creationCode`
    /// in `contracts/abi/postkey-contracts.v1.json` + constructor arguments:
    /// `keccak256(creationCode || abi.encode(ENTRY_POINT_V07, ownerQx, ownerQy, recoveryOwner, recoveryDelay))`.
    pub fn compute_smart_account_init_code_hash(
        owner_qx: [u8; 32],
        owner_qy: [u8; 32],
        recovery_owner: Address,
        recovery_delay: u64,
    ) -> Result<[u8; 32], EvmError> {
        let manifest: serde_json::Value = serde_json::from_str(CONTRACTS_MANIFEST_JSON)
            .map_err(|e| EvmError::AbiDecode(format!("contracts manifest JSON: {e}")))?;
        let creation_code_hex = manifest["contracts"]["PostkeySmartAccount"]["creationCode"]
            .as_str()
            .ok_or_else(|| {
                EvmError::AbiDecode("missing PostkeySmartAccount.creationCode in manifest".into())
            })?;
        let creation_code = decode_hex_bytes(creation_code_hex)?;
        let mut init_code = Vec::with_capacity(creation_code.len() + 5 * 32);
        init_code.extend_from_slice(&creation_code);
        init_code.extend_from_slice(&encode_address_word(ENTRY_POINT_V07));
        init_code.extend_from_slice(&owner_qx);
        init_code.extend_from_slice(&owner_qy);
        init_code.extend_from_slice(&encode_address_word(recovery_owner));
        init_code.extend_from_slice(&encode_u64_word(recovery_delay));
        Ok(keccak256(&init_code))
    }

    /// Compute standard EVM `CREATE2` counterfactual Smart Account address:
    /// `keccak256(0xff || factory || create2Salt || initCodeHash)[12..32]`.
    pub fn compute_create2_address(
        factory: Address,
        create2_salt: [u8; 32],
        init_code_hash: [u8; 32],
    ) -> Address {
        let mut buf = Vec::with_capacity(1 + 20 + 32 + 32);
        buf.push(0xff);
        buf.extend_from_slice(factory.as_bytes());
        buf.extend_from_slice(&create2_salt);
        buf.extend_from_slice(&init_code_hash);
        let hash = keccak256(&buf);
        let mut out = [0u8; 20];
        out.copy_from_slice(&hash[12..32]);
        Address::new(out)
    }

    pub fn build_native_transfer_calldata(
        recipient: Address,
        amount: AtomicAmount,
    ) -> Result<Vec<u8>, EvmError> {
        if amount.is_zero() {
            return Err(EvmError::ZeroAmount);
        }
        Ok(encode_account_execute(&BatchCall {
            target: recipient,
            value: amount,
            data: Vec::new(),
        }))
    }

    pub fn build_erc20_transfer_calldata(
        registry: &CanonicalTokenRegistry,
        chain_id: ChainId,
        asset_id: &CanonicalAssetId,
        recipient: Address,
        amount: AtomicAmount,
    ) -> Result<Vec<u8>, EvmError> {
        if amount.is_zero() {
            return Err(EvmError::ZeroAmount);
        }
        let token = registry
            .find_token_by_asset_id(asset_id)
            .ok_or(EvmError::UnknownToken {
                chain_id,
                contract: Address::ZERO,
            })?;
        if token.chain_id != chain_id {
            return Err(EvmError::UnknownChain(chain_id));
        }
        let contract = token.contract.ok_or(EvmError::UnknownToken {
            chain_id,
            contract: Address::ZERO,
        })?;
        Ok(encode_account_execute(&BatchCall {
            target: contract,
            value: AtomicAmount::ZERO,
            data: encode_erc20_transfer(recipient, amount),
        }))
    }

    /// Build `PostkeySmartAccount.executeBatch(...)` guarded by EIP-1153 `SwapGuard`:
    ///
    /// ERC-20 `tokenIn`:
    /// 1. `SwapGuard.open(deadline, tokenIn, tokenOut, amountIn, minOut)`
    /// 2. `tokenIn.approve(allowanceTarget, 0)` (USDT legacy safe zero-reset)
    /// 3. `tokenIn.approve(allowanceTarget, amountIn)` (exact amount only)
    /// 4. `router.call(routerCalldata)`
    /// 5. `tokenIn.approve(allowanceTarget, 0)` (guaranteed zero residual allowance)
    /// 6. `SwapGuard.close(router, allowanceTarget)`
    ///
    /// Native ETH `tokenIn == address(0)`:
    /// 1. `SwapGuard.open(deadline, address(0), tokenOut, amountIn, minOut)`
    /// 2. `router.call{value: amountIn}(routerCalldata)`
    /// 3. `SwapGuard.close(router, address(0))`
    #[allow(clippy::too_many_arguments)]
    pub fn build_guarded_swap_batch_calldata(
        registry: &CanonicalTokenRegistry,
        chain_id: ChainId,
        account_address: Address,
        swap_guard: Address,
        asset_in: &CanonicalAssetId,
        asset_out: &CanonicalAssetId,
        amount_in: AtomicAmount,
        minimum_out: AtomicAmount,
        deadline: u64,
        router: Address,
        allowance_target: Address,
        router_calldata: Vec<u8>,
    ) -> Result<Vec<u8>, EvmError> {
        let (token_in_addr, token_out_addr) = validate_guarded_swap_inputs(
            registry,
            chain_id,
            account_address,
            swap_guard,
            asset_in,
            asset_out,
            amount_in,
            minimum_out,
            deadline,
            router,
            allowance_target,
            &router_calldata,
        )?;

        let open_call = BatchCall {
            target: swap_guard,
            value: AtomicAmount::ZERO,
            data: encode_swap_guard_open(&SwapGuardOpenArgs {
                deadline,
                token_in: token_in_addr,
                token_out: token_out_addr,
                max_spend: amount_in,
                min_gain: minimum_out,
            }),
        };

        let calls = if token_in_addr.is_zero() {
            vec![
                open_call,
                BatchCall {
                    target: router,
                    value: amount_in,
                    data: router_calldata,
                },
                BatchCall {
                    target: swap_guard,
                    value: AtomicAmount::ZERO,
                    data: encode_swap_guard_close(router, Address::ZERO),
                },
            ]
        } else {
            vec![
                open_call,
                BatchCall {
                    target: token_in_addr,
                    value: AtomicAmount::ZERO,
                    data: encode_erc20_approve(allowance_target, AtomicAmount::ZERO),
                },
                BatchCall {
                    target: token_in_addr,
                    value: AtomicAmount::ZERO,
                    data: encode_erc20_approve(allowance_target, amount_in),
                },
                BatchCall {
                    target: router,
                    value: AtomicAmount::ZERO,
                    data: router_calldata,
                },
                BatchCall {
                    target: token_in_addr,
                    value: AtomicAmount::ZERO,
                    data: encode_erc20_approve(allowance_target, AtomicAmount::ZERO),
                },
                BatchCall {
                    target: swap_guard,
                    value: AtomicAmount::ZERO,
                    data: encode_swap_guard_close(router, allowance_target),
                },
            ]
        };

        Ok(encode_account_execute_batch(&calls))
    }

    /// Build single-call `PostkeySmartAccount.executeGuardedSwap(swapGuard, GuardedSwapParams)` (`0xd9ef606a`).
    #[allow(clippy::too_many_arguments)]
    pub fn build_account_guarded_swap_calldata(
        registry: &CanonicalTokenRegistry,
        chain_id: ChainId,
        account_address: Address,
        swap_guard: Address,
        asset_in: &CanonicalAssetId,
        asset_out: &CanonicalAssetId,
        amount_in: AtomicAmount,
        minimum_out: AtomicAmount,
        deadline: u64,
        router: Address,
        allowance_target: Address,
        router_calldata: Vec<u8>,
    ) -> Result<Vec<u8>, EvmError> {
        let (token_in_addr, token_out_addr) = validate_guarded_swap_inputs(
            registry,
            chain_id,
            account_address,
            swap_guard,
            asset_in,
            asset_out,
            amount_in,
            minimum_out,
            deadline,
            router,
            allowance_target,
            &router_calldata,
        )?;
        let params = GuardedSwapParams {
            deadline,
            token_in: token_in_addr,
            token_out: token_out_addr,
            amount_in,
            max_spend: amount_in,
            min_gain: minimum_out,
            router,
            allowance_target: if token_in_addr.is_zero() {
                Address::ZERO
            } else {
                allowance_target
            },
            router_calldata,
        };
        Ok(encode_account_execute_guarded_swap(swap_guard, &params))
    }

    /// Strict default-deny decoder for ERC-4337 v0.7 `PackedUserOperation`.
    pub fn decode_user_op_strict(
        op: &PackedUserOperation,
        registry: &CanonicalTokenRegistry,
        estimated_l1_data_fee_wei: AtomicAmount,
        swap_ctx: Option<&SmartAccountSwapContext>,
    ) -> Result<DecodedTransaction, EvmError> {
        if op.entry_point != ENTRY_POINT_V07 {
            return Err(EvmError::UnknownEntryPoint {
                actual: op.entry_point,
                expected: ENTRY_POINT_V07,
            });
        }
        if registry.find_chain(op.chain_id).is_none() {
            return Err(EvmError::UnknownChain(op.chain_id));
        }
        let paymaster = decode_hex_bytes(&op.paymaster_and_data_hex)?;
        if !paymaster.is_empty() {
            return Err(EvmError::PaymasterForbidden);
        }

        // Strict ERC-4337 initCode validation: non-empty initCode MUST call ONLY the pinned
        // PostkeyAccountFactory.createAccount(...) matching op.sender via CREATE2!
        let init_code = decode_hex_bytes(&op.init_code_hex)?;
        if !init_code.is_empty() {
            validate_pinned_init_code(op.sender, &init_code, swap_ctx)?;
        }

        let _ = op.compute_user_op_hash()?;
        let gas = op.gas_breakdown(estimated_l1_data_fee_wei)?;
        let nonce_atomic = op.nonce;

        let call_data = decode_hex_bytes(&op.call_data_hex)?;
        if call_data.len() < 4 {
            return Err(EvmError::AbiDecode(
                "UserOp callData shorter than 4-byte selector".into(),
            ));
        }
        let mut outer_sel = [0u8; 4];
        outer_sel.copy_from_slice(&call_data[..4]);
        check_forbidden_selector(outer_sel)?;

        match outer_sel {
            selectors::ACCOUNT_EXECUTE => {
                let call = decode_account_execute(&call_data)?;
                if call.target == op.sender || call.target == ENTRY_POINT_V07 || call.target.is_zero() {
                    return Err(EvmError::HostileRouterTarget(call.target));
                }
                if call.data.is_empty() {
                    if call.value.is_zero() {
                        return Err(EvmError::ZeroAmount);
                    }
                    return Ok(DecodedTransaction {
                        chain_id: op.chain_id,
                        action: DecodedAction::Intent(SupportedIntent::NativeTransfer {
                            chain_id: op.chain_id,
                            recipient: call.target,
                            amount_atomic: call.value,
                            max_total_fee_native_atomic: gas.total_max_fee_wei,
                        }),
                        gas,
                        nonce: nonce_atomic,
                        swap_guard_enforced: false,
                        exact_approval_enforced: true,
                    });
                }

                if call.data.len() < 4 {
                    return Err(EvmError::AbiDecode("inner callData < 4 bytes".into()));
                }
                let mut inner_sel = [0u8; 4];
                inner_sel.copy_from_slice(&call.data[..4]);
                check_forbidden_selector(inner_sel)?;

                if inner_sel == selectors::ERC20_TRANSFER {
                    if !call.value.is_zero() {
                        return Err(EvmError::NonZeroValueOnTokenCall);
                    }
                    let token = registry.find_erc20(op.chain_id, call.target).ok_or(
                        EvmError::UnknownToken {
                            chain_id: op.chain_id,
                            contract: call.target,
                        },
                    )?;
                    let (recipient, amount) = decode_erc20_transfer(&call.data)?;
                    if amount.is_zero() {
                        return Err(EvmError::ZeroAmount);
                    }
                    return Ok(DecodedTransaction {
                        chain_id: op.chain_id,
                        action: DecodedAction::Intent(SupportedIntent::Erc20Transfer {
                            chain_id: op.chain_id,
                            asset_id: token.asset_id.clone(),
                            recipient,
                            amount_atomic: amount,
                            max_total_fee_native_atomic: gas.total_max_fee_wei,
                        }),
                        gas,
                        nonce: nonce_atomic,
                        swap_guard_enforced: false,
                        exact_approval_enforced: true,
                    });
                }

                Err(EvmError::UnknownSelector(hex::encode(inner_sel)))
            }
            selectors::ACCOUNT_EXECUTE_BATCH => {
                let calls = decode_account_execute_batch(&call_data)?;
                decode_guarded_swap_batch(op, &calls, registry, gas, nonce_atomic, swap_ctx)
            }
            selectors::ACCOUNT_EXECUTE_GUARDED_SWAP => {
                let (swap_guard, params) = decode_account_execute_guarded_swap(&call_data)?;
                decode_account_guarded_swap_struct(
                    op,
                    swap_guard,
                    &params,
                    registry,
                    gas,
                    nonce_atomic,
                    swap_ctx,
                )
            }
            _ => Err(EvmError::UnknownSelector(hex::encode(outer_sel))),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_guarded_swap_inputs(
    registry: &CanonicalTokenRegistry,
    chain_id: ChainId,
    account_address: Address,
    swap_guard: Address,
    asset_in: &CanonicalAssetId,
    asset_out: &CanonicalAssetId,
    amount_in: AtomicAmount,
    minimum_out: AtomicAmount,
    deadline: u64,
    router: Address,
    allowance_target: Address,
    router_calldata: &[u8],
) -> Result<(Address, Address), EvmError> {
    if amount_in.is_zero() || minimum_out.is_zero() {
        return Err(EvmError::ZeroAmount);
    }
    if deadline == 0 {
        return Err(EvmError::SwapDeadlineInvalid { deadline: 0, now: 0 });
    }
    if router_calldata.len() < 4 {
        return Err(EvmError::AbiDecode(
            "router calldata shorter than 4 bytes".into(),
        ));
    }
    let token_in = registry
        .find_token_by_asset_id(asset_in)
        .ok_or(EvmError::UnknownToken {
            chain_id,
            contract: Address::ZERO,
        })?;
    let token_out = registry
        .find_token_by_asset_id(asset_out)
        .ok_or(EvmError::UnknownToken {
            chain_id,
            contract: Address::ZERO,
        })?;
    if token_in.chain_id != chain_id || token_out.chain_id != chain_id {
        return Err(EvmError::UnknownChain(chain_id));
    }
    let adapter = registry
        .find_swap_adapter(chain_id, router)
        .ok_or(EvmError::UnapprovedSwapAdapter { chain_id, router })?;
    if token_in.contract.is_some() && adapter.allowance_target != allowance_target {
        return Err(EvmError::UnapprovedSwapAdapter {
            chain_id,
            router: allowance_target,
        });
    }
    let token_in_addr = token_in.contract.unwrap_or(Address::ZERO);
    let token_out_addr = token_out.contract.unwrap_or(Address::ZERO);
    validate_safe_router_target(
        router,
        account_address,
        swap_guard,
        token_in_addr,
        token_out_addr,
    )?;
    Ok((token_in_addr, token_out_addr))
}

fn decode_account_guarded_swap_struct(
    op: &PackedUserOperation,
    swap_guard: Address,
    params: &GuardedSwapParams,
    registry: &CanonicalTokenRegistry,
    gas: EvmGasBreakdown,
    nonce: AtomicAmount,
    swap_ctx: Option<&SmartAccountSwapContext>,
) -> Result<DecodedTransaction, EvmError> {
    if params.amount_in.is_zero() || params.max_spend.is_zero() || params.min_gain.is_zero() {
        return Err(EvmError::ZeroAmount);
    }
    if params.amount_in > params.max_spend {
        return Err(EvmError::ExcessiveApproval {
            requested: params.amount_in,
            expected_max: params.max_spend,
        });
    }
    // Never bypass deadline expiry check when now_unix is missing/0!
    let now_unix = swap_ctx.map(|c| c.now_unix).unwrap_or(0);
    if now_unix == 0 || params.deadline == 0 || params.deadline <= now_unix {
        return Err(EvmError::SwapDeadlineInvalid {
            deadline: params.deadline,
            now: now_unix,
        });
    }
    if params.router_calldata.len() < 4 {
        return Err(EvmError::InvalidSwapGuardBatch(
            "router calldata shorter than 4 bytes".into(),
        ));
    }
    let mut rsel = [0u8; 4];
    rsel.copy_from_slice(&params.router_calldata[..4]);
    check_forbidden_selector(rsel)?;

    validate_safe_router_target(
        params.router,
        op.sender,
        swap_guard,
        params.token_in,
        params.token_out,
    )?;

    let token_in = resolve_guard_token(registry, op.chain_id, params.token_in)?;
    let token_out = resolve_guard_token(registry, op.chain_id, params.token_out)?;

    let adapter_entry = registry
        .find_swap_adapter(op.chain_id, params.router)
        .ok_or(EvmError::UnapprovedSwapAdapter {
            chain_id: op.chain_id,
            router: params.router,
        })?;
    if params.token_in.is_zero() {
        if !params.allowance_target.is_zero() {
            return Err(EvmError::InvalidSwapGuardBatch(
                "native ETH executeGuardedSwap MUST set allowance_target == address(0)".into(),
            ));
        }
    } else if params.allowance_target != adapter_entry.allowance_target {
        return Err(EvmError::UnapprovedSwapAdapter {
            chain_id: op.chain_id,
            router: params.allowance_target,
        });
    }
    verify_pinned_swap_guard(swap_guard, adapter_entry, swap_ctx)?;

    Ok(DecodedTransaction {
        chain_id: op.chain_id,
        action: DecodedAction::Intent(SupportedIntent::ExactInputSwap {
            chain_id: op.chain_id,
            asset_in: token_in.asset_id.clone(),
            asset_out: token_out.asset_id.clone(),
            amount_in_atomic: params.max_spend,
            minimum_out_atomic: params.min_gain,
            recipient: op.sender,
            deadline: params.deadline,
            adapter: ApprovedSwapAdapter {
                adapter_id: adapter_entry.adapter_id.clone(),
                protocol: adapter_entry.protocol,
                router_address: adapter_entry.router_address,
                allowance_target: adapter_entry.allowance_target,
                swap_guard: Some(swap_guard),
            },
            max_total_fee_native_atomic: gas.total_max_fee_wei,
        }),
        gas,
        nonce,
        swap_guard_enforced: true,
        exact_approval_enforced: true,
    })
}

fn decode_guarded_swap_batch(
    op: &PackedUserOperation,
    calls: &[BatchCall],
    registry: &CanonicalTokenRegistry,
    gas: EvmGasBreakdown,
    nonce: AtomicAmount,
    swap_ctx: Option<&SmartAccountSwapContext>,
) -> Result<DecodedTransaction, EvmError> {
    if calls.len() < 3 {
        return Err(EvmError::InvalidSwapGuardBatch(
            "executeBatch must contain at least [open, router, close]".into(),
        ));
    }

    let first = &calls[0];
    if !first.value.is_zero() || first.data.len() < 4 || first.data[..4] != selectors::SWAP_GUARD_OPEN {
        return Err(EvmError::InvalidSwapGuardBatch(
            "first call in executeBatch MUST be SwapGuard.open with value == 0".into(),
        ));
    }
    let swap_guard = first.target;
    let open = decode_swap_guard_open(&first.data)?;
    if open.max_spend.is_zero() || open.min_gain.is_zero() {
        return Err(EvmError::ZeroAmount);
    }
    // Never bypass deadline expiry check when now_unix is missing/0!
    let now_unix = swap_ctx.map(|c| c.now_unix).unwrap_or(0);
    if now_unix == 0 || open.deadline == 0 || open.deadline <= now_unix {
        return Err(EvmError::SwapDeadlineInvalid {
            deadline: open.deadline,
            now: now_unix,
        });
    }

    let token_in = resolve_guard_token(registry, op.chain_id, open.token_in)?;
    let token_out = resolve_guard_token(registry, op.chain_id, open.token_out)?;

    // Last call MUST be SwapGuard.close(router, allowanceTarget)
    let Some(last) = calls.last() else {
        return Err(EvmError::InvalidSwapGuardBatch(
            "executeBatch cannot be empty".into(),
        ));
    };
    if last.target != swap_guard
        || !last.value.is_zero()
        || last.data.len() < 4
        || last.data[..4] != selectors::SWAP_GUARD_CLOSE
    {
        return Err(EvmError::InvalidSwapGuardBatch(
            "final call MUST be SwapGuard.close(router, allowanceTarget) on the same SwapGuard"
                .into(),
        ));
    }
    let (close_router, close_allowance_target) = decode_swap_guard_close(&last.data)?;

    let middle = &calls[1..calls.len() - 1];
    let (router_call, expected_allowance_target) = if open.token_in.is_zero() {
        if middle.len() != 1 {
            return Err(EvmError::InvalidSwapGuardBatch(
                "native ETH guarded swap must have exactly 1 router call".into(),
            ));
        }
        if !close_allowance_target.is_zero() {
            return Err(EvmError::InvalidSwapGuardBatch(
                "native ETH SwapGuard.close allowanceTarget must be address(0)".into(),
            ));
        }
        let rcall = &middle[0];
        if rcall.value != open.max_spend {
            return Err(EvmError::InvalidSwapGuardBatch(
                "native ETH router call value must equal SwapGuard maxSpend".into(),
            ));
        }
        (rcall, None)
    } else {
        let (approve_spender, approve_amount, rcall, cleanup_spender, cleanup_amount) =
            match middle.len() {
                3 => {
                    let (sp1, amt1) = decode_erc20_approve_call(&middle[0], open.token_in)?;
                    let (sp2, amt2) = decode_erc20_approve_call(&middle[2], open.token_in)?;
                    (sp1, amt1, &middle[1], sp2, amt2)
                }
                4 => {
                    let (sp0, amt0) = decode_erc20_approve_call(&middle[0], open.token_in)?;
                    if !amt0.is_zero() {
                        return Err(EvmError::InvalidSwapGuardBatch(
                            "4-step ERC-20 batch must start with approve(spender, 0) zero-reset"
                                .into(),
                        ));
                    }
                    let (sp1, amt1) = decode_erc20_approve_call(&middle[1], open.token_in)?;
                    if sp0 != sp1 {
                        return Err(EvmError::InvalidSwapGuardBatch(
                            "zero-reset spender mismatch".into(),
                        ));
                    }
                    let (sp2, amt2) = decode_erc20_approve_call(&middle[3], open.token_in)?;
                    (sp1, amt1, &middle[2], sp2, amt2)
                }
                _ => {
                    return Err(EvmError::InvalidSwapGuardBatch(format!(
                        "unexpected ERC-20 guarded swap batch length: {} total calls",
                        calls.len()
                    )));
                }
            };

        if approve_amount == AtomicAmount::MAX {
            return Err(EvmError::UnlimitedApprovalForbidden);
        }
        if approve_amount > open.max_spend {
            return Err(EvmError::ExcessiveApproval {
                requested: approve_amount,
                expected_max: open.max_spend,
            });
        }
        if !cleanup_amount.is_zero() {
            return Err(EvmError::InvalidSwapGuardBatch(
                "post-swap allowance cleanup MUST reset allowance to 0".into(),
            ));
        }
        if approve_spender != cleanup_spender || approve_spender != close_allowance_target {
            return Err(EvmError::InvalidSwapGuardBatch(
                "approve / cleanup / SwapGuard.close allowanceTarget mismatch".into(),
            ));
        }
        if !rcall.value.is_zero() {
            return Err(EvmError::NonZeroValueOnTokenCall);
        }
        (rcall, Some(approve_spender))
    };

    if router_call.target != close_router {
        return Err(EvmError::InvalidSwapGuardBatch(
            "router target does not match SwapGuard.close(router, ...)".into(),
        ));
    }

    validate_safe_router_target(
        router_call.target,
        op.sender,
        swap_guard,
        open.token_in,
        open.token_out,
    )?;

    if router_call.data.len() < 4 {
        return Err(EvmError::InvalidSwapGuardBatch(
            "router call data shorter than 4 bytes".into(),
        ));
    }
    let mut rsel = [0u8; 4];
    rsel.copy_from_slice(&router_call.data[..4]);
    check_forbidden_selector(rsel)?;

    let adapter_entry = registry
        .find_swap_adapter(op.chain_id, router_call.target)
        .ok_or(EvmError::UnapprovedSwapAdapter {
            chain_id: op.chain_id,
            router: router_call.target,
        })?;
    if let Some(sp) = expected_allowance_target {
        if sp != adapter_entry.allowance_target {
            return Err(EvmError::UnapprovedSwapAdapter {
                chain_id: op.chain_id,
                router: sp,
            });
        }
    }
    verify_pinned_swap_guard(swap_guard, adapter_entry, swap_ctx)?;

    Ok(DecodedTransaction {
        chain_id: op.chain_id,
        action: DecodedAction::Intent(SupportedIntent::ExactInputSwap {
            chain_id: op.chain_id,
            asset_in: token_in.asset_id.clone(),
            asset_out: token_out.asset_id.clone(),
            amount_in_atomic: open.max_spend,
            minimum_out_atomic: open.min_gain,
            recipient: op.sender,
            deadline: open.deadline,
            adapter: ApprovedSwapAdapter {
                adapter_id: adapter_entry.adapter_id.clone(),
                protocol: adapter_entry.protocol,
                router_address: adapter_entry.router_address,
                allowance_target: adapter_entry.allowance_target,
                swap_guard: Some(swap_guard),
            },
            max_total_fee_native_atomic: gas.total_max_fee_wei,
        }),
        gas,
        nonce,
        swap_guard_enforced: true,
        exact_approval_enforced: true,
    })
}

fn validate_pinned_init_code(
    sender: Address,
    init_code: &[u8],
    swap_ctx: Option<&SmartAccountSwapContext>,
) -> Result<(), EvmError> {
    if init_code.len() < 24 {
        return Err(EvmError::InvalidInitCode(
            "initCode shorter than factory(20) + selector(4)".into(),
        ));
    }
    let ctx = swap_ctx.ok_or_else(|| {
        EvmError::InvalidInitCode(
            "non-empty initCode rejected without pinned factory verification context".into(),
        )
    })?;
    let pinned_factory = ctx.pinned_factory.ok_or_else(|| {
        EvmError::InvalidInitCode(
            "non-empty initCode rejected: no pinned PostkeyAccountFactory configured".into(),
        )
    })?;
    let factory = Address::from_slice(&init_code[..20])?;
    if factory != pinned_factory {
        return Err(EvmError::InvalidInitCode(format!(
            "initCode factory {factory} does not match pinned factory {pinned_factory}"
        )));
    }
    let args = decode_factory_create_account(&init_code[20..])?;
    let derived_init_hash = SmartAccountDriver::compute_smart_account_init_code_hash(
        args.owner_qx,
        args.owner_qy,
        args.recovery_owner,
        args.recovery_delay,
    )?;
    if let Some(expected_hex) = ctx.expected_init_code_hash_hex.as_deref() {
        let expected = decode_fixed_hex32(expected_hex)?;
        if expected != derived_init_hash {
            return Err(EvmError::InvalidInitCode(
                "expected_init_code_hash_hex does not match canonical PostkeySmartAccount creationCode"
                    .into(),
            ));
        }
    }
    let create2_salt = SmartAccountDriver::compute_factory_create2_salt(
        args.owner_qx,
        args.owner_qy,
        args.recovery_owner,
        args.recovery_delay,
        args.salt,
    );
    let predicted =
        SmartAccountDriver::compute_create2_address(factory, create2_salt, derived_init_hash);
    if predicted != sender {
        return Err(EvmError::InvalidInitCode(format!(
            "initCode CREATE2 address {predicted} does not match op.sender {sender}"
        )));
    }
    Ok(())
}

fn resolve_guard_token(
    registry: &CanonicalTokenRegistry,
    chain_id: ChainId,
    addr: Address,
) -> Result<&postkey_types::TokenEntry, EvmError> {
    if addr.is_zero() {
        registry
            .find_native(chain_id)
            .ok_or(EvmError::UnknownChain(chain_id))
    } else {
        registry
            .find_erc20(chain_id, addr)
            .ok_or(EvmError::UnknownToken {
                chain_id,
                contract: addr,
            })
    }
}

fn verify_pinned_swap_guard(
    swap_guard: Address,
    adapter_entry: &postkey_types::ApprovedSwapAdapterEntry,
    swap_ctx: Option<&SmartAccountSwapContext>,
) -> Result<(), EvmError> {
    let pinned_guard = adapter_entry
        .swap_guard
        .or_else(|| swap_ctx.and_then(|c| c.expected_swap_guard))
        .filter(|g| !g.is_zero() && *g != ENTRY_POINT_V07);
    match pinned_guard {
        Some(expected_guard) if expected_guard == swap_guard => Ok(()),
        _ => Err(EvmError::InvalidSwapGuardBatch(format!(
            "SwapGuard {swap_guard} is not pinned for adapter {}",
            adapter_entry.adapter_id
        ))),
    }
}

fn decode_erc20_approve_call(
    call: &BatchCall,
    expected_token: Address,
) -> Result<(Address, AtomicAmount), EvmError> {
    if !call.value.is_zero() {
        return Err(EvmError::NonZeroValueOnTokenCall);
    }
    if call.target != expected_token {
        return Err(EvmError::InvalidSwapGuardBatch(format!(
            "expected ERC-20 approve on {expected_token}, got call to {}",
            call.target
        )));
    }
    decode_erc20_approve(&call.data)
}

fn validate_safe_router_target(
    router: Address,
    account: Address,
    swap_guard: Address,
    token_in: Address,
    token_out: Address,
) -> Result<(), EvmError> {
    if router.is_zero()
        || router == account
        || router == ENTRY_POINT_V07
        || router == swap_guard
        || (!token_in.is_zero() && router == token_in)
        || (!token_out.is_zero() && router == token_out)
    {
        return Err(EvmError::HostileRouterTarget(router));
    }
    Ok(())
}

fn decode_hex_bytes(s: &str) -> Result<Vec<u8>, EvmError> {
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    if stripped.is_empty() {
        return Ok(Vec::new());
    }
    hex::decode(stripped).map_err(|e| EvmError::AbiDecode(format!("invalid hex: {e}")))
}

fn decode_fixed_hex32(s: &str) -> Result<[u8; 32], EvmError> {
    let bytes = decode_hex_bytes(s)?;
    if bytes.len() != 32 {
        return Err(EvmError::AbiDecode(format!(
            "expected 32-byte hex word, got {} bytes",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create2_matches_contracts_golden_vector_byte_for_byte() {
        // Golden vector verbatim from contracts/abi/postkey-contracts.v1.json
        let factory = Address::parse_strict("0x1111111111111111111111111111111111111111").unwrap();
        let owner_qx: [u8; 32] =
            hex::decode("f5f575814f8c325815314c6bbb0ede7a02b1f565f5ac06cd777d56e91f15b85e")
                .unwrap()
                .try_into()
                .unwrap();
        let owner_qy: [u8; 32] =
            hex::decode("fe94d15003c6dc6eb197c4a6fb6ef8c00ded57c03610e58716dc3d3696e10edd")
                .unwrap()
                .try_into()
                .unwrap();
        let recovery_owner =
            Address::parse_strict("0x1ED6e200000000000000000000000000000057a9").unwrap();

        let salt = SmartAccountDriver::compute_factory_create2_salt(
            owner_qx,
            owner_qy,
            recovery_owner,
            0,
            U256::ZERO,
        );
        assert_eq!(
            format!("0x{}", hex::encode(salt)),
            "0x4d271253650435c767b3c8888365451b4fdcc1765bd12fb3a944a8ce2bb855db"
        );

        let init_code_hash = SmartAccountDriver::compute_smart_account_init_code_hash(
            owner_qx,
            owner_qy,
            recovery_owner,
            0,
        )
        .unwrap();
        assert_eq!(
            format!("0x{}", hex::encode(init_code_hash)),
            "0xa67c6b8c28b3eae94ce1379b55d5276176c0457b41e38c278bd069318cd1060c"
        );
        let predicted = SmartAccountDriver::compute_create2_address(factory, salt, init_code_hash);
        assert_eq!(
            predicted.to_checksum_hex(),
            "0x424e7f25D3A5c5eC64E979589AFb46eCc98763c1"
        );
    }
}

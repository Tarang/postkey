//! Stage 1 `EoaDriver`: EIP-1559 (type 0x02) RLP encoding/decoding, EIP-155 chain
//! binding, strict ERC-20 `transfer`/`approve` (including Ethereum Mainnet USDT
//! zero-reset profile), `SwapGuard.executeGuardedSwap` EOA swap decoding, and
//! closed default-deny transaction decoder.
//!
//! SECURITY INVARIANT: `GuaranteedOnChainConstraints` are derived EXCLUSIVELY from
//! decoded `tx.data` bytes — NEVER copied blindly from untrusted context for opaque
//! unverified swap router calldata!

use crate::abi::{
    check_forbidden_selector, decode_erc20_approve, decode_erc20_transfer,
    decode_swap_guard_execute_guarded_swap, encode_erc20_approve, encode_erc20_transfer,
    encode_swap_guard_execute_guarded_swap, selectors, GuardedSwapParams,
};
use crate::{keccak256, DecodedAction, DecodedTransaction, EvmError, EvmGasBreakdown};
use alloy_rlp::{Decodable, Encodable, Header};
use postkey_types::{
    Address, ApprovedSwapAdapter, AtomicAmount, CanonicalAssetId, CanonicalTokenRegistry, ChainId,
    SupportedIntent, TransferProfile, ENTRY_POINT_V07, U256,
};
use serde::{Deserialize, Serialize};

/// EIP-1559 transaction envelope type byte.
pub const TX_TYPE_EIP1559: u8 = 0x02;
/// EIP-7702 authorization list transaction type byte (STRICTLY FORBIDDEN).
pub const TX_TYPE_EIP7702: u8 = 0x04;

/// Unsigned EIP-1559 (type `0x02`) transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Eip1559UnsignedTx {
    pub chain_id: ChainId,
    pub nonce: u64,
    pub max_priority_fee_per_gas: AtomicAmount,
    pub max_fee_per_gas: AtomicAmount,
    pub gas_limit: u64,
    pub to: Address,
    pub value: AtomicAmount,
    pub data: Vec<u8>,
}

/// Signed EIP-1559 (type `0x02`) transaction ready for direct phone RPC broadcast.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Eip1559SignedTx {
    pub tx: Eip1559UnsignedTx,
    /// Recovery parity (`0` or `1`).
    pub y_parity: u8,
    pub r: [u8; 32],
    pub s: [u8; 32],
}

impl Eip1559UnsignedTx {
    pub fn validate_invariants(&self) -> Result<(), EvmError> {
        if self.chain_id.as_u64() == 0 {
            return Err(EvmError::UnknownChain(self.chain_id));
        }
        if self.gas_limit == 0 {
            return Err(EvmError::InvalidGasParams("gas_limit cannot be 0".into()));
        }
        if self.max_fee_per_gas.as_u256().is_zero() {
            return Err(EvmError::InvalidGasParams(
                "max_fee_per_gas cannot be 0".into(),
            ));
        }
        if self.max_priority_fee_per_gas > self.max_fee_per_gas {
            return Err(EvmError::InvalidGasParams(
                "max_priority_fee_per_gas exceeds max_fee_per_gas".into(),
            ));
        }
        Ok(())
    }

    pub fn encode_unsigned_eip1559(&self) -> Result<Vec<u8>, EvmError> {
        self.validate_invariants()?;
        let mut payload = Vec::new();
        self.chain_id.as_u64().encode(&mut payload);
        self.nonce.encode(&mut payload);
        encode_u256_rlp(self.max_priority_fee_per_gas.as_u256(), &mut payload);
        encode_u256_rlp(self.max_fee_per_gas.as_u256(), &mut payload);
        self.gas_limit.encode(&mut payload);
        self.to.as_bytes().as_slice().encode(&mut payload);
        encode_u256_rlp(self.value.as_u256(), &mut payload);
        self.data.as_slice().encode(&mut payload);
        Header {
            list: true,
            payload_length: 0,
        }
        .encode(&mut payload);

        let mut out = Vec::with_capacity(1 + 4 + payload.len());
        out.push(TX_TYPE_EIP1559);
        Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&payload);
        Ok(out)
    }

    pub fn signing_hash(&self) -> Result<[u8; 32], EvmError> {
        let encoded = self.encode_unsigned_eip1559()?;
        Ok(keccak256(&encoded))
    }

    pub fn decode_unsigned_eip1559(bytes: &[u8]) -> Result<Self, EvmError> {
        if bytes.is_empty() {
            return Err(EvmError::RlpDecode("empty transaction bytes".into()));
        }
        match bytes[0] {
            TX_TYPE_EIP7702 => return Err(EvmError::Eip7702Forbidden),
            TX_TYPE_EIP1559 => {}
            other => return Err(EvmError::UnsupportedTxType(other)),
        }

        let mut slice = &bytes[1..];
        let header = Header::decode(&mut slice)
            .map_err(|e| EvmError::RlpDecode(format!("invalid RLP list header: {e}")))?;
        if !header.list {
            return Err(EvmError::RlpDecode(
                "EIP-1559 payload must be an RLP list".into(),
            ));
        }
        if slice.len() != header.payload_length {
            return Err(EvmError::RlpDecode(format!(
                "RLP length mismatch or trailing bytes: slice={}, payload={}",
                slice.len(),
                header.payload_length
            )));
        }

        let chain_id = u64::decode(&mut slice)
            .map_err(|e| EvmError::RlpDecode(format!("chain_id decode: {e}")))?;
        let nonce = u64::decode(&mut slice)
            .map_err(|e| EvmError::RlpDecode(format!("nonce decode: {e}")))?;
        let max_priority_fee_per_gas = decode_u256_rlp(&mut slice)?;
        let max_fee_per_gas = decode_u256_rlp(&mut slice)?;
        let gas_limit = u64::decode(&mut slice)
            .map_err(|e| EvmError::RlpDecode(format!("gas_limit decode: {e}")))?;

        let to_bytes: Vec<u8> = decode_bytes_rlp(&mut slice)?;
        if to_bytes.is_empty() {
            return Err(EvmError::ContractCreationForbidden);
        }
        let to = Address::from_slice(&to_bytes)
            .map_err(|e| EvmError::RlpDecode(format!("invalid `to` address: {e}")))?;

        let value = decode_u256_rlp(&mut slice)?;
        let data = decode_bytes_rlp(&mut slice)?;

        let al_header = Header::decode(&mut slice)
            .map_err(|e| EvmError::RlpDecode(format!("access_list decode: {e}")))?;
        if !al_header.list {
            return Err(EvmError::RlpDecode("access_list must be a list".into()));
        }
        if al_header.payload_length != 0 {
            return Err(EvmError::AccessListForbidden);
        }
        if !slice.is_empty() {
            return Err(EvmError::RlpDecode(
                "unexpected trailing items inside EIP-1559 RLP list".into(),
            ));
        }

        let tx = Self {
            chain_id: ChainId(chain_id),
            nonce,
            max_priority_fee_per_gas: AtomicAmount::from_u256(max_priority_fee_per_gas),
            max_fee_per_gas: AtomicAmount::from_u256(max_fee_per_gas),
            gas_limit,
            to,
            value: AtomicAmount::from_u256(value),
            data,
        };
        tx.validate_invariants()?;
        Ok(tx)
    }

    pub fn gas_breakdown(
        &self,
        estimated_l1_data_fee_wei: AtomicAmount,
    ) -> Result<EvmGasBreakdown, EvmError> {
        let l2_max = self
            .max_fee_per_gas
            .as_u256()
            .checked_mul(U256::from(self.gas_limit))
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
}

impl Eip1559SignedTx {
    pub fn encode_signed_eip1559(&self) -> Result<Vec<u8>, EvmError> {
        self.tx.validate_invariants()?;
        if self.y_parity > 1 {
            return Err(EvmError::RlpDecode(format!(
                "invalid y_parity {}",
                self.y_parity
            )));
        }
        let mut payload = Vec::new();
        self.tx.chain_id.as_u64().encode(&mut payload);
        self.tx.nonce.encode(&mut payload);
        encode_u256_rlp(self.tx.max_priority_fee_per_gas.as_u256(), &mut payload);
        encode_u256_rlp(self.tx.max_fee_per_gas.as_u256(), &mut payload);
        self.tx.gas_limit.encode(&mut payload);
        self.tx.to.as_bytes().as_slice().encode(&mut payload);
        encode_u256_rlp(self.tx.value.as_u256(), &mut payload);
        self.tx.data.as_slice().encode(&mut payload);
        Header {
            list: true,
            payload_length: 0,
        }
        .encode(&mut payload);
        self.y_parity.encode(&mut payload);
        encode_u256_rlp(U256::from_be_bytes(self.r), &mut payload);
        encode_u256_rlp(U256::from_be_bytes(self.s), &mut payload);

        let mut out = Vec::with_capacity(1 + 4 + payload.len());
        out.push(TX_TYPE_EIP1559);
        Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&payload);
        Ok(out)
    }

    pub fn tx_hash(&self) -> Result<[u8; 32], EvmError> {
        let raw = self.encode_signed_eip1559()?;
        Ok(keccak256(&raw))
    }
}

/// Phone-local context supplied when decoding an EOA exact-amount `approve` or
/// `SwapGuard.executeGuardedSwap` transaction.
///
/// NOTE: For swaps, `asset_in`, `asset_out`, `amount_in`, `minimum_out`, `deadline`,
/// and `router` are ALWAYS decoded strictly from `tx.data` (`SwapGuard.executeGuardedSwap`),
/// NEVER copied blindly from this struct!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EoaSwapContext {
    pub pocket_address: Address,
    pub asset_in: CanonicalAssetId,
    pub amount_in_atomic: AtomicAmount,
    pub now_unix: u64,
    pub expected_swap_guard: Option<Address>,
}

/// Stage 1 Standard Pocket (`secp256k1` EOA) builder and default-deny decoder.
pub struct EoaDriver;

impl EoaDriver {
    pub fn build_native_transfer(
        chain_id: ChainId,
        nonce: u64,
        recipient: Address,
        amount: AtomicAmount,
        max_priority_fee_per_gas: AtomicAmount,
        max_fee_per_gas: AtomicAmount,
        gas_limit: u64,
    ) -> Result<Eip1559UnsignedTx, EvmError> {
        if amount.is_zero() {
            return Err(EvmError::ZeroAmount);
        }
        let tx = Eip1559UnsignedTx {
            chain_id,
            nonce,
            max_priority_fee_per_gas,
            max_fee_per_gas,
            gas_limit,
            to: recipient,
            value: amount,
            data: Vec::new(),
        };
        tx.validate_invariants()?;
        Ok(tx)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_erc20_transfer(
        registry: &CanonicalTokenRegistry,
        chain_id: ChainId,
        asset_id: &CanonicalAssetId,
        nonce: u64,
        recipient: Address,
        amount: AtomicAmount,
        max_priority_fee_per_gas: AtomicAmount,
        max_fee_per_gas: AtomicAmount,
        gas_limit: u64,
    ) -> Result<Eip1559UnsignedTx, EvmError> {
        if amount.is_zero() {
            return Err(EvmError::ZeroAmount);
        }
        let token = registry
            .find_token_by_asset_id(asset_id)
            .ok_or(EvmError::UnknownTarget(Address::ZERO))?;
        if token.chain_id != chain_id {
            return Err(EvmError::UnknownChain(chain_id));
        }
        let contract = token.contract.ok_or(EvmError::UnknownToken {
            chain_id,
            contract: Address::ZERO,
        })?;
        let tx = Eip1559UnsignedTx {
            chain_id,
            nonce,
            max_priority_fee_per_gas,
            max_fee_per_gas,
            gas_limit,
            to: contract,
            value: AtomicAmount::ZERO,
            data: encode_erc20_transfer(recipient, amount),
        };
        tx.validate_invariants()?;
        Ok(tx)
    }

    /// Build an unsigned EIP-1559 transaction calling `SwapGuard.executeGuardedSwap(GuardedSwapParams)` (`0x8eab9146`).
    /// This enforces `deadline`, `tokenIn`, `tokenOut`, `maxSpend`, `minGain`, `router`,
    /// `allowanceTarget`, and return to `msg.sender` (the EOA) BOTH on-chain AND locally in `tx.data`!
    #[allow(clippy::too_many_arguments)]
    pub fn build_guarded_swap_tx(
        registry: &CanonicalTokenRegistry,
        chain_id: ChainId,
        pocket_address: Address,
        swap_guard: Address,
        asset_in: &CanonicalAssetId,
        asset_out: &CanonicalAssetId,
        amount_in: AtomicAmount,
        minimum_out: AtomicAmount,
        deadline: u64,
        router: Address,
        allowance_target: Address,
        router_calldata: Vec<u8>,
        nonce: u64,
        max_priority_fee_per_gas: AtomicAmount,
        max_fee_per_gas: AtomicAmount,
        gas_limit: u64,
    ) -> Result<Eip1559UnsignedTx, EvmError> {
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
        if router.is_zero()
            || router == pocket_address
            || router == ENTRY_POINT_V07
            || router == swap_guard
            || (!token_in_addr.is_zero() && router == token_in_addr)
            || (!token_out_addr.is_zero() && router == token_out_addr)
        {
            return Err(EvmError::HostileRouterTarget(router));
        }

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
        let tx = Eip1559UnsignedTx {
            chain_id,
            nonce,
            max_priority_fee_per_gas,
            max_fee_per_gas,
            gas_limit,
            to: swap_guard,
            value: if token_in_addr.is_zero() {
                amount_in
            } else {
                AtomicAmount::ZERO
            },
            data: encode_swap_guard_execute_guarded_swap(&params),
        };
        tx.validate_invariants()?;
        Ok(tx)
    }

    /// Build exact-amount ERC-20 `approve` transaction(s) for an EOA swap.
    /// Spender MUST be a pinned adapter `allowance_target` or pinned `swap_guard`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_exact_erc20_approve_sequence(
        registry: &CanonicalTokenRegistry,
        chain_id: ChainId,
        asset_id: &CanonicalAssetId,
        spender: Address,
        amount: AtomicAmount,
        exact_amount_in: AtomicAmount,
        current_allowance: AtomicAmount,
        starting_nonce: u64,
        max_priority_fee_per_gas: AtomicAmount,
        max_fee_per_gas: AtomicAmount,
        gas_limit: u64,
    ) -> Result<Vec<Eip1559UnsignedTx>, EvmError> {
        if amount == AtomicAmount::MAX {
            return Err(EvmError::UnlimitedApprovalForbidden);
        }
        if amount > exact_amount_in {
            return Err(EvmError::ExcessiveApproval {
                requested: amount,
                expected_max: exact_amount_in,
            });
        }
        if !is_approved_eoa_spender(registry, chain_id, spender, None) {
            return Err(EvmError::UnapprovedSwapAdapter {
                chain_id,
                router: spender,
            });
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

        let mut txs = Vec::new();
        let mut next_nonce = starting_nonce;

        if token.transfer_profile == TransferProfile::UsdtLegacy && !current_allowance.is_zero() {
            let zero_tx = Eip1559UnsignedTx {
                chain_id,
                nonce: next_nonce,
                max_priority_fee_per_gas,
                max_fee_per_gas,
                gas_limit,
                to: contract,
                value: AtomicAmount::ZERO,
                data: encode_erc20_approve(spender, AtomicAmount::ZERO),
            };
            zero_tx.validate_invariants()?;
            txs.push(zero_tx);
            next_nonce = next_nonce.checked_add(1).ok_or(EvmError::Overflow)?;
        }

        let approve_tx = Eip1559UnsignedTx {
            chain_id,
            nonce: next_nonce,
            max_priority_fee_per_gas,
            max_fee_per_gas,
            gas_limit,
            to: contract,
            value: AtomicAmount::ZERO,
            data: encode_erc20_approve(spender, amount),
        };
        approve_tx.validate_invariants()?;
        txs.push(approve_tx);
        Ok(txs)
    }

    /// Strict default-deny decoder for unsigned EIP-1559 transaction bytes.
    ///
    /// Decodes ONLY (strictly from the raw transaction bytes, NEVER trusting opaque calldata):
    /// 1. Native ETH transfer (`data.is_empty()`, `value > 0`).
    /// 2. Pinned ERC-20 `transfer(address,uint256)` (`value == 0`, contract in signed registry).
    /// 3. Pinned ERC-20 exact-amount `approve(spender, amount)` (`value == 0`, `spender` is a
    ///    pinned adapter allowance target or pinned `SwapGuard`, `amount <= expected_amount_in` and `!= U256::MAX`).
    /// 4. Pinned `SwapGuard.executeGuardedSwap(GuardedSwapParams)` (`0x8eab9146`) where ALL
    ///    swap bounds (`tokenIn`, `tokenOut`, `amountIn <= maxSpend`, `minGain`, `deadline > now`,
    ///    pinned `router` & `allowanceTarget`) are decoded strictly from `tx.data`!
    ///
    /// Any opaque unverified router calldata or unknown contract/selector is HARD-REJECTED!
    pub fn decode_strict(
        unsigned_tx_rlp: &[u8],
        registry: &CanonicalTokenRegistry,
        estimated_l1_data_fee_wei: AtomicAmount,
        swap_ctx: Option<&EoaSwapContext>,
    ) -> Result<DecodedTransaction, EvmError> {
        let tx = Eip1559UnsignedTx::decode_unsigned_eip1559(unsigned_tx_rlp)?;
        if registry.find_chain(tx.chain_id).is_none() {
            return Err(EvmError::UnknownChain(tx.chain_id));
        }
        let gas = tx.gas_breakdown(estimated_l1_data_fee_wei)?;
        let nonce_atomic = AtomicAmount::from_u64(tx.nonce);

        // Case 1: Native ETH transfer
        if tx.data.is_empty() {
            if tx.value.is_zero() {
                return Err(EvmError::ZeroAmount);
            }
            return Ok(DecodedTransaction {
                chain_id: tx.chain_id,
                action: DecodedAction::Intent(SupportedIntent::NativeTransfer {
                    chain_id: tx.chain_id,
                    recipient: tx.to,
                    amount_atomic: tx.value,
                    max_total_fee_native_atomic: gas.total_max_fee_wei,
                }),
                gas,
                nonce: nonce_atomic,
                swap_guard_enforced: false,
                exact_approval_enforced: true,
            });
        }

        if tx.data.len() < 4 {
            return Err(EvmError::AbiDecode(
                "calldata shorter than 4-byte selector".into(),
            ));
        }
        let mut sel = [0u8; 4];
        sel.copy_from_slice(&tx.data[..4]);

        check_forbidden_selector(sel)?;

        // Case 2 & 3: Pinned ERC-20 contract calls (`transfer` or exact-amount `approve`)
        if let Some(token) = registry.find_erc20(tx.chain_id, tx.to) {
            if !tx.value.is_zero() {
                return Err(EvmError::NonZeroValueOnTokenCall);
            }
            return match sel {
                selectors::ERC20_TRANSFER => {
                    let (recipient, amount) = decode_erc20_transfer(&tx.data)?;
                    if amount.is_zero() {
                        return Err(EvmError::ZeroAmount);
                    }
                    Ok(DecodedTransaction {
                        chain_id: tx.chain_id,
                        action: DecodedAction::Intent(SupportedIntent::Erc20Transfer {
                            chain_id: tx.chain_id,
                            asset_id: token.asset_id.clone(),
                            recipient,
                            amount_atomic: amount,
                            max_total_fee_native_atomic: gas.total_max_fee_wei,
                        }),
                        gas,
                        nonce: nonce_atomic,
                        swap_guard_enforced: false,
                        exact_approval_enforced: true,
                    })
                }
                selectors::ERC20_APPROVE => {
                    let (spender, amount) = decode_erc20_approve(&tx.data)?;
                    if amount == AtomicAmount::MAX {
                        return Err(EvmError::UnlimitedApprovalForbidden);
                    }
                    let expected_guard = swap_ctx.and_then(|c| c.expected_swap_guard);
                    if !is_approved_eoa_spender(registry, tx.chain_id, spender, expected_guard) {
                        return Err(EvmError::UnapprovedSwapAdapter {
                            chain_id: tx.chain_id,
                            router: spender,
                        });
                    }
                    if !amount.is_zero() {
                        let ctx = swap_ctx.ok_or(EvmError::ExcessiveApproval {
                            requested: amount,
                            expected_max: AtomicAmount::ZERO,
                        })?;
                        if ctx.asset_in != token.asset_id {
                            return Err(EvmError::UnknownToken {
                                chain_id: tx.chain_id,
                                contract: tx.to,
                            });
                        }
                        if amount > ctx.amount_in_atomic {
                            return Err(EvmError::ExcessiveApproval {
                                requested: amount,
                                expected_max: ctx.amount_in_atomic,
                            });
                        }
                    }
                    Ok(DecodedTransaction {
                        chain_id: tx.chain_id,
                        action: DecodedAction::ExactErc20Approve {
                            chain_id: tx.chain_id,
                            asset_id: token.asset_id.clone(),
                            spender,
                            amount_atomic: amount,
                            is_zero_reset: amount.is_zero(),
                            max_total_fee_native_atomic: gas.total_max_fee_wei,
                        },
                        gas,
                        nonce: nonce_atomic,
                        swap_guard_enforced: false,
                        exact_approval_enforced: true,
                    })
                }
                _ => Err(EvmError::UnknownSelector(hex::encode(sel))),
            };
        }

        // Case 4: Pinned `SwapGuard.executeGuardedSwap(GuardedSwapParams)` (`0x8eab9146`)
        // Strictly decodes ALL bounds directly from `tx.data` — opaque unverified router calldata is REJECTED!
        if sel == selectors::SWAP_GUARD_EXECUTE_GUARDED_SWAP {
            let ctx = swap_ctx.ok_or(EvmError::UnknownTarget(tx.to))?;
            if ctx.now_unix == 0 {
                return Err(EvmError::SwapDeadlineInvalid {
                    deadline: 0,
                    now: 0,
                });
            }
            let params = decode_swap_guard_execute_guarded_swap(&tx.data)?;
            if params.amount_in.is_zero() || params.max_spend.is_zero() || params.min_gain.is_zero()
            {
                return Err(EvmError::ZeroAmount);
            }
            if params.amount_in > params.max_spend {
                return Err(EvmError::ExcessiveApproval {
                    requested: params.amount_in,
                    expected_max: params.max_spend,
                });
            }
            if params.deadline == 0 || params.deadline <= ctx.now_unix {
                return Err(EvmError::SwapDeadlineInvalid {
                    deadline: params.deadline,
                    now: ctx.now_unix,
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

            let token_in = if params.token_in.is_zero() {
                registry
                    .find_native(tx.chain_id)
                    .ok_or(EvmError::UnknownChain(tx.chain_id))?
            } else {
                registry
                    .find_erc20(tx.chain_id, params.token_in)
                    .ok_or(EvmError::UnknownToken {
                        chain_id: tx.chain_id,
                        contract: params.token_in,
                    })?
            };
            let token_out = if params.token_out.is_zero() {
                registry
                    .find_native(tx.chain_id)
                    .ok_or(EvmError::UnknownChain(tx.chain_id))?
            } else {
                registry
                    .find_erc20(tx.chain_id, params.token_out)
                    .ok_or(EvmError::UnknownToken {
                        chain_id: tx.chain_id,
                        contract: params.token_out,
                    })?
            };

            // Verify router is pinned and safe
            if params.router.is_zero()
                || params.router == ctx.pocket_address
                || params.router == ENTRY_POINT_V07
                || params.router == tx.to
                || (!params.token_in.is_zero() && params.router == params.token_in)
                || (!params.token_out.is_zero() && params.router == params.token_out)
            {
                return Err(EvmError::HostileRouterTarget(params.router));
            }
            let adapter_entry = registry
                .find_swap_adapter(tx.chain_id, params.router)
                .ok_or(EvmError::UnapprovedSwapAdapter {
                    chain_id: tx.chain_id,
                    router: params.router,
                })?;

            // Verify `tx.to` is the pinned SwapGuard for this adapter (registry takes precedence; never 0x0 or EntryPoint)
            let pinned_guard = adapter_entry
                .swap_guard
                .or(ctx.expected_swap_guard)
                .filter(|g| !g.is_zero() && *g != ENTRY_POINT_V07);
            if pinned_guard != Some(tx.to) {
                return Err(EvmError::InvalidSwapGuardBatch(format!(
                    "target {} is not the pinned SwapGuard for adapter {}",
                    tx.to, adapter_entry.adapter_id
                )));
            }

            if params.token_in.is_zero() {
                if !params.allowance_target.is_zero() {
                    return Err(EvmError::InvalidSwapGuardBatch(
                        "native ETH SwapGuard swap MUST set allowance_target == address(0)".into(),
                    ));
                }
                if tx.value != params.amount_in {
                    return Err(EvmError::ExcessiveApproval {
                        requested: tx.value,
                        expected_max: params.amount_in,
                    });
                }
            } else {
                if !tx.value.is_zero() {
                    return Err(EvmError::NonZeroValueOnTokenCall);
                }
                if params.allowance_target != adapter_entry.allowance_target {
                    return Err(EvmError::UnapprovedSwapAdapter {
                        chain_id: tx.chain_id,
                        router: params.allowance_target,
                    });
                }
            }

            return Ok(DecodedTransaction {
                chain_id: tx.chain_id,
                action: DecodedAction::Intent(SupportedIntent::ExactInputSwap {
                    chain_id: tx.chain_id,
                    asset_in: token_in.asset_id.clone(),
                    asset_out: token_out.asset_id.clone(),
                    amount_in_atomic: params.max_spend,
                    minimum_out_atomic: params.min_gain,
                    // SwapGuard returns swapped proceeds strictly to `msg.sender` (the pocket EOA)
                    recipient: ctx.pocket_address,
                    deadline: params.deadline,
                    adapter: ApprovedSwapAdapter {
                        adapter_id: adapter_entry.adapter_id.clone(),
                        protocol: adapter_entry.protocol,
                        router_address: adapter_entry.router_address,
                        allowance_target: adapter_entry.allowance_target,
                        swap_guard: Some(tx.to),
                    },
                    max_total_fee_native_atomic: gas.total_max_fee_wei,
                }),
                gas,
                nonce: nonce_atomic,
                swap_guard_enforced: true,
                exact_approval_enforced: true,
            });
        }

        // Default-deny: opaque router calldata and unknown contract targets are strictly refused!
        Err(EvmError::UnknownTarget(tx.to))
    }
}

fn is_approved_eoa_spender(
    registry: &CanonicalTokenRegistry,
    chain_id: ChainId,
    spender: Address,
    expected_swap_guard: Option<Address>,
) -> bool {
    if spender.is_zero() || spender == ENTRY_POINT_V07 {
        return false;
    }
    registry.approved_swap_adapters.iter().any(|a| {
        if a.chain_id != chain_id {
            return false;
        }
        let pinned_guard = a
            .swap_guard
            .or(expected_swap_guard)
            .filter(|g| !g.is_zero() && *g != ENTRY_POINT_V07);
        a.allowance_target == spender || pinned_guard == Some(spender)
    })
}

fn encode_u256_rlp(val: U256, out: &mut Vec<u8>) {
    if val.is_zero() {
        out.push(0x80);
    } else {
        let be = val.to_be_bytes::<32>();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(32);
        be[first_nz..].encode(out);
    }
}

fn decode_bytes_rlp(buf: &mut &[u8]) -> Result<Vec<u8>, EvmError> {
    let header = Header::decode(buf)
        .map_err(|e| EvmError::RlpDecode(format!("RLP string header: {e}")))?;
    if header.list {
        return Err(EvmError::RlpDecode("expected RLP bytes, found list".into()));
    }
    if buf.len() < header.payload_length {
        return Err(EvmError::RlpDecode("truncated RLP byte string".into()));
    }
    let data = buf[..header.payload_length].to_vec();
    *buf = &buf[header.payload_length..];
    Ok(data)
}

fn decode_u256_rlp(buf: &mut &[u8]) -> Result<U256, EvmError> {
    let raw = decode_bytes_rlp(buf)?;
    if raw.len() > 32 {
        return Err(EvmError::RlpDecode("RLP integer exceeds 32 bytes".into()));
    }
    if raw.first() == Some(&0) {
        return Err(EvmError::RlpDecode(
            "non-canonical leading zero in RLP integer".into(),
        ));
    }
    let mut padded = [0u8; 32];
    padded[32 - raw.len()..].copy_from_slice(&raw);
    Ok(U256::from_be_bytes(padded))
}

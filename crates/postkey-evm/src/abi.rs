//! Strict Solidity ABI encoder/decoder and closed selector allowlist/denylist,
//! byte-for-byte aligned with `contracts/abi/postkey-contracts.v1.json`.

use crate::EvmError;
use postkey_types::{Address, AtomicAmount, U256};

/// Canonical 4-byte Solidity function selectors (`contracts/abi/postkey-contracts.v1.json`).
pub mod selectors {
    /// `transfer(address,uint256)`
    pub const ERC20_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
    /// `approve(address,uint256)`
    pub const ERC20_APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];

    /// `PostkeySmartAccount.execute(address,uint256,bytes)`
    pub const ACCOUNT_EXECUTE: [u8; 4] = [0xb6, 0x1d, 0x27, 0xf6];
    /// `PostkeySmartAccount.executeBatch((address,uint256,bytes)[])`
    pub const ACCOUNT_EXECUTE_BATCH: [u8; 4] = [0x34, 0xfc, 0xd5, 0xbe];
    /// `PostkeySmartAccount.executeGuardedSwap(address,(uint64,address,address,uint256,uint256,uint256,address,address,bytes))`
    pub const ACCOUNT_EXECUTE_GUARDED_SWAP: [u8; 4] = [0xd9, 0xef, 0x60, 0x6a];

    /// `SwapGuard.open(uint64,address,address,uint256,uint256)`
    pub const SWAP_GUARD_OPEN: [u8; 4] = [0x6e, 0x7f, 0xf3, 0x34];
    /// `SwapGuard.close(address,address)` (`(address router, address allowanceTarget)`)
    pub const SWAP_GUARD_CLOSE: [u8; 4] = [0x71, 0x9d, 0xcf, 0x4a];
    /// `SwapGuard.executeGuardedSwap((uint64,address,address,uint256,uint256,uint256,address,address,bytes))`
    pub const SWAP_GUARD_EXECUTE_GUARDED_SWAP: [u8; 4] = [0x8e, 0xab, 0x91, 0x46];

    // --- Explicitly recognized dangerous / recovery-only selectors (hard-rejected in agent proposals!) ---
    /// `setApprovalForAll(address,bool)`
    pub const SET_APPROVAL_FOR_ALL: [u8; 4] = [0xa2, 0x2c, 0xb4, 0x65];
    /// `transferFrom(address,address,uint256)`
    pub const ERC20_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
    /// `permit(address,address,uint256,uint256,uint8,bytes32,bytes32)`
    pub const ERC20_PERMIT: [u8; 4] = [0xd5, 0x05, 0xac, 0xcf];
    /// `increaseAllowance(address,uint256)`
    pub const INCREASE_ALLOWANCE: [u8; 4] = [0x39, 0x50, 0x93, 0x51];
    /// `upgradeTo(address)`
    pub const UPGRADE_TO: [u8; 4] = [0x36, 0x59, 0xcf, 0xe6];
    /// `upgradeToAndCall(address,bytes)`
    pub const UPGRADE_TO_AND_CALL: [u8; 4] = [0x4f, 0x1e, 0xf2, 0x86];
    /// `installModule(uint256,address,bytes)` (ERC-7579)
    pub const INSTALL_MODULE: [u8; 4] = [0x95, 0x17, 0xe2, 0x9f];
    /// `uninstallModule(uint256,address,bytes)` (ERC-7579)
    pub const UNINSTALL_MODULE: [u8; 4] = [0xa7, 0x17, 0x63, 0xa8];
    /// `execute(bytes32,bytes)` (ERC-7579 arbitrary execution mode — delegatecall risk!)
    pub const ERC7579_EXECUTE: [u8; 4] = [0xe9, 0xae, 0x5c, 0x53];
    /// `execTransactionFromModule(address,uint256,bytes,uint8)` (Safe module delegatecall)
    pub const EXEC_TX_FROM_MODULE: [u8; 4] = [0x46, 0x87, 0x21, 0xa7];
    /// `addOwnerAddress(address)` (Coinbase Smart Wallet owner mutation)
    pub const ADD_OWNER_ADDRESS: [u8; 4] = [0x0b, 0x05, 0x02, 0xf8];
    /// `addOwnerPublicKey(bytes32,bytes32)`
    pub const ADD_OWNER_PUBKEY: [u8; 4] = [0x2f, 0x18, 0xa5, 0x4a];
    /// `removeOwnerAtIndex(uint256,bytes)`
    pub const REMOVE_OWNER_AT_INDEX: [u8; 4] = [0x00, 0x41, 0x33, 0xe3];
    /// `PostkeySmartAccount` recovery / owner-mutation selectors (Ledger Stax direct L2 only!)
    pub const FREEZE: [u8; 4] = [0x62, 0xa5, 0xaf, 0x3b];
    pub const UNFREEZE: [u8; 4] = [0x6a, 0x28, 0xf0, 0x00];
    pub const ROTATE_OWNER: [u8; 4] = [0xd0, 0xf3, 0xa8, 0x43];
    pub const INITIATE_OWNER_ROTATION: [u8; 4] = [0xd3, 0x6a, 0x0a, 0xb3];
    pub const FINALIZE_OWNER_ROTATION: [u8; 4] = [0xb6, 0x06, 0x3a, 0x93];
    pub const CANCEL_OWNER_ROTATION: [u8; 4] = [0xd6, 0xee, 0x1e, 0x19];
    pub const PROPOSE_RECOVERY_OWNER: [u8; 4] = [0x17, 0xb0, 0xdd, 0x12];
    pub const CANCEL_RECOVERY_OWNER_PROPOSAL: [u8; 4] = [0x95, 0xba, 0x76, 0x39];
    pub const ACCEPT_RECOVERY_OWNER: [u8; 4] = [0x12, 0xec, 0xc7, 0xdf];
    pub const RECOVER_NATIVE: [u8; 4] = [0xf2, 0xcd, 0xa8, 0x2e];
    pub const RECOVER_ERC20: [u8; 4] = [0xc1, 0x78, 0x2f, 0x48];
    pub const RECOVER_ENTRY_POINT_DEPOSIT: [u8; 4] = [0x50, 0x1e, 0x60, 0x50];

    /// `PostkeyAccountFactory.createAccount(bytes32,bytes32,address,uint64,uint256)`
    pub const FACTORY_CREATE_ACCOUNT: [u8; 4] = [0xc2, 0xc7, 0x9d, 0xe2];
}

/// Check if a 4-byte selector matches an explicitly known dangerous or recovery-only operation.
pub fn check_forbidden_selector(sel: [u8; 4]) -> Result<(), EvmError> {
    let label = match sel {
        selectors::SET_APPROVAL_FOR_ALL => Some("setApprovalForAll"),
        selectors::ERC20_TRANSFER_FROM => Some("transferFrom"),
        selectors::ERC20_PERMIT => Some("permit"),
        selectors::INCREASE_ALLOWANCE => Some("increaseAllowance"),
        selectors::UPGRADE_TO => Some("upgradeTo"),
        selectors::UPGRADE_TO_AND_CALL => Some("upgradeToAndCall"),
        selectors::INSTALL_MODULE => Some("installModule"),
        selectors::UNINSTALL_MODULE => Some("uninstallModule"),
        selectors::ERC7579_EXECUTE => Some("ERC-7579 execute(bytes32,bytes) / delegatecall mode"),
        selectors::EXEC_TX_FROM_MODULE => Some("execTransactionFromModule"),
        selectors::ADD_OWNER_ADDRESS => Some("addOwnerAddress"),
        selectors::ADD_OWNER_PUBKEY => Some("addOwnerPublicKey"),
        selectors::REMOVE_OWNER_AT_INDEX => Some("removeOwnerAtIndex"),
        selectors::FREEZE => Some("freeze"),
        selectors::UNFREEZE => Some("unfreeze"),
        selectors::ROTATE_OWNER => Some("rotateOwner"),
        selectors::INITIATE_OWNER_ROTATION => Some("initiateOwnerRotation"),
        selectors::FINALIZE_OWNER_ROTATION => Some("finalizeOwnerRotation"),
        selectors::CANCEL_OWNER_ROTATION => Some("cancelOwnerRotation"),
        selectors::PROPOSE_RECOVERY_OWNER => Some("proposeRecoveryOwner"),
        selectors::CANCEL_RECOVERY_OWNER_PROPOSAL => Some("cancelRecoveryOwnerProposal"),
        selectors::ACCEPT_RECOVERY_OWNER => Some("acceptRecoveryOwner"),
        selectors::RECOVER_NATIVE => Some("recoverNative"),
        selectors::RECOVER_ERC20 => Some("recoverErc20"),
        selectors::RECOVER_ENTRY_POINT_DEPOSIT => Some("recoverEntryPointDeposit"),
        _ => None,
    };
    if let Some(name) = label {
        return Err(EvmError::ForbiddenSelector(hex::encode(sel), name));
    }
    Ok(())
}

/// Single call element inside `PostkeySmartAccount.executeBatch((address,uint256,bytes)[])`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchCall {
    pub target: Address,
    pub value: AtomicAmount,
    pub data: Vec<u8>,
}

/// Struct matching `SwapGuard.GuardedSwapParams` in `contracts/src/SwapGuard.sol`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedSwapParams {
    pub deadline: u64,
    pub token_in: Address,
    pub token_out: Address,
    pub amount_in: AtomicAmount,
    pub max_spend: AtomicAmount,
    pub min_gain: AtomicAmount,
    pub router: Address,
    pub allowance_target: Address,
    pub router_calldata: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Word helpers (strict zero-padding checks on decode)
// ---------------------------------------------------------------------------

pub fn encode_address_word(addr: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..32].copy_from_slice(addr.as_bytes());
    w
}

pub fn decode_address_word(word: &[u8]) -> Result<Address, EvmError> {
    if word.len() != 32 {
        return Err(EvmError::AbiDecode("address word must be 32 bytes".into()));
    }
    if word[..12].iter().any(|&b| b != 0) {
        return Err(EvmError::AbiDecode(
            "non-zero upper padding bytes in ABI address".into(),
        ));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&word[12..32]);
    Ok(Address::new(out))
}

pub fn encode_u256_word(val: U256) -> [u8; 32] {
    val.to_be_bytes::<32>()
}

pub fn decode_u256_word(word: &[u8]) -> Result<U256, EvmError> {
    if word.len() != 32 {
        return Err(EvmError::AbiDecode("uint256 word must be 32 bytes".into()));
    }
    let mut buf = [0u8; 32];
    buf.copy_from_slice(word);
    Ok(U256::from_be_bytes(buf))
}

pub fn encode_u64_word(val: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..32].copy_from_slice(&val.to_be_bytes());
    w
}

pub fn decode_u64_word(word: &[u8]) -> Result<u64, EvmError> {
    if word.len() != 32 {
        return Err(EvmError::AbiDecode("uint64 word must be 32 bytes".into()));
    }
    if word[..24].iter().any(|&b| b != 0) {
        return Err(EvmError::AbiDecode(
            "non-zero upper padding bytes in ABI uint64".into(),
        ));
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&word[24..32]);
    Ok(u64::from_be_bytes(buf))
}

fn decode_usize_offset(word: &[u8]) -> Result<usize, EvmError> {
    let val = decode_u64_word(word)?;
    usize::try_from(val).map_err(|_| EvmError::AbiDecode("offset overflows usize".into()))
}

fn pad32_len(len: usize) -> Result<usize, EvmError> {
    len.checked_add(31)
        .map(|x| (x / 32) * 32)
        .ok_or(EvmError::Overflow)
}

// ---------------------------------------------------------------------------
// ERC-20 `transfer` & `approve`
// ---------------------------------------------------------------------------

pub fn encode_erc20_transfer(recipient: Address, amount: AtomicAmount) -> Vec<u8> {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&selectors::ERC20_TRANSFER);
    out.extend_from_slice(&encode_address_word(recipient));
    out.extend_from_slice(&encode_u256_word(amount.as_u256()));
    out
}

pub fn decode_erc20_transfer(data: &[u8]) -> Result<(Address, AtomicAmount), EvmError> {
    if data.len() != 68 || data[..4] != selectors::ERC20_TRANSFER {
        return Err(EvmError::AbiDecode(
            "ERC-20 transfer calldata must be exactly 68 bytes".into(),
        ));
    }
    let recipient = decode_address_word(&data[4..36])?;
    let amount = AtomicAmount::from_u256(decode_u256_word(&data[36..68])?);
    Ok((recipient, amount))
}

pub fn encode_erc20_approve(spender: Address, amount: AtomicAmount) -> Vec<u8> {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&selectors::ERC20_APPROVE);
    out.extend_from_slice(&encode_address_word(spender));
    out.extend_from_slice(&encode_u256_word(amount.as_u256()));
    out
}

pub fn decode_erc20_approve(data: &[u8]) -> Result<(Address, AtomicAmount), EvmError> {
    if data.len() != 68 || data[..4] != selectors::ERC20_APPROVE {
        return Err(EvmError::AbiDecode(
            "ERC-20 approve calldata must be exactly 68 bytes".into(),
        ));
    }
    let spender = decode_address_word(&data[4..36])?;
    let amount = AtomicAmount::from_u256(decode_u256_word(&data[36..68])?);
    Ok((spender, amount))
}

// ---------------------------------------------------------------------------
// SwapGuard `open` & `close(router, allowanceTarget)` + `PostkeySmartAccount.executeGuardedSwap`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapGuardOpenArgs {
    pub deadline: u64,
    pub token_in: Address,
    pub token_out: Address,
    pub max_spend: AtomicAmount,
    pub min_gain: AtomicAmount,
}

pub fn encode_swap_guard_open(args: &SwapGuardOpenArgs) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 5 * 32);
    out.extend_from_slice(&selectors::SWAP_GUARD_OPEN);
    out.extend_from_slice(&encode_u64_word(args.deadline));
    out.extend_from_slice(&encode_address_word(args.token_in));
    out.extend_from_slice(&encode_address_word(args.token_out));
    out.extend_from_slice(&encode_u256_word(args.max_spend.as_u256()));
    out.extend_from_slice(&encode_u256_word(args.min_gain.as_u256()));
    out
}

pub fn decode_swap_guard_open(data: &[u8]) -> Result<SwapGuardOpenArgs, EvmError> {
    if data.len() != 4 + 5 * 32 || data[..4] != selectors::SWAP_GUARD_OPEN {
        return Err(EvmError::AbiDecode(
            "SwapGuard.open calldata must be exactly 164 bytes".into(),
        ));
    }
    Ok(SwapGuardOpenArgs {
        deadline: decode_u64_word(&data[4..36])?,
        token_in: decode_address_word(&data[36..68])?,
        token_out: decode_address_word(&data[68..100])?,
        max_spend: AtomicAmount::from_u256(decode_u256_word(&data[100..132])?),
        min_gain: AtomicAmount::from_u256(decode_u256_word(&data[132..164])?),
    })
}

/// Encode `SwapGuard.close(address router, address allowanceTarget)` (`0x719dcf4a`).
pub fn encode_swap_guard_close(router: Address, allowance_target: Address) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 64);
    out.extend_from_slice(&selectors::SWAP_GUARD_CLOSE);
    out.extend_from_slice(&encode_address_word(router));
    out.extend_from_slice(&encode_address_word(allowance_target));
    out
}

/// Decode `SwapGuard.close(address router, address allowanceTarget)` (`0x719dcf4a`).
pub fn decode_swap_guard_close(data: &[u8]) -> Result<(Address, Address), EvmError> {
    if data.len() != 4 + 64 || data[..4] != selectors::SWAP_GUARD_CLOSE {
        return Err(EvmError::AbiDecode(
            "SwapGuard.close(address,address) calldata must be exactly 68 bytes".into(),
        ));
    }
    Ok((
        decode_address_word(&data[4..36])?,
        decode_address_word(&data[36..68])?,
    ))
}

/// Encode `SwapGuard.executeGuardedSwap(GuardedSwapParams params)` (`0x8eab9146`) for direct EOA calls.
pub fn encode_swap_guard_execute_guarded_swap(params: &GuardedSwapParams) -> Vec<u8> {
    let padded = pad32_len(params.router_calldata.len()).unwrap_or(params.router_calldata.len());
    let mut out = Vec::with_capacity(4 + 11 * 32 + padded);
    out.extend_from_slice(&selectors::SWAP_GUARD_EXECUTE_GUARDED_SWAP);
    // arg 0: offset to dynamic tuple `params` = 0x20 (32)
    out.extend_from_slice(&encode_u64_word(32));
    encode_guarded_swap_tuple(params, padded, &mut out);
    out
}

/// Strict canonical decoder for `SwapGuard.executeGuardedSwap(GuardedSwapParams)` (`0x8eab9146`).
pub fn decode_swap_guard_execute_guarded_swap(data: &[u8]) -> Result<GuardedSwapParams, EvmError> {
    if data.len() < 4 + 11 * 32 || data[..4] != selectors::SWAP_GUARD_EXECUTE_GUARDED_SWAP {
        return Err(EvmError::AbiDecode(
            "invalid SwapGuard.executeGuardedSwap header".into(),
        ));
    }
    let body = &data[4..];
    let tuple_off = decode_usize_offset(&body[0..32])?;
    if tuple_off != 32 {
        return Err(EvmError::AbiDecode(
            "non-canonical tuple offset in SwapGuard.executeGuardedSwap".into(),
        ));
    }
    decode_guarded_swap_tuple(&body[32..])
}

/// Decoded arguments of `PostkeyAccountFactory.createAccount(bytes32,bytes32,address,uint64,uint256)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactoryCreateAccountArgs {
    pub owner_qx: [u8; 32],
    pub owner_qy: [u8; 32],
    pub recovery_owner: Address,
    pub recovery_delay: u64,
    pub salt: U256,
}

/// Strict decoder for `PostkeyAccountFactory.createAccount(...)` (`0xc2c79de2`).
pub fn decode_factory_create_account(data: &[u8]) -> Result<FactoryCreateAccountArgs, EvmError> {
    if data.len() != 4 + 5 * 32 || data[..4] != selectors::FACTORY_CREATE_ACCOUNT {
        return Err(EvmError::AbiDecode(
            "factory createAccount calldata must be exactly 164 bytes with selector 0xc2c79de2"
                .into(),
        ));
    }
    let mut owner_qx = [0u8; 32];
    let mut owner_qy = [0u8; 32];
    owner_qx.copy_from_slice(&data[4..36]);
    owner_qy.copy_from_slice(&data[36..68]);
    let recovery_owner = decode_address_word(&data[68..100])?;
    let recovery_delay = decode_u64_word(&data[100..132])?;
    let salt = decode_u256_word(&data[132..164])?;
    Ok(FactoryCreateAccountArgs {
        owner_qx,
        owner_qy,
        recovery_owner,
        recovery_delay,
        salt,
    })
}

fn encode_guarded_swap_tuple(params: &GuardedSwapParams, padded: usize, out: &mut Vec<u8>) {
    out.extend_from_slice(&encode_u64_word(params.deadline));
    out.extend_from_slice(&encode_address_word(params.token_in));
    out.extend_from_slice(&encode_address_word(params.token_out));
    out.extend_from_slice(&encode_u256_word(params.amount_in.as_u256()));
    out.extend_from_slice(&encode_u256_word(params.max_spend.as_u256()));
    out.extend_from_slice(&encode_u256_word(params.min_gain.as_u256()));
    out.extend_from_slice(&encode_address_word(params.router));
    out.extend_from_slice(&encode_address_word(params.allowance_target));
    out.extend_from_slice(&encode_u64_word(288));
    out.extend_from_slice(&encode_u64_word(params.router_calldata.len() as u64));
    out.extend_from_slice(&params.router_calldata);
    out.resize(out.len() + (padded - params.router_calldata.len()), 0);
}

fn decode_guarded_swap_tuple(t: &[u8]) -> Result<GuardedSwapParams, EvmError> {
    if t.len() < 320 {
        return Err(EvmError::AbiDecode("truncated GuardedSwapParams tuple".into()));
    }
    let deadline = decode_u64_word(&t[0..32])?;
    let token_in = decode_address_word(&t[32..64])?;
    let token_out = decode_address_word(&t[64..96])?;
    let amount_in = AtomicAmount::from_u256(decode_u256_word(&t[96..128])?);
    let max_spend = AtomicAmount::from_u256(decode_u256_word(&t[128..160])?);
    let min_gain = AtomicAmount::from_u256(decode_u256_word(&t[160..192])?);
    let router = decode_address_word(&t[192..224])?;
    let allowance_target = decode_address_word(&t[224..256])?;
    let cd_off = decode_usize_offset(&t[256..288])?;
    if cd_off != 288 {
        return Err(EvmError::AbiDecode(
            "non-canonical routerCalldata offset in GuardedSwapParams".into(),
        ));
    }
    let cd_len = decode_usize_offset(&t[288..320])?;
    let padded = pad32_len(cd_len)?;
    let expected_t_len = 320usize.checked_add(padded).ok_or(EvmError::Overflow)?;
    let cd_end = 320usize.checked_add(cd_len).ok_or(EvmError::Overflow)?;
    if t.len() != expected_t_len {
        return Err(EvmError::AbiDecode(
            "trailing or truncated bytes in GuardedSwapParams".into(),
        ));
    }
    if t[cd_end..expected_t_len].iter().any(|&b| b != 0) {
        return Err(EvmError::AbiDecode(
            "non-zero trailing padding in GuardedSwapParams routerCalldata".into(),
        ));
    }
    Ok(GuardedSwapParams {
        deadline,
        token_in,
        token_out,
        amount_in,
        max_spend,
        min_gain,
        router,
        allowance_target,
        router_calldata: t[320..cd_end].to_vec(),
    })
}

/// Encode `PostkeySmartAccount.executeGuardedSwap(address swapGuard, GuardedSwapParams params)` (`0xd9ef606a`).
pub fn encode_account_execute_guarded_swap(
    swap_guard: Address,
    params: &GuardedSwapParams,
) -> Vec<u8> {
    let padded = pad32_len(params.router_calldata.len()).unwrap_or(params.router_calldata.len());
    let mut out = Vec::with_capacity(4 + 12 * 32 + padded);
    out.extend_from_slice(&selectors::ACCOUNT_EXECUTE_GUARDED_SWAP);
    out.extend_from_slice(&encode_address_word(swap_guard));
    out.extend_from_slice(&encode_u64_word(64));
    encode_guarded_swap_tuple(params, padded, &mut out);
    out
}

/// Strict canonical decoder for `PostkeySmartAccount.executeGuardedSwap(address,GuardedSwapParams)` (`0xd9ef606a`).
pub fn decode_account_execute_guarded_swap(
    data: &[u8],
) -> Result<(Address, GuardedSwapParams), EvmError> {
    if data.len() < 4 + 12 * 32 || data[..4] != selectors::ACCOUNT_EXECUTE_GUARDED_SWAP {
        return Err(EvmError::AbiDecode(
            "invalid executeGuardedSwap header".into(),
        ));
    }
    let body = &data[4..];
    let swap_guard = decode_address_word(&body[0..32])?;
    let tuple_off = decode_usize_offset(&body[32..64])?;
    if tuple_off != 64 {
        return Err(EvmError::AbiDecode(
            "non-canonical tuple offset in executeGuardedSwap".into(),
        ));
    }
    Ok((swap_guard, decode_guarded_swap_tuple(&body[64..])?))
}

// ---------------------------------------------------------------------------
// PostkeySmartAccount `execute` & `executeBatch`
// ---------------------------------------------------------------------------

pub fn encode_account_execute(call: &BatchCall) -> Vec<u8> {
    let padded_data_len = pad32_len(call.data.len()).unwrap_or(call.data.len());
    let mut out = Vec::with_capacity(4 + 4 * 32 + padded_data_len);
    out.extend_from_slice(&selectors::ACCOUNT_EXECUTE);
    out.extend_from_slice(&encode_address_word(call.target));
    out.extend_from_slice(&encode_u256_word(call.value.as_u256()));
    out.extend_from_slice(&encode_u64_word(96));
    out.extend_from_slice(&encode_u64_word(call.data.len() as u64));
    out.extend_from_slice(&call.data);
    out.resize(out.len() + (padded_data_len - call.data.len()), 0);
    out
}

pub fn decode_account_execute(data: &[u8]) -> Result<BatchCall, EvmError> {
    if data.len() < 4 + 4 * 32 || data[..4] != selectors::ACCOUNT_EXECUTE {
        return Err(EvmError::AbiDecode(
            "invalid execute(address,uint256,bytes) header".into(),
        ));
    }
    let body = &data[4..];
    let target = decode_address_word(&body[0..32])?;
    let value = AtomicAmount::from_u256(decode_u256_word(&body[32..64])?);
    let offset = decode_usize_offset(&body[64..96])?;
    if offset != 96 {
        return Err(EvmError::AbiDecode(
            "non-canonical bytes offset in execute()".into(),
        ));
    }
    let bytes_len = decode_usize_offset(&body[96..128])?;
    let padded = pad32_len(bytes_len)?;
    let expected_total = 128usize.checked_add(padded).ok_or(EvmError::Overflow)?;
    let data_end = 128usize.checked_add(bytes_len).ok_or(EvmError::Overflow)?;
    if body.len() != expected_total {
        return Err(EvmError::AbiDecode(format!(
            "execute() trailing or truncated bytes: got {}, expected {}",
            body.len(),
            expected_total
        )));
    }
    if body[data_end..expected_total].iter().any(|&b| b != 0) {
        return Err(EvmError::AbiDecode(
            "non-zero trailing padding in execute() bytes".into(),
        ));
    }
    Ok(BatchCall {
        target,
        value,
        data: body[128..data_end].to_vec(),
    })
}

pub fn encode_account_execute_batch(calls: &[BatchCall]) -> Vec<u8> {
    let mut encoded_tuples: Vec<Vec<u8>> = Vec::with_capacity(calls.len());
    for c in calls {
        let padded = pad32_len(c.data.len()).unwrap_or(c.data.len());
        let mut t = Vec::with_capacity(4 * 32 + padded);
        t.extend_from_slice(&encode_address_word(c.target));
        t.extend_from_slice(&encode_u256_word(c.value.as_u256()));
        t.extend_from_slice(&encode_u64_word(96));
        t.extend_from_slice(&encode_u64_word(c.data.len() as u64));
        t.extend_from_slice(&c.data);
        t.resize(t.len() + (padded - c.data.len()), 0);
        encoded_tuples.push(t);
    }

    let mut out = Vec::new();
    out.extend_from_slice(&selectors::ACCOUNT_EXECUTE_BATCH);
    out.extend_from_slice(&encode_u64_word(32));
    out.extend_from_slice(&encode_u64_word(calls.len() as u64));

    let mut rel_offset = calls.len() * 32;
    for t in &encoded_tuples {
        out.extend_from_slice(&encode_u64_word(rel_offset as u64));
        rel_offset += t.len();
    }
    for t in encoded_tuples {
        out.extend_from_slice(&t);
    }
    out
}

pub fn decode_account_execute_batch(data: &[u8]) -> Result<Vec<BatchCall>, EvmError> {
    if data.len() < 4 + 64 || data[..4] != selectors::ACCOUNT_EXECUTE_BATCH {
        return Err(EvmError::AbiDecode(
            "invalid executeBatch((address,uint256,bytes)[]) header".into(),
        ));
    }
    let body = &data[4..];
    let arr_offset = decode_usize_offset(&body[0..32])?;
    if arr_offset != 32 {
        return Err(EvmError::AbiDecode(
            "non-canonical array offset in executeBatch()".into(),
        ));
    }
    let count = decode_usize_offset(&body[32..64])?;
    if count == 0 || count > 16 {
        return Err(EvmError::AbiDecode(format!(
            "executeBatch call count out of bounds (1..=16): {count}"
        )));
    }
    let elems = &body[64..];
    let table_len = count.checked_mul(32).ok_or(EvmError::Overflow)?;
    if elems.len() < table_len {
        return Err(EvmError::AbiDecode(
            "executeBatch truncated offset table".into(),
        ));
    }

    let mut offsets = Vec::with_capacity(count);
    for i in 0..count {
        offsets.push(decode_usize_offset(&elems[i * 32..(i + 1) * 32])?);
    }

    let mut expected_cursor = table_len;
    let mut calls = Vec::with_capacity(count);
    for off in offsets {
        if off != expected_cursor {
            return Err(EvmError::AbiDecode(format!(
                "non-canonical or overlapping tuple offset in executeBatch: got {off}, expected {expected_cursor}"
            )));
        }
        let header_end = off.checked_add(128).ok_or(EvmError::Overflow)?;
        if elems.len() < header_end {
            return Err(EvmError::AbiDecode("truncated tuple in executeBatch".into()));
        }
        let tuple = &elems[off..];
        let target = decode_address_word(&tuple[0..32])?;
        let value = AtomicAmount::from_u256(decode_u256_word(&tuple[32..64])?);
        let data_off = decode_usize_offset(&tuple[64..96])?;
        if data_off != 96 {
            return Err(EvmError::AbiDecode(
                "non-canonical bytes offset inside batch tuple".into(),
            ));
        }
        let bytes_len = decode_usize_offset(&tuple[96..128])?;
        let padded = pad32_len(bytes_len)?;
        let tuple_len = 128usize.checked_add(padded).ok_or(EvmError::Overflow)?;
        let tuple_end = off.checked_add(tuple_len).ok_or(EvmError::Overflow)?;
        if elems.len() < tuple_end {
            return Err(EvmError::AbiDecode(
                "truncated call data inside executeBatch".into(),
            ));
        }
        let data_end = 128usize.checked_add(bytes_len).ok_or(EvmError::Overflow)?;
        if tuple[data_end..tuple_len].iter().any(|&b| b != 0) {
            return Err(EvmError::AbiDecode(
                "non-zero trailing padding inside executeBatch tuple".into(),
            ));
        }
        calls.push(BatchCall {
            target,
            value,
            data: tuple[128..data_end].to_vec(),
        });
        expected_cursor = tuple_end;
    }

    if expected_cursor != elems.len() {
        return Err(EvmError::AbiDecode(
            "trailing garbage bytes after executeBatch payload".into(),
        ));
    }
    Ok(calls)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selector;

    #[test]
    fn selectors_match_contracts_manifest_byte_for_byte() {
        assert_eq!(selector("transfer(address,uint256)"), selectors::ERC20_TRANSFER);
        assert_eq!(selector("approve(address,uint256)"), selectors::ERC20_APPROVE);
        assert_eq!(selector("execute(address,uint256,bytes)"), selectors::ACCOUNT_EXECUTE);
        assert_eq!(
            selector("executeBatch((address,uint256,bytes)[])"),
            selectors::ACCOUNT_EXECUTE_BATCH
        );
        assert_eq!(
            selector("executeGuardedSwap(address,(uint64,address,address,uint256,uint256,uint256,address,address,bytes))"),
            selectors::ACCOUNT_EXECUTE_GUARDED_SWAP
        );
        assert_eq!(
            selector("open(uint64,address,address,uint256,uint256)"),
            selectors::SWAP_GUARD_OPEN
        );
        assert_eq!(selector("close(address,address)"), selectors::SWAP_GUARD_CLOSE);
        assert_eq!(
            selector("executeGuardedSwap((uint64,address,address,uint256,uint256,uint256,address,address,bytes))"),
            selectors::SWAP_GUARD_EXECUTE_GUARDED_SWAP
        );
        assert_eq!(selector("rotateOwner(bytes32,bytes32)"), selectors::ROTATE_OWNER);
        assert_eq!(
            selector("proposeRecoveryOwner(address)"),
            selectors::PROPOSE_RECOVERY_OWNER
        );
        assert_eq!(
            selector("cancelRecoveryOwnerProposal()"),
            selectors::CANCEL_RECOVERY_OWNER_PROPOSAL
        );
    }

    #[test]
    fn execute_batch_and_guarded_swap_roundtrip() {
        let calls = vec![
            BatchCall {
                target: Address::new([0x11; 20]),
                value: AtomicAmount::ZERO,
                data: vec![0xaa, 0xbb, 0xcc, 0xdd],
            },
            BatchCall {
                target: Address::new([0x22; 20]),
                value: AtomicAmount::from_u64(12345),
                data: vec![],
            },
        ];
        let mut encoded = encode_account_execute_batch(&calls);
        assert_eq!(decode_account_execute_batch(&encoded).unwrap(), calls);
        let last = encoded.len() - 1;
        encoded[last] = 0x01;
        assert!(decode_account_execute_batch(&encoded).is_err());

        let guard = Address::new([0x55; 20]);
        let params = GuardedSwapParams {
            deadline: 1_800_000_000,
            token_in: Address::new([0x11; 20]),
            token_out: Address::new([0x22; 20]),
            amount_in: AtomicAmount::from_u64(50_000_000),
            max_spend: AtomicAmount::from_u64(50_000_000),
            min_gain: AtomicAmount::from_u64(10_000_000),
            router: Address::new([0x33; 20]),
            allowance_target: Address::new([0x44; 20]),
            router_calldata: vec![0xde, 0xad, 0xbe, 0xef, 0x01],
        };
        let gs_bytes = encode_account_execute_guarded_swap(guard, &params);
        let (dec_guard, dec_params) = decode_account_execute_guarded_swap(&gs_bytes).unwrap();
        assert_eq!(dec_guard, guard);
        assert_eq!(dec_params, params);

        // Crafted integer-overflow bytes_len (u64::MAX - 64) MUST return Err without panicking!
        let mut crafted_batch = Vec::new();
        crafted_batch.extend_from_slice(&selectors::ACCOUNT_EXECUTE_BATCH);
        crafted_batch.extend_from_slice(&encode_u64_word(32)); // array offset
        crafted_batch.extend_from_slice(&encode_u64_word(1)); // count = 1
        crafted_batch.extend_from_slice(&encode_u64_word(32)); // elem[0] offset = 32
        crafted_batch.extend_from_slice(&encode_address_word(Address::new([0x11; 20])));
        crafted_batch.extend_from_slice(&encode_u64_word(0));
        crafted_batch.extend_from_slice(&encode_u64_word(96)); // data offset
        crafted_batch.extend_from_slice(&encode_u64_word(u64::MAX - 160)); // huge bytes_len!
        assert!(decode_account_execute_batch(&crafted_batch).is_err());

        let mut crafted_exec = Vec::new();
        crafted_exec.extend_from_slice(&selectors::ACCOUNT_EXECUTE);
        crafted_exec.extend_from_slice(&encode_address_word(Address::new([0x11; 20])));
        crafted_exec.extend_from_slice(&encode_u64_word(0));
        crafted_exec.extend_from_slice(&encode_u64_word(96));
        crafted_exec.extend_from_slice(&encode_u64_word(u64::MAX - 100));
        assert!(decode_account_execute(&crafted_exec).is_err());
    }
}

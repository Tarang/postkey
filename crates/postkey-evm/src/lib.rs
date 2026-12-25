//! Strict Stage 1 (`EoaDriver`) and Stage 2 (`SmartAccountDriver`) EVM codecs,
//! transaction / ERC-4337 v0.7 `PackedUserOperation` builders, and default-deny
//! clear-signing decoders.
//!
//! SECURITY INVARIANT: `postkey-evm` NEVER holds private keys and NEVER allows
//! arbitrary calldata (`wallet_call`), `delegatecall`, `installModule`, proxy
//! upgrades, owner mutations, `setApprovalForAll`, `eth_sign`, or EIP-7702.

pub mod abi;
pub mod rlp_tx;
pub mod userop;

pub use abi::{BatchCall, selectors};
pub use rlp_tx::{Eip1559SignedTx, Eip1559UnsignedTx, EoaDriver, EoaSwapContext};
pub use userop::{
    PackedUserOperation, SmartAccountDriver, SmartAccountSwapContext, P256_HALF_N, P256_N,
};

use postkey_types::{Address, AtomicAmount, CanonicalAssetId, ChainId, SupportedIntent, TypesError};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tiny_keccak::{Hasher, Keccak};

/// Compute Keccak-256 hash of `input`.
pub fn keccak256(input: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(input);
    hasher.finalize(&mut out);
    out
}

/// Compute Solidity 4-byte function selector `keccak256(signature)[0..4]`.
pub fn selector(signature: &str) -> [u8; 4] {
    let h = keccak256(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmGasBreakdown {
    pub l2_max_fee_wei: AtomicAmount,
    pub estimated_l1_data_fee_wei: AtomicAmount,
    pub total_max_fee_wei: AtomicAmount,
}

/// Result of strictly decoding raw transaction bytes (EIP-1559 or ERC-4337 v0.7 UserOp).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecodedAction {
    /// A full closed `SupportedIntent` (`NativeTransfer`, `Erc20Transfer`, or `ExactInputSwap`).
    Intent(SupportedIntent),
    /// An exact-amount ERC-20 `approve(spender, amount)` step required for Stage 1 EOA swaps
    /// (including `amount == 0` zero-reset step for Ethereum Mainnet `usdt_legacy`).
    ExactErc20Approve {
        chain_id: ChainId,
        asset_id: CanonicalAssetId,
        spender: Address,
        amount_atomic: AtomicAmount,
        is_zero_reset: bool,
        max_total_fee_native_atomic: AtomicAmount,
    },
}

/// Complete locally decoded transaction output fed into `postkey-policy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedTransaction {
    pub chain_id: ChainId,
    pub action: DecodedAction,
    pub gas: EvmGasBreakdown,
    /// Full 256-bit transaction / ERC-4337 nonce (never truncated to u64!).
    pub nonce: AtomicAmount,
    pub swap_guard_enforced: bool,
    pub exact_approval_enforced: bool,
}

#[derive(Debug, Error)]
pub enum EvmError {
    #[error("type error: {0}")]
    Types(#[from] TypesError),

    #[error("EIP-7702 authorization transactions (type 0x04) are strictly forbidden")]
    Eip7702Forbidden,

    #[error("eth_sign raw hash signing is strictly forbidden")]
    EthSignForbidden,

    #[error("unsupported or unknown EVM transaction type: 0x{0:02x}")]
    UnsupportedTxType(u8),

    #[error("RLP decoding error: {0}")]
    RlpDecode(String),

    #[error("ABI decoding error: {0}")]
    AbiDecode(String),

    #[error("contract creation (empty `to`) is strictly forbidden")]
    ContractCreationForbidden,

    #[error("non-empty EIP-2930/1559 access list is forbidden in v1")]
    AccessListForbidden,

    #[error("chain {0} is not present in the signed canonical registry")]
    UnknownChain(ChainId),

    #[error("token {contract} on chain {chain_id} is not in the signed canonical registry")]
    UnknownToken { chain_id: ChainId, contract: Address },

    #[error("forbidden or dangerous selector: 0x{0} ({1})")]
    ForbiddenSelector(String, &'static str),

    #[error("unknown or unapproved selector: 0x{0}")]
    UnknownSelector(String),

    #[error("unknown or unapproved contract target: {0}")]
    UnknownTarget(Address),

    #[error("ERC-20 approval amount {requested} exceeds exact swap amount_in {expected_max}")]
    ExcessiveApproval {
        requested: AtomicAmount,
        expected_max: AtomicAmount,
    },

    #[error("unlimited / MAX_UINT256 ERC-20 approval is strictly forbidden")]
    UnlimitedApprovalForbidden,

    #[error("swap recipient {recipient} MUST equal own pocket address {pocket}")]
    SwapRecipientMismatch { recipient: Address, pocket: Address },

    #[error("swap deadline missing or expired (deadline={deadline}, now={now})")]
    SwapDeadlineInvalid { deadline: u64, now: u64 },

    #[error("swap adapter {router} on chain {chain_id} is not allowlisted")]
    UnapprovedSwapAdapter { chain_id: ChainId, router: Address },

    #[error("invalid SwapGuard batch structure: {0}")]
    InvalidSwapGuardBatch(String),

    #[error("hostile swap router target forbidden: {0}")]
    HostileRouterTarget(Address),

    #[error("unknown EntryPoint {actual}; only pinned EntryPoint v0.7 {expected} is allowed")]
    UnknownEntryPoint { actual: Address, expected: Address },

    #[error("unapproved paymasterAndData is forbidden in v1")]
    PaymasterForbidden,

    #[error("unapproved or invalid ERC-4337 initCode: {0}")]
    InvalidInitCode(String),

    #[error("invalid gas parameters: {0}")]
    InvalidGasParams(String),

    #[error("invalid P-256 signature scalar (high-s malleability or zero scalar)")]
    InvalidP256Signature,

    #[error("native value sent with ERC-20 call is forbidden")]
    NonZeroValueOnTokenCall,

    #[error("transfer amount must be greater than zero")]
    ZeroAmount,

    #[error("arithmetic overflow")]
    Overflow,
}

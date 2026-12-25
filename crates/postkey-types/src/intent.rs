use crate::{Address, AtomicAmount, ChainId, TypesError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// CAIP-19 canonical asset identifier pinned in the signed token registry.
///
/// Examples:
/// - `eip155:8453/slip44:60` (Base ETH)
/// - `eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (Base USDC)
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalAssetId(String);

impl CanonicalAssetId {
    pub fn parse(s: &str) -> Result<Self, TypesError> {
        let Some((chain_part, asset_part)) = s.split_once('/') else {
            return Err(TypesError::InvalidAssetId(s.to_string()));
        };
        let Some(chain_id_str) = chain_part.strip_prefix("eip155:") else {
            return Err(TypesError::InvalidAssetId(s.to_string()));
        };
        let _chain_id: u64 = chain_id_str
            .parse()
            .map_err(|_| TypesError::InvalidAssetId(s.to_string()))?;

        if asset_part == "slip44:60" {
            return Ok(Self(format!("eip155:{chain_id_str}/slip44:60")));
        }
        if let Some(addr_str) = asset_part.strip_prefix("erc20:") {
            let addr = Address::parse_strict(addr_str)?;
            return Ok(Self(format!(
                "eip155:{chain_id_str}/erc20:{}",
                addr.to_checksum_hex()
            )));
        }
        Err(TypesError::InvalidAssetId(s.to_string()))
    }

    pub fn native(chain_id: ChainId) -> Self {
        Self(format!("eip155:{}/slip44:60", chain_id.as_u64()))
    }

    pub fn erc20(chain_id: ChainId, contract: Address) -> Self {
        Self(format!(
            "eip155:{}/erc20:{}",
            chain_id.as_u64(),
            contract.to_checksum_hex()
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for CanonicalAssetId {
    type Err = TypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for CanonicalAssetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for CanonicalAssetId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CanonicalAssetId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        CanonicalAssetId::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// User-selected Pocket custody driver mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PocketMode {
    /// Stage 1: Standard BIP-39 / BIP-44 `secp256k1` EOA (Phantom/MetaMask compatible).
    Eoa,
    /// Stage 2: Hardware-isolated P-256 ERC-4337 v0.7 Smart Account + `SwapGuard`.
    SmartAccount,
}

/// Reviewed, explicitly allowlisted DEX swap protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapProtocol {
    ZeroExV2,
}

/// Pinned swap adapter reference bound to a specific chain and router contract.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedSwapAdapter {
    pub adapter_id: String,
    pub protocol: SwapProtocol,
    pub router_address: Address,
    pub allowance_target: Address,
    pub swap_guard: Option<Address>,
}

/// Closed, typed authorization intent model.
///
/// SECURITY INVARIANT: There is NO `WalletCall` or arbitrary calldata variant.
/// Any transaction that cannot be decoded into one of these 3 variants MUST be
/// hard-rejected with no Sign button.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SupportedIntent {
    NativeTransfer {
        chain_id: ChainId,
        recipient: Address,
        amount_atomic: AtomicAmount,
        max_total_fee_native_atomic: AtomicAmount,
    },
    Erc20Transfer {
        chain_id: ChainId,
        asset_id: CanonicalAssetId,
        recipient: Address,
        amount_atomic: AtomicAmount,
        max_total_fee_native_atomic: AtomicAmount,
    },
    ExactInputSwap {
        chain_id: ChainId,
        asset_in: CanonicalAssetId,
        asset_out: CanonicalAssetId,
        amount_in_atomic: AtomicAmount,
        minimum_out_atomic: AtomicAmount,
        /// MUST equal the user's own pocket address.
        recipient: Address,
        /// Unix timestamp enforced on-chain (`block.timestamp <= deadline`).
        deadline: u64,
        adapter: ApprovedSwapAdapter,
        max_total_fee_native_atomic: AtomicAmount,
    },
}

impl SupportedIntent {
    pub fn chain_id(&self) -> ChainId {
        match self {
            SupportedIntent::NativeTransfer { chain_id, .. }
            | SupportedIntent::Erc20Transfer { chain_id, .. }
            | SupportedIntent::ExactInputSwap { chain_id, .. } => *chain_id,
        }
    }

    pub fn max_total_fee_native(&self) -> AtomicAmount {
        match self {
            SupportedIntent::NativeTransfer {
                max_total_fee_native_atomic,
                ..
            }
            | SupportedIntent::Erc20Transfer {
                max_total_fee_native_atomic,
                ..
            }
            | SupportedIntent::ExactInputSwap {
                max_total_fee_native_atomic,
                ..
            } => *max_total_fee_native_atomic,
        }
    }

    pub fn asset_in_id(&self) -> CanonicalAssetId {
        match self {
            SupportedIntent::NativeTransfer { chain_id, .. } => CanonicalAssetId::native(*chain_id),
            SupportedIntent::Erc20Transfer { asset_id, .. } => asset_id.clone(),
            SupportedIntent::ExactInputSwap { asset_in, .. } => asset_in.clone(),
        }
    }

    pub fn spend_amount_atomic(&self) -> AtomicAmount {
        match self {
            SupportedIntent::NativeTransfer { amount_atomic, .. }
            | SupportedIntent::Erc20Transfer { amount_atomic, .. } => *amount_atomic,
            SupportedIntent::ExactInputSwap {
                amount_in_atomic, ..
            } => *amount_in_atomic,
        }
    }

    pub fn recipient(&self) -> Address {
        match self {
            SupportedIntent::NativeTransfer { recipient, .. }
            | SupportedIntent::Erc20Transfer { recipient, .. }
            | SupportedIntent::ExactInputSwap { recipient, .. } => *recipient,
        }
    }
}

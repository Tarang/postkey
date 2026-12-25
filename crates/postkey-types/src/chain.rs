use crate::{Address, TypesError};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Pinned ERC-4337 EntryPoint v0.7 canonical deployment address across EVM chains.
pub const ENTRY_POINT_V07: Address = Address([
    0x00, 0x00, 0x00, 0x00, 0x71, 0x72, 0x7d, 0xe2, 0x2e, 0x5e, 0x9d, 0x8b, 0xaf, 0x0e, 0xda,
    0xc6, 0xf3, 0x7d, 0xa0, 0x32,
]);

/// EIP-155 chain identifier wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ChainId(pub u64);

impl ChainId {
    pub const ETHEREUM: Self = Self(1);
    pub const BASE: Self = Self(8453);
    pub const ARBITRUM: Self = Self(42161);
    pub const BASE_SEPOLIA: Self = Self(84532);
    pub const ARBITRUM_SEPOLIA: Self = Self(421614);

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub fn slug(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("ethereum"),
            8453 => Some("base"),
            42161 => Some("arbitrum"),
            84532 => Some("base-sepolia"),
            421614 => Some("arbitrum-sepolia"),
            _ => None,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self.0 {
            1 => "Ethereum",
            8453 => "Base",
            42161 => "Arbitrum One",
            84532 => "Base Sepolia",
            421614 => "Arbitrum Sepolia",
            _ => "Unknown EVM Chain",
        }
    }

    pub fn from_slug_or_id(input: &str) -> Result<Self, TypesError> {
        let lower = input.trim().to_ascii_lowercase();
        match lower.as_str() {
            "ethereum" | "eth" | "mainnet" | "1" => Ok(Self::ETHEREUM),
            "base" | "8453" => Ok(Self::BASE),
            "arbitrum" | "arb" | "arb1" | "42161" => Ok(Self::ARBITRUM),
            "base-sepolia" | "base_sepolia" | "84532" => Ok(Self::BASE_SEPOLIA),
            "arbitrum-sepolia" | "arb-sepolia" | "arbitrum_sepolia" | "421614" => {
                Ok(Self::ARBITRUM_SEPOLIA)
            }
            _ => Err(TypesError::UnknownChain(input.to_string())),
        }
    }

    pub const fn is_supported_v1(self) -> bool {
        matches!(self.0, 1 | 8453 | 42161 | 84532 | 421614)
    }

    pub const fn is_testnet(self) -> bool {
        matches!(self.0, 84532 | 421614)
    }
}

impl From<u64> for ChainId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl FromStr for ChainId {
    type Err = TypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_slug_or_id(s)
    }
}

impl fmt::Display for ChainId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(slug) = self.slug() {
            write!(f, "{slug} ({})", self.0)
        } else {
            write!(f, "eip155:{}", self.0)
        }
    }
}

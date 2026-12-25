use crate::TypesError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;
use tiny_keccak::{Hasher, Keccak};

/// 20-byte Ethereum / EVM address with strict EIP-55 checksum support.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Address(pub [u8; 20]);

impl Address {
    pub const ZERO: Self = Self([0u8; 20]);

    pub const fn new(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, TypesError> {
        if slice.len() != 20 {
            return Err(TypesError::InvalidAddress(format!(
                "expected 20 bytes, got {}",
                slice.len()
            )));
        }
        let mut out = [0u8; 20];
        out.copy_from_slice(slice);
        Ok(Self(out))
    }

    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }

    pub const fn is_zero(&self) -> bool {
        let mut i = 0;
        while i < 20 {
            if self.0[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Lowercase `0x`-prefixed hex representation.
    pub fn to_lower_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    /// EIP-55 mixed-case checksummed `0x`-prefixed hex representation.
    pub fn to_checksum_hex(&self) -> String {
        let lower = hex::encode(self.0);
        let mut keccak = Keccak::v256();
        let mut hash = [0u8; 32];
        keccak.update(lower.as_bytes());
        keccak.finalize(&mut hash);

        let mut out = String::with_capacity(42);
        out.push_str("0x");
        for (i, ch) in lower.chars().enumerate() {
            let nibble = if i % 2 == 0 {
                (hash[i / 2] >> 4) & 0x0f
            } else {
                hash[i / 2] & 0x0f
            };
            if ch.is_ascii_alphabetic() && nibble >= 8 {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch);
            }
        }
        out
    }

    /// Parse strictly: requires `0x` prefix and 40 ASCII hex characters.
    /// If the input contains mixed case, validates the EIP-55 checksum.
    pub fn parse_strict(s: &str) -> Result<Self, TypesError> {
        let stripped = s
            .strip_prefix("0x")
            .ok_or_else(|| TypesError::InvalidAddress(format!("missing 0x prefix: {s}")))?;
        if stripped.len() != 40 || !stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(TypesError::InvalidAddress(format!(
                "must be 40 hex chars: {s}"
            )));
        }
        let raw = hex::decode(stripped)
            .map_err(|e| TypesError::InvalidAddress(format!("hex decode failed: {e}")))?;
        let addr = Self::from_slice(&raw)?;

        let has_upper = stripped.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = stripped.bytes().any(|b| b.is_ascii_lowercase());
        if has_upper && has_lower {
            let expected = addr.to_checksum_hex();
            if expected != s {
                return Err(TypesError::InvalidAddressChecksum(s.to_string()));
            }
        }
        Ok(addr)
    }
}

impl FromStr for Address {
    type Err = TypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_strict(s)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_checksum_hex())
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_checksum_hex())
    }
}

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_checksum_hex())
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Address::parse_strict(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eip55_checksum_roundtrip() {
        let usdc_base = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
        let addr = Address::parse_strict(usdc_base).unwrap();
        assert_eq!(addr.to_checksum_hex(), usdc_base);

        // All lowercase allowed and normalizes to checksum
        let lower = usdc_base.to_ascii_lowercase();
        let addr2 = Address::parse_strict(&lower).unwrap();
        assert_eq!(addr2, addr);

        // Corrupted mixed-case checksum rejected
        let bad = "0x833589fcd6eDb6E08f4c7C32D4f71b54bdA02913";
        assert!(Address::parse_strict(bad).is_err());
    }
}

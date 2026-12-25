use crate::TypesError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

pub use ruint::aliases::U256;

/// Unsigned 256-bit atomic token amount (wei, micro-USDC, etc.).
///
/// Serialized strictly as a canonical base-10 decimal string (NEVER f64).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AtomicAmount(pub U256);

impl AtomicAmount {
    pub const ZERO: Self = Self(U256::ZERO);
    pub const MAX: Self = Self(U256::MAX);

    pub const fn from_u256(val: U256) -> Self {
        Self(val)
    }

    pub fn from_u128(val: u128) -> Self {
        Self(U256::from(val))
    }

    pub fn from_u64(val: u64) -> Self {
        Self(U256::from(val))
    }

    pub const fn as_u256(&self) -> U256 {
        self.0
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        self.0.to_be_bytes::<32>()
    }

    pub fn from_be_bytes(bytes: [u8; 32]) -> Self {
        Self(U256::from_be_bytes(bytes))
    }

    pub fn is_zero(&self) -> bool {
        self.0.is_zero()
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        self.0.checked_add(rhs.0).map(Self)
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        self.0.checked_sub(rhs.0).map(Self)
    }

    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        self.0.checked_mul(rhs.0).map(Self)
    }

    pub fn checked_div(self, rhs: Self) -> Option<Self> {
        self.0.checked_div(rhs.0).map(Self)
    }

    /// Parse a canonical base-10 non-negative integer string (rejecting leading
    /// zeros like `"00"`, signs, whitespace, or non-digits).
    pub fn parse_decimal_atomic(s: &str) -> Result<Self, TypesError> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TypesError::InvalidAmount(format!(
                "atomic amount must be base-10 digits: {s:?}"
            )));
        }
        if s.len() > 1 && s.starts_with('0') {
            return Err(TypesError::InvalidAmount(format!(
                "non-canonical leading zero in atomic amount: {s:?}"
            )));
        }
        let val = U256::from_str_radix(s, 10)
            .map_err(|_| TypesError::InvalidAmount(format!("U256 parse failed: {s:?}")))?;
        Ok(Self(val))
    }

    /// Parse a human decimal string (e.g. `"50.25"`, `"0.000001"`) into exact atomic units
    /// for a token with `decimals` decimal places. Never uses floating point; rejects excess precision.
    pub fn parse_human_decimal(input: &str, decimals: u8) -> Result<Self, TypesError> {
        if input.is_empty() || input.contains(char::is_whitespace) {
            return Err(TypesError::InvalidAmount(format!(
                "empty or whitespace in amount: {input:?}"
            )));
        }
        if input.starts_with('-') || input.starts_with('+') {
            return Err(TypesError::InvalidAmount(format!(
                "signed amounts not permitted: {input:?}"
            )));
        }

        let parts: Vec<&str> = input.split('.').collect();
        if parts.len() > 2 {
            return Err(TypesError::InvalidAmount(format!(
                "multiple decimal points: {input:?}"
            )));
        }
        let whole_str = parts[0];
        let frac_str = if parts.len() == 2 { parts[1] } else { "" };

        if whole_str.is_empty() && frac_str.is_empty() {
            return Err(TypesError::InvalidAmount(format!(
                "no digits in amount: {input:?}"
            )));
        }
        if !whole_str.bytes().all(|b| b.is_ascii_digit())
            || !frac_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(TypesError::InvalidAmount(format!(
                "invalid non-digit character in amount: {input:?}"
            )));
        }
        if frac_str.len() > usize::from(decimals) {
            return Err(TypesError::PrecisionExceeded {
                input: input.to_string(),
                decimals,
            });
        }

        let scale = pow10_u256(decimals)?;
        let whole = if whole_str.is_empty() {
            U256::ZERO
        } else {
            U256::from_str_radix(whole_str, 10)
                .map_err(|_| TypesError::InvalidAmount(format!("whole part overflow: {input:?}")))?
        };

        let whole_scaled = whole.checked_mul(scale).ok_or(TypesError::AmountOverflow)?;

        let frac_scaled = if frac_str.is_empty() {
            U256::ZERO
        } else {
            let pad = usize::from(decimals) - frac_str.len();
            let frac_val = U256::from_str_radix(frac_str, 10)
                .map_err(|_| TypesError::InvalidAmount(format!("frac parse error: {input:?}")))?;
            let pad_mul = pow10_u256(pad as u8)?;
            frac_val
                .checked_mul(pad_mul)
                .ok_or(TypesError::AmountOverflow)?
        };

        let total = whole_scaled
            .checked_add(frac_scaled)
            .ok_or(TypesError::AmountOverflow)?;
        Ok(Self(total))
    }

    /// Format into an exact human decimal string, trimming insignificant trailing
    /// fractional zeros (e.g. `50_000_000` with 6 decimals -> `"50"`, `50_250_000` -> `"50.25"`).
    pub fn format_human(&self, decimals: u8) -> String {
        if decimals == 0 {
            return self.0.to_string();
        }
        let s = self.0.to_string();
        let dec = usize::from(decimals);
        if s.len() <= dec {
            let mut frac = "0".repeat(dec - s.len());
            frac.push_str(&s);
            let trimmed = frac.trim_end_matches('0');
            if trimmed.is_empty() {
                "0".to_string()
            } else {
                format!("0.{trimmed}")
            }
        } else {
            let split = s.len() - dec;
            let whole = &s[..split];
            let frac = s[split..].trim_end_matches('0');
            if frac.is_empty() {
                whole.to_string()
            } else {
                format!("{whole}.{frac}")
            }
        }
    }

    /// Format with fixed fractional digits (e.g. `50_000_000` with 6 decimals -> `"50.000000"`).
    pub fn format_fixed(&self, decimals: u8) -> String {
        if decimals == 0 {
            return self.0.to_string();
        }
        let s = self.0.to_string();
        let dec = usize::from(decimals);
        if s.len() <= dec {
            let zeros = "0".repeat(dec - s.len());
            format!("0.{zeros}{s}")
        } else {
            let split = s.len() - dec;
            format!("{}.{}", &s[..split], &s[split..])
        }
    }
}

pub fn pow10_u256(exp: u8) -> Result<U256, TypesError> {
    if exp > 77 {
        return Err(TypesError::AmountOverflow);
    }
    U256::from(10u64)
        .checked_pow(U256::from(exp))
        .ok_or(TypesError::AmountOverflow)
}

impl FromStr for AtomicAmount {
    type Err = TypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_decimal_atomic(s)
    }
}

impl fmt::Display for AtomicAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.to_string())
    }
}

impl fmt::Debug for AtomicAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AtomicAmount({})", self.0)
    }
}

impl Serialize for AtomicAmount {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for AtomicAmount {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        AtomicAmount::parse_decimal_atomic(&s).map_err(serde::de::Error::custom)
    }
}

/// Pair of exact atomic base-10 integer string + formatted decimal string + token decimals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecimalAmount {
    pub atomic: AtomicAmount,
    pub decimals: u8,
    pub formatted: String,
}

impl DecimalAmount {
    pub fn new(atomic: AtomicAmount, decimals: u8) -> Self {
        let formatted = atomic.format_human(decimals);
        Self {
            atomic,
            decimals,
            formatted,
        }
    }

    pub fn from_human(input: &str, decimals: u8) -> Result<Self, TypesError> {
        let atomic = AtomicAmount::parse_human_decimal(input, decimals)?;
        Ok(Self::new(atomic, decimals))
    }
}

/// Exact USD value stored in micro-USD (`1 USD = 1_000_000 micro-USD`).
/// Strictly integer math — ZERO floating point.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug)]
pub struct UsdMicros(pub u128);

impl UsdMicros {
    pub const ZERO: Self = Self(0);
    pub const MICROS_PER_USD: u128 = 1_000_000;

    pub const fn from_micros(micros: u128) -> Self {
        Self(micros)
    }

    pub const fn from_whole_usd(usd: u64) -> Self {
        Self((usd as u128) * Self::MICROS_PER_USD)
    }

    pub const fn as_u128(&self) -> u128 {
        self.0
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        self.0.checked_add(rhs.0).map(Self)
    }

    pub fn parse_usd_decimal(input: &str) -> Result<Self, TypesError> {
        let atomic = AtomicAmount::parse_human_decimal(input, 6)?;
        let val: u128 = atomic
            .as_u256()
            .try_into()
            .map_err(|_| TypesError::AmountOverflow)?;
        Ok(Self(val))
    }

    /// Formats as e.g. `"50.00"` (at least 2 decimals, up to 6 if sub-cent precision exists).
    pub fn format_usd(&self) -> String {
        let whole = self.0 / Self::MICROS_PER_USD;
        let rem = self.0 % Self::MICROS_PER_USD;
        let frac_full = format!("{rem:06}");
        let trimmed = frac_full.trim_end_matches('0');
        let frac = if trimmed.len() < 2 {
            &frac_full[..2]
        } else {
            trimmed
        };
        format!("{whole}.{frac}")
    }
}

impl fmt::Display for UsdMicros {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "${}", self.format_usd())
    }
}

impl Serialize for UsdMicros {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for UsdMicros {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(serde::de::Error::custom(format!("invalid UsdMicros: {s:?}")));
        }
        let val = s
            .parse::<u128>()
            .map_err(|e| serde::de::Error::custom(format!("invalid UsdMicros: {e}")))?;
        Ok(Self(val))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_decimal_parsing_and_formatting() {
        let a = AtomicAmount::parse_human_decimal("50.25", 6).unwrap();
        assert_eq!(a.to_string(), "50250000");
        assert_eq!(a.format_human(6), "50.25");
        assert_eq!(a.format_fixed(6), "50.250000");

        let eth = AtomicAmount::parse_human_decimal("0.000000000000000001", 18).unwrap();
        assert_eq!(eth.to_string(), "1");
        assert_eq!(eth.format_human(18), "0.000000000000000001");

        // Excess precision must fail, never silently truncate!
        assert!(AtomicAmount::parse_human_decimal("1.0000001", 6).is_err());
        assert!(AtomicAmount::parse_human_decimal("-5", 6).is_err());
        assert!(AtomicAmount::parse_decimal_atomic("00").is_err());
        assert_eq!(AtomicAmount::parse_decimal_atomic("0").unwrap(), AtomicAmount::ZERO);
    }

    #[test]
    fn usd_micros_formatting() {
        assert_eq!(UsdMicros::parse_usd_decimal("49.99").unwrap().as_u128(), 49_990_000);
        assert_eq!(UsdMicros::from_whole_usd(50).format_usd(), "50.00");
        assert_eq!(UsdMicros::from_micros(12_345_678).format_usd(), "12.345678");
    }
}

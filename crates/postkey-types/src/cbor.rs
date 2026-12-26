//! Strict RFC 8949 §4.2 deterministic CBOR serialization and validation.
//!
//! Guarantees:
//! - Shortest-length integer encodings
//! - Definite-length arrays, maps, text strings, and byte strings
//! - Map keys sorted in bytewise lexicographical order of their deterministic CBOR encodings
//! - Zero duplicate map keys
//! - Zero floating-point values (preventing monetary precision bugs & NaN canonicalization ambiguity)
//! - Zero trailing bytes on decode

use crate::TypesError;
use ciborium::Value;
use serde::de::DeserializeOwned;
use serde::Serialize;

/// Maximum nesting depth permitted in canonical CBOR values (prevents stack overflow DoS on mobile threads).
pub const MAX_CBOR_DEPTH: usize = 32;

/// Encode any `Serialize` value into strict RFC 8949 §4.2 deterministic CBOR bytes.
pub fn to_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, TypesError> {
    let raw_val = Value::serialized(value)
        .map_err(|e| TypesError::CborEncode(format!("value conversion failed: {e}")))?;
    let canon = canonicalize_value(raw_val, 0)?;
    encode_canonical_value(&canon)
}

/// Non-recursive (iterative) RFC 8949 wire pre-scanner executed BEFORE `ciborium::from_reader`
/// so hostile deeply nested CBOR (e.g. `0x81` repeated 5,000 times) can NEVER stack-overflow
/// a mobile background thread.
fn check_cbor_depth_preparse(bytes: &[u8]) -> Result<(), TypesError> {
    let mut pos: usize = 0;
    let mut frames: Vec<u64> = Vec::new();
    let mut items_at_root: usize = 0;

    while pos < bytes.len() {
        let initial = bytes[pos];
        pos += 1;
        let major = initial >> 5;
        let ai = initial & 0x1f;

        if ai == 31 {
            return Err(TypesError::CborDecode(
                "indefinite-length CBOR items are forbidden in canonical CBOR".to_string(),
            ));
        }

        let arg: u64 = match ai {
            0..=23 => u64::from(ai),
            24 => {
                if pos >= bytes.len() {
                    return Err(TypesError::CborDecode("truncated 1-byte CBOR argument".into()));
                }
                let v = bytes[pos];
                pos += 1;
                u64::from(v)
            }
            25 => {
                if bytes.len() - pos < 2 {
                    return Err(TypesError::CborDecode("truncated 2-byte CBOR argument".into()));
                }
                let v = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
                pos += 2;
                u64::from(v)
            }
            26 => {
                if bytes.len() - pos < 4 {
                    return Err(TypesError::CborDecode("truncated 4-byte CBOR argument".into()));
                }
                let v = u32::from_be_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]);
                pos += 4;
                u64::from(v)
            }
            27 => {
                if bytes.len() - pos < 8 {
                    return Err(TypesError::CborDecode("truncated 8-byte CBOR argument".into()));
                }
                let v = u64::from_be_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                    bytes[pos + 4],
                    bytes[pos + 5],
                    bytes[pos + 6],
                    bytes[pos + 7],
                ]);
                pos += 8;
                v
            }
            _ => {
                return Err(TypesError::CborDecode(format!(
                    "invalid CBOR additional info {ai}"
                )));
            }
        };

        if major == 7 && matches!(ai, 25..=27) {
            return Err(TypesError::FloatForbidden);
        }

        let opened_container = match major {
            0 | 1 | 7 => false,
            2 | 3 => {
                let len = usize::try_from(arg).map_err(|_| {
                    TypesError::CborDecode("CBOR byte/text length overflows usize".into())
                })?;
                if bytes.len() - pos < len {
                    return Err(TypesError::CborDecode("truncated CBOR byte/text string".into()));
                }
                pos += len;
                false
            }
            4 => {
                if arg > 0 {
                    frames.push(arg);
                    true
                } else {
                    false
                }
            }
            5 => {
                if arg > 0 {
                    let count = arg.checked_mul(2).ok_or_else(|| {
                        TypesError::CborDecode("CBOR map item count overflow".into())
                    })?;
                    frames.push(count);
                    true
                } else {
                    false
                }
            }
            6 => {
                frames.push(1);
                true
            }
            _ => false,
        };

        if frames.len() > MAX_CBOR_DEPTH {
            return Err(TypesError::CborDecode(format!(
                "CBOR nesting depth exceeds maximum {MAX_CBOR_DEPTH}"
            )));
        }

        if !opened_container {
            loop {
                match frames.last_mut() {
                    Some(rem) => {
                        *rem -= 1;
                        if *rem == 0 {
                            frames.pop();
                        } else {
                            break;
                        }
                    }
                    None => {
                        items_at_root += 1;
                        break;
                    }
                }
            }
            if frames.is_empty() && pos < bytes.len() {
                return Err(TypesError::CborDecode(format!(
                    "trailing bytes after CBOR item ({} unread)",
                    bytes.len() - pos
                )));
            }
        }
    }

    if !frames.is_empty() || items_at_root != 1 {
        return Err(TypesError::CborDecode(
            "truncated or incomplete CBOR container".into(),
        ));
    }
    Ok(())
}

/// Validate that `bytes` is already strict RFC 8949 §4.2 deterministic CBOR
/// (no floats, no duplicate keys, sorted map keys, shortest ints, no trailing bytes, bounded depth)
/// and return the parsed `ciborium::Value`.
pub fn validate_canonical_cbor(bytes: &[u8]) -> Result<Value, TypesError> {
    if bytes.is_empty() {
        return Err(TypesError::CborDecode("empty CBOR input".to_string()));
    }
    check_cbor_depth_preparse(bytes)?;
    let mut cursor = std::io::Cursor::new(bytes);
    let val: Value = ciborium::from_reader(&mut cursor)
        .map_err(|e| TypesError::CborDecode(format!("CBOR parse error: {e}")))?;
    if cursor.position() as usize != bytes.len() {
        return Err(TypesError::CborDecode(format!(
            "trailing bytes after CBOR item ({} unread)",
            bytes.len() - cursor.position() as usize
        )));
    }
    let canon = canonicalize_value(val, 0)?;
    let reencoded = encode_canonical_value(&canon)?;
    if reencoded.as_slice() != bytes {
        return Err(TypesError::CborDecode(
            "CBOR bytes are not in RFC 8949 §4.2 deterministic canonical form".to_string(),
        ));
    }
    Ok(canon)
}

/// Decode a strict RFC 8949 §4.2 deterministic CBOR byte slice into `T`.
pub fn from_canonical_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, TypesError> {
    let val = validate_canonical_cbor(bytes)?;
    val.deserialized()
        .map_err(|e| TypesError::CborDecode(format!("type deserialization failed: {e}")))
}

fn canonicalize_value(val: Value, depth: usize) -> Result<Value, TypesError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(TypesError::CborDecode(format!(
            "CBOR nesting depth exceeds maximum {MAX_CBOR_DEPTH}"
        )));
    }
    match val {
        Value::Float(_) => Err(TypesError::FloatForbidden),
        Value::Integer(i) => Ok(Value::Integer(i)),
        Value::Bytes(b) => Ok(Value::Bytes(b)),
        Value::Text(s) => Ok(Value::Text(s)),
        Value::Bool(b) => Ok(Value::Bool(b)),
        Value::Null => Ok(Value::Null),
        Value::Tag(tag, inner) => Ok(Value::Tag(
            tag,
            Box::new(canonicalize_value(*inner, depth + 1)?),
        )),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_value(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Map(entries) => {
            let mut encoded_entries: Vec<(Vec<u8>, Value, Value)> =
                Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let ck = canonicalize_value(k, depth + 1)?;
                let cv = canonicalize_value(v, depth + 1)?;
                let key_bytes = encode_canonical_value(&ck)?;
                encoded_entries.push((key_bytes, ck, cv));
            }
            // RFC 8949 §4.2.1: bytewise lexicographic sort of encoded keys
            encoded_entries.sort_by(|a, b| a.0.cmp(&b.0));
            // Reject duplicate keys
            for pair in encoded_entries.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(TypesError::DuplicateCborMapKey);
                }
            }
            let sorted = encoded_entries
                .into_iter()
                .map(|(_, k, v)| (k, v))
                .collect();
            Ok(Value::Map(sorted))
        }
        _ => Err(TypesError::CborEncode("unsupported CBOR value variant".to_string())),
    }
}

/// Deterministic RFC 8949 §4.2 binary encoder for canonicalized `ciborium::Value`.
fn encode_canonical_value(val: &Value) -> Result<Vec<u8>, TypesError> {
    let mut out = Vec::new();
    write_canonical_value(val, 0, &mut out)?;
    Ok(out)
}

fn write_canonical_value(val: &Value, depth: usize, out: &mut Vec<u8>) -> Result<(), TypesError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(TypesError::CborEncode(format!(
            "CBOR nesting depth exceeds maximum {MAX_CBOR_DEPTH}"
        )));
    }
    match val {
        Value::Integer(int) => {
            let n: i128 = (*int).into();
            if n >= 0 {
                let arg = u64::try_from(n)
                    .map_err(|_| TypesError::CborEncode("CBOR uint exceeds u64".into()))?;
                write_type_and_arg(0, arg, out);
            } else {
                // CBOR major type 1 encodes -1 - arg
                let arg = u64::try_from(-1i128 - n)
                    .map_err(|_| TypesError::CborEncode("CBOR negint out of range".into()))?;
                write_type_and_arg(1, arg, out);
            }
        }
        Value::Bytes(bytes) => {
            write_type_and_arg(2, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            let bytes = text.as_bytes();
            write_type_and_arg(3, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        Value::Array(items) => {
            write_type_and_arg(4, items.len() as u64, out);
            for item in items {
                write_canonical_value(item, depth + 1, out)?;
            }
        }
        Value::Map(entries) => {
            write_type_and_arg(5, entries.len() as u64, out);
            for (k, v) in entries {
                write_canonical_value(k, depth + 1, out)?;
                write_canonical_value(v, depth + 1, out)?;
            }
        }
        Value::Tag(tag, inner) => {
            write_type_and_arg(6, *tag, out);
            write_canonical_value(inner, depth + 1, out)?;
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
        Value::Float(_) => return Err(TypesError::FloatForbidden),
        _ => return Err(TypesError::CborEncode("unsupported CBOR variant".to_string())),
    }
    Ok(())
}

/// Write CBOR major type (0..=7) and shortest-form unsigned argument per RFC 8949 §4.2.1.
fn write_type_and_arg(major: u8, arg: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if arg <= 23 {
        out.push(prefix | (arg as u8));
    } else if arg <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(arg as u8);
    } else if arg <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        z_long: u64,
        a: String,
        bb: bool,
    }

    #[test]
    fn deterministic_cbor_sorts_keys_by_encoded_bytes() {
        let s = Sample {
            z_long: 42,
            a: "hi".to_string(),
            bb: true,
        };
        let bytes = to_canonical_cbor(&s).unwrap();
        // Key "a" (0x61 0x61) < "bb" (0x62 0x62 0x62) < "z_long" (0x66 ...)
        // Expected map(3): 0xa3
        assert_eq!(bytes[0], 0xa3);
        assert_eq!(&bytes[1..3], b"\x61a");

        let decoded: Sample = from_canonical_cbor(&bytes).unwrap();
        assert_eq!(decoded, s);
    }

    #[test]
    fn rejects_non_canonical_cbor() {
        // Non-minimal integer: 0x18 0x05 instead of 0x05
        assert!(validate_canonical_cbor(&[0x18, 0x05]).is_err());

        // Indefinite-length map: 0xbf 0xff
        assert!(validate_canonical_cbor(&[0xbf, 0xff]).is_err());

        // Unsorted map keys: {"bb": true, "a": "hi"} -> 0xa2 0x62 'b' 'b' 0xf5 0x61 'a' 0x62 'h' 'i'
        let unsorted = [0xa2, 0x62, b'b', b'b', 0xf5, 0x61, b'a', 0x62, b'h', b'i'];
        assert!(validate_canonical_cbor(&unsorted).is_err());

        // Duplicate map keys: {"a": 1, "a": 2}
        let dup = [0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02];
        assert!(validate_canonical_cbor(&dup).is_err());

        // Floating-point forbidden: f64 1.5
        let float_bytes = [0xfb, 0x3f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(validate_canonical_cbor(&float_bytes).is_err());

        // Trailing bytes rejected
        assert!(validate_canonical_cbor(&[0x05, 0x00]).is_err());

        // Hostile deeply nested CBOR (5,000x nested arrays) rejected cleanly without stack overflow!
        let mut deep_5000 = vec![0x81u8; 5_000];
        deep_5000.push(0x00);
        assert!(validate_canonical_cbor(&deep_5000).is_err());

        // Depth 33 rejected; depth 32 accepted
        let mut deep_33 = vec![0x81u8; MAX_CBOR_DEPTH + 1];
        deep_33.push(0x00);
        assert!(validate_canonical_cbor(&deep_33).is_err());

        let mut deep_32 = vec![0x81u8; MAX_CBOR_DEPTH];
        deep_32.push(0x00);
        assert!(validate_canonical_cbor(&deep_32).is_ok());
    }
}

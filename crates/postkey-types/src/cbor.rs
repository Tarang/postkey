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

/// Encode any `Serialize` value into strict RFC 8949 §4.2 deterministic CBOR bytes.
pub fn to_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, TypesError> {
    let raw_val = Value::serialized(value)
        .map_err(|e| TypesError::CborEncode(format!("value conversion failed: {e}")))?;
    let canon = canonicalize_value(raw_val)?;
    encode_canonical_value(&canon)
}

/// Validate that `bytes` is already strict RFC 8949 §4.2 deterministic CBOR
/// (no floats, no duplicate keys, sorted map keys, shortest ints, no trailing bytes)
/// and return the parsed `ciborium::Value`.
pub fn validate_canonical_cbor(bytes: &[u8]) -> Result<Value, TypesError> {
    if bytes.is_empty() {
        return Err(TypesError::CborDecode("empty CBOR input".to_string()));
    }
    let mut cursor = std::io::Cursor::new(bytes);
    let val: Value = ciborium::from_reader(&mut cursor)
        .map_err(|e| TypesError::CborDecode(format!("CBOR parse error: {e}")))?;
    if cursor.position() as usize != bytes.len() {
        return Err(TypesError::CborDecode(format!(
            "trailing bytes after CBOR item ({} unread)",
            bytes.len() - cursor.position() as usize
        )));
    }
    let canon = canonicalize_value(val)?;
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

fn canonicalize_value(val: Value) -> Result<Value, TypesError> {
    match val {
        Value::Float(_) => Err(TypesError::FloatForbidden),
        Value::Integer(i) => Ok(Value::Integer(i)),
        Value::Bytes(b) => Ok(Value::Bytes(b)),
        Value::Text(s) => Ok(Value::Text(s)),
        Value::Bool(b) => Ok(Value::Bool(b)),
        Value::Null => Ok(Value::Null),
        Value::Tag(tag, inner) => Ok(Value::Tag(tag, Box::new(canonicalize_value(*inner)?))),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_value(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Map(entries) => {
            let mut encoded_entries: Vec<(Vec<u8>, Value, Value)> =
                Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let ck = canonicalize_value(k)?;
                let cv = canonicalize_value(v)?;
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
    write_canonical_value(val, &mut out)?;
    Ok(out)
}

fn write_canonical_value(val: &Value, out: &mut Vec<u8>) -> Result<(), TypesError> {
    match val {
        Value::Integer(int) => {
            let n: i128 = (*int).into();
            if n >= 0 {
                write_type_and_arg(0, n as u64, out);
            } else {
                // CBOR major type 1 encodes -1 - arg
                let arg = (-1i128 - n) as u64;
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
                write_canonical_value(item, out)?;
            }
        }
        Value::Map(entries) => {
            write_type_and_arg(5, entries.len() as u64, out);
            for (k, v) in entries {
                write_canonical_value(k, out)?;
                write_canonical_value(v, out)?;
            }
        }
        Value::Tag(tag, inner) => {
            write_type_and_arg(6, *tag, out);
            write_canonical_value(inner, out)?;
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
    }
}

//! Deterministic CBOR (RFC 8949 §4.2.1) shared by L1, KBS, and the guest.

#[allow(unused_imports)]
// per-module slice of the alloc prelude — not every module needs every item
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::{HippiusTypesError, Result};
use ciborium::value::Value;
use serde::de::DeserializeOwned;
use serde::Serialize;

fn enc(value: &Value) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf)
        .map_err(|e| HippiusTypesError::Cbor(format!("encode: {e}")))?;
    Ok(buf)
}

fn canonicalize(value: &Value) -> Result<Value> {
    Ok(match value {
        Value::Map(entries) => {
            let mut canon: Vec<(Vec<u8>, Value, Value)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let ck = canonicalize(k)?;
                let cv = canonicalize(v)?;
                let kbytes = enc(&ck)?;
                canon.push((kbytes, ck, cv));
            }
            // RFC 8949 §4.2.1: length-first on the ENCODED key, then
            // bytewise. Bytewise-only sorting is wrong for heterogeneous
            // keys whose initial major-type bytes order differently.
            canon.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            for w in canon.windows(2) {
                if w[0].0 == w[1].0 {
                    return Err(HippiusTypesError::Cbor("duplicate map key".into()));
                }
            }
            Value::Map(canon.into_iter().map(|(_, k, v)| (k, v)).collect())
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                out.push(canonicalize(it)?);
            }
            Value::Array(out)
        }
        other => other.clone(),
    })
}

/// Canonical encoding of an arbitrary value.
pub fn to_canonical_vec(value: &Value) -> Result<Vec<u8>> {
    enc(&canonicalize(value)?)
}

/// Canonical encoding of a Serde value.
pub fn encode_canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let value =
        Value::serialized(value).map_err(|e| HippiusTypesError::Cbor(format!("encode: {e}")))?;
    to_canonical_vec(&value)
}

/// Decode only the exact canonical byte image of a typed value. Re-encoding
/// after typed decode also rejects alternate representations accepted by
/// Serde, such as integer arrays for `serde_bytes` fields and ignored tags.
pub fn decode_canonical<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    assert_canonical(bytes)?;
    let value: T = ciborium::de::from_reader(bytes)
        .map_err(|e| HippiusTypesError::Cbor(format!("decode: {e}")))?;
    if encode_canonical(&value)? != bytes {
        return Err(HippiusTypesError::Cbor(
            "not the canonical encoding of its own value".into(),
        ));
    }
    Ok(value)
}

/// Reject `bytes` unless they are already deterministically encoded.
pub fn assert_canonical(bytes: &[u8]) -> Result<()> {
    let value: Value = ciborium::de::from_reader(bytes)
        .map_err(|e| HippiusTypesError::Cbor(format!("decode: {e}")))?;
    let canon = to_canonical_vec(&value)?;
    if canon.as_slice() == bytes {
        Ok(())
    } else {
        Err(HippiusTypesError::Cbor("non-deterministic encoding".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_roundtrip_is_stable() {
        let v = Value::Map(vec![
            (Value::Text("b".into()), Value::Integer(2.into())),
            (Value::Text("a".into()), Value::Integer(1.into())),
        ]);
        let c = to_canonical_vec(&v).unwrap();
        assert_canonical(&c).unwrap();
    }

    #[test]
    fn unsorted_map_is_rejected() {
        let v = Value::Map(vec![
            (Value::Text("b".into()), Value::Integer(2.into())),
            (Value::Text("a".into()), Value::Integer(1.into())),
        ]);
        let mut noncanon = Vec::new();
        ciborium::ser::into_writer(&v, &mut noncanon).unwrap();
        assert!(assert_canonical(&noncanon).is_err());
    }

    #[test]
    fn encoded_map_keys_sort_by_length_then_bytewise() {
        let value = Value::Map(vec![
            (Value::Integer(24.into()), Value::Integer(0.into())),
            (Value::Integer((-1).into()), Value::Integer(1.into())),
        ]);
        assert_eq!(
            to_canonical_vec(&value).unwrap(),
            [0xa2, 0x20, 0x01, 0x18, 0x18, 0x00]
        );
        // The old bytewise-only comparator emitted 24 before -1.
        assert!(assert_canonical(&[0xa2, 0x18, 0x18, 0x00, 0x20, 0x01]).is_err());
    }

    #[test]
    fn non_shortest_and_indefinite_encodings_are_rejected() {
        for bytes in [
            &[0x18, 0x17][..],                   // integer 23, two-byte form
            &[0x58, 0x01, 0x00][..],             // one-byte bstr, two-byte length
            &[0x9f, 0x01, 0xff][..],             // indefinite array
            &[0xbf, 0x61, 0x61, 0x01, 0xff][..], // indefinite map
        ] {
            assert!(assert_canonical(bytes).is_err(), "{bytes:02x?}");
        }
        assert_canonical(&[0x17]).unwrap();
        assert_canonical(&[0x41, 0x00]).unwrap();
        assert_canonical(&[0x81, 0x01]).unwrap();
    }

    #[test]
    fn duplicate_key_is_rejected() {
        let v = Value::Map(vec![
            (Value::Text("a".into()), Value::Integer(1.into())),
            (Value::Text("a".into()), Value::Integer(2.into())),
        ]);
        assert!(to_canonical_vec(&v).is_err());
    }
}

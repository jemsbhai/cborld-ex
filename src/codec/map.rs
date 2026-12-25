//! Map validation for the std-only document codec. Keep entry order intact.
use super::CodecError;
use ciborium::Value;
use std::collections::{BTreeMap, BTreeSet};

fn magnitude(content: &Value) -> Result<&[u8], CodecError> {
    let Value::Bytes(bytes) = content else {
        return Err(CodecError::Cbor("Bignum must contain bytes".into()));
    };
    let padding = bytes.iter().take_while(|&&b| b == 0).count();
    Ok(&bytes[padding..])
}

/// ciborium 0.2.2 converts short definite bignums to integers, but may
/// retain tags for long or indefinite strings. Resolve both representations
/// before extracting the annotation or applying the context registry.
pub(super) fn normalize(value: &mut Value) -> Result<(), CodecError> {
    match value {
        Value::Tag(tag @ (2 | 3), inner) => {
            let magnitude = magnitude(inner)?;
            if magnitude.len() <= 8 {
                // Empty and all-zero strings both yield n = 0. Use i128
                // because major type 1 extends all the way down to -2^64.
                let n = magnitude
                    .iter()
                    .fold(0i128, |n, &b| (n << 8) | i128::from(b));
                *value = Value::from(if *tag == 2 { n } else { -1 - n });
            }
            // Keep larger byte strings intact, including any original
            // padding. Compare only significant bytes below.
        }
        Value::Tag(_, inner) => normalize(inner)?,
        Value::Array(items) => {
            for item in items {
                normalize(item)?;
            }
        }
        Value::Map(entries) => {
            for (key, val) in entries.iter_mut() {
                normalize(key)?;
                normalize(val)?;
            }
            check_keys(entries)?;
        }
        _ => {}
    }
    Ok(())
}

/// Identity of an already normalized key. Borrow scalar data, and use
/// unordered map equality for compound keys without sorting the message.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum Key<'a> {
    Integer(i128),
    Bignum(u64, &'a [u8]),
    Float(u64),
    Text(&'a str),
    Bytes(&'a [u8]),
    Bool(bool),
    Null,
    Tag(u64, Box<Key<'a>>),
    Array(Vec<Key<'a>>),
    Map(BTreeMap<Key<'a>, Key<'a>>),
}

fn identity(value: &Value) -> Result<Key<'_>, CodecError> {
    Ok(match value {
        Value::Integer(i) => Key::Integer((*i).into()),
        Value::Float(f) => Key::Float(if *f == 0.0 { 0 } else { f.to_bits() }),
        Value::Text(s) => Key::Text(s),
        Value::Bytes(b) => Key::Bytes(b),
        Value::Bool(b) => Key::Bool(*b),
        Value::Null => Key::Null,
        Value::Tag(t @ (2 | 3), inner) => Key::Bignum(*t, magnitude(inner)?),
        Value::Tag(t, inner) => Key::Tag(*t, Box::new(identity(inner)?)),
        Value::Array(items) => Key::Array(items.iter().map(identity).collect::<Result<_, _>>()?),
        Value::Map(entries) => Key::Map(
            entries
                .iter()
                .map(|(k, v)| Ok((identity(k)?, identity(v)?)))
                .collect::<Result<_, CodecError>>()?,
        ),
        _ => return Err(CodecError::Cbor("Unsupported map key".into())),
    })
}

pub(super) fn check_keys(entries: &[(Value, Value)]) -> Result<(), CodecError> {
    let mut seen = BTreeSet::new();
    for (key, _) in entries {
        if !seen.insert(identity(key)?) {
            return Err(CodecError::Cbor("Duplicate map key".into()));
        }
    }
    Ok(())
}

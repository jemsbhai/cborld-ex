#![cfg(feature = "std")]
//! Wire fixtures shared byte-for-byte with cbor-ld-ex/tests.

use cborld_ex::codec::{decode, encode, CodecError, ContextRegistry};
use ciborium::Value;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn registry() -> ContextRegistry {
    ContextRegistry::new(
        [("x".into(), 5), ("neg".into(), -1), ("yes".into(), 1)].into(),
        [("code".into(), 0), ("v".into(), -2)].into(),
    )
    .unwrap()
}

#[test]
fn shared_wire_vectors() {
    let registry = registry();
    let mut count = 0;
    for line in include_str!("rfc8949-map-keys.tsv").lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let fields: Vec<_> = line.split('\t').collect();
        let [id, mode, wire, expect, target] = fields[..] else {
            panic!("bad vector {line}");
        };
        let reg = match mode {
            "-" => None,
            "r" => Some(&registry),
            _ => panic!("unknown registry for {id}"),
        };
        match (expect, decode(&unhex(wire), reg)) {
            ("ok", Ok((doc, ann))) => {
                // Re-encode without compression to expose expanded fields.
                assert_eq!(encode(&doc, &ann, None).unwrap(), unhex(target), "{id}");
            }
            ("duplicate", Err(CodecError::Cbor(reason))) if reason == "Duplicate map key" => {}
            ("invalid", Err(_)) => {}
            (_, actual) => panic!("{id}: expected {expect}, got {actual:?}"),
        }
        count += 1;
    }
    assert!(count > 0);
}

#[test]
fn encoder_rejects_collisions() {
    let (_, ann) = decode(&unhex("a119eac4d9eac44100"), None).unwrap();
    let reserved = Value::Tag(2, Box::new(Value::Bytes(vec![0, 0xea, 0xc4])));
    for key in [Value::from(60100), reserved] {
        assert!(encode(&[(key, Value::Null)], &ann, None).is_err());
    }
    let fields = vec![
        (Value::from("x"), Value::Null),
        (Value::from(5), Value::Null),
    ];
    assert!(encode(&fields, &ann, Some(&registry())).is_err());
    let nested = Value::Map(vec![(Value::from(1), Value::Null); 2]);
    assert!(encode(&[(Value::from("x"), nested)], &ann, None).is_err());
}

#[test]
fn padded_negative_beyond_i128_stays_readable() {
    // The locked ciborium version rejects an unpadded 16-byte magnitude
    // above i128::MAX. Do not turn a readable padded key into that form.
    let wire = unhex("a2c35100800000000000000000000000000000000119eac4d9eac44100");
    let (doc, ann) = decode(&wire, None).unwrap();
    let output = encode(&doc, &ann, None).unwrap();
    assert_eq!(decode(&output, None).unwrap(), (doc, ann));
}

#[test]
fn python_negative_bignums_are_readable_and_byte_exact() {
    for magnitude in [
        "7fffffffffffffffffffffffffffffff",
        "80000000000000000000000000000000",
        "ffffffffffffffffffffffffffffffff",
    ] {
        let key = format!("c350{magnitude}");
        let wire = unhex(&format!("a2{key}81{key}19eac4d9eac44100"));
        let (doc, ann) = decode(&wire, None).unwrap();
        let number = Value::Tag(3, Box::new(Value::Bytes(unhex(magnitude))));
        assert_eq!(doc, vec![(number.clone(), Value::Array(vec![number]))]);
        assert_eq!(encode(&doc, &ann, None).unwrap(), wire);
        assert_eq!(
            cborld_ex::codec::encode_preferred(&doc, &ann, None).unwrap(),
            wire
        );
    }
}

#[test]
fn nested_wide_negative_preserves_opaque_bytes_and_text() {
    let key = "c35080000000000000000000000000000000";
    let wire = unhex(&format!(
        "a261768352{key}62c3a9d903e8a101{key}19eac4d9eac44100"
    ));
    let (doc, ann) = decode(&wire, None).unwrap();
    assert_eq!(encode(&doc, &ann, None).unwrap(), wire);
    let segments = unhex(&format!(
        "bf61769f5f41c3515080000000000000000000000000000000ff7f62c3a9ffd903e8a101{key}ff19eac4d9eac44100ff"
    ));
    assert_eq!(decode(&segments, None).unwrap(), (doc, ann));
}

#[test]
fn duplicate_wide_negative_aliases_are_rejected() {
    let mag = "80000000000000000000000000000000";
    for alias in [
        format!("c35100{mag}"),
        format!("c35f50{mag}ff"),
        format!("d8035810{mag}"),
    ] {
        let wire = unhex(&format!("a3c350{mag}01{alias}0219eac4d9eac44100"));
        assert!(matches!(
            decode(&wire, None),
            Err(CodecError::Cbor(reason)) if reason == "Duplicate map key"
        ));
    }
}

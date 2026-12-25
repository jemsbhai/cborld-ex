//! Frozen legacy outputs plus opt-in interchange, also used by the paired probe.
use cborld_ex::annotation::decode_annotation_full;
use cborld_ex::codec;
use cborld_ex::security::{compact, linked, ProvenanceEntry};
use ciborium::Value;

pub fn unhex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn float_case(row: &[&str], peer: Option<&[u8]>) -> Option<Vec<u8>> {
    let &[id, bits, python, rust, preferred] = row else {
        panic!("bad float row")
    };
    let raw = u64::from_str_radix(bits, 16).unwrap();
    let number = f64::from_bits(raw);
    let ann = decode_annotation_full(&[0]).unwrap();
    let fields = [(Value::from("v"), Value::Float(number))];
    assert_eq!(
        codec::encode(&fields, &ann, None).unwrap(),
        unhex(rust),
        "{id}"
    );
    for legacy in [python, rust] {
        let (doc, recovered) = codec::decode(&unhex(legacy), None).unwrap();
        assert_eq!(recovered, ann, "{id}");
        assert_eq!(doc.len(), 1);
        assert_eq!(doc[0].0, fields[0].0);
        let value = doc[0].1.as_float().unwrap();
        if number.is_nan() {
            assert!(value.is_nan());
        } else {
            assert_eq!(value.to_bits(), raw, "{id}");
            assert_eq!(
                codec::encode_preferred(&doc, &recovered, None).unwrap(),
                unhex(preferred),
                "{id}"
            );
        }
    }
    let encoded = codec::encode_preferred(&fields, &ann, None);
    if preferred == "-" {
        assert!(number.is_nan() && peer.is_none());
        assert!(matches!(encoded, Err(codec::CodecError::Cbor(s)) if s.contains("NaN")));
        return None;
    }
    let wire = encoded.unwrap();
    assert_eq!(wire, unhex(preferred), "{id}");
    let incoming = peer.unwrap_or(&wire);
    let (doc, recovered) = codec::decode(incoming, None).unwrap();
    assert_eq!(doc[0].1.as_float().unwrap().to_bits(), raw, "{id}");
    assert_eq!(
        codec::encode_preferred(&doc, &recovered, None).unwrap(),
        incoming,
        "{id}"
    );
    assert_eq!(incoming, wire, "{id}");
    Some(wire)
}

fn grade(profile: &str) -> linked::Grade {
    match profile {
        "standard" => linked::Grade::Standard,
        "audit" => linked::Grade::Audit,
        _ => panic!("unknown grade {profile}"),
    }
}

fn hardened(profile: &str) -> bool {
    match profile {
        "hardened" => true,
        "compact" => false,
        _ => panic!("unknown profile {profile}"),
    }
}

fn chain_case(row: &[&str], peer: Option<&[u8]>) -> Vec<u8> {
    let &[id, profile, t, base, entries, expected] = row else {
        panic!("bad chain row")
    };
    let golden = unhex(expected);
    let incoming = peer.unwrap_or(&golden);
    let rows = entries.split('|').filter(|s| *s != "-").map(|s| {
        let parts: [&str; 8] = s.split(',').collect::<Vec<_>>().try_into().unwrap();
        parts
    });
    let wire = if matches!(profile, "standard" | "audit") {
        let grade = grade(profile);
        assert_eq!((t, base), ("-", "-"));
        let mut created: Vec<_> = rows
            .map(|[tier, op, precision, b, d, a, time, flag]| {
                assert_eq!(precision, "0");
                let correction = (flag != "-").then(|| {
                    let bits: [u8; 3] = flag.as_bytes().try_into().unwrap();
                    bits.map(|bit| match bit {
                        b'0' => false,
                        b'1' => true,
                        _ => panic!("bad correction"),
                    })
                });
                linked::Entry {
                    origin_tier: tier.parse().unwrap(),
                    operator_id: op.parse().unwrap(),
                    b_q: b.parse().unwrap(),
                    d_q: d.parse().unwrap(),
                    a_q: a.parse().unwrap(),
                    timestamp: time.parse().unwrap(),
                    prev_digest: vec![],
                    correction,
                }
            })
            .collect();
        linked::link_entries(&mut created, grade).unwrap();
        let decoded = linked::decode_block(incoming, grade).unwrap();
        linked::verify_chain(&decoded, grade).unwrap();
        assert_eq!(decoded, created, "{id}");
        assert_eq!(
            linked::encode_block(&decoded, grade).unwrap(),
            incoming,
            "{id}"
        );
        linked::encode_block(&created, grade).unwrap()
    } else {
        let hard = hardened(profile);
        let t = t.parse().unwrap();
        let base = base.parse().unwrap();
        let values: Vec<_> = rows
            .map(|[tier, op, precision, b, d, a, time, flag]| {
                assert_eq!(flag, "-");
                ProvenanceEntry {
                    origin_tier: tier.parse().unwrap(),
                    operator_id: op.parse().unwrap(),
                    precision_mode: precision.parse().unwrap(),
                    b_q: b.parse().unwrap(),
                    d_q: d.parse().unwrap(),
                    a_q: a.parse().unwrap(),
                    time_offset: time.parse().unwrap(),
                }
            })
            .collect();
        let chain = compact::decode_chain(incoming, t, hard).unwrap();
        let decoded: Vec<_> = chain
            .entries
            .iter()
            .map(|e| compact::decode_entry(e).unwrap())
            .collect();
        assert_eq!(chain.base_timestamp, base, "{id}");
        assert_eq!(decoded, values, "{id}");
        assert_eq!(
            compact::encode_chain(chain.base_timestamp, &decoded, t, hard).unwrap(),
            incoming,
            "{id}"
        );
        compact::encode_chain(base, &values, t, hard).unwrap()
    };
    assert_eq!(wire, golden, "{id}");
    assert_eq!(incoming, wire, "{id}");
    wire
}

fn invalid_case(row: &[&str]) {
    let &[id, profile, t, reason, raw] = row else {
        panic!("bad invalid row")
    };
    let data = unhex(raw);
    if matches!(profile, "standard" | "audit") {
        let grade = grade(profile);
        let err = linked::decode_block(&data, grade)
            .and_then(|entries| linked::verify_chain(&entries, grade))
            .unwrap_err();
        use linked::Error::*;
        assert!(
            matches!(
                (reason, err),
                ("length", Length { .. })
                    | ("padding", Padding)
                    | ("link-0", Link(0))
                    | ("link-1", Link(1))
                    | ("precision", Precision)
            ),
            "{id}: {err:?}"
        );
    } else {
        let err = compact::decode_chain(&data, t.parse().unwrap(), hardened(profile)).unwrap_err();
        let want = match reason {
            "length" => compact::Error::Length,
            "syndrome" => compact::Error::SyndromeMismatch,
            "digest" => compact::Error::DigestMismatch,
            _ => panic!("unknown reason {reason}"),
        };
        assert_eq!(err, want, "{id}");
    }
}

pub fn verify(kind: &str, line: &str, peer: Option<&[u8]>) -> Option<Vec<u8>> {
    let row: Vec<_> = line.split('\t').collect();
    match kind {
        "float" => float_case(&row, peer),
        "chain" => Some(chain_case(&row, peer)),
        "reject" => {
            assert!(peer.is_none());
            invalid_case(&row);
            None
        }
        _ => panic!("bad case type {kind}"),
    }
}

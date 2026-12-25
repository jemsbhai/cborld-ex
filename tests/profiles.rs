#![cfg(feature = "std")]
#[path = "interop/profiles.rs"]
mod profiles;

use cborld_ex::{annotation::decode_annotation_full, codec};
use ciborium::Value;

#[test]
fn profile_vectors() {
    for (kind, rows, count) in [
        ("float", include_str!("interop/float-width.tsv"), 28),
        ("chain", include_str!("interop/provenance.tsv"), 24),
        ("reject", include_str!("interop/provenance-invalid.tsv"), 12),
    ] {
        let mut ids = std::collections::BTreeSet::new();
        for line in rows.lines().filter(|s| !s.starts_with('#')) {
            let id = line.split('\t').next().unwrap();
            assert!(!id.is_empty() && ids.insert(id));
            profiles::verify(kind, line, None);
        }
        assert_eq!(ids.len(), count, "{kind}");
    }
}

#[test]
fn nested_registry_and_opaque_float32_annotation() {
    let ann = decode_annotation_full(&profiles::unhex("063f59999a3d4ccccd3f000000")).unwrap();
    let reg =
        codec::ContextRegistry::new([("reading".into(), 10)].into(), Default::default()).unwrap();
    let mut fields = vec![
        (
            "zz".into(),
            Value::Array(vec![
                Value::Float(1.5),
                Value::Map(vec![("k".into(), Value::Float(-0.0))]),
            ]),
        ),
        ("reading".into(), Value::Float(65536.0)),
        ("a".into(), Value::Tag(60001, Box::new(Value::Float(1.5)))),
    ];
    let wire = codec::encode_preferred(&fields, &ann, Some(&reg)).unwrap();
    assert_eq!(
        wire,
        profiles::unhex(concat!(
            "a4627a7a82f93e00a1616bf980000afa478000006161d9ea61f93e00",
            "19eac4d9eac44d063f59999a3d4ccccd3f000000"
        ))
    );
    let (doc, recovered) = codec::decode(&wire, Some(&reg)).unwrap();
    assert_eq!(
        codec::encode_preferred(&doc, &recovered, Some(&reg)).unwrap(),
        wire
    );
    fields[2].1 = Value::Tag(60001, Box::new(Value::Array(vec![Value::Float(f64::NAN)])));
    assert!(codec::encode_preferred(&fields, &ann, Some(&reg)).is_err());
}

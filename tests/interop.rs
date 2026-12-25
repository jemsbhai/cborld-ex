#![cfg(feature = "std")]
//! Reconstructed interoperability corpus. See tests/interop for provenance.
#[path = "interop/support.rs"]
mod support;

#[test]
fn interop_121() {
    let mut ids = std::collections::BTreeSet::new();
    for line in include_str!("interop/interop-121.tsv").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let id = line.split('\t').next().unwrap();
        assert!(
            !id.is_empty() && ids.insert(id),
            "empty or duplicate case ID {id:?}"
        );
        support::verify(line, None);
    }
    assert_eq!(ids.len(), 121, "incomplete interoperability corpus");
}

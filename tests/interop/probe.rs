//! Compiled as a temporary example by check.py. No new Cargo targets or dependencies.
mod profiles;
mod support;

use cborld_ex::codec::{decode, encode, CodecError, ContextRegistry};
use std::io::{self, BufRead};

use profiles::unhex;

fn map_case(row: &str, reg: &ContextRegistry, peer: Option<&[u8]>) -> Option<Vec<u8>> {
    let cells: Vec<_> = row.split('\t').collect();
    let [id, mode, hex, outcome, target] = cells[..] else {
        panic!("malformed map case {row}")
    };
    let registry = match mode {
        "r" => Some(reg),
        "-" => None,
        _ => panic!("{id}: unknown registry"),
    };
    match (outcome, decode(&unhex(hex), registry)) {
        ("ok", Ok((fields, ann))) => {
            let wire = encode(&fields, &ann, None).unwrap();
            assert_eq!(wire, unhex(target), "{id}: expanded map");
            if let Some(data) = peer {
                // The sending side has already expanded any registry codes.
                let (doc, annotation) = decode(data, None).unwrap();
                assert_eq!(encode(&doc, &annotation, None).unwrap(), wire, "{id}");
                assert_eq!(wire, data, "{id}: peer bytes");
            }
            Some(wire)
        }
        ("duplicate", Err(CodecError::Cbor(s))) if s == "Duplicate map key" => None,
        ("invalid", Err(_)) => None,
        (_, got) => panic!("{id}: expected {outcome}, got {got:?}"),
    }
}

fn main() {
    let reg = ContextRegistry::new(
        [("x".into(), 5), ("neg".into(), -1), ("yes".into(), 1)].into(),
        [("code".into(), 0), ("v".into(), -2)].into(),
    )
    .unwrap();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.splitn(3, '\t');
        let kind = parts.next().unwrap();
        let other = parts.next().unwrap();
        let row = parts.next().unwrap();
        let id = row.split('\t').next().unwrap();
        let bytes = (other != "-").then(|| unhex(other));
        let peer = bytes.as_deref();
        let out = match kind {
            "interop" => Some(support::verify(row, peer)),
            "map" => map_case(row, &reg, peer),
            "float" | "chain" | "reject" => profiles::verify(kind, row, peer),
            _ => panic!("unknown kind {kind}"),
        };
        let result = match out {
            Some(data) => data.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            None => "-".to_owned(),
        };
        println!("{id}\t{result}");
    }
}

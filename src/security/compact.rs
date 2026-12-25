//! Strict standalone codec for the existing six-byte compact profile.
//! The caller supplies `t` and `hardened` separately. Decoding verifies all
//! applicable checksums. The optional digest requires the `digest` feature.

use super::{
    DecodedChain, ProvenanceEntry, SecurityError, CHAIN_DIGEST_SIZE, CHAIN_HEADER_SIZE,
    MAX_CHAIN_LENGTH, MAX_T, PROVENANCE_ENTRY_SIZE,
};
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Field(SecurityError),
    Opinion,
    Length,
    Count,
    DigestUnavailable,
    DigestMismatch,
    SyndromeMismatch,
}

fn check_format(t: u8, hardened: bool) -> Result<(), Error> {
    if !(1..=MAX_T).contains(&t) {
        return Err(Error::Field(SecurityError::InvalidT(t)));
    }
    if hardened && !cfg!(feature = "digest") {
        return Err(Error::DigestUnavailable);
    }
    Ok(())
}

/// Validate the quantized opinion and encode a single compact entry.
pub fn encode_entry(entry: &ProvenanceEntry) -> Result<[u8; PROVENANCE_ENTRY_SIZE], Error> {
    if entry.b_q.checked_add(entry.d_q).is_none() {
        return Err(Error::Opinion);
    }
    super::encode_provenance_entry(entry).map_err(Error::Field)
}

/// Require a single complete entry, including valid tier and source precision.
pub fn decode_entry(data: &[u8]) -> Result<ProvenanceEntry, Error> {
    if data.len() != PROVENANCE_ENTRY_SIZE {
        return Err(Error::Length);
    }
    let entry = super::decode_provenance_entry(data).map_err(Error::Field)?;
    // The legacy reader extracts fields. Its writer checks their domains.
    encode_entry(&entry)?;
    Ok(entry)
}

/// Encode a compact chain with the legacy wire layout and optional digest.
pub fn encode_chain(
    base_timestamp: u32,
    entries: &[ProvenanceEntry],
    t: u8,
    hardened: bool,
) -> Result<Vec<u8>, Error> {
    check_format(t, hardened)?;
    if entries.len() > MAX_CHAIN_LENGTH {
        return Err(Error::Count);
    }
    let raw = entries
        .iter()
        .map(encode_entry)
        .collect::<Result<Vec<_>, _>>()?;
    #[cfg(feature = "digest")]
    if hardened {
        return super::encode_hardened_chain(base_timestamp, &raw, t).map_err(Error::Field);
    }
    super::encode_provenance_chain(base_timestamp, &raw, t).map_err(Error::Field)
}

/// Decode one exact-length chain. Any digest is checked and removed first.
pub fn decode_chain(data: &[u8], t: u8, hardened: bool) -> Result<DecodedChain, Error> {
    check_format(t, hardened)?;
    let count = *data.get(CHAIN_HEADER_SIZE - 1).ok_or(Error::Length)? as usize;
    let size = CHAIN_HEADER_SIZE + count * PROVENANCE_ENTRY_SIZE + 2 * t as usize;
    if data.len() != size + if hardened { CHAIN_DIGEST_SIZE } else { 0 } {
        return Err(Error::Length);
    }
    #[cfg(feature = "digest")]
    if hardened && !super::verify_chain_digest(data) {
        return Err(Error::DigestMismatch);
    }
    let chain = super::decode_provenance_chain(&data[..size], t).map_err(Error::Field)?;
    for entry in &chain.entries {
        decode_entry(entry)?;
    }
    if chain.syndromes != super::compute_syndromes(&chain.entries, t).map_err(Error::Field)? {
        return Err(Error::SyndromeMismatch);
    }
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security as legacy;

    const ENTRY: ProvenanceEntry = ProvenanceEntry {
        origin_tier: 2,
        operator_id: 15,
        precision_mode: 2,
        b_q: 127,
        d_q: 128,
        a_q: 255,
        time_offset: u16::MAX,
    };

    #[test]
    fn exact_entry_and_field_ranges() {
        let raw = [0xbe, 127, 128, 255, 255, 255];
        assert_eq!(encode_entry(&ENTRY).unwrap(), raw);
        assert_eq!(decode_entry(&raw).unwrap(), ENTRY);
        assert_eq!(decode_entry(&raw[..5]), Err(Error::Length));
        assert_eq!(decode_entry(&[0; 7]), Err(Error::Length));
        for flags in [0xc0, 0x03] {
            let mut invalid = raw;
            invalid[0] = flags;
            let chain = legacy::encode_provenance_chain(0, &[invalid], 1).unwrap();
            assert!(matches!(
                decode_chain(&chain, 1, false),
                Err(Error::Field(_))
            ));
        }
        let invalid = ProvenanceEntry { b_q: 128, ..ENTRY };
        assert_eq!(encode_chain(0, &[invalid], 1, false), Err(Error::Opinion));
    }

    #[test]
    fn structural_chain_matches_legacy_and_checks_all_syndromes() {
        for t in 1..=MAX_T {
            let raw = legacy::encode_provenance_entry(&ENTRY).unwrap();
            let mut data = encode_chain(u32::MAX, &[ENTRY], t, false).unwrap();
            assert_eq!(
                data,
                legacy::encode_provenance_chain(u32::MAX, &[raw], t).unwrap()
            );
            assert_eq!(decode_chain(&data, t, false).unwrap().entries, [raw]);
            for n in 0..data.len() {
                assert_eq!(decode_chain(&data[..n], t, false), Err(Error::Length));
            }
            *data.last_mut().unwrap() ^= 1;
            assert_eq!(decode_chain(&data, t, false), Err(Error::SyndromeMismatch));
            data.push(0);
            assert_eq!(decode_chain(&data, t, false), Err(Error::Length));
        }
    }

    #[test]
    fn check_count_and_format_before_allocation() {
        for t in [0, MAX_T + 1] {
            assert!(encode_chain(0, &[], t, false).is_err());
            assert!(decode_chain(&[], t, false).is_err());
        }
        for n in [0, 255] {
            let wire = encode_chain(0, &[ENTRY; 255][..n], 1, false).unwrap();
            assert_eq!(decode_chain(&wire, 1, false).unwrap().entries.len(), n);
        }
        assert_eq!(encode_chain(0, &[ENTRY; 256], 1, false), Err(Error::Count));
    }

    #[cfg(feature = "digest")]
    #[test]
    fn hardened_checks_both_digest_and_syndromes() {
        let raw = encode_entry(&ENTRY).unwrap();
        let mut data = encode_chain(42, &[ENTRY], 2, true).unwrap();
        assert_eq!(data, legacy::encode_hardened_chain(42, &[raw], 2).unwrap());
        assert_eq!(decode_chain(&data, 2, true).unwrap().entries, [raw]);
        assert_eq!(decode_chain(&data, 2, false), Err(Error::Length));
        *data.last_mut().unwrap() ^= 1;
        assert_eq!(decode_chain(&data, 2, true), Err(Error::DigestMismatch));
        let mut bad = encode_chain(42, &[ENTRY], 2, false).unwrap();
        *bad.last_mut().unwrap() ^= 1;
        bad.extend(legacy::compute_chain_digest(&bad));
        assert_eq!(decode_chain(&bad, 2, true), Err(Error::SyndromeMismatch));
    }

    #[cfg(not(feature = "digest"))]
    #[test]
    fn hardened_requires_digest_support() {
        assert_eq!(encode_chain(0, &[], 1, true), Err(Error::DigestUnavailable));
        assert_eq!(decode_chain(&[], 1, true), Err(Error::DigestUnavailable));
    }
}

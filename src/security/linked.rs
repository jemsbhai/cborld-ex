//! Standalone linked provenance blocks compatible with Python (§§4.7.5 and 9.4).
//!
//! Select the grade explicitly for the entire chain. The compact format in
//! the parent module has separate framing and field semantics. Plain codecs
//! preserve supplied links. Creation and verification require `digest`.

use super::MAX_CHAIN_LENGTH;
use crate::bitpack::{BitReader, BitWriter};
use alloc::vec::Vec;

/// All entries in one chain must use the same digest width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grade {
    Standard,
    Audit,
}

impl Grade {
    pub const fn digest_size(self) -> usize {
        match self {
            Self::Standard => 8,
            Self::Audit => 16,
        }
    }

    pub const fn entry_size(self) -> usize {
        8 + self.digest_size()
    }
}

/// The opinion always uses Q8. Uncertainty is derived as 255 − b_q − d_q.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub origin_tier: u8,
    pub operator_id: u8,
    pub b_q: u8,
    pub d_q: u8,
    pub a_q: u8,
    /// Absolute seconds since the Unix epoch.
    pub timestamp: u32,
    pub prev_digest: Vec<u8>,
    /// Residual correction bits in belief, disbelief, base-rate order.
    /// Raw entries carry only the presence flag. Their decoder uses an
    /// all-zero triple for a set flag until the block trailer is read.
    pub correction: Option<[bool; 3]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length {
        expected: usize,
        got: usize,
    },
    Count(usize),
    OriginTier(u8),
    OperatorId(u8),
    Precision,
    Opinion,
    CorrectionRequiresBlock,
    Padding,
    /// Zero-based index of the first inconsistent link, including the origin.
    Link(usize),
}

fn check_length(data: &[u8], expected: usize) -> Result<(), Error> {
    if data.len() != expected {
        return Err(Error::Length {
            expected,
            got: data.len(),
        });
    }
    Ok(())
}

fn check_count(n: usize) -> Result<(), Error> {
    if n > MAX_CHAIN_LENGTH {
        return Err(Error::Count(n));
    }
    Ok(())
}

impl Entry {
    fn validate(&self) -> Result<(), Error> {
        if self.origin_tier > 2 {
            return Err(Error::OriginTier(self.origin_tier));
        }
        if self.operator_id > 15 {
            return Err(Error::OperatorId(self.operator_id));
        }
        if self.b_q.checked_add(self.d_q).is_none() {
            return Err(Error::Opinion);
        }
        Ok(())
    }

    fn append(&self, out: &mut Vec<u8>, grade: Grade, block: bool) -> Result<(), Error> {
        self.validate()?;
        check_length(&self.prev_digest, grade.digest_size())?;
        if !block && self.correction.is_some_and(|bits| bits != [false; 3]) {
            return Err(Error::CorrectionRequiresBlock);
        }
        let flags =
            (self.origin_tier << 6) | (self.operator_id << 2) | u8::from(self.correction.is_some());
        out.extend([flags, self.b_q, self.d_q, self.a_q]);
        out.extend(self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.prev_digest);
        Ok(())
    }
}

/// Encode a fixed-width entry. Use `encode_block` for nonzero correction bits.
pub fn encode_entry(entry: &Entry, grade: Grade) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(grade.entry_size());
    entry.append(&mut out, grade, false)?;
    Ok(out)
}

/// Read one fixed-width entry, preserving the correction flag.
pub fn decode_entry(data: &[u8], grade: Grade) -> Result<Entry, Error> {
    check_length(data, grade.entry_size())?;
    let flags = data[0];
    if flags & 2 != 0 {
        return Err(Error::Precision);
    }
    let entry = Entry {
        origin_tier: flags >> 6,
        operator_id: (flags >> 2) & 15,
        b_q: data[1],
        d_q: data[2],
        a_q: data[3],
        timestamp: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        prev_digest: data[8..].to_vec(),
        correction: (flags & 1 != 0).then_some([false; 3]),
    };
    entry.validate()?;
    Ok(entry)
}

/// Concatenate raw entries, without a count or correction trailer.
pub fn encode_chain(entries: &[Entry], grade: Grade) -> Result<Vec<u8>, Error> {
    check_count(entries.len())?;
    let mut out = Vec::with_capacity(entries.len() * grade.entry_size());
    for entry in entries {
        entry.append(&mut out, grade, false)?;
    }
    Ok(out)
}

/// Decode exactly `count` raw entries.
pub fn decode_chain(data: &[u8], count: usize, grade: Grade) -> Result<Vec<Entry>, Error> {
    check_count(count)?;
    check_length(data, count * grade.entry_size())?;
    data.chunks_exact(grade.entry_size())
        .map(|row| decode_entry(row, grade))
        .collect()
}

/// Encode a one-byte count, fixed entries and MSB-first correction triples.
pub fn encode_block(entries: &[Entry], grade: Grade) -> Result<Vec<u8>, Error> {
    check_count(entries.len())?;
    let mut out = Vec::with_capacity(1 + entries.len() * grade.entry_size());
    out.push(entries.len() as u8);
    // At most 255 triples (765 bits) fit in the 2048-bit writer.
    let mut trailer = BitWriter::new();
    for entry in entries {
        entry.append(&mut out, grade, true)?;
        if let Some(bits) = entry.correction {
            for bit in bits {
                trailer.write(u32::from(bit), 1);
            }
        }
    }
    out.extend_from_slice(trailer.as_bytes());
    Ok(out)
}

/// Decode an entire block, checking its exact length and zero padding.
pub fn decode_block(data: &[u8], grade: Grade) -> Result<Vec<Entry>, Error> {
    let &count = data.first().ok_or(Error::Length {
        expected: 1,
        got: 0,
    })?;
    let end = 1 + count as usize * grade.entry_size();
    if data.len() < end {
        return Err(Error::Length {
            expected: end,
            got: data.len(),
        });
    }
    let mut entries = decode_chain(&data[1..end], count as usize, grade)?;
    let corrected = entries.iter().filter(|e| e.correction.is_some()).count();
    check_length(data, end + (3 * corrected + 7) / 8)?;
    let mut trailer = BitReader::new(&data[end..]);
    for bits in entries.iter_mut().filter_map(|e| e.correction.as_mut()) {
        for bit in bits {
            *bit = trailer.read(1) != 0;
        }
    }
    if trailer.read(trailer.remaining() as u8) != 0 {
        return Err(Error::Padding);
    }
    Ok(entries)
}

/// Compute a link over one serialized fixed-width entry, including its
/// correction flag. The count and separate correction trailer are excluded.
#[cfg(feature = "digest")]
pub fn entry_digest(raw: &[u8], grade: Grade) -> Result<Vec<u8>, Error> {
    use sha2::{Digest, Sha256};
    check_length(raw, grade.entry_size())?;
    Ok(Sha256::digest(raw)[..grade.digest_size()].to_vec())
}

#[cfg(feature = "digest")]
fn next_link(entry: &Entry, grade: Grade) -> Result<Vec<u8>, Error> {
    let mut raw = Vec::with_capacity(grade.entry_size());
    entry.append(&mut raw, grade, true)?;
    entry_digest(&raw, grade)
}

/// Replace all links, beginning with the zero sentinel. Empty digest
/// placeholders are allowed here. Validate the entire input before mutation.
#[cfg(feature = "digest")]
pub fn link_entries(entries: &mut [Entry], grade: Grade) -> Result<(), Error> {
    check_count(entries.len())?;
    for entry in entries.iter() {
        entry.validate()?;
        if !entry.prev_digest.is_empty() {
            check_length(&entry.prev_digest, grade.digest_size())?;
        }
    }
    let mut prev = alloc::vec![0; grade.digest_size()];
    for entry in entries {
        entry.prev_digest = prev;
        prev = next_link(entry, grade)?;
    }
    Ok(())
}

/// Check the origin sentinel and each subsequent link in order.
#[cfg(feature = "digest")]
pub fn verify_chain(entries: &[Entry], grade: Grade) -> Result<(), Error> {
    check_count(entries.len())?;
    let mut expected = alloc::vec![0; grade.digest_size()];
    for (i, entry) in entries.iter().enumerate() {
        check_length(&entry.prev_digest, grade.digest_size())?;
        if entry.prev_digest != expected {
            return Err(Error::Link(i));
        }
        expected = next_link(entry, grade)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const GRADES: [Grade; 2] = [Grade::Standard, Grade::Audit];

    fn sample(grade: Grade) -> Entry {
        Entry {
            origin_tier: 1,
            operator_id: 2,
            b_q: 200,
            d_q: 30,
            a_q: 128,
            timestamp: 1_710_230_400,
            prev_digest: vec![0; grade.digest_size()],
            correction: None,
        }
    }

    #[test]
    fn raw_entries_preserve_supplied_bytes_and_correction_flag() {
        for grade in GRADES {
            let mut first = sample(grade);
            first.correction = Some([false; 3]);
            let mut last = sample(grade);
            last.prev_digest.fill(0x5a);
            last.timestamp = u32::MAX;
            let entries = [first, last];
            let data = encode_chain(&entries, grade).unwrap();
            assert_eq!(data.len(), 2 * grade.entry_size());
            assert_eq!(&data[..8], &[0x49, 200, 30, 128, 0x65, 0xf0, 0x0b, 0x80]);
            assert_eq!(decode_chain(&data, 2, grade).unwrap(), entries);
            assert!(decode_chain(&data, 1, grade).is_err());
            assert!(decode_chain(&data, usize::MAX, grade).is_err());
            assert!(decode_entry(&data, grade).is_err());
        }
    }

    #[test]
    fn correction_bits_require_a_block() {
        for grade in GRADES {
            let mut entries = vec![sample(grade); 4];
            entries[0].correction = Some([true, false, true]);
            entries[2].correction = Some([false, true, false]);
            assert_eq!(
                encode_entry(&entries[0], grade),
                Err(Error::CorrectionRequiresBlock)
            );
            assert_eq!(
                encode_chain(&entries, grade),
                Err(Error::CorrectionRequiresBlock)
            );
            let block = encode_block(&entries, grade).unwrap();
            assert_eq!(block.last(), Some(&0xa8));
            assert_eq!(decode_block(&block, grade).unwrap(), entries);
            entries[3].correction = Some([true; 3]);
            let block = encode_block(&entries, grade).unwrap();
            assert!(block.ends_with(&[0xab, 0x80]));
            assert_eq!(decode_block(&block, grade).unwrap(), entries);
        }
    }

    #[test]
    fn exact_framing_and_zero_padding() {
        for grade in GRADES {
            let mut row = sample(grade);
            row.correction = Some([false; 3]);
            let mut data = encode_block(&[row], grade).unwrap();
            for len in 0..data.len() {
                assert!(decode_block(&data[..len], grade).is_err());
            }
            *data.last_mut().unwrap() |= 1;
            assert_eq!(decode_block(&data, grade), Err(Error::Padding));
            data.push(0);
            assert!(matches!(
                decode_block(&data, grade),
                Err(Error::Length { .. })
            ));
            assert!(decode_block(&[0, 0], grade).is_err());
            assert_eq!(encode_block(&[], grade).unwrap(), [0]);
            assert!(decode_block(&[0], grade).unwrap().is_empty());
            assert!(decode_chain(&[], 0, grade).unwrap().is_empty());
        }
    }

    #[test]
    fn count_bound_includes_255_corrected_entries() {
        let grade = Grade::Audit;
        let mut row = sample(grade);
        row.correction = Some([true; 3]);
        let mut rows = vec![row; 255];
        let data = encode_block(&rows, grade).unwrap();
        assert_eq!(data.len(), 1 + 255 * 24 + 96);
        assert_eq!(decode_block(&data, grade).unwrap(), rows);
        rows.push(sample(grade));
        assert_eq!(encode_block(&rows, grade), Err(Error::Count(256)));
        assert_eq!(encode_chain(&rows, grade), Err(Error::Count(256)));
    }

    #[test]
    fn reject_invalid_fields_and_digest_widths() {
        for grade in GRADES {
            let mut row = sample(grade);
            let mut data = encode_entry(&row, grade).unwrap();
            data[0] |= 2;
            assert_eq!(decode_entry(&data, grade), Err(Error::Precision));
            data[0] = 0xc0;
            assert_eq!(decode_entry(&data, grade), Err(Error::OriginTier(3)));
            data[0] = 0;
            data[2] = 56;
            assert_eq!(decode_entry(&data, grade), Err(Error::Opinion));
            row.origin_tier = 3;
            assert_eq!(encode_entry(&row, grade), Err(Error::OriginTier(3)));
            row.origin_tier = 2;
            row.operator_id = 16;
            assert_eq!(encode_entry(&row, grade), Err(Error::OperatorId(16)));
            row.operator_id = 15;
            row.d_q = 56;
            assert_eq!(encode_entry(&row, grade), Err(Error::Opinion));
            row.d_q = 55;
            assert!(encode_entry(&row, grade).is_ok());
            row.prev_digest.push(0);
            assert!(encode_entry(&row, grade).is_err());
            row.prev_digest.clear();
            assert!(encode_entry(&row, grade).is_err());
        }
    }

    #[cfg(feature = "digest")]
    #[test]
    fn links_match_python_entry_digests() {
        // Captured with Python encode_provenance_entry and compute_entry_digest.
        let samples: [(Grade, &[u8]); 2] = [
            (
                Grade::Standard,
                &[0xc1, 0x66, 0xf8, 0xef, 0xac, 0x55, 0x06, 0x9c],
            ),
            (
                Grade::Audit,
                &[
                    0xcd, 0x90, 0x34, 0x42, 0x1d, 0xc4, 0x05, 0xfd, 0x0d, 0xad, 0xbb, 0xda, 0x6d,
                    0x5f, 0xff, 0x3e,
                ],
            ),
        ];
        for (grade, expected) in samples {
            let mut entries = vec![sample(grade); 3];
            entries[0].correction = Some([true, false, true]);
            entries[1].timestamp += 1;
            entries[2].timestamp += 2;
            for row in &mut entries {
                row.prev_digest.clear();
            }
            link_entries(&mut entries, grade).unwrap();
            assert_eq!(entries[0].prev_digest, vec![0; grade.digest_size()]);
            assert_eq!(entries[1].prev_digest, expected);
            let block = encode_block(&entries, grade).unwrap();
            let read = decode_block(&block, grade).unwrap();
            assert_eq!(read, entries);
            verify_chain(&read, grade).unwrap();
            entries[1].a_q = 64;
            assert_eq!(verify_chain(&entries, grade), Err(Error::Link(2)));
            entries[0].prev_digest[0] = 1;
            assert_eq!(verify_chain(&entries, grade), Err(Error::Link(0)));
            verify_chain(&[], grade).unwrap();
        }
    }

    #[cfg(feature = "digest")]
    #[test]
    fn linking_rejects_malformed_input_before_mutation() {
        let grade = Grade::Standard;
        let mut entries = vec![sample(grade); 2];
        entries[0].prev_digest.fill(99);
        entries[1].prev_digest.pop();
        let before = entries.clone();
        assert!(link_entries(&mut entries, grade).is_err());
        assert_eq!(entries, before);
        assert!(entry_digest(&[0; 24], grade).is_err());
    }
}

//! Compatibility for the dynamic Value reader in ciborium 0.2.2.
use ciborium_ll::{Decoder, Encoder, Header};

/// Definite tag 3 magnitudes in 2^127..2^128 exceed the reader's i128
/// conversion. Present those same bytes as a segmented byte string on a
/// single internal retry. The ordinary Value writer still emits a definite
/// string without extra padding. No output encoding or private tag is added.
///
/// Let ciborium-ll consume headers and entire strings. Only the immediately
/// preceding tag matters. Leave map structure, nesting and validation to
/// the normal decoder. On any low-level failure keep the original error.
pub(super) fn segment_wide_negatives(data: &[u8]) -> Option<Vec<u8>> {
    let mut input = Decoder::from(data);
    let mut scratch = [0u8; 1024];
    let mut output = Vec::new();
    let mut copied = 0;
    let mut negative = false;
    while input.offset() < data.len() {
        let start = input.offset();
        let header = input.pull().ok()?;
        match header {
            Header::Bytes(len) => {
                let body = input.offset();
                let mut segments = input.bytes(len);
                while let Some(mut segment) = segments.pull().ok()? {
                    while segment.pull(&mut scratch).ok()?.is_some() {}
                }
                if negative && len == Some(16) && *data.get(body)? >= 0x80 {
                    let end = input.offset();
                    output.extend_from_slice(data.get(copied..start)?);
                    Encoder::from(&mut output)
                        .bytes(data.get(body..end)?, 8)
                        .ok()?;
                    copied = end;
                }
            }
            Header::Text(len) => {
                let mut segments = input.text(len);
                while let Some(mut segment) = segments.pull().ok()? {
                    while segment.pull(&mut scratch).ok()?.is_some() {}
                }
            }
            _ => {}
        }
        negative = matches!(header, Header::Tag(3));
    }
    if copied == 0 {
        return None;
    }
    output.extend_from_slice(data.get(copied..)?);
    Some(output)
}

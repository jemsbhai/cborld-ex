# Changelog

## 0.3.0 — 2026-11-30

Parity release. A 121-case cross-validation suite against the Python
reference implementation (cbor-ld-ex 0.3.0) drove five fixes; all
annotation encodings (every tier and precision mode), temporal
extensions, and multinomial payloads are now byte-identical between
the two implementations.

- **Symmetric clamping** in `quantize_binomial`, per FORMAL_MODEL
  §4.2: on overflow, the component with the larger fractional part is
  decremented, with the base rate's parity breaking exact ties.
  Replaces the previous always-decrement-disbelief rule.
- **Rounding**: quantization now rounds half-to-even on the exact
  f64 product, matching Python's `round()`. Previously ties rounded
  away from zero and diverged by one quantum on exact .5 products.
- **Float32 precision mode (0b10)** is now a true float passthrough
  (`quantize_binomial_f32`, `encode_opinion_f32`,
  `decode_opinion_f32`), byte-identical to Python's `>fff` encoding.
  The previous path panicked on a shift overflow in debug builds and
  lossy-converted through u16 fixed point. Integer entry points now
  return `OpinionError::Precision32IsFloat` at precision 32.
- **Delta mode (0b11)** implemented per §7.6:
  `PrecisionMode::Delta8`, `encode_delta_bytes` /
  `decode_delta_bytes` (signed int8 pair, range-checked), and full
  annotation encode/decode support. Previously 0b11 was `Reserved`
  and Python delta annotations could not be decoded.
- **Multinomial opinions** (§4.4) implemented:
  `quantize_multinomial` (integer simplex projection),
  `encode_multinomial_bytes` / `decode_multinomial_bytes`
  (bit-packed). Previously only the header flag existed.
- `Annotation.opinion` is now `Option<OpinionPayload>`
  (`Quantized` / `Float` / `Delta`), mirroring the Python
  implementation's mode-dependent opinion value. Encoding a payload
  that does not match the header precision mode returns
  `AnnotationError::OpinionModeMismatch`.
- 363 tests (25 new). Known remaining differences from the Python
  implementation, both by design: document-level float width follows
  the CBOR library's preferred serialization, and provenance chains
  use this crate's compact syndrome-based format rather than
  FORMAL_MODEL §9.4.

## 0.2.0 — 2026-11-25

- CBOR tag and annotation term ID cut over from the unregistered
  60000 to **60100**, registered with IANA on 2026-11-25 under First
  Come First Served (60000 belongs to an unrelated Intel TEE use).

## 0.1.0 — 2026-03-24

- Initial release: tiered annotation headers, quantized Subjective
  Logic opinions at 8/16-bit precision, temporal extensions,
  provenance chains with GF(2^8) syndrome tamper localization,
  transport wrappers, `no_std` support.

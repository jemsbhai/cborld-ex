# cborld-ex

**Compact Binary Linked Data with Semantic Reasoning for Constrained IoT Networks**

A Rust implementation of [CBOR-LD-ex](https://github.com/jemsbhai/cbor-ld-ex), providing bit-packed Subjective Logic annotations for constrained IoT devices.

## Features

- **Bit-packed headers** — 1-byte (Tier 1) to 4-byte (Tier 2/3) annotation headers
- **Opinions** — 8-bit or 16-bit integer quantization, float32 values and signed 8-bit deltas
- **Integer quantization** — Binomial belief, disbelief and uncertainty sum to 2ⁿ−1 for 8-bit and 16-bit precision
- **`no_std` support** — Compile checks cover bare-metal ARM and WebAssembly targets
- **Python interoperability** — The November 2026 comparison reported 121 cases. The [reconstructed suite and additional wire tests](tests/interop/README.md) check annotations, temporal extensions, multinomials, map keys and the optional profiles below.
- **Optional wire profiles** — Use `codec::encode_preferred` for exact-width document floats. Select `security::linked` or `security::compact` for standalone provenance. Existing writers keep their defaults.

## Design Axioms

1. **Backward Compatibility**: Every CBOR-LD-ex message is a valid CBOR-LD message
2. **Algebraic Closure**: Every annotation operation produces a valid annotation
3. **Integer quantization** — b̂ + d̂ + û = 2ⁿ−1 for 8-bit and 16-bit precision (Theorem 1)

## Usage

```toml
[dependencies]
cborld-ex = "0.3"
```

```rust
use cborld_ex::header::*;
use cborld_ex::opinion::*;

// Encode a Tier 1 annotation: compliant, 85% belief, 8-bit precision
let header = Header::Tier1(Tier1Header {
    compliance_status: ComplianceStatus::Compliant,
    delegation_flag: false,
    has_opinion: true,
    precision_mode: PrecisionMode::Bits8,
});

let q = quantize_binomial(0.85, 0.05, 0.10, 0.50, 8).unwrap();
// q.belief = 217, q.disbelief = 13, q.uncertainty = 25 (derived), q.base_rate = 128
// The Tier 1 header and 8-bit opinion use four bytes together.
```

## Integer interoperability

The document codec accepts negative bignums across the signed 128-bit
boundary. With stock ciborium 0.2.2 the dynamic reader rejects a definite
16-byte tag 3 magnitude with its high bit set. On a semantic error the
codec can retry once with just those magnitudes segmented in memory using
the public ciborium-ll API. It keeps the original magnitude, checks map
keys as usual and writes ordinary definite byte strings. The retry costs
an extra scan and a temporary buffer for affected documents.

## Rust version

Rust 1.70 supports all feature combinations with the checked-in Cargo.lock.
Run `cargo test --locked` to reproduce that resolution. A consuming
application uses its own lockfile. Use Rust 1.81 or later for packaging
and fresh default builds. The current resolution selects half 2.7.1,
which requires Rust 1.81. For Rust 1.70, resolve and
commit compatible versions in the application as well. This repository
tests half 2.4.1, proc-macro2 1.0.106, quote 1.0.44, syn 2.0.114,
unicode-ident 1.0.22 and the serde family at 1.0.228.

## Feature Flags

| Flag | Default | Description |
|------|---------|-------------|
| `std` | ✓ | Full standard library support |
| `alloc` | ✓ (via `std`) | Heap allocation for `no_std` + allocator |
| `digest` | ✓ (via `std`) | SHA-256 chain digests without requiring `alloc` |

For bare-metal `no_std` builds, set `default-features = false`.

## Companion Projects

- **[cbor-ld-ex](https://pypi.org/project/cbor-ld-ex/)** — Python reference implementation (PyPI)
- **[jsonld-ex](https://pypi.org/project/jsonld-ex/)** — JSON-LD extensions with compliance algebra (PyPI)

## References

- Jøsang, A. (2016). *Subjective Logic*. Springer.
- RFC 8949: Concise Binary Object Representation (CBOR)
- Syed, M. et al. (2026). A Compliance Algebra. Working paper.

## License

MIT

//! Shared by the native test and the cross-language probe.
use cborld_ex::annotation::{decode_annotation_full, encode_annotation_full, Annotation};
use cborld_ex::codec;
use cborld_ex::header::{
    ComplianceStatus, Header, OperatorId, PrecisionMode, Tier1Header, Tier2Header, Tier3Header,
};
use cborld_ex::opinion::{
    decode_multinomial_bytes, encode_multinomial_bytes, quantize_binomial, quantize_binomial_f32,
    quantize_multinomial, OpinionPayload, QuantizedMultinomial,
};
use cborld_ex::temporal::{ExtensionBlock, TemporalBlock, Trigger};
use ciborium::Value;
use std::{fmt::Debug, str::FromStr};

fn numbers<T: FromStr>(s: &str) -> Vec<T>
where
    T::Err: Debug,
{
    s.split(',').map(|v| v.parse().unwrap()).collect()
}

fn fields<T: FromStr + Debug, const N: usize>(s: &str) -> [T; N]
where
    T::Err: Debug,
{
    numbers(s).try_into().expect("wrong number of components")
}

fn header(tier: &str, status: &str, delegated: &str, mode: &str, metadata: &str) -> Header {
    let compliance_status = ComplianceStatus::from_bits(status.parse().unwrap()).unwrap();
    let delegation_flag = match delegated {
        "0" => false,
        "1" => true,
        _ => panic!("bad delegation flag {delegated}"),
    };
    let has_opinion = mode != "-";
    let precision_mode = match mode {
        "8" | "-" => PrecisionMode::Bits8,
        "16" => PrecisionMode::Bits16,
        "32" => PrecisionMode::Bits32,
        "d" => PrecisionMode::Delta8,
        _ => panic!("bad mode {mode}"),
    };
    match tier {
        "1" => {
            assert_eq!(metadata, "-");
            Header::Tier1(Tier1Header {
                compliance_status,
                delegation_flag,
                has_opinion,
                precision_mode,
            })
        }
        "2" => {
            let [op, reasoning_context, context_version, sub_tier_depth, source_count] =
                fields(metadata);
            Header::Tier2(Tier2Header {
                compliance_status,
                delegation_flag,
                has_opinion,
                precision_mode,
                operator_id: OperatorId::from_bits(op).unwrap(),
                reasoning_context,
                context_version,
                has_multinomial: false,
                sub_tier_depth,
                source_count,
            })
        }
        "3" => {
            let [op, reasoning_context, sub_tier_depth] = fields(metadata);
            Header::Tier3(Tier3Header {
                compliance_status,
                delegation_flag,
                has_opinion,
                precision_mode,
                operator_id: OperatorId::from_bits(op).unwrap(),
                reasoning_context,
                has_extended_context: false,
                has_provenance_chain: false,
                has_multinomial: false,
                has_trust_info: false,
                sub_tier_depth,
            })
        }
        _ => panic!("bad tier {tier}"),
    }
}

fn opinion(mode: &str, data: &str) -> Option<OpinionPayload> {
    match mode {
        "-" => {
            assert_eq!(data, "-");
            None
        }
        "d" => {
            let [b, d] = fields(data);
            Some(OpinionPayload::Delta(b, d))
        }
        "32" => {
            let [b, d, u, a] = fields(data);
            Some(OpinionPayload::Float(
                quantize_binomial_f32(b, d, u, a).unwrap(),
            ))
        }
        _ => {
            let [b, d, u, a] = fields(data);
            Some(OpinionPayload::Quantized(
                quantize_binomial(b, d, u, a, mode.parse().unwrap()).unwrap(),
            ))
        }
    }
}

fn extensions(time: &str, events: &str) -> Option<ExtensionBlock> {
    let temporal = (time != "-").then(|| {
        let [decay_fn, half_life_encoded] = fields(time);
        TemporalBlock {
            decay_fn,
            half_life_encoded,
        }
    });
    let triggers = (events != "-").then(|| {
        events
            .split('|')
            .map(|item| {
                let [trigger_type, parameter] = fields(item);
                Trigger {
                    trigger_type,
                    parameter,
                }
            })
            .collect()
    });
    (temporal.is_some() || triggers.is_some()).then_some(ExtensionBlock { temporal, triggers })
}

fn f32_wire(v: f64) -> f64 {
    f64::from(v as f32)
}

// The last component is omitted. Reconstruct it using only the transmitted values.
fn rounded_components(values: &mut [f64], uncertainty: f64) {
    let (last, sent) = values.split_last_mut().unwrap();
    for v in sent.iter_mut() {
        *v = f32_wire(*v);
    }
    *last = 1.0 - sent.iter().sum::<f64>() - uncertainty;
}

fn multinomial(id: &str, precision: u8, data: &str, golden: &[u8], peer: Option<&[u8]>) -> Vec<u8> {
    let parts: Vec<_> = data.split('|').collect();
    let [b, u, a] = parts[..] else {
        panic!("{id}: malformed multinomial")
    };
    let mut q =
        quantize_multinomial(&numbers(b), u.parse().unwrap(), &numbers(a), precision).unwrap();
    let wire = encode_multinomial_bytes(&q, precision).unwrap();
    assert_eq!(wire, golden, "{id}: multinomial payload");
    if let QuantizedMultinomial::Float {
        beliefs,
        uncertainty,
        base_rates,
    } = &mut q
    {
        *uncertainty = f32_wire(*uncertainty);
        rounded_components(beliefs, *uncertainty);
        rounded_components(base_rates, 0.0);
    }
    let incoming = peer.unwrap_or(golden);
    let decoded = decode_multinomial_bytes(incoming, precision).unwrap();
    assert_eq!(decoded, q, "{id}: multinomial fields");
    assert_eq!(
        encode_multinomial_bytes(&decoded, precision).unwrap(),
        incoming,
        "{id}: multinomial round trip"
    );
    assert_eq!(wire, incoming, "{id}: peer mismatch");
    wire
}

/// Encode from logical inputs, then check decoded fields and exact bytes.
/// For annotations the exchanged item is a complete document. The standalone
/// multinomial API exchanges just the packed payload.
pub fn verify(line: &str, peer: Option<&[u8]>) -> Vec<u8> {
    let cols: Vec<_> = line.split('\t').collect();
    let [id, origin, tier, status, delegated, mode, metadata, data, time, events, hex] = cols[..]
    else {
        panic!("malformed row {line}")
    };
    assert!(!id.is_empty() && !origin.is_empty() && !hex.is_empty());
    assert_eq!(hex.len() % 2, 0, "{id}: incomplete hex");
    let golden: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    if tier == "M" {
        assert_eq!(
            [status, delegated, metadata, time, events],
            ["-"; 5],
            "{id}"
        );
        return multinomial(id, mode.parse().unwrap(), data, &golden, peer);
    }

    let mut ann = Annotation::with_extensions(
        header(tier, status, delegated, mode, metadata),
        opinion(mode, data),
        extensions(time, events),
    );
    assert_eq!(
        encode_annotation_full(&ann).unwrap(),
        golden,
        "{id}: annotation payload"
    );
    let doc = [(Value::from("v"), Value::from(1))];
    let wire = codec::encode(&doc, &ann, None).unwrap();
    // {"v": 1, 60100: 60100(h'...')}. These fixtures carry <= 255 bytes.
    let mut framed = vec![0xa2, 0x61, 0x76, 1, 0x19, 0xea, 0xc4, 0xd9, 0xea, 0xc4];
    let n = u8::try_from(golden.len()).unwrap();
    if n < 24 {
        framed.push(0x40 + n);
    } else {
        framed.extend([0x58, n]);
    }
    framed.extend(&golden);
    assert_eq!(wire, framed, "{id}: document framing");

    if let Some(OpinionPayload::Float(f)) = &mut ann.opinion {
        f.belief = f32_wire(f.belief);
        f.disbelief = f32_wire(f.disbelief);
        f.base_rate = f32_wire(f.base_rate);
        f.uncertainty = 1.0 - f.belief - f.disbelief;
    }
    assert_eq!(
        decode_annotation_full(&golden).unwrap(),
        ann,
        "{id}: annotation fields"
    );
    let incoming = peer.unwrap_or(&framed);
    let (fields, decoded) = codec::decode(incoming, None).unwrap();
    assert_eq!(fields, doc, "{id}: document fields");
    assert_eq!(decoded, ann, "{id}: document annotation");
    assert_eq!(
        codec::encode(&fields, &decoded, None).unwrap(),
        incoming,
        "{id}: document round trip"
    );
    assert_eq!(wire, incoming, "{id}: peer mismatch");
    wire
}

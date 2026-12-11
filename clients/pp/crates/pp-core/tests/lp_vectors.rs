// SPDX-License-Identifier: BUSL-1.1
//! Reproduces `testdata/lp-primitives.json` (PROTOCOL.md §2) byte for byte with `pp_core::lp`.

use pp_core::lp::{self, Writer};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/lp-primitives.json"
    );
    let text = std::fs::read_to_string(path).expect("lp-primitives.json is readable");
    serde_json::from_str(&text).expect("lp-primitives.json is JSON")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex {s:?}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

/// `{ "utf8": "…" }` or `{ "hex": "…" }` → bytes.
fn input_bytes(input: &Value) -> Vec<u8> {
    match (input.get("utf8"), input.get("hex")) {
        (Some(Value::String(s)), None) => s.as_bytes().to_vec(),
        (None, Some(Value::String(h))) => unhex(h),
        _ => panic!("unexpected input shape {input}"),
    }
}

/// The case's `input` member, which must be present (`null` means "absent" only for `opt`).
fn required_input(case: &Value) -> &Value {
    case.get("input")
        .unwrap_or_else(|| panic!("case {} has no input member", case["name"]))
}

/// Encodes one case with the free functions and, separately, with a `Writer`.
fn encode(case: &Value) -> (Vec<u8>, Vec<u8>) {
    let op = case["op"].as_str().expect("op is a string");
    let mut w = Writer::new();
    let free = match op {
        "u32" => {
            let wide = case["value"].as_u64().expect("u32 value is a JSON integer");
            let n = u32::try_from(wide).expect("u32 value fits in u32");
            w.u32(n);
            lp::u32(n).to_vec()
        }
        "u64" => {
            let n: u64 = case["value"]
                .as_str()
                .expect("u64 value is a decimal string")
                .parse()
                .expect("u64 value parses");
            w.u64(n);
            lp::u64(n).to_vec()
        }
        "lp" => {
            let x = input_bytes(required_input(case));
            w.lp(&x);
            lp::lp(&x).expect("short input encodes")
        }
        "opt" => {
            let x = match required_input(case) {
                Value::Null => None,
                other => Some(input_bytes(other)),
            };
            w.opt(x.as_deref());
            lp::opt(x.as_deref()).expect("short input encodes")
        }
        other => panic!("unknown op {other:?} in case {}", case["name"]),
    };
    (free, w.finish().expect("short input encodes"))
}

#[test]
fn every_lp_primitives_vector_encodes_byte_for_byte() {
    let v = vectors();
    assert_eq!(v["spdx"], "Apache-2.0");
    assert_eq!(v["provisional"], true);
    assert_eq!(v["version"], 1);
    let cases = v["cases"].as_array().expect("cases is an array");
    assert!(!cases.is_empty());
    let mut checked = 0;
    for case in cases {
        let want = unhex(case["hex"].as_str().expect("hex is a string"));
        let (free, written) = encode(case);
        assert_eq!(free, want, "free function, case {}", case["name"]);
        assert_eq!(written, want, "Writer, case {}", case["name"]);
        checked += 1;
    }
    // Every case is consumed (plan §6): none may be skipped.
    assert_eq!(checked, cases.len());
    for op in ["u32", "u64", "lp", "opt"] {
        assert!(
            cases.iter().any(|c| c["op"] == op),
            "the vectors cover {op}"
        );
    }
}

#[test]
fn u32_refuses_values_above_2_pow_32_minus_1_at_the_type_level() {
    // The argument type is `u32`: a wider value has to go through a checked conversion first.
    let encode_u32: fn(u32) -> [u8; 4] = lp::u32;
    assert_eq!(encode_u32(u32::MAX), [0xff; 4]);
    assert!(u32::try_from(1u64 << 32).is_err());
    let encode_u64: fn(u64) -> [u8; 8] = lp::u64;
    assert_eq!(encode_u64(1u64 << 32), [0, 0, 0, 1, 0, 0, 0, 0]);
}

#[test]
fn a_writer_concatenates_in_call_order() {
    let mut w = Writer::new();
    w.lp("papers-please-display-v1")
        .u32(2)
        .opt(None)
        .opt(Some(&b"v1"[..]))
        .byte(0x01)
        .u64(5);
    let mut want = lp::lp("papers-please-display-v1").expect("short");
    want.extend_from_slice(&lp::u32(2));
    want.extend_from_slice(&lp::opt(None).expect("short"));
    want.extend_from_slice(&lp::opt(Some(&b"v1"[..])).expect("short"));
    want.push(0x01);
    want.extend_from_slice(&lp::u64(5));
    assert_eq!(w.as_bytes(), want.as_slice());
    assert_eq!(w.finish().expect("short"), want);
}

#[test]
fn lp_accepts_strings_and_byte_slices_alike() {
    assert_eq!(
        lp::lp("é").expect("short"),
        lp::lp([0xc3u8, 0xa9]).expect("short")
    );
    assert_eq!(
        lp::lp(String::from("a")).expect("short"),
        vec![0, 0, 0, 1, b'a']
    );
}

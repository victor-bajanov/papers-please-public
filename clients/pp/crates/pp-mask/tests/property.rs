// SPDX-License-Identifier: BUSL-1.1
//! Property test with a hand-written generator: random values embedded at
//! random offsets, in random forms, pushed in random chunks, are always
//! concealed, and the result does not depend on the chunking.

mod common;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::{Rng, contains, mask_chunks, mask_once};
use pp_mask::Masker;

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const FILLER: &[u8] = b"abcdefghijklmnopqrstuvwxyz ABCXYZ0123456789=+/-_.:\"{}[]\n";

fn hex(v: &[u8]) -> Vec<u8> {
    v.iter()
        .flat_map(|b| format!("{b:02x}").into_bytes())
        .collect()
}

/// The encoded text to plant, and the part of it that must not survive.
fn plant(rng: &mut Rng, value: &[u8]) -> (Vec<u8>, Vec<u8>) {
    match rng.below(5) {
        0 => (value.to_vec(), value.to_vec()),
        1 => (hex(value), hex(value)),
        2 => {
            let h = hex(value).to_ascii_uppercase();
            (h.clone(), h)
        }
        k => {
            // base64 inside a longer blob, at a random alignment.
            let pre_len = rng.below(7);
            let pre = rng.bytes(pre_len);
            let post_len = 1 + rng.below(7);
            let post = rng.bytes(post_len);
            let data = [pre.as_slice(), value, &post].concat();
            let enc = if k == 3 {
                STANDARD.encode(&data)
            } else {
                URL_SAFE_NO_PAD.encode(&data)
            };
            let first = (8 * pre.len()).div_ceil(6);
            let end = (8 * (pre.len() + value.len())) / 6;
            let stable = enc.as_bytes()[first..end].to_vec();
            (enc.into_bytes(), stable)
        }
    }
}

#[test]
fn random_values_at_random_offsets_in_random_chunking_are_always_concealed() {
    let mut rng = Rng::new(0x05ee_da33);
    for case in 0..400 {
        let nvalues = 1 + rng.below(4);
        let values: Vec<Vec<u8>> = (0..nvalues)
            .map(|_| {
                let len = 8 + rng.below(56);
                if rng.below(2) == 0 {
                    rng.bytes(len)
                } else {
                    rng.pick(len, ALNUM)
                }
            })
            .collect();
        let refs: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
        let m = Masker::new(&refs).unwrap();

        let mut input = Vec::new();
        let mut secrets = Vec::new();
        for _ in 0..1 + rng.below(6) {
            let filler_len = rng.below(200);
            input.extend(rng.pick(filler_len, FILLER));
            let v = &values[rng.below(nvalues)];
            let (text, must_hide) = plant(&mut rng, v);
            input.extend(&text);
            secrets.push(must_hide);
        }
        let tail_len = rng.below(50);
        input.extend(rng.pick(tail_len, FILLER));

        let whole = mask_once(&m, &input);
        for s in &secrets {
            assert!(!contains(&whole, s), "case {case}: a planted form survived");
        }
        // Random chunking gives the same bytes.
        let mut chunks = Vec::new();
        let mut rest = input.as_slice();
        while !rest.is_empty() {
            let n = 1 + rng.below(rest.len().min(64));
            let (a, b) = rest.split_at(n);
            chunks.push(a);
            rest = b;
        }
        assert_eq!(
            mask_chunks(&m, &chunks),
            whole,
            "case {case}: chunking changed the output"
        );
    }
}

#[test]
fn random_output_without_values_passes_through_unchanged() {
    let mut rng = Rng::new(42);
    let values: Vec<Vec<u8>> = (0..5).map(|_| rng.bytes(32)).collect();
    let refs: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
    let m = Masker::new(&refs).unwrap();
    for _ in 0..50 {
        let n = rng.below(5000);
        let input = if rng.below(2) == 0 {
            rng.bytes(n)
        } else {
            rng.pick(n, FILLER)
        };
        assert_eq!(mask_once(&m, &input), input);
    }
}

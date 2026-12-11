// SPDX-License-Identifier: BUSL-1.1
//! One released value inside another (review C3 H1), checked directly and
//! against a naive union-of-occurrences reference.

mod common;

use common::{Rng, concealed, mask_chunks, mask_once};
use pp_mask::{MARKER, Masker, test_hooks};

const INNER: &[u8] = b"hunter2-password";
const OUTER: &[u8] = b"postgres://admin:hunter2-password@db.internal/prod";

fn every_split_and_bytewise(m: &Masker, input: &[u8], expected: &[u8]) {
    assert_eq!(mask_once(m, input), expected, "one push");
    for cut in 0..=input.len() {
        let (a, b) = input.split_at(cut);
        assert_eq!(mask_chunks(m, &[a, b]), expected, "cut at {cut}");
    }
    let bytes: Vec<&[u8]> = input.chunks(1).collect();
    assert_eq!(mask_chunks(m, &bytes), expected, "one byte per push");
}

#[test]
fn a_value_in_the_middle_of_another_conceals_the_whole_outer_value_in_both_orders() {
    let input = [b"DATABASE_URL=".as_slice(), OUTER, b"\n"].concat();
    let expected = concealed(b"DATABASE_URL=", b"\n");
    for values in [[INNER, OUTER], [OUTER, INNER]] {
        let m = Masker::new(&values).unwrap();
        every_split_and_bytewise(&m, &input, &expected);
    }
    // The inner value alone is still concealed on its own.
    let m = Masker::new(&[INNER, OUTER]).unwrap();
    every_split_and_bytewise(&m, b"pw=hunter2-password;", &concealed(b"pw=", b";"));
}

#[test]
fn two_values_inside_a_third_conceal_the_whole_third() {
    let a: &[u8] = b"AKIAEXAMPLEKEY01";
    let b: &[u8] = b"wJalrXUtnFEMI/K7MDENG";
    let outer = [
        b"key=".as_slice(),
        a,
        b";secret=",
        b,
        b";region=eu-west-1;account=123456789012",
    ]
    .concat();
    let input = [b"creds: ".as_slice(), &outer, b"\n"].concat();
    let expected = concealed(b"creds: ", b"\n");
    for values in [[a, b, outer.as_slice()], [outer.as_slice(), b, a]] {
        let m = Masker::new(&values).unwrap();
        every_split_and_bytewise(&m, &input, &expected);
    }
}

#[test]
fn an_encoded_inner_value_inside_a_raw_outer_value_conceals_the_whole_outer() {
    let inner: &[u8] = b"inner-secret-42!";
    let hex: String = inner.iter().map(|x| format!("{x:02x}")).collect();
    let outer = [
        b"{\"client_id\":\"svc-7781\",\"k\":\"".as_slice(),
        hex.as_bytes(),
        b"\",\"x\":1}",
    ]
    .concat();
    let input = [b"cfg ".as_slice(), &outer, b"\n"].concat();
    let m = Masker::new(&[inner, &outer]).unwrap();
    every_split_and_bytewise(&m, &input, &concealed(b"cfg ", b"\n"));
}

/// The reference: mark every byte covered by any occurrence of any pattern,
/// then replace each maximal run of marked bytes (touching runs included,
/// since they are one run) with one marker.
fn naive(patterns: &[Vec<u8>], input: &[u8]) -> Vec<u8> {
    let mut covered = vec![false; input.len()];
    for p in patterns {
        if p.is_empty() || p.len() > input.len() {
            continue;
        }
        for i in 0..=input.len() - p.len() {
            if &input[i..i + p.len()] == p.as_slice() {
                covered[i..i + p.len()].iter_mut().for_each(|c| *c = true);
            }
        }
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < input.len() {
        if covered[i] {
            while i < input.len() && covered[i] {
                i += 1;
            }
            out.extend_from_slice(MARKER);
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

#[test]
fn masking_matches_a_naive_union_reference_over_a_small_alphabet() {
    let mut rng = Rng::new(0x00c3_0a33);
    let mut contained_cases = 0;
    for case in 0..6000 {
        let alphabet: &[u8] = if case % 2 == 0 { b"ab" } else { b"abc" };
        let nvalues = 1 + rng.below(4);
        let values: Vec<Vec<u8>> = (0..nvalues)
            .map(|_| {
                let len = 8 + rng.below(8);
                rng.pick(len, alphabet)
            })
            .collect();
        // Sometimes build a value that contains another one in its middle.
        let mut values = values;
        if rng.below(2) == 0 {
            let inner = values[0].clone();
            let pre_len = 1 + rng.below(4);
            let post_len = 1 + rng.below(4);
            let outer = [
                rng.pick(pre_len, alphabet),
                inner,
                rng.pick(post_len, alphabet),
            ]
            .concat();
            values.push(outer);
            contained_cases += 1;
        }
        let refs: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
        let m = Masker::new(&refs).unwrap();
        let mut patterns = Vec::new();
        test_hooks::for_each_pattern(&refs, &mut |p| patterns.push(p.to_vec()));

        let mut input = Vec::new();
        for _ in 0..1 + rng.below(4) {
            let filler_len = rng.below(12);
            input.extend(rng.pick(filler_len, alphabet));
            input.extend(&values[rng.below(values.len())]);
        }
        let tail_len = rng.below(12);
        input.extend(rng.pick(tail_len, alphabet));

        let expected = naive(&patterns, &input);
        assert_eq!(mask_once(&m, &input), expected, "case {case}");
        let mut chunks = Vec::new();
        let mut rest = input.as_slice();
        while !rest.is_empty() {
            let n = 1 + rng.below(rest.len().min(9));
            let (a, b) = rest.split_at(n);
            chunks.push(a);
            rest = b;
        }
        assert_eq!(mask_chunks(&m, &chunks), expected, "case {case}, chunked");
    }
    assert!(contained_cases > 2000);
}

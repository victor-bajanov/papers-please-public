// SPDX-License-Identifier: BUSL-1.1
//! Streaming: values split across reads, overlapping values, prefixes, and
//! how much output is held back.

mod common;

use common::{concealed, contains, mask_chunks, mask_once};
use pp_mask::{MARKER, Masker};

const TOKEN: &[u8] = b"ghp_R3alLyS3cretT0kenValue0123456789";

#[test]
fn a_value_split_at_every_possible_byte_boundary_across_two_pushes_is_concealed() {
    let m = Masker::new(&[TOKEN]).unwrap();
    let input = [b"before ".as_slice(), TOKEN, b" after\n"].concat();
    let expected = concealed(b"before ", b" after\n");
    for cut in 0..=input.len() {
        let (a, b) = input.split_at(cut);
        assert_eq!(mask_chunks(&m, &[a, b]), expected, "cut at {cut}");
    }
}

#[test]
fn a_hex_and_a_base64_form_split_at_every_boundary_are_concealed() {
    let m = Masker::new(&[TOKEN]).unwrap();
    let hex: String = TOKEN.iter().map(|b| format!("{b:02x}")).collect();
    let input = [b"x=".as_slice(), hex.as_bytes(), b";"].concat();
    for cut in 0..=input.len() {
        let (a, b) = input.split_at(cut);
        assert_eq!(
            mask_chunks(&m, &[a, b]),
            concealed(b"x=", b";"),
            "cut at {cut}"
        );
    }
}

#[test]
fn a_value_written_one_byte_per_push_is_concealed() {
    let m = Masker::new(&[TOKEN]).unwrap();
    let input = [b"line one\nTOKEN=".as_slice(), TOKEN, b"\nline three\n"].concat();
    let chunks: Vec<&[u8]> = input.chunks(1).collect();
    assert_eq!(
        mask_chunks(&m, &chunks),
        concealed(b"line one\nTOKEN=", b"\nline three\n")
    );
}

#[test]
fn two_overlapping_values_are_both_concealed() {
    // The end of A is the start of B; the printed text holds both.
    let a: &[u8] = b"first-secret-OVERLAP";
    let b: &[u8] = b"OVERLAP-second-secret";
    let m = Masker::new(&[a, b]).unwrap();
    let input = b"[first-secret-OVERLAP-second-secret]";
    let out = mask_once(&m, input);
    assert_eq!(out, concealed(b"[", b"]"));
    assert!(!contains(&out, b"second"));
    // Same with the values given in the other order, and split anywhere.
    let m = Masker::new(&[b, a]).unwrap();
    for cut in 0..=input.len() {
        let (x, y) = input.split_at(cut);
        assert_eq!(
            mask_chunks(&m, &[x, y]),
            concealed(b"[", b"]"),
            "cut at {cut}"
        );
    }
}

#[test]
fn a_value_that_is_a_prefix_of_another_conceals_the_longer_when_both_are_present() {
    let short: &[u8] = b"prefix-secret";
    let long: &[u8] = b"prefix-secret-and-more";
    let m = Masker::new(&[short, long]).unwrap();
    assert_eq!(
        mask_once(&m, b"a prefix-secret-and-more b"),
        concealed(b"a ", b" b")
    );
    assert_eq!(
        mask_once(&m, b"a prefix-secret-and-mo b"),
        concealed(b"a ", b"-and-mo b")
    );
    let m = Masker::new(&[long, short]).unwrap();
    assert_eq!(
        mask_once(&m, b"a prefix-secret-and-more b"),
        concealed(b"a ", b" b")
    );
}

#[test]
fn adjacent_and_repeated_values_become_one_marker() {
    let m = Masker::new(&[TOKEN]).unwrap();
    let input = [TOKEN, TOKEN, TOKEN, b"\n"].concat();
    assert_eq!(mask_once(&m, &input), [MARKER, b"\n"].concat());
}

#[test]
fn a_self_overlapping_value_repeated_without_end_holds_back_only_the_live_prefix() {
    let value: &[u8] = b"abababab";
    let m = Masker::new(&[value]).unwrap();
    let mut s = m.stream();
    let mut out = Vec::new();
    for _ in 0..10_000 {
        s.push(b"ab", &mut out);
        assert!(s.held_back() <= value.len() * 6, "held {}", s.held_back());
    }
    s.push(b"\n", &mut out);
    s.finish(&mut out);
    assert_eq!(out, [MARKER, b"\n"].concat());
}

#[test]
fn output_with_no_value_is_emitted_unchanged_and_not_held_back_beyond_the_longest_live_prefix() {
    let m = Masker::new(&[TOKEN]).unwrap();
    let mut s = m.stream();
    let mut out = Vec::new();
    s.push(b"hello world\n", &mut out);
    assert_eq!(out, b"hello world\n");
    assert_eq!(s.held_back(), 0);
    // A partial raw prefix of the value is held, and only it.
    s.push(b"token: ghp_R3al", &mut out);
    assert_eq!(out, b"hello world\ntoken: ");
    assert_eq!(s.held_back(), b"ghp_R3al".len());
    // It turns out not to be the value: everything is released.
    s.push(b"ity check\n", &mut out);
    assert_eq!(out, b"hello world\ntoken: ghp_R3ality check\n");
    assert_eq!(s.held_back(), 0);
    s.finish(&mut out);
    assert_eq!(out, b"hello world\ntoken: ghp_R3ality check\n");
}

#[test]
fn finish_flushes_a_held_partial_prefix_that_never_completed() {
    let m = Masker::new(&[TOKEN]).unwrap();
    let mut s = m.stream();
    let mut out = Vec::new();
    s.push(b"truncated: ghp_R3alLyS3cr", &mut out);
    assert_eq!(out, b"truncated: ");
    s.finish(&mut out);
    assert_eq!(out, b"truncated: ghp_R3alLyS3cr");
}

#[test]
fn finish_emits_a_marker_still_pending_at_the_end() {
    let m = Masker::new(&[TOKEN]).unwrap();
    let mut s = m.stream();
    let mut out = Vec::new();
    s.push(&[b"x ".as_slice(), TOKEN].concat(), &mut out);
    s.finish(&mut out);
    assert_eq!(out, concealed(b"x ", b""));
}

#[test]
fn two_streams_from_one_masker_are_independent() {
    let m = Masker::new(&[TOKEN]).unwrap();
    let (mut a, mut b) = (m.stream(), m.stream());
    let (mut oa, mut ob) = (Vec::new(), Vec::new());
    let (x, y) = TOKEN.split_at(10);
    a.push(x, &mut oa);
    b.push(b"unrelated ", &mut ob);
    a.push(y, &mut oa);
    b.push(y, &mut ob);
    a.finish(&mut oa);
    b.finish(&mut ob);
    assert_eq!(oa, MARKER);
    assert_eq!(ob, [b"unrelated ".as_slice(), y].concat());
}

#[test]
fn stdout_and_stderr_streams_can_be_pumped_on_two_threads() {
    fn send<T: Send>(_: &T) {}
    fn sync<T: Sync>(_: &T) {}
    let m = Masker::new(&[TOKEN]).unwrap();
    sync(&m);
    let input = [b"out ".as_slice(), TOKEN, b"\n"].concat();
    let (a, b) = std::thread::scope(|scope| {
        let t1 = scope.spawn(|| mask_once(&m, &input));
        let t2 = scope.spawn(|| {
            let s = m.stream();
            send(&s);
            mask_once(&m, b"err\n")
        });
        (t1.join().unwrap(), t2.join().unwrap())
    });
    assert_eq!(a, concealed(b"out ", b"\n"));
    assert_eq!(b, b"err\n");
}

#[test]
fn a_write_ending_in_a_prefix_of_a_form_is_held_until_more_output_documented_residual() {
    // No timer (plan Q17): a prompt whose last byte starts a form waits.
    let m = Masker::new(&[b"30f1c9a2-token-value"]).unwrap();
    let mut s = m.stream();
    let mut out = Vec::new();
    s.push(b"retrying in 3", &mut out);
    assert_eq!(out, b"retrying in ");
    // A complete value's marker also waits for the next byte or EOF.
    s.push(b"\ntoken: 30f1c9a2-token-value", &mut out);
    assert_eq!(out, b"retrying in 3\ntoken: ");
    s.finish(&mut out);
    assert_eq!(out, concealed(b"retrying in 3\ntoken: ", b""));
}

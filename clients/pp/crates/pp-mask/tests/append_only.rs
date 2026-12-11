// SPDX-License-Identifier: BUSL-1.1
//! `MaskStream::push` and `finish` only ever append to the caller's buffer (hardening Q12, T1).
//!
//! pp's output pump wipes only the bytes a chunk produced (`masked[..len]`), not the buffer's whole
//! capacity. That is safe only while this crate never shrinks `out` (a shrink inside one call would
//! leave released bytes in the spare capacity, where the used-bytes wipe does not reach). These
//! tests pin the invariant: by behaviour, over a corpus, and by source, since a length check cannot
//! see a grow-then-shrink inside one call. Public API only (no `test_hooks`).

mod common;

use common::Rng;
use pp_mask::{MARKER, Masker};

const SENTINEL: &[u8] = b"<sentinel bytes already in out>";

/// Pushes `chunks` then finishes, into a buffer that starts with [`SENTINEL`]; after every call the
/// length has not decreased and every byte that was there before is unchanged.
fn assert_append_only(m: &Masker, chunks: &[&[u8]]) -> Vec<u8> {
    let mut stream = m.stream();
    let mut out = SENTINEL.to_vec();
    for (i, chunk) in chunks.iter().enumerate() {
        let before = out.clone();
        stream.push(chunk, &mut out);
        assert!(out.len() >= before.len(), "push {i} shrank out");
        assert_eq!(&out[..before.len()], &before[..], "push {i} changed out");
    }
    let before = out.clone();
    stream.finish(&mut out);
    assert!(out.len() >= before.len(), "finish shrank out");
    assert_eq!(&out[..before.len()], &before[..], "finish changed out");
    out.split_off(SENTINEL.len())
}

fn hex(v: &[u8]) -> Vec<u8> {
    v.iter()
        .flat_map(|b| format!("{b:02x}").into_bytes())
        .collect()
}

/// Splits `input` at random points (including empty chunks).
fn random_chunks<'a>(rng: &mut Rng, input: &'a [u8]) -> Vec<&'a [u8]> {
    let mut chunks = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let n = rng.below(rest.len().min(40) + 1);
        let (a, b) = rest.split_at(n);
        chunks.push(a);
        rest = b;
    }
    chunks
}

#[test]
fn push_and_finish_only_append_over_a_random_corpus() {
    // Adjacent and overlapping values: B starts with A's tail, C contains A.
    let a: &[u8] = b"alpha-SECRET-1234";
    let b: &[u8] = b"1234-bravo-SECRET";
    let c: &[u8] = b"<<alpha-SECRET-1234>>";
    let m = Masker::new(&[a, b, c]).expect("masker");
    let pieces: Vec<Vec<u8>> = vec![
        a.to_vec(),
        b.to_vec(),
        c.to_vec(),
        hex(a),
        b"alpha-SECRET-123".to_vec(), // a prefix held and then released
        b"alpha-SECRET-1234-bravo-SECRET".to_vec(), // overlapping
        [a, b].concat(),              // adjacent
        b" ".to_vec(),
        b"\n".to_vec(),
        b"plain text ".to_vec(),
    ];
    let mut rng = Rng::new(0x5eed_0a11);
    for round in 0..400 {
        let mut input = Vec::new();
        for _ in 0..rng.below(12) {
            if rng.below(3) == 0 {
                let n = rng.below(20);
                input.extend(rng.bytes(n));
            } else {
                input.extend_from_slice(&pieces[rng.below(pieces.len())]);
            }
        }
        let chunks = random_chunks(&mut rng, &input);
        let masked = assert_append_only(&m, &chunks);
        assert!(!common::contains(&masked, a), "round {round}");
    }
}

#[test]
fn the_named_cases_only_append() {
    let v: &[u8] = b"s3cr3t-VALUE-0042";
    let m = Masker::new(&[v]).expect("masker");
    // A value split across pushes.
    assert_append_only(&m, &[b"x=s3cr3t-", b"VALUE-0042;\n"]);
    // A partial prefix held back and later released by a byte that ends it.
    let out = assert_append_only(&m, &[b"x=s3cr3t-VALUE-004", b"9 and more\n"]);
    assert_eq!(out, b"x=s3cr3t-VALUE-0049 and more\n");
    // A held prefix released only by `finish`.
    assert_append_only(&m, &[b"tail s3cr3t-VALUE-00"]);
    // `finish` with a pending marker (the value ends the stream).
    let out = assert_append_only(&m, &[b"end ", v]);
    assert_eq!(out, [b"end ".as_slice(), MARKER].concat());
    // Adjacent occurrences merge into one marker; byte-at-a-time pushes.
    let input = [v, v, b"!"].concat();
    let bytes: Vec<&[u8]> = input.chunks(1).collect();
    let out = assert_append_only(&m, &bytes);
    assert_eq!(out, [MARKER, b"!"].concat());
}

/// Every use of the identifier `out` in `src` that is not a field or method of something else
/// (`x.out`): `out.extend_from_slice(…)`, a parameter `out: &mut Vec<u8>`, or `out` passed on by
/// name as a whole argument (not to `mem::take`/`replace`/`swap`). Returns the offending uses.
fn out_problems(src: &str) -> Vec<String> {
    // Comments carry no code.
    let code: String = src
        .lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let bytes = code.as_bytes();
    let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let skip_ws_fwd = |mut i: usize| {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        i
    };
    let skip_ws_back = |mut i: usize| {
        while i > 0 && bytes[i - 1].is_ascii_whitespace() {
            i -= 1;
        }
        i
    };
    let mut problems: Vec<String> = ["mem::take", "mem::replace", "mem::swap"]
        .iter()
        .filter(|f| code.contains(*f))
        .map(|f| (*f).to_owned())
        .collect();
    let mut from = 0;
    while let Some(off) = code[from..].find("out") {
        let start = from + off;
        let end = start + 3;
        from = end;
        if (start > 0 && is_ident(bytes[start - 1])) || (end < bytes.len() && is_ident(bytes[end]))
        {
            continue;
        }
        let before = skip_ws_back(start);
        let prev = if before > 0 { bytes[before - 1] } else { b' ' };
        if prev == b'.' {
            continue; // `ac.out(..)`: someone else's method
        }
        let after = skip_ws_fwd(end);
        let next = bytes.get(after).copied().unwrap_or(b' ');
        let context = code[start.saturating_sub(30)..(end + 30).min(code.len())].to_owned();
        let ok = match next {
            b'.' => {
                let m = skip_ws_fwd(after + 1);
                code[m..].starts_with("extend_from_slice(")
            }
            b':' => {
                let t = skip_ws_fwd(after + 1);
                code[t..].starts_with("&mut Vec<u8>")
            }
            b',' | b')' => {
                let callee_end = if prev == b'(' { before - 1 } else { 0 };
                let callee = &code[..skip_ws_back(callee_end)];
                (prev == b'(' || prev == b',')
                    && !["take", "replace", "swap"]
                        .iter()
                        .any(|f| callee.ends_with(f))
            }
            _ => false,
        };
        if !ok {
            problems.push(context);
        }
    }
    problems
}

#[test]
fn the_source_only_appends_to_out() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs");
    let src = std::fs::read_to_string(path).expect("read pp-mask/src/lib.rs");
    let body = src.split("#[cfg(test)]").next().unwrap_or(&src);
    assert_eq!(out_problems(body), Vec::<String>::new());
    let uses = body.matches("out.extend_from_slice(").count();
    assert!(uses >= 3, "the scan sees the appends ({uses})");
}

/// The scanner refuses every way to shrink or replace `out`, and accepts today's shapes.
#[test]
fn the_source_scan_refuses_every_shrink() {
    let ok = [
        "fn f(out: &mut Vec<u8>) { out.extend_from_slice(b\"x\"); g(out, 1); h(1, out); }",
        "fn f(out: &mut Vec<u8>) { out\n    .extend_from_slice(b\"x\"); self.ac.out(state); }",
        "fn f(out: &mut Vec<u8>) { e.release(out, end + 1); } // out.clear()",
    ];
    for s in ok {
        assert_eq!(out_problems(s), Vec::<String>::new(), "{s}");
    }
    let bad = [
        "out.truncate(0);",
        "out.pop();",
        "out.clear();",
        "out.drain(..);",
        "out.resize(0, 0);",
        "unsafe { out.set_len(0) };",
        "*out = Vec::new();",
        "std::mem::take(out);",
        "mem::replace(out, Vec::new());",
        "std::mem::swap(out, &mut other);",
        "out.push(0); out.pop();",
        "out.retain(|_| false);",
        "out.shrink_to_fit();",
        "out.split_off(0);",
        "let o = out;",
        "fn f(out: Vec<u8>) {}",
        "fn f(out: &mut Vec<u8>) { out.extend_from_slice(b\"x\"); out.truncate(1); }",
    ];
    for s in bad {
        assert!(!out_problems(s).is_empty(), "not refused: {s}");
    }
}

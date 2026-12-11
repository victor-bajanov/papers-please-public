// SPDX-License-Identifier: BUSL-1.1
//! Spike A33 measurements: throughput, false positives, held-back bytes,
//! recall over planted forms, and build cost for large values.
//!
//! Run with `cargo run -p pp-mask --release --example measure`.
//! Pass `--quick` for a smaller run (32 MiB throughput, 64 MiB false positives).
//!
//! This is a measurement tool, not part of `pp`: it prints its report to
//! stdout, so the workspace's `print_stdout` lint is allowed here only. It
//! prints counts and rates, never a value.
#![allow(clippy::print_stdout)]

use aho_corasick::{AhoCorasick, MatchKind};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use pp_mask::{MARKER, MaskError, Masker, test_hooks};
use std::time::Instant;

const MIB: usize = 1 << 20;
const CHUNK: usize = 64 * 1024; // a pipe read
const BLOCK: usize = 32 * MIB; // corpus generated per pass
const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n + 8);
        while v.len() < n {
            v.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        v.truncate(n);
        v
    }
    fn pick(&mut self, n: usize, alphabet: &[u8]) -> Vec<u8> {
        (0..n)
            .map(|_| alphabet[self.below(alphabet.len())])
            .collect()
    }
}

/// Mixed corpus: a quarter each of build-log text, JSON lines, base64 blobs
/// and random bytes, in 4 KiB runs.
fn corpus(rng: &mut Rng, n: usize) -> Vec<u8> {
    const WORDS: &[&str] = &[
        "Compiling",
        "Finished",
        "warning:",
        "error[E0308]:",
        "Running",
        "Downloaded",
        "src/main.rs",
        "crates/core",
        "INFO",
        "DEBUG",
        "request",
        "response",
        "status=200",
        "GET",
        "/api/v1/items",
        "duration_ms",
        "deploy",
        "wrangler",
        "uploading",
        "bytes",
        "-->",
        "|",
        "note:",
        "help:",
        "test",
        "ok",
        "passed",
        "failed",
    ];
    let mut out = Vec::with_capacity(n + 8192);
    while out.len() < n {
        let end = out.len() + 4096;
        match rng.below(4) {
            0 => {
                while out.len() < end {
                    for _ in 0..3 + rng.below(10) {
                        out.extend_from_slice(WORDS[rng.below(WORDS.len())].as_bytes());
                        out.push(b' ');
                    }
                    out.extend_from_slice(
                        format!("{} {:x}\n", rng.below(100_000), rng.next_u64()).as_bytes(),
                    );
                }
            }
            1 => {
                while out.len() < end {
                    let id = String::from_utf8(rng.pick(24, ALNUM)).unwrap_or_default();
                    let line = format!(
                        "{{\"id\":\"{id}\",\"n\":{},\"hash\":\"{:016x}{:016x}\",\"path\":\"\\/tmp\\/x{}\",\"ok\":true}}\n",
                        rng.below(1 << 20),
                        rng.next_u64(),
                        rng.next_u64(),
                        rng.below(999)
                    );
                    out.extend_from_slice(line.as_bytes());
                }
            }
            2 => {
                let blob = rng.bytes(3000);
                let enc = if rng.below(2) == 0 {
                    STANDARD.encode(&blob)
                } else {
                    URL_SAFE_NO_PAD.encode(&blob)
                };
                for line in enc.as_bytes().chunks(76) {
                    out.extend_from_slice(line);
                    out.push(b'\n');
                }
            }
            _ => out.extend_from_slice(&rng.bytes(4096)),
        }
    }
    out.truncate(n);
    out
}

fn masker(values: &[Vec<u8>]) -> Masker {
    let refs: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
    Masker::new(&refs).expect("values are valid")
}

fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

/// Streams `block` `passes` times in pipe-sized chunks. Returns (MB/s,
/// markers emitted, most bytes held back after any push).
fn stream(m: &Masker, block: &[u8], passes: usize) -> (f64, usize, usize) {
    let mut s = m.stream();
    let mut out = Vec::with_capacity(CHUNK + m.max_held_back() + 64);
    let mut markers = 0;
    let mut held = 0;
    // Only `push` is timed; counting markers is not.
    let mut timed = std::time::Duration::ZERO;
    for _ in 0..passes {
        for chunk in block.chunks(CHUNK) {
            out.clear();
            let t = Instant::now();
            s.push(chunk, &mut out);
            timed += t.elapsed();
            held = held.max(s.held_back());
            markers += count_markers(&out);
        }
    }
    out.clear();
    s.finish(&mut out);
    markers += count_markers(&out);
    let secs = timed.as_secs_f64();
    (
        (block.len() * passes) as f64 / MIB as f64 / secs,
        markers,
        held,
    )
}

/// Markers in a chunk (the corpus never contains the marker text itself).
fn count_markers(out: &[u8]) -> usize {
    if out.len() < MARKER.len() {
        0
    } else {
        count(out, MARKER)
    }
}

fn baseline(values: &[Vec<u8>], block: &[u8], passes: usize) -> f64 {
    let mut patterns: Vec<Vec<u8>> = Vec::new();
    for v in values {
        test_hooks::for_each_form(v, &mut |f| patterns.push(f.to_vec()));
    }
    let ac = AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostLongest)
        .build(&patterns)
        .expect("baseline builds");
    let replace: Vec<&[u8]> = vec![MARKER; patterns.len()];
    let t = Instant::now();
    let mut total = 0;
    for _ in 0..passes {
        for chunk in block.chunks(CHUNK) {
            total += ac.replace_all_bytes(chunk, &replace).len();
        }
    }
    let secs = t.elapsed().as_secs_f64();
    assert!(total > 0);
    (block.len() * passes) as f64 / MIB as f64 / secs
}

fn random_values(rng: &mut Rng, k: usize, token: bool) -> Vec<Vec<u8>> {
    (0..k)
        .map(|_| {
            if token {
                rng.pick(40, ALNUM)
            } else {
                rng.bytes(32)
            }
        })
        .collect()
}

fn throughput(rng: &mut Rng, total: usize) {
    println!(
        "## Throughput ({} MiB per row, {} KiB pushes)",
        total / MIB,
        CHUNK / 1024
    );
    println!();
    println!(
        "| values | kind | build ms | nodes | pp-mask MB/s | aho-corasick (non-streaming, chunked) MB/s | max held back | markers |"
    );
    println!("|---|---|---|---|---|---|---|---|");
    let block = corpus(rng, BLOCK.min(total));
    let passes = total.div_ceil(block.len());
    for k in [1, 10, 25] {
        for token in [false, true] {
            let values = random_values(rng, k, token);
            let t = Instant::now();
            let m = masker(&values);
            let build = t.elapsed().as_secs_f64() * 1000.0;
            let (mbs, markers, held) = stream(&m, &block, passes);
            let base = baseline(&values, &block, passes);
            let kind = if token {
                "40-char alnum"
            } else {
                "32 random bytes"
            };
            println!(
                "| {k} | {kind} | {build:.2} | {} | {mbs:.0} | {base:.0} | {held} (max form {}) | {markers} |",
                test_hooks::node_count(&m),
                m.max_held_back()
            );
        }
    }
    println!();
}

fn false_positives(rng: &mut Rng, total: usize) {
    println!(
        "## False positives ({} MiB of corpus, no value planted)",
        total / MIB
    );
    println!();
    println!("| values per pass | kind | passes | markers |");
    println!("|---|---|---|---|");
    let passes = total / BLOCK.min(total);
    for (label, gen_value) in [
        ("32 random bytes", 0usize),
        ("40-char alnum", 1),
        ("8 lowercase letters (low entropy)", 2),
    ] {
        let mut markers = 0;
        for _ in 0..passes {
            let block = corpus(rng, BLOCK.min(total));
            let values: Vec<Vec<u8>> = (0..25)
                .map(|_| match gen_value {
                    0 => rng.bytes(32),
                    1 => rng.pick(40, ALNUM),
                    _ => rng.pick(8, b"abcdefghijklmnopqrstuvwxyz"),
                })
                .collect();
            let m = masker(&values);
            markers += stream(&m, &block, 1).1;
        }
        println!("| 25 | {label} | {passes} | {markers} |");
    }
    println!();
}

/// The stable part of `value`'s base64 when it sits after `pre` bytes.
fn stable_b64(enc: &str, pre: usize, n: usize) -> Vec<u8> {
    enc.as_bytes()[(8 * pre).div_ceil(6)..(8 * (pre + n)) / 6].to_vec()
}

fn json_minimal(v: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    for &b in v {
        match b {
            b'"' => o.extend_from_slice(b"\\\""),
            b'\\' => o.extend_from_slice(b"\\\\"),
            b'\n' => o.extend_from_slice(b"\\n"),
            b'\r' => o.extend_from_slice(b"\\r"),
            b'\t' => o.extend_from_slice(b"\\t"),
            0x08 => o.extend_from_slice(b"\\b"),
            0x0c => o.extend_from_slice(b"\\f"),
            0..=0x1f => o.extend_from_slice(format!("\\u{b:04x}").as_bytes()),
            _ => o.push(b),
        }
    }
    o
}

fn url_quote(v: &[u8], upper: bool) -> Vec<u8> {
    let mut o = Vec::new();
    for &b in v {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(b);
        } else if upper {
            o.extend_from_slice(format!("%{b:02X}").as_bytes());
        } else {
            o.extend_from_slice(format!("%{b:02x}").as_bytes());
        }
    }
    o
}

/// Plants one value per trial in one form inside corpus text and checks
/// that the part of the form that depends only on the value is gone.
fn recall(rng: &mut Rng, trials: usize) {
    const FORMS: [&str; 10] = [
        "raw",
        "hex lower",
        "hex upper",
        "json",
        "url upper",
        "url lower",
        "base64 (any alignment)",
        "base64 no pad (any alignment)",
        "base64url (any alignment)",
        "base64url no pad (any alignment)",
    ];
    println!("## Recall ({trials} planted values per form, random chunking)");
    println!();
    println!("| form | concealed |");
    println!("|---|---|");
    for (fi, name) in FORMS.iter().enumerate() {
        let mut ok = 0;
        for _ in 0..trials {
            let len = 8 + rng.below(56);
            let value = match rng.below(3) {
                0 => rng.bytes(len),
                1 => rng.pick(len, ALNUM),
                _ => rng.pick(
                    len,
                    b"abcdefghij0123456789 !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~\n\t",
                ),
            };
            let m = masker(std::slice::from_ref(&value));
            let (text, must_hide) = match fi {
                0 => (value.clone(), value.clone()),
                1 | 2 => {
                    let h: Vec<u8> = value
                        .iter()
                        .flat_map(|b| format!("{b:02x}").into_bytes())
                        .collect();
                    let h = if fi == 2 { h.to_ascii_uppercase() } else { h };
                    (h.clone(), h)
                }
                3 => {
                    let j = json_minimal(&value);
                    (j.clone(), j)
                }
                4 | 5 => {
                    let u = url_quote(&value, fi == 4);
                    (u.clone(), u)
                }
                _ => {
                    let pre_len = rng.below(9);
                    let pre = rng.bytes(pre_len);
                    let post_len = rng.below(9);
                    let post = rng.bytes(post_len);
                    let data = [pre.as_slice(), &value, &post].concat();
                    let enc = match fi {
                        6 => STANDARD.encode(&data),
                        7 => STANDARD_NO_PAD.encode(&data),
                        8 => URL_SAFE.encode(&data),
                        _ => URL_SAFE_NO_PAD.encode(&data),
                    };
                    let hide = stable_b64(&enc, pre.len(), value.len());
                    (enc.into_bytes(), hide)
                }
            };
            let before_len = rng.below(3000);
            let after_len = rng.below(3000);
            let input = [corpus(rng, before_len), text, corpus(rng, after_len)].concat();
            let mut s = m.stream();
            let mut out = Vec::new();
            let mut rest = input.as_slice();
            while !rest.is_empty() {
                let n = 1 + rng.below(rest.len().min(512));
                s.push(&rest[..n], &mut out);
                rest = &rest[n..];
            }
            s.finish(&mut out);
            if count(&out, &must_hide) == 0 {
                ok += 1;
            }
        }
        println!("| {name} | {ok}/{trials} |");
    }
    println!();
}

fn large_values(rng: &mut Rng) {
    println!("## Large values (32 KiB each, the PROTOCOL.md maximum)");
    println!();
    println!("| kind | build ms (1 value) | nodes (1 value) | values accepted before TooLarge |");
    println!("|---|---|---|---|");
    let printable: Vec<u8> = (0x20..0x7f).chain(*b"\n").collect();
    for (label, kind) in [
        ("random bytes", 0),
        ("printable ASCII + newline (PEM/JSON-like)", 1),
        ("alnum", 2),
    ] {
        let gen_value = |rng: &mut Rng| match kind {
            0 => rng.bytes(32 * 1024),
            1 => rng.pick(32 * 1024, &printable),
            _ => rng.pick(32 * 1024, ALNUM),
        };
        let one = gen_value(rng);
        let t = Instant::now();
        let built = Masker::new(&[one.as_slice()]);
        let build = t.elapsed().as_secs_f64() * 1000.0;
        let Ok(m) = built else {
            println!(
                "| {label} | refused in {build:.1} ms | ({} pattern bytes) | 0 |",
                test_hooks::pattern_bytes(&[one.as_slice()])
            );
            continue;
        };
        let nodes = test_hooks::node_count(&m);
        drop(m);
        let mut values = Vec::new();
        let accepted = loop {
            values.push(gen_value(rng));
            let refs: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
            match Masker::new(&refs) {
                Ok(_) if values.len() < 25 => continue,
                Ok(_) => break "25 (all)".to_string(),
                Err(MaskError::TooLarge) => break (values.len() - 1).to_string(),
                Err(e) => panic!("{e}"),
            }
        };
        println!("| {label} | {build:.1} | {nodes} | {accepted} |");
    }
    println!();
}

fn held_back_adversarial() {
    println!("## Held back, adversarial");
    println!();
    // Output that repeats a value minus its last byte keeps the longest
    // possible live prefix after every line.
    let value = b"ghp_R3alLyS3cretT0kenValue0123456789".to_vec();
    let m = masker(std::slice::from_ref(&value));
    let mut s = m.stream();
    let mut out = Vec::new();
    let mut held = 0;
    for _ in 0..1000 {
        s.push(&value[..value.len() - 1], &mut out);
        held = held.max(s.held_back());
        s.push(b"\n", &mut out);
    }
    s.finish(&mut out);
    println!(
        "A 36-byte token printed 1000 times without its last byte: at most {held} bytes held after a push (bound: longest form, {} bytes); markers: {}.",
        m.max_held_back(),
        count(&out, MARKER)
    );
    println!();
}

fn main() {
    let quick = std::env::args().any(|a| a == "--quick");
    let mut rng = Rng(0x0a33_5eed_c0ff_ee01);
    println!(
        "# pp-mask measurements{}",
        if quick { " (quick)" } else { "" }
    );
    println!();
    throughput(&mut rng, if quick { 32 * MIB } else { 256 * MIB });
    false_positives(&mut rng, if quick { 64 * MIB } else { 1024 * MIB });
    recall(&mut rng, if quick { 200 } else { 2000 });
    held_back_adversarial();
    large_values(&mut rng);
}

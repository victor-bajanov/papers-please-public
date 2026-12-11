// SPDX-License-Identifier: BUSL-1.1
//! Shared helpers for the pp-core vector tests: load a `testdata/*.json` file and decode hex.

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]
#![allow(dead_code)]

use serde_json::Value;

/// Reads `testdata/<name>` relative to this crate.
pub fn vectors(name: &str) -> Value {
    let path = format!("{}/../../testdata/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let v: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(v["spdx"], "Apache-2.0", "{name} carries its licence");
    assert_eq!(v["provisional"], true, "{name} is provisional");
    v
}

/// The `cases` array of a vector file, which must be non-empty.
pub fn cases<'a>(v: &'a Value, member: &str) -> &'a Vec<Value> {
    let c = v[member]
        .as_array()
        .unwrap_or_else(|| panic!("no {member} array"));
    assert!(!c.is_empty(), "{member} is empty");
    c
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A small deterministic PRNG (xorshift64*) for the hand-written property tests.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    /// A random string mixing ASCII, spaces, backticks, controls, bidi, BMP and astral code points.
    pub fn unicode_string(&mut self, max_len: u64) -> String {
        let len = self.below(max_len + 1);
        let mut s = String::new();
        for _ in 0..len {
            let c = match self.below(10) {
                0 => ' ',
                1 => '`',
                2 => char::from_u32(self.below(0x20) as u32).unwrap_or('a'),
                3 => '\u{202E}',
                4 => '\u{200B}',
                5 => char::from_u32(0x80 + self.below(0xD800 - 0x80) as u32).unwrap_or('b'),
                6 => char::from_u32(0x1_0000 + self.below(0x10_0000) as u32).unwrap_or('c'),
                7 => '\'',
                _ => char::from_u32(0x21 + self.below(0x5E) as u32).unwrap_or('d'),
            };
            s.push(c);
        }
        s
    }
}

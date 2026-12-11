// SPDX-License-Identifier: BUSL-1.1
//! Helpers shared by the integration tests.
#![allow(dead_code)]

use pp_mask::{MARKER, Masker};

/// Masks `input` in one push.
pub fn mask_once(masker: &Masker, input: &[u8]) -> Vec<u8> {
    mask_chunks(masker, &[input])
}

/// Masks `input` pushed as the given chunks.
pub fn mask_chunks(masker: &Masker, chunks: &[&[u8]]) -> Vec<u8> {
    let mut stream = masker.stream();
    let mut out = Vec::new();
    for chunk in chunks {
        stream.push(chunk, &mut out);
    }
    stream.finish(&mut out);
    out
}

/// `true` when `needle` occurs in `haystack`.
pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// `a ‖ MARKER ‖ b`.
pub fn concealed(a: &[u8], b: &[u8]) -> Vec<u8> {
    [a, MARKER, b].concat()
}

/// A deterministic xorshift generator, so property tests need no dependency.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    /// Uniform in `0..n` (n > 0).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64() as u8).collect()
    }
    pub fn pick(&mut self, n: usize, alphabet: &[u8]) -> Vec<u8> {
        (0..n)
            .map(|_| alphabet[self.below(alphabet.len())])
            .collect()
    }
}

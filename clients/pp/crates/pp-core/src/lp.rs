// SPDX-License-Identifier: BUSL-1.1
//! Byte primitives of PROTOCOL.md §2: `U32`, `U64`, `LP` and `OPT`, exactly those of
//! `packages/contract/src/display.ts` plus `U64`. Vectors: `testdata/lp-primitives.json`.
//!
//! Created by card C2; owned by card C4 afterwards, which must not change these signatures.

use std::fmt;

/// An `LP` input longer than `2^32 − 1` bytes: its length has no `U32` encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LengthOverflow;

impl fmt::Display for LengthOverflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a length-prefixed field is longer than 4294967295 bytes")
    }
}

impl std::error::Error for LengthOverflow {}

/// `U32(n)`: 4 bytes, big-endian.
pub fn u32(n: u32) -> [u8; 4] {
    n.to_be_bytes()
}

/// `U64(n)`: 8 bytes, big-endian (used only for file sizes, PROTOCOL.md §10).
pub fn u64(n: u64) -> [u8; 8] {
    n.to_be_bytes()
}

/// `LP(x) = U32(len(x)) ‖ x`. A string is its UTF-8 bytes; a byte string is used as is.
pub fn lp(x: impl AsRef<[u8]>) -> Result<Vec<u8>, LengthOverflow> {
    let mut w = Writer::new();
    w.lp(x);
    w.finish()
}

/// `OPT(x)`: `0x00` when absent, `0x01 ‖ LP(x)` when present (an empty string is present).
pub fn opt(x: Option<&[u8]>) -> Result<Vec<u8>, LengthOverflow> {
    let mut w = Writer::new();
    w.opt(x);
    w.finish()
}

fn len_prefix(len: usize) -> Result<[u8; 4], LengthOverflow> {
    u32::try_from(len)
        .map(u32::to_be_bytes)
        .map_err(|_| LengthOverflow)
}

/// Builds a canonical encoding by concatenating primitives in call order.
///
/// Methods chain; an `LP` overflow is latched and reported once by [`Writer::finish`], so a
/// caller cannot use a partial encoding by mistake.
#[derive(Debug, Default, Clone)]
pub struct Writer {
    buf: Vec<u8>,
    overflow: bool,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `U32(n)`.
    pub fn u32(&mut self, n: u32) -> &mut Self {
        self.buf.extend_from_slice(&u32(n));
        self
    }

    /// Appends `U64(n)`.
    pub fn u64(&mut self, n: u64) -> &mut Self {
        self.buf.extend_from_slice(&u64(n));
        self
    }

    /// Appends `U32(n)` for a count or length `n`; an `n` above `2^32 − 1` appends nothing and
    /// is latched like an `LP` overflow, so [`Writer::finish`] reports it.
    pub fn count(&mut self, n: usize) -> &mut Self {
        match len_prefix(n) {
            Ok(prefix) => self.buf.extend_from_slice(&prefix),
            Err(LengthOverflow) => self.overflow = true,
        }
        self
    }

    /// Appends one raw byte (a tag such as `0x00`/`0x01` in a provider entry, PROTOCOL.md §6.2).
    pub fn byte(&mut self, b: u8) -> &mut Self {
        self.buf.push(b);
        self
    }

    /// Appends `LP(x)`.
    pub fn lp(&mut self, x: impl AsRef<[u8]>) -> &mut Self {
        let x = x.as_ref();
        match len_prefix(x.len()) {
            Ok(prefix) => {
                self.buf.extend_from_slice(&prefix);
                self.buf.extend_from_slice(x);
            }
            Err(LengthOverflow) => self.overflow = true,
        }
        self
    }

    /// Appends `OPT(x)`.
    pub fn opt(&mut self, x: Option<&[u8]>) -> &mut Self {
        match x {
            None => self.byte(0x00),
            Some(x) => self.byte(0x01).lp(x),
        }
    }

    /// The bytes written so far (possibly incomplete if an overflow was latched).
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// The encoding, or [`LengthOverflow`] if any `LP` input was too long.
    pub fn finish(self) -> Result<Vec<u8>, LengthOverflow> {
        if self.overflow {
            Err(LengthOverflow)
        } else {
            Ok(self.buf)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn a_length_above_u32_max_has_no_prefix() {
        assert_eq!(len_prefix(u32::MAX as usize), Ok([0xff; 4]));
        assert_eq!(len_prefix(u32::MAX as usize + 1), Err(LengthOverflow));
    }

    #[test]
    fn an_overflow_is_latched_until_finish() {
        let mut w = Writer::new();
        w.overflow = true;
        w.lp("a");
        assert_eq!(w.finish(), Err(LengthOverflow));
    }

    #[test]
    fn count_appends_the_u32_of_a_length() {
        let mut w = Writer::new();
        w.count(3);
        assert_eq!(w.finish(), Ok(vec![0, 0, 0, 3]));
        let mut w = Writer::new();
        w.count(1).lp("x").count(0);
        assert_eq!(
            w.finish(),
            Ok(vec![0, 0, 0, 1, 0, 0, 0, 1, b'x', 0, 0, 0, 0])
        );
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn a_count_above_u32_max_appends_nothing_and_latches_until_finish() {
        let mut w = Writer::new();
        w.count(u32::MAX as usize + 1);
        assert!(w.as_bytes().is_empty());
        assert_eq!(w.finish(), Err(LengthOverflow));
        // C8a-1: the latch survives later writes.
        let mut w = Writer::new();
        w.count(u32::MAX as usize + 1).lp("x");
        assert_eq!(w.finish(), Err(LengthOverflow));
        let mut w = Writer::new();
        w.count(u32::MAX as usize);
        assert_eq!(w.finish(), Ok(vec![0xff; 4]));
    }
}

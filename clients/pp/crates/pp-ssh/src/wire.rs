// SPDX-License-Identifier: BUSL-1.1
//! The SSH wire encoding (RFC 4251 §5) as a bounded reader, and the matching writers.
//!
//! Every length is checked against the bytes that remain **and** the caller's cap before anything
//! is sliced, and a read that fails spends the reader: every later read fails too, so a parser
//! cannot carry on past a fault by accident. Reads borrow from the input; nothing is allocated for
//! a length that the input does not hold. Mirrors `packages/contract/src/ssh/wire.ts`.

/// A bounded cursor over SSH wire bytes.
#[derive(Debug)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    spent: bool,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader {
            bytes,
            at: 0,
            spent: false,
        }
    }

    fn fail<T>(&mut self) -> Option<T> {
        self.spent = true;
        None
    }

    /// Bytes not yet read (0 once the reader is spent).
    pub fn remaining(&self) -> usize {
        if self.spent {
            0
        } else {
            self.bytes.len() - self.at
        }
    }

    /// Whether every byte was read and no read failed.
    pub fn done(&self) -> bool {
        !self.spent && self.at == self.bytes.len()
    }

    /// Exactly `n` raw bytes, `n` checked against what remains first.
    pub fn raw(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.spent || n > self.bytes.len() - self.at {
            return self.fail();
        }
        let out = &self.bytes[self.at..self.at + n];
        self.at += n;
        Some(out)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.raw(1).map(|b| b[0])
    }

    pub fn u32(&mut self) -> Option<u32> {
        let b = self.raw(4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Option<u64> {
        let b = self.raw(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Some(u64::from_be_bytes(a))
    }

    /// An SSH `bool` that is exactly `0` or `1` (any other byte is a fault).
    pub fn strict_bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => self.fail(),
        }
    }

    /// An SSH `string` of at most `max` bytes.
    pub fn string(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = self.u32()?;
        let n = usize::try_from(n).ok()?;
        if n > max || n > self.remaining() {
            return self.fail();
        }
        self.raw(n)
    }

    /// An SSH `string` that is a non-empty name of printable ASCII without space, at most `max`
    /// bytes (RFC 4251 §6 algorithm and key type names).
    pub fn name(&mut self, max: usize) -> Option<&'a str> {
        let b = self.string(max)?;
        if !is_name(b) {
            return self.fail();
        }
        std::str::from_utf8(b).ok()
    }
}

/// Whether `b` is a non-empty run of printable ASCII without space (`0x21..=0x7e`).
pub fn is_name(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(|c| (0x21..=0x7e).contains(c))
}

/// Appends an SSH `uint32`.
pub fn put_u32(out: &mut Vec<u8>, n: u32) {
    out.extend_from_slice(&n.to_be_bytes());
}

/// Appends an SSH `string`, or `None` when `s` is longer than `u32::MAX` bytes.
pub fn put_string(out: &mut Vec<u8>, s: &[u8]) -> Option<()> {
    put_u32(out, u32::try_from(s.len()).ok()?);
    out.extend_from_slice(s);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_read_spends_the_reader() {
        let mut r = Reader::new(&[0, 0, 0, 5, b'a', b'b']);
        assert_eq!(r.string(16), None, "length beyond the input");
        assert_eq!(r.remaining(), 0);
        assert_eq!(r.u8(), None);
        assert!(!r.done());
    }

    #[test]
    fn a_string_over_its_cap_is_refused_before_slicing() {
        let mut r = Reader::new(&[0, 0, 0, 2, b'a', b'b']);
        assert_eq!(r.string(1), None);
        let mut r = Reader::new(&[0, 0, 0, 2, b'a', b'b']);
        assert_eq!(r.string(2), Some(&b"ab"[..]));
        assert!(r.done());
    }

    #[test]
    fn names_and_bools_are_strict() {
        let mut r = Reader::new(&[0, 0, 0, 2, b'a', b' ']);
        assert_eq!(r.name(8), None);
        let mut r = Reader::new(&[0, 0, 0, 0]);
        assert_eq!(r.name(8), None);
        let mut r = Reader::new(&[2]);
        assert_eq!(r.strict_bool(), None);
        let mut r = Reader::new(&[1, 0]);
        assert_eq!(r.strict_bool(), Some(true));
        assert_eq!(r.strict_bool(), Some(false));
        assert!(r.done());
    }
}

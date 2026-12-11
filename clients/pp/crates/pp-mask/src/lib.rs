// SPDX-License-Identifier: BUSL-1.1
//! Masks released secret values in a child's stdout and stderr (design §5.13
//! step 5, plan Q17, spike A33).
//!
//! A [`Masker`] is built once from the released values. It derives every
//! encoded form of each value (raw, JSON-escaped, base64 and base64url at
//! all three alignments, URL-encoded, hex; see `forms`) and compiles them
//! into one automaton. Each output stream gets its own [`MaskStream`], which
//! replaces every occurrence of any form with [`MARKER`]. Overlapping and
//! adjacent occurrences are merged into one marker, so no byte of any
//! occurrence is ever emitted, including when one value contains another.
//!
//! Streaming is exact: after each `push`, everything is emitted except the
//! bytes a later occurrence could still cover (from the start of the
//! longest suffix that is a prefix of some form) and the markers of runs a
//! later occurrence could still extend. A value split across reads is
//! caught with no timer. The cost: a write whose last bytes start some
//! form, or that ends right after a value, waits for the next write or EOF.
//!
//! Masking is best effort (design R17); the residuals are in
//! `docs/spikes/2026-11-24-a33-masking.md`.
//!
//! Secret hygiene (plan H1): pattern storage and held-back bytes are
//! zeroized on drop and never reallocated; `Debug` prints `<redacted>`;
//! errors carry only the index of a value.
#![forbid(unsafe_code)]

mod automaton;
mod forms;

use automaton::{Automaton, NodeId, ROOT};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// What replaces a concealed value.
pub const MARKER: &[u8] = b"<concealed by pp>";

/// The shortest value that can be masked (design §5.10, `too_short`).
pub const MIN_VALUE_LEN: usize = 8;

/// The most pattern bytes (the sum of all distinct forms of all values) a
/// masker accepts. About 28 bytes of storage per automaton node (at most one
/// node per pattern byte), so at most about 230 MiB, plus 4 MiB of dense rows.
/// A 40-character token needs about 350 nodes.
pub const MAX_PATTERN_BYTES: usize = 8 << 20;

/// Why a masker could not be built. Messages are fixed strings plus the
/// index of the value; they never contain a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskError {
    /// Value `index` is shorter than [`MIN_VALUE_LEN`] bytes.
    TooShort { index: usize },
    /// The values' forms together exceed [`MAX_PATTERN_BYTES`].
    TooLarge,
}

impl fmt::Display for MaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MaskError::TooShort { index } => {
                write!(
                    f,
                    "released value {index} is shorter than {MIN_VALUE_LEN} bytes and cannot be masked"
                )
            }
            MaskError::TooLarge => f.write_str("released values are too large to mask"),
        }
    }
}

impl std::error::Error for MaskError {}

/// The compiled forms of a set of released values.
pub struct Masker {
    ac: Automaton,
}

impl Masker {
    /// Builds a masker for `values`. Refuses any value shorter than
    /// [`MIN_VALUE_LEN`] bytes, and a set whose forms exceed
    /// [`MAX_PATTERN_BYTES`]. No copy of a value outlives this call except
    /// inside the masker's zeroized storage.
    pub fn new(values: &[&[u8]]) -> Result<Masker, MaskError> {
        if let Some(index) = values.iter().position(|v| v.len() < MIN_VALUE_LEN) {
            return Err(MaskError::TooShort { index });
        }
        // Every value has at least its raw form and one hex form (three bytes
        // per byte), so refuse before building any form (review C3 L2).
        let raw_total = values.iter().fold(0usize, |t, v| t.saturating_add(v.len()));
        if raw_total.saturating_mul(3) > MAX_PATTERN_BYTES {
            return Err(MaskError::TooLarge);
        }
        // First pass: size the automaton, so that it never reallocates.
        let mut total = 0usize;
        for v in values {
            for_each_pattern(&[v], &mut |form| total = total.saturating_add(form.len()));
            if total > MAX_PATTERN_BYTES {
                return Err(MaskError::TooLarge);
            }
        }
        let mut ac = Automaton::with_capacity(total);
        for_each_pattern(values, &mut |form| ac.insert(form));
        ac.build();
        Ok(Masker { ac })
    }

    /// A new stream (one per output: stdout and stderr each get their own).
    pub fn stream(&self) -> MaskStream<'_> {
        MaskStream {
            ac: &self.ac,
            state: 0,
            pos: 0,
            emit_from: 0,
            runs: Vec::new(),
            held: Zeroizing::new(Vec::with_capacity(self.ac.max_depth())),
        }
    }

    /// The most bytes a stream can hold back (the longest form).
    pub fn max_held_back(&self) -> usize {
        self.ac.max_depth()
    }
}

/// Calls `f` with every pattern derived from `values`.
fn for_each_pattern(values: &[&[u8]], f: &mut dyn FnMut(&[u8])) {
    for v in values {
        forms::for_each_variant(v, &mut |variant, all_forms| {
            if all_forms {
                forms::for_each_form(variant, f);
            } else {
                f(variant);
            }
        });
    }
}

impl fmt::Debug for Masker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Masker(<redacted>)")
    }
}

/// Masks one output stream. Bytes go in through [`push`](Self::push) and come
/// out, masked, into the caller's buffer; [`finish`](Self::finish) flushes
/// what is held back at end of stream.
pub struct MaskStream<'a> {
    ac: &'a Automaton,
    state: NodeId,
    /// Absolute offset of the next input byte.
    pos: u64,
    /// Absolute offset of the first byte neither emitted nor concealed.
    emit_from: u64,
    /// Concealed runs `[start, end)` whose marker is not yet emitted, because
    /// a later occurrence could still touch them: sorted, disjoint and not
    /// touching. Offsets only, never bytes.
    runs: Vec<(u64, u64)>,
    /// The bytes that may still be released: `[max(emit_from, live start),
    /// pos)`, at most the automaton's depth, so this never grows past its
    /// initial capacity.
    held: Zeroizing<Vec<u8>>,
}

/// Releases bytes and markers in order, from `held ‖ input`.
struct Emitter<'s> {
    held: &'s [u8],
    /// Absolute offset of `held[0]`; `input` follows `held`.
    held_start: u64,
    input: &'s [u8],
    emit_from: u64,
    runs: &'s mut Vec<(u64, u64)>,
}

impl Emitter<'_> {
    /// Records an occurrence `[start, end)`. Its end is the largest so far,
    /// so it merges with a suffix of the pending runs (overlapping or
    /// touching), which may lower its start.
    fn add_run(&mut self, mut start: u64, end: u64) {
        while let Some(&(s, e)) = self.runs.last() {
            if e < start {
                break;
            }
            start = start.min(s);
            self.runs.pop();
        }
        self.runs.push((start, end));
    }

    /// Releases everything that no later occurrence can affect, given that
    /// every later occurrence starts at or after `live_start` (the start of
    /// the automaton's live suffix). A run is final once it ends before
    /// `live_start`; an unconcealed byte is final once it is before
    /// `live_start`.
    fn release(&mut self, out: &mut Vec<u8>, live_start: u64) {
        let mut n = 0;
        while let Some(&(s, e)) = self.runs.get(n) {
            if e >= live_start {
                break;
            }
            self.emit(out, self.emit_from, s);
            out.extend_from_slice(MARKER);
            self.emit_from = e;
            n += 1;
        }
        self.runs.drain(..n);
        let limit = match self.runs.first() {
            Some(&(s, _)) => s.min(live_start),
            None => live_start,
        };
        if limit > self.emit_from {
            self.emit(out, self.emit_from, limit);
            self.emit_from = limit;
        }
    }

    /// Emits absolute range `[from, to)` of `held ‖ input`, clipped to the
    /// bytes that exist (at end of stream `to` may be past the end).
    fn emit(&self, out: &mut Vec<u8>, from: u64, to: u64) {
        let total = self.held_start + (self.held.len() + self.input.len()) as u64;
        let to = to.min(total);
        if from >= to {
            return;
        }
        assert!(
            from >= self.held_start,
            "pp-mask: released bytes were not held"
        );
        let (from, to) = (
            (from - self.held_start) as usize,
            (to - self.held_start) as usize,
        );
        let h = self.held.len();
        if from < h {
            out.extend_from_slice(&self.held[from..to.min(h)]);
        }
        if to > h {
            out.extend_from_slice(&self.input[from.max(h) - h..to - h]);
        }
    }
}

impl MaskStream<'_> {
    /// Masks `input` and appends to `out` everything that can be released.
    pub fn push(&mut self, input: &[u8], out: &mut Vec<u8>) {
        let ac = self.ac;
        let base = self.pos;
        let held_start = base - self.held.len() as u64;
        let mut state = self.state;
        let mut emitter = Emitter {
            held: &self.held,
            held_start,
            input,
            emit_from: self.emit_from,
            runs: &mut self.runs,
        };
        for (i, &b) in input.iter().enumerate() {
            state = ac.next(state, b);
            let p1 = base + i as u64 + 1;
            if state == ROOT {
                // Fast path: nothing is live, so every pending run is final.
                if !emitter.runs.is_empty() {
                    emitter.release(out, p1);
                }
                continue;
            }
            let m = ac.out(state);
            if m == 0 {
                continue;
            }
            let live_start = p1 - u64::from(ac.depth(state));
            emitter.add_run(p1 - u64::from(m), p1);
            emitter.release(out, live_start);
        }
        let end = base + input.len() as u64;
        let live_start = end - u64::from(ac.depth(state));
        emitter.release(out, live_start);
        let emit_from = emitter.emit_from;

        // Keep the bytes that may still be released: [max(emit_from,
        // live_start), end). Bytes before live_start that were not released
        // are inside a pending run and are never needed again. Shift the
        // kept part of `held` down, zero the vacated bytes, then append the
        // kept part of `input`.
        let keep_from = emit_from.max(live_start);
        let drop_n = ((keep_from - held_start) as usize).min(self.held.len());
        let old_len = self.held.len();
        self.held.copy_within(drop_n..old_len, 0);
        let kept = old_len - drop_n;
        self.held[kept..old_len].zeroize();
        self.held.truncate(kept);
        let from_input = (keep_from.max(base) - base) as usize;
        assert!(
            kept + input.len() - from_input <= self.held.capacity(),
            "pp-mask: held bytes exceed the automaton depth"
        );
        self.held.extend_from_slice(&input[from_input..]);

        self.state = state;
        self.pos = end;
        self.emit_from = emit_from;
    }

    /// Ends the stream: emits the pending markers and the held bytes (a
    /// partial prefix that never became a value), then zeroizes them.
    pub fn finish(mut self, out: &mut Vec<u8>) {
        let end = self.pos;
        let mut emitter = Emitter {
            held: &self.held,
            held_start: end - self.held.len() as u64,
            input: &[],
            emit_from: self.emit_from,
            runs: &mut self.runs,
        };
        emitter.release(out, end + 1);
        self.held.zeroize();
    }

    /// Bytes currently held back (a suffix that could still become a value).
    pub fn held_back(&self) -> usize {
        self.held.len()
    }
}

impl fmt::Debug for MaskStream<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MaskStream(<redacted>)")
    }
}

/// Hooks for this crate's own tests. Not part of the API, and compiled only with the
/// hooks feature in `Cargo.toml`, which only this crate's dev-dependency on itself turns on.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub mod test_hooks {
    use super::{MaskStream, Masker};

    /// Size of a masker's pattern storage, and how many of its words are non-zero.
    pub struct Storage {
        pub bytes: usize,
        pub nonzero: usize,
    }

    pub fn storage(m: &Masker) -> Storage {
        let (bytes, nonzero) = m.ac.storage();
        Storage { bytes, nonzero }
    }

    /// Runs the routine that `Drop` runs, without freeing.
    pub fn wipe(m: &mut Masker) {
        m.ac.wipe();
    }

    pub fn held_nonzero(s: &MaskStream<'_>) -> usize {
        s.held.iter().filter(|&&b| b != 0).count()
    }

    /// Zeroes the held bytes in place, as `finish` and `Drop` do.
    pub fn wipe_stream(s: &mut MaskStream<'_>) {
        use zeroize::Zeroize;
        s.held.as_mut_slice().zeroize();
    }

    /// Number of automaton nodes (one per distinct pattern prefix).
    pub fn node_count(m: &Masker) -> usize {
        m.ac.node_count()
    }

    /// Every distinct form of `value`, for the throughput baseline in
    /// `examples/measure.rs`. Each form is zeroized after the call.
    pub fn for_each_form(value: &[u8], f: &mut dyn FnMut(&[u8])) {
        crate::forms::for_each_form(value, f);
    }

    /// Every pattern `Masker::new(values)` inserts, in insertion order (with
    /// repeats), for the reference implementation in the differential test.
    pub fn for_each_pattern(values: &[&[u8]], f: &mut dyn FnMut(&[u8])) {
        super::for_each_pattern(values, f);
    }

    /// The pattern bytes `Masker::new(values)` counts against
    /// `MAX_PATTERN_BYTES`.
    pub fn pattern_bytes(values: &[&[u8]]) -> usize {
        let mut total = 0usize;
        super::for_each_pattern(values, &mut |p| total = total.saturating_add(p.len()));
        total
    }
}

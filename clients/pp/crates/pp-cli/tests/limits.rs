// SPDX-License-Identifier: BUSL-1.1
//! Limits that pp-cli relies on across crates that meet only here.

/// pp-hpke releases a value only if it is at least `VALUE_MIN` bytes, and
/// pp-mask refuses one shorter than `MIN_VALUE_LEN`. If the first fell below
/// the second, step 13 of `pp run` would fail closed with UNAVAILABLE; this
/// test keeps the two from drifting apart.
#[test]
#[allow(clippy::assertions_on_constants)]
fn released_values_are_never_shorter_than_the_masker_accepts() {
    assert!(
        pp_hpke::VALUE_MIN >= pp_mask::MIN_VALUE_LEN,
        "pp-hpke must not release a value pp-mask refuses (design §5.10)"
    );
    // `run.rs`'s step-13 text and `exit.rs`'s `too_short` text both say 8.
    assert_eq!(pp_mask::MIN_VALUE_LEN, 8);
}

// SPDX-License-Identifier: BUSL-1.1
//! Reproduces `testdata/display-quoting.json` (PROTOCOL.md §7) and checks its invariants.

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]

mod common;

use common::{Rng, cases, vectors};
use pp_core::quote::q;

#[test]
fn every_display_quoting_vector_renders_identically() {
    let v = vectors("display-quoting.json");
    let mut seen = 0;
    for case in cases(&v, "cases") {
        let input: String = case["inputCodePoints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| char::from_u32(c.as_u64().unwrap() as u32).unwrap())
            .collect();
        assert_eq!(input, case["input"].as_str().unwrap(), "{}", case["name"]);
        assert_eq!(
            q(&input),
            case["output"].as_str().unwrap(),
            "{}",
            case["name"]
        );
        seen += 1;
    }
    assert_eq!(seen, 38);
}

fn is_shown_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b)) && !s.contains("  ")
}

#[test]
fn every_rendered_string_is_printable_ascii_with_no_double_space_and_no_backtick() {
    let mut rng = Rng::new(0x5eed_0001);
    for _ in 0..20_000 {
        let s = rng.unicode_string(24);
        let out = q(&s);
        assert!(is_shown_ascii(&out), "{s:?} -> {out:?}");
        assert!(!out.contains('`'), "{s:?} -> {out:?}");
        assert!(!out.is_empty());
    }
}

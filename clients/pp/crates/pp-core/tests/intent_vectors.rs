// SPDX-License-Identifier: BUSL-1.1
//! Reproduces `testdata/intent.json` (PROTOCOL.md §6.1, revision 3): pp's local subset of the
//! intent rule refuses exactly the `local: true` cases, sends `localSends` for the others and
//! never refuses an accepted intent; the binding's own check never accepts what the server
//! refuses through a rule it implements, and never refuses an accepted intent.

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]

mod common;

use common::{cases, vectors};
use pp_core::intent::{INTENT_MAX, intent_problem, local_intent};
use serde_json::Value;

/// The case's intent from its normative UTF-16 units; `None` when it is not well-formed (a Rust
/// string cannot hold it, so pp can never receive it).
fn intent_of(case: &Value) -> Option<String> {
    let units: Vec<u16> = case["utf16"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u16::try_from(u.as_u64().unwrap()).unwrap())
        .collect();
    let s = String::from_utf16(&units).ok()?;
    assert_eq!(
        case["intent"].as_str(),
        Some(s.as_str()),
        "utf16 is the intent"
    );
    Some(s)
}

#[test]
fn the_local_subset_refuses_exactly_the_local_cases_and_sends_what_the_vector_says() {
    let v = vectors("intent.json");
    assert_eq!(v["maxUtf16Units"].as_u64(), Some(INTENT_MAX as u64));
    let (mut accepted, mut local, mut sent, mut unrepresentable) = (0, 0, 0, 0);
    for case in cases(&v, "cases") {
        let name = case["name"].as_str().unwrap();
        let Some(s) = intent_of(case) else {
            assert_eq!(case["accept"], false, "{name}");
            assert_eq!(case["local"], true, "{name}");
            assert_eq!(case["reason"], "not a well-formed string", "{name}");
            unrepresentable += 1;
            continue;
        };
        let got = local_intent(&s);
        if case["accept"] == true {
            assert_eq!(
                got,
                Ok(s.as_str()),
                "{name}: an accepted intent is sent as it is"
            );
            accepted += 1;
        } else if case["local"] == true {
            assert!(got.is_err(), "{name}: refused locally");
            local += 1;
        } else {
            assert_eq!(
                got,
                Ok(case["localSends"].as_str().unwrap()),
                "{name}: sent for the server to refuse"
            );
            sent += 1;
        }
    }
    // Since the invisible-character rule: 16 accepted, 27 refused locally, 29 sent for the server
    // to refuse (16 of them for an invisible character, which pp's subset does not check), 2 that a
    // Rust string cannot hold.
    assert_eq!((accepted, local, sent, unrepresentable), (16, 27, 29, 2));
}

/// The binding's check (what `CoreBinding::with_intent` applies, without trimming) accepts every
/// accepted intent, refuses only what the server refuses, and when it refuses gives the server's
/// reason unless the server's first failing check is one the subset implements only in part
/// (the display text cleaner).
#[test]
fn the_binding_check_is_a_subset_of_the_server_rule_with_its_reasons() {
    let v = vectors("intent.json");
    let mut refused = 0;
    for case in cases(&v, "cases") {
        let name = case["name"].as_str().unwrap();
        let Some(s) = intent_of(case) else { continue };
        match intent_problem(&s) {
            None => {
                if case["accept"] == false {
                    // Left to the server: only reasons the subset does not fully implement, and
                    // invisible characters (default-ignorable code points and noncharacters),
                    // which it does not check at all.
                    let reason = case["reason"].as_str().unwrap();
                    assert!(
                        ["not clean text", "invisible character", "visibly blank"]
                            .contains(&reason),
                        "{name}: {reason}"
                    );
                }
            }
            Some(why) => {
                assert_eq!(
                    case["accept"], false,
                    "{name}: never refuses a valid intent"
                );
                // The server's first failing check may be one the subset implements only in part
                // (the cleaner) or not at all (invisible characters); pp then refuses for a later one.
                let reason = case["reason"].as_str().unwrap();
                assert!(
                    why == reason || ["not clean text", "invisible character"].contains(&reason),
                    "{name}: {why} vs {reason}"
                );
                refused += 1;
            }
        }
    }
    assert!(refused >= 20, "{refused}");
}

#[test]
fn the_local_subset_trims_rust_whitespace_and_refuses_every_listed_character() {
    assert_eq!(
        local_intent("  Deploys the site \t\n"),
        Ok("Deploys the site")
    );
    assert_eq!(local_intent("\u{3000}x\u{2003}"), Ok("x"));
    assert_eq!(local_intent(""), Err("empty"));
    assert_eq!(local_intent(" \t\u{a0}\u{3000} "), Err("empty"));
    let listed = (0x00..=0x1f)
        .chain(0x7f..=0x9f)
        .chain([0x2028, 0x2029, 0x061c, 0x200e, 0x200f])
        .chain(0x202a..=0x202e)
        .chain(0x2066..=0x2069);
    for cp in listed {
        let c = char::from_u32(cp).unwrap();
        let s = format!("a{c}b");
        assert_eq!(local_intent(&s), Err("not clean text"), "U+{cp:04X}");
    }
    for cp in [0xe000, 0xf8ff, 0xf0000, 0xffffd, 0x100000, 0x10fffd, 0xeabc] {
        let c = char::from_u32(cp).unwrap();
        assert_eq!(
            local_intent(&format!("a{c}b")),
            Err("private-use character"),
            "U+{cp:04X}"
        );
    }
    for cp in [0xf900, 0xe01ef, 0xffffe, 0x10fffe, 0xd7ff] {
        let c = char::from_u32(cp).unwrap();
        assert!(local_intent(&format!("a{c}b")).is_ok(), "U+{cp:04X}");
    }
    assert_eq!(local_intent("a  b"), Err("not clean text"));
    // 500 UTF-16 units pass, 501 do not, counted in UTF-16 (an astral character is two).
    assert!(local_intent(&"a".repeat(500)).is_ok());
    assert_eq!(local_intent(&"a".repeat(501)), Err("over 500 UTF-16 units"));
    assert!(local_intent(&"\u{1F680}".repeat(250)).is_ok());
    assert_eq!(
        local_intent(&format!("{}a", "\u{1F680}".repeat(250))),
        Err("over 500 UTF-16 units")
    );
    // Trimming happens before the length check.
    assert!(local_intent(&format!(" {} ", "a".repeat(500))).is_ok());
}

#[test]
fn the_binding_check_refuses_a_leading_or_trailing_space_and_does_not_trim() {
    assert_eq!(intent_problem(" x"), Some("leading or trailing space"));
    assert_eq!(intent_problem("x "), Some("leading or trailing space"));
    assert_eq!(intent_problem(" "), Some("leading or trailing space"));
    assert_eq!(intent_problem("\tx"), Some("not clean text"));
    assert_eq!(intent_problem(" \u{e000}b"), Some("private-use character"));
    assert_eq!(intent_problem("x"), None);
}

// SPDX-License-Identifier: BUSL-1.1
//! `testdata/script-digest.json` (PROTOCOL.md §10.3), reproduced byte for byte: the file set
//! (program first, argument files deduplicated and sorted), each file's own binding and record,
//! the fact and `digestInput`, and the refusals (a program that cannot be bound by content).

use pp_context::Reason;
use pp_context::digest::sha256;
use pp_context::script::{
    Binding, SCRIPT_CONTENT_LIMIT, SCRIPT_DOMAIN, ScriptFile, script_outcome, script_set,
};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/script-digest.json"
    );
    let text = std::fs::read_to_string(path).expect("read script-digest.json");
    serde_json::from_str(&text).expect("parse script-digest.json")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is not a string"))
}

fn arr<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key} is not an array"))
}

/// One file of a case, as the provider found it, turned into its record input: a readable
/// regular file at most 256 MiB is bound by content, a larger one by size, an unreadable one by
/// size with its own tag.
fn file(v: &Value) -> ScriptFile {
    let size: u64 = s(v, "size").parse().expect("size");
    let binding = match s(v, "kind") {
        "unreadable" => Binding::Unreadable,
        "file" if size > SCRIPT_CONTENT_LIMIT => {
            assert!(
                v.get("contentHex").is_none(),
                "an over-limit file is not read"
            );
            Binding::OverLimit
        }
        "file" => {
            let c = unhex(s(v, "contentHex"));
            assert_eq!(c.len() as u64, size, "size is the content length");
            Binding::Content(sha256(&c))
        }
        k => panic!("unknown kind {k}"),
    };
    ScriptFile {
        path: unhex(s(v, "pathHex")),
        real: unhex(s(v, "realHex")),
        size,
        executable: v["executable"].as_bool().expect("executable"),
        binding,
    }
}

fn binding_name(b: &Binding) -> &'static str {
    match b {
        Binding::Content(_) => "content",
        Binding::OverLimit => "over",
        Binding::Unreadable => "unreadable",
    }
}

#[test]
fn the_header_names_the_domain_and_the_limit() {
    let v = vectors();
    assert_eq!(s(&v, "domain"), SCRIPT_DOMAIN);
    assert_eq!(SCRIPT_DOMAIN, "papers-please-ctx-script-v1");
    assert_eq!(s(&v, "contentLimit"), SCRIPT_CONTENT_LIMIT.to_string());
    assert_eq!(SCRIPT_CONTENT_LIMIT, 256 * 1024 * 1024);
}

#[test]
fn every_case_reproduces_the_set_bindings_records_facts_and_digest() {
    let v = vectors();
    let cases = arr(&v, "cases");
    assert!(cases.len() >= 10, "too few cases");
    for case in cases {
        let name = s(case, "name");
        let program = file(&case["program"]);
        let args: Vec<ScriptFile> = arr(case, "argumentFiles").iter().map(file).collect();
        let set = script_set(program, args, |f: &ScriptFile| f.path.clone());
        let want = arr(&case["expect"], "files");
        assert_eq!(set.len(), want.len(), "{name}: set size");
        for (f, w) in set.iter().zip(want) {
            assert_eq!(hex(&f.path), s(w, "pathHex"), "{name}: set order");
            assert_eq!(binding_name(&f.binding), s(w, "binding"), "{name}: binding");
            assert_eq!(hex(&f.encode()), s(w, "recordHex"), "{name}: record");
        }
        let (facts, digest) = script_outcome(&set).expect("collected");
        let want_facts: Vec<(String, String)> = arr(&case["expect"], "facts")
            .iter()
            .map(|p| {
                (
                    p[0].as_str().expect("label").to_owned(),
                    p[1].as_str().expect("value").to_owned(),
                )
            })
            .collect();
        assert_eq!(facts, want_facts, "{name}: facts");
        assert_eq!(
            hex(&digest),
            s(&case["expect"], "digestInput"),
            "{name}: digestInput"
        );
    }
}

#[test]
fn every_refusal_is_refused_with_its_reason() {
    let v = vectors();
    let refusals = arr(&v, "refusals");
    assert!(refusals.len() >= 3, "too few refusals");
    for case in refusals {
        let name = s(case, "name");
        let program = file(&case["program"]);
        let args: Vec<ScriptFile> = arr(case, "argumentFiles").iter().map(file).collect();
        let set = script_set(program, args, |f: &ScriptFile| f.path.clone());
        let got = script_outcome(&set).expect_err(name);
        assert_eq!(got.to_string(), s(case, "reason"), "{name}");
        assert!(matches!(
            got,
            Reason::ProgramUnreadable | Reason::ProgramTooLarge
        ));
    }
}

#[test]
fn every_binding_appears_in_a_collected_case() {
    let v = vectors();
    let seen: Vec<String> = arr(&v, "cases")
        .iter()
        .flat_map(|c| {
            arr(&c["expect"], "files")
                .iter()
                .map(|f| s(f, "binding").to_owned())
        })
        .collect();
    for b in ["content", "over", "unreadable"] {
        assert!(seen.iter().any(|x| x == b), "binding {b} has no case");
    }
}

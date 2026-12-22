// SPDX-License-Identifier: BUSL-1.1
//! `testdata/script-digest-v2.json` (script provider version 2, plan SR-D6), reproduced byte for
//! byte: the set (program, argument files, imports, each with its role and kind), each record, the
//! inline, unresolved and remote lists in their bound order, the fact and `digestInput`; the
//! refusals; the content classification; and the wire bounds (SR-D7), which the builder refuses
//! rather than truncates (R2a-D1).

#![allow(clippy::unwrap_used)]

use pp_context::Reason;
use pp_context::digest::sha256;
use pp_context::imports::{Unresolved, Why};
use pp_context::lang::is_binary;
use pp_context::remote::RemoteKind;
use pp_context::script::{
    Binding, Kind, RemoteEntry, Role, SCRIPT_CONTENT_LIMIT, SCRIPT_V2_DOMAIN, ScriptFileV2,
    ScriptV2, V2Error, V2List,
};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/script-digest-v2.json"
    );
    let text = std::fs::read_to_string(path).expect("read script-digest-v2.json");
    serde_json::from_str(&text).expect("parse script-digest-v2.json")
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

fn kind(word: &str) -> Kind {
    match word {
        "text" => Kind::Text,
        "binary" => Kind::Binary,
        k => panic!("unknown kind {k}"),
    }
}

/// One input file as pp found it. The role is the builder's to set.
fn file(v: &Value) -> ScriptFileV2 {
    let size: u64 = s(v, "size").parse().expect("size");
    let binding = match s(v, "read") {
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
        k => panic!("unknown read {k}"),
    };
    ScriptFileV2 {
        path: unhex(s(v, "pathHex")),
        real: unhex(s(v, "realHex")),
        role: Role::Argument,
        size,
        executable: v["executable"].as_bool().expect("executable"),
        kind: kind(s(v, "kind")),
        binding,
    }
}

fn why(word: &str) -> Why {
    *[
        Why::Dynamic,
        Why::Outside,
        Why::Depth,
        Why::Count,
        Why::Size,
        Why::Unreadable,
    ]
    .iter()
    .find(|w| w.as_str() == word)
    .unwrap_or_else(|| panic!("unknown why {word}"))
}

fn remote_kind(word: &str) -> RemoteKind {
    *[
        RemoteKind::PipeShell,
        RemoteKind::DownloadExec,
        RemoteKind::Pip,
        RemoteKind::Npm,
        RemoteKind::GitClone,
        RemoteKind::Docker,
        RemoteKind::GoRun,
        RemoteKind::EvalSubst,
        RemoteKind::Base64Shell,
    ]
    .iter()
    .find(|k| k.as_str() == word)
    .unwrap_or_else(|| panic!("unknown remote kind {word}"))
}

fn role_name(r: Role) -> &'static str {
    match r {
        Role::Program => "program",
        Role::Argument => "argument",
        Role::Import => "import",
    }
}

fn binding_name(b: &Binding) -> &'static str {
    match b {
        Binding::Content(_) => "content",
        Binding::OverLimit => "over",
        Binding::Unreadable => "unreadable",
    }
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Text => "text",
        Kind::Binary => "binary",
    }
}

/// The case's inputs, through the builder (which orders, deduplicates and sets roles).
fn build(case: &Value) -> ScriptV2 {
    let program = file(&case["program"]);
    let args = arr(case, "argumentFiles").iter().map(file).collect();
    let imports = arr(case, "importFiles").iter().map(file).collect();
    let inline = arr(case, "inline")
        .iter()
        .map(|i| u32::try_from(i.as_u64().expect("index")).expect("u32"))
        .collect();
    let unresolved = arr(case, "unresolved")
        .iter()
        .map(|u| Unresolved {
            path: unhex(s(u, "pathHex")),
            why: why(s(u, "why")),
        })
        .collect();
    let remote = arr(case, "remote")
        .iter()
        .map(|r| RemoteEntry {
            file: unhex(s(r, "fileHex")),
            line: u32::try_from(r["line"].as_u64().expect("line")).expect("u32"),
            kind: remote_kind(s(r, "kind")),
            target: s(r, "target").to_owned(),
        })
        .collect();
    ScriptV2::build(program, args, imports, inline, unresolved, remote)
}

fn argc(case: &Value) -> usize {
    usize::try_from(case["argc"].as_u64().expect("argc")).expect("usize")
}

#[test]
fn the_header_names_the_domain_and_the_vocabularies() {
    let v = vectors();
    assert_eq!(s(&v, "domain"), SCRIPT_V2_DOMAIN);
    assert_eq!(SCRIPT_V2_DOMAIN, "papers-please-ctx-script-v2");
    let whys: Vec<&str> = arr(&v, "why").iter().map(|w| w.as_str().unwrap()).collect();
    assert_eq!(whys.len(), 6);
    for w in &whys {
        assert_eq!(why(w).as_str(), *w);
    }
    let kinds: Vec<&str> = arr(&v, "remoteKinds")
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert_eq!(kinds.len(), 9);
    for k in &kinds {
        assert_eq!(remote_kind(k).as_str(), *k);
    }
    let roles: Vec<&str> = arr(&v, "roles")
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert_eq!(roles, vec!["program", "argument", "import"]);
}

#[test]
fn every_case_reproduces_the_set_records_lists_facts_and_digest() {
    let v = vectors();
    let cases = arr(&v, "cases");
    assert_eq!(cases.len(), 22, "case count");
    for case in cases {
        let name = s(case, "name");
        let script = build(case);
        let want = &case["expect"];
        let want_files = arr(want, "files");
        assert_eq!(script.files.len(), want_files.len(), "{name}: set size");
        for (f, w) in script.files.iter().zip(want_files) {
            assert_eq!(hex(&f.path), s(w, "pathHex"), "{name}: set order");
            assert_eq!(role_name(f.role), s(w, "role"), "{name}: role");
            assert_eq!(kind_name(f.kind), s(w, "kind"), "{name}: kind");
            assert_eq!(binding_name(&f.binding), s(w, "binding"), "{name}: binding");
            assert_eq!(hex(&f.encode()), s(w, "recordHex"), "{name}: record");
        }
        let want_inline: Vec<u32> = arr(want, "inline")
            .iter()
            .map(|i| u32::try_from(i.as_u64().unwrap()).unwrap())
            .collect();
        assert_eq!(script.inline, want_inline, "{name}: inline");
        let got_unresolved: Vec<(String, &str)> = script
            .unresolved
            .iter()
            .map(|u| (hex(&u.path), u.why.as_str()))
            .collect();
        let want_unresolved: Vec<(String, &str)> = arr(want, "unresolved")
            .iter()
            .map(|u| (s(u, "pathHex").to_owned(), s(u, "why")))
            .collect();
        assert_eq!(got_unresolved, want_unresolved, "{name}: unresolved");
        let got_remote: Vec<(String, u64, &str, &str)> = script
            .remote
            .iter()
            .map(|r| {
                (
                    hex(&r.file),
                    u64::from(r.line),
                    r.kind.as_str(),
                    r.target.as_str(),
                )
            })
            .collect();
        let want_remote: Vec<(String, u64, &str, &str)> = arr(want, "remote")
            .iter()
            .map(|r| {
                (
                    s(r, "fileHex").to_owned(),
                    r["line"].as_u64().unwrap(),
                    s(r, "kind"),
                    s(r, "target"),
                )
            })
            .collect();
        assert_eq!(got_remote, want_remote, "{name}: remote");

        let (facts, digest) = script.outcome(argc(case)).expect(name);
        let want_facts: Vec<(String, String)> = arr(want, "facts")
            .iter()
            .map(|p| {
                (
                    p[0].as_str().expect("label").to_owned(),
                    p[1].as_str().expect("value").to_owned(),
                )
            })
            .collect();
        assert_eq!(facts, want_facts, "{name}: facts");
        assert_eq!(hex(&digest), s(want, "digestInput"), "{name}: digestInput");
    }
}

#[test]
fn every_refusal_is_refused_with_its_reason() {
    let v = vectors();
    let refusals = arr(&v, "refusals");
    assert_eq!(refusals.len(), 3, "refusal count");
    for case in refusals {
        let name = s(case, "name");
        let got = build(case).outcome(argc(case)).expect_err(name);
        assert_eq!(got.to_string(), s(case, "reason"), "{name}");
        assert!(matches!(
            got,
            V2Error::Reason(Reason::ProgramUnreadable | Reason::ProgramTooLarge)
        ));
    }
}

/// SR-D31: the kind is `lang::is_binary`, the one rule R2b ported (not a second copy).
#[test]
fn every_classification_case_is_lang_is_binary() {
    let v = vectors();
    let cases = arr(&v, "classify");
    assert_eq!(cases.len(), 13, "classify count");
    for case in cases {
        let bytes = unhex(s(case, "contentHex"));
        let want = s(case, "kind") == "binary";
        assert_eq!(is_binary(&bytes), want, "{}", s(case, "name"));
        assert_eq!(
            Kind::of(&bytes),
            kind(s(case, "kind")),
            "{}",
            s(case, "name")
        );
    }
}

/// The main scenario's inputs, for the bound tests below.
fn scenario() -> Value {
    let v = vectors();
    arr(&v, "cases")
        .iter()
        .find(|c| s(c, "name").starts_with("the revision 3 wire scenario"))
        .expect("scenario")
        .clone()
}

fn unresolved_n(n: usize) -> Vec<Unresolved> {
    (0..n)
        .map(|i| Unresolved {
            path: format!("$X{i:03}").into_bytes(),
            why: Why::Dynamic,
        })
        .collect()
}

fn base(case: &Value) -> (ScriptFileV2, Vec<ScriptFileV2>, Vec<ScriptFileV2>) {
    (
        file(&case["program"]),
        arr(case, "argumentFiles").iter().map(file).collect(),
        arr(case, "importFiles").iter().map(file).collect(),
    )
}

/// R2a-D1: a list over its wire cap is never truncated: the outcome is refused, naming the list.
#[test]
fn a_list_over_its_wire_cap_is_refused_not_truncated() {
    let case = scenario();
    let argc = argc(&case);
    let (p, a, i) = base(&case);

    // 64 unresolved entries: accepted, all 64 kept; 65: refused.
    let ok = ScriptV2::build(
        p.clone(),
        a.clone(),
        i.clone(),
        vec![],
        unresolved_n(64),
        vec![],
    );
    assert_eq!(ok.unresolved.len(), 64);
    assert!(ok.outcome(argc).is_ok());
    let over = ScriptV2::build(
        p.clone(),
        a.clone(),
        i.clone(),
        vec![],
        unresolved_n(65),
        vec![],
    );
    assert_eq!(over.unresolved.len(), 65, "the builder keeps every entry");
    assert_eq!(
        over.outcome(argc).unwrap_err(),
        V2Error::TooMany(V2List::Unresolved)
    );

    // Remote: 64 accepted, 65 refused.
    let remote = |n: usize| -> Vec<RemoteEntry> {
        (0..n)
            .map(|k| RemoteEntry {
                file: p.path.clone(),
                line: u32::try_from(k + 1).unwrap(),
                kind: RemoteKind::Pip,
                target: format!("pkg{k}"),
            })
            .collect()
    };
    let ok = ScriptV2::build(p.clone(), a.clone(), i.clone(), vec![], vec![], remote(64));
    assert!(ok.outcome(argc).is_ok());
    let over = ScriptV2::build(p.clone(), a.clone(), i.clone(), vec![], vec![], remote(65));
    assert_eq!(
        over.outcome(argc).unwrap_err(),
        V2Error::TooMany(V2List::Remote)
    );

    // Inline: 16 accepted, 17 refused (argc large enough for each index).
    let inline = |n: u32| -> Vec<u32> { (1..=n).collect() };
    let ok = ScriptV2::build(p.clone(), a.clone(), i.clone(), inline(16), vec![], vec![]);
    assert!(ok.outcome(40).is_ok());
    let over = ScriptV2::build(p.clone(), a.clone(), i.clone(), inline(17), vec![], vec![]);
    assert_eq!(
        over.outcome(40).unwrap_err(),
        V2Error::TooMany(V2List::Inline)
    );

    // Argument files: 255 accepted, 256 refused.
    let args = |n: usize| -> Vec<ScriptFileV2> {
        (0..n)
            .map(|k| {
                let mut f = a[0].clone();
                f.path = format!("/w/a{k:04}").into_bytes();
                f
            })
            .collect()
    };
    let ok = ScriptV2::build(p.clone(), args(255), vec![], vec![], vec![], vec![]);
    assert!(ok.outcome(300).is_ok());
    let over = ScriptV2::build(p.clone(), args(256), vec![], vec![], vec![], vec![]);
    assert_eq!(
        over.outcome(300).unwrap_err(),
        V2Error::TooMany(V2List::Arguments)
    );

    // Imports: 32 accepted, 33 refused.
    let imports = |n: usize| -> Vec<ScriptFileV2> {
        (0..n)
            .map(|k| {
                let mut f = i[0].clone();
                f.path = format!("/w/i{k:04}").into_bytes();
                f
            })
            .collect()
    };
    let ok = ScriptV2::build(p.clone(), a.clone(), imports(32), vec![], vec![], vec![]);
    assert!(ok.outcome(argc).is_ok());
    let over = ScriptV2::build(p.clone(), a.clone(), imports(33), vec![], vec![], vec![]);
    assert_eq!(
        over.outcome(argc).unwrap_err(),
        V2Error::TooMany(V2List::Imports)
    );
    assert_eq!(
        V2Error::TooMany(V2List::Unresolved).to_string(),
        "more than 64 unresolved imports"
    );
}

/// The other wire rules the server checks (SR-D7, SR-D32) are checked before a digest is given,
/// so pp never binds a set the server would refuse.
#[test]
fn entries_the_server_would_refuse_are_refused() {
    let case = scenario();
    let argc = argc(&case);
    let (p, a, i) = base(&case);
    let with = |inline: Vec<u32>, unresolved: Vec<Unresolved>, remote: Vec<RemoteEntry>| {
        ScriptV2::build(p.clone(), a.clone(), i.clone(), inline, unresolved, remote).outcome(argc)
    };
    // Inline index 0 and index argc.
    assert!(matches!(
        with(vec![0], vec![], vec![]),
        Err(V2Error::Invalid(_))
    ));
    let argc_u32 = u32::try_from(argc).unwrap();
    assert!(matches!(
        with(vec![argc_u32], vec![], vec![]),
        Err(V2Error::Invalid(_))
    ));
    assert!(with(vec![argc_u32 - 1], vec![], vec![]).is_ok());
    let entry = |file: &[u8], line: u32, target: &str| RemoteEntry {
        file: file.to_vec(),
        line,
        kind: RemoteKind::PipeShell,
        target: target.to_owned(),
    };
    // A remote entry in a file outside the set.
    assert!(matches!(
        with(vec![], vec![], vec![entry(b"/elsewhere.sh", 1, "x")]),
        Err(V2Error::Invalid(_))
    ));
    // Line 0, an empty, unclean or over-long target.
    for bad in [
        entry(&p.path, 0, "x"),
        entry(&p.path, 1, ""),
        entry(&p.path, 1, "a  b"),
        entry(&p.path, 1, "a\u{1b}b"),
        entry(&p.path, 1, &"t".repeat(513)),
    ] {
        assert!(matches!(
            with(vec![], vec![], vec![bad]),
            Err(V2Error::Invalid(_))
        ));
    }
    assert!(with(vec![], vec![], vec![entry(&p.path, 1, &"t".repeat(512))]).is_ok());
    // An unresolved path over 4096 bytes.
    let long = Unresolved {
        path: vec![b'a'; 4097],
        why: Why::Dynamic,
    };
    assert!(matches!(
        with(vec![], vec![long], vec![]),
        Err(V2Error::Invalid(_))
    ));
    let ok = Unresolved {
        path: vec![b'a'; 4096],
        why: Why::Dynamic,
    };
    assert!(with(vec![], vec![ok], vec![]).is_ok());
}

/// The builder's order: duplicates collapse, lists sort as bound (why and kind by their words).
#[test]
fn the_builder_sorts_and_deduplicates_the_lists() {
    let case = scenario();
    let (p, a, i) = base(&case);
    let u = |path: &str, why: Why| Unresolved {
        path: path.as_bytes().to_vec(),
        why,
    };
    let script = ScriptV2::build(
        p.clone(),
        a,
        i,
        vec![2, 1, 2],
        vec![
            u("b", Why::Size),
            u("b", Why::Count),
            u("a", Why::Unreadable),
            u("b", Why::Size),
        ],
        vec![],
    );
    assert_eq!(script.inline, vec![1, 2]);
    let got: Vec<(&[u8], &str)> = script
        .unresolved
        .iter()
        .map(|x| (x.path.as_slice(), x.why.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            (&b"a"[..], "unreadable"),
            (&b"b"[..], "count"),
            (&b"b"[..], "size")
        ]
    );
}

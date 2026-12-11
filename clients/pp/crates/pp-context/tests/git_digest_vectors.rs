// SPDX-License-Identifier: BUSL-1.1
//! `testdata/git-digest.json` (PROTOCOL.md §10.2), reproduced byte for byte, stage by stage: object
//! ids and tree parsing (cross-checked against the real `git`), refused trees, and the digest cases.

use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};

use pp_context::digest::{
    HashAlgo, NotBound, UNTRACKED_CONTENT_LIMIT, Untracked, Wt, commit_tree, contents_bound,
    git_digest_input, git_facts, object_id, parse_tree, sha256, untracked_set,
};
use serde_json::Value;
use tempfile::TempDir;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/git-digest.json"
    );
    let text = std::fs::read_to_string(path).expect("read git-digest.json");
    serde_json::from_str(&text).expect("parse git-digest.json")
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

fn algo(v: &Value) -> HashAlgo {
    match s(v, "algo") {
        "sha1" => HashAlgo::Sha1,
        "sha256" => HashAlgo::Sha256,
        a => panic!("unknown algo {a}"),
    }
}

/// `git hash-object -t <type> --stdin` in a fresh repository of the given object format.
fn git_hash_object(algo: HashAlgo, kind: &str, content: &[u8]) -> String {
    let dir = TempDir::new().expect("tempdir");
    let format = match algo {
        HashAlgo::Sha1 => "sha1",
        HashAlgo::Sha256 => "sha256",
    };
    let ok = Command::new("git")
        .args(["init", "-q", &format!("--object-format={format}")])
        .current_dir(dir.path())
        .status()
        .expect("git init")
        .success();
    assert!(ok);
    let mut child = Command::new("git")
        .args(["hash-object", "-t", kind, "--stdin"])
        .current_dir(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("git hash-object");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(content)
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert!(out.status.success(), "git hash-object refused the object");
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .trim()
        .to_owned()
}

fn wt_of(entry: &Value) -> Wt {
    match s(entry, "kind") {
        "absent" => Wt::Absent,
        k @ ("file" | "exec") => {
            let content = unhex(s(entry, "contentHex"));
            Wt::File {
                size: content.len() as u64,
                sha256: sha256(&content),
                executable: k == "exec",
            }
        }
        "symlink" => Wt::Symlink {
            target_sha256: sha256(&unhex(s(entry, "targetHex"))),
        },
        "other" => Wt::Other,
        "submodule" => Wt::Submodule {
            head: s(entry, "head").to_owned(),
        },
        k => panic!("unknown worktree kind {k}"),
    }
}

#[test]
fn every_git_object_vector_reproduces_and_matches_real_git() {
    let v = vectors();
    let objects = arr(&v, "objects");
    assert_eq!(objects.len(), 8);
    for o in objects {
        let name = s(o, "name");
        let algo = algo(o);
        let kind = s(o, "type");
        let content = unhex(s(o, "contentHex"));
        let exp = &o["expect"];
        let id = object_id(algo, kind, &content);
        assert_eq!(hex(&id), s(exp, "idHex"), "{name}: id");
        assert_eq!(
            git_hash_object(algo, kind, &content),
            s(exp, "idHex"),
            "{name}: git agrees"
        );
        match kind {
            "tree" => {
                let entries = parse_tree(&content, algo).expect("parse tree");
                let want = arr(exp, "entries");
                assert_eq!(entries.len(), want.len(), "{name}: entry count");
                for (e, w) in entries.iter().zip(want) {
                    assert_eq!(e.mode, s(w, "mode").as_bytes(), "{name}: mode");
                    assert_eq!(hex(&e.name), s(w, "nameHex"), "{name}: name");
                    assert_eq!(hex(&e.oid), s(w, "oidHex"), "{name}: oid");
                }
            }
            "commit" => {
                assert_eq!(
                    commit_tree(&content, algo).expect("tree line"),
                    s(exp, "treeHex"),
                    "{name}: tree"
                );
            }
            _ => {}
        }
    }
}

#[test]
fn every_refused_tree_vector_is_refused() {
    let v = vectors();
    let refused = arr(&v, "refusedTrees");
    assert_eq!(refused.len(), 7);
    for t in refused {
        assert!(
            parse_tree(&unhex(s(t, "contentHex")), algo(t)).is_err(),
            "{}",
            s(t, "name")
        );
    }
}

#[test]
fn every_git_digest_case_reproduces_stage_by_stage_and_byte_for_byte() {
    let v = vectors();
    assert_eq!(s(&v, "domain"), "papers-please-ctx-git-v1");
    let cases = arr(&v, "cases");
    assert_eq!(cases.len(), 19, "PROTOCOL.md §10.2 promises 19 cases");
    let mut consumed = 0;
    for case in cases {
        let name = s(case, "name");
        let exp = &case["expect"];
        let head = s(case, "head");

        let changed: Vec<(Vec<u8>, Wt)> = arr(case, "changed")
            .iter()
            .map(|w| (unhex(s(w, "pathHex")), wt_of(w)))
            .collect();
        let mut sorted = changed.clone();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        let exp_changed = arr(exp, "changed");
        assert_eq!(sorted.len(), exp_changed.len(), "{name}: changed count");
        for ((path, wt), e) in sorted.iter().zip(exp_changed) {
            assert_eq!(hex(path), s(e, "pathHex"), "{name}: changed order");
            assert_eq!(hex(&wt.encode()), s(e, "wtHex"), "{name}: wt bytes");
        }

        let mut listed: Vec<(Vec<u8>, &Value)> = Vec::new();
        // The two listings, then the files pp found by walking untracked nested repositories.
        for key in ["untrackedOthers", "untrackedGitignores", "untrackedWalked"] {
            for u in arr(case, key) {
                listed.push((unhex(s(u, "pathHex")), u));
            }
        }
        let tracked: BTreeSet<Vec<u8>> = arr(case, "tracked")
            .iter()
            .map(|p| unhex(s(p, "pathHex")))
            .collect();
        let gitlinks: Vec<Vec<u8>> = arr(case, "gitlinks")
            .iter()
            .map(|p| unhex(s(p, "pathHex")))
            .collect();
        let set = untracked_set(listed, &tracked, &gitlinks);
        let exp_union: Vec<String> = arr(exp, "untrackedSorted")
            .iter()
            .map(|x| x.as_str().expect("hex").to_owned())
            .collect();
        assert_eq!(
            set.iter().map(|(p, _)| hex(p)).collect::<Vec<_>>(),
            exp_union,
            "{name}: untracked set"
        );

        // A special entry forces sizes only; else the limit counts the lstat sizes of untracked
        // regular files only.
        let size = |u: &Value| -> u64 { s(u, "size").parse().expect("size") };
        let total: u64 = set
            .iter()
            .filter(|(_, u)| matches!(s(u, "kind"), "file" | "exec"))
            .map(|(_, u)| size(u))
            .sum();
        let not_bound = if set.iter().any(|(_, u)| s(u, "kind") == "special") {
            Some(NotBound::Special)
        } else if !contents_bound(total) {
            Some(NotBound::OverLimit)
        } else {
            None
        };
        let untracked = match not_bound {
            None => Untracked::Contents(set.iter().map(|(p, u)| (p.clone(), wt_of(u))).collect()),
            Some(why) => {
                Untracked::Sizes(set.iter().map(|(p, u)| (p.clone(), size(u))).collect(), why)
            }
        };
        assert_eq!(
            format!("{:02x}", untracked.mode_byte()),
            s(exp, "untrackedMode"),
            "{name}: untracked mode byte"
        );
        let exp_ut: Vec<String> = arr(exp, "untrackedUt")
            .iter()
            .map(|x| x.as_str().expect("hex").to_owned())
            .collect();
        assert_eq!(
            untracked
                .records()
                .iter()
                .map(|(_, ut)| hex(ut))
                .collect::<Vec<_>>(),
            exp_ut,
            "{name}: untracked ut bytes"
        );

        let facts = git_facts(head, changed.len(), untracked.len(), not_bound);
        let exp_facts: Vec<(String, String)> = arr(exp, "facts")
            .iter()
            .map(|f| {
                (
                    f[0].as_str().expect("label").to_owned(),
                    f[1].as_str().expect("value").to_owned(),
                )
            })
            .collect();
        assert_eq!(facts, exp_facts, "{name}: facts");

        let digest = git_digest_input(head, &changed, &untracked).expect("digest");
        assert_eq!(hex(&digest), s(exp, "digestInput"), "{name}: digestInput");
        consumed += 1;
    }
    assert_eq!(consumed, cases.len(), "every vector case is consumed");
}

#[test]
fn the_untracked_content_limit_is_32_mib_inclusive_and_the_fallback_fact_is_fixed() {
    assert_eq!(UNTRACKED_CONTENT_LIMIT, 33_554_432);
    assert!(contents_bound(0));
    assert!(contents_bound(UNTRACKED_CONTENT_LIMIT));
    assert!(!contents_bound(UNTRACKED_CONTENT_LIMIT + 1));
    assert!(!contents_bound(u64::MAX));
    let facts = |n, why| git_facts("", 0, n, why)[2].1.clone();
    let over = Some(NotBound::OverLimit);
    let special = Some(NotBound::Special);
    assert_eq!(facts(0, None), "0 files");
    assert_eq!(facts(1, None), "1 file");
    assert_eq!(facts(2, None), "2 files");
    assert_eq!(facts(1, over), "1 file (contents not bound: over 32 MiB)");
    assert_eq!(
        facts(1240, over),
        "1240 files (contents not bound: over 32 MiB)"
    );
    assert_eq!(
        facts(3, special),
        "3 files (contents not bound: special or unreadable file)"
    );
}

#[test]
fn size_only_and_content_bound_untracked_sets_never_share_a_digest_input() {
    // The same path with a "size" whose U64 bytes start like a wt record must still differ,
    // because the mode byte comes first.
    let head = "8d1f3c2b7a6e5d4c3b2a19087f6e5d4c3b2a1908";
    let d = |u: &Untracked| git_digest_input(head, &[], u).expect("digest");
    let mut seen = std::collections::BTreeSet::new();
    for entries in [vec![(b"a".to_vec(), 0u64)], Vec::new()] {
        let contents = Untracked::Contents(
            entries
                .iter()
                .map(|(p, _)| (p.clone(), Wt::Other))
                .collect(),
        );
        assert!(seen.insert(d(&contents)));
        for why in [NotBound::OverLimit, NotBound::Special] {
            assert!(seen.insert(d(&Untracked::Sizes(entries.clone(), why))));
        }
    }
}

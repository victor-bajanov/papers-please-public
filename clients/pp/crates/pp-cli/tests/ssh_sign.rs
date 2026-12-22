// SPDX-License-Identifier: BUSL-1.1
//! `pp ssh-sign` end to end: the real binary as git calls it, in a real temporary repository,
//! against `FakeServer` on 127.0.0.1 (plan P8, SB24, SB29, SB29a; D15).

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use common::*;
use pp_api::fake::fake_signature;
use pp_api::wire::{CreateSignApprovalRequest, Endpoint};
use pp_ssh::keys::PublicKey;
use pp_ssh::sshsig::{self, HashAlg};

fn key_line() -> String {
    let p = format!(
        "{}/../../testdata/ssh-agent.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value = serde_json::from_slice(&fs::read(p).unwrap()).unwrap();
    v["keys"][0]["pubLine"].as_str().unwrap().to_owned()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("/usr/bin/git")
        .args(["-c", "user.name=T", "-c", "user.email=t@invalid"])
        .args(args)
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// A world whose `work` is a git repository with one commit, `ssh-keys.json` listing the user
/// test key as `ssh-key`, and `work/key.pub` holding its line (as git writes `user.signingKey`).
fn signing_world() -> World {
    let w = World::new();
    let p = w.config.join("ssh-keys.json");
    fs::write(
        &p,
        serde_json::to_vec(&serde_json::json!({
            "keys": [{ "entry": "ssh-key", "publicKey": key_line() }]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    git(&w.work, &["init", "-q"]);
    fs::write(w.work.join("a.txt"), "a\n").unwrap();
    git(&w.work, &["add", "a.txt"]);
    git(&w.work, &["commit", "-q", "-m", "first"]);
    fs::write(w.work.join("key.pub"), format!("{}\n", key_line())).unwrap();
    w
}

/// The commit object git would hand the signer for a commit on top of `parents`.
fn commit_text(w: &World, parents: &[&str]) -> String {
    let tree = git(&w.work, &["rev-parse", "HEAD^{tree}"]);
    let mut s = format!("tree {tree}\n");
    for p in parents {
        s.push_str(&format!("parent {p}\n"));
    }
    s.push_str("author T <t@invalid> 1700000000 +0000\ncommitter T <t@invalid> 1700000000 +0000\n\nsecond\n");
    s
}

fn ssh_sign(w: &World, args: &[&str]) -> Output {
    let mut all = vec!["ssh-sign"];
    all.extend_from_slice(args);
    w.run(&all)
}

fn sent(w: &World) -> Vec<CreateSignApprovalRequest> {
    w.fake
        .calls()
        .iter()
        .filter(|c| c.endpoint == Some(Endpoint::SignApproval) && c.status == 200)
        .map(|c| serde_json::from_slice(&c.body).unwrap())
        .collect()
}

/// The `.sig` text `ssh-keygen -Y sign` would write for the fake's signature over `message`.
fn expected_sig(namespace: &str, message: &[u8]) -> String {
    let key = PublicKey::parse_line(&key_line()).unwrap();
    let data = sshsig::signed_data(namespace, HashAlg::Sha512, message).unwrap();
    sshsig::armour(
        &key.blob,
        namespace,
        HashAlg::Sha512,
        &fake_signature("ssh-ed25519", &data),
    )
    .unwrap()
}

#[test]
fn a_commit_is_signed_into_the_armoured_sig_file_and_the_repo_is_reported() {
    let w = signing_world();
    git(
        &w.work,
        &[
            "remote",
            "add",
            "origin",
            "https://someone:ghp_TOKENMARKER@example.invalid/o/r.git?x=1#f",
        ],
    );
    let head = git(&w.work, &["rev-parse", "HEAD"]);
    let msg = commit_text(&w, &[&head]);
    fs::write(w.work.join("buf"), &msg).unwrap();
    let o = ssh_sign(
        &w,
        &["-Y", "sign", "-n", "git", "-f", "key.pub", "-U", "buf"],
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stdout(&o).is_empty());
    let sig = fs::read_to_string(w.work.join("buf.sig")).unwrap();
    assert_eq!(sig, expected_sig("git", msg.as_bytes()));
    assert!(sig.starts_with("-----BEGIN SSH SIGNATURE-----\n"));
    assert!(sig.lines().all(|l| l.len() <= 70));

    let got = sent(&w);
    assert_eq!(got.len(), 1);
    let s = &got[0].sign;
    assert_eq!(s.purpose, "sshsig");
    assert_eq!(s.entry_ref, "ssh-key");
    let sshsig = s.sshsig.as_ref().unwrap();
    assert_eq!(
        pp_core::wire::decode_b64url(sshsig.message.as_deref().unwrap()).unwrap(),
        msg.as_bytes()
    );
    let repo = sshsig.repo.as_ref().unwrap();
    assert_eq!(repo.root, w.work.to_str().unwrap());
    // SB29a: no userinfo, query or fragment leaves the device.
    assert_eq!(
        repo.origin.as_deref(),
        Some("https://example.invalid/o/r.git")
    );
    let all_bodies: Vec<u8> = w.fake.calls().iter().flat_map(|c| c.body.clone()).collect();
    assert!(!contains(&all_bodies, b"TOKENMARKER"));
    assert!(!stderr(&o).contains("TOKENMARKER"));
    assert!(
        stderr(&o).contains("sign a git commit with SHA256:"),
        "{}",
        stderr(&o)
    );
    assert_eq!(w.calls(Endpoint::Sign), 1);
}

#[test]
fn gits_argv_shapes_are_accepted_and_anything_else_is_a_usage_error() {
    let w = signing_world();
    let head = git(&w.work, &["rev-parse", "HEAD"]);
    fs::write(w.work.join("buf"), commit_text(&w, &[&head])).unwrap();
    for args in [
        &["-Y", "sign", "-n", "git", "-f", "key.pub", "buf"][..],
        &["-Y", "sign", "-f", "key.pub", "-U", "-n", "git", "buf"],
    ] {
        let o = ssh_sign(&w, args);
        assert_eq!(code(&o), 0, "{args:?}: {}", stderr(&o));
    }
    let before = w.total_calls();
    for args in [
        &["-Y", "sign", "-n", "git", "-f", "key.pub", "-O", "x", "buf"][..],
        &["-Y", "sign", "-n", "git", "buf"],
        &["-Y", "frob", "buf"],
        &["-s", "x"],
    ] {
        let o = ssh_sign(&w, args);
        assert_eq!(code(&o), 64, "{args:?}: {}", stderr(&o));
    }
    assert_eq!(w.total_calls(), before);
}

#[test]
fn a_commit_whose_parent_is_absent_or_not_a_commit_is_refused_before_any_request() {
    let w = signing_world();
    let tree = git(&w.work, &["rev-parse", "HEAD^{tree}"]);
    let head = git(&w.work, &["rev-parse", "HEAD"]);
    for parents in [
        vec!["0123456789abcdef0123456789abcdef01234567"],
        vec![head.as_str(), "0123456789abcdef0123456789abcdef01234567"],
        vec![tree.as_str()],
    ] {
        fs::write(w.work.join("buf"), commit_text(&w, &parents)).unwrap();
        let o = ssh_sign(&w, &["-Y", "sign", "-n", "git", "-f", "key.pub", "buf"]);
        assert_eq!(code(&o), 65, "{parents:?}: {}", stderr(&o));
        assert!(
            stderr(&o).contains("not a commit in this repository"),
            "{}",
            stderr(&o)
        );
        assert!(!w.work.join("buf.sig").exists());
    }
    // A malformed commit is refused too.
    fs::write(w.work.join("buf"), format!("tree {tree}\nparent zz\n\n")).unwrap();
    let o = ssh_sign(&w, &["-Y", "sign", "-n", "git", "-f", "key.pub", "buf"]);
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn a_tag_must_name_an_object_of_its_type_in_the_repository() {
    let w = signing_world();
    let head = git(&w.work, &["rev-parse", "HEAD"]);
    let tag = |object: &str, kind: &str| {
        format!(
            "object {object}\ntype {kind}\ntag v1\ntagger T <t@invalid> 1700000000 +0000\n\nv1\n"
        )
    };
    for (object, kind) in [
        ("0123456789abcdef0123456789abcdef01234567", "commit"),
        (head.as_str(), "tree"),
    ] {
        fs::write(w.work.join("buf"), tag(object, kind)).unwrap();
        let o = ssh_sign(&w, &["-Y", "sign", "-n", "git", "-f", "key.pub", "buf"]);
        assert_eq!(code(&o), 65, "{}", stderr(&o));
    }
    assert_eq!(w.total_calls(), 0);
    let t = tag(&head, "commit");
    fs::write(w.work.join("buf"), &t).unwrap();
    let o = ssh_sign(&w, &["-Y", "sign", "-n", "git", "-f", "key.pub", "buf"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(
        fs::read_to_string(w.work.join("buf.sig")).unwrap(),
        expected_sig("git", t.as_bytes())
    );
    assert!(stderr(&o).contains("sign a git tag"), "{}", stderr(&o));
}

#[test]
fn another_namespace_is_signed_without_a_repo() {
    let w = signing_world();
    fs::write(w.work.join("note.txt"), "hello\n").unwrap();
    let o = ssh_sign(
        &w,
        &["-Y", "sign", "-n", "file", "-f", "key.pub", "note.txt"],
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(
        fs::read_to_string(w.work.join("note.txt.sig")).unwrap(),
        expected_sig("file", b"hello\n")
    );
    let got = sent(&w);
    assert!(got[0].sign.sshsig.as_ref().unwrap().repo.is_none());
}

#[test]
fn an_unlisted_key_or_a_message_over_1_mib_is_refused_before_any_request() {
    let w = signing_world();
    fs::write(w.work.join("note.txt"), "hello\n").unwrap();
    fs::write(
        w.work.join("other.pub"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtc2Oh7apXUWk4sO666VJzUJ2PYIqOIyucQGj+Q5YMS host\n",
    )
    .unwrap();
    let o = ssh_sign(
        &w,
        &["-Y", "sign", "-n", "file", "-f", "other.pub", "note.txt"],
    );
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("not listed in ssh-keys.json"),
        "{}",
        stderr(&o)
    );
    fs::write(w.work.join("big"), vec![b'a'; 1_048_577]).unwrap();
    let o = ssh_sign(&w, &["-Y", "sign", "-n", "file", "-f", "key.pub", "big"]);
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    fs::write(w.work.join("max"), vec![b'a'; 1_048_576]).unwrap();
    assert_eq!(w.total_calls(), 0);
    let o = ssh_sign(&w, &["-Y", "sign", "-n", "file", "-f", "key.pub", "max"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
}

#[test]
fn a_429_with_retry_after_seconds_is_waited_out_once_and_retried() {
    let w = signing_world();
    fs::write(w.work.join("note.txt"), "hello\n").unwrap();
    w.fake.respond_once(
        Endpoint::SignApproval,
        429,
        r#"{"error":"rate_limited","retryAfterSeconds":1}"#,
    );
    let start = Instant::now();
    let o = ssh_sign(
        &w,
        &["-Y", "sign", "-n", "file", "-f", "key.pub", "note.txt"],
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(start.elapsed() >= Duration::from_secs(1));
    assert_eq!(w.calls(Endpoint::SignApproval), 2);
    // Twice in a row: waited out once, then it fails (69).
    for _ in 0..2 {
        w.fake.respond_once(
            Endpoint::SignApproval,
            429,
            r#"{"error":"rate_limited","retryAfterSeconds":1}"#,
        );
    }
    let o = ssh_sign(
        &w,
        &["-Y", "sign", "-n", "file", "-f", "key.pub", "note.txt"],
    );
    assert_eq!(code(&o), 69, "{}", stderr(&o));
}

#[test]
fn a_404_on_approvals_sign_says_the_server_does_not_support_signing() {
    let w = signing_world();
    w.fake.set_signing(false);
    fs::write(w.work.join("note.txt"), "hello\n").unwrap();
    let o = ssh_sign(
        &w,
        &["-Y", "sign", "-n", "file", "-f", "key.pub", "note.txt"],
    );
    assert_eq!(code(&o), 71, "{}", stderr(&o));
    assert_eq!(
        failure_lines(&o),
        vec!["pp: the server does not support signing".to_owned()]
    );
    assert!(!w.work.join("note.txt.sig").exists());
}

#[test]
fn a_declined_signature_writes_no_sig_file() {
    let w = signing_world();
    w.fake.push_script(pp_api::fake::ApprovalScript::deny());
    fs::write(w.work.join("note.txt"), "hello\n").unwrap();
    let o = ssh_sign(
        &w,
        &["-Y", "sign", "-n", "file", "-f", "key.pub", "note.txt"],
    );
    assert_eq!(code(&o), 67, "{}", stderr(&o));
    assert!(!w.work.join("note.txt.sig").exists());
    assert_eq!(w.calls(Endpoint::Sign), 0);
}

#[test]
fn a_verify_mode_without_ssh_keygen_at_the_fixed_paths_is_127() {
    let fixed = [
        "/usr/bin/ssh-keygen",
        "/usr/local/bin/ssh-keygen",
        "/opt/homebrew/bin/ssh-keygen",
    ];
    if fixed.iter().any(|p| Path::new(p).exists()) {
        // The pass-through itself is proven with a stub by the unit test in ssh_sign.rs.
        return;
    }
    let w = World::new();
    // A fake ssh-keygen on PATH is never used.
    let bin = w.root.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let marker = w.root.path().join("ran");
    fs::write(
        bin.join("ssh-keygen"),
        format!("#!/bin/sh\ntouch {}\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(bin.join("ssh-keygen"), fs::Permissions::from_mode(0o755)).unwrap();
    let o = w
        .pp(&["ssh-sign", "-Y", "verify", "-n", "git", "-s", "x.sig"])
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .unwrap();
    assert_eq!(code(&o), 127, "{}", stderr(&o));
    assert!(!marker.exists());
}

/// Review F1: a 5xx or network failure on `approvals/sign` may have created an approval, so the create
/// is not retried (only a 429 is); a 5xx on `sign` is retried once.
#[test]
fn a_5xx_on_approvals_sign_is_not_retried_but_one_on_sign_is() {
    let w = signing_world();
    fs::write(w.work.join("note.txt"), "hello\n").unwrap();
    w.fake.respond_once(
        Endpoint::SignApproval,
        503,
        r#"{"error":"unavailable","retryAfterSeconds":1}"#,
    );
    let o = ssh_sign(
        &w,
        &["-Y", "sign", "-n", "file", "-f", "key.pub", "note.txt"],
    );
    assert_eq!(code(&o), 69, "{}", stderr(&o));
    assert_eq!(w.calls(Endpoint::SignApproval), 1);
    assert!(!w.work.join("note.txt.sig").exists());
    w.fake.respond_once(
        Endpoint::Sign,
        503,
        r#"{"error":"unavailable","retryAfterSeconds":1}"#,
    );
    let o = ssh_sign(
        &w,
        &["-Y", "sign", "-n", "file", "-f", "key.pub", "note.txt"],
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(w.calls(Endpoint::Sign), 2);
}

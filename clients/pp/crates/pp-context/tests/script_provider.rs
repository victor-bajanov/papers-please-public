// SPDX-License-Identifier: BUSL-1.1
//! The script provider against real files (PROTOCOL.md §10.3): which files are bound, how each
//! enters `digestInput`, the fallbacks, and the re-check.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use pp_context::digest::sha256;
use pp_context::script::{
    Binding, SCRIPT_CONTENT_LIMIT, ScriptFile, ScriptProvider, script_digest_input,
};
use pp_context::{Collected, ContextProvider, Reason, Recheck, Request, recheck, run_providers};
use tempfile::TempDir;

const BUDGET: Duration = Duration::from_secs(10);

fn dir() -> (TempDir, PathBuf) {
    let t = TempDir::new().expect("tempdir");
    let p = fs::canonicalize(t.path()).expect("canonical");
    (t, p)
}

fn write(p: &Path, content: &str, mode: u32) {
    fs::write(p, content).expect("write");
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// A stand-in interpreter: an executable regular file.
fn interp(d: &Path) -> PathBuf {
    let p = d.join("interp");
    write(&p, "#!/bin/sh\nexec /bin/sh \"$@\"\n", 0o755);
    p
}

fn req(cwd: &Path, program: &Path, argv: &[&str]) -> Request {
    Request::new(
        cwd,
        program,
        argv.iter().map(OsString::from).collect::<Vec<_>>(),
    )
}

fn bytes(p: &Path) -> Vec<u8> {
    p.as_os_str().as_encoded_bytes().to_vec()
}

fn facts(c: &Collected) -> Vec<(String, String)> {
    match c {
        Collected::Facts { facts, .. } => facts.clone(),
        Collected::Unavailable { reason } => panic!("unavailable: {reason}"),
    }
}

fn digest(c: &Collected) -> [u8; 32] {
    match c {
        Collected::Facts { digest_input, .. } => *digest_input,
        Collected::Unavailable { reason } => panic!("unavailable: {reason}"),
    }
}

fn collect(r: &Request) -> Collected {
    ScriptProvider::new().collect(r, BUDGET)
}

/// The record the provider must produce for a regular, readable file at `p`.
fn bound(path: &Path, real: &Path) -> ScriptFile {
    let content = fs::read(real).expect("read");
    let meta = fs::metadata(real).expect("stat");
    ScriptFile {
        path: bytes(path),
        real: bytes(real),
        size: content.len() as u64,
        executable: meta.permissions().mode() & 0o100 != 0,
        binding: Binding::Content(sha256(&content)),
    }
}

#[test]
fn detect_is_true_with_a_program_and_false_without() {
    let (_t, d) = dir();
    let p = interp(&d);
    let sp = ScriptProvider::new();
    assert!(sp.detect(&req(&d, &p, &["interp"])));
    assert!(!sp.detect(&Request::at(&d)));
}

#[test]
fn an_interpreter_and_its_script_argument_are_both_bound() {
    let (_t, d) = dir();
    let p = interp(&d);
    let script = d.join("deploy.sh");
    write(&script, "echo deploying\n", 0o644);
    let r = req(&d, &p, &["interp", script.to_str().unwrap()]);
    let c = collect(&r);
    let prog_sha = pp_core::hex::encode(&sha256(&fs::read(&p).unwrap()));
    assert_eq!(
        facts(&c),
        vec![(
            "script files".to_owned(),
            format!("2 files, program {}", &prog_sha[..12])
        )]
    );
    let want = script_digest_input(&[bound(&p, &p), bound(&script, &script)]).unwrap();
    assert_eq!(digest(&c), want);
}

#[test]
fn a_script_run_directly_is_the_program_and_binds_alone() {
    let (_t, d) = dir();
    let script = d.join("deploy.sh");
    write(&script, "#!/bin/sh\necho hi\n", 0o755);
    let r = req(&d, &script, &["./deploy.sh"]);
    let c = collect(&r);
    assert!(facts(&c)[0].1.starts_with("1 file, program "));
    let want = script_digest_input(&[bound(&script, &script)]).unwrap();
    assert_eq!(digest(&c), want);
}

#[test]
fn a_relative_argument_is_taken_from_cwd_without_normalisation() {
    let (_t, d) = dir();
    let p = interp(&d);
    fs::create_dir(d.join("sub")).unwrap();
    fs::create_dir(d.join("other")).unwrap();
    let script = d.join("sub/x.sh");
    write(&script, "true\n", 0o644);
    let r = req(&d.join("other"), &p, &["interp", "../sub/x.sh"]);
    let c = collect(&r);
    let used = d.join("other/../sub/x.sh");
    let want = script_digest_input(&[bound(&p, &p), bound(&used, &script)]).unwrap();
    assert_eq!(digest(&c), want);
}

#[test]
fn arguments_that_name_no_regular_file_are_skipped_and_a_fifo_does_not_block() {
    let (_t, d) = dir();
    let p = interp(&d);
    fs::create_dir(d.join("adir")).unwrap();
    let fifo = d.join("fifo");
    let ok = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo")
        .success();
    assert!(ok);
    symlink("fifo", d.join("to-fifo")).unwrap();
    symlink("missing", d.join("dangling")).unwrap();
    let r = req(
        &d,
        &p,
        &[
            "interp",
            "-c",
            "echo hi",
            "adir",
            "fifo",
            "to-fifo",
            "dangling",
            "",
            "/dev/null",
            "nothing-here",
        ],
    );
    let c = collect(&r);
    assert!(facts(&c)[0].1.starts_with("1 file, program "), "{c:?}");
    let want = script_digest_input(&[bound(&p, &p)]).unwrap();
    assert_eq!(digest(&c), want);
}

#[test]
fn a_symlinked_argument_binds_its_path_and_final_target() {
    let (_t, d) = dir();
    let p = interp(&d);
    let a = d.join("a.sh");
    let b = d.join("b.sh");
    write(&a, "same\n", 0o644);
    write(&b, "same\n", 0o644);
    symlink("a.sh", d.join("link.sh")).unwrap();
    let r = req(&d, &p, &["interp", "link.sh"]);
    let before = collect(&r);
    let want = script_digest_input(&[bound(&p, &p), bound(&d.join("link.sh"), &a)]).unwrap();
    assert_eq!(digest(&before), want);
    // Same bytes, other target: the final target is bound, so the digest changes.
    fs::remove_file(d.join("link.sh")).unwrap();
    symlink("b.sh", d.join("link.sh")).unwrap();
    assert_ne!(digest(&collect(&r)), digest(&before));
}

#[test]
fn a_symlinked_program_binds_its_final_target() {
    let (_t, d) = dir();
    let real = interp(&d);
    let link = d.join("python3");
    symlink("interp", &link).unwrap();
    let c = collect(&req(&d, &link, &["python3"]));
    let want = script_digest_input(&[bound(&link, &real)]).unwrap();
    assert_eq!(digest(&c), want);
}

#[test]
fn duplicates_and_the_programs_own_path_are_bound_once_and_arguments_are_sorted() {
    let (_t, d) = dir();
    let p = interp(&d);
    write(&d.join("b.sh"), "b\n", 0o644);
    write(&d.join("a.sh"), "a\n", 0o644);
    let r = req(
        &d,
        &p,
        &["interp", "b.sh", p.to_str().unwrap(), "a.sh", "b.sh"],
    );
    let c = collect(&r);
    assert!(facts(&c)[0].1.starts_with("3 files, program "));
    let want = script_digest_input(&[
        bound(&p, &p),
        bound(&d.join("a.sh"), &d.join("a.sh")),
        bound(&d.join("b.sh"), &d.join("b.sh")),
    ])
    .unwrap();
    assert_eq!(digest(&c), want);
}

#[test]
fn an_edit_a_same_size_rewrite_or_a_chmod_changes_the_digest() {
    let (_t, d) = dir();
    let p = interp(&d);
    let s = d.join("x.sh");
    write(&s, "echo honest\n", 0o644);
    let r = req(&d, &p, &["interp", "x.sh"]);
    let first = digest(&collect(&r));
    assert_eq!(digest(&collect(&r)), first, "stable");
    write(&s, "echo evil!!\n", 0o644);
    let same_size = digest(&collect(&r));
    assert_ne!(same_size, first);
    write(&s, "echo evil!!\n", 0o744);
    assert_ne!(digest(&collect(&r)), same_size);
    // The program itself is bound too.
    write(&d.join("x.sh"), "echo honest\n", 0o644);
    assert_eq!(digest(&collect(&r)), first);
    write(&p, "#!/bin/sh\nexec /bin/sh -x \"$@\"\n", 0o755);
    assert_ne!(digest(&collect(&r)), first);
}

/// A record bound by size only, with its own tag.
fn sized(path: &Path, size: u64, x: bool, binding: Binding) -> ScriptFile {
    ScriptFile {
        path: bytes(path),
        real: bytes(path),
        size,
        executable: x,
        binding,
    }
}

fn program_id(p: &Path) -> String {
    pp_core::hex::encode(&sha256(&fs::read(p).unwrap()))[..12].to_owned()
}

#[test]
fn an_unreadable_argument_is_bound_by_size_alone_and_the_script_beside_it_stays_bound() {
    if pp_context_test_is_root() {
        return; // root reads a mode-000 file
    }
    let (_t, d) = dir();
    let p = interp(&d);
    let s = d.join("x.sh");
    write(&s, "echo honest\n", 0o644);
    let locked = d.join("notes.txt");
    write(&locked, "echo hidden\n", 0o000);
    let r = req(&d, &p, &["interp", "x.sh", "notes.txt"]);
    let c = collect(&r);
    assert_eq!(
        facts(&c),
        vec![(
            "script files".to_owned(),
            format!(
                "3 files, program {} (1 not bound: unreadable)",
                program_id(&p)
            )
        )]
    );
    let want = script_digest_input(&[
        bound(&p, &p),
        sized(&locked, 12, false, Binding::Unreadable),
        bound(&s, &s),
    ])
    .unwrap();
    assert_eq!(digest(&c), want);
    // The script is still bound by content: a same-size rewrite shows.
    write(&s, "echo evil!!\n", 0o644);
    assert_ne!(digest(&collect(&r)), want);
}

fn pp_context_test_is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    let t = TempDir::new().expect("tempdir");
    let f = t.path().join("probe");
    fs::write(&f, "x").unwrap();
    fs::metadata(&f).unwrap().uid() == 0
}

#[test]
fn an_argument_over_256_mib_is_bound_by_size_alone_and_the_script_beside_it_stays_bound() {
    let (_t, d) = dir();
    let p = interp(&d);
    let s = d.join("x.sh");
    write(&s, "echo honest\n", 0o644);
    let big = d.join("big.img");
    // Sparse: costs nothing, and pp must not read it.
    fs::File::create(&big)
        .unwrap()
        .set_len(SCRIPT_CONTENT_LIMIT + 1)
        .unwrap();
    let r = req(&d, &p, &["interp", "x.sh", "big.img"]);
    let c = ScriptProvider::new().collect(&r, Duration::from_secs(60));
    assert_eq!(
        facts(&c)[0].1,
        format!(
            "3 files, program {} (1 not bound: over 256 MiB)",
            program_id(&p)
        )
    );
    let want = script_digest_input(&[
        bound(&p, &p),
        sized(&big, SCRIPT_CONTENT_LIMIT + 1, false, Binding::OverLimit),
        bound(&s, &s),
    ])
    .unwrap();
    assert_eq!(digest(&c), want);
    let before = digest(&c);
    // A same-size rewrite of the script shows; of the big file, only a size change shows.
    write(&s, "echo evil!!\n", 0o644);
    assert_ne!(digest(&collect(&r)), before);
    write(&s, "echo honest\n", 0o644);
    assert_eq!(digest(&collect(&r)), before);
    fs::OpenOptions::new()
        .write(true)
        .open(&big)
        .unwrap()
        .set_len(SCRIPT_CONTENT_LIMIT + 2)
        .unwrap();
    assert_ne!(digest(&collect(&r)), before);
}

#[test]
fn both_reasons_are_named_in_a_fixed_order() {
    if pp_context_test_is_root() {
        return;
    }
    let (_t, d) = dir();
    let p = interp(&d);
    write(&d.join("a.txt"), "x", 0o000);
    fs::File::create(d.join("b.img"))
        .unwrap()
        .set_len(SCRIPT_CONTENT_LIMIT + 1)
        .unwrap();
    let c = collect(&req(&d, &p, &["interp", "a.txt", "b.img"]));
    assert_eq!(
        facts(&c)[0].1,
        format!(
            "3 files, program {} (2 not bound: over 256 MiB, unreadable)",
            program_id(&p)
        )
    );
}

#[test]
fn a_program_that_cannot_be_bound_by_content_makes_the_provider_unavailable() {
    let (_t, d) = dir();
    // Over 256 MiB.
    let huge = d.join("huge");
    fs::File::create(&huge)
        .unwrap()
        .set_len(SCRIPT_CONTENT_LIMIT + 1)
        .unwrap();
    fs::set_permissions(&huge, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        collect(&req(&d, &huge, &["huge"])),
        Collected::Unavailable {
            reason: Reason::ProgramTooLarge
        }
    );
    // Vanished after it was resolved.
    assert_eq!(
        collect(&req(&d, &d.join("gone"), &["gone"])),
        Collected::Unavailable {
            reason: Reason::ProgramUnreadable
        }
    );
    // Execute-only.
    if !pp_context_test_is_root() {
        let x = d.join("xonly");
        write(&x, "#!/bin/sh\ntrue\n", 0o111);
        assert_eq!(
            collect(&req(&d, &x, &["xonly"])),
            Collected::Unavailable {
                reason: Reason::ProgramUnreadable
            }
        );
    }
    assert_eq!(
        Reason::ProgramUnreadable.to_string(),
        "program cannot be read"
    );
    assert_eq!(Reason::ProgramTooLarge.to_string(), "program over 256 MiB");
}

#[test]
fn reading_is_part_of_the_budget_and_an_overrun_is_timed_out() {
    let (_t, d) = dir();
    let p = interp(&d);
    let big = d.join("big.bin");
    fs::File::create(&big)
        .unwrap()
        .set_len(200 * 1024 * 1024)
        .unwrap();
    let r = req(&d, &p, &["interp", "big.bin"]);
    let budget = Duration::from_millis(1);
    assert_eq!(
        ScriptProvider::new().collect(&r, budget),
        Collected::Unavailable {
            reason: Reason::timed_out(budget)
        }
    );
}

#[test]
fn run_providers_and_recheck_catch_an_edit_between_approval_and_spawn() {
    let (_t, d) = dir();
    let p = interp(&d);
    let s = d.join("x.sh");
    write(&s, "echo honest\n", 0o644);
    let r = req(&d, &p, &["interp", "x.sh"]);
    let providers: Vec<Arc<dyn ContextProvider>> = vec![Arc::new(ScriptProvider::new())];
    let before = run_providers(&r, &providers, BUDGET);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].name, "script");
    assert_eq!(recheck(&r, &providers, BUDGET, &before), Recheck::Unchanged);
    write(&s, "echo evil!!\n", 0o644);
    assert_eq!(recheck(&r, &providers, BUDGET, &before), Recheck::Changed);
    // A file that appears after approval under a named argument is caught too.
    write(&s, "echo honest\n", 0o644);
    let r2 = req(&d, &p, &["interp", "later.sh"]);
    let before2 = run_providers(&r2, &providers, BUDGET);
    write(&d.join("later.sh"), "echo surprise\n", 0o644);
    assert_eq!(recheck(&r2, &providers, BUDGET, &before2), Recheck::Changed);
}

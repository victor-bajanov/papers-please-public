// SPDX-License-Identifier: BUSL-1.1
//! Program resolution (PROTOCOL.md §6.3), with `PATH` and cwd passed in.

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]

use pp_core::program::{ModeBits, ResolveError, resolve};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

fn file(dir: &Path, name: &str, mode: u32) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    p
}

fn path_of(dirs: &[&Path]) -> std::ffi::OsString {
    std::env::join_paths(dirs).unwrap()
}

#[test]
fn a_name_with_a_slash_is_taken_relative_to_cwd_without_normalising() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("bin")).unwrap();
    file(&t.path().join("bin"), "tool", 0o755);
    let got = resolve(OsStr::new("./bin/tool"), t.path(), None, &ModeBits).unwrap();
    assert_eq!(
        got,
        PathBuf::from(format!("{}/./bin/tool", t.path().display()))
    );
    let abs = t.path().join("bin/tool");
    let got = resolve(abs.as_os_str(), Path::new("/"), None, &ModeBits).unwrap();
    assert_eq!(got, abs);
    // A slash name never consults PATH.
    let e = resolve(
        OsStr::new("./nope"),
        t.path(),
        Some(path_of(&[&t.path().join("bin")]).as_os_str()),
        &ModeBits,
    );
    assert_eq!(e, Err(ResolveError::NotFound));
}

#[test]
fn path_is_searched_in_order_and_the_first_executable_wins() {
    let t = tempfile::tempdir().unwrap();
    let (a, b, c) = (t.path().join("a"), t.path().join("b"), t.path().join("c"));
    for d in [&a, &b, &c] {
        fs::create_dir(d).unwrap();
    }
    file(&a, "tool", 0o644); // not executable: skipped
    file(&b, "tool", 0o755);
    file(&c, "tool", 0o755);
    let path = path_of(&[&a, &b, &c]);
    let got = resolve(OsStr::new("tool"), Path::new("/"), Some(&path), &ModeBits).unwrap();
    assert_eq!(got, b.join("tool"));
}

#[test]
fn a_non_executable_file_is_skipped_and_only_non_executables_give_not_executable() {
    let t = tempfile::tempdir().unwrap();
    file(t.path(), "tool", 0o644);
    let path = path_of(&[t.path()]);
    assert_eq!(
        resolve(OsStr::new("tool"), Path::new("/"), Some(&path), &ModeBits),
        Err(ResolveError::NotExecutable)
    );
    assert_eq!(
        resolve(OsStr::new("./tool"), t.path(), None, &ModeBits),
        Err(ResolveError::NotExecutable)
    );
    assert_eq!(ResolveError::NotExecutable.exit_code(), 126);
    assert_eq!(ResolveError::NotFound.exit_code(), 127);
}

#[test]
fn not_found_with_empty_relative_or_unset_path() {
    let t = tempfile::tempdir().unwrap();
    file(t.path(), "tool", 0o755);
    // Empty and relative entries are skipped even though cwd holds the tool.
    let path = std::ffi::OsString::from(":.:bin:");
    assert_eq!(
        resolve(OsStr::new("tool"), t.path(), Some(&path), &ModeBits),
        Err(ResolveError::NotFound)
    );
    assert_eq!(
        resolve(OsStr::new("tool"), t.path(), None, &ModeBits),
        Err(ResolveError::NotFound)
    );
    // A directory is not a program.
    fs::create_dir(t.path().join("d")).unwrap();
    let path = path_of(&[t.path()]);
    assert_eq!(
        resolve(OsStr::new("d"), Path::new("/"), Some(&path), &ModeBits),
        Err(ResolveError::NotFound)
    );
    // An empty argv[0] finds nothing.
    assert_eq!(
        resolve(OsStr::new(""), Path::new("/"), Some(&path), &ModeBits),
        Err(ResolveError::NotFound)
    );
}

#[test]
fn a_symlink_to_an_executable_is_followed_but_the_link_path_is_bound() {
    let t = tempfile::tempdir().unwrap();
    let real = file(t.path(), "real", 0o755);
    let link = t.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let path = path_of(&[t.path()]);
    assert_eq!(
        resolve(OsStr::new("link"), Path::new("/"), Some(&path), &ModeBits).unwrap(),
        link
    );
}

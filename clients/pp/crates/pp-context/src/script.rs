// SPDX-License-Identifier: BUSL-1.1
//! The script provider (PROTOCOL.md §10.3 is authoritative).
//!
//! Binds the **contents** of the files a command names: the resolved program always, plus every
//! `argv[1..]` element that, taken as a path (absolute, or `cwd + "/" + element`, no
//! normalisation), names an existing regular file after following symbolic links. So
//! `pp run -- bash /tmp/deploy.sh` binds both `bash` and `deploy.sh`, and an edit to either between
//! approval and spawn makes the re-check fail (exit 70).
//!
//! Each file enters with its path, its final target (`realpath`), its size, its owner-execute bit
//! and its own binding: the SHA-256 of its bytes, read once, streamed, from a descriptor opened
//! with `O_NOFOLLOW | O_NONBLOCK` on the final target whose device and inode must equal what `stat`
//! reported; or, for a file over 256 MiB or one that cannot be read, its size alone with a tag
//! saying why. The fallback is per file, so one such argument never unbinds the script beside it,
//! and the `script files` fact counts the size-only files. A program that cannot be bound by
//! content makes the provider unavailable, and `pp run` refuses before asking (§14.1).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pp_core::lp::{LengthOverflow, Writer};
use sha2::{Digest, Sha256};

use crate::digest::sha256;
use crate::fsx::{Deadline, mode, open_as_seen, os_to_bytes};
use crate::{Collected, ContextProvider, Reason, Request};

/// The provider's name (PROTOCOL.md §10.3).
pub const NAME: &str = "script";

/// Domain string of the script `digestInput` (PROTOCOL.md §2).
pub const SCRIPT_DOMAIN: &str = "papers-please-ctx-script-v1";

/// A file is bound by content when its `stat` size is at most this many bytes (256 MiB per file,
/// PROTOCOL.md §10.3), so that a large interpreter (`node`, `python`) still binds.
pub const SCRIPT_CONTENT_LIMIT: u64 = 256 * 1024 * 1024;

/// Whether a file of `size` bytes is over [`SCRIPT_CONTENT_LIMIT`] (the limit is inclusive).
pub fn over_limit(size: u64) -> bool {
    size > SCRIPT_CONTENT_LIMIT
}

/// How one file is bound (PROTOCOL.md §10.3, the tag `b`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binding {
    /// By content: the SHA-256 of its bytes. Tag `0x01`.
    Content([u8; 32]),
    /// By size only: over 256 MiB, never opened. Tag `0x00`.
    OverLimit,
    /// By size only: could not be resolved, opened or read, was not the regular file `stat` saw,
    /// or did not read as exactly its `stat` size. Tag `0x02`.
    Unreadable,
}

/// The set: `program` first, then `args` unique by path (the first of each path wins), without
/// the program's own path, sorted by path bytes.
pub fn script_set<T>(program: T, args: Vec<T>, path: impl Fn(&T) -> Vec<u8>) -> Vec<T> {
    let program_path = path(&program);
    let mut rest: BTreeMap<Vec<u8>, T> = BTreeMap::new();
    for a in args {
        let p = path(&a);
        if p != program_path {
            rest.entry(p).or_insert(a);
        }
    }
    let mut out = vec![program];
    out.extend(rest.into_values());
    out
}

/// One file of the set as it enters `digestInput`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptFile {
    /// The path bytes as used (the program as resolved; an argument as `cwd/element` when
    /// relative).
    pub path: Vec<u8>,
    /// The final target (`realpath`), empty when it could not be resolved.
    pub real: Vec<u8>,
    /// The `stat` size (0 when `stat` failed), which equals the bytes read when bound by content.
    pub size: u64,
    /// The owner-execute bit.
    pub executable: bool,
    pub binding: Binding,
}

impl ScriptFile {
    /// The record `LP(path) ‖ LP(real) ‖ x ‖ U64(size) ‖ b` (PROTOCOL.md §10.3), where `b` is
    /// `0x01 ‖ LP(SHA-256)`, `0x00` or `0x02`.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.lp(&self.path)
            .lp(&self.real)
            .byte(if self.executable { 0x04 } else { 0x01 })
            .u64(self.size);
        match self.binding {
            Binding::Content(sha) => {
                w.byte(0x01).lp(sha);
            }
            Binding::OverLimit => {
                w.byte(0x00);
            }
            Binding::Unreadable => {
                w.byte(0x02);
            }
        }
        w.as_bytes().to_vec()
    }
}

/// `digestInput` of PROTOCOL.md §10.3: `SHA-256(LP(domain) ‖ U32(n) ‖ record…)`, the records in
/// set order (program first).
pub fn script_digest_input(files: &[ScriptFile]) -> Result<[u8; 32], LengthOverflow> {
    let mut w = Writer::new();
    w.lp(SCRIPT_DOMAIN);
    w.u32(u32::try_from(files.len()).map_err(|_| LengthOverflow)?);
    for f in files {
        for b in f.encode() {
            w.byte(b);
        }
    }
    Ok(sha256(&w.finish()?))
}

/// The one fact and `digestInput` of a collected script entry.
pub type ScriptOutcome = (Vec<(String, String)>, [u8; 32]);

/// The provider's result over the set (program first): the one fact and `digestInput`, or the
/// reason the program itself cannot be bound by content (then the provider is unavailable and
/// `pp run` refuses before asking).
///
/// The fact is `script files` = `1 file` or `<n> files`, `, program <first 12 hex digits of the
/// program's SHA-256>`, then, when `k ≥ 1` files are bound by size only, ` (<k> not bound: <why>)`
/// with `<why>` one of `over 256 MiB`, `unreadable`, `over 256 MiB, unreadable`.
pub fn script_outcome(files: &[ScriptFile]) -> Result<ScriptOutcome, Reason> {
    let program_sha = match files.first().map(|f| f.binding) {
        Some(Binding::Content(sha)) => sha,
        Some(Binding::OverLimit) => return Err(Reason::ProgramTooLarge),
        Some(Binding::Unreadable) | None => return Err(Reason::ProgramUnreadable),
    };
    let mut value = if files.len() == 1 {
        "1 file".to_owned()
    } else {
        format!("{} files", files.len())
    };
    value.push_str(", program ");
    value.push_str(&pp_core::hex::encode(&program_sha)[..12]);
    let over = files
        .iter()
        .filter(|f| f.binding == Binding::OverLimit)
        .count();
    let unreadable = files
        .iter()
        .filter(|f| f.binding == Binding::Unreadable)
        .count();
    let why = match (over > 0, unreadable > 0) {
        (true, true) => Some("over 256 MiB, unreadable"),
        (true, false) => Some("over 256 MiB"),
        (false, true) => Some("unreadable"),
        (false, false) => None,
    };
    if let Some(why) = why {
        value.push_str(&format!(" ({} not bound: {why})", over + unreadable));
    }
    let digest = script_digest_input(files).map_err(|_| Reason::ProviderFailed)?;
    Ok((vec![("script files".to_owned(), value)], digest))
}

/// Everything the script provider derived (the facts and `digestInput` are what a request
/// carries; the rest is for tests and diagnostics).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptSnapshot {
    /// The set, program first.
    pub files: Vec<ScriptFile>,
    /// `script files`.
    pub facts: Vec<(String, String)>,
    pub digest_input: [u8; 32],
}

/// The script context provider (PROTOCOL.md §10.3).
#[derive(Clone, Copy, Debug, Default)]
pub struct ScriptProvider;

impl ScriptProvider {
    pub fn new() -> Self {
        ScriptProvider
    }

    /// Collects everything within `budget`, or says why it cannot: a timeout, or a program that
    /// cannot be bound by content.
    pub fn snapshot(&self, req: &Request, budget: Duration) -> Result<ScriptSnapshot, Reason> {
        let run = Run {
            deadline: Deadline::new(budget),
        };
        run.snapshot(req)
    }
}

impl ContextProvider for ScriptProvider {
    fn name(&self) -> &'static str {
        NAME
    }

    /// Applies to every command: there is always a program.
    fn detect(&self, req: &Request) -> bool {
        !req.program.as_os_str().is_empty()
    }

    fn collect(&self, req: &Request, budget: Duration) -> Collected {
        match self.snapshot(req, budget) {
            Ok(s) => Collected::Facts {
                facts: s.facts,
                digest_input: s.digest_input,
            },
            Err(reason) => Collected::Unavailable { reason },
        }
    }
}

/// Why a file's bytes could not be bound.
enum ReadError {
    /// Unreadable, not the regular file `stat` saw, or a different length than `stat` said.
    Unreadable,
    /// The budget ran out.
    TimedOut(Reason),
}

struct Run {
    deadline: Deadline,
}

impl Run {
    fn check_deadline(&self) -> Result<(), Reason> {
        self.deadline.check()
    }

    fn snapshot(&self, req: &Request) -> Result<ScriptSnapshot, Reason> {
        self.check_deadline()?;
        // Candidate paths, unique and sorted before any `stat` (the program's own path dropped).
        let args = req
            .argv
            .iter()
            .skip(1)
            .map(|a| as_path(&req.cwd, a))
            .collect();
        let set = script_set(req.program.clone(), args, |p| os_to_bytes(p.as_os_str()));
        let mut paths: Vec<(PathBuf, Option<fs::Metadata>)> =
            vec![(req.program.clone(), fs::metadata(&req.program).ok())];
        for path in set.into_iter().skip(1) {
            self.check_deadline()?;
            if let Ok(m) = fs::metadata(&path)
                && m.is_file()
            {
                paths.push((path, Some(m)));
            }
        }

        let mut files = Vec::with_capacity(paths.len());
        for (path, meta) in paths {
            self.check_deadline()?;
            let real = fs::canonicalize(&path).ok();
            let size = meta.as_ref().map_or(0, fs::Metadata::len);
            let binding = match (&meta, &real) {
                (Some(m), Some(r)) if m.is_file() => {
                    if over_limit(size) {
                        Binding::OverLimit
                    } else {
                        match self.hash(r, m) {
                            Ok(sha) => Binding::Content(sha),
                            Err(ReadError::TimedOut(reason)) => return Err(reason),
                            Err(ReadError::Unreadable) => Binding::Unreadable,
                        }
                    }
                }
                _ => Binding::Unreadable,
            };
            files.push(ScriptFile {
                path: os_to_bytes(path.as_os_str()),
                real: real
                    .as_ref()
                    .map(|r| os_to_bytes(r.as_os_str()))
                    .unwrap_or_default(),
                size,
                executable: meta.as_ref().is_some_and(|m| mode(m) & 0o100 != 0),
                binding,
            });
            if files.len() == 1 && !matches!(binding, Binding::Content(_)) {
                // The program cannot be bound by content: nothing else is worth reading.
                break;
            }
        }
        let (facts, digest_input) = script_outcome(&files)?;
        self.check_deadline()?;
        Ok(ScriptSnapshot {
            files,
            facts,
            digest_input,
        })
    }

    /// Streams the regular file at `real` once into its SHA-256. The descriptor is opened with
    /// `O_NOFOLLOW | O_NONBLOCK` and must be a regular file with the device and inode `stat` gave
    /// for the path as used (so a FIFO, a symbolic link or another file swapped in is refused, not
    /// followed or waited on), and exactly `stat`'s size must be read.
    fn hash(&self, real: &Path, stat: &fs::Metadata) -> Result<[u8; 32], ReadError> {
        let mut file = open_as_seen(real, stat).ok_or(ReadError::Unreadable)?;
        let expected = stat.len();
        let mut sha = Sha256::new();
        let mut read = 0u64;
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            self.check_deadline().map_err(ReadError::TimedOut)?;
            match file.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    read += n as u64;
                    if read > expected {
                        // Grew while being read, or a file whose size `stat` does not report
                        // (procfs): not the file `stat` described.
                        return Err(ReadError::Unreadable);
                    }
                    sha.update(&chunk[..n]);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(ReadError::Unreadable),
            }
        }
        if read != expected {
            return Err(ReadError::Unreadable);
        }
        Ok(sha.finalize().into())
    }
}

/// An argument taken as a path: as given when absolute, else `cwd + "/" + element`, with no
/// normalisation (PROTOCOL.md §6.3 step 1).
fn as_path(cwd: &Path, element: &OsStr) -> PathBuf {
    let b = os_to_bytes(element);
    if b.first() == Some(&b'/') {
        PathBuf::from(element)
    } else {
        let mut full = os_to_bytes(cwd.as_os_str());
        full.push(b'/');
        full.extend_from_slice(&b);
        PathBuf::from(os_from_bytes(full))
    }
}

fn os_from_bytes(b: Vec<u8>) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    std::ffi::OsString::from_vec(b)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn run() -> Run {
        Run {
            deadline: Deadline::new(Duration::from_secs(10)),
        }
    }

    #[test]
    fn a_file_swapped_after_stat_is_unreadable_not_hashed() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        let b = t.path().join("b");
        fs::write(&a, "honest\n").unwrap();
        fs::write(&b, "honest\n").unwrap();
        let stat_a = fs::metadata(&a).unwrap();
        assert!(run().hash(&a, &stat_a).is_ok());
        assert!(matches!(
            run().hash(&b, &stat_a),
            Err(ReadError::Unreadable)
        ));
    }

    #[test]
    fn a_fifo_swapped_in_is_refused_without_blocking() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        fs::write(&a, "honest\n").unwrap();
        let stat_a = fs::metadata(&a).unwrap();
        fs::remove_file(&a).unwrap();
        let ok = std::process::Command::new("mkfifo")
            .arg(&a)
            .status()
            .unwrap()
            .success();
        assert!(ok);
        assert!(matches!(
            run().hash(&a, &stat_a),
            Err(ReadError::Unreadable)
        ));
    }

    #[test]
    fn a_symlink_swapped_in_as_the_final_target_is_not_followed() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        let other = t.path().join("other");
        fs::write(&a, "honest\n").unwrap();
        let stat_a = fs::metadata(&a).unwrap();
        fs::rename(&a, &other).unwrap();
        std::os::unix::fs::symlink(&other, &a).unwrap();
        // Same inode behind the link, but the link itself is refused.
        assert!(matches!(
            run().hash(&a, &stat_a),
            Err(ReadError::Unreadable)
        ));
    }

    #[test]
    fn a_file_longer_or_shorter_than_stat_said_is_unreadable() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        fs::write(&a, "honest\n").unwrap();
        let stat_a = fs::metadata(&a).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(&a)
            .unwrap()
            .set_len(3)
            .unwrap();
        assert!(matches!(
            run().hash(&a, &stat_a),
            Err(ReadError::Unreadable)
        ));
        fs::write(&a, "honest and more\n").unwrap();
        assert!(matches!(
            run().hash(&a, &stat_a),
            Err(ReadError::Unreadable)
        ));
    }

    /// S9 alt-1: `snapshot`'s candidates are `script_set`'s: the program first, then the
    /// arguments unique by path (first wins), without the program's own path, sorted by path
    /// bytes; then only the existing regular files.
    #[test]
    fn snapshot_takes_its_files_from_script_set() {
        let t = tempfile::tempdir().unwrap();
        let cwd = t.path();
        let prog = cwd.join("prog");
        fs::write(&prog, "#!/bin/sh\n").unwrap();
        fs::write(cwd.join("a"), "a\n").unwrap();
        fs::write(cwd.join("b"), "b\n").unwrap();
        fs::create_dir(cwd.join("dir")).unwrap();
        let argv: Vec<std::ffi::OsString> = vec![
            "prog".into(),
            "./b".into(),
            prog.clone().into_os_string(),
            "./a".into(),
            "./a".into(),
            "./dir".into(),
            "./missing".into(),
        ];
        let req = Request::new(cwd, &prog, argv.clone());
        let snap = ScriptProvider::new()
            .snapshot(&req, Duration::from_secs(10))
            .unwrap();
        let got: Vec<Vec<u8>> = snap.files.iter().map(|f| f.path.clone()).collect();
        let bytes = |p: &Path| p.as_os_str().as_encoded_bytes().to_vec();
        let mut want_a = bytes(cwd);
        want_a.extend_from_slice(b"/./a");
        let mut want_b = bytes(cwd);
        want_b.extend_from_slice(b"/./b");
        assert_eq!(got, vec![bytes(&prog), want_a, want_b]);

        let set = script_set(
            prog.clone(),
            argv[1..].iter().map(|a| as_path(cwd, a)).collect(),
            |p: &PathBuf| bytes(p),
        );
        let files: Vec<Vec<u8>> = set
            .iter()
            .enumerate()
            .filter(|(i, p)| *i == 0 || fs::metadata(p).is_ok_and(|m| m.is_file()))
            .map(|(_, p)| bytes(p))
            .collect();
        assert_eq!(got, files);
    }

    #[test]
    fn the_provider_name_is_script() {
        assert_eq!(NAME, "script");
        assert_eq!(ScriptProvider::new().name(), NAME);
    }
}

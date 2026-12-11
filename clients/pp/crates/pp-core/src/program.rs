// SPDX-License-Identifier: BUSL-1.1
//! Resolving `argv[0]` before asking (PROTOCOL.md §6.3, plan Q7). `PATH` and cwd are passed in,
//! so nothing here reads pp's environment, and tests need no real `PATH`.
//!
//! The executable test is a trait: pp-cli supplies one built on `access(X_OK)` (in its `sys.rs`,
//! the only place `unsafe` is allowed); [`ModeBits`] is a safe approximation for tests and
//! defaults.

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// What a candidate path is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Absent, or not a regular file after following symlinks.
    NotAFile,
    /// A regular file that this process may not execute.
    NotExecutable,
    /// A regular file that this process may execute.
    Executable,
}

/// Classifies a candidate path.
pub trait ExecProbe {
    fn probe(&self, path: &Path) -> Probe;
}

/// Regular file (following symlinks) with any execute bit set. pp-cli should prefer
/// `access(X_OK)`, which also accounts for the owner and group classes.
#[derive(Debug, Clone, Copy, Default)]
pub struct ModeBits;

impl ExecProbe for ModeBits {
    fn probe(&self, path: &Path) -> Probe {
        match std::fs::metadata(path) {
            Ok(m) if m.is_file() => {
                if m.permissions().mode() & 0o111 != 0 {
                    Probe::Executable
                } else {
                    Probe::NotExecutable
                }
            }
            _ => Probe::NotAFile,
        }
    }
}

/// The program could not be resolved (exit 127 or 126, before any request).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveError {
    NotFound,
    NotExecutable,
}

impl ResolveError {
    /// The shell convention: 127 not found, 126 not executable.
    pub fn exit_code(self) -> u8 {
        match self {
            ResolveError::NotFound => 127,
            ResolveError::NotExecutable => 126,
        }
    }
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ResolveError::NotFound => "command not found",
            ResolveError::NotExecutable => "command is not executable",
        })
    }
}

impl std::error::Error for ResolveError {}

fn join(dir: &[u8], name: &[u8]) -> PathBuf {
    let mut p = dir.to_vec();
    p.push(b'/');
    p.extend_from_slice(name);
    PathBuf::from(OsStr::from_bytes(&p))
}

/// Resolves `argv0` as PROTOCOL.md §6.3 says:
///
/// 1. With a `/`: as given if absolute, else `cwd + "/" + argv0`, never normalised.
/// 2. Without: each absolute entry of `path` in order (empty and relative entries skipped;
///    `None` finds nothing), candidate `entry + "/" + argv0`.
/// 3. The first executable regular file wins; if none, `NotExecutable` when some candidate was a
///    regular file, else `NotFound`.
pub fn resolve(
    argv0: &OsStr,
    cwd: &Path,
    path: Option<&OsStr>,
    probe: &dyn ExecProbe,
) -> Result<PathBuf, ResolveError> {
    let name = argv0.as_bytes();
    let candidates: Vec<PathBuf> = if name.contains(&b'/') {
        if name.starts_with(b"/") {
            vec![PathBuf::from(argv0)]
        } else {
            vec![join(cwd.as_os_str().as_bytes(), name)]
        }
    } else {
        path.map(|p| {
            p.as_bytes()
                .split(|&c| c == b':')
                .filter(|e| e.starts_with(b"/"))
                .map(|e| join(e, name))
                .collect()
        })
        .unwrap_or_default()
    };
    let mut saw_file = false;
    for c in candidates {
        match probe.probe(&c) {
            Probe::Executable => return Ok(c),
            Probe::NotExecutable => saw_file = true,
            Probe::NotAFile => {}
        }
    }
    Err(if saw_file {
        ResolveError::NotExecutable
    } else {
        ResolveError::NotFound
    })
}

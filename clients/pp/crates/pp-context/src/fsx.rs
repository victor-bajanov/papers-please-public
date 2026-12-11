// SPDX-License-Identifier: BUSL-1.1
//! File primitives shared by the git and script providers: the `O_NOFOLLOW | O_NONBLOCK` open,
//! the device-and-inode compare, opening a file only if it is still the one `stat` saw, path
//! bytes, and the collection deadline.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::Reason;

pub(crate) fn mode(m: &fs::Metadata) -> u32 {
    m.permissions().mode()
}

/// Opens `full` for reading with `O_NOFOLLOW | O_NONBLOCK`, so a symbolic link swapped in is
/// refused and a FIFO swapped in does not block (review R2-3). The caller still compares device
/// and inode with its `lstat`.
pub fn open_no_follow(full: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(full)
}

pub(crate) fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Opens `path` with [`open_no_follow`] and returns it only if it is a regular file with the
/// device and inode of `stat`, the metadata the caller already holds (no new `stat` of the path).
pub(crate) fn open_as_seen(path: &Path, stat: &fs::Metadata) -> Option<fs::File> {
    let file = open_no_follow(path).ok()?;
    let opened = file.metadata().ok()?;
    (opened.is_file() && same_file(stat, &opened)).then_some(file)
}

pub(crate) fn os_to_bytes(s: &OsStr) -> Vec<u8> {
    s.as_bytes().to_vec()
}

/// The end of a provider's budget, and the reason it reports when the budget runs out.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Deadline {
    pub(crate) at: Instant,
    pub(crate) timed_out: Reason,
}

impl Deadline {
    /// `budget` from now.
    pub(crate) fn new(budget: Duration) -> Deadline {
        Deadline {
            at: Instant::now() + budget,
            timed_out: Reason::timed_out(budget),
        }
    }

    /// `Err(timed_out)` once the deadline has passed.
    pub(crate) fn check(&self) -> Result<(), Reason> {
        if Instant::now() >= self.at {
            Err(self.timed_out)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_zero_budget_deadline_has_passed() {
        assert_eq!(
            Deadline::new(Duration::ZERO).check(),
            Err(Reason::timed_out(Duration::ZERO))
        );
        let d = Deadline::new(Duration::from_millis(1500));
        assert_eq!(d.check(), Ok(()));
        assert_eq!(d.timed_out, Reason::TimedOut { secs: 2 });
    }

    /// C9b-2: outside tests, a `Deadline` is made in exactly two places, the first statement of
    /// each provider's `snapshot`.
    #[test]
    fn deadlines_are_made_only_at_the_start_of_each_snapshot() {
        let non_test = |src: &str| src.split("mod tests {").next().unwrap_or("").to_owned();
        let git = non_test(include_str!("git.rs"));
        let script = non_test(include_str!("script.rs"));
        let runner = non_test(include_str!("runner.rs"));
        let lib = non_test(include_str!("lib.rs"));
        assert_eq!(git.matches("Deadline::new(").count(), 1);
        assert_eq!(script.matches("Deadline::new(").count(), 1);
        assert_eq!(runner.matches("Deadline::new(").count(), 0);
        assert_eq!(lib.matches("Deadline::new(").count(), 0);
        assert!(git.contains(
            "pub fn snapshot(&self, cwd: &Path, budget: Duration) -> Result<GitSnapshot, Reason> {\n        let deadline = Deadline::new(budget);"
        ));
        assert!(script.contains(
            "pub fn snapshot(&self, req: &Request, budget: Duration) -> Result<ScriptSnapshot, Reason> {\n        let run = Run {\n            deadline: Deadline::new(budget),"
        ));
    }

    #[test]
    fn open_as_seen_opens_only_the_regular_file_that_stat_saw() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        fs::write(&a, "honest\n").unwrap();
        let seen = fs::symlink_metadata(&a).unwrap();
        assert!(open_as_seen(&a, &seen).is_some());

        // Another file with the same name (another inode).
        let tmp = t.path().join("tmp");
        fs::write(&tmp, "honest\n").unwrap();
        fs::rename(&tmp, &a).unwrap();
        assert!(open_as_seen(&a, &seen).is_none());

        // A symbolic link swapped in after `lstat`, even to the very inode it saw.
        let b = t.path().join("b");
        fs::write(&b, "honest\n").unwrap();
        let seen_b = fs::symlink_metadata(&b).unwrap();
        let moved = t.path().join("moved");
        fs::rename(&b, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &b).unwrap();
        assert!(open_as_seen(&b, &seen_b).is_none());
        assert!(open_as_seen(&moved, &seen_b).is_some());

        // A FIFO swapped in: refused, and the open does not block.
        let c = t.path().join("c");
        fs::write(&c, "honest\n").unwrap();
        let seen_c = fs::symlink_metadata(&c).unwrap();
        fs::remove_file(&c).unwrap();
        let ok = std::process::Command::new("mkfifo")
            .arg(&c)
            .status()
            .unwrap()
            .success();
        assert!(ok);
        assert!(open_as_seen(&c, &seen_c).is_none());
        // A FIFO's own metadata does not make it a regular file either.
        let fifo_meta = fs::symlink_metadata(&c).unwrap();
        assert!(open_as_seen(&c, &fifo_meta).is_none());
    }
}

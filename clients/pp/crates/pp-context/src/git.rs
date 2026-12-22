// SPDX-License-Identifier: BUSL-1.1
//! The git provider (plan Q11 as amended; PROTOCOL.md §10.2 is authoritative), redesigned after the
//! C5 review.
//!
//! Everything under the repository, `.git` included, is writable by the agent that runs `pp`, and so
//! is every file `pp` writes. So the provider uses no index file and no git comparison. It reads
//! `HEAD`'s commit and every tree through `git cat-file --batch`, re-hashes each object and refuses a
//! mismatch, then compares every tracked path with the work tree by hashing the raw bytes itself as a
//! git blob. Filters, attributes, hooks, stat data, index flags, sparse checkout and replace refs have
//! nothing to act on. Git also lists untracked paths, with no index at all; pp binds their contents
//! itself while they total at most 32 MiB, and their sizes only above that.
//!
//! `git` comes from a fixed list of system paths (or the absolute `providers.git.path`), never from
//! `PATH`, and runs with an environment built from nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Read};
use std::ops::Bound;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::digest::{
    EntryKind, HashAlgo, NotBound, ObjectHasher, Untracked, Wt, commit_tree, contents_bound,
    git_digest_input, git_facts, parse_tree, sha256, untracked_set,
};
pub use crate::fsx::open_no_follow;
use crate::fsx::{Deadline, mode, open_as_seen, os_to_bytes};
use crate::runner::{RunError, run};
use crate::{Collected, ContextProvider, Reason, Request};

/// The provider's name (PROTOCOL.md §10.2).
pub const NAME: &str = "git";

/// Where `git` is looked for, in order (PROTOCOL.md §10.2). Never `PATH`.
pub const GIT_CANDIDATES: [&str; 4] = [
    "/usr/bin/git",
    "/usr/local/bin/git",
    "/opt/homebrew/bin/git",
    "/bin/git",
];

/// The fixed `PATH` given to git.
const CHILD_PATH: &str = "/usr/bin:/bin";

/// Largest stdout pp accepts from one git command.
const OUTPUT_CAP: usize = 64 * 1024 * 1024;

/// The most bytes [`Git::hash_file`] reads at once.
const CHUNK: usize = 64 * 1024;

/// Largest number of tree entries pp walks.
const MAX_ENTRIES: usize = 1_000_000;

/// Configuration overrides (PROTOCOL.md §10.2), passed through `GIT_CONFIG_COUNT`.
const OVERRIDES: [(&str, &str); 15] = [
    ("core.hooksPath", "/dev/null"),
    ("core.fsmonitor", "false"),
    ("core.untrackedCache", "false"),
    ("core.ignoreCase", "false"),
    ("core.precomposeUnicode", "false"),
    ("core.sparseCheckout", "false"),
    ("index.sparse", "false"),
    ("core.bare", "false"),
    ("protocol.allow", "never"),
    // By name as well: a repository's own `protocol.<name>.allow` outranks the general setting,
    // and only a setting of the same name at this (command) level outranks the repository's.
    // These six are a second layer only: a custom remote helper (`foo::…`, named by the
    // repository) is refused by `GIT_ALLOW_PROTOCOL=none`, and no lazy fetch is tried at all
    // under `GIT_NO_LAZY_FETCH=1` (see `Git::command`); those two variables are the control.
    ("protocol.file.allow", "never"),
    ("protocol.ext.allow", "never"),
    ("protocol.ssh.allow", "never"),
    ("protocol.git.allow", "never"),
    ("protocol.http.allow", "never"),
    ("protocol.https.allow", "never"),
];

/// Everything the git provider derived (the facts and `digestInput` are what a request carries; the
/// rest is for tests and diagnostics).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitSnapshot {
    /// `git rev-parse HEAD`, or empty before the first commit.
    pub head: String,
    /// Changed tracked paths with their worktree state, sorted by path bytes.
    pub changed: Vec<(Vec<u8>, Wt)>,
    /// The untracked set, sorted by path bytes: with contents when they total at most 32 MiB,
    /// else with `lstat` sizes.
    pub untracked: Untracked,
    /// `git commit`, `git tree`, `git untracked`.
    pub facts: Vec<(String, String)>,
    pub digest_input: [u8; 32],
}

/// The nearest ancestor of `cwd` (or `cwd` itself) that holds a `.git` entry of any kind, found by
/// `lstat` only. `cwd` is canonicalised first, so the root is an absolute, symlink-free path.
pub fn find_root(cwd: &Path) -> Option<PathBuf> {
    let cwd = fs::canonicalize(cwd).ok()?;
    cwd.ancestors()
        .find(|dir| fs::symlink_metadata(dir.join(".git")).is_ok())
        .map(Path::to_path_buf)
}

/// The git context provider.
#[derive(Clone, Debug)]
pub struct GitProvider {
    candidates: Vec<PathBuf>,
}

impl Default for GitProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl GitProvider {
    /// Uses the first executable among [`GIT_CANDIDATES`].
    pub fn new() -> Self {
        GitProvider {
            candidates: GIT_CANDIDATES.iter().map(PathBuf::from).collect(),
        }
    }

    /// Uses exactly `path` (`providers.git.path` in `config.json`). A relative path is never
    /// resolved: the provider reports `git not found`.
    pub fn with_path(path: PathBuf) -> Self {
        GitProvider {
            candidates: if path.is_absolute() {
                vec![path]
            } else {
                Vec::new()
            },
        }
    }

    fn resolve(&self) -> Option<PathBuf> {
        self.candidates
            .iter()
            .find(|c| is_executable_file(c))
            .cloned()
    }

    /// Collects everything, or says why it cannot, within `budget`.
    pub fn snapshot(&self, cwd: &Path, budget: Duration) -> Result<GitSnapshot, Reason> {
        let deadline = Deadline::new(budget);
        let root = find_root(cwd).ok_or(Reason::GitFailed)?;
        let git = self.resolve().ok_or(Reason::GitNotFound)?;
        let g = Git {
            git,
            git_dir: root.join(".git"),
            no_index: no_index_path(Path::new("/"))?,
            root,
            deadline,
        };
        g.snapshot()
    }
}

impl ContextProvider for GitProvider {
    fn name(&self) -> &'static str {
        NAME
    }

    fn detect(&self, req: &Request) -> bool {
        find_root(&req.cwd).is_some()
    }

    fn collect(&self, req: &Request, budget: Duration) -> Collected {
        match self.snapshot(&req.cwd, budget) {
            Ok(s) => Collected::Facts {
                facts: s.facts,
                digest_input: s.digest_input,
            },
            Err(reason) => Collected::Unavailable { reason },
        }
    }
}

fn is_executable_file(p: &Path) -> bool {
    match fs::metadata(p) {
        Ok(m) => m.is_file() && mode(&m) & 0o111 != 0,
        Err(_) => false,
    }
}

/// The directory, below `base`, of the index path git is told to use.
const NO_INDEX_DIR: &str = "pp-no-such-dir";

/// The index path git is given: `<base>/pp-no-such-dir/index`, which must not exist and which only
/// root can create. `base` (`/` in production) must be owned by root and not group- or
/// world-writable, and the directory must be absent; else `git failed`. Git then reads no index
/// at all, and no same-user process can plant one (C5 re-check R1-F1).
pub fn no_index_path(base: &Path) -> Result<PathBuf, Reason> {
    let meta = fs::metadata(base).map_err(|_| Reason::GitFailed)?;
    if !meta.is_dir() || owner(&meta) != 0 || mode(&meta) & 0o022 != 0 {
        return Err(Reason::GitFailed);
    }
    let dir = base.join(NO_INDEX_DIR);
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(dir.join("index")),
        _ => Err(Reason::GitFailed),
    }
}

fn owner(m: &fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    m.uid()
}

fn os_from_bytes(b: &[u8]) -> Option<OsString> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(b).to_os_string())
}

/// A path relative to the root, as a path under `root`. Refuses absolute paths, `.`/`..` and
/// empty components (except one trailing `/`, as `ls-files` prints for a nested repository).
fn under_root(root: &Path, rel: &[u8]) -> Result<PathBuf, Reason> {
    let trimmed = rel.strip_suffix(b"/").unwrap_or(rel);
    if trimmed.is_empty()
        || trimmed.starts_with(b"/")
        || trimmed
            .split(|b| *b == b'/')
            .any(|c| c.is_empty() || c == b"." || c == b"..")
    {
        return Err(Reason::GitFailed);
    }
    let os = os_from_bytes(rel).ok_or(Reason::GitFailed)?;
    let p = Path::new(&os);
    if p.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(Reason::GitFailed);
    }
    Ok(root.join(p))
}

/// NUL-terminated records, without the empty tail.
fn nul_records(bytes: &[u8]) -> Result<Vec<&[u8]>, Reason> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let body = bytes.strip_suffix(&[0]).ok_or(Reason::GitFailed)?;
    Ok(body.split(|b| *b == 0).collect())
}

/// A tracked path of `HEAD`'s tree.
struct Tracked {
    path: Vec<u8>,
    kind: EntryKind,
    oid: Vec<u8>,
    /// Every leading directory is a real directory in the work tree.
    parent_real: bool,
}

struct Git {
    git: PathBuf,
    root: PathBuf,
    git_dir: PathBuf,
    no_index: PathBuf,
    deadline: Deadline,
}

impl Git {
    fn command(&self, args: &[&str], git_dir: &Path, work_tree: &Path) -> Command {
        let mut cmd = Command::new(&self.git);
        cmd.arg("--no-pager")
            .args(args)
            .current_dir(work_tree)
            .env_clear()
            .env("PATH", CHILD_PATH)
            .env("LC_ALL", "C")
            .env("GIT_DIR", git_dir)
            .env("GIT_WORK_TREE", work_tree)
            .env("GIT_INDEX_FILE", &self.no_index)
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_ALLOW_PROTOCOL", "none")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_COUNT", OVERRIDES.len().to_string());
        for (i, (k, v)) in OVERRIDES.iter().enumerate() {
            cmd.env(format!("GIT_CONFIG_KEY_{i}"), k);
            cmd.env(format!("GIT_CONFIG_VALUE_{i}"), v);
        }
        cmd
    }

    /// Runs git in the repository and returns (exit code, stdout) when the code is one of `ok`.
    fn run(
        &self,
        args: &[&str],
        input: Option<Vec<u8>>,
        ok: &[i32],
    ) -> Result<(i32, Vec<u8>), Reason> {
        self.run_in(args, input, ok, &self.git_dir, &self.root)
    }

    fn run_in(
        &self,
        args: &[&str],
        input: Option<Vec<u8>>,
        ok: &[i32],
        git_dir: &Path,
        work_tree: &Path,
    ) -> Result<(i32, Vec<u8>), Reason> {
        match run(
            self.command(args, git_dir, work_tree),
            input,
            self.deadline.at,
            OUTPUT_CAP,
        ) {
            Ok(out) => match out.code {
                Some(code) if ok.contains(&code) => Ok((code, out.stdout)),
                _ => Err(Reason::GitFailed),
            },
            Err(RunError::TimedOut) => Err(self.deadline.timed_out),
            Err(RunError::Failed) => Err(Reason::GitFailed),
        }
    }

    fn check_deadline(&self) -> Result<(), Reason> {
        self.deadline.check()
    }

    fn snapshot(&self) -> Result<GitSnapshot, Reason> {
        let head = self
            .head(&self.git_dir, &self.root)?
            .ok_or(Reason::GitFailed)?;
        let tracked = if head.is_empty() {
            Vec::new()
        } else {
            self.walk(&head)?
        };

        let mut changed = Vec::new();
        for t in &tracked {
            self.check_deadline()?;
            if let Some(wt) = self.compare(t)? {
                changed.push((t.path.clone(), wt));
            }
        }
        changed.sort_by(|a, b| a.0.cmp(&b.0));

        let untracked = self.untracked(&tracked)?;
        let digest_input =
            git_digest_input(&head, &changed, &untracked).map_err(|_| Reason::GitFailed)?;
        let facts = git_facts(&head, changed.len(), untracked.len(), untracked.not_bound());
        self.check_deadline()?;
        Ok(GitSnapshot {
            head,
            changed,
            untracked,
            facts,
            digest_input,
        })
    }

    /// `rev-parse --verify -q HEAD` in a repository: `Some(hex)`, `Some("")` before the first
    /// commit (HEAD a symbolic ref to a branch with no commit), `None` when HEAD cannot be resolved
    /// otherwise. Git failing to run at all is an error.
    fn head(&self, git_dir: &Path, work_tree: &Path) -> Result<Option<String>, Reason> {
        let (code, out) = self.run_in(
            &["rev-parse", "--verify", "-q", "HEAD"],
            None,
            &[0, 1, 128],
            git_dir,
            work_tree,
        )?;
        if code != 0 {
            if code == 1 && out.is_empty() {
                let (sym, _) = self.run_in(
                    &["symbolic-ref", "-q", "HEAD"],
                    None,
                    &[0, 1, 128],
                    git_dir,
                    work_tree,
                )?;
                if sym == 0 {
                    return Ok(Some(String::new()));
                }
            }
            return Ok(None);
        }
        let hex = out.strip_suffix(b"\n").ok_or(Reason::GitFailed)?;
        let valid = HashAlgo::from_hex_len(hex.len()).is_some()
            && hex
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b));
        if !valid {
            return Ok(None);
        }
        Ok(String::from_utf8(hex.to_vec()).ok())
    }

    /// Reads objects of one `kind` through `cat-file --batch`, verifying each id and type.
    fn read_objects(
        &self,
        ids: &[String],
        kind: &str,
        algo: HashAlgo,
    ) -> Result<BTreeMap<String, Vec<u8>>, Reason> {
        let mut input = Vec::new();
        for id in ids {
            input.extend_from_slice(id.as_bytes());
            input.push(b'\n');
        }
        let (_, out) = self.run(&["cat-file", "--batch"], Some(input), &[0])?;
        let mut objects = BTreeMap::new();
        let mut rest = out.as_slice();
        for id in ids {
            let nl = rest
                .iter()
                .position(|b| *b == b'\n')
                .ok_or(Reason::GitFailed)?;
            let header = std::str::from_utf8(&rest[..nl]).map_err(|_| Reason::GitFailed)?;
            let mut parts = header.split(' ');
            let (Some(got_id), Some(got_kind), Some(size), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(Reason::GitFailed);
            };
            let size: usize = size.parse().map_err(|_| Reason::GitFailed)?;
            if got_id != id || got_kind != kind {
                return Err(Reason::GitFailed);
            }
            let body = rest.get(nl + 1..).ok_or(Reason::GitFailed)?;
            let content = body.get(..size).ok_or(Reason::GitFailed)?;
            if body.get(size) != Some(&b'\n') {
                return Err(Reason::GitFailed);
            }
            if pp_core::hex::encode(&crate::digest::object_id(algo, kind, content)) != *id {
                return Err(Reason::GitFailed);
            }
            objects.insert(id.clone(), content.to_vec());
            rest = &body[size + 1..];
        }
        if !rest.is_empty() {
            return Err(Reason::GitFailed);
        }
        Ok(objects)
    }

    /// Reads and verifies the commit `head` and every tree it reaches, breadth first, and returns
    /// every non-tree entry with its path.
    fn walk(&self, head: &str) -> Result<Vec<Tracked>, Reason> {
        let algo = HashAlgo::from_hex_len(head.len()).ok_or(Reason::GitFailed)?;
        let commit = self.read_objects(&[head.to_owned()], "commit", algo)?;
        let commit = commit.get(head).ok_or(Reason::GitFailed)?;
        let root_tree = commit_tree(commit, algo).map_err(|_| Reason::GitFailed)?;

        let mut out = Vec::new();
        // (directory prefix with trailing `/` or empty, tree id, every leading directory real)
        let mut level: Vec<(Vec<u8>, String, bool)> = vec![(Vec::new(), root_tree, true)];
        let mut entries = 0usize;
        while !level.is_empty() {
            self.check_deadline()?;
            let ids: Vec<String> = level
                .iter()
                .map(|(_, id, _)| id.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let trees = self.read_objects(&ids, "tree", algo)?;
            let mut next = Vec::new();
            for (prefix, id, real) in &level {
                let content = trees.get(id).ok_or(Reason::GitFailed)?;
                let parsed = parse_tree(content, algo).map_err(|_| Reason::GitFailed)?;
                entries += parsed.len();
                if entries > MAX_ENTRIES {
                    return Err(Reason::GitFailed);
                }
                for e in parsed {
                    let mut path = prefix.clone();
                    path.extend_from_slice(&e.name);
                    if e.kind == EntryKind::Tree {
                        let is_dir = *real
                            && fs::symlink_metadata(under_root(&self.root, &path)?)
                                .map(|m| m.is_dir())
                                .unwrap_or(false);
                        path.push(b'/');
                        next.push((path, pp_core::hex::encode(&e.oid), is_dir));
                    } else {
                        out.push(Tracked {
                            path,
                            kind: e.kind,
                            oid: e.oid,
                            parent_real: *real,
                        });
                    }
                }
            }
            level = next;
        }
        Ok(out)
    }

    /// `None` when the work tree matches the tracked entry, else its `wt`.
    fn compare(&self, t: &Tracked) -> Result<Option<Wt>, Reason> {
        if !t.parent_real {
            return Ok(Some(Wt::Absent));
        }
        let full = under_root(&self.root, &t.path)?;
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Ok(Some(Wt::Absent));
            }
            Err(_) => return Err(Reason::GitFailed),
        };
        let algo = HashAlgo::from_hex_len(t.oid.len() * 2).ok_or(Reason::GitFailed)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = read_link_bytes(&full)?;
            let same = t.kind == EntryKind::Symlink
                && crate::digest::object_id(algo, "blob", &target) == t.oid;
            return Ok((!same).then(|| Wt::Symlink {
                target_sha256: sha256(&target),
            }));
        }
        if ft.is_file() {
            let executable = mode(&meta) & 0o100 != 0;
            let (blob_id, size, sha) = self.hash_file(&full, &meta, Some(algo))?;
            let same = match t.kind {
                EntryKind::File => !executable && blob_id == t.oid,
                EntryKind::Exec => executable && blob_id == t.oid,
                _ => false,
            };
            return Ok((!same).then_some(Wt::File {
                size,
                sha256: sha,
                executable,
            }));
        }
        if ft.is_dir() && t.kind == EntryKind::Gitlink {
            return self.compare_gitlink(&full, &t.oid);
        }
        Ok(Some(Wt::Other))
    }

    /// A gitlink directory: unchanged when empty (not initialised) or checked out at the recorded
    /// commit. The submodule's own work tree is not compared.
    fn compare_gitlink(&self, dir: &Path, oid: &[u8]) -> Result<Option<Wt>, Reason> {
        if fs::symlink_metadata(dir.join(".git")).is_err() {
            let empty = fs::read_dir(dir)
                .map_err(|_| Reason::GitFailed)?
                .next()
                .is_none();
            return Ok((!empty).then_some(Wt::Other));
        }
        let head = self.head(&dir.join(".git"), dir)?.unwrap_or_default();
        Ok((head != pp_core::hex::encode(oid)).then_some(Wt::Submodule { head }))
    }

    /// Streams a regular file once into its git blob id (when `algo` is given) and its SHA-256,
    /// checking the deadline between chunks. The opened file must be the one `lstat` saw (same
    /// device and inode). Returns (blob id, bytes read, SHA-256); a file whose length changed
    /// while reading, or one hashed with no `algo`, gets an empty blob id that cannot match.
    fn hash_file(
        &self,
        full: &Path,
        lstat: &fs::Metadata,
        algo: Option<HashAlgo>,
    ) -> Result<(Vec<u8>, u64, [u8; 32]), Reason> {
        let mut file = open_as_seen(full, lstat).ok_or(Reason::GitFailed)?;
        hash_reader(&mut file, lstat.len(), algo, || self.check_deadline())
    }

    /// The untracked set (PROTOCOL.md §10.2 step 4): every entry by its contents (`wt`) when the
    /// untracked regular files total at most 32 MiB by `lstat`, else every entry by its `lstat`
    /// size, contents never read.
    fn untracked(&self, tracked: &[Tracked]) -> Result<Untracked, Reason> {
        let (_, others) = self.run(
            &[
                "ls-files",
                "-z",
                "--others",
                "--exclude-per-directory=.gitignore",
            ],
            None,
            &[0],
        )?;
        let (_, ignores) = self.run(
            &[
                "ls-files",
                "-z",
                "--others",
                "--",
                ":(glob,icase)**/.gitignore",
            ],
            None,
            &[0],
        )?;
        let listed: Vec<(Vec<u8>, ())> = nul_records(&others)?
            .into_iter()
            .chain(nul_records(&ignores)?)
            .map(|p| (p.to_vec(), ()))
            .collect();
        let paths: BTreeSet<Vec<u8>> = tracked.iter().map(|t| t.path.clone()).collect();
        let gitlinks: Vec<Vec<u8>> = tracked
            .iter()
            .filter(|t| t.kind == EntryKind::Gitlink)
            .map(|t| t.path.clone())
            .collect();
        let set = untracked_set(listed, &paths, &gitlinks);
        // A nested repository is listed as one `<d>/` entry. Inside a tracked directory that
        // would hide any number of new files there (C5 re-check R1-F2), so it is refused.
        for (path, ()) in &set {
            if path.ends_with(b"/")
                && paths
                    .range::<[u8], _>((Bound::Included(path.as_slice()), Bound::Unbounded))
                    .next()
                    .is_some_and(|t| t.starts_with(path))
            {
                return Err(Reason::GitFailed);
            }
        }
        let mut entries: Vec<(Vec<u8>, PathBuf, fs::Metadata)> = Vec::new();
        let mut special = false;
        for (path, ()) in set {
            self.check_deadline()?;
            let full = under_root(&self.root, path.strip_suffix(b"/").unwrap_or(&path))?;
            let meta = fs::symlink_metadata(&full).map_err(|_| Reason::GitFailed)?;
            // An untracked nested repository (listed as `<d>/`) is walked by pp itself, so the
            // files in it are bound like any other untracked file (review R2-1).
            let nested = path.ends_with(b"/") && meta.is_dir();
            let prefix = path.clone();
            entries.push((path, full.clone(), meta));
            if nested {
                special |= !self.walk_nested(&prefix, &full, &mut entries)?;
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut total = 0u64;
        for (_, _, meta) in &entries {
            let ft = meta.file_type();
            if ft.is_file() {
                total = total.saturating_add(meta.len());
            } else if !ft.is_symlink() && !ft.is_dir() {
                special = true;
            }
        }
        let sizes = |entries: Vec<(Vec<u8>, PathBuf, fs::Metadata)>, why| {
            Untracked::Sizes(
                entries.into_iter().map(|(p, _, m)| (p, m.len())).collect(),
                why,
            )
        };
        if special {
            return Ok(sizes(entries, NotBound::Special));
        }
        if !contents_bound(total) {
            return Ok(sizes(entries, NotBound::OverLimit));
        }
        #[cfg(test)]
        if let Some(swap) = AFTER_UNTRACKED_LSTAT.with(|h| h.borrow_mut().take()) {
            swap();
        }
        let mut out = Vec::new();
        for (path, full, meta) in &entries {
            self.check_deadline()?;
            let ft = meta.file_type();
            let wt = if ft.is_symlink() {
                match read_link_bytes(full) {
                    Ok(target) => Wt::Symlink {
                        target_sha256: sha256(&target),
                    },
                    Err(_) => return Ok(sizes(entries, NotBound::Special)),
                }
            } else if ft.is_file() {
                match self.hash_file(full, meta, None) {
                    Ok((_, size, sha)) => Wt::File {
                        size,
                        sha256: sha,
                        executable: mode(meta) & 0o100 != 0,
                    },
                    Err(e) if e == self.deadline.timed_out => return Err(e),
                    // Unreadable, or swapped for something else since `lstat`.
                    Err(_) => return Ok(sizes(entries, NotBound::Special)),
                }
            } else {
                Wt::Other
            };
            out.push((path.clone(), wt));
        }
        Ok(Untracked::Contents(out))
    }

    /// Walks the work tree of an untracked nested repository at `dir` (path `prefix`, ending in
    /// `/`), appending every entry that is not a directory, with its `lstat` data. Every entry
    /// named `.git` is skipped, symbolic links are not followed, and no ignore rule is applied.
    /// Returns `false` when some directory or entry could not be read.
    fn walk_nested(
        &self,
        prefix: &[u8],
        dir: &Path,
        out: &mut Vec<(Vec<u8>, PathBuf, fs::Metadata)>,
    ) -> Result<bool, Reason> {
        let mut readable = true;
        let mut stack = vec![(prefix.to_vec(), dir.to_path_buf())];
        while let Some((rel, full)) = stack.pop() {
            self.check_deadline()?;
            let Ok(listing) = fs::read_dir(&full) else {
                readable = false;
                continue;
            };
            for item in listing {
                let Ok(item) = item else {
                    readable = false;
                    continue;
                };
                let name = os_to_bytes(&item.file_name());
                if name == b".git" {
                    continue;
                }
                let mut path = rel.clone();
                path.extend_from_slice(&name);
                let child = item.path();
                let Ok(meta) = fs::symlink_metadata(&child) else {
                    readable = false;
                    continue;
                };
                if out.len() >= MAX_ENTRIES {
                    return Err(Reason::GitFailed);
                }
                if meta.is_dir() {
                    path.push(b'/');
                    stack.push((path, child));
                } else {
                    out.push((path, child, meta));
                }
            }
        }
        Ok(readable)
    }
}

/// The target bytes of a symbolic link (never followed).
fn read_link_bytes(full: &Path) -> Result<Vec<u8>, Reason> {
    Ok(os_to_bytes(
        fs::read_link(full)
            .map_err(|_| Reason::GitFailed)?
            .as_os_str(),
    ))
}

/// `hash_file`'s loop over any reader: streams `r` to end of file into its git
/// blob id (when `algo` is given) and its SHA-256, calling `check` before every read. The blob id
/// is empty unless exactly `expected` bytes were read.
fn hash_reader(
    r: &mut impl Read,
    expected: u64,
    algo: Option<HashAlgo>,
    check: impl Fn() -> Result<(), Reason>,
) -> Result<(Vec<u8>, u64, [u8; 32]), Reason> {
    let mut blob = algo.map(|a| ObjectHasher::new(a, "blob", expected));
    let mut sha = Sha256::new();
    let mut read = 0u64;
    let mut chunk = vec![0u8; read_buffer_len(expected)];
    loop {
        check()?;
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(b) = blob.as_mut() {
                    b.update(&chunk[..n]);
                }
                sha.update(&chunk[..n]);
                read += n as u64;
                // Longer than `lstat` said: the blob id is already lost, so read the rest a
                // chunk at a time (M1-pp F2), not `expected + 1` bytes at a time.
                if read > expected && chunk.len() < CHUNK {
                    chunk.resize(CHUNK, 0);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(Reason::GitFailed),
        }
    }
    let blob_id = match blob {
        Some(b) if read == expected => b.finish(),
        _ => Vec::new(),
    };
    Ok((blob_id, read, sha.finalize().into()))
}

/// The read buffer for a file whose `lstat` size is `expected`: one byte more, so that a file that
/// grew is seen as longer in the same pass, and at most [`CHUNK`]. Never 0, which would read as
/// end of file and hide growth.
fn read_buffer_len(expected: u64) -> usize {
    usize::try_from(expected).map_or(CHUNK, |n| n.saturating_add(1).min(CHUNK))
}

#[cfg(test)]
thread_local! {
    /// Test hook: runs once, on the snapshotting thread, after the untracked entries were
    /// `lstat`ed and before any of them is opened (the window a racing writer has).
    static AFTER_UNTRACKED_LSTAT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::io::Write as _;
    use std::process::Command;

    /// A repository's own `protocol.<name>.allow = always` outranks the general
    /// `protocol.allow`, so each transport is refused by name as well (P16).
    #[test]
    fn every_transport_is_refused_by_name_in_the_overrides() {
        for name in ["file", "ext", "ssh", "git", "http", "https"] {
            let key = format!("protocol.{name}.allow");
            assert!(
                OVERRIDES.iter().any(|(k, v)| *k == key && *v == "never"),
                "no override {key}=never"
            );
        }
        assert!(OVERRIDES.contains(&("protocol.allow", "never")));
    }

    fn sh(dir: &Path, prog: &str, args: &[&str]) {
        let ok = Command::new(prog)
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .status()
            .unwrap()
            .success();
        assert!(ok, "{prog} {args:?}");
    }

    /// A repository with one commit and one untracked file, `u.txt`.
    fn repo() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        sh(t.path(), "git", &["init", "-q"]);
        fs::write(t.path().join("a.txt"), "alpha\n").unwrap();
        sh(t.path(), "git", &["add", "."]);
        sh(t.path(), "git", &["commit", "-q", "-m", "init"]);
        fs::write(t.path().join("u.txt"), "untracked\n").unwrap();
        t
    }

    /// Snapshots `root` with `swap` run after the untracked entries were `lstat`ed and before any
    /// of them is opened (the window a racing writer has).
    fn snapshot_with_swap(root: &Path, swap: impl FnOnce() + 'static) -> GitSnapshot {
        AFTER_UNTRACKED_LSTAT.with(|h| *h.borrow_mut() = Some(Box::new(swap)));
        let s = GitProvider::new().snapshot(root, Duration::from_secs(20));
        AFTER_UNTRACKED_LSTAT.with(|h| *h.borrow_mut() = None);
        s.unwrap()
    }

    #[test]
    fn an_untracked_file_swapped_after_lstat_is_special_not_bound() {
        // Control: nothing swapped, the file is bound by content.
        let r = repo();
        let s = snapshot_with_swap(r.path(), || {});
        assert_eq!(s.untracked.not_bound(), None);

        // A FIFO swapped in (opened without blocking, refused as not a regular file).
        let r = repo();
        let u = r.path().join("u.txt");
        let dir = r.path().to_path_buf();
        let s = snapshot_with_swap(r.path(), move || {
            fs::remove_file(&u).unwrap();
            sh(&dir, "mkfifo", &["u.txt"]);
        });
        assert_eq!(s.untracked.not_bound(), Some(NotBound::Special));

        // A symbolic link to an identical file swapped in (not followed).
        let r = repo();
        let u = r.path().join("u.txt");
        let other = r.path().join("other");
        let s = snapshot_with_swap(r.path(), move || {
            fs::write(&other, "untracked\n").unwrap();
            fs::remove_file(&u).unwrap();
            std::os::unix::fs::symlink(&other, &u).unwrap();
        });
        assert_eq!(s.untracked.not_bound(), Some(NotBound::Special));

        // Another file with the same name and contents (another inode).
        let r = repo();
        let u = r.path().join("u.txt");
        let other = r.path().join("..u.tmp");
        let s = snapshot_with_swap(r.path(), move || {
            fs::write(&other, "untracked\n").unwrap();
            fs::rename(&other, &u).unwrap();
        });
        assert_eq!(s.untracked.not_bound(), Some(NotBound::Special));
    }

    #[test]
    fn the_provider_name_is_git() {
        assert_eq!(NAME, "git");
        assert_eq!(GitProvider::new().name(), NAME);
    }

    fn git_for(root: &Path) -> Git {
        Git {
            git: PathBuf::from("/usr/bin/git"),
            root: root.to_path_buf(),
            git_dir: root.join(".git"),
            no_index: root.join("pp-no-such-dir/index"),
            deadline: Deadline::new(Duration::from_secs(20)),
        }
    }

    fn blob_id(bytes: &[u8]) -> Vec<u8> {
        let mut h = ObjectHasher::new(HashAlgo::Sha1, "blob", bytes.len() as u64);
        h.update(bytes);
        h.finish()
    }

    /// C9b-3: the read buffer is one byte more than `lstat`'s size, at most [`CHUNK`], never 0.
    #[test]
    fn the_read_buffer_is_one_byte_over_the_lstat_size_up_to_a_chunk() {
        assert_eq!(read_buffer_len(0), 1);
        assert_eq!(read_buffer_len(10), 11);
        assert_eq!(read_buffer_len(CHUNK as u64 - 1), CHUNK);
        assert_eq!(read_buffer_len(CHUNK as u64), CHUNK);
        assert_eq!(read_buffer_len(u64::MAX), CHUNK);
    }

    /// C9b-3: a file empty at `lstat` that then grows is not hashed as the empty file, and a file
    /// read at exactly its `lstat` size keeps its real blob id.
    #[test]
    fn a_file_that_grows_after_lstat_gets_no_blob_id() {
        let t = tempfile::tempdir().unwrap();
        let g = git_for(t.path());
        let f = t.path().join("f");
        for (before, after) in [(&b""[..], &b"grown"[..]), (b"0123456789", b"0123456789+")] {
            fs::write(&f, before).unwrap();
            let lstat = fs::symlink_metadata(&f).unwrap();
            let (id, read, _) = g.hash_file(&f, &lstat, Some(HashAlgo::Sha1)).unwrap();
            assert_eq!((id, read), (blob_id(before), before.len() as u64));
            // Grows in place (same inode) after `lstat`.
            fs::OpenOptions::new()
                .append(true)
                .open(&f)
                .unwrap()
                .write_all(&after[before.len()..])
                .unwrap();
            let (id, read, _) = g.hash_file(&f, &lstat, Some(HashAlgo::Sha1)).unwrap();
            assert!(id.is_empty(), "{before:?}");
            assert_eq!(read, after.len() as u64);
        }
        // A large file read at exactly its size, across several chunks.
        let big: Vec<u8> = (0..3 * CHUNK + 7).map(|i| (i % 251) as u8).collect();
        fs::write(&f, &big).unwrap();
        let lstat = fs::symlink_metadata(&f).unwrap();
        let (id, read, sha) = g.hash_file(&f, &lstat, Some(HashAlgo::Sha1)).unwrap();
        assert_eq!(
            (id, read, sha),
            (blob_id(&big), big.len() as u64, sha256(&big))
        );
    }

    /// A reader over `data` that counts its `read` calls.
    struct Counting<'a> {
        data: &'a [u8],
        calls: usize,
    }

    impl Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.calls += 1;
            let n = buf.len().min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    /// M1-pp F2: once more bytes were read than `lstat` reported, the answer is already
    /// "changed", so the rest is read a chunk at a time, not `lstat size + 1` bytes at a time.
    /// Counts `read` calls; never times them.
    #[test]
    fn a_file_that_grew_after_lstat_is_read_a_chunk_at_a_time() {
        let data: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        for algo in [Some(HashAlgo::Sha1), None] {
            let mut r = Counting {
                data: &data,
                calls: 0,
            };
            let got = hash_reader(&mut r, 0, algo, || Ok(())).unwrap();
            assert_eq!(got, (Vec::new(), data.len() as u64, sha256(&data)));
            assert!(
                r.calls <= data.len() / CHUNK + 3,
                "{} read calls for 1 MiB",
                r.calls
            );
        }
        // A file read at exactly its `lstat` size keeps its blob id.
        let mut r = Counting {
            data: &data,
            calls: 0,
        };
        let got = hash_reader(&mut r, data.len() as u64, Some(HashAlgo::Sha1), || Ok(())).unwrap();
        assert_eq!(got, (blob_id(&data), data.len() as u64, sha256(&data)));
        // The deadline is checked between reads and stops the loop.
        let mut r = Counting {
            data: &data,
            calls: 0,
        };
        assert_eq!(
            hash_reader(&mut r, 0, None, || Err(Reason::TimedOut { secs: 2 })),
            Err(Reason::TimedOut { secs: 2 })
        );
        assert_eq!(r.calls, 0);
    }
}

// ---------------------------------------------------------------------------------------------
// Repository facts for `pp ssh-sign` (plan SB29, D15)

/// Longest `root` or `origin`, in UTF-8 bytes (PROTOCOL.md §6.4).
pub const REPO_TEXT_MAX: usize = 1024;

/// Most object ids [`objects_exist`] is asked about at once (a commit has at most 16 parents in a
/// sign request, plan SB9).
pub const OBJECTS_MAX: usize = 64;

/// The repository `pp ssh-sign` reports with a signature for namespace `git` (D15). The server
/// shows it as reported by the device; it is never derived from the signed bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoIdentity {
    /// The top-level directory: absolute, symlink-free, UTF-8, at most 1024 bytes, no control
    /// character.
    pub root: String,
    /// `remote.origin.url` when set, under the same rules, with the userinfo, query and fragment
    /// removed from a URL form (`scheme://userinfo@host/path?query#fragment` becomes
    /// `scheme://host/path`; `scheme:/…`, any letter case, and scheme-relative `//…` too); the scp
    /// form `user@host:path` is as configured. Any other origin with a `:` before its first `@`
    /// is not reported (`None`). A token in a remote never leaves the device.
    pub origin: Option<String>,
}

/// A `repo.root` or `repo.origin` value: UTF-8, 1 to [`REPO_TEXT_MAX`] bytes, no C0 or C1 control.
fn repo_text(b: &[u8]) -> Result<String, Reason> {
    let s = std::str::from_utf8(b).map_err(|_| Reason::GitFailed)?;
    if s.is_empty() || s.len() > REPO_TEXT_MAX || s.chars().any(char::is_control) {
        return Err(Reason::GitFailed);
    }
    Ok(s.to_owned())
}

/// The length of `url`'s URL-form prefix, as the contract's `isCleanOrigin` reads it (plan
/// SB29a): a scheme (`[A-Za-z][A-Za-z0-9+.-]*`, any letter case), `:` and one or more slashes, or
/// scheme-relative `//` and any slashes after it. `None` when `url` is not in URL form.
fn url_form_prefix(url: &str) -> Option<usize> {
    let b = url.as_bytes();
    let slashes = |from: usize| b[from..].iter().take_while(|&&c| c == b'/').count();
    if b.starts_with(b"//") {
        return Some(slashes(0));
    }
    let first = b.first()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let scheme = 1 + b[1..]
        .iter()
        .take_while(|&&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-'))
        .count();
    if b.get(scheme) != Some(&b':') {
        return None;
    }
    let n = slashes(scheme + 1);
    (n > 0).then_some(scheme + 1 + n)
}

/// The origin `pp` reports for `url`, never carrying userinfo (plan SB29a), and at least as strict
/// as the contract's `isCleanOrigin`, so nothing it sends is refused for userinfo. In URL form
/// ([`url_form_prefix`]): the authority ends at the first `/` only, and everything in it through
/// its last `@` is dropped (`None` when no host follows it); then everything from the first `?` or
/// `#` is dropped. Any other form
/// with a `:` before its first `@` (a password-shaped userinfo `user:token@host:path`, or a scheme
/// with no slash, `https:user:token@host/x`) is `None`: unsure, so not sent. Anything else (the
/// scp form `user@host:path`, a local path) is as configured.
fn clean_origin(url: &str) -> Option<String> {
    let Some(at) = url_form_prefix(url) else {
        let unsure = url.find('@').is_some_and(|i| url[..i].contains(':'));
        return (!unsure).then(|| url.to_owned());
    };
    let (scheme, rest) = url.split_at(at);
    let end = rest.find('/').unwrap_or(rest.len());
    let rest = match rest[..end].rfind('@') {
        // No host after the userinfo: what follows would read as another authority (its own
        // userinfo included), so unsure: not sent.
        Some(i) if i + 1 == end => return None,
        Some(i) => &rest[i + 1..],
        None => rest,
    };
    let rest = &rest[..rest.find(['?', '#']).unwrap_or(rest.len())];
    Some(format!("{scheme}{rest}"))
}

/// The hardened runner for the repository at `root` (the same fixed git path, built environment
/// and [`OVERRIDES`] as the provider), with `budget` from now.
fn hardened(root: PathBuf, budget: Duration) -> Result<Git, Reason> {
    let deadline = Deadline::new(budget);
    let git = GitProvider::new().resolve().ok_or(Reason::GitNotFound)?;
    Ok(Git {
        git,
        git_dir: root.join(".git"),
        no_index: no_index_path(Path::new("/"))?,
        root,
        deadline,
    })
}

/// The top level of the repository that holds `cwd` ([`find_root`]) and its `remote.origin.url`,
/// within `budget`. Not in a repository, or a value outside [`RepoIdentity`]'s rules, is
/// `git failed`.
pub fn repo_identity(cwd: &Path, budget: Duration) -> Result<RepoIdentity, Reason> {
    let root = find_root(cwd).ok_or(Reason::GitFailed)?;
    let root_text = repo_text(&os_to_bytes(root.as_os_str()))?;
    if !root_text.starts_with('/') {
        return Err(Reason::GitFailed);
    }
    let g = hardened(root, budget)?;
    // A `.git` that git does not take for a repository is refused here.
    g.run(&["rev-parse", "--git-dir"], None, &[0])?;
    let (code, out) = g.run(
        &["config", "-z", "--get", "remote.origin.url"],
        None,
        &[0, 1],
    )?;
    let origin = match code {
        0 => clean_origin(&repo_text(
            out.strip_suffix(&[0]).ok_or(Reason::GitFailed)?,
        )?),
        _ if out.is_empty() => None,
        _ => return Err(Reason::GitFailed),
    };
    g.check_deadline()?;
    Ok(RepoIdentity {
        root: root_text,
        origin,
    })
}

/// The type of a git object, from `git cat-file --batch-check`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectType {
    Commit,
    Tree,
    Blob,
    Tag,
}

impl ObjectType {
    fn parse(s: &str) -> Option<ObjectType> {
        match s {
            "commit" => Some(ObjectType::Commit),
            "tree" => Some(ObjectType::Tree),
            "blob" => Some(ObjectType::Blob),
            "tag" => Some(ObjectType::Tag),
            _ => None,
        }
    }
}

/// The type of each of `oids` (full lower-case hex ids) in the repository whose top level is
/// `root`, in order, `None` for an absent one, within `budget`. An id outside the grammar, more
/// than [`OBJECTS_MAX`] ids, or a `root` that is not a repository's top level is `git failed`.
/// Nothing is fetched: replace refs, lazy fetches and every transport are off. `pp ssh-sign`
/// uses it to require a commit's parents to be commits (plan SB29a).
pub fn object_types(
    root: &Path,
    oids: &[&str],
    budget: Duration,
) -> Result<Vec<Option<ObjectType>>, Reason> {
    if oids.len() > OBJECTS_MAX
        || !oids.iter().all(|id| {
            HashAlgo::from_hex_len(id.len()).is_some()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        return Err(Reason::GitFailed);
    }
    let canonical = fs::canonicalize(root).map_err(|_| Reason::GitFailed)?;
    if find_root(&canonical).as_deref() != Some(canonical.as_path()) {
        return Err(Reason::GitFailed);
    }
    let g = hardened(canonical, budget)?;
    g.run(&["rev-parse", "--git-dir"], None, &[0])?;
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut input = Vec::new();
    for id in oids {
        input.extend_from_slice(id.as_bytes());
        input.push(b'\n');
    }
    let (_, out) = g.run(&["cat-file", "--batch-check"], Some(input), &[0])?;
    let body = out.strip_suffix(b"\n").ok_or(Reason::GitFailed)?;
    let lines: Vec<&[u8]> = body.split(|b| *b == b'\n').collect();
    if lines.len() != oids.len() {
        return Err(Reason::GitFailed);
    }
    let mut types = Vec::with_capacity(oids.len());
    for (id, line) in oids.iter().zip(lines) {
        let rest = line
            .strip_prefix(id.as_bytes())
            .and_then(|r| r.strip_prefix(b" "))
            .ok_or(Reason::GitFailed)?;
        if rest == b"missing" {
            types.push(None);
        } else {
            // `<type> <size>`
            let text = std::str::from_utf8(rest).map_err(|_| Reason::GitFailed)?;
            let mut parts = text.split(' ');
            let (Some(kind), Some(size), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(Reason::GitFailed);
            };
            let kind = ObjectType::parse(kind).ok_or(Reason::GitFailed)?;
            if size.parse::<u64>().is_err() {
                return Err(Reason::GitFailed);
            }
            types.push(Some(kind));
        }
    }
    g.check_deadline()?;
    Ok(types)
}

/// Whether every one of `oids` (full lower-case hex ids) is an object of the repository whose top
/// level is `root`, within `budget`: [`object_types`] with no `None`. No ids is `true`.
pub fn objects_exist(root: &Path, oids: &[&str], budget: Duration) -> Result<bool, Reason> {
    Ok(object_types(root, oids, budget)?
        .iter()
        .all(Option::is_some))
}

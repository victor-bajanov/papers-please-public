// SPDX-License-Identifier: BUSL-1.1
//! The pure parts of the git provider (PROTOCOL.md §10.2), tested against `testdata/git-digest.json`:
//! git object ids, tree and commit parsing, the worktree tag `wt(path)`, the untracked set and its
//! content limit, the facts and `digestInput`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use pp_core::lp::{LengthOverflow, Writer};
use sha2::{Digest, Sha256};

/// Domain string of the git `digestInput` (PROTOCOL.md §2).
pub const GIT_DOMAIN: &str = "papers-please-ctx-git-v1";

/// SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The repository's object format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgo {
    Sha1,
    Sha256,
}

impl HashAlgo {
    /// The format of a commit id of `n` hex digits: 40 is SHA-1, 64 is SHA-256.
    pub fn from_hex_len(n: usize) -> Option<Self> {
        match n {
            40 => Some(HashAlgo::Sha1),
            64 => Some(HashAlgo::Sha256),
            _ => None,
        }
    }

    /// The length of a raw object id.
    pub fn raw_len(self) -> usize {
        match self {
            HashAlgo::Sha1 => 20,
            HashAlgo::Sha256 => 32,
        }
    }
}

/// A streaming git object hasher: `H("<type> <size>\0" ‖ content)`.
pub enum ObjectHasher {
    Sha1(sha1::Sha1),
    Sha256(Sha256),
}

impl ObjectHasher {
    /// Starts an object of `kind` whose content is `size` bytes long.
    pub fn new(algo: HashAlgo, kind: &str, size: u64) -> Self {
        let header = format!("{kind} {size}\0");
        let mut h = match algo {
            HashAlgo::Sha1 => ObjectHasher::Sha1(sha1::Sha1::new()),
            HashAlgo::Sha256 => ObjectHasher::Sha256(Sha256::new()),
        };
        h.update(header.as_bytes());
        h
    }

    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            ObjectHasher::Sha1(h) => sha1::Digest::update(h, bytes),
            ObjectHasher::Sha256(h) => Digest::update(h, bytes),
        }
    }

    pub fn finish(self) -> Vec<u8> {
        match self {
            ObjectHasher::Sha1(h) => sha1::Digest::finalize(h).to_vec(),
            ObjectHasher::Sha256(h) => Digest::finalize(h).to_vec(),
        }
    }
}

/// The git object id of `content` as an object of `kind` (`blob`, `tree`, `commit`).
pub fn object_id(algo: HashAlgo, kind: &str, content: &[u8]) -> Vec<u8> {
    let mut h = ObjectHasher::new(algo, kind, content.len() as u64);
    h.update(content);
    h.finish()
}

/// A git object pp refuses (malformed, unexpected or not matching its id).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectError;

impl fmt::Display for ObjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unexpected git object")
    }
}

impl std::error::Error for ObjectError {}

/// What a tree entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// `40000`.
    Tree,
    /// `100644` or `100664`.
    File,
    /// `100755`.
    Exec,
    /// `120000`.
    Symlink,
    /// `160000`.
    Gitlink,
}

/// One entry of a tree object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeEntry {
    /// The mode exactly as written.
    pub mode: Vec<u8>,
    pub kind: EntryKind,
    pub name: Vec<u8>,
    /// The raw object id.
    pub oid: Vec<u8>,
}

/// Parses a tree object. Refuses an unknown mode (`040000` included), an empty name, a name with
/// `/`, `.`, `..`, `.git` in any letter case, a duplicate name and a truncated id.
pub fn parse_tree(content: &[u8], algo: HashAlgo) -> Result<Vec<TreeEntry>, ObjectError> {
    let n = algo.raw_len();
    let mut out = Vec::new();
    let mut names: BTreeSet<&[u8]> = BTreeSet::new();
    let mut rest = content;
    while !rest.is_empty() {
        let sp = rest.iter().position(|b| *b == b' ').ok_or(ObjectError)?;
        let mode = &rest[..sp];
        let kind = match mode {
            b"40000" => EntryKind::Tree,
            b"100644" | b"100664" => EntryKind::File,
            b"100755" => EntryKind::Exec,
            b"120000" => EntryKind::Symlink,
            b"160000" => EntryKind::Gitlink,
            _ => return Err(ObjectError),
        };
        let after = &rest[sp + 1..];
        let nul = after.iter().position(|b| *b == 0).ok_or(ObjectError)?;
        let name = &after[..nul];
        if name.is_empty()
            || name.contains(&b'/')
            || name == b"."
            || name == b".."
            || name.eq_ignore_ascii_case(b".git")
            || !names.insert(name)
        {
            return Err(ObjectError);
        }
        let id_start = nul + 1;
        let oid = after.get(id_start..id_start + n).ok_or(ObjectError)?;
        out.push(TreeEntry {
            mode: mode.to_vec(),
            kind,
            name: name.to_vec(),
            oid: oid.to_vec(),
        });
        rest = &after[id_start + n..];
    }
    Ok(out)
}

/// The tree id (lower-case hex) a commit object names in its first line, `tree <id>\n`.
pub fn commit_tree(content: &[u8], algo: HashAlgo) -> Result<String, ObjectError> {
    let hex_len = algo.raw_len() * 2;
    let line = content
        .strip_prefix(b"tree ")
        .and_then(|r| r.get(..=hex_len))
        .ok_or(ObjectError)?;
    let (id, nl) = line.split_at(hex_len);
    if nl != b"\n"
        || !id
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(ObjectError);
    }
    String::from_utf8(id.to_vec()).map_err(|_| ObjectError)
}

/// The worktree state `wt(path)` of a changed path (PROTOCOL.md §10.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wt {
    /// Deleted, or under a leading directory that is not a real directory. Tag `0x00`.
    Absent,
    /// A regular file: the bytes read and their SHA-256. Tag `0x01`, or `0x04` when the
    /// owner-execute bit is set.
    File {
        size: u64,
        sha256: [u8; 32],
        executable: bool,
    },
    /// A symbolic link (not followed): the SHA-256 of its target bytes. Tag `0x02`.
    Symlink { target_sha256: [u8; 32] },
    /// Anything else (a directory, a FIFO, …). Tag `0x03`.
    Other,
    /// A gitlink directory with `.git`, checked out at `head` (empty when unresolvable). Tag `0x05`.
    Submodule { head: String },
}

impl Wt {
    /// The encoding of `wt(path)` that enters `digestInput`.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self {
            Wt::Absent => {
                w.byte(0x00);
            }
            Wt::File {
                size,
                sha256,
                executable,
            } => {
                w.byte(if *executable { 0x04 } else { 0x01 })
                    .u64(*size)
                    .lp(sha256);
            }
            Wt::Symlink { target_sha256 } => {
                w.byte(0x02).lp(target_sha256);
            }
            Wt::Other => {
                w.byte(0x03);
            }
            Wt::Submodule { head } => {
                w.byte(0x05).lp(head);
            }
        }
        // A 32-byte digest or a commit id never overflows an LP.
        w.as_bytes().to_vec()
    }
}

/// The untracked set: the listed paths, deduplicated (the first entry of a path wins) and sorted by
/// bytes, minus every path of `HEAD`'s tree and minus `<g>/` for every gitlink `g`.
pub fn untracked_set<T>(
    listed: Vec<(Vec<u8>, T)>,
    tracked: &BTreeSet<Vec<u8>>,
    gitlinks: &[Vec<u8>],
) -> Vec<(Vec<u8>, T)> {
    let gitlink_dirs: BTreeSet<Vec<u8>> = gitlinks
        .iter()
        .map(|g| {
            let mut d = g.clone();
            d.push(b'/');
            d
        })
        .collect();
    let mut out: BTreeMap<Vec<u8>, T> = BTreeMap::new();
    for (path, v) in listed {
        if tracked.contains(&path) || gitlink_dirs.contains(&path) {
            continue;
        }
        out.entry(path).or_insert(v);
    }
    out.into_iter().collect()
}

/// Untracked contents are bound when the untracked regular files hold at most this many bytes in
/// total (32 MiB, PROTOCOL.md §10.2); above it, untracked paths are bound by size only.
pub const UNTRACKED_CONTENT_LIMIT: u64 = 32 * 1024 * 1024;

/// Why untracked contents are not bound (PROTOCOL.md §10.2 step 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotBound {
    /// The untracked regular files total more than 32 MiB. Mode byte `0x00`.
    OverLimit,
    /// An untracked entry is neither a regular file, a symbolic link nor a walkable directory (a
    /// FIFO, a socket, a device), or could not be read. Mode byte `0x02`.
    Special,
}

impl NotBound {
    /// The fixed suffix of the `git untracked` fact.
    pub fn suffix(self) -> &'static str {
        match self {
            NotBound::OverLimit => " (contents not bound: over 32 MiB)",
            NotBound::Special => " (contents not bound: special or unreadable file)",
        }
    }
}

/// Whether untracked contents are bound, given the total `lstat` size of the untracked regular
/// files: at most [`UNTRACKED_CONTENT_LIMIT`] bytes.
pub fn contents_bound(total_regular_file_bytes: u64) -> bool {
    total_regular_file_bytes <= UNTRACKED_CONTENT_LIMIT
}

/// The untracked set as it enters `digestInput` (PROTOCOL.md §10.2), sorted by path bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Untracked {
    /// Contents bound (mode byte `0x01`): each path with its worktree state, `wt(path)` (a regular
    /// file by its bytes and owner-execute bit, a symbolic link by its target bytes, anything else
    /// as `0x03`).
    Contents(Vec<(Vec<u8>, Wt)>),
    /// Not bound (mode byte `0x00` over the limit, `0x02` for a special or unreadable file): each
    /// path with its `lstat` size.
    Sizes(Vec<(Vec<u8>, u64)>, NotBound),
}

impl Untracked {
    pub fn len(&self) -> usize {
        match self {
            Untracked::Contents(v) => v.len(),
            Untracked::Sizes(v, _) => v.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `true` for [`Untracked::Contents`].
    pub fn contents_bound(&self) -> bool {
        matches!(self, Untracked::Contents(_))
    }

    /// The paths, in order.
    pub fn paths(&self) -> Vec<&[u8]> {
        match self {
            Untracked::Contents(v) => v.iter().map(|(p, _)| p.as_slice()).collect(),
            Untracked::Sizes(v, _) => v.iter().map(|(p, _)| p.as_slice()).collect(),
        }
    }

    /// Why contents are not bound, or `None` when they are.
    pub fn not_bound(&self) -> Option<NotBound> {
        match self {
            Untracked::Contents(_) => None,
            Untracked::Sizes(_, why) => Some(*why),
        }
    }

    /// The mode byte: `0x01` when contents are bound, `0x00` over the limit, `0x02` for a special
    /// or unreadable file.
    pub fn mode_byte(&self) -> u8 {
        match self.not_bound() {
            None => 0x01,
            Some(NotBound::OverLimit) => 0x00,
            Some(NotBound::Special) => 0x02,
        }
    }

    /// Each path with its `ut(path)` bytes (`wt(path)` or `U64(size)`), in order.
    pub fn records(&self) -> Vec<(&[u8], Vec<u8>)> {
        match self {
            Untracked::Contents(v) => v
                .iter()
                .map(|(p, wt)| (p.as_slice(), wt.encode()))
                .collect(),
            Untracked::Sizes(v, _) => v
                .iter()
                .map(|(p, size)| (p.as_slice(), size.to_be_bytes().to_vec()))
                .collect(),
        }
    }
}

/// The three git facts, in order: `git commit`, `git tree`, `git untracked`. When untracked
/// contents are not bound the last one carries the fixed warning of [`NotBound::suffix`].
pub fn git_facts(
    head: &str,
    changed: usize,
    untracked: usize,
    not_bound: Option<NotBound>,
) -> Vec<(String, String)> {
    let commit = if head.is_empty() { "none" } else { head };
    let tree = if changed > 0 { "dirty" } else { "clean" };
    let mut files = if untracked == 1 {
        "1 file".to_owned()
    } else {
        format!("{untracked} files")
    };
    if let Some(why) = not_bound {
        files.push_str(why.suffix());
    }
    vec![
        ("git commit".to_owned(), commit.to_owned()),
        ("git tree".to_owned(), tree.to_owned()),
        ("git untracked".to_owned(), files),
    ]
}

/// `digestInput` of PROTOCOL.md §10.2.
///
/// `changed` and the untracked entries are sets: this function sorts them by path bytes and keeps
/// the first entry of each path, so callers may pass them in any order and with duplicates.
pub fn git_digest_input(
    head: &str,
    changed: &[(Vec<u8>, Wt)],
    untracked: &Untracked,
) -> Result<[u8; 32], LengthOverflow> {
    let mut changed_set: BTreeMap<&[u8], &Wt> = BTreeMap::new();
    for (path, wt) in changed {
        changed_set.entry(path.as_slice()).or_insert(wt);
    }
    let mut untracked_map: BTreeMap<&[u8], Vec<u8>> = BTreeMap::new();
    for (path, ut) in untracked.records() {
        untracked_map.entry(path).or_insert(ut);
    }

    let mut w = Writer::new();
    w.lp(GIT_DOMAIN).lp(head);
    w.u32(u32::try_from(changed_set.len()).map_err(|_| LengthOverflow)?);
    for (path, wt) in changed_set {
        w.lp(path);
        for b in wt.encode() {
            w.byte(b);
        }
    }
    w.byte(untracked.mode_byte());
    w.u32(u32::try_from(untracked_map.len()).map_err(|_| LengthOverflow)?);
    for (path, ut) in untracked_map {
        w.lp(path);
        for b in ut {
            w.byte(b);
        }
    }
    Ok(sha256(&w.finish()?))
}

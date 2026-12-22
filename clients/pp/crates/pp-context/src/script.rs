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

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use pp_core::lp::{LengthOverflow, Writer};
use sha2::{Digest, Sha256};

use crate::digest::sha256;
use crate::fsx::{Deadline, mode, open_as_seen, os_to_bytes};
use crate::imports::{
    Began, Candidate, Entry, FollowResult, FsRead, ImportFs, RealFs, Root, Unresolved, Why,
    beside_program, follow_with, join, plain_shell, plain_shell_option, runner_candidates,
    script_shell,
};
use crate::lang::{
    Language, SNIFF_BYTES, basename, has_executable_header, is_binary, language_of_interpreter,
    name_language, shebang_language,
};
use crate::remote::{RemoteKind, scan_remote};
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
    let bindings: Vec<Binding> = files.iter().map(|f| f.binding).collect();
    let facts = script_fact(&bindings)?;
    let digest = script_digest_input(files).map_err(|_| Reason::ProviderFailed)?;
    Ok((facts, digest))
}

/// The `script files` fact over the bindings of the whole set, program first (the grammar of
/// [`script_outcome`], kept byte for byte by version 2), or the reason the program cannot be
/// bound by content.
fn script_fact(bindings: &[Binding]) -> Result<Vec<(String, String)>, Reason> {
    let program_sha = match bindings.first() {
        Some(Binding::Content(sha)) => *sha,
        Some(Binding::OverLimit) => return Err(Reason::ProgramTooLarge),
        Some(Binding::Unreadable) | None => return Err(Reason::ProgramUnreadable),
    };
    let mut value = if bindings.len() == 1 {
        "1 file".to_owned()
    } else {
        format!("{} files", bindings.len())
    };
    value.push_str(", program ");
    value.push_str(&pp_core::hex::encode(&program_sha)[..12]);
    let over = bindings
        .iter()
        .filter(|b| **b == Binding::OverLimit)
        .count();
    let unreadable = bindings
        .iter()
        .filter(|b| **b == Binding::Unreadable)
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
    Ok(vec![("script files".to_owned(), value)])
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

// ---- version 2 (plan SR-D6, SR-D7; spec §3) ------------------------------------------------------
//
// Version 2 binds, besides v1's program and argument files, the local imports those files load
// (followed by `imports::follow`), the argv indices that carry inline code, the `unresolved`
// list and the `remote` list, each file with its role and its kind (text or binary, by
// `lang::is_binary`, plan SR-D31). It also yields the `ReviewMaterial` pp sends with a
// revision 3 request: the records, and the text content of each text file **from the same read
// that hashed it**, within 1 MiB in total.
//
// Decisions (card R2a, recorded in its report):
// - R2a-D1: a list over its wire cap (SR-D7) is never truncated. The builder keeps every entry
//   and `ScriptV2::outcome` refuses it (`V2Error::TooMany`); through `ContextProvider` the
//   provider is then unavailable (`provider failed`), so `pp run` refuses before asking.
// - R2a-D2: `follow` (and the remote scan) runs on its own thread under its own deadline, three
//   quarters of the budget, through a file system that refuses every call once that deadline has
//   passed; an overrun, or any call refused for time, is a timeout of the whole provider (a
//   partly followed set would be silently incomplete).
// - R2a-D3: the program and argument files are read once, streamed into the hash; a file's bytes
//   are kept (for parsing and for content) only when it is at most 1 MiB and the kept total stays
//   within 4 MiB. A file that needs parsing (it has a language by shebang, name, or as an
//   interpreter's script operand) but whose bytes were not kept is listed `size`.
// - R2a-D4: kind of a file not read: over 256 MiB, by its first 8 KiB (read for that alone, no
//   content is sent for it); unreadable, `binary` (as the vectors do; the child cannot read it
//   either, and an interpreter's binary argument is unverified anyway, SR-D29).
// - R2a-D5: `script_dir` is the first bound operand's real directory, else a text program's,
//   else `cwd`; never `/`, a system bin directory, or an interpreter's own directory (SR-D34).
//   A refused directory adds one `outside` entry naming the script (SR-D44), and so does any
//   other Python operand whose directory is not the one used.
// - R2a-D9 (SR-D44): every argv position whose word is an interpreter is walked; each operand
//   (and `node -r <file>`) is hinted in that interpreter's language; an operand that is not a
//   bound regular file is listed (`dynamic` for Node, which resolves extensions and packages;
//   `unreadable` otherwise), as are `python -m <name>` and option values attached with `=`
//   (`--require=`, `--import=`, `--loader=`, deno `--preload=`), `dynamic`.
// - R2a-D10 (SR-D44): a binary program or argument file that is also a followed import is
//   refused (`V2Error::Invalid`), since set order would keep only its argument role.

/// Domain string of the version 2 `digestInput` (plan SR-D6).
pub const SCRIPT_V2_DOMAIN: &str = "papers-please-ctx-script-v2";

/// Most argument files (SR-D7).
pub const MAX_ARGUMENT_FILES: usize = 255;
/// Most followed imports (SR-D7; the follower's own bound).
pub const MAX_IMPORT_FILES: usize = crate::imports::MAX_IMPORTS;
/// Most inline argv indices (SR-D7).
pub const MAX_INLINE: usize = 16;
/// Most unresolved entries (SR-D7).
pub const MAX_UNRESOLVED: usize = 64;
/// Most remote entries (SR-D7).
pub const MAX_REMOTE: usize = 64;
/// Longest path, real path or unresolved path, in bytes (SR-D7).
pub const MAX_PATH_BYTES: usize = 4096;
/// Most text content one review carries, in total (SR-D7).
pub const REVIEW_CONTENT_MAX: usize = 1_048_576;

/// The largest program or argument file whose bytes are kept for parsing and content.
const KEEP_FILE_MAX: u64 = crate::imports::MAX_TEXT;
/// The most program and argument bytes kept in total.
const KEEP_TOTAL_MAX: u64 = 4 * 1024 * 1024;

/// Directories never used as the script's directory (plan SR-D34): the root and the usual places
/// interpreters live.
const SYSTEM_DIRS: [&str; 12] = [
    "/",
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/libexec",
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/opt/local/bin",
    "/nix/var/nix/profiles/default/bin",
];

/// The role byte of a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// `0x00`.
    Program,
    /// `0x01`.
    Argument,
    /// `0x02`.
    Import,
}

impl Role {
    pub fn byte(self) -> u8 {
        match self {
            Role::Program => 0x00,
            Role::Argument => 0x01,
            Role::Import => 0x02,
        }
    }

    /// The wire word.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Program => "program",
            Role::Argument => "argument",
            Role::Import => "import",
        }
    }
}

/// The kind byte of a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `0x00`.
    Binary,
    /// `0x01`.
    Text,
}

impl Kind {
    /// The kind of a file whose bytes (or at least the first 8 KiB) are `bytes`:
    /// [`crate::lang::is_binary`], the rule the server's `classifyContent` ports (SR-D31).
    pub fn of(bytes: &[u8]) -> Kind {
        if is_binary(bytes) {
            Kind::Binary
        } else {
            Kind::Text
        }
    }

    pub fn byte(self) -> u8 {
        match self {
            Kind::Binary => 0x00,
            Kind::Text => 0x01,
        }
    }

    /// The wire word.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Binary => "binary",
            Kind::Text => "text",
        }
    }
}

/// One file of the version 2 set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptFileV2 {
    /// The path as used (program as resolved, argument as `cwd/element`, import as the follower
    /// joined it).
    pub path: Vec<u8>,
    /// The final target, empty when it could not be resolved.
    pub real: Vec<u8>,
    pub role: Role,
    /// The `stat` size (the bytes read, when bound by content).
    pub size: u64,
    /// The owner-execute bit.
    pub executable: bool,
    pub kind: Kind,
    pub binding: Binding,
}

impl ScriptFileV2 {
    /// `LP(path) ‖ LP(real) ‖ role ‖ x ‖ U64(size) ‖ k ‖ b` (plan SR-D6), `x` and `b` as v1.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.lp(&self.path)
            .lp(&self.real)
            .byte(self.role.byte())
            .byte(if self.executable { 0x04 } else { 0x01 })
            .u64(self.size)
            .byte(self.kind.byte());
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

/// One entry of the `remote` list: the file by its path in the set.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RemoteEntry {
    pub file: Vec<u8>,
    /// 1-based.
    pub line: u32,
    pub kind: RemoteKind,
    /// Clean ASCII, 1 to 512 characters.
    pub target: String,
}

/// The list a [`V2Error::TooMany`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V2List {
    Arguments,
    Imports,
    Inline,
    Unresolved,
    Remote,
}

/// Why version 2 gives no outcome. Fixed text only (no request content).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V2Error {
    /// As v1: the program cannot be bound by content, the budget ran out, or a failure.
    Reason(Reason),
    /// A list is over its wire cap (R2a-D1): never truncated.
    TooMany(V2List),
    /// An entry the server would refuse (SR-D7, SR-D32).
    Invalid(&'static str),
}

impl V2Error {
    /// The provider's reason: a [`V2Error::Reason`] as is, anything else `provider failed`.
    pub fn reason(self) -> Reason {
        match self {
            V2Error::Reason(r) => r,
            V2Error::TooMany(_) | V2Error::Invalid(_) => Reason::ProviderFailed,
        }
    }
}

impl fmt::Display for V2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            V2Error::Reason(r) => write!(f, "{r}"),
            V2Error::TooMany(V2List::Arguments) => f.write_str("more than 255 argument files"),
            V2Error::TooMany(V2List::Imports) => f.write_str("more than 32 imports"),
            V2Error::TooMany(V2List::Inline) => f.write_str("more than 16 inline code arguments"),
            V2Error::TooMany(V2List::Unresolved) => f.write_str("more than 64 unresolved imports"),
            V2Error::TooMany(V2List::Remote) => f.write_str("more than 64 remote fetches"),
            V2Error::Invalid(why) => f.write_str(why),
        }
    }
}

/// The version 2 set: `program`, then `args` unique by path without the program's path, sorted
/// by path bytes, then `imports` unique by path without any earlier path, sorted by path bytes,
/// each with its role. The first of each path wins.
pub fn script_v2_set<T>(
    program: T,
    args: Vec<T>,
    imports: Vec<T>,
    path: impl Fn(&T) -> Vec<u8>,
) -> Vec<(Role, T)> {
    let program_path = path(&program);
    let mut a: BTreeMap<Vec<u8>, T> = BTreeMap::new();
    for x in args {
        let p = path(&x);
        if p != program_path {
            a.entry(p).or_insert(x);
        }
    }
    let mut i: BTreeMap<Vec<u8>, T> = BTreeMap::new();
    for x in imports {
        let p = path(&x);
        if p != program_path && !a.contains_key(&p) {
            i.entry(p).or_insert(x);
        }
    }
    let mut out = vec![(Role::Program, program)];
    out.extend(a.into_values().map(|x| (Role::Argument, x)));
    out.extend(i.into_values().map(|x| (Role::Import, x)));
    out
}

/// The lists in their bound order: inline ascending, unresolved by (path, why word), remote by
/// (file, line, kind word, target); each unique. Nothing is dropped but duplicates.
fn canonical_lists(
    inline: Vec<u32>,
    unresolved: Vec<Unresolved>,
    remote: Vec<RemoteEntry>,
) -> (Vec<u32>, Vec<Unresolved>, Vec<RemoteEntry>) {
    (
        inline
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        unresolved
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        remote
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    )
}

/// Everything version 2 binds, in bound order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptV2 {
    pub files: Vec<ScriptFileV2>,
    pub inline: Vec<u32>,
    pub unresolved: Vec<Unresolved>,
    pub remote: Vec<RemoteEntry>,
}

impl ScriptV2 {
    /// Orders and deduplicates the inputs (setting each file's role). Every list keeps all its
    /// entries: the caps are [`ScriptV2::outcome`]'s to refuse.
    pub fn build(
        program: ScriptFileV2,
        args: Vec<ScriptFileV2>,
        imports: Vec<ScriptFileV2>,
        inline: Vec<u32>,
        unresolved: Vec<Unresolved>,
        remote: Vec<RemoteEntry>,
    ) -> ScriptV2 {
        let files = script_v2_set(program, args, imports, |f| f.path.clone())
            .into_iter()
            .map(|(role, mut f)| {
                f.role = role;
                f
            })
            .collect();
        let (inline, unresolved, remote) = canonical_lists(inline, unresolved, remote);
        ScriptV2 {
            files,
            inline,
            unresolved,
            remote,
        }
    }

    /// The wire bounds the server checks (SR-D7, SR-D32), for a command of `argc` words.
    pub fn check(&self, argc: usize) -> Result<(), V2Error> {
        let count = |r: Role| self.files.iter().filter(|f| f.role == r).count();
        if count(Role::Argument) > MAX_ARGUMENT_FILES {
            return Err(V2Error::TooMany(V2List::Arguments));
        }
        if count(Role::Import) > MAX_IMPORT_FILES {
            return Err(V2Error::TooMany(V2List::Imports));
        }
        if self.inline.len() > MAX_INLINE {
            return Err(V2Error::TooMany(V2List::Inline));
        }
        if self.unresolved.len() > MAX_UNRESOLVED {
            return Err(V2Error::TooMany(V2List::Unresolved));
        }
        if self.remote.len() > MAX_REMOTE {
            return Err(V2Error::TooMany(V2List::Remote));
        }
        if self
            .inline
            .iter()
            .any(|&i| i == 0 || usize::try_from(i).map_or(true, |i| i >= argc))
        {
            return Err(V2Error::Invalid("inline index outside the command"));
        }
        if self
            .files
            .iter()
            .any(|f| f.path.len() > MAX_PATH_BYTES || f.real.len() > MAX_PATH_BYTES)
            || self
                .unresolved
                .iter()
                .any(|u| u.path.len() > MAX_PATH_BYTES)
        {
            return Err(V2Error::Invalid("path over 4096 bytes"));
        }
        for r in &self.remote {
            if r.line == 0 {
                return Err(V2Error::Invalid("remote line 0"));
            }
            if r.target.len() > crate::remote::MAX_TARGET
                || !pp_core::binding::is_clean_ascii(&r.target)
            {
                return Err(V2Error::Invalid(
                    "remote target not clean ASCII of 1 to 512",
                ));
            }
            if !self.files.iter().any(|f| f.path == r.file) {
                return Err(V2Error::Invalid("remote entry in a file outside the set"));
            }
        }
        Ok(())
    }

    /// `digestInput` of plan SR-D6 over the lists as they are (call [`ScriptV2::outcome`] for
    /// the checked result).
    pub fn digest_input(&self) -> Result<[u8; 32], LengthOverflow> {
        let n = |len: usize| u32::try_from(len).map_err(|_| LengthOverflow);
        let mut w = Writer::new();
        w.lp(SCRIPT_V2_DOMAIN);
        w.u32(n(self.files.len())?);
        for f in &self.files {
            for b in f.encode() {
                w.byte(b);
            }
        }
        w.u32(n(self.inline.len())?);
        for &i in &self.inline {
            w.u32(i);
        }
        w.u32(n(self.unresolved.len())?);
        for u in &self.unresolved {
            w.lp(&u.path).lp(u.why.as_str());
        }
        w.u32(n(self.remote.len())?);
        for r in &self.remote {
            w.lp(&r.file).u32(r.line).lp(r.kind.as_str()).lp(&r.target);
        }
        Ok(sha256(&w.finish()?))
    }

    /// The fact (v1's grammar over the whole set) and `digestInput`; or the program's reason, or
    /// a list over its cap, or an entry the server would refuse.
    pub fn outcome(&self, argc: usize) -> Result<ScriptOutcome, V2Error> {
        let bindings: Vec<Binding> = self.files.iter().map(|f| f.binding).collect();
        let facts = script_fact(&bindings).map_err(V2Error::Reason)?;
        self.check(argc)?;
        let digest = self
            .digest_input()
            .map_err(|_| V2Error::Reason(Reason::ProviderFailed))?;
        Ok((facts, digest))
    }
}

/// One record of the review material and, for a text file bound by content within the 1 MiB
/// total, its bytes: the very bytes that were hashed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewFile {
    pub file: ScriptFileV2,
    pub content: Option<Vec<u8>>,
}

/// What pp sends as the `review` member (plan SR-D7), as raw bytes; the CLI encodes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewMaterial {
    /// In set order.
    pub files: Vec<ReviewFile>,
    pub inline: Vec<u32>,
    pub unresolved: Vec<Unresolved>,
    pub remote: Vec<RemoteEntry>,
}

impl ReviewMaterial {
    /// The bound part, as the server rebuilds it from the member.
    pub fn script(&self) -> ScriptV2 {
        ScriptV2 {
            files: self.files.iter().map(|f| f.file.clone()).collect(),
            inline: self.inline.clone(),
            unresolved: self.unresolved.clone(),
            remote: self.remote.clone(),
        }
    }
}

/// A version 2 collection: the material, the fact and `digestInput`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptSnapshotV2 {
    pub material: ReviewMaterial,
    pub facts: Vec<(String, String)>,
    pub digest_input: [u8; 32],
}

/// The script provider, version 2. Named `script` like v1 (it fills the same binding entry);
/// the CLI configures one or the other. It keeps the material of its last successful collection
/// so the CLI can send exactly what was bound ([`ScriptProviderV2::material`]).
#[derive(Clone, Debug, Default)]
pub struct ScriptProviderV2 {
    last: Arc<Mutex<Option<ScriptSnapshotV2>>>,
}

impl ScriptProviderV2 {
    pub fn new() -> Self {
        ScriptProviderV2::default()
    }

    /// Collects within `budget`, or says why it cannot.
    pub fn snapshot(&self, req: &Request, budget: Duration) -> Result<ScriptSnapshotV2, V2Error> {
        let start = Instant::now();
        let at = |d: Duration| {
            start
                .checked_add(d)
                .unwrap_or_else(|| start + Duration::from_secs(86_400))
        };
        let run = Run {
            deadline: Deadline {
                at: at(budget),
                timed_out: Reason::timed_out(budget),
            },
        };
        let follow_by = follow_deadline(start, budget);
        run.snapshot_v2(req, follow_by, &|by| {
            Arc::new(DeadlineFs {
                by,
                expired: AtomicBool::new(false),
            })
        })
    }

    /// The material of the last collection, if its `digestInput` is `digest` (so the CLI never
    /// sends material other than what the binding carries).
    pub fn material(&self, digest: &[u8; 32]) -> Option<ReviewMaterial> {
        let last = self.last.lock().ok()?;
        last.as_ref()
            .filter(|s| &s.digest_input == digest)
            .map(|s| s.material.clone())
    }
}

impl ContextProvider for ScriptProviderV2 {
    fn name(&self) -> &'static str {
        NAME
    }

    fn detect(&self, req: &Request) -> bool {
        !req.program.as_os_str().is_empty()
    }

    fn collect(&self, req: &Request, budget: Duration) -> Collected {
        let got = self.snapshot(req, budget);
        let collected = match &got {
            Ok(s) => Collected::Facts {
                facts: s.facts.clone(),
                digest_input: s.digest_input,
            },
            Err(e) => Collected::Unavailable { reason: e.reason() },
        };
        if let Ok(mut last) = self.last.lock() {
            *last = got.ok();
        }
        collected
    }
}

// ---- inline code and the script operand ------------------------------------------------------

/// The interpreter families whose inline options pp records (spec §4.1 item 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Shell,
    Python,
    Node,
    Deno,
    Perl,
    Ruby,
}

fn stem_is(name: &[u8], stem: &[u8]) -> bool {
    name.strip_prefix(stem)
        .is_some_and(|rest| rest.iter().all(|c| c.is_ascii_digit() || *c == b'.'))
}

fn family(word: &[u8]) -> Option<Family> {
    let name = basename(word).to_ascii_lowercase();
    if name == b"deno" {
        return Some(Family::Deno);
    }
    if stem_is(&name, b"perl") {
        return Some(Family::Perl);
    }
    if stem_is(&name, b"ruby") {
        return Some(Family::Ruby);
    }
    match language_of_interpreter(&name)? {
        Language::Shell => Some(Family::Shell),
        Language::Python => Some(Family::Python),
        Language::JavaScript | Language::TypeScript => Some(Family::Node),
        _ => None,
    }
}

/// What the options of an interpreter at `argv[p]` say.
#[derive(Default)]
struct Walk {
    /// Indices of inline code.
    inline: Vec<usize>,
    /// The script operand, when the interpreter runs a file (none after inline code or `-m`).
    operand: Option<usize>,
    /// Other argv words it loads as code (`node -r x.js`), read in its language.
    extra: Vec<usize>,
    /// `python -m <name>`: the module name.
    module: Option<Vec<u8>>,
    /// Code it loads from an option value attached with `=` (`--require=x.js`).
    attached: Vec<Vec<u8>>,
}

/// The value after the first `=` of `a`, when `a` starts with one of `names` and `=`.
fn attached_value<'a>(a: &'a [u8], names: &[&[u8]]) -> Option<&'a [u8]> {
    names
        .iter()
        .find_map(|n| a.strip_prefix(*n).and_then(|rest| rest.strip_prefix(b"=")))
}

fn walk(fam: Family, argv: &[&[u8]], p: usize) -> Walk {
    let mut w = Walk::default();
    let mut j = p + 1;
    let mut stop = false;
    if fam == Family::Deno {
        // `deno [opts] eval [opts] <code…>` or `deno [opts] run [opts] <file>`.
        let options = |j: &mut usize, w: &mut Walk| {
            while *j < argv.len() && argv[*j].starts_with(b"-") {
                if let Some(v) = attached_value(argv[*j], &[b"--preload", b"--import"]) {
                    w.attached.push(v.to_vec());
                }
                *j += 1;
            }
        };
        options(&mut j, &mut w);
        let sub = argv.get(j).copied();
        j += 1;
        options(&mut j, &mut w);
        match sub {
            // Every word after `eval` that is not an option may be the code (MINOR-7).
            Some(b"eval") => w
                .inline
                .extend((j.min(argv.len())..argv.len()).filter(|&k| !argv[k].starts_with(b"-"))),
            Some(b"run") => w.operand = (j < argv.len()).then_some(j),
            _ => {}
        }
        return w;
    }
    let mut shell_c = false;
    while let Some(&a) = argv.get(j) {
        if a == b"--" {
            j += 1;
            break;
        }
        let opt = a.len() > 1 && (a[0] == b'-' || (fam == Family::Shell && a[0] == b'+'));
        if !opt {
            break;
        }
        match fam {
            Family::Shell => {
                if a.starts_with(b"--") {
                    if a == b"--rcfile" || a == b"--init-file" {
                        j += 1;
                    }
                } else {
                    if a[1..].contains(&b'c') {
                        shell_c = true;
                    }
                    if a[1..].contains(&b'o') || a[1..].contains(&b'O') {
                        j += 1;
                    }
                }
                j += 1;
            }
            Family::Python => {
                if a.starts_with(b"--") {
                    if a == b"--check-hash-based-pycs" {
                        j += 1;
                    }
                    j += 1;
                    continue;
                }
                let mut next = j + 1;
                for (ci, &ch) in a.iter().enumerate().skip(1) {
                    let rest = &a[ci + 1..];
                    match ch {
                        b'c' => {
                            w.inline.push(if rest.is_empty() { j + 1 } else { j });
                            stop = true;
                            break;
                        }
                        b'm' => {
                            w.module = if rest.is_empty() {
                                argv.get(j + 1).map(|m| m.to_vec())
                            } else {
                                Some(rest.to_vec())
                            };
                            stop = true;
                            break;
                        }
                        b'W' | b'X' => {
                            if rest.is_empty() {
                                next = j + 2;
                            }
                            break;
                        }
                        _ => {}
                    }
                }
                if stop {
                    break;
                }
                j = next;
            }
            Family::Node => {
                let eval_word = |x: &[u8]| {
                    matches!(x, b"-e" | b"-p" | b"-pe" | b"-ep" | b"--eval" | b"--print")
                };
                let preload: &[&[u8]] = &[
                    b"--require",
                    b"--import",
                    b"--loader",
                    b"--experimental-loader",
                ];
                if eval_word(a) {
                    if j + 1 < argv.len() {
                        w.inline.push(j + 1);
                    }
                    stop = true;
                    j += 2;
                } else if a.starts_with(b"--eval=") || a.starts_with(b"--print=") {
                    w.inline.push(j);
                    stop = true;
                    j += 1;
                } else if let Some(v) = attached_value(a, preload) {
                    w.attached.push(v.to_vec());
                    j += 1;
                } else if a == b"-r" || preload.contains(&a) {
                    if j + 1 < argv.len() {
                        w.extra.push(j + 1);
                    }
                    j += 2;
                } else if matches!(a, b"-C" | b"--conditions") {
                    j += 2;
                } else {
                    j += 1;
                }
            }
            Family::Perl => {
                // `-l` and `-0` take digits (`-0` also `x` and hex), `-d` a value only after `:`;
                // `I M m x i D C` take the rest of the word.
                let mut next = j + 1;
                let mut ci = 1;
                while ci < a.len() {
                    let ch = a[ci];
                    let rest = &a[ci + 1..];
                    match ch {
                        b'e' | b'E' => {
                            if rest.is_empty() {
                                if j + 1 < argv.len() {
                                    w.inline.push(j + 1);
                                }
                                next = j + 2;
                            } else {
                                w.inline.push(j);
                            }
                            stop = true;
                            break;
                        }
                        b'l' => {
                            ci += 1;
                            while ci < a.len() && a[ci].is_ascii_digit() {
                                ci += 1;
                            }
                        }
                        b'0' => {
                            ci += 1;
                            if ci < a.len() && (a[ci] == b'x' || a[ci] == b'X') {
                                ci += 1;
                                while ci < a.len() && a[ci].is_ascii_hexdigit() {
                                    ci += 1;
                                }
                            } else {
                                while ci < a.len() && a[ci].is_ascii_digit() {
                                    ci += 1;
                                }
                            }
                        }
                        b'd' if rest.first() == Some(&b':') => break,
                        b'I' | b'M' | b'm' | b'x' | b'i' | b'D' | b'C' => break,
                        _ => ci += 1,
                    }
                }
                j = next;
            }
            Family::Ruby => {
                let mut next = j + 1;
                for (ci, &ch) in a.iter().enumerate().skip(1) {
                    let rest = &a[ci + 1..];
                    if ch == b'e' {
                        if rest.is_empty() {
                            if j + 1 < argv.len() {
                                w.inline.push(j + 1);
                            }
                            next = j + 2;
                        } else {
                            w.inline.push(j);
                        }
                        stop = true;
                        break;
                    }
                    if b"IrCEKWx".contains(&ch) {
                        if rest.is_empty() && b"IrC".contains(&ch) {
                            next = j + 2;
                        }
                        break;
                    }
                }
                j = next;
            }
            Family::Deno => unreachable!("handled above"),
        }
    }
    if shell_c {
        if j < argv.len() {
            w.inline.push(j);
        }
        return w;
    }
    w.operand = (!stop && j < argv.len()).then_some(j);
    w
}

/// The words to try as an interpreter at position `p`: the program and `argv[0]` at 0.
fn interpreter_at(program: &[u8], argv: &[&[u8]], p: usize) -> Option<Family> {
    if p == 0 {
        family(program).or_else(|| argv.first().and_then(|w| family(w)))
    } else {
        family(argv[p])
    }
}

/// The argv indices that carry inline code (spec §4.1 item 3): the code word of `sh|bash|zsh -c`,
/// `python -c`, `node -e|-p|--eval|--print`, `perl -e|-E`, `ruby -e` and `deno eval`, wherever
/// such an interpreter word appears in argv (so `timeout 5 bash -c …` and `env python3 -c …`
/// count). Ascending, unique, each at least 1 and below `argv.len()`. Heuristic and generous:
/// recording a word that is not code only adds a review.
pub fn inline_indices(program: &[u8], argv: &[&[u8]]) -> Vec<u32> {
    let mut out = BTreeSet::new();
    for p in 0..argv.len() {
        if let Some(fam) = interpreter_at(program, argv, p) {
            out.extend(walk(fam, argv, p).inline);
        }
    }
    out.into_iter()
        .filter(|&i| i >= 1 && i < argv.len())
        .filter_map(|i| u32::try_from(i).ok())
        .collect()
}

/// Every interpreter's entry points in argv (SR-D44): at every position whose word is an
/// interpreter (no wrapper list), the script operand and the other files it loads as code, each
/// with the interpreter's family and the language it is read in; and the modules and attached
/// option values it loads, which pp cannot bind.
#[derive(Default)]
struct EntryPoints {
    files: Vec<(usize, Family, Option<Language>)>,
    dynamic: Vec<Vec<u8>>,
}

fn entry_points(program: &[u8], argv: &[&[u8]]) -> EntryPoints {
    let mut out = EntryPoints::default();
    for p in 0..argv.len() {
        let Some(fam) = interpreter_at(program, argv, p) else {
            continue;
        };
        let word = if p == 0 && family(program).is_some() {
            program
        } else {
            argv[p]
        };
        let lang = language_of_interpreter(basename(word));
        let w = walk(fam, argv, p);
        for i in w.operand.into_iter().chain(w.extra) {
            out.files.push((i, fam, lang));
        }
        out.dynamic.extend(w.module);
        out.dynamic.extend(w.attached);
    }
    out
}

/// `p` cut to [`MAX_PATH_BYTES`] (an unresolved entry names what it can).
fn cut_path(p: &[u8]) -> Vec<u8> {
    p[..p.len().min(MAX_PATH_BYTES)].to_vec()
}

/// The directory imports are also resolved against (Python's `sys.path[0]`): `candidate` (the
/// real directory of the script operand, or of a text program), unless it is `/`, a system bin
/// directory or one of `forbidden` (the interpreters' own directories), then `cwd` (SR-D34).
pub fn script_dir_for(cwd: &Path, candidate: Option<&Path>, forbidden: &[PathBuf]) -> PathBuf {
    match candidate {
        Some(c)
            if c.parent().is_some()
                && !SYSTEM_DIRS.iter().any(|d| c == Path::new(d))
                && !forbidden.iter().any(|f| f == c) =>
        {
            c.to_path_buf()
        }
        _ => cwd.to_path_buf(),
    }
}

/// The real directory of the command `word` runs: its own when it has a `/` (relative to `cwd`),
/// else the first entry of `path` holding it (`path` is a `PATH=` value given to `env`, else
/// pp's `PATH`, which the child inherits). Both the entry and the resolved directory are
/// returned.
fn command_dirs(cwd: &Path, word: &[u8], path: Option<&OsStr>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut add = |p: &Path| {
        if let Some(dir) = p.parent() {
            out.push(dir.to_path_buf());
        }
        if let Some(dir) = fs::canonicalize(p).ok().as_deref().and_then(Path::parent) {
            out.push(dir.to_path_buf());
        }
    };
    if word.contains(&b'/') {
        add(&as_path(cwd, OsStr::new(&*os_from_bytes(word.to_vec()))));
    } else if !word.is_empty() {
        let own = std::env::var_os("PATH");
        let Some(search) = path.or(own.as_deref()) else {
            return out;
        };
        let name = os_from_bytes(word.to_vec());
        if let Some(found) = std::env::split_paths(search)
            .map(|d| d.join(&name))
            .find(|p| p.is_file())
        {
            add(&found);
        }
    }
    out
}

/// The value of the last `PATH=` word among `words`, if any.
fn path_assignment<'a>(words: impl Iterator<Item = &'a [u8]>) -> Option<std::ffi::OsString> {
    words
        .filter_map(|w| w.strip_prefix(b"PATH="))
        .last()
        .map(|v| os_from_bytes(v.to_vec()))
}

/// The interpreters' own directories (SR-D34): the program's when it is binary or an
/// interpreter; each later argv word naming an interpreter's (searched in a `PATH=` given
/// before it, else pp's `PATH`); and for a text program, the `#!` interpreter's and, behind
/// `env`, the interpreter it names.
fn interpreter_dirs(
    cwd: &Path,
    program: &ScriptFileV2,
    head: Option<&[u8]>,
    argv: &[&[u8]],
    interp0: bool,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let real = PathBuf::from(os_from_bytes(program.real.clone()));
    if program.kind == Kind::Binary || interp0 {
        out.extend(real.parent().map(Path::to_path_buf));
    }
    for (j, w) in argv.iter().enumerate().skip(1) {
        if family(w).is_some() {
            let path = path_assignment(argv[..j].iter().copied());
            out.extend(command_dirs(cwd, w, path.as_deref()));
        }
    }
    if program.kind == Kind::Text
        && let Some(rest) = head.and_then(|h| h.strip_prefix(b"#!"))
    {
        let line = rest.split(|&c| c == b'\n').next().unwrap_or(rest);
        let words: Vec<&[u8]> = line
            .split(|c| c.is_ascii_whitespace())
            .filter(|w| !w.is_empty())
            .collect();
        if let Some(first) = words.first() {
            out.extend(command_dirs(cwd, first, None));
            if basename(first) == b"env"
                && let Some(k) = words
                    .iter()
                    .skip(1)
                    .position(|w| !w.starts_with(b"-") && !w.contains(&b'='))
            {
                let path = path_assignment(words[1..k + 1].iter().copied());
                out.extend(command_dirs(cwd, words[k + 1], path.as_deref()));
            }
        }
    }
    out
}

// ---- collection -------------------------------------------------------------------------------

/// The follower's own deadline (R2a-D2): three quarters of `budget` after `start`.
fn follow_deadline(start: Instant, budget: Duration) -> Instant {
    let share = budget.checked_mul(3).map_or(budget, |d| d / 4);
    start
        .checked_add(share)
        .unwrap_or_else(|| start + Duration::from_secs(86_400))
}

/// A [`RealFs`] that refuses every call once `by` has passed, and remembers that it did.
struct DeadlineFs {
    by: Instant,
    expired: AtomicBool,
}

impl DeadlineFs {
    fn past(&self) -> bool {
        if Instant::now() >= self.by {
            self.expired.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    }
}

impl ImportFs for DeadlineFs {
    fn realpath(&self, path: &Path) -> Option<PathBuf> {
        if self.past() {
            return None;
        }
        RealFs.realpath(path)
    }

    fn is_file(&self, real: &Path) -> bool {
        !self.past() && RealFs.is_file(real)
    }

    fn is_dir(&self, real: &Path) -> bool {
        !self.past() && RealFs.is_dir(real)
    }

    fn is_program(&self, real: &Path) -> bool {
        !self.past() && RealFs.is_program(real)
    }

    fn read(&self, real: &Path, max: u64) -> FsRead {
        if self.past() {
            return FsRead::Unreadable;
        }
        RealFs.read(real, max)
    }

    fn entry_named(&self, path: &Path) -> bool {
        self.past() || RealFs.entry_named(path)
    }
}

/// Environment names that change where `cd` goes, or how the shell reckons `..`.
const CD_NAMES: [&str; 5] = ["CDPATH", "OLDPWD", "PATH", "POSIXLY_CORRECT", "PWD"];

/// How the script starts, for its `cd`s: `./x.sh …` or `bash [-eux] x.sh …`, with no name in the
/// child's environment that changes them. Any other command line (`env`, `make`, `bash -O …`) is
/// [`Entry::Unknown`], and the follower lists every `cd`.
fn entry_of(req: &Request, program: &[u8], argv: &[&[u8]], got: &[Got]) -> Entry {
    if req.env_names.iter().any(|n| CD_NAMES.contains(&n.as_str())) {
        return Entry::Unknown;
    }
    let entry = |bash: bool| if bash { Entry::Bash } else { Entry::Shell };
    let Some(first) = got.first() else {
        return Entry::Unknown;
    };
    if first.file.kind == Kind::Text {
        let shell = first.bytes.as_deref().and_then(script_shell);
        return shell.map_or(Entry::Unknown, entry);
    }
    let name = basename(program);
    // The word as typed too: a multi-call binary goes by it.
    if !plain_shell(name) || argv.first().is_none_or(|w| basename(w) != name) {
        return Entry::Unknown;
    }
    let script = argv.iter().skip(1).find(|w| !plain_shell_option(w));
    let bound = |w: &[u8]| {
        let mut full = os_to_bytes(req.cwd.as_os_str());
        full.push(b'/');
        full.extend_from_slice(w);
        got.iter()
            .skip(1)
            .any(|g| g.parse && (g.file.path == w || g.file.path == full))
    };
    match script {
        Some(w) if !w.starts_with(b"-") && bound(w) => entry(name == b"bash"),
        _ => Entry::Unknown,
    }
}

/// What the follower's thread hands back: the result, the remote entries, and the real paths
/// of `probe` that another bound file loads.
type Followed = (FollowResult, Vec<RemoteEntry>, Vec<Vec<u8>>);

/// Runs `follow` and the remote scan of `scan` and of every import on their own thread, under
/// `by` (R2a-D2). An overrun, or any file system call refused for time, is `Err(())`.
#[expect(
    clippy::too_many_arguments,
    reason = "the follower's inputs, moved whole into its thread"
)]
fn follow_within(
    by: Instant,
    cwd: PathBuf,
    script_dir: PathBuf,
    roots: Vec<Root>,
    runner: Vec<Candidate>,
    began: Began,
    scan: Vec<(Vec<u8>, Vec<u8>)>,
    probe: Vec<Vec<u8>>,
    fs: Arc<dyn ImportFsTimed>,
) -> Result<Followed, ()> {
    let (tx, rx) = mpsc::sync_channel::<Followed>(1);
    let job_fs = Arc::clone(&fs);
    let job = move || {
        let fs = job_fs.as_import_fs();
        let fr = follow_with(&cwd, &script_dir, &roots, &runner, fs, began.clone());
        let mut remote = Vec::new();
        let imports = fr.imports.iter().map(|i| (&i.path, &i.bytes));
        for (k, (path, bytes)) in scan.iter().map(|(p, b)| (p, b)).chain(imports).enumerate() {
            remote.extend(scan_remote(k, bytes).into_iter().map(|r| RemoteEntry {
                file: path.clone(),
                line: r.line,
                kind: r.kind,
                target: r.target,
            }));
        }
        // A2-F1: a root is never reported as an import (the follower has seen it), so whether
        // another bound file loads a `probe` root is asked by following again without the probe
        // roots. A probe file reached as an import, or listed `count`, `depth` or `size` (so it
        // might have been), is reported.
        let mut loaded = Vec::new();
        if !probe.is_empty() {
            let others: Vec<Root> = roots
                .iter()
                .filter(|r| !probe.contains(&r.real))
                .cloned()
                .collect();
            let fs = job_fs.as_import_fs();
            let elsewhere = Began {
                entry: Entry::Unknown,
                ..began
            };
            let again = follow_with(&cwd, &script_dir, &others, &runner, fs, elsewhere);
            for i in &again.imports {
                if probe.contains(&i.real) && !loaded.contains(&i.real) {
                    loaded.push(i.real.clone());
                }
            }
            for u in &again.unresolved {
                if matches!(u.why, Why::Count | Why::Depth | Why::Size)
                    && let Some(real) = fs.realpath(path_of_bytes(&u.path))
                {
                    let real = os_to_bytes(real.as_os_str());
                    if probe.contains(&real) && !loaded.contains(&real) {
                        loaded.push(real);
                    }
                }
            }
        }
        let _ = tx.send((fr, remote, loaded));
    };
    std::thread::Builder::new()
        .name("pp-context-follow".to_owned())
        .spawn(job)
        .map_err(|_| ())?;
    let got = rx
        .recv_timeout(by.saturating_duration_since(Instant::now()))
        .map_err(|_| ())?;
    if fs.expired() {
        return Err(());
    }
    Ok(got)
}

fn path_of_bytes(b: &[u8]) -> &Path {
    use std::os::unix::ffi::OsStrExt;
    Path::new(OsStr::from_bytes(b))
}

/// An [`ImportFs`] that can say whether it refused a call for time.
trait ImportFsTimed: Send + Sync {
    fn as_import_fs(&self) -> &dyn ImportFs;
    fn expired(&self) -> bool;
}

impl ImportFsTimed for DeadlineFs {
    fn as_import_fs(&self) -> &dyn ImportFs {
        self
    }

    fn expired(&self) -> bool {
        self.expired.load(Ordering::SeqCst)
    }
}

/// A program or argument file as read.
struct Got {
    file: ScriptFileV2,
    /// The bytes that were hashed, when kept (R2a-D3).
    bytes: Option<Vec<u8>>,
    /// Its first [`SNIFF_BYTES`], when it could be read.
    head: Option<Vec<u8>>,
    /// Whether it has a language to be parsed in (shebang, name, or as an interpreter's operand).
    parse: bool,
    /// The languages the interpreters that load it read it in (SR-D44: every one).
    hints: Vec<Language>,
    exec_header: bool,
}

/// Up to the first [`SNIFF_BYTES`] of the regular file `stat` saw at `real`, or `None`.
fn sniff(real: &Path, stat: &fs::Metadata) -> Option<Vec<u8>> {
    let file = open_as_seen(real, stat)?;
    let mut head = Vec::new();
    file.take(SNIFF_BYTES as u64).read_to_end(&mut head).ok()?;
    Some(head)
}

/// One streamed read: the SHA-256, the first [`SNIFF_BYTES`], and the whole bytes when asked
/// to keep them.
struct ReadOnce {
    sha: [u8; 32],
    head: Vec<u8>,
    kept: Option<Vec<u8>>,
}

impl Run {
    /// Streams the regular file at `real` once (as [`Run::hash`]), keeping its first bytes and,
    /// with `keep`, all of them: what is kept is exactly what was hashed.
    fn read_once(
        &self,
        real: &Path,
        stat: &fs::Metadata,
        keep: bool,
    ) -> Result<ReadOnce, ReadError> {
        let mut file = open_as_seen(real, stat).ok_or(ReadError::Unreadable)?;
        let expected = stat.len();
        let mut sha = Sha256::new();
        let mut head = Vec::new();
        let mut kept = keep.then(Vec::new);
        let mut read = 0u64;
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            self.check_deadline().map_err(ReadError::TimedOut)?;
            match file.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    read += n as u64;
                    if read > expected {
                        return Err(ReadError::Unreadable);
                    }
                    let bytes = &chunk[..n];
                    sha.update(bytes);
                    if head.len() < SNIFF_BYTES {
                        let take = (SNIFF_BYTES - head.len()).min(n);
                        head.extend_from_slice(&bytes[..take]);
                    }
                    if let Some(k) = kept.as_mut() {
                        k.extend_from_slice(bytes);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(ReadError::Unreadable),
            }
        }
        if read != expected {
            return Err(ReadError::Unreadable);
        }
        Ok(ReadOnce {
            sha: sha.finalize().into(),
            head,
            kept,
        })
    }

    /// `fs_by` makes the follower's file system for its deadline (the real one in
    /// [`ScriptProviderV2::snapshot`]; a test may give another).
    fn snapshot_v2(
        &self,
        req: &Request,
        follow_by: Instant,
        fs_by: &dyn Fn(Instant) -> Arc<dyn ImportFsTimed>,
    ) -> Result<ScriptSnapshotV2, V2Error> {
        self.check_deadline().map_err(V2Error::Reason)?;
        let argv_b: Vec<Vec<u8>> = req.argv.iter().map(|a| os_to_bytes(a)).collect();
        let argv: Vec<&[u8]> = argv_b.iter().map(Vec::as_slice).collect();
        let program_b = os_to_bytes(req.program.as_os_str());

        // The v1 candidate set, then only the existing regular files.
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
            self.check_deadline().map_err(V2Error::Reason)?;
            if let Ok(m) = fs::metadata(&path)
                && m.is_file()
            {
                paths.push((path, Some(m)));
                if paths.len() - 1 > MAX_ARGUMENT_FILES {
                    return Err(V2Error::TooMany(V2List::Arguments));
                }
            }
        }

        // Every interpreter's entry points (SR-D44), as paths as used.
        let entries_in_argv = entry_points(&program_b, &argv);
        let operands: Vec<(Vec<u8>, Family, Option<Language>)> = entries_in_argv
            .files
            .iter()
            .map(|&(i, fam, lang)| {
                (
                    os_to_bytes(as_path(&req.cwd, &req.argv[i]).as_os_str()),
                    fam,
                    lang,
                )
            })
            .collect();

        // Read each once, in set order (R2a-D3).
        let mut got: Vec<Got> = Vec::with_capacity(paths.len());
        let mut kept_total = 0u64;
        for (k, (path, meta)) in paths.into_iter().enumerate() {
            self.check_deadline().map_err(V2Error::Reason)?;
            let path_b = os_to_bytes(path.as_os_str());
            let real = fs::canonicalize(&path).ok();
            let size = meta.as_ref().map_or(0, fs::Metadata::len);
            let mut hints: Vec<Language> = Vec::new();
            for (p, _, lang) in &operands {
                if k > 0
                    && *p == path_b
                    && let Some(l) = lang
                    && !hints.contains(l)
                {
                    hints.push(*l);
                }
            }
            let (binding, head, bytes) = match (&meta, &real) {
                (Some(m), Some(r)) if m.is_file() => {
                    if over_limit(size) {
                        (Binding::OverLimit, sniff(r, m), None)
                    } else {
                        let keep = size <= KEEP_FILE_MAX && kept_total + size <= KEEP_TOTAL_MAX;
                        match self.read_once(r, m, keep) {
                            Ok(once) => (Binding::Content(once.sha), Some(once.head), once.kept),
                            Err(ReadError::TimedOut(reason)) => {
                                return Err(V2Error::Reason(reason));
                            }
                            Err(ReadError::Unreadable) => (Binding::Unreadable, None, None),
                        }
                    }
                }
                _ => (Binding::Unreadable, None, None),
            };
            let real_b = real
                .as_ref()
                .map(|r| os_to_bytes(r.as_os_str()))
                .unwrap_or_default();
            let kind = head.as_deref().map_or(Kind::Binary, Kind::of);
            let exec_header = head.as_deref().is_some_and(has_executable_header);
            let parse = !exec_header
                && head.is_some()
                && (head.as_deref().and_then(shebang_language).is_some()
                    || name_language(&path_b).is_some()
                    || name_language(&real_b).is_some()
                    || !hints.is_empty());
            // Kept only if it will be parsed or may be sent as content.
            let bytes = bytes.filter(|_| parse || (kind == Kind::Text && !exec_header));
            if let Some(b) = &bytes {
                kept_total += b.len() as u64;
            }
            let program_unbound = k == 0 && !matches!(binding, Binding::Content(_));
            got.push(Got {
                file: ScriptFileV2 {
                    path: path_b,
                    real: real_b,
                    role: if k == 0 {
                        Role::Program
                    } else {
                        Role::Argument
                    },
                    size,
                    executable: meta.as_ref().is_some_and(|m| mode(m) & 0o100 != 0),
                    kind,
                    binding,
                },
                bytes,
                head,
                parse,
                hints,
                exec_header,
            });
            if program_unbound {
                // As v1: nothing else is worth reading; the outcome refuses with the reason.
                break;
            }
        }
        let program_bound = matches!(got[0].file.binding, Binding::Content(_));

        // Roots, the files listed `size` because they were not kept, the script's directory.
        let mut extra: Vec<Unresolved> = Vec::new();
        let mut roots: Vec<Root> = Vec::new();
        for g in &got {
            if !g.parse {
                continue;
            }
            match &g.bytes {
                Some(b) => {
                    // One root per language it is run in (the follower unions them).
                    let hints: Vec<Option<Language>> = if g.hints.is_empty() {
                        vec![None]
                    } else {
                        g.hints.iter().copied().map(Some).collect()
                    };
                    for hint in hints {
                        roots.push(Root {
                            path: g.file.path.clone(),
                            real: g.file.real.clone(),
                            bytes: b.clone(),
                            hint,
                        });
                    }
                }
                None if g.file.binding != Binding::Unreadable && !g.exec_header => {
                    extra.push(Unresolved {
                        path: g.file.path.clone(),
                        why: Why::Size,
                    });
                }
                None => {}
            }
        }
        // An entry point that is not a bound regular file (a directory, a missing path, a
        // module name, an attached option value) is listed, never silent (SR-D44).
        for (p, fam, _) in &operands {
            let bound = got.iter().any(|g| g.file.path == *p);
            if !bound {
                let why = if *fam == Family::Node {
                    Why::Dynamic
                } else {
                    Why::Unreadable
                };
                extra.push(Unresolved {
                    path: cut_path(p),
                    why,
                });
            }
        }
        for d in &entries_in_argv.dynamic {
            extra.push(Unresolved {
                path: cut_path(d),
                why: Why::Dynamic,
            });
        }

        let program = &got[0].file;
        let program_real = PathBuf::from(os_from_bytes(program.real.clone()));
        let forbidden = interpreter_dirs(
            &req.cwd,
            program,
            got[0].head.as_deref(),
            &argv,
            interpreter_at(&program_b, &argv, 0).is_some(),
        );
        let real_dir = |g: &Got| {
            (!g.file.real.is_empty())
                .then(|| PathBuf::from(os_from_bytes(g.file.real.clone())))
                .and_then(|r| r.parent().map(Path::to_path_buf))
        };
        // The script's directory: the first bound operand's, else a text program's.
        let candidate: Option<(Vec<u8>, PathBuf)> = operands
            .iter()
            .find_map(|(p, _, _)| {
                got.iter()
                    .skip(1)
                    .find(|g| g.file.path == *p)
                    .and_then(|g| real_dir(g).map(|d| (p.clone(), d)))
            })
            .or_else(|| {
                (program.kind == Kind::Text)
                    .then(|| {
                        program_real
                            .parent()
                            .map(|d| (program.path.clone(), d.to_path_buf()))
                    })
                    .flatten()
            });
        let script_dir = script_dir_for(
            &req.cwd,
            candidate.as_ref().map(|(_, d)| d.as_path()),
            &forbidden,
        );
        // A refused directory is not silently replaced by `cwd` (SR-D44): the script is listed
        // `outside`, so the set is never shown as complete. So is any other Python operand whose
        // own directory (its `sys.path[0]`) is not the one used.
        if let Some((p, d)) = &candidate
            && *d != script_dir
        {
            extra.push(Unresolved {
                path: cut_path(p),
                why: Why::Outside,
            });
        }
        for (p, fam, _) in &operands {
            if *fam == Family::Python
                && let Some(g) = got.iter().skip(1).find(|g| g.file.path == *p)
                && real_dir(g).is_some_and(|d| d != script_dir)
            {
                extra.push(Unresolved {
                    path: cut_path(p),
                    why: Why::Outside,
                });
            }
        }

        let (follow_result, remote, loaded_binary) = if program_bound {
            // Every kept file is scanned (MINOR-3), once.
            let scan: Vec<(Vec<u8>, Vec<u8>)> = got
                .iter()
                .filter_map(|g| g.bytes.as_ref().map(|b| (g.file.path.clone(), b.clone())))
                .collect();
            let began = Began::at(
                entry_of(req, &program_b, &argv, &got),
                &join(&os_to_bytes(req.cwd.as_os_str()), &program.path),
                std::env::var_os("HOME")
                    .as_deref()
                    .map(os_to_bytes)
                    .as_deref(),
            );
            let mut runner = runner_candidates(&program_b, &argv);
            // A binary from beside the agent's files (`./tools/nice helper`) finds the programs
            // next to it first.
            if program.kind == Kind::Binary && began.program_dir.is_some() {
                let split = |c: &u8| c.is_ascii_whitespace() || b";&|()<>'\"".contains(c);
                runner.extend(
                    argv.iter()
                        .skip(1)
                        .flat_map(|a| a.split(split))
                        .filter(|w| !w.is_empty() && !w.contains(&b'/'))
                        .map(beside_program),
                );
            }
            // Binary files that are roots: is any loaded by another bound file (A2-F1)?
            let probe: Vec<Vec<u8>> = got
                .iter()
                .filter(|g| g.file.kind == Kind::Binary && !g.file.real.is_empty())
                .filter(|g| roots.iter().any(|r| r.real == g.file.real))
                .map(|g| g.file.real.clone())
                .collect();
            let by = follow_by.min(self.deadline.at);
            follow_within(
                by,
                req.cwd.clone(),
                script_dir,
                roots,
                runner,
                began,
                scan,
                probe,
                fs_by(by),
            )
            .map_err(|()| V2Error::Reason(self.deadline.timed_out))?
        } else {
            (FollowResult::default(), Vec::new(), Vec::new())
        };
        self.check_deadline().map_err(V2Error::Reason)?;

        // A binary file named in argv and also loaded as an import would keep only its argument
        // role (set order), hiding it from the binary-import rule (SR-D33): refused (SR-D44),
        // whether the import has its path, or (a root, whatever its name, A2-F1) another bound
        // file loads it.
        if !loaded_binary.is_empty()
            || follow_result.imports.iter().any(|i| {
                got.iter().any(|g| {
                    g.file.kind == Kind::Binary
                        && (g.file.path == i.path
                            || (!g.file.real.is_empty() && g.file.real == i.real))
                })
            })
        {
            return Err(V2Error::Invalid(
                "binary file is both an argument and an import",
            ));
        }

        // The set with content candidates, in bound order.
        let mut entries: Vec<ReviewFile> = got
            .into_iter()
            .map(|g| ReviewFile {
                file: g.file,
                content: g.bytes,
            })
            .collect();
        let imports: Vec<ReviewFile> = follow_result
            .imports
            .into_iter()
            .map(|i| ReviewFile {
                file: ScriptFileV2 {
                    path: i.path,
                    real: i.real,
                    role: Role::Import,
                    size: i.bytes.len() as u64,
                    executable: i.executable,
                    kind: Kind::of(&i.bytes),
                    binding: Binding::Content(sha256(&i.bytes)),
                },
                content: Some(i.bytes),
            })
            .collect();
        let rest = entries.split_off(1);
        let program = entries.remove(0);
        let mut files: Vec<ReviewFile> =
            script_v2_set(program, rest, imports, |f| f.file.path.clone())
                .into_iter()
                .map(|(role, mut f)| {
                    f.file.role = role;
                    f
                })
                .collect();
        // Content: text files bound by content, greedily in set order within 1 MiB in total.
        let mut total = 0usize;
        for f in &mut files {
            let fits = matches!(f.file.binding, Binding::Content(_))
                && f.file.kind == Kind::Text
                && f.content
                    .as_ref()
                    .is_some_and(|c| total + c.len() <= REVIEW_CONTENT_MAX);
            if fits {
                total += f.content.as_ref().map_or(0, Vec::len);
            } else {
                f.content = None;
            }
        }
        let mut unresolved = follow_result.unresolved;
        unresolved.extend(extra);
        let (inline, unresolved, remote) =
            canonical_lists(inline_indices(&program_b, &argv), unresolved, remote);
        let material = ReviewMaterial {
            files,
            inline,
            unresolved,
            remote,
        };
        let (facts, digest_input) = material.script().outcome(argv.len())?;
        self.check_deadline().map_err(V2Error::Reason)?;
        Ok(ScriptSnapshotV2 {
            material,
            facts,
            digest_input,
        })
    }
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

    // ---- version 2 (card R2a) ----

    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;

    /// A file system that sleeps on every call and refuses nothing: the follower's own deadline
    /// must still end the wait.
    struct SlowFs;

    impl ImportFs for SlowFs {
        fn realpath(&self, path: &Path) -> Option<PathBuf> {
            std::thread::sleep(Duration::from_millis(400));
            RealFs.realpath(path)
        }
        fn is_file(&self, real: &Path) -> bool {
            RealFs.is_file(real)
        }
        fn read(&self, real: &Path, max: u64) -> FsRead {
            RealFs.read(real, max)
        }
        fn entry_named(&self, path: &Path) -> bool {
            RealFs.entry_named(path)
        }
    }

    impl ImportFsTimed for SlowFs {
        fn as_import_fs(&self) -> &dyn ImportFs {
            self
        }
        fn expired(&self) -> bool {
            false
        }
    }

    fn shell_root(d: &Path, text: &str) -> Root {
        let p = d.join("run.sh");
        fs::write(&p, text).unwrap();
        let b = os_to_bytes(p.as_os_str());
        Root {
            path: b.clone(),
            real: b,
            bytes: text.as_bytes().to_vec(),
            hint: Some(Language::Shell),
        }
    }

    /// R2a-D2: `follow` has its own deadline, enforced by waiting on its thread.
    #[test]
    fn follow_within_gives_up_at_its_own_deadline() {
        let t = tempfile::tempdir().unwrap();
        let d = fs::canonicalize(t.path()).unwrap();
        fs::write(d.join("a.sh"), "echo a\n").unwrap();
        let root = shell_root(&d, ". ./a.sh\n");
        let started = Instant::now();
        let got = follow_within(
            started + Duration::from_millis(50),
            d.clone(),
            d.clone(),
            vec![root],
            vec![],
            Entry::Unknown.into(),
            vec![],
            vec![],
            Arc::new(SlowFs),
        );
        assert!(got.is_err());
        assert!(started.elapsed() < Duration::from_millis(350));
    }

    /// R2a-D2: a call refused for time makes the whole result a timeout, never a partly
    /// followed set.
    #[test]
    fn a_call_refused_for_time_is_a_timeout_not_a_partial_set() {
        let t = tempfile::tempdir().unwrap();
        let d = fs::canonicalize(t.path()).unwrap();
        fs::write(d.join("a.sh"), "echo a\n").unwrap();
        let root = shell_root(&d, ". ./a.sh\n");
        // In time: followed.
        let fs_ok = Arc::new(DeadlineFs {
            by: Instant::now() + Duration::from_secs(10),
            expired: AtomicBool::new(false),
        });
        let by = fs_ok.by;
        let (fr, _, _) = follow_within(
            by,
            d.clone(),
            d.clone(),
            vec![root.clone()],
            vec![],
            Entry::Unknown.into(),
            vec![],
            vec![],
            fs_ok,
        )
        .unwrap();
        assert_eq!(fr.imports.len(), 1);
        // Its deadline already passed: every call is refused, and that is an error, although the
        // thread answers at once with an (empty) result.
        let past = Instant::now();
        let fs_late = Arc::new(DeadlineFs {
            by: past,
            expired: AtomicBool::new(false),
        });
        let got = follow_within(
            past + Duration::from_secs(10),
            d.clone(),
            d.clone(),
            vec![root],
            vec![],
            Entry::Unknown.into(),
            vec![],
            vec![],
            fs_late,
        );
        assert!(got.is_err());
    }

    /// A file system whose files change on every read, counting the reads of each path.
    struct ShiftingFs {
        reads: Mutex<HashMap<PathBuf, usize>>,
        calls: AtomicUsize,
    }

    impl ImportFs for ShiftingFs {
        fn realpath(&self, path: &Path) -> Option<PathBuf> {
            RealFs.realpath(path)
        }
        fn entry_named(&self, path: &Path) -> bool {
            RealFs.entry_named(path)
        }
        fn is_file(&self, real: &Path) -> bool {
            RealFs.is_file(real)
        }
        fn read(&self, real: &Path, max: u64) -> FsRead {
            match RealFs.read(real, max) {
                FsRead::File {
                    mut bytes,
                    executable,
                } => {
                    let n = self.calls.fetch_add(1, Ordering::SeqCst);
                    *self
                        .reads
                        .lock()
                        .unwrap()
                        .entry(real.to_path_buf())
                        .or_default() += 1;
                    // Another version of the file each time it is read.
                    bytes.extend_from_slice(format!("# read {n}\n").as_bytes());
                    FsRead::File { bytes, executable }
                }
                other => other,
            }
        }
    }

    impl ImportFsTimed for ShiftingFs {
        fn as_import_fs(&self) -> &dyn ImportFs {
            self
        }
        fn expired(&self) -> bool {
            false
        }
    }

    /// The content sent for an import is the read that was hashed: with a file system whose
    /// files differ on every read, each import is read exactly once and its content hashes to
    /// its record.
    #[test]
    fn an_imports_content_is_the_one_read_that_was_hashed() {
        let t = tempfile::tempdir().unwrap();
        let d = fs::canonicalize(t.path()).unwrap();
        let bash = d.join("bash");
        fs::write(&bash, b"\x7fELF stand-in\n").unwrap();
        fs::write(d.join("run.sh"), ". ./a.sh\n. ./b.sh\n").unwrap();
        fs::write(d.join("a.sh"), ". ./b.sh\n").unwrap();
        fs::write(d.join("b.sh"), "echo b\n").unwrap();
        let req = Request::new(&d, &bash, vec!["bash".into(), "run.sh".into()]);
        let shifting = Arc::new(ShiftingFs {
            reads: Mutex::new(HashMap::new()),
            calls: AtomicUsize::new(0),
        });
        let fs_for_run = Arc::clone(&shifting);
        let snap = run()
            .snapshot_v2(&req, Instant::now() + Duration::from_secs(10), &move |_| {
                Arc::clone(&fs_for_run) as Arc<dyn ImportFsTimed>
            })
            .unwrap();
        let imports: Vec<&ReviewFile> = snap
            .material
            .files
            .iter()
            .filter(|f| f.file.role == Role::Import)
            .collect();
        assert_eq!(imports.len(), 2);
        for f in imports {
            let c = f.content.as_ref().unwrap();
            assert_eq!(f.file.binding, Binding::Content(sha256(c)));
            assert_eq!(f.file.size, c.len() as u64);
            assert!(c.windows(6).any(|w| w == b"# read"));
        }
        assert!(shifting.reads.lock().unwrap().values().all(|&n| n == 1));
        assert_eq!(shifting.calls.load(Ordering::SeqCst), 2);
    }

    /// The program and argument reads: what is kept is the hashed stream, and the head is its
    /// first 8 KiB.
    #[test]
    fn read_once_keeps_exactly_the_hashed_bytes() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&a, &body).unwrap();
        let stat = fs::metadata(&a).unwrap();
        let once = run().read_once(&a, &stat, true).ok().unwrap();
        assert_eq!(once.kept.as_deref(), Some(&body[..]));
        assert_eq!(once.sha, sha256(&body));
        assert_eq!(once.head, body[..SNIFF_BYTES].to_vec());
        let once = run().read_once(&a, &stat, false).ok().unwrap();
        assert_eq!(once.kept, None);
        assert_eq!(once.sha, sha256(&body));
    }

    /// MINOR-6: a follower overrun is the provider's timeout, through `snapshot_v2` itself.
    #[test]
    fn a_follower_overrun_times_out_the_whole_snapshot() {
        let t = tempfile::tempdir().unwrap();
        let d = fs::canonicalize(t.path()).unwrap();
        let tools = d.join("t");
        fs::create_dir(&tools).unwrap();
        let bash = tools.join("bash");
        fs::write(&bash, b"\x7fELF stand-in\n").unwrap();
        fs::write(d.join("run.sh"), ". ./a.sh\n").unwrap();
        fs::write(d.join("a.sh"), "echo a\n").unwrap();
        let req = Request::new(&d, &bash, vec!["bash".into(), "run.sh".into()]);
        let got = run().snapshot_v2(&req, Instant::now() + Duration::from_millis(50), &|_| {
            Arc::new(SlowFs) as Arc<dyn ImportFsTimed>
        });
        assert_eq!(
            got.unwrap_err(),
            V2Error::Reason(Reason::timed_out(Duration::from_secs(10)))
        );
    }

    /// MINOR-6: the follower gets three quarters of the budget.
    #[test]
    fn the_follower_deadline_is_three_quarters_of_the_budget() {
        let start = Instant::now();
        assert_eq!(
            follow_deadline(start, Duration::from_millis(2000)),
            start + Duration::from_millis(1500)
        );
        assert_eq!(follow_deadline(start, Duration::ZERO), start);
        // No overflow on a huge budget.
        let _ = follow_deadline(start, Duration::MAX);
    }

    /// MINOR-6 / MINOR-1: a bare interpreter word is searched in the `PATH` given.
    #[test]
    fn command_dirs_searches_the_given_path() {
        let t = tempfile::tempdir().unwrap();
        let d = fs::canonicalize(t.path()).unwrap();
        let a = d.join("a");
        let b = d.join("b");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        fs::write(b.join("python3"), "x").unwrap();
        let path = std::env::join_paths([&a, &b]).unwrap();
        assert_eq!(
            command_dirs(&d, b"python3", Some(&path)),
            vec![b.clone(), b.clone()]
        );
        assert!(command_dirs(&d, b"nothing-here", Some(&path)).is_empty());
        assert_eq!(
            path_assignment([&b"A=1"[..], b"PATH=/x", b"PATH=/y"].into_iter()),
            Some("/y".into())
        );
    }
}

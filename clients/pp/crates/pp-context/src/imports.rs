// SPDX-License-Identifier: BUSL-1.1
//! Following local imports (script-review design §3.2; plan SR-D33: nothing is silent).
//!
//! Two halves:
//!
//! - [`import_candidates`] is a pure function over a file's bytes: by language, the files it
//!   loads as [`Candidate::Local`], and the loads it cannot name as [`Candidate::Unresolved`].
//!   - sh: `source f` / `. f` (a slash-less operand is also listed `dynamic`: the shell searches
//!     `PATH` first), a relative command word (`./build.sh`), the script operand of a known
//!     interpreter (`bash x.sh`), the code of `eval` and `sh -c` read again as shell, and any
//!     other literal word, followed if it names a regular file under the roots
//!     ([`Mode::Opportunistic`]). A path with `$`, `` ` ``, a glob, braces or `~`, and a
//!     dynamic command word, are `dynamic`; after `pushd`, `popd` or a `cd` that [`shell_dirs`]
//!     does not resolve, every relative path is also `dynamic`.
//!   - Python: `import m` and `from m import x` at the start of a statement (after a newline,
//!     `;` or `:`), across `\` continuations and parenthesised lists; `importlib` and friends
//!     are `dynamic`, as is a non-ASCII module name.
//!   - JavaScript and TypeScript: `require` (also as a member, `module.require`), static and
//!     dynamic `import`, `export … from`, with comments skipped before the specifier. A relative
//!     specifier is followed; a bare one is an installed package; a computed or escaped one is
//!     `dynamic`.
//!   - Task runner files: `include` lines and recipes (`Makefile`, `;` recipes, `$(shell …)` as
//!     `dynamic`), `import` and recipes (justfile), included Taskfiles and every command line
//!     (Taskfile, block scalars included), and every `scripts` value (`package.json`).
//!
//!   It is heuristic and errs towards reading more: comments are read in Python and JavaScript,
//!   and a shell line whose quote does not close on it is read a second time from after that
//!   quote. Each file yields at most [`MAX_CANDIDATES`] candidates (then one `count` entry), and
//!   a module name is never expanded past [`MAX_MODULE_NAME`] bytes or [`MAX_MODULE_PARTS`]
//!   components, so a hostile line costs linear time and bounded memory.
//! - [`follow`] walks the candidates breadth first from the roots through an [`ImportFs`] and
//!   applies the bounds: the file must resolve (after `realpath`) under `cwd` or the script's own
//!   directory, at depth at most [`MAX_DEPTH`], within [`MAX_IMPORTS`] files and [`MAX_TEXT`]
//!   bytes in total. Anything outside them is listed in [`FollowResult::unresolved`] with its
//!   [`Why`]. A Python module or JS package with no local file is listed `outside` once per
//!   top-level name, except Node builtins and the Python standard library.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::fsx::{mode, open_as_seen};
use crate::lang::{
    Language, basename, has_executable_header, is_binary, language_of_interpreter, name_language,
    shebang_language,
};
use crate::shell_dirs::{self, Step, Target};

/// The deepest import followed: a root is depth 0, what it imports depth 1.
pub const MAX_DEPTH: u8 = 3;

/// The most imports followed (roots not counted).
pub const MAX_IMPORTS: usize = 32;

/// The bytes of all followed imports together (roots not counted).
pub const MAX_TEXT: u64 = 1024 * 1024;

/// The longest text kept for a [`Why::Dynamic`] entry, in bytes.
pub const MAX_DYNAMIC_TEXT: usize = 256;

/// The longest path kept in an unresolved entry, in bytes.
pub const MAX_PATH: usize = 4096;

/// The most candidates one file yields; past it, one [`Why::Count`] entry.
pub const MAX_CANDIDATES: usize = 1024;

/// The longest Python module name expanded, in bytes; a longer one is `dynamic`.
pub const MAX_MODULE_NAME: usize = 255;

/// The most components (and leading dots) of a Python module name expanded.
pub const MAX_MODULE_PARTS: usize = 16;

/// The most opportunistic word candidates one file yields; past it one `count` entry (they are
/// extras beyond the forms that are always read).
const MAX_OPPORTUNISTIC: usize = 1024;

/// How deep `eval` and `sh -c` code is read again as shell.
const MAX_NEST: u8 = 4;

/// The most opportunistic words followed in one run (SR-D38); past it each code-looking word
/// is listed `count`.
const MAX_OPPORTUNISTIC_FOLLOWED: usize = 8;

/// How often a shell line is read again after an unclosed quote.
const MAX_RELEX: u8 = 8;

/// The longest Python import statement read (a longer one is listed `dynamic`).
const MAX_STATEMENT: usize = 16 * 1024;

/// Why an import was not followed. The words are the fixed vocabulary of the script provider v2
/// `unresolved` list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Why {
    /// The path is computed (`$`, `` ` ``, a glob, `~`, `importlib`, a non-literal specifier).
    Dynamic,
    /// It resolves outside `cwd` and the script's directory, or is an installed package.
    Outside,
    /// It is deeper than [`MAX_DEPTH`].
    Depth,
    /// [`MAX_IMPORTS`] files were already followed, or a file had more than [`MAX_CANDIDATES`].
    Count,
    /// It does not fit in what is left of [`MAX_TEXT`].
    Size,
    /// It names no regular file that could be read.
    Unreadable,
}

impl Why {
    pub fn as_str(self) -> &'static str {
        match self {
            Why::Dynamic => "dynamic",
            Why::Outside => "outside",
            Why::Depth => "depth",
            Why::Count => "count",
            Why::Size => "size",
            Why::Unreadable => "unreadable",
        }
    }
}

/// Ordered by the bytes of the word, as the bound list is sorted.
impl Ord for Why {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for Why {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The directory a relative candidate is resolved against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    /// The request's `cwd`.
    Cwd,
    /// The script's own directory (Python's `sys.path[0]`).
    ScriptDir,
    /// The directory of the importing file, as its path was used.
    File,
}

/// One way to resolve a candidate: `rel` joined to `base` (an absolute `rel` stands alone).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Try {
    pub base: Base,
    pub rel: Vec<u8>,
}

/// What [`follow`] lists for a [`Candidate::Local`] that is not followed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Missing: [`Why::Unreadable`] at the first try's path. Outside the roots: [`Why::Outside`].
    Listed,
    /// Missing: [`Why::Unreadable`] at `cwd` joined to this name (a runner file).
    ListedAs(Vec<u8>),
    /// Missing: [`Why::Outside`] under this top-level package name (an installed package).
    /// Outside the roots: [`Why::Outside`].
    Package(Vec<u8>),
    /// Missing: nothing. Outside the roots: [`Why::Outside`].
    Silent,
    /// Any literal word that might name a file: followed if it is a regular file under the
    /// roots that looks like code, nothing listed otherwise (plan SR-D38). `code`: an
    /// interpreter word comes earlier in the same command, so it is code whatever it looks like.
    Opportunistic { code: bool },
    /// An entry of a `PATH` the script sets: [`Why::Dynamic`] unless it is a directory of
    /// installed programs ([`Places::installed`]).
    PathEntry,
    /// The same, relative to `$HOME`; also listed when any file of the run sets `HOME`.
    HomeEntry,
    /// `HOME` is set here. Never listed itself.
    HomeSet,
    /// A word that may be a command: followed when the program's own directory, first on the
    /// child's `PATH`, holds a program of that name.
    Beside,
    /// A program found by [`Mode::Beside`]: like [`Mode::Silent`], in a process of its own.
    Runs,
    /// `[[` as a command: [`Why::Dynamic`] unless bash runs the script and pp read it whole.
    Brackets,
}

impl Mode {
    /// Not a file the text names: something to look up in the whole run.
    fn is_mark(&self) -> bool {
        matches!(
            self,
            Mode::PathEntry | Mode::HomeEntry | Mode::HomeSet | Mode::Beside | Mode::Brackets
        )
    }
}

/// One load found in a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Candidate {
    /// A literal path. The first try that names a regular file is the import.
    Local {
        /// What the file says (the path or the module name), for diagnostics.
        text: Vec<u8>,
        tries: Vec<Try>,
        /// What is listed when it names no regular file, or one outside the roots.
        mode: Mode,
        /// The language the loader runs the file as, when known (a sourced file is shell).
        hint: Option<Language>,
    },
    /// A load pp cannot name.
    Unresolved { text: Vec<u8>, why: Why },
}

fn local(text: &[u8], tries: Vec<Try>, mode: Mode, hint: Option<Language>) -> Candidate {
    Candidate::Local {
        text: text.to_vec(),
        tries,
        mode,
        hint,
    }
}

fn dynamic(text: &[u8]) -> Candidate {
    Candidate::Unresolved {
        text: cut(text, MAX_DYNAMIC_TEXT),
        why: Why::Dynamic,
    }
}

fn outside(name: &[u8]) -> Candidate {
    Candidate::Unresolved {
        text: cut(name, MAX_DYNAMIC_TEXT),
        why: Why::Outside,
    }
}

fn cut(b: &[u8], max: usize) -> Vec<u8> {
    b[..b.len().min(max)].to_vec()
}

fn at(base: Base, rel: &[u8]) -> Try {
    Try {
        base,
        rel: rel.to_vec(),
    }
}

/// The candidates of one file, capped.
#[derive(Default)]
struct Out {
    v: Vec<Candidate>,
    main: usize,
    overflow: Option<Vec<u8>>,
    opportunistic: usize,
    words: HashSet<Vec<u8>>,
    word_overflow: Option<Vec<u8>>,
    /// Candidates already kept (two readings of one file find the same ones).
    keys: HashSet<Vec<u8>>,
    /// What the quote-blind reading may list too ([`shell_readings`]).
    firm: Vec<Candidate>,
}

/// A candidate's identity for de-duplication.
fn key_of(c: &Candidate) -> Vec<u8> {
    match c {
        Candidate::Local {
            text, tries, mode, ..
        } => {
            let mut k = format!("L{mode:?}").into_bytes();
            k.push(0);
            k.extend_from_slice(text);
            for t in tries {
                k.push(0);
                k.push(t.base as u8);
                k.extend_from_slice(&t.rel);
            }
            k
        }
        Candidate::Unresolved { text, why } => [why.as_str().as_bytes(), b"\0", text].concat(),
    }
}

impl Out {
    /// Whether no more non-opportunistic candidates are kept (callers stop generating).
    fn full(&self) -> bool {
        self.overflow.is_some()
    }

    /// A candidate that does not rest on where a quoted word ends.
    fn push_firm(&mut self, c: Candidate) {
        if self.firm.len() < MAX_CANDIDATES {
            self.firm.push(c.clone());
        }
        self.push(c);
    }

    fn push(&mut self, c: Candidate) {
        if let Candidate::Local {
            mode: Mode::Opportunistic { .. },
            text,
            ..
        } = &c
        {
            if self.words.contains(text) {
                return;
            }
            if self.opportunistic < MAX_OPPORTUNISTIC {
                self.words.insert(text.clone());
                self.opportunistic += 1;
                self.v.push(c);
            } else if self.word_overflow.is_none() {
                self.word_overflow = Some(cut(text, MAX_DYNAMIC_TEXT));
            }
            return;
        }
        if !self.keys.insert(key_of(&c)) {
            return;
        }
        if self.main < MAX_CANDIDATES {
            self.main += 1;
            self.v.push(c);
        } else if self.overflow.is_none() {
            let text = match c {
                Candidate::Local { text, .. } | Candidate::Unresolved { text, .. } => text,
            };
            self.overflow = Some(cut(&text, MAX_DYNAMIC_TEXT));
        }
    }

    fn finish(mut self) -> Vec<Candidate> {
        if let Some(text) = self.word_overflow {
            self.v.push(Candidate::Unresolved {
                text,
                why: Why::Count,
            });
        }
        if let Some(text) = self.overflow {
            self.v.push(Candidate::Unresolved {
                text,
                why: Why::Count,
            });
        }
        self.v
    }
}

/// The loads in `text`, a file of language `lang`, in the order they appear.
pub fn import_candidates(lang: Language, text: &[u8]) -> Vec<Candidate> {
    let mut found = all_candidates(lang, text);
    for c in &mut found {
        if matches!(
            c,
            Candidate::Local {
                mode: Mode::Brackets,
                ..
            }
        ) {
            *c = dynamic(b"[[");
        }
    }
    found.retain(|c| !matches!(c, Candidate::Local { mode, .. } if mode.is_mark()));
    found
}

/// [`import_candidates`], and what the follower looks up besides ([`Mode::is_mark`]).
fn all_candidates(lang: Language, text: &[u8]) -> Vec<Candidate> {
    let mut out = Out::default();
    match lang {
        Language::Shell => shell_candidates(text, &mut out),
        Language::Python => python_candidates(text, &mut out),
        Language::JavaScript | Language::TypeScript => js_candidates(text, &mut out),
        Language::Make => make_candidates(text, &mut out),
        Language::Just => just_candidates(text, &mut out),
        Language::Taskfile => taskfile_candidates(text, &mut out),
        Language::PackageJson => package_json_candidates(text, &mut out),
        Language::Unknown => {}
    }
    out.finish()
}

// ---- task runners --------------------------------------------------------------------------------

/// A runner's options that make it read another file or directory.
struct RunnerOptions {
    /// Long options taking a value.
    long_value: &'static [&'static [u8]],
    /// Long flags.
    long_flag: &'static [&'static [u8]],
    /// Short letters taking a file or directory.
    short_file: &'static [u8],
    /// Short flags.
    short_flag: &'static [u8],
    /// Short letters of other options that take a value (the rest of the cluster is theirs).
    short_other_value: &'static [u8],
}

const MAKE_OPTIONS: RunnerOptions = RunnerOptions {
    long_value: &[b"--file", b"--makefile", b"--directory"],
    long_flag: &[],
    short_file: b"fC",
    short_flag: b"",
    short_other_value: b"IjloWEO",
};
const NODE_RUNNER_OPTIONS: RunnerOptions = RunnerOptions {
    long_value: &[b"--prefix", b"--dir", b"--cwd", b"--workspace", b"--filter"],
    long_flag: &[b"--workspaces", b"--recursive"],
    short_file: b"CwF",
    short_flag: b"r",
    short_other_value: b"",
};
const JUST_OPTIONS: RunnerOptions = RunnerOptions {
    long_value: &[b"--justfile", b"--working-directory"],
    long_flag: &[],
    short_file: b"fd",
    short_flag: b"",
    short_other_value: b"",
};
const TASK_OPTIONS: RunnerOptions = RunnerOptions {
    long_value: &[b"--taskfile", b"--dir"],
    long_flag: &[b"--global"],
    short_file: b"td",
    short_flag: b"g",
    short_other_value: b"",
};

/// The first option in `args` that makes the runner read another file, as written.
fn file_option(opts: &RunnerOptions, args: &[&[u8]]) -> Option<Vec<u8>> {
    let with_next = |k: usize| {
        let mut t = args[k].to_vec();
        if let Some(v) = args.get(k + 1) {
            t.push(b' ');
            t.extend_from_slice(v);
        }
        t
    };
    for (k, a) in args.iter().enumerate() {
        if *a == b"--" {
            break;
        }
        if a.starts_with(b"--") {
            if opts.long_flag.contains(a) {
                return Some(a.to_vec());
            }
            for name in opts.long_value {
                if a == name {
                    return Some(with_next(k));
                }
                if a.strip_prefix(*name).is_some_and(|r| r.starts_with(b"=")) {
                    return Some(a.to_vec());
                }
            }
        } else if a.len() > 1 && a[0] == b'-' {
            for (p, c) in a[1..].iter().enumerate() {
                if opts.short_file.contains(c) {
                    return Some(if p + 2 == a.len() {
                        with_next(k)
                    } else {
                        a.to_vec()
                    });
                }
                if opts.short_flag.contains(c) {
                    return Some(a.to_vec());
                }
                if opts.short_other_value.contains(c) {
                    break;
                }
            }
        }
    }
    None
}

/// Words that run the rest of their argument list as a command.
const WRAPPERS: [&[u8]; 11] = [
    b"env", b"sudo", b"doas", b"nice", b"time", b"nohup", b"timeout", b"stdbuf", b"ionice",
    b"command", b"exec",
];

/// Short options of [`WRAPPERS`] whose value is the next word.
const WRAPPER_VALUE_OPTIONS: &[u8] = b"ugncskCDhpPrtTU";

/// Whether `w` is a duration or number (`5`, `1.5`, `10s`, `2m`, `-5`), as `timeout` and
/// `nice` take.
fn is_number_word(w: &[u8]) -> bool {
    let body = match w.last() {
        Some(b's' | b'm' | b'h' | b'd') => &w[..w.len() - 1],
        _ => w,
    };
    let body = body.strip_prefix(b"-").unwrap_or(body);
    !body.is_empty() && body.iter().all(|c| c.is_ascii_digit() || *c == b'.')
}

/// Whether `w` is a `NAME=value` assignment.
pub(crate) fn is_assignment_bytes(w: &[u8]) -> bool {
    match w.iter().position(|&c| c == b'=') {
        Some(i) if i > 0 => w[..i]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_'),
        _ => false,
    }
}

/// The index in `argv` of the command a chain of wrappers starting at `argv[0]` runs, or
/// `None` when `argv[0]` is no wrapper or the chain runs nothing.
fn after_wrappers(argv: &[&[u8]]) -> Option<usize> {
    let mut i = 0;
    let mut wrapped = false;
    while let Some(w) = argv.get(i) {
        if !WRAPPERS.contains(&basename(w)) {
            return wrapped.then_some(i);
        }
        wrapped = true;
        i += 1;
        while let Some(a) = argv.get(i) {
            if *a == b"--" {
                i += 1;
                break;
            }
            if a.len() > 1 && a[0] == b'-' && !is_number_word(a) {
                let takes_value =
                    !a.starts_with(b"--") && a.len() == 2 && WRAPPER_VALUE_OPTIONS.contains(&a[1]);
                i += if takes_value { 2 } else { 1 };
            } else if is_assignment_bytes(a) || is_number_word(a) {
                i += 1;
            } else {
                break;
            }
        }
    }
    None
}

/// The task runner file `program` or `argv[0]` (basename, case-insensitively, after any
/// wrappers such as `env`, `sudo` or `timeout`) reads from `cwd`: `package.json` for npm, pnpm,
/// yarn and bun; the makefile for make and gmake (in make's own lookup order); the justfile for
/// just; the Taskfile for task. When the runner's options (up to `--`) name another file or
/// directory (`make -f x`, `npm --prefix d`, `just --justfile f`, `task --taskfile f`), that
/// option is listed `dynamic` after the `cwd` file (both readings, R2-9). Empty for anything
/// else.
pub fn runner_candidates(program: &[u8], argv: &[&[u8]]) -> Vec<Candidate> {
    let rest: &[&[u8]] = argv.get(1..).unwrap_or(&[]);
    let mut words: Vec<(&[u8], &[&[u8]])> = vec![(program, rest)];
    if let Some(w) = argv.first() {
        words.push((w, rest));
    }
    if let Some(i) = after_wrappers(argv) {
        words.push((argv[i], &argv[i + 1..]));
    }
    for (word, args) in words {
        let name = basename(word).to_ascii_lowercase();
        let (text, names, hint, opts): (&[u8], &[&[u8]], Language, &RunnerOptions) =
            match name.as_slice() {
                b"npm" | b"pnpm" | b"yarn" | b"bun" => (
                    b"package.json",
                    &[b"package.json"],
                    Language::PackageJson,
                    &NODE_RUNNER_OPTIONS,
                ),
                b"make" | b"gmake" => (
                    b"Makefile",
                    &[b"GNUmakefile", b"makefile", b"Makefile"],
                    Language::Make,
                    &MAKE_OPTIONS,
                ),
                b"just" => (
                    b"justfile",
                    &[b"justfile", b"Justfile", b".justfile"],
                    Language::Just,
                    &JUST_OPTIONS,
                ),
                b"task" => (
                    b"Taskfile.yml",
                    &[
                        b"Taskfile.yml",
                        b"taskfile.yml",
                        b"Taskfile.yaml",
                        b"taskfile.yaml",
                    ],
                    Language::Taskfile,
                    &TASK_OPTIONS,
                ),
                _ => continue,
            };
        let tries = names.iter().map(|n| at(Base::Cwd, n)).collect();
        let mut out = vec![local(
            text,
            tries,
            Mode::ListedAs(text.to_vec()),
            Some(hint),
        )];
        if let Some(opt) = file_option(opts, args) {
            out.push(dynamic(&opt));
        }
        if hint == Language::Make {
            let sets = |a: &&&[u8]| {
                a.starts_with(b"--ev")
                    || [&b"PATH"[..], b"SHELL", b".SHELLFLAGS", b"BASH_ENV"]
                        .iter()
                        .filter_map(|n| a.strip_prefix(*n))
                        .any(|rest| {
                            let n = rest.iter().take_while(|c| b":+?!".contains(c)).count();
                            rest.get(n) == Some(&b'=')
                        })
            };
            out.extend(args.iter().filter(sets).map(|a| dynamic(a)));
        }
        return out;
    }
    Vec::new()
}

// ---- shell ---------------------------------------------------------------------------------------

/// A word of a shell line after quote removal.
#[derive(Clone, Debug, Default)]
pub(crate) struct Word {
    /// The text with quotes and escapes removed (expansions kept as written).
    pub(crate) value: Vec<u8>,
    /// The text as written.
    pub(crate) raw: Vec<u8>,
    /// Holds an expansion, a glob, brace expansion or a leading `~`.
    pub(crate) dynamic: bool,
    /// A glob in a `case` pattern: neither a command nor a file name.
    pub(crate) pattern: bool,
}

enum Tok {
    Word(Word),
    /// `;`, `&`, `&&`, a newline.
    Sep,
    /// `|` (or half of `||`), `(` and `)`: apart, so that a `case` pattern can be told.
    Pipe,
    Open,
    Close,
    /// `<`, `>` and their compounds: the next word is a file name, not a command.
    Redir,
}

/// The index after the quoted span starting at `line[i]` (a `'` or `"`), or the end of the line.
fn skip_quoted(line: &[u8], i: usize) -> usize {
    let q = line[i];
    let mut j = i + 1;
    while j < line.len() {
        match line[j] {
            b'\\' if q == b'"' => j += 2,
            c if c == q => return j + 1,
            _ => j += 1,
        }
    }
    line.len()
}

/// Reads from `line[i]`, which is `open`, to the matching `close` (nesting counted, quoted spans
/// and escapes skipped), and returns the index after it (or the end of the line).
fn skip_nested(line: &[u8], mut i: usize, open: u8, close: u8) -> usize {
    let mut depth = 0usize;
    while i < line.len() {
        let c = line[i];
        if c == b'\'' || c == b'"' {
            i = skip_quoted(line, i);
            continue;
        }
        if c == b'\\' {
            i += 2;
            continue;
        }
        i += 1;
        if c == open {
            depth += 1;
        } else if c == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                break;
            }
        }
    }
    i.min(line.len())
}

/// A lexed span of shell text.
struct Lexed {
    toks: Vec<Tok>,
    /// Where a quote that never closes starts (the caller reads the rest again as plain words).
    unclosed: Option<usize>,
    /// The bodies of `$(…)` and backtick substitutions, read again as shell by the caller.
    bodies: Vec<(usize, usize)>,
}

/// The body of the substitution at `line[i..end]` (`$(…)` or `` `…` ``), if it is one.
fn body_of(line: &[u8], i: usize, end: usize) -> Option<(usize, usize)> {
    let (start, close) = match (line[i], line.get(i + 1)) {
        (b'$', Some(b'(')) => (i + 2, b')'),
        (b'`', _) => (i + 1, b'`'),
        _ => return None,
    };
    let stop = if end > start && line[end - 1] == close {
        end - 1
    } else {
        end
    };
    (stop >= start).then_some((start, stop))
}

/// The bodies in the expansion at `line[i..end]`: its own, or those inside a `${…}`.
fn bodies_of(line: &[u8], i: usize, end: usize, out: &mut Vec<(usize, usize)>) {
    if line.get(i + 1) != Some(&b'{') {
        out.extend(body_of(line, i, end));
        return;
    }
    let mut j = i + 2;
    while j < end {
        if line[j] == b'\\' {
            j += 2;
        } else if line[j] == b'`' || line[j..end].starts_with(b"$(") {
            let stop = expansion_end(line, j).min(end);
            out.extend(body_of(line, j, stop));
            j = stop;
        } else {
            j += 1;
        }
    }
}

/// Whether bash expands a `~` after `raw`, the word so far: at the start, or after the `=` or a
/// `:` of what looks like an assignment.
fn tilde_expands(raw: &[u8]) -> bool {
    match raw.last() {
        None => true,
        Some(b'=' | b':') => raw_name(raw).is_some(),
        _ => false,
    }
}

/// The name in `name=…` or `name+=…`, read from a word as written.
fn raw_name(raw: &[u8]) -> Option<&[u8]> {
    let name = &raw[..raw.iter().position(|&c| c == b'=')?];
    let name = name.strip_suffix(b"+").unwrap_or(name);
    is_ident(name).then_some(name)
}

/// Lexes shell text: a logical line, or a whole file (a newline outside quotes separates
/// commands, so a string may span lines).
/// `ansi`: `$'…'` is one string (not in dash, where the `$` stands alone).
fn shell_lex(line: &[u8], ansi: bool) -> Lexed {
    let mut toks = Vec::new();
    let mut cur: Option<Word> = None;
    let mut brace = false;
    let mut unclosed = None;
    let mut bodies = Vec::new();
    let flush = |cur: &mut Option<Word>, brace: &mut bool, toks: &mut Vec<Tok>| {
        if let Some(mut w) = cur.take() {
            if *brace && w.raw != b"{" && w.raw != b"}" {
                w.dynamic = true;
            }
            toks.push(Tok::Word(w));
        }
        *brace = false;
    };
    let mut i = 0;
    while i < line.len() {
        let c = line[i];
        if cur.is_none() && c == b'#' {
            i = line[i..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(line.len(), |p| i + p);
            continue;
        }
        match c {
            b' ' | b'\t' | b'\r' => {
                flush(&mut cur, &mut brace, &mut toks);
                i += 1;
            }
            b'\n' => {
                flush(&mut cur, &mut brace, &mut toks);
                toks.push(Tok::Sep);
                i += 1;
            }
            b';' | b'&' | b'|' | b'(' | b')' => {
                flush(&mut cur, &mut brace, &mut toks);
                toks.push(match c {
                    b'|' => Tok::Pipe,
                    b'(' => Tok::Open,
                    b')' => Tok::Close,
                    _ => Tok::Sep,
                });
                i += 1;
            }
            b'<' | b'>' => {
                // `2>f`: the number belongs to the redirection.
                if cur
                    .as_ref()
                    .is_some_and(|w| w.raw.iter().all(u8::is_ascii_digit))
                {
                    cur = None;
                }
                flush(&mut cur, &mut brace, &mut toks);
                toks.push(Tok::Redir);
                i += 1;
                while i < line.len() && matches!(line[i], b'<' | b'>' | b'&' | b'|') {
                    i += 1;
                }
            }
            _ => {
                let w = cur.get_or_insert_with(Word::default);
                let start = i;
                match c {
                    b'\'' => {
                        i += 1;
                        while i < line.len() && line[i] != b'\'' {
                            w.value.push(line[i]);
                            i += 1;
                        }
                        if i >= line.len() && unclosed.is_none() {
                            unclosed = Some(start);
                        }
                        i = (i + 1).min(line.len());
                    }
                    b'"' => {
                        i += 1;
                        while i < line.len() && line[i] != b'"' {
                            match line[i] {
                                b'\\' if i + 1 < line.len() => {
                                    w.value.push(line[i + 1]);
                                    i += 2;
                                }
                                b'$' | b'`' => {
                                    w.dynamic = true;
                                    let end = expansion_end(line, i);
                                    bodies_of(line, i, end, &mut bodies);
                                    w.value.extend_from_slice(&line[i..end]);
                                    i = end;
                                }
                                other => {
                                    w.value.push(other);
                                    i += 1;
                                }
                            }
                        }
                        if i >= line.len() && unclosed.is_none() {
                            unclosed = Some(start);
                        }
                        i = (i + 1).min(line.len());
                    }
                    b'\\' => {
                        // A backslash-newline is a line continuation: removed.
                        if let Some(&next) = line.get(i + 1)
                            && next != b'\n'
                        {
                            w.value.push(next);
                        }
                        i = (i + 2).min(line.len());
                    }
                    // `$'…'`: here a `\'` does not close it.
                    b'$' if ansi && line.get(i + 1) == Some(&b'\'') => {
                        w.dynamic = true;
                        i += 2;
                        while i < line.len() && line[i] != b'\'' {
                            if line[i] == b'\\' && i + 1 < line.len() {
                                i += 1;
                            }
                            w.value.push(line[i]);
                            i += 1;
                        }
                        if i >= line.len() && unclosed.is_none() {
                            unclosed = Some(start);
                        }
                        i = (i + 1).min(line.len());
                    }
                    b'$' | b'`' => {
                        w.dynamic = true;
                        let end = expansion_end(line, i);
                        bodies_of(line, i, end, &mut bodies);
                        w.value.extend_from_slice(&line[i..end]);
                        i = end;
                    }
                    b'*' | b'?' | b'[' => {
                        w.dynamic = true;
                        w.value.push(c);
                        i += 1;
                    }
                    b'~' if tilde_expands(&w.raw) => {
                        w.dynamic = true;
                        w.value.push(c);
                        i += 1;
                    }
                    b'{' => {
                        brace = true;
                        w.value.push(c);
                        i += 1;
                    }
                    _ => {
                        w.value.push(c);
                        i += 1;
                    }
                }
                w.raw.extend_from_slice(&line[start..i]);
            }
        }
    }
    flush(&mut cur, &mut brace, &mut toks);
    Lexed {
        toks,
        unclosed,
        bodies,
    }
}

/// The end of the expansion starting at `line[i]` (`$(…)`, `${…}`, `` `…` ``, `$name`).
fn expansion_end(line: &[u8], i: usize) -> usize {
    match (line[i], line.get(i + 1)) {
        (b'`', _) => {
            let mut j = i + 1;
            while j < line.len() && line[j] != b'`' {
                j += if line[j] == b'\\' { 2 } else { 1 };
            }
            (j + 1).min(line.len())
        }
        (b'$', Some(b'0'..=b'9' | b'$' | b'?' | b'!' | b'#' | b'@' | b'*' | b'-')) => i + 2,
        (b'$', Some(b'(')) => skip_nested(line, i + 1, b'(', b')'),
        (b'$', Some(b'{')) => skip_nested(line, i + 1, b'{', b'}'),
        _ => {
            let mut j = i + 1;
            while j < line.len() && (line[j].is_ascii_alphanumeric() || line[j] == b'_') {
                j += 1;
            }
            j.max(i + 1)
        }
    }
}

/// Whether a word is a glob that names no path and holds no expansion (`*x*`, `"b "*`).
fn is_plain_glob(w: &Word) -> bool {
    !w.value
        .iter()
        .any(|c| matches!(c, b'$' | b'`' | b'/' | b'~' | b'{'))
}

/// `case word in pattern`, the first alternative of a one-line `case`.
fn is_case_header(c: &[Word]) -> bool {
    matches!(c, [case, _, within, _] if case.raw == b"case" && within.raw == b"in")
}

/// The simple commands of a lexed line: words only, redirection targets dropped.
///
/// `case word in a* | b)` in one piece is a `case` and its first pattern: those plain globs are
/// marked not computed, so they are not listed as commands. A later arm is not told apart from
/// the last command of a `( … )`, so it stays listed.
fn simple_commands(toks: Vec<Tok>) -> Vec<Vec<Word>> {
    let mut out: Vec<Vec<Word>> = vec![Vec::new()];
    let mut redirect = false;
    // The command has a redirection: after one, `case` is an ordinary word.
    let mut redirected = false;
    // Where `case word in pattern` starts in `out`, while only `|` and single words followed.
    let mut header: Option<usize> = None;
    for t in toks {
        match t {
            Tok::Sep | Tok::Pipe | Tok::Open | Tok::Close => {
                let last = out.len() - 1;
                if !redirected && is_case_header(&out[last]) {
                    header = Some(last);
                } else if out[last].len() != 1 {
                    header = None;
                }
                if matches!(t, Tok::Close)
                    && let Some(from) = header
                {
                    for w in out[from..].iter_mut().filter_map(|c| c.last_mut()) {
                        if w.dynamic && is_plain_glob(w) {
                            w.dynamic = false;
                            w.pattern = true;
                        }
                    }
                }
                if !matches!(t, Tok::Pipe) {
                    header = None;
                }
                out.push(Vec::new());
                redirect = false;
                redirected = false;
            }
            Tok::Redir => {
                redirect = true;
                redirected = true;
                header = None;
            }
            Tok::Word(w) => {
                if redirect {
                    redirect = false;
                } else if let Some(last) = out.last_mut() {
                    last.push(w);
                }
            }
        }
    }
    out.retain(|c| !c.is_empty());
    out
}

/// Words that put the next word in command position.
const PREFIX_WORDS: [&[u8]; 18] = [
    b"then", b"else", b"elif", b"if", b"do", b"while", b"until", b"!", b"{", b"time", b"exec",
    b"command", b"builtin", b"nohup", b"sudo", b"doas", b"env", b"coproc",
];

/// Programs that run a command from their arguments, besides [`WRAPPERS`].
const DISPATCHERS: [&[u8]; 28] = [
    b"xargs",
    b"gxargs",
    b"find",
    b"gfind",
    b"setsid",
    b"watch",
    b"parallel",
    b"script",
    b"caffeinate",
    b"flock",
    b"strace",
    b"ltrace",
    b"arch",
    b"chronic",
    b"unbuffer",
    b"entr",
    b"chroot",
    b"gtimeout",
    b"busybox",
    b"op",
    b"direnv",
    b"systemd-run",
    b"unshare",
    b"taskset",
    b"chrt",
    b"runuser",
    b"su",
    b"env",
];

fn dispatches(word: &[u8]) -> bool {
    WRAPPERS.contains(&word) || DISPATCHERS.contains(&word)
}

fn is_assignment(w: &Word) -> bool {
    is_assignment_bytes(&w.value)
}

/// The interpreters whose first operand is a script file, and the language of that file.
fn interpreter(name: &[u8]) -> Option<Option<Language>> {
    let lower = name.to_ascii_lowercase();
    if let Some(lang) = language_of_interpreter(&lower) {
        return Some(Some(lang));
    }
    [&b"perl"[..], b"ruby"]
        .contains(&lower.as_slice())
        .then_some(None)
}

/// Whether an option word makes the interpreter run code from argv rather than a file.
fn inline_option(lang: Option<Language>, opt: &[u8]) -> bool {
    match lang {
        Some(Language::Shell) => !opt.starts_with(b"--") && opt.contains(&b'c'),
        Some(Language::Python) => matches!(opt, b"-c" | b"-m") || opt.starts_with(b"-c"),
        _ => matches!(opt, b"-e" | b"-p" | b"--eval" | b"--print" | b"-pe" | b"-E"),
    }
}

/// Option words of an interpreter that take the next word as their value; for node's
/// `-r`/`--require`/`--import`/`--loader` the value is itself code that runs.
fn option_value(opt: &[u8]) -> Option<bool> {
    match opt {
        b"-r" | b"--require" | b"--import" | b"--loader" | b"--experimental-loader" => Some(true),
        b"-o" | b"-O" | b"-W" | b"-X" | b"-C" | b"--conditions" | b"-I" => Some(false),
        _ => None,
    }
}

/// What a shell file has done so far that changes how later paths resolve.
#[derive(Default)]
struct ShState {
    /// A `cd`, `pushd` or `popd` was seen: relative paths are also `dynamic`.
    cd: bool,
    /// Each `cd` was resolved by [`shell_dirs`]: they change nothing here.
    resolved: bool,
    /// Quotes were read as blanks, so an empty value may not be one.
    blind: bool,
    /// `$'…'` is a `$` and a string, as dash reads it.
    no_ansi: bool,
}

/// A path operand: `dynamic` when computed, else followed and listed; after `cd` also `dynamic`.
fn path_candidate(w: &Word, hint: Option<Language>, st: &ShState, out: &mut Out) {
    if w.dynamic {
        out.push(dynamic(&w.raw));
        return;
    }
    out.push(local(
        &w.value,
        vec![at(Base::Cwd, &w.value)],
        Mode::Listed,
        hint,
    ));
    if st.cd && !w.value.starts_with(b"/") {
        out.push(dynamic(&w.raw));
    }
}

/// The words of a command as written.
fn joined(words: &[Word]) -> Vec<u8> {
    let raw: Vec<&[u8]> = words.iter().map(|w| w.raw.as_slice()).collect();
    raw.join(&b' ')
}

/// Where a command's own word is: after the prefixes, wrappers with their options, and
/// assignments (the number of words when there is none).
fn command_index(words: &[Word]) -> usize {
    let values: Vec<&[u8]> = words.iter().map(|w| w.value.as_slice()).collect();
    let mut i = 0;
    while i < words.len() {
        // `timeout 5`, `nice -n 5`, `env -i A=1`, … (R3-2).
        if let Some(k) = after_wrappers(&values[i..]) {
            i += k;
        } else if names_next(words, i) {
            i += 2;
        } else if PREFIX_WORDS.contains(&values[i])
            || is_assignment(&words[i])
            || raw_name(&words[i].raw).is_some()
            || (i > 0 && values[i].starts_with(b"-"))
        {
            i += 1;
        } else {
            break;
        }
    }
    i
}

/// `function f`, or `coproc f {`: the next word is a name.
fn names_next(words: &[Word], i: usize) -> bool {
    let is = |k: usize, v: &[u8]| words.get(k).is_some_and(|w| w.raw == v);
    (is(i, b"function") && i + 1 < words.len()) || (is(i, b"coproc") && is(i + 2, b"{"))
}

/// Builtins of every shell (ksh has no `local`, mksh no `printf`).
const BUILTINS: [&[u8]; 36] = [
    b".",
    b":",
    b"alias",
    b"bg",
    b"break",
    b"cd",
    b"command",
    b"continue",
    b"echo",
    b"eval",
    b"exec",
    b"exit",
    b"export",
    b"false",
    b"fg",
    b"getopts",
    b"hash",
    b"jobs",
    b"kill",
    b"pwd",
    b"read",
    b"readonly",
    b"return",
    b"set",
    b"shift",
    b"test",
    b"times",
    b"trap",
    b"true",
    b"type",
    b"ulimit",
    b"umask",
    b"unalias",
    b"unset",
    b"wait",
    b"[",
];

/// Whether the shell itself looks up a command after these words (`exec echo` runs a program).
fn shell_looks_up(before: &[Word]) -> bool {
    let words: [&[u8]; 10] = [
        b"then", b"else", b"elif", b"if", b"do", b"while", b"until", b"!", b"{", b"command",
    ];
    before
        .iter()
        .all(|w| words.contains(&w.raw.as_slice()) || raw_name(&w.raw).is_some())
}

/// The words that may be a program beside the script: up to the command's own, and every one
/// after a word that runs its arguments. Any name counts (`nice if` runs a program).
fn beside(words: &[Word], command: usize, out: &mut Out) {
    let mut runs = false;
    for (k, w) in words.iter().enumerate() {
        if k > command && !runs {
            return;
        }
        // Read by the shell itself, unless quoted or an argument. Not every shell knows `coproc`,
        // `builtin` and `function`.
        let shells_own = !runs
            && (raw_name(&w.raw).is_some()
                || (k > 0 && names_next(words, k - 1))
                || (k == command
                    && BUILTINS.contains(&w.value.as_slice())
                    && shell_looks_up(&words[..k]))
                || (w.raw == w.value
                    && !dispatches(&w.value)
                    && !matches!(w.value.as_slice(), b"coproc" | b"builtin" | b"exec")
                    && PREFIX_WORDS.contains(&w.value.as_slice()))
                || matches!(w.raw.as_slice(), b"[" | b"[["));
        let computed = w.dynamic && w.value.iter().any(|c| matches!(c, b'$' | b'`'));
        if !shells_own && !computed && !w.pattern && !w.value.is_empty() && !w.value.contains(&b'/')
        {
            out.push_firm(beside_program(&w.value));
        }
        runs |= dispatches(basename(&w.value));
    }
}

/// A word looked for in the program's own directory.
pub(crate) fn beside_program(word: &[u8]) -> Candidate {
    local(
        word,
        vec![at(Base::Cwd, word)],
        Mode::Beside,
        Some(Language::Shell),
    )
}

/// Variables that decide which program or file later commands load.
const WATCHED: [&[u8]; 3] = [b"PATH", b"BASH_ENV", b"HOME"];

/// The variables a command sets that make a program load a file: `x=…` before the command, an
/// argument of `env`, `export` and the like, or a name another builtin fills in.
fn settings(words: &[Word], command: usize, st: &ShState, out: &mut Out) {
    let name = words.get(command).map_or(&b""[..], |w| w.value.as_slice());
    let declares = [
        &b"export"[..],
        b"declare",
        b"typeset",
        b"readonly",
        b"local",
    ]
    .contains(&name);
    let fills = [
        &b"for"[..],
        b"select",
        b"read",
        b"mapfile",
        b"readarray",
        b"getopts",
        b"printf",
        b"let",
    ]
    .contains(&name);
    // After `env` or `sudo` a word is an argument: no `~` in it is the shell's.
    let mut argument = false;
    let watched = |v: &[u8]| WATCHED.contains(&v);
    // `declare -n r=PATH` makes `r` another name for it; `enable -n echo` makes `echo` a program,
    // and `enable -f x.so` loads one.
    let refers = declares && has_option(&words[command + 1..], b"n", b"", &[]);
    let mut listed = name == b"enable" && words.len() > command + 1;
    // `(( PATH = 1 ))`.
    listed |= watched(name)
        && words
            .get(command + 1)
            .is_some_and(|w| w.value.ends_with(b"=") || w.value.starts_with(b"="));
    for (k, w) in words.iter().enumerate() {
        let assigned = w.value.iter().position(|&c| c == b'=').and_then(|i| {
            let name = &w.value[..i];
            let plain = name.strip_suffix(b"+").unwrap_or(name);
            is_ident(plain).then_some((plain, name.len() > plain.len(), &w.value[i + 1..]))
        });
        if let Some((name, added, value)) = assigned
            && (k < command || declares || argument)
        {
            setting(name, value, added, argument, w, st, out);
            listed |= refers && watched(value);
        }
        let braces = declares
            && w.raw.starts_with(b"{")
            && w.raw
                .split(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
                .any(watched);
        let filled = fills
            && k > command
            && match name {
                b"let" => w
                    .value
                    .split(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
                    .any(watched),
                // `PATH[0]`, and `-vPATH`.
                _ => {
                    let v = w.value.split(|&c| c == b'[').next().unwrap_or(b"");
                    watched(v) || (v.starts_with(b"-") && WATCHED.iter().any(|n| v.ends_with(n)))
                }
            };
        listed |= filled || braces || sets_inside(&w.raw);
        argument |= matches!(basename(&w.value), b"env" | b"sudo" | b"doas");
    }
    if listed {
        out.push_firm(dynamic(&joined(words)));
    }
    // An interactive shell reads startup files (`ENV`, `~/.bashrc`, `--rcfile`).
    if let Some(w) = words.get(command)
        && language_of_interpreter(basename(&w.value)) == Some(Language::Shell)
        && has_option(&words[command + 1..], b"i", b"oOc", &[])
    {
        out.push_firm(dynamic(&joined(words)));
    }
}

/// Variables whose value is a program (or a script) that another program runs.
const RUN_BY_OTHERS: [&[u8]; 17] = [
    b"GIT_PROXY_COMMAND",
    b"NPM_CONFIG_SCRIPT_SHELL",
    b"npm_config_script_shell",
    b"EDITOR",
    b"VISUAL",
    b"PAGER",
    b"BROWSER",
    b"GIT_EDITOR",
    b"GIT_SEQUENCE_EDITOR",
    b"GIT_PAGER",
    b"GIT_ASKPASS",
    b"SSH_ASKPASS",
    b"SUDO_ASKPASS",
    b"GIT_SSH",
    b"GIT_SSH_COMMAND",
    b"GIT_EXTERNAL_DIFF",
    b"PYTHONSTARTUP",
];

/// Whether a word holds `${NAME=…}` or `${NAME:=…}` for a watched name.
fn sets_inside(raw: &[u8]) -> bool {
    find_all(raw, b"${").any(|p| {
        let body = &raw[p + 2..];
        WATCHED.iter().any(|n| {
            body.strip_prefix(*n)
                .is_some_and(|rest| rest.starts_with(b"=") || rest.starts_with(b":="))
        })
    })
}

/// One variable: a file it names is followed, anything else that loads code is listed.
/// `argument`: it is a word given to `env`, not one the shell assigns.
fn setting(
    name: &[u8],
    value: &[u8],
    added: bool,
    argument: bool,
    w: &Word,
    st: &ShState,
    out: &mut Out,
) {
    let option = |starts: &[&[u8]]| {
        w.dynamic
            || value
                .split(u8::is_ascii_whitespace)
                .any(|o| starts.iter().any(|s| o.starts_with(s)))
    };
    let loads = match name {
        b"HOME" => {
            out.push_firm(local(
                &w.raw,
                vec![at(Base::Cwd, b".")],
                Mode::HomeSet,
                None,
            ));
            return;
        }
        // Bash reads it before any script it starts, wherever that is: one that is relative is
        // also listed.
        b"BASH_ENV" => {
            if value.is_empty() {
                return;
            }
            let file = Word {
                value: value.to_vec(),
                raw: w.raw.clone(),
                dynamic: w.dynamic,
                pattern: false,
            };
            path_candidate(&file, Some(Language::Shell), st, out);
            added || !value.starts_with(b"/")
        }
        b"PATH" | b"LD_LIBRARY_PATH" | b"DYLD_LIBRARY_PATH" | b"DYLD_FALLBACK_LIBRARY_PATH" => {
            search_path(name, value, added, argument, w, st, out);
            return;
        }
        b"NODE_OPTIONS" => option(&[
            b"-r",
            b"--require",
            b"--import",
            b"--loader",
            b"--experimental-loader",
        ]),
        b"RUBYOPT" => option(&[b"-r", b"-I"]),
        b"PERL5OPT" => option(&[b"-M", b"-m", b"-I", b"-d"]),
        // Expanded each time they are used.
        b"PS4" | b"PROMPT_COMMAND" => {
            value.contains(&b'`') || find_all(value, b"$(").next().is_some()
        }
        b"ZDOTDIR" => !value.is_empty(),
        // Read as arithmetic, which can run a command (`a[$(x)]`).
        b"OPTIND" | b"HISTCMD" | b"RANDOM" | b"SRANDOM" | b"SECONDS" | b"LINENO" => {
            !value.iter().all(u8::is_ascii_digit)
        }
        _ if name.starts_with(b"LD_") || name.starts_with(b"DYLD_") => !value.is_empty(),
        _ => {
            // `EDITOR=./x`: followed if it looks like code. Not other settings, which name data
            // and secrets (`NPM_CONFIG_USERCONFIG`, `SSL_CERT_FILE`).
            let program = value.split(u8::is_ascii_whitespace).next().unwrap_or(b"");
            if RUN_BY_OTHERS.contains(&name) && program.contains(&b'/') && !w.dynamic {
                out.push(local(
                    program,
                    vec![at(Base::Cwd, program)],
                    Mode::Opportunistic {
                        code: name == b"PYTHONSTARTUP",
                    },
                    None,
                ));
            }
            return;
        }
    };
    if loads {
        out.push_firm(dynamic(&w.raw));
    }
}

/// A `PATH`, or a list of library directories, of `w`: each entry judged.
fn search_path(
    name: &[u8],
    value: &[u8],
    added: bool,
    argument: bool,
    w: &Word,
    st: &ShState,
    out: &mut Out,
) {
    if value.is_empty() && (st.blind || name != b"PATH") {
        return;
    }
    // The escapes in it are not decoded.
    if find_all(&w.raw, b"$'").next().is_some() {
        out.push_firm(dynamic(&w.raw));
        return;
    }
    // In `'$HOME/bin'` or `\$HOME` it is the name of a directory.
    let literal = w.raw.iter().any(|c| matches!(c, b'\'' | b'\\'));
    let own = |c: &[u8]| [b"$", name].concat() == c || [b"${", name, b"}"].concat() == c;
    // `dir${PATH:+:$PATH}`.
    let mut text = value.to_vec();
    for form in [[&b"$"[..], name, b""], [b"${", name, b"}"]] {
        let whole = [b"${", name, b":+:", &form.concat(), b"}"].concat();
        if let Some(head) = text.strip_suffix(whole.as_slice()) {
            text = [head, b":$", name].concat();
        }
    }
    // Bash expands a `~` straight after the `=` or a `:`, outside quotes.
    let tilde = !argument
        && w.raw.iter().enumerate().all(|(k, &c)| {
            c != b'~'
                || (k > 0
                    && matches!(w.raw[k - 1], b'=' | b':')
                    && w.raw[..k].iter().filter(|&&c| c == b'"').count() % 2 == 0)
        });
    for (k, entry) in text.split(|&c| c == b':').enumerate() {
        if (own(entry) && !literal) || (entry.is_empty() && ((added && k == 0) || name != b"PATH"))
        {
            continue;
        }
        let home = [(&b"$HOME"[..], true), (b"${HOME}", true), (b"~", tilde)]
            .iter()
            .filter(|(_, ok)| *ok && !literal)
            .find_map(|(h, _)| entry.strip_prefix(*h));
        let (rel, mode) = match home {
            Some(rest) => (rest.strip_prefix(b"/").unwrap_or(b""), Mode::HomeEntry),
            None => (entry, Mode::PathEntry),
        };
        let plain = !rel
            .iter()
            .any(|c| matches!(c, b'$' | b'`' | b'*' | b'?' | b'[' | b'{'))
            && (mode == Mode::HomeEntry || entry.starts_with(b"/"));
        out.push_firm(if plain {
            local(&w.raw, vec![at(Base::Cwd, rel)], mode, None)
        } else {
            dynamic(&w.raw)
        });
    }
}

/// Whether `dir` is on the `PATH` pp gives every child.
fn on_system_path(dir: &[u8]) -> bool {
    use pp_core::childenv::{SYSTEM_PATH_MACOS, SYSTEM_PATH_UNIX};
    SYSTEM_PATH_MACOS
        .iter()
        .chain(&SYSTEM_PATH_UNIX)
        .any(|d| d.as_bytes() == dir)
}

/// Whether a command runs another in a directory, or from a `PATH`, that pp does not resolve:
/// `env -C`, `env -P`, `sudo -D`, `find -execdir ./x`; or `env -S`, whose string holds further
/// options.
fn moves_elsewhere(words: &[Word]) -> bool {
    words.iter().enumerate().any(|(k, w)| {
        let rest = &words[k + 1..];
        match w.value.as_slice() {
            // A program of the system's run on each file stays quiet.
            b"-execdir" | b"-okdir" => rest.first().is_none_or(|c| {
                c.dynamic
                    || c.value.contains(&b'/')
                    || dispatches(&c.value)
                    || interpreter(&c.value).is_some()
            }),
            v => match basename(v) {
                b"env" => has_option(rest, b"CSP", b"ua", &[b"--c", b"--s"]),
                b"sudo" => has_option(rest, b"D", b"ughpCrtTUR", &[b"--ch"]),
                _ => false,
            },
        }
    })
}

/// Whether the options at the start of `args` hold one of `short` or start with one of `long`;
/// `valued` short options take the next word, and any `--long` may.
fn has_option(args: &[Word], short: &[u8], valued: &[u8], long: &[&[u8]]) -> bool {
    let mut skip = false;
    let mut may_skip = false;
    for w in args {
        if std::mem::take(&mut skip) || is_assignment(w) || w.value == b"-" || w.value == b"--" {
            continue;
        }
        let value = std::mem::take(&mut may_skip);
        if w.value.starts_with(b"--") {
            if long.iter().any(|l| w.value.starts_with(l)) {
                return true;
            }
            may_skip = !w.value.contains(&b'=');
            continue;
        }
        let Some(letters) = w.value.strip_prefix(b"-") else {
            if value {
                continue;
            }
            return false;
        };
        for (k, c) in letters.iter().enumerate() {
            if short.contains(c) {
                return true;
            }
            if valued.contains(c) {
                skip = k + 1 == letters.len();
                break;
            }
        }
    }
    false
}

/// The candidates of one simple command: the forms always read, then every other literal word.
fn command_candidates(words: &[Word], st: &mut ShState, depth: u8, out: &mut Out) {
    let command = command_index(words);
    settings(words, command, st, out);
    beside(words, command, out);
    if moves_elsewhere(words) {
        out.push_firm(dynamic(&joined(words)));
    }
    command_forms(words, st, depth, out);
    // The first operand after an interpreter word is that interpreter's code, whatever it looks
    // like; later words are its data, followed only if they look like code (SR-D38 as amended
    // by R3-3).
    let mut interp: Option<Option<Language>> = None;
    let mut skip_value = false;
    for w in words {
        let value_of_option = std::mem::take(&mut skip_value);
        if !w.dynamic && interp.is_some() && w.value.starts_with(b"-") {
            skip_value = option_value(&w.value).is_some();
        }
        if !w.dynamic
            && !w.pattern
            && !w.value.is_empty()
            && !w.value.starts_with(b"-")
            && !is_assignment(w)
            && (w.value == b"coproc" || !PREFIX_WORDS.contains(&w.value.as_slice()))
        {
            let operand = if value_of_option { None } else { interp.take() };
            out.push(local(
                &w.value,
                vec![at(Base::Cwd, &w.value)],
                Mode::Opportunistic {
                    code: operand.is_some(),
                },
                operand.flatten(),
            ));
        }
        if !w.dynamic
            && let Some(lang) = interpreter(basename(&w.value))
        {
            interp = Some(lang);
        }
    }
}

/// The forms that are always read: `source`, a path-like command, an interpreter's operand,
/// `eval` and `sh -c` code; and `cd`.
fn command_forms(words: &[Word], st: &mut ShState, depth: u8, out: &mut Out) {
    let i = command_index(words);
    let Some(cmd) = words.get(i) else { return };
    let rest = &words[i + 1..];
    // `[` holds a glob character but is a builtin of every shell. `[[` is bash's alone (dash looks
    // for a program of that name), so the follower decides ([`Mode::Brackets`]).
    let run_by = words[..i].iter().any(|w| dispatches(basename(&w.value)));
    if run_by && matches!(cmd.raw.as_slice(), b"[" | b"[[") {
        out.push(dynamic(&joined(words)));
        return;
    }
    if cmd.pattern || cmd.raw == b"[" {
        return;
    }
    if cmd.raw == b"[[" {
        out.push(local(&cmd.raw, Vec::new(), Mode::Brackets, None));
        return;
    }
    if cmd.dynamic {
        out.push(dynamic(&cmd.raw));
        return;
    }
    match cmd.value.as_slice() {
        b"cd" if st.resolved => return,
        b"cd" | b"pushd" | b"popd" => {
            st.cd = true;
            // Every later relative word resolves elsewhere (plan SR-D38).
            let raw: Vec<u8> = words
                .iter()
                .flat_map(|w| w.raw.iter().copied().chain(*b" "))
                .collect();
            out.push(dynamic(raw.trim_ascii_end()));
            return;
        }
        b"trap" => {
            if let Some(code) = rest.iter().find(|w| !w.value.starts_with(b"-")) {
                if code.dynamic {
                    out.push(dynamic(&code.raw));
                } else if depth < MAX_NEST {
                    shell_line_candidates(&code.value, st, depth + 1, 0, out);
                }
            }
            return;
        }
        b"source" | b"." => {
            if let Some(arg) = rest.iter().find(|w| w.value != b"--") {
                path_candidate(arg, Some(Language::Shell), st, out);
                // A slash-less operand is searched on PATH before `cwd`.
                if !arg.dynamic && !arg.value.contains(&b'/') {
                    out.push(dynamic(&arg.raw));
                }
            }
            return;
        }
        b"alias" => {
            // sh and dash expand it in a script.
            for w in rest {
                let Some(eq) = w.value.iter().position(|&c| c == b'=') else {
                    continue;
                };
                if w.dynamic {
                    out.push(dynamic(&w.raw));
                } else if depth < MAX_NEST {
                    shell_line_candidates(&w.value[eq + 1..], st, depth + 1, 0, out);
                }
            }
            return;
        }
        b"eval" => {
            if rest.iter().any(|w| w.dynamic) {
                let raw: Vec<u8> = rest
                    .iter()
                    .flat_map(|w| w.raw.iter().copied().chain(*b" "))
                    .collect();
                out.push(dynamic(raw.trim_ascii_end()));
            } else if depth < MAX_NEST {
                let code: Vec<u8> = rest
                    .iter()
                    .flat_map(|w| w.value.iter().copied().chain(*b" "))
                    .collect();
                shell_line_candidates(&code, st, depth + 1, 0, out);
            }
            return;
        }
        _ => {}
    }
    // `make`: the runner's file, if there is one here. A `package.json` holds many scripts, most
    // of them not the one run, so `npm run x` is one entry instead.
    let argv: Vec<&[u8]> = words[i..].iter().map(|w| w.value.as_slice()).collect();
    for c in runner_candidates(&cmd.value, &argv) {
        if matches!(
            c,
            Candidate::Local {
                hint: Some(Language::PackageJson),
                ..
            }
        ) {
            let runs = |w: &&[u8]| [&b"run"[..], b"run-script", b"test", b"start"].contains(w);
            if argv[1..].iter().any(runs) {
                out.push(dynamic(&joined(&words[i..])));
            }
            break;
        }
        out.push(match c {
            Candidate::Local {
                text, tries, hint, ..
            } => local(&text, tries, Mode::Silent, hint),
            listed => listed,
        });
    }
    if cmd.value.contains(&b'/') && !cmd.value.starts_with(b"/") {
        // Without its quotes `X="./a.mjs"` looks like a command.
        let shell = !st.blind || name_language(&cmd.value).is_none_or(|l| l == Language::Shell);
        path_candidate(cmd, shell.then_some(Language::Shell), st, out);
        return;
    }
    let Some(lang) = interpreter(basename(&cmd.value)) else {
        return;
    };
    let mut j = 0;
    while j < rest.len() {
        let w = &rest[j];
        if w.value.starts_with(b"-") && w.value.len() > 1 && !w.dynamic {
            if inline_option(lang, &w.value) {
                if lang == Some(Language::Shell)
                    && let Some(code) = rest.get(j + 1)
                {
                    if code.dynamic {
                        out.push(dynamic(&code.raw));
                    } else if depth < MAX_NEST {
                        shell_line_candidates(&code.value, st, depth + 1, 0, out);
                    }
                }
                return;
            }
            match option_value(&w.value) {
                Some(runs) => {
                    if runs && let Some(v) = rest.get(j + 1) {
                        path_candidate(v, lang, st, out);
                    }
                    j += 2;
                }
                None => j += 1,
            }
            continue;
        }
        // `deno run x.ts`, `bun run x.js`.
        if j == 0 && (w.value == b"run") && matches!(basename(&cmd.value), b"deno" | b"bun") {
            j += 1;
            continue;
        }
        if w.value == b"-" || matches!(w.value.as_slice(), b"eval" | b"repl") {
            return;
        }
        path_candidate(w, lang, st, out);
        return;
    }
}

/// Joins `\`-newline continuations; yields (first line number, logical line).
pub(crate) fn logical_lines(text: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut first = 1u32;
    let mut n = 0u32;
    let mut open = false;
    for raw in text.split(|&c| c == b'\n') {
        n = n.saturating_add(1);
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if !open {
            first = n;
        }
        if let Some(body) = line.strip_suffix(b"\\") {
            cur.extend_from_slice(body);
            cur.push(b' ');
            open = true;
        } else {
            cur.extend_from_slice(line);
            out.push((first, std::mem::take(&mut cur)));
            open = false;
        }
    }
    if open {
        out.push((first, cur));
    }
    out
}

fn unescape_backticks(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        if body[i] == b'\\' && matches!(body.get(i + 1), Some(b'`' | b'\\' | b'$')) {
            i += 1;
        }
        out.push(body[i]);
        i += 1;
    }
    out
}

/// The logical lines of a shell text, joined as the shell joins them; then once more each line
/// that follows a `\` which may end a comment, where it joins nothing.
fn shell_lines(text: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut again = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    // The line after such a comment, and what is joined to it.
    let mut after: Option<Vec<u8>> = None;
    for raw in text.split(|&c| c == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        let joins = raw.iter().rev().take_while(|&&c| c == b'\\').count() % 2 == 1;
        let body = if joins { &line[..line.len() - 1] } else { line };
        cur.extend_from_slice(body);
        if let Some(a) = &mut after {
            a.extend_from_slice(body);
        }
        if !joins {
            out.push(std::mem::take(&mut cur));
            again.extend(after.take());
        } else if (0..line.len()).any(|k| {
            line[k] == b'#'
                && (k == 0
                    || matches!(line[k - 1], b' ' | b'\t' | b';' | b'&' | b'|' | b'(' | b')'))
        }) {
            again.extend(after.replace(Vec::new()));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    again.extend(after);
    out.extend(again);
    out
}

/// One logical line; when a quote does not close on it, the text after that quote is read again
/// as plain words (both readings kept).
fn shell_line_candidates(line: &[u8], st: &mut ShState, depth: u8, relex: u8, out: &mut Out) {
    if out.full() {
        return;
    }
    let lexed = shell_lex(line, !st.no_ansi);
    for cmd in simple_commands(lexed.toks) {
        command_candidates(&cmd, st, depth, out);
    }
    // The bodies of `$(…)` and backticks run too (`out=$(./build.sh)`).
    if depth < MAX_NEST {
        for (a, b) in lexed.bodies {
            if line[a - 1] == b'`' {
                // One level of escapes goes: a nested one is written \`…\`.
                let body = unescape_backticks(&line[a..b]);
                shell_line_candidates(&body, st, depth + 1, MAX_RELEX, out);
            } else {
                shell_line_candidates(&line[a..b], st, depth + 1, MAX_RELEX, out);
            }
        }
    }
    if let Some(q) = lexed.unclosed
        && relex < MAX_RELEX
    {
        shell_line_candidates(&line[q + 1..], st, depth, relex + 1, out);
    }
}

/// Three readings of a shell file: line by line (a quote left open hides nothing past its
/// line), the whole file at once (a string may span lines), and line by line with quotes read
/// as plain separators (R3-1: a construct the lexer does not know, such as a heredoc or `$'…'`,
/// can put both other readings out of step and hide a line). The quote-blind reading splits
/// quoted words, so what it finds is opportunistic: a file it names is followed when it exists
/// under the roots, and nothing it cannot confirm is listed (no bogus `with` from
/// `. "with space.sh"`).
fn shell_candidates(text: &[u8], out: &mut Out) {
    shell_readings(text, false, out);
}

/// Whether a `${…}` on the line holds a `'`, which dash reads as a character inside `"…"`.
fn quote_in_braces(line: &[u8]) -> bool {
    let mut depth = 0usize;
    let mut k = 0;
    while k < line.len() {
        match line[k] {
            b'\\' => k += 1,
            b'{' if k > 0 && line[k - 1] == b'$' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b'\'' if depth > 0 => return true,
            _ => {}
        }
        k += 1;
    }
    false
}

/// Whether a file run by its place may be shell: unless its `#!` line names another language and
/// no shell. A line pp does not understand (`#!/bin/csh`, `env -Ssh`) may start one.
fn may_be_shell(bytes: &[u8]) -> bool {
    let line = bytes.split(|&c| c == b'\n').next().unwrap_or(bytes);
    let Some(rest) = line.strip_prefix(b"#!") else {
        return true;
    };
    let mut other = false;
    for w in rest.split(u8::is_ascii_whitespace) {
        let name = basename(w);
        match language_of_interpreter(name) {
            Some(Language::Shell) => return true,
            Some(_) => other = true,
            None => {
                let end = name
                    .iter()
                    .rposition(|c| !(c.is_ascii_digit() || *c == b'.'))
                    .map_or(0, |p| p + 1);
                other |= [
                    &b"ruby"[..],
                    b"perl",
                    b"awk",
                    b"gawk",
                    b"mawk",
                    b"nawk",
                    b"php",
                    b"lua",
                ]
                .contains(&&name[..end]);
            }
        }
    }
    !other
}

/// See [`shell_candidates`]; `resolved`: [`shell_dirs`] resolved every `cd`.
fn shell_readings(text: &[u8], resolved: bool, out: &mut Out) {
    let start = || ShState {
        resolved,
        ..ShState::default()
    };
    let lines = shell_lines(text);
    // What shells read differently is read both ways.
    let ansi = find_all(text, b"$'").next().is_some();
    for no_ansi in [false, true] {
        if no_ansi && !ansi {
            break;
        }
        let mut st = ShState { no_ansi, ..start() };
        for line in &lines {
            shell_line_candidates(line, &mut st, 0, 0, out);
        }
        let mut st = ShState { no_ansi, ..start() };
        shell_line_candidates(text, &mut st, 0, 0, out);
    }
    let mut st = ShState {
        blind: true,
        ..start()
    };
    let mut blind_out = Out::default();
    // dash reads the quote in `"${x:-'}"` as a character, which the other readings do not.
    let mut misread = false;
    for line in &lines {
        if line.iter().any(|c| matches!(c, b'\'' | b'"')) {
            misread |= quote_in_braces(line);
            // After a quote a `#` may be inside a string.
            let mut quoted = false;
            let blind: Vec<u8> = line
                .iter()
                .map(|&c| match c {
                    b'\'' | b'"' => {
                        quoted = true;
                        b' '
                    }
                    b'#' if quoted => b'_',
                    c => c,
                })
                .collect();
            shell_line_candidates(&blind, &mut st, 0, MAX_RELEX, &mut blind_out);
        }
    }
    for c in std::mem::take(&mut blind_out.firm) {
        // Every word of quoted prose could be a program's name.
        if misread
            || !matches!(
                c,
                Candidate::Local {
                    mode: Mode::Beside,
                    ..
                }
            )
        {
            out.push(c);
        }
    }
    for c in blind_out.v {
        if let Candidate::Local {
            text,
            tries,
            mode,
            hint,
        } = c
        {
            let mode = match mode {
                Mode::Opportunistic { code } => Mode::Opportunistic { code },
                m if m.is_mark() => continue,
                // A load form: code by position.
                _ => Mode::Opportunistic { code: true },
            };
            out.push(Candidate::Local {
                text,
                tries,
                mode,
                hint,
            });
        }
    }
}

// ---- Python ---------------------------------------------------------------------------------------

/// The standard library's top-level modules, exactly `sys.stdlib_module_names` of CPython 3.13
/// (modules removed in 3.12 and 3.13 are not exempt: on a current Python they are packages).
const PY_STDLIB: &str = "__future__ _abc _aix_support _android_support _apple_support _ast _asyncio _bisect _blake2 _bz2 _codecs _codecs_cn _codecs_hk _codecs_iso2022 _codecs_jp _codecs_kr _codecs_tw _collections _collections_abc _colorize _compat_pickle _compression _contextvars _csv _ctypes _curses _curses_panel _datetime _dbm _decimal _elementtree _frozen_importlib _frozen_importlib_external _functools _gdbm _hashlib _heapq _imp _interpchannels _interpqueues _interpreters _io _ios_support _json _locale _lsprof _lzma _markupbase _md5 _multibytecodec _multiprocessing _opcode _opcode_metadata _operator _osx_support _overlapped _pickle _posixshmem _posixsubprocess _py_abc _pydatetime _pydecimal _pyio _pylong _pyrepl _queue _random _scproxy _sha1 _sha2 _sha3 _signal _sitebuiltins _socket _sqlite3 _sre _ssl _stat _statistics _string _strptime _struct _suggestions _symtable _sysconfig _thread _threading_local _tkinter _tokenize _tracemalloc _typing _uuid _warnings _weakref _weakrefset _winapi _wmi _zoneinfo abc antigravity argparse array ast asyncio atexit base64 bdb binascii bisect builtins bz2 cProfile calendar cmath cmd code codecs codeop collections colorsys compileall concurrent configparser contextlib contextvars copy copyreg csv ctypes curses dataclasses datetime dbm decimal difflib dis doctest email encodings ensurepip enum errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc genericpath getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac html http idlelib imaplib importlib inspect io ipaddress itertools json keyword linecache locale logging lzma mailbox marshal math mimetypes mmap modulefinder msvcrt multiprocessing netrc nt ntpath nturl2path numbers opcode operator optparse os pathlib pdb pickle pickletools pkgutil platform plistlib poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pydoc_data pyexpat queue quopri random re readline reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex shutil signal site smtplib socket socketserver sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string stringprep struct subprocess symtable sys sysconfig syslog tabnanny tarfile tempfile termios textwrap this threading time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle turtledemo types typing unicodedata unittest urllib uuid venv warnings wave weakref webbrowser winreg winsound wsgiref xml xmlrpc zipapp zipfile zipimport zlib zoneinfo";

fn py_stdlib(top: &[u8]) -> bool {
    PY_STDLIB.split(' ').any(|n| n.as_bytes() == top)
}

fn is_ident(part: &[u8]) -> bool {
    match part.split_first() {
        Some((first, rest)) => {
            (first.is_ascii_alphabetic() || *first == b'_')
                && rest.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
        }
        None => false,
    }
}

fn is_dotted(name: &[u8]) -> bool {
    !name.is_empty() && name.split(|&c| c == b'.').all(is_ident)
}

/// Whether a module name is small enough to expand.
fn expandable(name: &[u8]) -> bool {
    name.len() <= MAX_MODULE_NAME && name.iter().filter(|&&c| c == b'.').count() < MAX_MODULE_PARTS
}

/// `a.b` → `a/b`.
fn module_path(name: &[u8]) -> Vec<u8> {
    name.iter()
        .map(|&c| if c == b'.' { b'/' } else { c })
        .collect()
}

fn module_tries(base: Base, prefix: &[u8], name: &[u8]) -> Vec<Try> {
    let mut p = prefix.to_vec();
    p.extend_from_slice(&module_path(name));
    let mut file = p.clone();
    file.extend_from_slice(b".py");
    let mut init = p;
    init.extend_from_slice(b"/__init__.py");
    vec![at(base, &file), at(base, &init)]
}

/// An absolute module: the script's directory, then `cwd`.
fn absolute_module(name: &[u8], mode: Mode) -> Candidate {
    let mut tries = module_tries(Base::ScriptDir, b"", name);
    tries.extend(module_tries(Base::Cwd, b"", name));
    local(name, tries, mode, Some(Language::Python))
}

/// `a.b.c` and each of its parents, parents first (importing `a.b.c` runs `a` and `a.b` too).
/// The top-level one is listed as a package when missing, unless it is the standard library.
fn absolute_with_parents(name: &[u8], found: &mut Vec<Candidate>) {
    let top_end = name.iter().position(|&c| c == b'.').unwrap_or(name.len());
    let top = &name[..top_end];
    let top_mode = if py_stdlib(top) {
        Mode::Silent
    } else {
        Mode::Package(top.to_vec())
    };
    found.push(absolute_module(top, top_mode));
    for (i, &c) in name.iter().enumerate().skip(top_end + 1) {
        if c == b'.' {
            found.push(absolute_module(&name[..i], Mode::Silent));
        }
    }
    if top_end < name.len() {
        found.push(absolute_module(name, Mode::Silent));
    }
}

/// The names of `a, b as c` or `x, y as z` (the first word of each item).
fn imported_names(list: &[u8]) -> Vec<&[u8]> {
    list.split(|&c| c == b',')
        .filter_map(|item| {
            item.split(|c| c.is_ascii_whitespace() || matches!(c, b'(' | b')' | b'\\'))
                .find(|w| !w.is_empty())
        })
        .collect()
}

fn py_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80
}

/// The end of an import statement's name list starting at `i`: a `;`, a `#`, or a newline not
/// continued by `\`; with `paren`, the closing `)`. `None` when it runs past [`MAX_STATEMENT`].
fn statement_end(t: &[u8], i: usize, paren: bool) -> Option<usize> {
    let mut j = i;
    while j < t.len() {
        if j - i > MAX_STATEMENT {
            return None;
        }
        let continued = (j > 0 && t[j - 1] == b'\\') || (j > 1 && t[j - 2..j] == *b"\\\r");
        match t[j] {
            b')' if paren => return Some(j),
            b';' | b'#' if !paren => return Some(j),
            b'\n' if !paren && !continued => return Some(j),
            _ => j += 1,
        }
    }
    Some(t.len())
}

/// Whether the keyword at `i` starts a statement: only blanks back to the start of the text, a
/// newline, `;` or `:`.
fn statement_start(t: &[u8], i: usize) -> bool {
    let mut j = i;
    while j > 0 && matches!(t[j - 1], b' ' | b'\t' | b'\x0c') {
        j -= 1;
    }
    j == 0 || matches!(t[j - 1], b'\n' | b'\r' | b';' | b':')
}

fn skip_py_ws(t: &[u8], mut i: usize) -> usize {
    while i < t.len() {
        match t[i] {
            b' ' | b'\t' | b'\x0c' => i += 1,
            b'\\' if t.get(i + 1) == Some(&b'\n') => i += 2,
            b'\\' if t.get(i + 1..i + 3) == Some(b"\r\n") => i += 3,
            _ => break,
        }
    }
    i
}

/// An `import NAMES` whose keyword is at `kw` and whose list starts at `i`.
fn python_import(t: &[u8], kw: usize, i: usize, found: &mut Vec<Candidate>) -> usize {
    let Some(end) = statement_end(t, i, false) else {
        found.push(dynamic(&t[kw..]));
        return i + MAX_STATEMENT;
    };
    for name in imported_names(&t[i..end]) {
        if found.len() > MAX_CANDIDATES {
            break;
        }
        if name.iter().any(|&c| c >= 0x80) || (is_dotted(name) && !expandable(name)) {
            found.push(dynamic(name));
        } else if is_dotted(name) {
            absolute_with_parents(name, found);
        }
    }
    end
}

/// A `from MODULE import NAMES` whose keyword is at `kw`; the module starts at `i`.
fn python_from(t: &[u8], kw: usize, i: usize, found: &mut Vec<Candidate>) -> usize {
    let i = skip_py_ws(t, i);
    let mod_end = (i..t.len())
        .find(|&j| !(py_ident_byte(t[j]) || t[j] == b'.'))
        .unwrap_or(t.len());
    let module = &t[i..mod_end];
    let j = skip_py_ws(t, mod_end);
    let Some(rest) = t.get(j..).filter(|r| r.starts_with(b"import")) else {
        return mod_end.max(i + 1);
    };
    if rest.get(6).is_some_and(|&c| py_ident_byte(c)) {
        return j + 6;
    }
    let k = skip_py_ws(t, j + 6);
    let paren = t.get(k) == Some(&b'(');
    let list_start = if paren { k + 1 } else { k };
    let Some(end) = statement_end(t, list_start, paren) else {
        found.push(dynamic(&t[kw..]));
        return list_start + MAX_STATEMENT;
    };
    let dots = module.iter().take_while(|&&c| c == b'.').count();
    let name = &module[dots..];
    if module.iter().any(|&c| c >= 0x80) || dots > MAX_MODULE_PARTS || !expandable(name) {
        found.push(dynamic(module));
        return end;
    }
    if !name.is_empty() && !is_dotted(name) {
        return end;
    }
    let prefix = b"../".repeat(dots.saturating_sub(1));
    if dots == 0 {
        if name.is_empty() {
            return end;
        }
        absolute_with_parents(name, found);
    } else if !name.is_empty() {
        found.push(local(
            module,
            module_tries(Base::File, &prefix, name),
            Mode::Listed,
            Some(Language::Python),
        ));
    }
    for n in imported_names(&t[list_start..end]) {
        if found.len() > MAX_CANDIDATES {
            break;
        }
        if n.iter().any(|&c| c >= 0x80) {
            found.push(dynamic(n));
            continue;
        }
        if !is_ident(n) {
            continue;
        }
        let mut text = module.to_vec();
        let mut sub = name.to_vec();
        if !name.is_empty() {
            text.push(b'.');
            sub.push(b'.');
        }
        text.extend_from_slice(n);
        sub.extend_from_slice(n);
        if !expandable(&sub) {
            found.push(dynamic(&text));
            continue;
        }
        found.push(if dots == 0 {
            absolute_module(&sub, Mode::Silent)
        } else {
            local(
                &text,
                module_tries(Base::File, &prefix, &sub),
                Mode::Silent,
                Some(Language::Python),
            )
        });
    }
    end
}

/// Calls that load code by a computed name.
const PY_DYNAMIC: [&[u8]; 7] = [
    b"addsitedir(",
    b"import_module(",
    b"__import__(",
    b"run_path(",
    b"run_module(",
    b"spec_from_file_location(",
    b"SourceFileLoader(",
];

fn find_all<'a>(hay: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let mut from = 0;
    std::iter::from_fn(move || {
        if needle.is_empty() || from > hay.len() {
            return None;
        }
        let p = hay[from..]
            .windows(needle.len())
            .position(|w| w == needle)?;
        let at = from + p;
        from = at + 1;
        Some(at)
    })
}

/// The call text starting at `start` whose `(` is at `open`: up to the matching `)`, the end of
/// the text, or [`MAX_DYNAMIC_TEXT`].
fn call_text(line: &[u8], start: usize, open: usize) -> &[u8] {
    let line = &line[..line.len().min(start.saturating_add(MAX_DYNAMIC_TEXT))];
    let start = start.min(line.len());
    let end = skip_nested(line, open.min(line.len()), b'(', b')').clamp(start, line.len());
    &line[start..end]
}

fn python_candidates(t: &[u8], out: &mut Out) {
    let mut found: Vec<(usize, Candidate)> = Vec::new();
    let mut stmt: Vec<Candidate> = Vec::new();
    // Statements.
    let mut i = 0;
    while i < t.len() && found.len() <= MAX_CANDIDATES {
        let kw: &[u8] = if t[i..].starts_with(b"import") {
            b"import"
        } else if t[i..].starts_with(b"from") {
            b"from"
        } else {
            i += 1;
            continue;
        };
        let after = i + kw.len();
        let boundary = (i == 0 || !(py_ident_byte(t[i - 1]) || t[i - 1] == b'.'))
            && t.get(after)
                .is_some_and(|&c| c.is_ascii_whitespace() || c == b'\\' || c == b'(');
        if !boundary || !statement_start(t, i) {
            i = after;
            continue;
        }
        let next = if kw == b"import" {
            python_import(t, i, after, &mut stmt)
        } else {
            python_from(t, i, after, &mut stmt)
        };
        found.extend(stmt.drain(..).map(|c| (i, c)));
        i = next.max(after);
    }
    // Calls that load by a computed name, line by line.
    let mut offset = 0;
    for line in t.split(|&c| c == b'\n') {
        if found.len() > 2 * MAX_CANDIDATES {
            break;
        }
        // `exec(`, `eval(`, `compile(` (not `re.compile(` or `literal_eval(`), and `sys.path`
        // edits, which change what every later import loads.
        for pat in [&b"exec("[..], b"eval(", b"compile(", b"sys.path"] {
            for p in find_all(line, pat) {
                if p > 0 && (py_ident_byte(line[p - 1]) || line[p - 1] == b'.') {
                    continue;
                }
                let text = if pat == b"sys.path" {
                    &line[p..line.len().min(p + MAX_DYNAMIC_TEXT)]
                } else {
                    call_text(line, p, p + pat.len() - 1)
                };
                found.push((offset + p, dynamic(text.trim_ascii_end())));
            }
        }
        for pat in PY_DYNAMIC {
            for p in find_all(line, pat) {
                let mut start = p;
                while start > 0
                    && (line[start - 1].is_ascii_alphanumeric()
                        || matches!(line[start - 1], b'_' | b'.'))
                    && p - start < MAX_DYNAMIC_TEXT
                {
                    start -= 1;
                }
                let open = p + pat.len() - 1;
                found.push((offset + start, dynamic(call_text(line, start, open))));
            }
        }
        offset += line.len() + 1;
    }
    found.sort_by_key(|(p, _)| *p);
    for (_, c) in found {
        out.push(c);
    }
}

// ---- JavaScript and TypeScript ----------------------------------------------------------------

/// Node's built-in specifiers (`require('module').builtinModules` of Node 22, subpaths
/// included), matched exactly: `test` is a builtin only as `node:test`, and `fs/evil` or `fs/`
/// load a package.
const NODE_BUILTINS: &str = "_http_agent _http_client _http_common _http_incoming _http_outgoing _http_server _stream_duplex _stream_passthrough _stream_readable _stream_transform _stream_wrap _stream_writable _tls_common _tls_wrap assert assert/strict async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns dns/promises domain events fs fs/promises http http2 https inspector inspector/promises module net os path path/posix path/win32 perf_hooks process punycode querystring readline readline/promises repl stream stream/consumers stream/promises stream/web string_decoder sys timers timers/promises tls trace_events tty url util util/types v8 vm wasi worker_threads zlib";

/// The installed-package name a bare specifier loads, or `None` for a builtin.
fn js_package(spec: &[u8]) -> Option<Vec<u8>> {
    if spec.starts_with(b"node:") || spec.starts_with(b"bun:") {
        return None;
    }
    let mut parts = spec.splitn(3, |&c| c == b'/');
    let first = parts.next().unwrap_or(b"");
    let top: Vec<u8> = if first.starts_with(b"@") {
        match parts.next() {
            Some(second) => [first, b"/", second].concat(),
            None => first.to_vec(),
        }
    } else if first.contains(&b':') {
        // `npm:x`, `jsr:x`, `https://…`: the whole specifier says what it is.
        spec.to_vec()
    } else {
        first.to_vec()
    };
    let builtin = NODE_BUILTINS.split(' ').any(|b| b.as_bytes() == spec);
    (!builtin).then_some(top)
}

fn js_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

/// The longest white space and comments skipped before a specifier; past it the specifier is
/// taken as absent and the load is listed `dynamic`.
const MAX_SKIP: usize = 4096;

/// A JavaScript file with the positions of its newlines and `*/`, so a comment's end is found by
/// binary search (a hostile file of unclosed comments stays linear).
struct Js<'a> {
    t: &'a [u8],
    newlines: Vec<usize>,
    closes: Vec<usize>,
}

impl<'a> Js<'a> {
    fn new(t: &'a [u8]) -> Self {
        Js {
            t,
            newlines: t
                .iter()
                .enumerate()
                .filter(|(_, c)| **c == b'\n')
                .map(|(i, _)| i)
                .collect(),
            closes: t
                .windows(2)
                .enumerate()
                .filter(|(_, w)| *w == b"*/")
                .map(|(i, _)| i)
                .collect(),
        }
    }

    fn next_in(list: &[usize], from: usize) -> Option<usize> {
        let k = list.partition_point(|&p| p < from);
        list.get(k).copied()
    }

    /// Skips white space and comments from `i`, at most [`MAX_SKIP`] bytes; `None` past it.
    fn skip_ws(&self, start: usize) -> Option<usize> {
        let t = self.t;
        let mut i = start;
        loop {
            while i < t.len() && t[i].is_ascii_whitespace() && i - start <= MAX_SKIP {
                i += 1;
            }
            if i - start > MAX_SKIP {
                return None;
            }
            let rest = t.get(i..).unwrap_or(&[]);
            if rest.starts_with(b"//") {
                i = Self::next_in(&self.newlines, i).unwrap_or(t.len());
            } else if rest.starts_with(b"/*") {
                i = Self::next_in(&self.closes, i + 2).map_or(t.len(), |p| p + 2);
            } else {
                return Some(i);
            }
            if i - start > MAX_SKIP {
                return None;
            }
        }
    }
}

/// A string literal at `t[i]`.
struct JsString {
    content: Vec<u8>,
    end: usize,
    /// A template with a substitution, or any escape: not a literal pp can name.
    computed: bool,
}

/// `None` when `t[i]` is not a quote or the literal does not close on its line.
fn js_string(t: &[u8], i: usize) -> Option<JsString> {
    let q = *t.get(i)?;
    if !matches!(q, b'"' | b'\'' | b'`') {
        return None;
    }
    let mut j = i + 1;
    let mut s = Vec::new();
    let mut escaped = false;
    while j < t.len() {
        match t[j] {
            c if c == q => {
                let subst = q == b'`' && s.windows(2).any(|w| w == b"${");
                return Some(JsString {
                    content: s,
                    end: j + 1,
                    computed: subst || escaped,
                });
            }
            b'\n' if q != b'`' => return None,
            b'\\' if j + 1 < t.len() => {
                escaped = true;
                s.push(t[j + 1]);
                j += 2;
            }
            c => {
                s.push(c);
                j += 1;
            }
        }
    }
    None
}

fn js_relative(spec: &[u8]) -> bool {
    spec.starts_with(b"./")
        || spec.starts_with(b"../")
        || spec.starts_with(b"/")
        || spec == b"."
        || spec == b".."
}

const JS_EXTS: [&[u8]; 8] = [
    b".js", b".mjs", b".cjs", b".ts", b".mts", b".cts", b".jsx", b".tsx",
];

fn js_tries(spec: &[u8]) -> Vec<Try> {
    let mut rels: Vec<Vec<u8>> = vec![spec.to_vec()];
    for (from, to) in [
        (&b".js"[..], &[&b".ts"[..], b".tsx"][..]),
        (b".mjs", &[b".mts"]),
        (b".cjs", &[b".cts"]),
        (b".jsx", &[b".tsx"]),
    ] {
        if let Some(stem) = spec.strip_suffix(from) {
            for t in to {
                rels.push([stem, t].concat());
            }
        }
    }
    for e in JS_EXTS.iter().chain([&&b".json"[..]]) {
        rels.push([spec, e].concat());
    }
    for e in JS_EXTS {
        rels.push([spec, b"/index", e].concat());
    }
    rels.into_iter().map(|r| at(Base::File, &r)).collect()
}

/// A literal specifier: followed when relative, listed as a package when bare.
fn js_literal(spec: &[u8]) -> Option<Candidate> {
    if js_relative(spec) {
        return Some(local(spec, js_tries(spec), Mode::Listed, None));
    }
    js_package(spec).map(|top| outside(&top))
}

/// `require(` or `import(` at `kw`, with `(` at `open`.
fn js_call(js: &Js<'_>, kw: usize, open: usize) -> Option<Candidate> {
    let t = js.t;
    if let Some(i) = js.skip_ws(open + 1)
        && let Some(s) = js_string(t, i)
    {
        let next = js.skip_ws(s.end).and_then(|e| t.get(e)).copied();
        if !s.computed && matches!(next, Some(b')') | Some(b',')) {
            return js_literal(&s.content);
        }
    }
    Some(dynamic(call_text(t, kw, open)))
}

fn js_candidates(t: &[u8], out: &mut Out) {
    let js = Js::new(t);
    let mut i = 0;
    while i < t.len() && !out.full() {
        let prev = (i > 0).then(|| t[i - 1]);
        let kw: &[u8] = if prev.is_some_and(js_ident) {
            b""
        } else if t[i..].starts_with(b"require") {
            // `module.require(…)` and `process.mainModule.require(…)` load too.
            b"require"
        } else if prev == Some(b'.') {
            b""
        } else if t[i..].starts_with(b"import") {
            b"import"
        } else if t[i..].starts_with(b"from") {
            b"from"
        } else {
            b""
        };
        let end = i + kw.len();
        if kw.is_empty() || t.get(end).is_some_and(|&c| js_ident(c)) {
            i += 1;
            continue;
        }
        let Some(j) = js.skip_ws(end) else {
            // A comment too long to skip: the specifier is not seen, so the load is listed.
            out.push(dynamic(&t[i..t.len().min(i + 64)]));
            i = end;
            continue;
        };
        if t.get(j) == Some(&b'(') && kw != b"from" {
            if let Some(c) = js_call(&js, i, j) {
                out.push(c);
            }
        } else if kw != b"require"
            && let Some(s) = js_string(t, j)
        {
            if s.computed {
                out.push(dynamic(&t[j..s.end]));
            } else if let Some(c) = js_literal(&s.content) {
                out.push(c);
            }
        }
        i = end;
    }
}

// ---- task runner files ---------------------------------------------------------------------------

fn has_glob_or_var(w: &[u8]) -> bool {
    w.iter()
        .any(|c| matches!(c, b'$' | b'*' | b'?' | b'[' | b'`'))
        || w.windows(2).any(|p| p == b"{{")
}

/// `NAME = value` in a makefile (also `export NAME := …` and `target: NAME = …`), for the names
/// that decide what a recipe runs.
fn make_setting(line: &[u8], st: &ShState, out: &mut Out) {
    let mut words = line
        .split(u8::is_ascii_whitespace)
        .filter(|w| !w.is_empty() && !matches!(*w, b"override" | b"export"));
    if words.next() == Some(b"define")
        && words
            .next()
            .is_some_and(|n| [&b"PATH"[..], b"SHELL", b".SHELLFLAGS", b"BASH_ENV"].contains(&n))
    {
        out.push(dynamic(line.trim_ascii()));
        return;
    }
    let Some(eq) = line.iter().position(|&c| c == b'=') else {
        return;
    };
    let left = line[..eq].trim_ascii_end();
    let added = left.ends_with(b"+");
    let name = left
        .strip_suffix(b"::")
        .or_else(|| left.strip_suffix(b":"))
        .or_else(|| left.strip_suffix(b"?"))
        .or_else(|| left.strip_suffix(b"+"))
        .or_else(|| left.strip_suffix(b"!"))
        .unwrap_or(left)
        .trim_ascii_end()
        .rsplit(|c| c.is_ascii_whitespace() || *c == b':')
        .next()
        .unwrap_or(b"");
    let value = line[eq + 1..].trim_ascii();
    let comment = find_all(value, b" #").next().unwrap_or(value.len());
    let value = value[..comment].trim_ascii();
    let listed = match name {
        b"PATH" => {
            // `$(PATH)` is make's spelling of `$PATH`; a `~` is a plain character.
            let mut text = value.to_vec();
            for (make, shell) in [(&b"$(PATH)"[..], &b"${PATH}"[..]), (b"$(HOME)", b"${HOME}")] {
                text = replace(&text, make, shell);
            }
            let w = Word {
                raw: [b"PATH=", text.as_slice()].concat(),
                value: text.clone(),
                ..Word::default()
            };
            // make exports `$$HOME` as it is written.
            let literal = find_all(value, b"$$").next().is_some();
            if !literal {
                search_path(name, &text, added, true, &w, st, out);
            }
            literal
        }
        b"SHELL" => {
            let mut words = value
                .split(u8::is_ascii_whitespace)
                .filter(|w| !w.is_empty());
            let first = words.next().unwrap_or(b"");
            let shell = if first == b"/usr/bin/env" {
                words.next().unwrap_or(b"")
            } else {
                first
            };
            if !shell.contains(&b'/') {
                out.push(beside_program(shell));
            }
            let system = !shell.contains(&b'/') || on_system_path(parent(shell, b"/"));
            !(system
                && language_of_interpreter(basename(shell)) == Some(Language::Shell)
                && words.all(plain_shell_flag))
        }
        b".SHELLFLAGS" => !value
            .split(u8::is_ascii_whitespace)
            .all(|w| w.is_empty() || plain_shell_flag(w)),
        b"BASH_ENV" => !value.is_empty(),
        _ => false,
    };
    if listed {
        out.push(dynamic(line.trim_ascii()));
    }
}

/// `-euxo`, `pipefail`, `-c`: an option of a shell that names no file.
fn plain_shell_flag(w: &[u8]) -> bool {
    w == b"pipefail"
        || w.strip_prefix(b"-")
            .is_some_and(|f| f.iter().all(|c| b"abcefhkmnoptuvxBCEHPT".contains(c)))
}

fn replace(text: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(text[i]);
            i += 1;
        }
    }
    out
}

fn make_candidates(text: &[u8], out: &mut Out) {
    let mut st = ShState::default();
    for (_, line) in logical_lines(text) {
        if out.full() {
            return;
        }
        for p in find_all(&line, b"$(shell").chain(find_all(&line, b"${shell")) {
            out.push(dynamic(call_text(&line, p, p + 1)));
        }
        if let Some(recipe) = line.strip_prefix(b"\t") {
            let n = recipe
                .iter()
                .take_while(|c| matches!(c, b'@' | b'-' | b'+'))
                .count();
            shell_line_candidates(&recipe[n..], &mut st, 0, 0, out);
            continue;
        }
        // `targets: prerequisites ; recipe`.
        if let Some(colon) = line.iter().position(|&c| c == b':')
            && line.get(colon + 1) != Some(&b'=')
            && let Some(semi) = line[colon..].iter().position(|&c| c == b';')
        {
            shell_line_candidates(&line[colon + semi + 1..], &mut st, 0, 0, out);
            continue;
        }
        make_setting(&line, &st, out);
        let mut words = line
            .split(|c| c.is_ascii_whitespace())
            .filter(|w| !w.is_empty());
        let mode = match words.next() {
            Some(b"include") => Mode::Listed,
            Some(b"-include" | b"sinclude") => Mode::Silent,
            _ => continue,
        };
        for w in words {
            if w.starts_with(b"#") {
                break;
            }
            out.push(if has_glob_or_var(w) {
                dynamic(w)
            } else {
                local(
                    w,
                    vec![at(Base::Cwd, w)],
                    mode.clone(),
                    Some(Language::Make),
                )
            });
        }
    }
}

fn unquote(v: &[u8]) -> &[u8] {
    if v.len() >= 2 && (v[0] == b'"' || v[0] == b'\'') && v[v.len() - 1] == v[0] {
        &v[1..v.len() - 1]
    } else {
        v
    }
}

fn trim_start(b: &[u8]) -> &[u8] {
    let n = b.iter().take_while(|c| c.is_ascii_whitespace()).count();
    &b[n..]
}

fn just_candidates(text: &[u8], out: &mut Out) {
    let mut st = ShState::default();
    for (_, line) in logical_lines(text) {
        if out.full() {
            return;
        }
        if line.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
            let body = trim_start(&line);
            let n = body.iter().take_while(|c| matches!(c, b'@' | b'-')).count();
            shell_line_candidates(&body[n..], &mut st, 0, 0, out);
            continue;
        }
        // `export PATH := …`, `set shell := ["./x"]`.
        if line.starts_with(b"export PATH")
            || line.starts_with(b"export BASH_ENV")
            || (line.starts_with(b"set shell") && find_all(&line, b"./").next().is_some())
        {
            out.push(dynamic(line.trim_ascii()));
            continue;
        }
        let (mode, rest) = if let Some(r) = line.strip_prefix(b"import?") {
            (Mode::Silent, r)
        } else if let Some(r) = line.strip_prefix(b"import") {
            (Mode::Listed, r)
        } else {
            continue;
        };
        let path = unquote(trim_start(rest).trim_ascii_end());
        if path.is_empty() {
            continue;
        }
        out.push(if has_glob_or_var(path) {
            dynamic(path)
        } else {
            local(path, vec![at(Base::Cwd, path)], mode, Some(Language::Just))
        });
    }
}

/// Every line of a Taskfile that is not a `key: value` pair (block scalars, list items) is read as
/// shell, and so are the values of `cmd:` and `sh:`; a value naming a `.yml` is an include.
fn taskfile_candidates(text: &[u8], out: &mut Out) {
    let mut st = ShState::default();
    for (_, line) in logical_lines(text) {
        if out.full() {
            return;
        }
        let mut s = trim_start(&line);
        if let Some(r) = s.strip_prefix(b"- ") {
            s = trim_start(r);
        } else if s == b"-" {
            continue;
        }
        let colon = s.iter().position(|&c| c == b':');
        let key_value = colon.filter(|&p| {
            p > 0
                && s[..p]
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
                && s.get(p + 1).is_none_or(|c| c.is_ascii_whitespace())
        });
        let (key, value): (Option<&[u8]>, &[u8]) = match key_value {
            Some(p) => (
                Some(&s[..p]),
                unquote(trim_start(&s[p + 1..]).trim_ascii_end()),
            ),
            None => (None, unquote(s.trim_ascii_end())),
        };
        let block_marker = value.first().is_some_and(|c| matches!(c, b'|' | b'>'))
            && value[1..]
                .iter()
                .all(|c| matches!(c, b'-' | b'+') || c.is_ascii_digit());
        if value.is_empty() || block_marker || value.starts_with(b"#") {
            continue;
        }
        // A flow sequence: each item is a command.
        if let Some(inner) = value.strip_prefix(b"[") {
            let inner = inner.strip_suffix(b"]").unwrap_or(inner);
            for item in inner.split(|&c| c == b',') {
                let item = unquote(trim_start(item).trim_ascii_end());
                if !item.is_empty() {
                    shell_line_candidates(item, &mut st, 0, 0, out);
                }
            }
            continue;
        }
        if key.is_some() && (value.ends_with(b".yml") || value.ends_with(b".yaml")) {
            out.push(if has_glob_or_var(value) {
                dynamic(value)
            } else {
                local(
                    value,
                    vec![at(Base::Cwd, value)],
                    Mode::Silent,
                    Some(Language::Taskfile),
                )
            });
        } else if key.is_none() || matches!(key, Some(b"cmd" | b"sh")) {
            shell_line_candidates(value, &mut st, 0, 0, out);
        }
    }
}

/// A JSON string at `t[i]` (which must be `"`), decoded: (bytes, index after it).
fn json_string(t: &[u8], i: usize) -> Option<(Vec<u8>, usize)> {
    if t.get(i) != Some(&b'"') {
        return None;
    }
    let mut j = i + 1;
    let mut out = Vec::new();
    let mut units: Vec<u16> = Vec::new();
    let flush_units = |units: &mut Vec<u16>, out: &mut Vec<u8>| {
        for ch in char::decode_utf16(units.drain(..)) {
            let ch = ch.unwrap_or(char::REPLACEMENT_CHARACTER);
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    };
    while j < t.len() {
        match t[j] {
            b'"' => {
                flush_units(&mut units, &mut out);
                return Some((out, j + 1));
            }
            b'\\' => {
                let e = *t.get(j + 1)?;
                if e == b'u' {
                    let hex = std::str::from_utf8(t.get(j + 2..j + 6)?).ok()?;
                    units.push(u16::from_str_radix(hex, 16).ok()?);
                    j += 6;
                    continue;
                }
                flush_units(&mut units, &mut out);
                out.push(match e {
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'r' => b'\r',
                    b'b' => 8,
                    b'f' => 12,
                    other => other,
                });
                j += 2;
            }
            c => {
                flush_units(&mut units, &mut out);
                out.push(c);
                j += 1;
            }
        }
    }
    None
}

/// The index after the JSON value at `t[i]` (string, object, array or scalar), or `None`.
fn skip_json_value(t: &[u8], i: usize) -> Option<usize> {
    match t.get(i)? {
        b'"' => json_string(t, i).map(|(_, e)| e),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            while j < t.len() {
                match t[j] {
                    b'"' => {
                        j = json_string(t, j)?.1;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return Some(j + 1);
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            None
        }
        _ => {
            let n = t[i..]
                .iter()
                .position(|c| matches!(c, b',' | b'}' | b']') || c.is_ascii_whitespace())
                .unwrap_or(t.len() - i);
            Some(i + n.max(1))
        }
    }
}

/// Every `"scripts"` object's string values, read as shell (a non-string value is skipped). At
/// most 64 such objects are read.
fn json_ws(t: &[u8], mut i: usize) -> usize {
    while i < t.len() && t[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn package_json_candidates(t: &[u8], out: &mut Out) {
    let mut st = ShState::default();
    let found: Vec<usize> = find_all(t, b"\"scripts\"").take(65).collect();
    if found.len() > 64 {
        out.push(Candidate::Unresolved {
            text: b"\"scripts\"".to_vec(),
            why: Why::Count,
        });
    }
    for k in found.into_iter().take(64) {
        let mut i = json_ws(t, k + b"\"scripts\"".len());
        if t.get(i) != Some(&b':') {
            continue;
        }
        i = json_ws(t, i + 1);
        if t.get(i) != Some(&b'{') {
            continue;
        }
        i = json_ws(t, i + 1);
        while let Some((_, after_key)) = json_string(t, i) {
            if out.full() {
                return;
            }
            i = json_ws(t, after_key);
            if t.get(i) != Some(&b':') {
                break;
            }
            i = json_ws(t, i + 1);
            if let Some((value, after)) = json_string(t, i) {
                for (_, line) in logical_lines(&value) {
                    shell_line_candidates(&line, &mut st, 0, 0, out);
                }
                i = after;
            } else {
                match skip_json_value(t, i) {
                    Some(after) => i = after,
                    None => break,
                }
            }
            i = json_ws(t, i);
            if t.get(i) != Some(&b',') {
                break;
            }
            i = json_ws(t, i + 1);
        }
    }
}

// ---- following -------------------------------------------------------------------------------------

/// A file the follower starts from (the program or an argument, already read by the caller).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    /// The path as used.
    pub path: Vec<u8>,
    /// Its `realpath`.
    pub real: Vec<u8>,
    /// Its bytes. A root with an executable header is not parsed.
    pub bytes: Vec<u8>,
    /// The language the program runs it as (the interpreter's family, see
    /// [`language_of_interpreter`]), if known. The root is read in this language as well as in
    /// those its shebang and name say.
    pub hint: Option<Language>,
}

/// What [`ImportFs::read`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FsRead {
    /// A regular file, read whole: its bytes and its owner-execute bit.
    File { bytes: Vec<u8>, executable: bool },
    /// A regular file larger than the limit given; not read.
    TooLarge,
    /// Not a regular file, gone, or not readable as exactly its size.
    Unreadable,
}

/// The file system as the follower sees it. [`RealFs`] is the real one; the caller may wrap it
/// (to hash what it reads, or to stop at a deadline).
pub trait ImportFs {
    /// The canonical path, or `None` when `path` does not resolve.
    fn realpath(&self, path: &Path) -> Option<PathBuf>;
    /// Whether the resolved `real` is a regular file.
    fn is_file(&self, real: &Path) -> bool;
    /// Whether the resolved `real` is a directory.
    fn is_dir(&self, real: &Path) -> bool {
        fs::symlink_metadata(real).is_ok_and(|m| m.is_dir())
    }
    /// Whether the resolved `real` is a file `PATH` finds: a regular one someone may execute.
    fn is_program(&self, real: &Path) -> bool {
        fs::symlink_metadata(real).is_ok_and(|m| m.is_file() && mode(&m) & 0o111 != 0)
    }
    /// Reads the regular file `real` if it is at most `max` bytes.
    fn read(&self, real: &Path, max: u64) -> FsRead;
    /// Whether `path`'s directory holds an entry named exactly `path`'s last component (byte for
    /// byte). On a case-insensitive volume `realpath` also resolves a name that differs only in
    /// case; this tells the two apart, so the follower records the name on disk.
    fn entry_named(&self, path: &Path) -> bool;
}

/// The real file system: `realpath(3)`, and a read through an `O_NOFOLLOW | O_NONBLOCK`
/// descriptor that must be the regular file `lstat` saw and must read as exactly its size.
#[derive(Clone, Copy, Debug, Default)]
pub struct RealFs;

impl ImportFs for RealFs {
    fn realpath(&self, path: &Path) -> Option<PathBuf> {
        fs::canonicalize(path).ok()
    }

    fn is_file(&self, real: &Path) -> bool {
        fs::symlink_metadata(real).is_ok_and(|m| m.is_file())
    }

    fn read(&self, real: &Path, max: u64) -> FsRead {
        let Ok(stat) = fs::symlink_metadata(real) else {
            return FsRead::Unreadable;
        };
        if !stat.is_file() {
            return FsRead::Unreadable;
        }
        if stat.len() > max {
            return FsRead::TooLarge;
        }
        let Some(file) = open_as_seen(real, &stat) else {
            return FsRead::Unreadable;
        };
        let mut bytes = Vec::new();
        match file.take(stat.len() + 1).read_to_end(&mut bytes) {
            Ok(n) if n as u64 == stat.len() => FsRead::File {
                bytes,
                executable: mode(&stat) & 0o100 != 0,
            },
            _ => FsRead::Unreadable,
        }
    }

    fn entry_named(&self, path: &Path) -> bool {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return true;
        };
        let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
        match fs::read_dir(dir) {
            Ok(entries) => entries.flatten().any(|e| e.file_name() == name),
            // Unlistable: keep the name as used (nothing better is known).
            Err(_) => true,
        }
    }
}

/// A followed import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    /// The path as used: the base joined to the literal (no normalisation).
    pub path: Vec<u8>,
    /// Its `realpath`.
    pub real: Vec<u8>,
    /// The bytes read (the caller hashes these: one read).
    pub bytes: Vec<u8>,
    pub executable: bool,
    /// 1 for a root's import, up to [`MAX_DEPTH`].
    pub depth: u8,
    /// The first language it was read in ([`Language::Unknown`] if none).
    pub language: Language,
    /// Binary by [`is_binary`]. Read anyway unless it has an executable header (SR-D33).
    pub binary: bool,
}

/// An import not followed, with why.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unresolved {
    /// The path as used; for [`Why::Dynamic`] the text as written; for an installed package its
    /// top-level name.
    pub path: Vec<u8>,
    pub why: Why,
}

/// What [`follow`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FollowResult {
    /// In the order found (breadth first, each file's candidates in text order).
    pub imports: Vec<Import>,
    /// Sorted by (path bytes, why word), unique.
    pub unresolved: Vec<Unresolved>,
}

/// `full` with its last component replaced by `real`'s when the directory has no entry named
/// exactly as `full` and the two names differ only in ASCII case: on a case-insensitive volume a
/// try such as `makefile` finds `Makefile`, and the name bound and shown is the one on disk.
/// Any other difference (a symlink to another name) keeps `full`, the name the loader opens.
fn name_on_disk(fs: &dyn ImportFs, full: Vec<u8>, real: &Path) -> Vec<u8> {
    let Some(on_disk) = real.file_name().map(|n| n.as_bytes()) else {
        return full;
    };
    let cut = full.iter().rposition(|&c| c == b'/').map_or(0, |i| i + 1);
    let used = &full[cut..];
    if used == on_disk || !used.eq_ignore_ascii_case(on_disk) || fs.entry_named(path_of(&full)) {
        return full;
    }
    let mut out = full[..cut].to_vec();
    out.extend_from_slice(on_disk);
    out
}

fn bytes_of(p: &Path) -> Vec<u8> {
    p.as_os_str().as_bytes().to_vec()
}

fn path_of(b: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(b))
}

/// `base + "/" + rel`, or `rel` alone when absolute (no normalisation, as for arguments).
pub(crate) fn join(base: &[u8], rel: &[u8]) -> Vec<u8> {
    if rel.starts_with(b"/") {
        return rel.to_vec();
    }
    let mut out = base.to_vec();
    if !out.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(rel);
    out
}

/// The directory part of a path as used (`cwd` when it has none).
fn parent<'a>(path: &'a [u8], cwd: &'a [u8]) -> &'a [u8] {
    match path.iter().rposition(|&c| c == b'/') {
        Some(0) => b"/",
        Some(i) => &path[..i],
        None => cwd,
    }
}

/// The languages a file is read in: its shebang's, its name's (path as used, then real path),
/// and the hint; each once, in that order.
fn languages(path: &[u8], real: &[u8], bytes: &[u8], hint: Option<Language>) -> Vec<Language> {
    let mut out = Vec::new();
    for l in [
        shebang_language(bytes),
        name_language(path),
        name_language(real),
        hint,
    ]
    .into_iter()
    .flatten()
    {
        if !out.contains(&l) {
            out.push(l);
        }
    }
    out
}

/// The candidates of a file read in each of `langs`.
fn candidates_in(langs: &[Language], bytes: &[u8]) -> Vec<Candidate> {
    langs
        .iter()
        .flat_map(|&l| all_candidates(l, bytes))
        .collect()
}

/// An opportunistic word waiting for every other load to be resolved.
struct Deferred {
    /// Each try joined to its base.
    fulls: Vec<Vec<u8>>,
    depth: u8,
    code: bool,
    hint: Option<Language>,
    /// Where the word's command runs.
    dir: Vec<u8>,
    moves: bool,
}

struct Pending {
    /// The importing file's path as used (empty for the runner's virtual parent).
    path: Vec<u8>,
    depth: u8,
    start: Start,
    read: Reading,
    /// This file, or one that sources it, changes directory with a resolved `cd`.
    moves: bool,
}

/// What is known of how `pp run` starts the script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// Nothing: every `cd` is listed, and so is every relative path after one.
    Unknown,
    /// One shell script, run by a shell that starts in `cwd` with nothing in its environment or
    /// options that changes what `cd` does.
    Shell,
    /// The same, and the shell is bash (`BASH_SOURCE` names the script).
    Bash,
}

/// How the run starts, for [`follow_with`].
#[derive(Clone, Debug)]
pub struct Began {
    pub entry: Entry,
    /// The directory pp puts first on the child's `PATH`, unless it is a system one: a bare
    /// command word may be a program there.
    pub program_dir: Option<Vec<u8>>,
    /// The user's home directory, when pp's `HOME` looks like one.
    pub home: Option<Vec<u8>>,
}

impl From<Entry> for Began {
    fn from(entry: Entry) -> Self {
        Began {
            entry,
            program_dir: None,
            home: None,
        }
    }
}

impl Began {
    /// A run of `program`, an absolute path, with pp's own `HOME`.
    pub fn at(entry: Entry, program: &[u8], home: Option<&[u8]>) -> Self {
        let dir = parent(program, b"/").to_vec();
        // The agent sets pp's `HOME`: only one where users' homes are, that others cannot write
        // (`/home/Shared`), is taken for theirs.
        let users = |h: &&[u8]| {
            use std::os::unix::fs::MetadataExt;
            (matches!(parent(h, b"/"), b"/Users" | b"/home") && h.len() > parent(h, b"/").len() + 1
                || matches!(*h, b"/root" | b"/var/root"))
                && std::fs::metadata(path_of(h)).is_ok_and(|m| m.is_dir() && m.mode() & 0o022 == 0)
        };
        Began {
            entry,
            program_dir: (!on_system_path(&dir)).then_some(dir),
            home: home.filter(users).map(<[u8]>::to_vec),
        }
    }
}

/// Where the run's files are, and the user's own.
struct Places<'a> {
    fs: &'a dyn ImportFs,
    /// The roots, resolved.
    dirs: &'a [PathBuf],
    home: Option<&'a [u8]>,
}

impl Places<'_> {
    fn under_roots(&self, full: &[u8]) -> bool {
        let under = |p: &Path| self.dirs.iter().any(|d| p.starts_with(d));
        under(path_of(&normalise(full)))
            || self
                .fs
                .realpath(path_of(full))
                .is_some_and(|real| under(&real))
    }

    /// Whether `full` is where installed programs live: a system directory, or one of the tool
    /// directories in the user's home (`~/.local/bin`, `~/go/bin`, `~/bin`). Never under the
    /// roots, but for a root that holds the home itself.
    fn installed(&self, full: &[u8]) -> bool {
        let full = normalise(full);
        if let Some(home) = self.home
            && let Ok(rest) = path_of(&full).strip_prefix(path_of(home))
        {
            let tools = rest.components().next().is_some_and(|c| {
                let c = c.as_os_str().as_bytes();
                c.starts_with(b".") || [&b"bin"[..], b"go", b"Library"].contains(&c)
            });
            let inside = |p: &Path| {
                self.dirs
                    .iter()
                    .any(|d| p.starts_with(d) && !path_of(home).starts_with(d))
            };
            return tools
                && !inside(path_of(&full))
                && !self
                    .fs
                    .realpath(path_of(&full))
                    .is_some_and(|real| inside(&real));
        }
        let system = [
            &b"/usr"[..],
            b"/opt",
            b"/bin",
            b"/sbin",
            b"/System/Library",
            b"/System/Cryptexes",
            b"/Library/Apple",
            b"/Library/Developer",
            b"/Library/Frameworks",
            b"/Library/Java",
            b"/Library/TeX",
            b"/nix/store",
            b"/snap",
        ]
        .iter()
        .any(|s| path_of(&full).starts_with(path_of(s)));
        system && !self.under_roots(&full)
    }
}

/// What a file's `#!` line runs, read as a command; and its interpreter when that is under the
/// roots, whatever it links to.
fn interpreter_items(bytes: &[u8], cwd: &[u8], places: &Places<'_>) -> Vec<Item> {
    let line = bytes.split(|&c| c == b'\n').next().unwrap_or(bytes);
    let Some(rest) = line.strip_prefix(b"#!") else {
        return Vec::new();
    };
    let rewrites = rest.iter().any(|c| b"'\"\\$".contains(c));
    let words: Vec<Word> = rest[..rest.len().min(MAX_PATH)]
        .split(u8::is_ascii_whitespace)
        // `env -S` only splits the words already split here, unless there is something else to do.
        .filter(|w| !w.is_empty() && (*w != b"-S" || rewrites))
        .map(|w| Word {
            value: w.to_vec(),
            raw: w.to_vec(),
            ..Word::default()
        })
        .collect();
    let mut out = Out::default();
    if let Some(first) = words.first() {
        let full = normalise(&join(cwd, &first.value));
        let real = places.fs.realpath(path_of(&full));
        // A virtualenv's `python` is a link to an installed one.
        let linked = real.as_ref().is_some_and(|r| {
            let r = bytes_of(r);
            interpreter(basename(&r)).is_some() && places.installed(&r)
        });
        if !places.under_roots(&full) {
            if !linked && !places.installed(&full) {
                out.push(outside(&full));
            }
        } else if !linked {
            out.push(local(
                &full,
                vec![at(Base::Cwd, &full)],
                Mode::Silent,
                Some(Language::Shell),
            ));
        }
    }
    command_candidates(&words, &mut ShState::default(), 0, &mut out);
    out.finish()
        .into_iter()
        .map(|c| Item::Load { c, dir: 0 })
        .collect()
}

/// How a file starts: read once for each.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Start {
    /// The directory, as the shell names it.
    dir: Vec<u8>,
    /// The path it is run by (its `$0`), for a `known` start.
    name: Vec<u8>,
    /// Run by a shell of its own that nothing before it could have changed, so that its `cd`s
    /// can be resolved.
    known: bool,
    bash: bool,
    /// Sourced by a script that changes directory, so checked with [`unsettles`].
    into_moving: bool,
}

/// How a script loads one of its files.
#[derive(Clone, Copy)]
struct How {
    sourced: bool,
    /// Run by its `#!` line or by bash.
    bash: bool,
    /// The command is exactly the file and its arguments, or a [`plain_shell`] and those.
    plain: bool,
}

enum Item {
    Load { c: Candidate, dir: usize },
    Cd(shell_dirs::Chdir),
}

/// A file's loads, in its languages.
#[derive(Default)]
struct Reading {
    items: Vec<Item>,
    /// By the text of the candidate; only for a script [`shell_dirs`] read whole.
    how: HashMap<Vec<u8>, How>,
    /// [`shell_dirs`] understood all of it.
    whole: bool,
    /// Read whole, and it sources nothing: what it runs starts in an unchanged environment.
    clean: bool,
    moves: bool,
}

/// The most candidates of a script whose `cd`s are resolved, counted once per directory; past it
/// they are listed instead.
const MAX_PLACED: usize = 4096;

/// Reads a file in each of `langs`; a shell script with a `known` start has its `cd`s resolved.
fn reading(langs: &[Language], bytes: &[u8], known: bool) -> Reading {
    let plain = || {
        candidates_in(langs, bytes)
            .into_iter()
            .map(|c| Item::Load { c, dir: 0 })
            .collect()
    };
    let script = (known && langs == [Language::Shell])
        .then(|| shell_dirs::read(bytes))
        .flatten();
    let Some(script) = script else {
        return Reading {
            items: plain(),
            ..Reading::default()
        };
    };
    let mut how: HashMap<Vec<u8>, How> = HashMap::new();
    for step in &script.steps {
        let Step::Cmd { words, .. } = step else {
            continue;
        };
        // `X=1 . ./lib.sh` still sources it.
        let at = words
            .iter()
            .position(|w| raw_name(&w.raw).is_none())
            .unwrap_or(0);
        let command = words[at].value.as_slice();
        let sourced = matches!(command, b"." | b"source");
        // Exactly `./x.sh …` or `bash x.sh …`: a shell of its own, with nothing before it.
        let shell = plain_shell(command);
        let script = usize::from(shell);
        for (k, w) in words.iter().enumerate() {
            let h = how.entry(w.value.clone()).or_insert(How {
                sourced: false,
                bash: true,
                plain: true,
            });
            h.sourced |= sourced;
            h.plain &= at == 0 && k == script && !sourced;
            h.bash &= !shell || command == b"bash";
        }
    }
    let moves = script.changes_directory();
    let items = if moves {
        placed(&script, bytes)
    } else {
        Some(plain())
    };
    match items {
        Some(items) => Reading {
            items,
            how,
            whole: true,
            clean: script.clean,
            moves,
        },
        None => Reading {
            items: plain(),
            ..Reading::default()
        },
    }
}

/// The loads of a script whose `cd`s are all resolved, each in the directory it runs in; `None`
/// when there are too many.
///
/// The three readings of [`shell_candidates`] still run beside the strict one, so nothing they
/// see is lost: what they list as computed is listed, and any path they find is followed in
/// every directory the script is ever in, if it is there.
fn placed(script: &shell_dirs::Script, text: &[u8]) -> Option<Vec<Item>> {
    let mut items = Vec::new();
    let mut dirs = 1usize;
    for step in &script.steps {
        let (dir, words) = match step {
            Step::Cd(c) => {
                dirs = dirs.max(c.to + 1);
                items.push(Item::Cd(c.clone()));
                continue;
            }
            Step::Cmd { dir, words } => (*dir, words),
        };
        let mut out = Out::default();
        let mut st = ShState {
            resolved: true,
            ..ShState::default()
        };
        command_candidates(words, &mut st, 0, &mut out);
        let found = out.finish();
        items.extend(found.into_iter().map(|c| Item::Load { c, dir }));
        // `cd app && make`: the task runner reads its file there.
        if dir != 0 {
            let argv: Vec<&[u8]> = words
                .iter()
                .skip_while(|w| PREFIX_WORDS.contains(&w.value.as_slice()) || is_assignment(w))
                .map(|w| w.value.as_slice())
                .collect();
            if let Some(program) = argv.first() {
                let found = runner_candidates(program, &argv);
                items.extend(found.into_iter().map(|c| Item::Load { c, dir }));
            }
        }
        if items.len() > MAX_PLACED {
            return None;
        }
    }
    let mut out = Out::default();
    shell_readings(text, true, &mut out);
    for c in out.finish() {
        match c {
            Candidate::Unresolved { .. } => items.push(Item::Load { c, dir: 0 }),
            Candidate::Local {
                text,
                tries,
                mode,
                hint,
            } => {
                let own = mode.is_mark();
                let code = !matches!(mode, Mode::Opportunistic { code: false });
                for dir in 0..if own { 1 } else { dirs } {
                    items.push(Item::Load {
                        c: Candidate::Local {
                            text: text.clone(),
                            tries: tries.clone(),
                            mode: if own {
                                mode.clone()
                            } else {
                                Mode::Opportunistic { code }
                            },
                            hint,
                        },
                        dir,
                    });
                }
            }
        }
        if items.len() > MAX_PLACED {
            return None;
        }
    }
    Some(items)
}

/// Whether a file sourced by a script that changes directory could move it, change what its `cd`
/// does, or load a relative path: anything but a file the strict reader knows whole, with no
/// `cd` and no such load.
fn unsettles(read: &Reading, bytes: &[u8]) -> bool {
    shell_dirs::read(bytes).is_none_or(|s| s.changes_directory())
        || read.items.iter().any(|i| {
            matches!(i, Item::Load { c: Candidate::Local { text, mode, .. }, .. }
                if !text.starts_with(b"/")
                    && !mode.is_mark()
                    && !matches!(mode, Mode::Opportunistic { .. }))
        })
}

/// The shells that run a script without first reading a file that could change what `cd` does.
/// Not zsh: it reads `~/.zshenv` for every script, which can set `cdpath` or a `chpwd` hook.
pub(crate) fn plain_shell(name: &[u8]) -> bool {
    [&b"bash"[..], b"sh", b"dash"].contains(&name)
}

/// Shell options that change nothing about directories.
pub(crate) fn plain_shell_option(word: &[u8]) -> bool {
    word.strip_prefix(b"-")
        .is_some_and(|o| !o.is_empty() && o.iter().all(|c| matches!(c, b'e' | b'u' | b'x')))
}

/// Which shell a script's `#!` line runs it with: `Some(true)` for bash, `Some(false)` for
/// another [`plain_shell`] (or no `#!` line, when the shell that starts it reads it), `None` for
/// anything else.
pub(crate) fn script_shell(bytes: &[u8]) -> Option<bool> {
    let line = bytes.split(|&c| c == b'\n').next().unwrap_or(bytes);
    let Some(rest) = line.strip_prefix(b"#!") else {
        return Some(false);
    };
    let mut words = rest
        .split(u8::is_ascii_whitespace)
        .filter(|w| !w.is_empty());
    let mut shell = words.next()?;
    if shell == b"/usr/bin/env" {
        shell = words.next()?;
        if shell.contains(&b'/') {
            return None;
        }
    } else {
        // A system shell, not a program of that name from elsewhere.
        let system: [&[u8]; 4] = [
            b"/bin",
            b"/usr/bin",
            b"/usr/local/bin",
            b"/opt/homebrew/bin",
        ];
        let end = shell.iter().rposition(|&c| c == b'/')?;
        if !system.contains(&&shell[..end]) {
            return None;
        }
    }
    let name = basename(shell);
    (plain_shell(name) && words.all(plain_shell_option)).then_some(name == b"bash")
}

/// Whether a file beside the script takes the place of a program its `cd`s rest on: for `./x.sh`
/// pp puts that directory first on the child's `PATH`.
fn shadows(fs: &dyn ImportFs, cwd: &[u8], root: &Root) -> bool {
    let path = join(cwd, &root.path);
    [parent(&path, cwd), parent(&root.real, cwd)]
        .iter()
        .any(|dir| {
            [&b"dirname"[..], b"bash", b"sh", b"dash"]
                .iter()
                .any(|name| fs.realpath(path_of(&join(dir, name))).is_some())
        })
}

/// `path` without `.` and `..`, as the shell's `cd` computes it.
fn normalise(path: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for p in path.split(|&c| c == b'/') {
        match p {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let mut out = Vec::new();
    for p in &parts {
        out.push(b'/');
        out.extend_from_slice(p);
    }
    if out.is_empty() {
        out.push(b'/');
    }
    out
}

/// Where a `cd` from `from` ends, when that is certain now: the directory exists, and following
/// its links agrees with the shell's own reckoning of `..`.
fn cd_to(
    fs: &dyn ImportFs,
    from: &[u8],
    target: &Target,
    file: &[u8],
    bash: bool,
) -> Option<(Vec<u8>, PathBuf)> {
    let raw = match target {
        Target::Path(p) => join(from, p),
        Target::Own {
            suffix,
            bash: needs_bash,
        } => {
            let plain =
                |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'.' | b'_' | b'-');
            if (*needs_bash && !bash) || !file.starts_with(b"/") || !file.iter().all(plain) {
                return None;
            }
            [parent(file, from), suffix].concat()
        }
    };
    let dir = normalise(&raw);
    let real = fs.realpath(path_of(&raw))?;
    (fs.realpath(path_of(&dir)).as_ref() == Some(&real) && fs.is_dir(&real)).then_some((dir, real))
}

/// Follows the imports of `roots` (and the task runner file `runner`, as an import of the run
/// itself at depth 1) under `cwd` and `script_dir`, applying the bounds of §3.2.
pub fn follow(
    cwd: &Path,
    script_dir: &Path,
    roots: &[Root],
    runner: &[Candidate],
    fs: &dyn ImportFs,
) -> FollowResult {
    follow_with(cwd, script_dir, roots, runner, fs, Entry::Unknown)
}

/// [`follow`], with what is known of how the script starts: its `cd`s are resolved from there,
/// and its commands looked up beside the program.
pub fn follow_with(
    cwd: &Path,
    script_dir: &Path,
    roots: &[Root],
    runner: &[Candidate],
    fs: &dyn ImportFs,
    began: impl Into<Began>,
) -> FollowResult {
    let Began {
        entry,
        program_dir,
        home,
    } = began.into();
    let cwd_b = bytes_of(cwd);
    let sd_b = bytes_of(script_dir);
    let dirs: Vec<PathBuf> = [cwd, script_dir]
        .iter()
        .map(|d| fs.realpath(d).unwrap_or_else(|| d.to_path_buf()))
        .collect();
    let known_dirs = Places {
        fs,
        dirs: &dirs,
        home: home.as_deref(),
    };
    // `HOME` set by any file of the run, and the `$HOME/…` entries of any `PATH`.
    let mut home_set = false;
    let mut home_entries: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut seen: HashSet<Vec<u8>> = roots.iter().map(|r| r.real.clone()).collect();
    let mut queue: VecDeque<Pending> = VecDeque::new();
    // Another file of the command line may source, or run elsewhere, this one.
    let known = entry != Entry::Unknown
        && seen.len() == 1
        && runner.is_empty()
        && !roots.iter().any(|r| shadows(fs, &cwd_b, r));
    let start = Start {
        dir: cwd_b.clone(),
        name: Vec::new(),
        known,
        bash: entry == Entry::Bash,
        into_moving: false,
    };
    // What was read of each file and how it started, to read it again for another start.
    let mut kept: HashMap<Vec<u8>, (Vec<Language>, Vec<u8>)> = HashMap::new();
    let mut starts: HashSet<(Vec<u8>, Start)> = HashSet::new();
    let mut again = 0usize;
    for r in roots {
        if has_executable_header(&r.bytes) {
            continue;
        }
        let langs = languages(&r.path, &r.real, &r.bytes, r.hint);
        let mut read = reading(&langs, &r.bytes, known);
        read.items
            .extend(interpreter_items(&r.bytes, &cwd_b, &known_dirs));
        if known {
            starts.insert((r.real.clone(), start.clone()));
            kept.insert(r.real.clone(), (langs, r.bytes.clone()));
        }
        queue.push_back(Pending {
            path: r.path.clone(),
            depth: 0,
            start: start.clone(),
            moves: read.moves,
            read,
        });
    }
    if !runner.is_empty() {
        queue.push_back(Pending {
            path: Vec::new(),
            depth: 0,
            start: start.clone(),
            moves: false,
            read: Reading {
                items: runner
                    .iter()
                    .map(|c| Item::Load {
                        c: c.clone(),
                        dir: 0,
                    })
                    .collect(),
                ..Reading::default()
            },
        });
    }

    let mut imports: Vec<Import> = Vec::new();
    let mut unresolved: BTreeSet<Unresolved> = BTreeSet::new();
    let mut remaining = MAX_TEXT;
    let mut list = |path: &[u8], why: Why| {
        unresolved.insert(Unresolved {
            path: cut(path, MAX_PATH),
            why,
        });
    };
    // Opportunistic words wait until every other load is resolved (SR-D38).
    // Interpreter operands (`code`) are resolved before the other words.
    let mut deferred_code: VecDeque<Deferred> = VecDeque::new();
    let mut deferred: VecDeque<Deferred> = VecDeque::new();
    let mut opportunistic = 0usize;

    loop {
        if let Some(p) = queue.pop_front() {
            let depth = p.depth.saturating_add(1);
            // The directories the script is in, by number; 0 is where it starts.
            let mut places: Vec<Vec<u8>> = vec![p.start.dir.clone()];
            let mut items = VecDeque::from(p.read.items);
            while let Some(item) = items.pop_front() {
                let (c, dir) = match item {
                    Item::Load { c, dir } => (c, dir),
                    Item::Cd(cd) => {
                        let from = places.get(cd.from).unwrap_or(&p.start.dir).clone();
                        let to = match cd_to(fs, &from, &cd.target, &p.path, p.start.bash) {
                            Some((to, real)) => {
                                if !dirs.iter().any(|d| real.starts_with(d)) {
                                    list(&to, Why::Outside);
                                }
                                to
                            }
                            None => {
                                list(&cut(&cd.text, MAX_DYNAMIC_TEXT), Why::Dynamic);
                                from
                            }
                        };
                        places.push(to);
                        continue;
                    }
                };
                let here = places.get(dir).unwrap_or(&p.start.dir);
                let base_of = |t: &Try| -> Vec<u8> {
                    let base: &[u8] = match t.base {
                        Base::Cwd => here,
                        Base::ScriptDir => &sd_b,
                        Base::File => parent(&p.path, here),
                    };
                    join(base, &t.rel)
                };
                let (text, tries, mode, hint) = match c {
                    Candidate::Unresolved { text, why } => {
                        list(&text, why);
                        continue;
                    }
                    Candidate::Local {
                        text,
                        tries,
                        mode,
                        hint,
                    } => (text, tries, mode, hint),
                };
                let how = p.read.how.get(&text).copied();
                let runner = matches!(
                    hint,
                    Some(
                        Language::Make
                            | Language::Just
                            | Language::Taskfile
                            | Language::PackageJson
                    )
                );
                let runs = mode == Mode::Runs;
                let sourced = !runner && !runs && how.is_none_or(|h| h.sourced);
                match mode {
                    Mode::Brackets => {
                        if !(p.start.known && p.start.bash && p.read.whole) {
                            list(&text, Why::Dynamic);
                        }
                        continue;
                    }
                    Mode::HomeSet => {
                        home_set = true;
                        continue;
                    }
                    Mode::PathEntry => {
                        if !tries.iter().all(|t| known_dirs.installed(&t.rel)) {
                            list(&text, Why::Dynamic);
                        }
                        continue;
                    }
                    Mode::HomeEntry => {
                        let user = home.as_deref().is_some_and(|h| {
                            tries.iter().all(|t| known_dirs.installed(&join(h, &t.rel)))
                        });
                        if user {
                            home_entries.insert(text);
                        } else {
                            list(&text, Why::Dynamic);
                        }
                        continue;
                    }
                    Mode::Beside => {
                        if let Some(pd) = &program_dir {
                            let full = join(pd, &text);
                            if fs
                                .realpath(path_of(&full))
                                .is_some_and(|r| fs.is_program(&r))
                            {
                                items.push_front(Item::Load {
                                    c: local(&full, vec![at(Base::Cwd, &full)], Mode::Runs, hint),
                                    dir,
                                });
                            }
                        }
                        continue;
                    }
                    _ => {}
                }
                if let Mode::Opportunistic { code } = mode {
                    let q = if code {
                        &mut deferred_code
                    } else {
                        &mut deferred
                    };
                    q.push_back(Deferred {
                        fulls: tries.iter().map(base_of).collect(),
                        depth,
                        code,
                        hint,
                        dir: here.clone(),
                        moves: p.moves,
                    });
                    continue;
                }
                let found = tries.iter().find_map(|t| {
                    let full = base_of(t);
                    let real = fs.realpath(path_of(&full))?;
                    fs.is_file(&real).then_some((full, real))
                });
                let Some((full, real)) = found else {
                    match &mode {
                        Mode::Listed => {
                            if let Some(first) = tries.first() {
                                list(&base_of(first), Why::Unreadable);
                            }
                        }
                        Mode::ListedAs(name) => list(&join(here, name), Why::Unreadable),
                        Mode::Package(top) => list(top, Why::Outside),
                        _ => {}
                    }
                    continue;
                };
                let full = name_on_disk(fs, full, &real);
                let real_b = bytes_of(&real);
                if !dirs.iter().any(|d| real.starts_with(d)) {
                    if seen.insert(real_b) {
                        list(&full, Why::Outside);
                    }
                    continue;
                }
                let mut start = Start {
                    dir: here.clone(),
                    name: Vec::new(),
                    known: p.start.known
                        && p.read.clean
                        && !sourced
                        && how.is_some_and(|h| h.plain),
                    bash: false,
                    into_moving: p.moves && sourced,
                };
                if !seen.insert(real_b.clone()) {
                    // Read already; again if it now starts elsewhere or otherwise.
                    let Some((langs, bytes)) = kept.get(&real_b) else {
                        continue;
                    };
                    start.known &= script_shell(bytes).is_some();
                    if start.known {
                        start.name.clone_from(&full);
                    }
                    start.bash = start.known
                        && how.is_some_and(|h| h.bash)
                        && script_shell(bytes) == Some(true);
                    if !starts.insert((real_b, start.clone())) {
                        continue;
                    }
                    if depth > MAX_DEPTH {
                        list(&full, Why::Depth);
                        continue;
                    }
                    if again >= MAX_IMPORTS {
                        list(&full, Why::Count);
                        continue;
                    }
                    again += 1;
                    let read = reading(langs, bytes, start.known);
                    if p.moves && sourced && unsettles(&read, bytes) {
                        list(&full, Why::Dynamic);
                    }
                    queue.push_back(Pending {
                        path: full,
                        depth,
                        moves: read.moves || (p.moves && sourced),
                        start,
                        read,
                    });
                    continue;
                }
                if depth > MAX_DEPTH {
                    list(&full, Why::Depth);
                    continue;
                }
                if imports.len() >= MAX_IMPORTS {
                    list(&full, Why::Count);
                    continue;
                }
                let (bytes, executable) = match fs.read(&real, remaining) {
                    FsRead::File { bytes, executable } => (bytes, executable),
                    FsRead::TooLarge => {
                        list(&full, Why::Size);
                        continue;
                    }
                    FsRead::Unreadable => {
                        list(&full, Why::Unreadable);
                        continue;
                    }
                };
                remaining = remaining.saturating_sub(bytes.len() as u64);
                // It is found by its place, not by a word that says what reads it.
                let hint = hint.filter(|_| !runs || may_be_shell(&bytes));
                let langs = languages(&full, &real_b, &bytes, hint);
                // An import is parsed even with an executable header: the loader reads the
                // rest of it as text (R2-12).
                start.known &= script_shell(&bytes).is_some();
                if start.known {
                    start.name.clone_from(&full);
                }
                start.bash = start.known
                    && how.is_some_and(|h| h.bash)
                    && script_shell(&bytes) == Some(true);
                let mut read = reading(&langs, &bytes, start.known);
                read.items
                    .extend(interpreter_items(&bytes, &cwd_b, &known_dirs));
                if p.moves && sourced && unsettles(&read, &bytes) {
                    list(&full, Why::Dynamic);
                }
                if known {
                    starts.insert((real_b.clone(), start.clone()));
                    kept.insert(real_b.clone(), (langs.clone(), bytes.clone()));
                }
                queue.push_back(Pending {
                    path: full.clone(),
                    depth,
                    moves: read.moves || (p.moves && sourced),
                    start,
                    read,
                });
                imports.push(Import {
                    path: full,
                    real: real_b,
                    binary: is_binary(&bytes),
                    language: langs.first().copied().unwrap_or(Language::Unknown),
                    bytes,
                    executable,
                    depth,
                });
            }
            continue;
        }
        let Some(d) = deferred_code.pop_front().or_else(|| deferred.pop_front()) else {
            break;
        };
        // An opportunistic word: followed only if it is a regular file under the roots that
        // looks like code; otherwise nothing is listed and the file stays unseen.
        let found = d.fulls.iter().find_map(|full| {
            let real = fs.realpath(path_of(full))?;
            fs.is_file(&real).then(|| (full.clone(), real))
        });
        let Some((full, real)) = found else {
            continue;
        };
        let real_b = bytes_of(&real);
        if !dirs.iter().any(|dir| real.starts_with(dir)) {
            continue;
        }
        // How it is loaded is not known. (A strict reader's script does not source it: that is a
        // load of its own.)
        let start = Start {
            dir: d.dir,
            name: Vec::new(),
            known: false,
            bash: false,
            into_moving: false,
        };
        if seen.contains(&real_b) {
            // Read already; again if it now starts elsewhere.
            let Some((langs, bytes)) = kept.get(&real_b) else {
                continue;
            };
            // A word that is also a load of its own (`./x.sh`) was read here under this name.
            let here = |(r, s): &(Vec<u8>, Start)| {
                *r == real_b
                    && s.dir == start.dir
                    && (!s.known || normalise(&s.name) == normalise(&full))
            };
            if starts.iter().any(here) {
                continue;
            }
            starts.insert((real_b, start.clone()));
            if d.depth > MAX_DEPTH {
                list(&full, Why::Depth);
                continue;
            }
            if again >= MAX_IMPORTS {
                list(&full, Why::Count);
                continue;
            }
            again += 1;
            queue.push_back(Pending {
                path: full,
                depth: d.depth,
                moves: d.moves,
                start,
                read: reading(langs, bytes, false),
            });
            continue;
        }
        let named_code = d.code
            || d.hint.is_some()
            || name_language(&full).is_some()
            || name_language(&real_b).is_some();
        let (bytes, executable) = match fs.read(&real, remaining) {
            FsRead::File { bytes, executable } => (bytes, executable),
            FsRead::TooLarge => {
                if named_code && seen.insert(real_b) {
                    list(&full, Why::Size);
                }
                continue;
            }
            FsRead::Unreadable => continue,
        };
        let langs = languages(&full, &real_b, &bytes, d.hint);
        if !(named_code || executable || !langs.is_empty()) {
            continue;
        }
        seen.insert(real_b.clone());
        if d.depth > MAX_DEPTH {
            list(&full, Why::Depth);
            continue;
        }
        if opportunistic >= MAX_OPPORTUNISTIC_FOLLOWED || imports.len() >= MAX_IMPORTS {
            // Each one by name (R3-2); bounded by the per-file candidate caps.
            list(&full, Why::Count);
            continue;
        }
        opportunistic += 1;
        remaining = remaining.saturating_sub(bytes.len() as u64);
        let mut read = reading(&langs, &bytes, false);
        read.items
            .extend(interpreter_items(&bytes, &cwd_b, &known_dirs));
        if known {
            starts.insert((real_b.clone(), start.clone()));
            kept.insert(real_b.clone(), (langs.clone(), bytes.clone()));
        }
        queue.push_back(Pending {
            path: full.clone(),
            depth: d.depth,
            moves: d.moves,
            start,
            read,
        });
        imports.push(Import {
            path: full,
            real: real_b,
            binary: is_binary(&bytes),
            language: langs.first().copied().unwrap_or(Language::Unknown),
            bytes,
            executable,
            depth: d.depth,
        });
    }
    if home_set {
        for text in &home_entries {
            list(text, Why::Dynamic);
        }
    }
    FollowResult {
        imports,
        unresolved: unresolved.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &[u8]) -> Vec<Vec<(String, bool)>> {
        simple_commands(shell_lex(line, true).toks)
            .into_iter()
            .map(|c| {
                c.into_iter()
                    .map(|w| (String::from_utf8(w.value).unwrap_or_default(), w.dynamic))
                    .collect()
            })
            .collect()
    }

    #[test]
    fn the_shell_lexer_removes_quotes_and_marks_expansions() {
        assert_eq!(
            words(b"a 'b c' \"d$e\" f\\ g >out h; i | j && k # c"),
            vec![
                vec![
                    ("a".into(), false),
                    ("b c".into(), false),
                    ("d$e".into(), true),
                    ("f g".into(), false),
                    ("h".into(), false)
                ],
                vec![("i".into(), false)],
                vec![("j".into(), false)],
                vec![("k".into(), false)],
            ]
        );
        assert!(words(b"x{a,b}.sh")[0][0].1);
        assert_eq!(words(b"{ a; }")[0][0], ("{".into(), false));
        assert_eq!(words(b"a#b")[0][0], ("a#b".into(), false));
        assert!(words(b"\"$(a \"b\")\"/c")[0][0].1);
        // An unpaired quote runs to the end of the line, and says where it started.
        assert_eq!(words(b"echo 'unclosed ; source x").len(), 1);
        assert_eq!(
            shell_lex(b"echo 'unclosed ; source x", true).unclosed,
            Some(5)
        );
        assert_eq!(shell_lex(b"echo 'closed'", true).unclosed, None);
    }

    #[test]
    fn skip_nested_skips_quoted_spans() {
        assert_eq!(skip_nested(b"(echo \")\") x", 0, b'(', b')'), 10);
        assert_eq!(skip_nested(b"{x:-'}'} y", 0, b'{', b'}'), 8);
        assert_eq!(skip_nested(b"(a \\) b) c", 0, b'(', b')'), 8);
        assert_eq!(skip_nested(b"(\"open", 0, b'(', b')'), 6);
    }

    #[test]
    fn logical_lines_join_continuations() {
        assert_eq!(
            logical_lines(b"a \\\nb\nc\r\nd \\"),
            vec![
                (1, b"a  b".to_vec()),
                (3, b"c".to_vec()),
                (4, b"d  ".to_vec())
            ]
        );
    }

    #[test]
    fn join_and_parent_do_not_normalise() {
        assert_eq!(join(b"/w", b"./a"), b"/w/./a");
        assert_eq!(join(b"/", b"a"), b"/a");
        assert_eq!(join(b"/w", b"/abs"), b"/abs");
        assert_eq!(parent(b"/w/x/a.js", b"/c"), b"/w/x");
        assert_eq!(parent(b"/a.js", b"/c"), b"/");
        assert_eq!(parent(b"", b"/c"), b"/c");
    }

    #[test]
    fn json_strings_decode_escapes() {
        assert_eq!(
            json_string(br#""a\"b\\c\n\u00e9\ud83d\ude00""#, 0).map(|(s, _)| s),
            Some("a\"b\\c\n\u{e9}\u{1f600}".as_bytes().to_vec())
        );
        assert_eq!(json_string(b"\"open", 0), None);
    }

    #[test]
    fn skip_json_value_skips_nested_values() {
        assert_eq!(skip_json_value(br#"{"a":[1,"}"]} x"#, 0), Some(13));
        assert_eq!(skip_json_value(b"123,", 0), Some(3));
        assert_eq!(skip_json_value(b"[1", 0), None);
    }

    #[test]
    fn js_packages_are_named_by_their_top_level_name() {
        assert_eq!(js_package(b"lodash/fp"), Some(b"lodash".to_vec()));
        assert_eq!(js_package(b"@a/b/c"), Some(b"@a/b".to_vec()));
        assert_eq!(js_package(b"fs/promises"), None);
        assert_eq!(js_package(b"fs/"), Some(b"fs".to_vec()));
        assert_eq!(js_package(b"fs/evil"), Some(b"fs".to_vec()));
        assert_eq!(js_package(b"test"), Some(b"test".to_vec()));
        assert_eq!(js_package(b"node:x"), None);
        assert_eq!(js_package(b"npm:zod@3"), Some(b"npm:zod@3".to_vec()));
    }
}

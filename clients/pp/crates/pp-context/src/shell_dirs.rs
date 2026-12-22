// SPDX-License-Identifier: BUSL-1.1
//! Which directory each command of a shell script runs in.
//!
//! [`read`] is all or nothing: it returns `None` for a script that holds anything not named
//! below, and the caller then lists every `cd` and every path after it, as if this module did
//! not exist. **It is a list of what is allowed, never of what is not** (SR-D43, SR-D67): its
//! first version refused known-bad forms, and a review found ten ways round that.
//!
//! Allowed, in ASCII text:
//!
//! - commands joined by newlines, `;`, `&&`, `||`, `|` and `&`; `( … )` and `$( … )`;
//!   `if`, `while`, `until` and `for name in …`, their keywords only where a command starts;
//! - words of plain characters, `'…'`, `"…"`, `$name`, `${name}`, `${name:-plain}` and `$1`; a
//!   backslash only before `"`, `\`, `$` or `` ` `` in `"…"`, and at the end of a line with a
//!   blank on both sides;
//! - `name=value` for names whose form no shell uses for its own (and `PATH`, which is noted);
//! - after a command: `<`, `>` and `>>` with a file, `>&` with one digit;
//! - programs, and the builtins of [`allowed`], whose arguments are checked. Any other builtin
//!   ([`BUILTINS`]), a function, and a computed command name are refused, so nothing can set a
//!   variable whose name is not written out, or change the shell's options or descriptors.
//!
//! A `cd` is resolved only when it certainly runs, in the shell that runs what follows: first in
//! its list (or after other such `cd`s and `&&`), with nothing but one operand, in no pipeline,
//! block or background list. The operand is literal, or the script's own directory.

use crate::imports::{Word, plain_shell};
use crate::lang::{Language, basename, language_of_interpreter};

/// Where a `cd` goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// The operand as written, after quote removal.
    Path(Vec<u8>),
    /// The directory of the script itself, then this suffix (empty, or starting with `/`).
    /// `bash`: named through `BASH_SOURCE`, which only bash sets.
    Own { suffix: Vec<u8>, bash: bool },
}

/// One `cd`: from directory `from` to directory `to` (0 is where the script starts).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Chdir {
    pub from: usize,
    pub to: usize,
    pub target: Target,
    /// The command as written.
    pub text: Vec<u8>,
}

pub(crate) enum Step {
    Cd(Chdir),
    /// A simple command (without the keywords before it) and the directory it runs in.
    Cmd {
        dir: usize,
        words: Vec<Word>,
    },
}

/// A script read whole.
pub(crate) struct Script {
    /// In text order: a directory is defined before it is used.
    pub steps: Vec<Step>,
    /// It exports nothing, does not set `PATH`, and sources nothing: what it runs gets the
    /// environment it got.
    pub clean: bool,
}

impl Script {
    pub(crate) fn changes_directory(&self) -> bool {
        self.steps.iter().any(|s| matches!(s, Step::Cd(_)))
    }
}

/// How deep `(…)` and `$(…)` nest.
const MAX_NEST: u8 = 8;

/// The most `cd`s in one script.
const MAX_CDS: usize = 32;

/// Every builtin of bash (3.2 to 5.3), dash and POSIX `sh`, but those of [`allowed`]; and the
/// programs that run a command elsewhere or in another environment.
const BUILTINS: [&[u8]; 66] = [
    b"alias",
    b"bg",
    b"bind",
    b"break",
    b"builtin",
    b"caller",
    b"chdir",
    b"command",
    b"compgen",
    b"complete",
    b"compopt",
    b"continue",
    b"declare",
    b"dirs",
    b"disown",
    b"enable",
    b"eval",
    b"exec",
    b"fc",
    b"fg",
    b"getopts",
    b"hash",
    b"help",
    b"history",
    b"jobs",
    b"kill",
    b"let",
    b"local",
    b"logout",
    b"mapfile",
    b"popd",
    b"pushd",
    b"read",
    b"readarray",
    b"readonly",
    b"return",
    b"shift",
    b"shopt",
    b"suspend",
    b"times",
    b"trap",
    b"type",
    b"typeset",
    b"ulimit",
    b"umask",
    b"unalias",
    b"unset",
    b"wait",
    b"setvar",
    b"inlib",
    b"exp",
    b"let",
    b"coproc",
    b"autoload",
    b"emulate",
    b"setopt",
    b"unsetopt",
    b"env",
    b"sudo",
    b"doas",
    b"chroot",
    b"unshare",
    b"nsenter",
    b"systemd-run",
    b"sandbox-exec",
    b"su",
];

/// Reserved words. One of them where a command may start, but not first, is refused.
const RESERVED: [&[u8]; 24] = [
    b"if",
    b"then",
    b"elif",
    b"else",
    b"fi",
    b"for",
    b"while",
    b"until",
    b"do",
    b"done",
    b"case",
    b"esac",
    b"in",
    b"select",
    b"function",
    b"time",
    b"coproc",
    b"{",
    b"}",
    b"!",
    b"[[",
    b"]]",
    b"foreach",
    b"end",
];

/// `set` arguments that change nothing about directories or how the script is read.
const SET_WORDS: [&[u8]; 17] = [
    b"-e",
    b"-u",
    b"-x",
    b"-eu",
    b"-ue",
    b"-ex",
    b"-eux",
    b"-o",
    b"-eo",
    b"-euo",
    b"-euxo",
    b"+e",
    b"+u",
    b"+x",
    b"pipefail",
    b"errexit",
    b"nounset",
];

/// The forms of "this script's directory", without the double quotes round them.
const OWN_DIR: [&[u8]; 4] = [
    b"$(dirname \"$0\")",
    b"$(dirname -- \"$0\")",
    b"$(dirname \"${BASH_SOURCE[0]}\")",
    b"$(dirname -- \"${BASH_SOURCE[0]}\")",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    /// Start of a list, newline or `;`.
    End,
    And,
    Or,
    Pipe,
    Background,
    /// The `)` that closes the list being read, or the end of the text.
    Close,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Block {
    If,
    Loop,
}

struct Reader<'a> {
    t: &'a [u8],
    i: usize,
    steps: Vec<Step>,
    dirs: usize,
    cur: usize,
    nest: u8,
    clean: bool,
    /// How many `$( … )` are open.
    substitutions: usize,
    /// Something was read that shells read differently.
    unsure: bool,
    /// `dirname` may be another program, or `$0`'s directory may have moved.
    own_dir_unsure: bool,
}

/// A word, and its text for the word list: quotes removed, `$(…)` left out.
struct Read {
    word: Word,
    plain: Vec<u8>,
    /// Holds no quote or expansion.
    bare: bool,
    /// May become more or fewer words than one: an unquoted expansion or glob, or `"$@"`.
    splits: bool,
}

type Cd = (Target, Vec<u8>);

/// Reads `text`; `None` when any part of it is not understood.
pub(crate) fn read(text: &[u8]) -> Option<Script> {
    // ASCII only: in a multibyte locale a byte over 0x7f can take the `\` or quote after it.
    if !text
        .iter()
        .all(|&c| matches!(c, b'\n' | b'\t' | b' '..=b'~'))
    {
        return None;
    }
    let mut r = Reader {
        t: text,
        i: 0,
        steps: Vec::new(),
        dirs: 1,
        cur: 0,
        nest: 0,
        clean: true,
        substitutions: 0,
        unsure: false,
        own_dir_unsure: false,
    };
    r.list(true)?;
    if r.unsure {
        return None;
    }
    Some(Script {
        steps: r.steps,
        clean: r.clean,
    })
}

fn is_name(w: &[u8]) -> bool {
    w.first()
        .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        && w.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// Upper-case names without a `_` that scripts use and no shell gives a meaning to.
const PLAIN_NAMES: [&[u8]; 36] = [
    b"APP", b"ARCH", b"ARGS", b"BASE", b"BIN", b"BRANCH", b"BUILD", b"CI", b"COMMIT", b"DEBUG",
    b"DEST", b"DIR", b"FILE", b"FORCE", b"HERE", b"HOST", b"IMAGE", b"LOG", b"MODE", b"NAME",
    b"OUT", b"OUTPUT", b"PORT", b"PREFIX", b"PROJECT", b"REPO", b"RESULT", b"ROOT", b"SRC", b"TAG",
    b"TARGET", b"TEST", b"TMP", b"URL", b"VERBOSE", b"VERSION",
];

/// Whether a script may set this variable: it means nothing to a shell, or is `PATH`.
///
/// Setting one that does can do anything: some are arithmetic (`OPTIND=v` runs `v` as an
/// expression), some cannot be set, which drops the rest of the line (`UID=5; cd a`). Shells add
/// more, so a name is allowed for its form, not for being absent from a list: one with a
/// lower-case letter, of one letter, with a `_` and no shell's prefix, or of [`PLAIN_NAMES`].
fn may_set(name: &[u8]) -> bool {
    let shells: [&[u8]; 13] = [
        b"BASH",
        b"HIST",
        b"COMP_",
        b"READLINE_",
        b"PROMPT_",
        b"POSIX",
        b"EPOCH",
        b"LC_",
        b"LANG",
        b"LD_",
        b"DYLD_",
        b"ZSH",
        b"KSH",
    ];
    if !is_name(name) || name == b"auto_resume" || name == b"histchars" {
        return false;
    }
    name == b"PATH"
        || PLAIN_NAMES.contains(&name)
        || (name.len() == 1 && name != b"_")
        || name.iter().any(u8::is_ascii_lowercase)
        || (name.iter().skip(1).any(|&c| c == b'_') && !shells.iter().any(|p| name.starts_with(p)))
}

/// Whether text that is not a `cd` command names one, in any quoting: another shell may read it.
fn names_cd(plain: &[u8]) -> bool {
    let bare: Vec<u8> = plain
        .iter()
        .copied()
        .filter(|c| !matches!(c, b'\'' | b'"' | b'\\'))
        .collect();
    bare.split(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
        .any(|w| {
            [
                &b"cd"[..],
                b"chdir",
                b"pushd",
                b"popd",
                b"CDPATH",
                b"PWD",
                b"OLDPWD",
            ]
            .contains(&w)
        })
}

/// `name=…` or `name+=…` written as an assignment: the name.
fn assigned(w: &Read) -> Option<&[u8]> {
    let raw = w.word.raw.as_slice();
    let name = &raw[..raw.iter().position(|&c| c == b'=')?];
    let name = name.strip_suffix(b"+").unwrap_or(name);
    is_name(name).then_some(name)
}

fn is_shell(name: &[u8]) -> bool {
    language_of_interpreter(name) == Some(Language::Shell)
        || [
            &b"csh"[..],
            b"tcsh",
            b"fish",
            b"rbash",
            b"yash",
            b"osh",
            b"nu",
            b"xonsh",
        ]
        .contains(&name)
}

impl Reader<'_> {
    fn at(&self, k: usize) -> Option<u8> {
        self.t.get(self.i + k).copied()
    }

    /// Whether the byte before `i` ends a word.
    fn boundary(&self) -> bool {
        self.i == 0
            || matches!(
                self.t[self.i - 1],
                b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')'
            )
    }

    /// Skips blanks, a line continuation with a blank on both sides, and a comment (up to its
    /// newline).
    fn blanks(&mut self) {
        loop {
            match self.at(0) {
                Some(b' ' | b'\t') => self.i += 1,
                Some(b'\\')
                    if self.i > 0
                        && matches!(self.t[self.i - 1], b' ' | b'\t')
                        && self.at(1) == Some(b'\n')
                        && matches!(self.at(2), Some(b' ' | b'\t')) =>
                {
                    self.i += 3;
                }
                Some(b'#') if self.boundary() => {
                    // Bash 3.2 looks for the end of a `$( … )` without knowing comments, so a
                    // quote or a `)` in one ends it elsewhere.
                    self.unsure |= self.substitutions > 0;
                    while self.at(0).is_some_and(|c| c != b'\n') {
                        self.i += 1;
                    }
                }
                _ => return,
            }
        }
    }

    /// A list up to the end of the text (`top`) or the `)` that closes it.
    fn list(&mut self, top: bool) -> Option<()> {
        let mut blocks: Vec<Block> = Vec::new();
        let mut before = Op::End;
        // Every command of this and-or list so far was a resolved `cd`, joined by `&&`.
        let mut certain = true;
        let mut moved = false;
        loop {
            self.blanks();
            match self.at(0) {
                None => return (top && blocks.is_empty() && before == Op::End).then_some(()),
                Some(b')') => {
                    self.i += 1;
                    return (!top && blocks.is_empty() && before == Op::End).then_some(());
                }
                Some(b'\n') => {
                    self.i += 1;
                    continue;
                }
                _ => {}
            }
            if before == Op::End {
                certain = true;
                moved = false;
            }
            let cd = self.command(&mut blocks)?;
            let after = self.op()?;
            if let Some((target, text)) = cd {
                let sure = certain
                    && matches!(before, Op::End | Op::And)
                    && after != Op::Pipe
                    && blocks.is_empty()
                    && self.dirs <= MAX_CDS
                    && (matches!(target, Target::Path(_))
                        || (self.cur == 0 && !self.own_dir_unsure));
                if !sure {
                    return None;
                }
                let to = self.dirs;
                self.dirs += 1;
                self.steps.push(Step::Cd(Chdir {
                    from: self.cur,
                    to,
                    target,
                    text,
                }));
                self.cur = to;
                moved = true;
                // After `cd a ||` the next command runs only if the `cd` fails.
                certain = after != Op::Or;
            } else {
                certain = false;
            }
            // `cd a && b &`: the whole list, its `cd` too, runs in a shell of its own.
            if after == Op::Background && moved {
                return None;
            }
            before = match after {
                Op::Background | Op::Close => Op::End,
                other => other,
            };
        }
    }

    /// The operator after a command. A `)` is left for the caller.
    fn op(&mut self) -> Option<Op> {
        self.blanks();
        let (op, len) = match (self.at(0), self.at(1)) {
            (None | Some(b')'), _) => (Op::Close, 0),
            (Some(b'\n'), _) => (Op::End, 1),
            (Some(b';'), Some(b';' | b'&' | b'|')) => return None,
            (Some(b';'), _) => (Op::End, 1),
            (Some(b'&'), Some(b'&')) => (Op::And, 2),
            (Some(b'&'), Some(b' ' | b'\t' | b'\n' | b')') | None) => (Op::Background, 1),
            (Some(b'|'), Some(b'|')) => (Op::Or, 2),
            (Some(b'|'), Some(b'&')) => return None,
            (Some(b'|'), _) => (Op::Pipe, 1),
            _ => return None,
        };
        self.i += len;
        Some(op)
    }

    /// A list in a shell of its own: what it does to the directory ends with it.
    fn subshell(&mut self) -> Option<()> {
        if self.nest >= MAX_NEST {
            return None;
        }
        self.nest += 1;
        let saved = self.cur;
        self.list(false)?;
        self.cur = saved;
        self.nest -= 1;
        Some(())
    }

    /// The end of a command: an operator, a `)`, a newline, or the end of the text.
    fn at_end(&self) -> bool {
        matches!(self.at(0), None | Some(b'\n' | b';' | b'&' | b'|' | b')'))
    }

    /// Redirections alone, up to the end of the command.
    fn only_redirections(&mut self) -> Option<()> {
        loop {
            self.blanks();
            if self.at_end() {
                return Some(());
            }
            self.redirection()?;
        }
    }

    /// One command with its keywords and redirections. A `cd` is returned, not recorded.
    fn command(&mut self, blocks: &mut Vec<Block>) -> Option<Option<Cd>> {
        let start = self.i;
        let mut words: Vec<Read> = Vec::new();
        let mut keyword = false;
        // The keywords, each first where a command starts.
        let first = loop {
            self.blanks();
            if self.at_end() {
                // `then` and a newline; never an empty command.
                return keyword.then_some(None);
            }
            if self.at(0) == Some(b'(') {
                if self.at(1) == Some(b'(') {
                    return None;
                }
                self.i += 1;
                self.subshell()?;
                self.only_redirections()?;
                return Some(None);
            }
            let w = self.word()?;
            if !w.bare || !RESERVED.contains(&w.word.raw.as_slice()) || w.word.raw == b"[[" {
                break w;
            }
            keyword = true;
            match w.word.raw.as_slice() {
                b"if" => blocks.push(Block::If),
                b"while" | b"until" => blocks.push(Block::Loop),
                b"then" | b"elif" | b"else" if blocks.last() == Some(&Block::If) => {}
                b"do" if blocks.last() == Some(&Block::Loop) => {}
                b"fi" if blocks.last() == Some(&Block::If) => {
                    blocks.pop();
                    self.only_redirections()?;
                    return Some(None);
                }
                b"done" if blocks.last() == Some(&Block::Loop) => {
                    blocks.pop();
                    self.only_redirections()?;
                    return Some(None);
                }
                b"for" => {
                    blocks.push(Block::Loop);
                    return self.for_words();
                }
                _ => return None,
            }
        };
        // Assignments, then the command and its arguments.
        let mut named = false;
        let mut next = Some(first);
        let mut redirected = false;
        loop {
            if let Some(w) = next.take() {
                if !named {
                    if let Some(name) = assigned(&w) {
                        if !may_set(name) || names_cd(&w.plain) {
                            return None;
                        }
                        if name == b"PATH" {
                            self.own_dir_unsure = true;
                            self.clean = false;
                        }
                    } else {
                        // After an assignment a reserved word is an ordinary one.
                        if !words.is_empty() && RESERVED.contains(&w.word.value.as_slice()) {
                            return None;
                        }
                        named = true;
                    }
                }
                words.push(w);
            }
            self.blanks();
            if self.at_end() {
                break;
            }
            let digit =
                matches!(self.at(0), Some(b'0'..=b'9')) && matches!(self.at(1), Some(b'<' | b'>'));
            if digit || matches!(self.at(0), Some(b'<' | b'>')) {
                named.then_some(())?;
                self.redirection()?;
                redirected = true;
                continue;
            }
            next = Some(self.word()?);
        }
        if !keyword && words[0].bare && words[0].word.raw == b"cd" {
            let target = cd_target(&words).filter(|_| !redirected)?;
            let text = self.t[start..self.i].trim_ascii().to_vec();
            return Some(Some((target, text)));
        }
        if named {
            let k = words.iter().position(|w| assigned(w).is_none())?;
            self.allowed(&words[k], &words[k + 1..])?;
        }
        self.steps.push(Step::Cmd {
            dir: self.cur,
            words: words.into_iter().map(|w| w.word).collect(),
        });
        Some(None)
    }

    /// `name in words`, after `for`.
    fn for_words(&mut self) -> Option<Option<Cd>> {
        self.blanks();
        let name = self.word()?;
        self.blanks();
        let within = self.word()?;
        let known = name.bare
            && may_set(&name.word.raw)
            && name.word.raw != b"PATH"
            && within.bare
            && within.word.raw == b"in";
        known.then_some(())?;
        // Recorded as the arguments of `echo`: data, that may name a file.
        let mut words = vec![Word {
            value: b"echo".to_vec(),
            raw: b"echo".to_vec(),
            ..Word::default()
        }];
        loop {
            self.blanks();
            match self.at(0)? {
                b'\n' | b';' => break,
                _ => {
                    let w = self.word()?;
                    if names_cd(&w.plain) {
                        return None;
                    }
                    words.push(w.word);
                }
            }
        }
        self.steps.push(Step::Cmd {
            dir: self.cur,
            words,
        });
        Some(None)
    }

    /// Whether a command and its arguments can only run a program, or do what is known here.
    fn allowed(&mut self, command: &Read, args: &[Read]) -> Option<()> {
        let name = command.word.value.as_slice();
        if command.word.dynamic
            || name.is_empty()
            || BUILTINS.contains(&basename(name))
            // Plain names only: `x+=y` or `'a=b'` is not a program anyone means.
            || !(matches!(name, b"[" | b"[[")
                || name.iter().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, b'_' | b'.' | b'/' | b'-' | b'+' | b':')
                }))
            || names_cd(&command.plain)
            || args
                .iter()
                .any(|w| {
                    names_cd(&w.plain)
                        || is_shell(basename(&w.word.value))
                        || basename(&w.word.value) == b"env"
                })
        {
            return None;
        }
        let value = |k: usize| args.get(k).map(|w| w.word.value.as_slice());
        let ok = match name {
            // A shell runs a file given by name, first: no option, no inline code.
            _ if is_shell(basename(name)) => {
                plain_shell(name)
                    && args.first().is_some_and(|w| {
                        !w.word.dynamic
                            && !w.word.value.is_empty()
                            && !w.word.value.starts_with(b"-")
                            && !w.word.value.starts_with(b"+")
                    })
            }
            b"echo" | b"true" | b"false" | b":" => true,
            b"exit" => args.len() <= 1,
            b"pwd" => args
                .iter()
                .all(|w| matches!(w.word.value.as_slice(), b"-P" | b"-L")),
            b"printf" => {
                args.first().is_some_and(|w| !w.word.dynamic) && value(0).is_some_and(plain_format)
            }
            b"test" => is_test(args, true),
            b"[" => ends_with(args, b"]").is_some_and(|a| is_test(a, true)),
            b"[[" => ends_with(args, b"]]").is_some_and(|a| is_test(a, false)),
            b"set" => {
                let own = args
                    .iter()
                    .position(|w| w.word.value == b"--")
                    .unwrap_or(args.len());
                args[..own]
                    .iter()
                    .all(|w| SET_WORDS.contains(&w.word.value.as_slice()))
            }
            b"export" => {
                self.clean = false;
                args.iter().all(|w| {
                    let name = assigned(w).unwrap_or(&w.word.raw);
                    if name == b"PATH" {
                        self.own_dir_unsure = true;
                    }
                    (w.bare || assigned(w).is_some()) && !w.splits && may_set(name)
                })
            }
            b"." | b"source" => {
                self.clean = false;
                self.own_dir_unsure = true;
                args.first().is_some_and(|w| !w.word.dynamic)
            }
            _ => true,
        };
        ok.then_some(())
    }

    /// `<`, `>` or `>>` and a file, or `>&` and one digit, with one digit before it or none.
    fn redirection(&mut self) -> Option<()> {
        if matches!(self.at(0), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        let op = self.at(0).filter(|c| matches!(c, b'<' | b'>'))?;
        self.i += 1;
        match self.at(0) {
            Some(b'>') if op == b'>' => self.i += 1,
            Some(b'&') => {
                self.i += 1;
                self.at(0).filter(u8::is_ascii_digit)?;
                self.i += 1;
                return (self.at_end() || matches!(self.at(0), Some(b' ' | b'\t'))).then_some(());
            }
            _ => {}
        }
        self.blanks();
        if self.at_end() || matches!(self.at(0), Some(b'<' | b'>' | b'(')) {
            return None;
        }
        let w = self.word()?;
        (!names_cd(&w.plain)).then_some(())
    }

    /// A word. The commands of its `$(…)` are recorded.
    fn word(&mut self) -> Option<Read> {
        let mut w = Word::default();
        let mut plain = Vec::new();
        let mut bare = true;
        let mut splits = false;
        let start = self.i;
        while let Some(c) = self.at(0) {
            match c {
                b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b')' | b'<' | b'>' => break,
                b'\'' => {
                    bare = false;
                    let end = self.t[self.i + 1..].iter().position(|&c| c == b'\'')?;
                    let s = &self.t[self.i + 1..self.i + 1 + end];
                    w.value.extend_from_slice(s);
                    plain.extend_from_slice(s);
                    self.i += end + 2;
                }
                b'"' => {
                    bare = false;
                    self.i += 1;
                    let open = self.i;
                    self.quoted(&mut w, &mut plain)?;
                    splits |= self.t[open..self.i]
                        .windows(2)
                        .any(|s| matches!(s, b"$@" | b"$*"));
                }
                b'$' => {
                    bare = false;
                    splits = true;
                    self.expansion(&mut w, &mut plain)?;
                }
                _ => {
                    match c {
                        b'*' | b'?' | b'[' => {
                            w.dynamic = true;
                            splits = true;
                        }
                        // Bash expands one after `=` and `:` too.
                        b'~' => w.dynamic = true,
                        b'a'..=b'z'
                        | b'A'..=b'Z'
                        | b'0'..=b'9'
                        | b'_'
                        | b'-'
                        | b'.'
                        | b'/'
                        | b':'
                        | b'='
                        | b','
                        | b'+'
                        | b'@'
                        | b'%'
                        | b'^'
                        | b']'
                        | b'!'
                        | b'#' => {}
                        // `(`, `` ` ``, `\`, `{`, `}`.
                        _ => return None,
                    }
                    w.value.push(c);
                    plain.push(c);
                    self.i += 1;
                }
            }
        }
        w.raw = self.t[start..self.i].to_vec();
        if w.raw.is_empty() {
            return None;
        }
        // The test commands are spelled with a glob character.
        if matches!(w.raw.as_slice(), b"[" | b"[[") {
            w.dynamic = false;
            splits = false;
        }
        Some(Read {
            word: w,
            plain,
            bare,
            splits,
        })
    }

    /// The rest of a `"…"`.
    fn quoted(&mut self, w: &mut Word, plain: &mut Vec<u8>) -> Option<()> {
        loop {
            match self.at(0)? {
                b'"' => {
                    self.i += 1;
                    return Some(());
                }
                b'`' => return None,
                b'\\' => {
                    let next = self.at(1)?;
                    if next == b'\n' {
                        return None;
                    }
                    if !matches!(next, b'$' | b'`' | b'"' | b'\\') {
                        w.value.push(b'\\');
                        plain.push(b'\\');
                    }
                    w.value.push(next);
                    plain.push(next);
                    self.i += 2;
                }
                b'$' => self.expansion(w, plain)?,
                other => {
                    w.value.push(other);
                    plain.push(other);
                    self.i += 1;
                }
            }
        }
    }

    /// `$name`, `$1`, `${name}`, `${name:-plain}` or `$(…)`.
    fn expansion(&mut self, w: &mut Word, plain: &mut Vec<u8>) -> Option<()> {
        let start = self.i;
        match self.at(1)? {
            b'(' => {
                if self.at(2) == Some(b'(') {
                    return None;
                }
                self.i += 2;
                self.substitutions += 1;
                self.subshell()?;
                self.substitutions -= 1;
                // Two words either side of a substitution do not join into one.
                plain.push(b' ');
            }
            b'{' => {
                let end = self.t[self.i..].iter().position(|&c| c == b'}')?;
                let body = &self.t[self.i + 2..self.i + end];
                let cut = body
                    .iter()
                    .position(|c| !(c.is_ascii_alphanumeric() || *c == b'_'))
                    .unwrap_or(body.len());
                let (name, rest) = body.split_at(cut);
                let default = rest.strip_prefix(b":").unwrap_or(rest);
                let known = body == b"BASH_SOURCE[0]"
                    || ((is_name(name)
                        || (!name.is_empty() && name.iter().all(u8::is_ascii_digit)))
                        && (rest.is_empty()
                            || default.strip_prefix(b"-").is_some_and(|d| {
                                d.iter().all(|c| {
                                    c.is_ascii_alphanumeric()
                                        || matches!(c, b'_' | b'-' | b'.' | b'/' | b':' | b' ')
                                })
                            })));
                known.then_some(())?;
                plain.extend_from_slice(default);
                self.i += end + 1;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                self.i += 1;
                while self
                    .at(0)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    self.i += 1;
                }
                plain.push(b' ');
            }
            b'0'..=b'9' | b'@' | b'*' | b'#' | b'?' | b'$' | b'!' => {
                self.i += 2;
                plain.push(b' ');
            }
            _ => return None,
        }
        w.dynamic = true;
        w.value.extend_from_slice(&self.t[start..self.i]);
        Some(())
    }
}

/// A `printf` format that only prints: `%n` sets a variable, and `-v` names one.
fn plain_format(f: &[u8]) -> bool {
    if f.starts_with(b"-") {
        return false;
    }
    let mut i = 0;
    while i < f.len() {
        if f[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        while i < f.len() && matches!(f[i], b'0'..=b'9' | b'-' | b'.') {
            i += 1;
        }
        if !matches!(f.get(i), Some(b's' | b'd' | b'%')) {
            return false;
        }
        i += 1;
    }
    true
}

fn ends_with<'a>(args: &'a [Read], close: &[u8]) -> Option<&'a [Read]> {
    let (last, rest) = args.split_last()?;
    (last.bare && last.word.raw == close).then_some(rest)
}

/// `[!] -f word`, `[!] word = word` or `[!] word`, its operator written out: an operator from a
/// variable could be `-v`, and `[[ a -eq b ]]` computes both sides, so either can assign.
/// For `[` and `test` (`command`) each operand must stay one word, or it could bring an operator.
fn is_test(args: &[Read], command: bool) -> bool {
    if command && args.iter().any(|w| w.splits) {
        return false;
    }
    let bare = |w: &Read, set: &[&[u8]]| w.bare && set.contains(&w.word.raw.as_slice());
    let args = match args.split_first() {
        Some((n, rest)) if bare(n, &[b"!"]) => rest,
        _ => args,
    };
    match args {
        [w] => !w.word.value.is_empty(),
        [op, _] => bare(
            op,
            &[
                b"-f", b"-d", b"-e", b"-n", b"-z", b"-x", b"-r", b"-w", b"-s", b"-L", b"-h",
            ],
        ),
        [_, op, _] => {
            bare(op, &[b"=", b"==", b"!="])
                || (command && bare(op, &[b"-eq", b"-ne", b"-lt", b"-le", b"-gt", b"-ge"]))
        }
        _ => false,
    }
}

/// The target of `cd [--] operand`, when it is one the reader can name.
fn cd_target(words: &[Read]) -> Option<Target> {
    let args = match words.get(1) {
        Some(w) if w.word.value == b"--" => &words[2..],
        _ => &words[1..],
    };
    let [operand] = args else { return None };
    let w = &operand.word;
    if !w.dynamic {
        let known = !w.value.is_empty()
            && !w.value.starts_with(b"-")
            && !w.value.starts_with(b"+")
            && !names_cd(&operand.plain);
        return known.then(|| Target::Path(w.value.clone()));
    }
    // The double quotes are needed: `IFS` would split the word without them.
    let inner = w.raw.strip_prefix(b"\"")?;
    let rest = OWN_DIR.iter().find_map(|d| inner.strip_prefix(*d))?;
    // `"$(…)/.."` or `"$(…)"/..`.
    let suffix = match rest.strip_prefix(b"\"") {
        Some(tail) => tail,
        None => rest.strip_suffix(b"\"")?,
    };
    let plain = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'.' | b'_' | b'-');
    ((suffix.is_empty() || suffix[0] == b'/') && suffix.iter().all(plain) && !names_cd(suffix))
        .then(|| Target::Own {
            suffix: suffix.to_vec(),
            bash: w.raw.windows(11).any(|w| w == b"BASH_SOURCE"),
        })
}

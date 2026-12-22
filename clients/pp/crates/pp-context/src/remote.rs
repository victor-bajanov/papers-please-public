// SPDX-License-Identifier: BUSL-1.1
//! The remote-fetch scanner (script-review design §3.3): lines that fetch and run remote code,
//! with the URL, package or image each names.
//!
//! **Heuristic, and labelled as such wherever it is shown.** It reads every line, comments
//! included (a commented-out `curl … | sh` is reported: the scanner cannot tell what a later edit
//! or a `sed` will uncomment, and the page says "heuristic"). It takes bytes only and has no
//! network type: nothing is ever downloaded. Each line is split into words at whitespace, quotes
//! and shell punctuation, so the same rules see a shell line, a `subprocess.run("…")` string and a
//! YAML `run:` value alike. Every scan is bounded per word, so a pathological line stays linear.
//!
//! The kinds (the fixed vocabulary of the script provider v2 `remote` list):
//!
//! - `pipe-shell`: `curl`/`wget` (and PowerShell's `iwr`/`irm`) piped into a shell or
//!   interpreter, or substituted into one (`bash <(curl …)`, `sh -c "$(curl …)"`,
//!   `eval "$(curl …)"`);
//! - `download-exec`: a fetch written to a file that is then run (`./f`, `sh f`, `source f`,
//!   `chmod +x f`) on the same or a later line; and a program that loads code from a URL
//!   (`import … from "https://…"`, `exec(urlopen(…))`);
//! - `pip`, `npm`: package installs and one-shot runners (`pip install`, `pipx run`, `uv add`;
//!   `npm install`, `npx`, `pnpm dlx`, `yarn add`, `bunx`, `uvx`, `npm:` specifiers);
//! - `git-clone`, `docker` (`run`, `pull`, `create`), `go-run` (`go run`/`go install` of
//!   `module@version`);
//! - `eval-subst`: `eval "$(…)"` or `` eval `…` ``, whatever runs inside;
//! - `base64-shell`: `base64 -d` piped or substituted into a shell, and `exec`/`eval` of a
//!   `b64decode`/`atob` result.

use std::collections::{BTreeSet, HashMap};

use crate::imports::logical_lines as lines;
use crate::lang::basename;

/// The longest target, in bytes (all ASCII).
pub const MAX_TARGET: usize = 512;

/// How far a rule looks along a line from the word it starts at.
const LOOK: usize = 256;

/// How far back the substitution check walks.
const LOOK_BACK: usize = 64;

/// What a remote line does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RemoteKind {
    PipeShell,
    DownloadExec,
    Pip,
    Npm,
    GitClone,
    Docker,
    GoRun,
    EvalSubst,
    Base64Shell,
}

impl RemoteKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RemoteKind::PipeShell => "pipe-shell",
            RemoteKind::DownloadExec => "download-exec",
            RemoteKind::Pip => "pip",
            RemoteKind::Npm => "npm",
            RemoteKind::GitClone => "git-clone",
            RemoteKind::Docker => "docker",
            RemoteKind::GoRun => "go-run",
            RemoteKind::EvalSubst => "eval-subst",
            RemoteKind::Base64Shell => "base64-shell",
        }
    }
}

/// Ordered by the bytes of the word, as the bound list is sorted.
impl Ord for RemoteKind {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for RemoteKind {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// One remote line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Remote {
    /// The index the caller gave for the file.
    pub file: usize,
    /// 1-based; a continued line reports its first line.
    pub line: u32,
    pub kind: RemoteKind,
    /// The URL, package or image (for `pip` and `npm`, the whole command tail after the
    /// sub-command; for `docker`, the tail when an unknown option comes first). Credentials in a
    /// URL are replaced by `***`. Clean ASCII (single spaces, `%XX` for any other byte), at
    /// most [`MAX_TARGET`] bytes, `?` when nothing could be extracted.
    pub target: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum T<'a> {
    W(&'a [u8]),
    /// `|`.
    Pipe,
    /// `;`, `&&`, `||`, a lone `&`.
    Seq,
    /// `(`, `$(`, a backtick.
    Open,
    /// `)`.
    Close,
    /// `<`, `>` and their compounds.
    Redir,
}

fn tokens<'a>(line: &'a [u8]) -> Vec<T<'a>> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut i = 0;
    let flush = |start: &mut Option<usize>, i: usize, out: &mut Vec<T<'a>>| {
        if let Some(s) = start.take() {
            out.push(T::W(&line[s..i]));
        }
    };
    while i < line.len() {
        let c = line[i];
        let next = line.get(i + 1).copied();
        let sep = match c {
            b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b'[' | b']' | b'{' | b'}' => {
                Some((None, 1))
            }
            b'|' if next == Some(b'|') => Some((Some(T::Seq), 2)),
            b'|' => Some((Some(T::Pipe), 1)),
            b'&' if next == Some(b'&') => Some((Some(T::Seq), 2)),
            b'&' => {
                let inner = start.is_some() && next.is_some_and(|n| !n.is_ascii_whitespace());
                if inner { None } else { Some((Some(T::Seq), 1)) }
            }
            b';' => Some((Some(T::Seq), 1)),
            b'(' | b'`' => Some((Some(T::Open), 1)),
            b'$' if next == Some(b'(') => Some((Some(T::Open), 2)),
            b')' => Some((Some(T::Close), 1)),
            b'<' | b'>' => {
                let mut n = 1;
                while matches!(line.get(i + n), Some(b'<' | b'>' | b'&')) {
                    n += 1;
                }
                Some((Some(T::Redir), n))
            }
            _ => None,
        };
        match sep {
            Some((tok, n)) => {
                flush(&mut start, i, &mut out);
                out.extend(tok);
                i += n;
            }
            None => {
                start.get_or_insert(i);
                i += 1;
            }
        }
    }
    flush(&mut start, line.len(), &mut out);
    out
}

fn name(w: &[u8]) -> Vec<u8> {
    basename(w).to_ascii_lowercase()
}

fn stem(n: &[u8], s: &[u8]) -> bool {
    n.strip_prefix(s)
        .is_some_and(|r| r.iter().all(|c| c.is_ascii_digit() || *c == b'.'))
}

fn is_interp(w: &[u8]) -> bool {
    let n = name(w);
    const NAMES: [&[u8]; 17] = [
        b"sh",
        b"dash",
        b"ash",
        b"mksh",
        b"fish",
        b"csh",
        b"tcsh",
        b"perl",
        b"ruby",
        b"nodejs",
        b"php",
        b"pwsh",
        b"powershell",
        b"iex",
        b"invoke-expression",
        b"deno",
        b"lua",
    ];
    NAMES.contains(&n.as_slice())
        || [
            &b"bash"[..],
            b"zsh",
            b"ksh",
            b"python",
            b"pypy",
            b"node",
            b"bun",
        ]
        .iter()
        .any(|s| stem(&n, s))
}

fn is_fetch(w: &[u8]) -> bool {
    matches!(
        name(w).as_slice(),
        b"curl"
            | b"wget"
            | b"fetch"
            | b"iwr"
            | b"irm"
            | b"invoke-webrequest"
            | b"invoke-restmethod"
    )
}

const WRAPPERS: [&[u8]; 9] = [
    b"sudo", b"doas", b"env", b"nohup", b"exec", b"command", b"time", b"nice", b"stdbuf",
];

/// The index of the command word of the command starting at `from`: wrappers, their options,
/// `NAME=value` words, comment marks (`#`, `//`) and YAML keys (`run:`) skipped.
fn command_head(t: &[T<'_>], from: usize) -> Option<usize> {
    let mut k = from;
    let mut value_next = false;
    while k < t.len() && k < from + 16 {
        let T::W(w) = t[k] else { return None };
        let skip = value_next
            || WRAPPERS.contains(&name(w).as_slice())
            || (w.starts_with(b"-") && k > from)
            || (w.contains(&b'=') && !w.starts_with(b"-") && !w.starts_with(b"="))
            || w.iter()
                .all(|c| matches!(c, b'#' | b'/' | b'*' | b'-' | b'!' | b';'))
            || w.ends_with(b":");
        if !skip {
            return Some(k);
        }
        value_next = matches!(w, b"-u" | b"-g" | b"-U");
        k += 1;
    }
    None
}

/// Whether the command holding `t[i]` is piped, later in its pipeline, into an interpreter.
fn pipes_to_interp(t: &[T<'_>], i: usize) -> bool {
    for k in i + 1..t.len().min(i + LOOK) {
        match t[k] {
            T::Pipe => {
                if command_head(t, k + 1).is_some_and(|h| matches!(t[h], T::W(w) if is_interp(w))) {
                    return true;
                }
            }
            T::Seq | T::Close => return false,
            _ => {}
        }
    }
    false
}

/// Whether `t[i]` is inside a substitution (`$(…)`, `<(…)`, backticks) given to an interpreter,
/// `eval`, `source` or `.`.
fn in_interp_subst(t: &[T<'_>], i: usize) -> bool {
    let mut depth = 0usize;
    let lo = i.saturating_sub(LOOK_BACK);
    let mut j = i;
    while j > lo {
        j -= 1;
        match t[j] {
            T::Close => depth += 1,
            T::Open if depth > 0 => depth -= 1,
            T::Open => {
                let mut k = j;
                while k > 0 && k + 8 > j {
                    k -= 1;
                    match t[k] {
                        T::Redir => continue,
                        T::W(w) if w.starts_with(b"-") => continue,
                        T::W(w) => {
                            return is_interp(w)
                                || matches!(name(w).as_slice(), b"eval" | b"source" | b".");
                        }
                        _ => return false,
                    }
                }
                return false;
            }
            _ => {}
        }
    }
    false
}

/// The index after the command containing `t[i]` (the next pipe, separator or bracket).
fn command_end(t: &[T<'_>], i: usize) -> usize {
    (i + 1..t.len().min(i + LOOK))
        .find(|&k| matches!(t[k], T::Pipe | T::Seq | T::Open | T::Close))
        .unwrap_or_else(|| t.len().min(i + LOOK))
}

/// The words of the command after `t[h]`, redirection targets dropped.
fn args<'a>(t: &[T<'a>], h: usize) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut redirect = false;
    for tok in &t[h + 1..command_end(t, h)] {
        match *tok {
            T::Redir => redirect = true,
            T::W(_) if redirect => redirect = false,
            T::W(w) => out.push(w),
            _ => {}
        }
    }
    out
}

/// The first operand: options skipped, the value of those in `value_opts` too.
fn operand<'a>(args: &[&'a [u8]], value_opts: &[&[u8]]) -> Option<&'a [u8]> {
    let mut k = 0;
    while k < args.len() {
        let a = args[k];
        if a == b"--" {
            return args.get(k + 1).copied();
        }
        if a.starts_with(b"-") && a.len() > 1 {
            k += if !a.contains(&b'=') && value_opts.contains(&a) {
                2
            } else {
                1
            };
            continue;
        }
        return Some(a);
    }
    None
}

/// `scheme://user:secret@host/…` → `scheme://***@host/…` (plan SR-D34), for every URL in the
/// word (R2-11): a target is request content and is kept, so credentials in a URL are not.
fn mask_userinfo(word: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(word.len());
    let mut i = 0;
    while let Some(p) = word[i..].windows(3).position(|w| w == b"://") {
        let start = i + p + 3;
        out.extend_from_slice(&word[i..start]);
        let end = word[start..]
            .iter()
            .position(|c| matches!(c, b'/' | b'?' | b'#'))
            .map_or(word.len(), |q| start + q);
        match word[start..end].iter().rposition(|&c| c == b'@') {
            Some(at) => {
                out.extend_from_slice(b"***");
                out.extend_from_slice(&word[start + at..end]);
            }
            None => out.extend_from_slice(&word[start..end]),
        }
        i = end;
    }
    out.extend_from_slice(&word[i..]);
    out
}

/// Options whose value is a credential: the next word, or the text after `=`.
const CREDENTIAL_OPTIONS: [&[u8]; 2] = [b"--password", b"--token"];

/// Options whose value is a credential when it holds a `:` (`user:password`, as curl takes);
/// a bare user name is kept, and `pip --user` is a flag.
const USER_OPTIONS: [&[u8]; 2] = [b"-u", b"--user"];

/// Whether `word`, which follows `prev`, is a credential option's value (masked whole).
fn masks_next(prev: &[u8], word: &[u8]) -> bool {
    CREDENTIAL_OPTIONS.contains(&prev) || (USER_OPTIONS.contains(&prev) && word.contains(&b':'))
}

/// The word with any credential it carries masked: the value of a credential option (when
/// `after_option`, the whole word) and the userinfo of every URL.
fn mask_word(word: &[u8], after_option: bool) -> Vec<u8> {
    if after_option {
        return b"***".to_vec();
    }
    if word
        .strip_prefix(b"--user=")
        .is_some_and(|r| r.contains(&b':'))
    {
        return b"--user=***".to_vec();
    }
    for name in CREDENTIAL_OPTIONS {
        if word.strip_prefix(name).is_some_and(|r| r.starts_with(b"=")) {
            return [name, &b"=***"[..]].concat();
        }
    }
    mask_userinfo(word)
}

/// Clean ASCII: words of bytes 0x21–0x7E joined by single spaces, any other byte as `%XX`,
/// at most [`MAX_TARGET`] bytes, `?` when empty. Credentials are masked ([`mask_word`]).
fn clean(b: &[u8]) -> String {
    let mut s = String::new();
    let mut prev: &[u8] = b"";
    for word in b
        .split(|c| c.is_ascii_whitespace())
        .filter(|w| !w.is_empty())
    {
        let masked = mask_word(word, masks_next(prev, word));
        prev = word;
        let word = masked.as_slice();
        if s.len() >= MAX_TARGET {
            break;
        }
        if !s.is_empty() {
            s.push(' ');
        }
        for &c in word {
            if (0x21..=0x7e).contains(&c) {
                s.push(char::from(c));
            } else {
                s.push_str(&format!("%{c:02X}"));
            }
            if s.len() >= MAX_TARGET {
                break;
            }
        }
    }
    s.truncate(MAX_TARGET);
    while s.ends_with(' ') {
        s.pop();
    }
    if s.is_empty() {
        s.push('?');
    }
    s
}

/// Docker long flags that take no value.
const DOCKER_FLAGS: [&[u8]; 12] = [
    b"--rm",
    b"--detach",
    b"--interactive",
    b"--tty",
    b"--privileged",
    b"--init",
    b"--read-only",
    b"--quiet",
    b"--all-tags",
    b"--disable-content-trust",
    b"--no-healthcheck",
    b"--sig-proxy",
];
const GIT_VALUE: [&[u8]; 17] = [
    b"-b",
    b"--branch",
    b"-o",
    b"--origin",
    b"--depth",
    b"-c",
    b"--config",
    b"--reference",
    b"--separate-git-dir",
    b"-j",
    b"--jobs",
    b"--template",
    b"-u",
    b"--upload-pack",
    b"--filter",
    b"--shallow-since",
    b"--shallow-exclude",
];
const DOCKER_VALUE: [&[u8]; 28] = [
    b"-v",
    b"--volume",
    b"-e",
    b"--env",
    b"--env-file",
    b"-p",
    b"--publish",
    b"-w",
    b"--workdir",
    b"--name",
    b"--network",
    b"--net",
    b"--entrypoint",
    b"-u",
    b"--user",
    b"--mount",
    b"--platform",
    b"-l",
    b"--label",
    b"-h",
    b"--hostname",
    b"--add-host",
    b"--cpus",
    b"-m",
    b"--memory",
    b"--pull",
    b"--restart",
    b"--device",
];
const GO_VALUE: [&[u8]; 8] = [
    b"-C",
    b"-o",
    b"-tags",
    b"-ldflags",
    b"-gcflags",
    b"-mod",
    b"-exec",
    b"-p",
];

/// A package rule at `t[h]`: (kind, target).
fn package_rule(t: &[T<'_>], h: usize, head: bool) -> Option<(RemoteKind, String)> {
    let T::W(w) = t[h] else { return None };
    let n = name(w);
    let a = args(t, h);
    let first = a.first().copied();
    // `<words up to and including the sub-command>` when there is no operand.
    let phrase = |sub_words: usize| {
        let mut p = n.clone();
        for s in a.iter().take(sub_words) {
            p.push(b' ');
            p.extend_from_slice(s);
        }
        clean(&p)
    };
    // The whole command tail after the sub-command (finding 12: a second package or an
    // option's value is part of what is fetched), or the phrase when there is none.
    let with = |kind, sub_words: usize| {
        let tail = &a[sub_words.min(a.len())..];
        let target = if tail.is_empty() {
            phrase(sub_words)
        } else {
            clean(&tail.join(&b' '))
        };
        Some((kind, target))
    };
    match n.as_slice() {
        _ if stem(&n, b"pip") && first == Some(b"install") => with(RemoteKind::Pip, 1),
        b"pipx" if matches!(first, Some(b"install" | b"run")) => with(RemoteKind::Pip, 1),
        b"uv" if first == Some(b"add") => with(RemoteKind::Pip, 1),
        b"uv"
            if first == Some(b"tool") && matches!(a.get(1).copied(), Some(b"install" | b"run")) =>
        {
            with(RemoteKind::Pip, 2)
        }
        b"npm"
            if matches!(
                first,
                Some(b"install" | b"i" | b"add" | b"ci" | b"exec" | b"x" | b"update" | b"up")
            ) =>
        {
            with(RemoteKind::Npm, 1)
        }
        b"pnpm"
            if matches!(
                first,
                Some(b"add" | b"install" | b"i" | b"dlx" | b"exec" | b"update" | b"up")
            ) =>
        {
            with(RemoteKind::Npm, 1)
        }
        b"yarn" if matches!(first, Some(b"add" | b"install" | b"dlx")) => with(RemoteKind::Npm, 1),
        b"yarn" if head && a.is_empty() => Some((RemoteKind::Npm, clean(b"yarn"))),
        b"bun" if matches!(first, Some(b"add" | b"install" | b"i" | b"x")) => {
            with(RemoteKind::Npm, 1)
        }
        b"npx" | b"pnpx" | b"bunx" | b"uvx" => {
            (!a.is_empty()).then(|| (RemoteKind::Npm, clean(&a.join(&b' '))))
        }
        b"git" => {
            let mut k = 0;
            while k < a.len() && a[k].starts_with(b"-") {
                k += if matches!(
                    a[k],
                    b"-C" | b"-c" | b"--git-dir" | b"--work-tree" | b"--namespace"
                ) {
                    2
                } else {
                    1
                };
            }
            (a.get(k).copied() == Some(b"clone"))
                .then(|| operand(&a[k + 1..], &GIT_VALUE))
                .flatten()
                .map(|op| (RemoteKind::GitClone, clean(op)))
        }
        b"docker" | b"podman" | b"nerdctl" => {
            let sub = match (first, a.get(1).copied()) {
                (Some(b"run" | b"pull" | b"create"), _) => 1,
                (Some(b"container"), Some(b"run" | b"create")) => 2,
                (Some(b"image"), Some(b"pull")) => 2,
                _ => return None,
            };
            docker_image(&a[sub..]).map(|op| (RemoteKind::Docker, op))
        }
        b"go" if matches!(first, Some(b"run" | b"install")) => operand(&a[1..], &GO_VALUE)
            .filter(|op| op.contains(&b'@'))
            .map(|op| (RemoteKind::GoRun, clean(op))),
        _ => None,
    }
}

/// The image of `docker run|pull|create …`: the first operand, or the whole tail when an option
/// pp does not know (and so cannot tell whether it takes a value) comes first.
fn docker_image(args: &[&[u8]]) -> Option<String> {
    let mut k = 0;
    while k < args.len() {
        let a = args[k];
        if a == b"--" {
            return args.get(k + 1).map(|op| clean(op));
        }
        if !a.starts_with(b"-") || a.len() == 1 {
            return Some(clean(a));
        }
        if a.contains(&b'=') {
            k += 1;
        } else if DOCKER_VALUE.contains(&a) {
            k += 2;
        } else if a.starts_with(b"--") && !DOCKER_FLAGS.contains(&a) {
            return Some(clean(&args.join(&b' ')));
        } else {
            k += 1;
        }
    }
    None
}

/// The file a fetch at `t[i]` writes, if any.
fn output_of<'a>(t: &[T<'a>], i: usize, url: Option<&'a [u8]>) -> Option<Vec<u8>> {
    let T::W(fetch) = t[i] else { return None };
    let n = name(fetch);
    let end = command_end(t, i);
    let words: Vec<&[u8]> = t[i + 1..end]
        .iter()
        .filter_map(|x| match *x {
            T::W(w) => Some(w),
            _ => None,
        })
        .collect();
    let remote_name = || {
        let u = url?;
        let u = u.split(|c| matches!(c, b'?' | b'#')).next().unwrap_or(u);
        let b = basename(u);
        (!b.is_empty() && !b.contains(&b':')).then(|| b.to_vec())
    };
    let mut out: Option<Vec<u8>> = None;
    let mut remote = n == b"wget";
    let (short, long) = if n == b"wget" {
        (b'O', &b"--output-document"[..])
    } else {
        (b'o', &b"--output"[..])
    };
    let mut k = 0;
    while k < words.len() {
        let w = words[k];
        if w == long || (n != b"wget" && n != b"curl" && w.eq_ignore_ascii_case(b"-outfile")) {
            out = words.get(k + 1).map(|v| v.to_vec());
        } else if let Some(v) = w.strip_prefix(long).and_then(|r| r.strip_prefix(b"=")) {
            out = Some(v.to_vec());
        } else if n == b"curl" && matches!(w, b"--remote-name" | b"--remote-name-all") {
            remote = true;
        } else if w.len() > 1 && w[0] == b'-' && w[1] != b'-' {
            let flags = &w[1..];
            if let Some(p) = flags.iter().position(|&c| c == short) {
                let rest = &flags[p + 1..];
                out = if rest.is_empty() {
                    words.get(k + 1).map(|v| v.to_vec())
                } else {
                    Some(rest.to_vec())
                };
            } else if n == b"curl" && flags.contains(&b'O') {
                remote = true;
            }
        }
        k += 1;
    }
    if out.is_none() {
        // `curl URL > f` (not `2> f`).
        for k in i + 1..end {
            if t[k] == T::Redir
                && !matches!(t[k - 1], T::W(w) if w.iter().all(u8::is_ascii_digit))
                && let Some(T::W(f)) = t.get(k + 1)
            {
                out = Some(f.to_vec());
                break;
            }
        }
    }
    if out.is_none() && remote {
        out = remote_name();
    }
    out.filter(|f| !f.is_empty() && f != b"-")
}

const CHMOD_MODES: [&[u8]; 11] = [
    b"+x", b"u+x", b"a+x", b"ug+x", b"755", b"0755", b"700", b"0700", b"775", b"0775", b"777",
];

/// Whether `t[k]` (a word) is run: an interpreter's operand, `source`d, made executable, or a
/// path in command position.
fn exec_form(t: &[T<'_>], k: usize) -> bool {
    let T::W(w) = t[k] else { return false };
    let mut j = k;
    while j > 0 && k - j < 4 {
        j -= 1;
        match t[j] {
            T::W(p) if p.starts_with(b"-") => continue,
            T::W(p) => {
                let pn = name(p);
                if is_interp(p) || matches!(pn.as_slice(), b"source" | b"." | b"exec") {
                    return true;
                }
                if CHMOD_MODES.contains(&p)
                    && j > 0
                    && matches!(t[j - 1], T::W(c) if name(c) == b"chmod")
                {
                    return true;
                }
                break;
            }
            _ => break,
        }
    }
    let command_position = k == 0
        || matches!(t[k - 1], T::Pipe | T::Seq | T::Open)
        || matches!(t[k - 1], T::W(p) if WRAPPERS.contains(&name(p).as_slice()));
    command_position && w.contains(&b'/')
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `eval "$(…)"`, `eval $(…)`, `` eval `…` ``: the inner text.
fn eval_substs(line: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(p) = line.get(from..).and_then(|r| find(r, b"eval")) {
        let at = from + p;
        from = at + 4;
        let before_ok = at == 0 || !(line[at - 1].is_ascii_alphanumeric() || line[at - 1] == b'_');
        if !before_ok || !line.get(at + 4).is_some_and(|c| *c == b' ' || *c == b'\t') {
            continue;
        }
        let mut i = at + 4;
        while i < line.len() && matches!(line[i], b' ' | b'\t' | b'"') {
            i += 1;
        }
        let inner = match (line.get(i), line.get(i + 1)) {
            (Some(b'$'), Some(b'(')) => {
                let mut depth = 0usize;
                let mut j = i + 1;
                let start = i + 2;
                // Bounded (finding 10): the target is cut at MAX_TARGET anyway.
                let limit = line.len().min(start + 4 * MAX_TARGET);
                let mut end = limit;
                while j < limit {
                    match line[j] {
                        b'(' => depth += 1,
                        b')' => {
                            depth -= 1;
                            if depth == 0 {
                                end = j;
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                &line[start..end]
            }
            (Some(b'`'), _) => {
                let start = i + 1;
                let limit = line.len().min(start + 4 * MAX_TARGET);
                let end = line[start..limit]
                    .iter()
                    .position(|&c| c == b'`')
                    .map_or(limit, |q| start + q);
                &line[start..end]
            }
            _ => continue,
        };
        out.push(clean(inner));
    }
    out
}

/// `exec(`/`eval(` of decoded or fetched content in a program's own language.
fn language_rules(line: &[u8], t: &[T<'_>], found: &mut Vec<(RemoteKind, String)>) {
    let runs = [&b"exec("[..], b"eval(", b"Function(", b"compile("]
        .iter()
        .any(|p| find(line, p).is_some());
    if !runs {
        return;
    }
    if let Some(decoder) = [&b"b64decode"[..], b"atob(", b"base64"]
        .iter()
        .find(|d| find(line, d).is_some())
    {
        let blob = line
            .split(|c| matches!(c, b'"' | b'\'' | b'`'))
            .skip(1)
            .step_by(2)
            .find(|s| {
                s.len() >= 8
                    && s.iter().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'_' | b'-')
                    })
            });
        let target = blob.unwrap_or_else(|| decoder.strip_suffix(b"(").unwrap_or(decoder));
        found.push((RemoteKind::Base64Shell, clean(target)));
    }
    let fetchers: [&[u8]; 8] = [
        b"urlopen",
        b"requests.get",
        b"urllib",
        b"fetch(",
        b"http.get",
        b"https.get",
        b"httpx.get",
        b"urlretrieve",
    ];
    if let Some(f) = fetchers.iter().find(|f| find(line, f).is_some()) {
        let url = t.iter().find_map(|x| match x {
            T::W(w) if find(w, b"://").is_some() => Some(*w),
            _ => None,
        });
        found.push((RemoteKind::DownloadExec, clean(url.unwrap_or(f))));
    }
}

/// The remote fetches in `text`, the file the caller numbers `file`: sorted by (line, kind word,
/// target), unique.
pub fn scan_remote(file: usize, text: &[u8]) -> Vec<Remote> {
    let lines = lines(text);
    let toks: Vec<Vec<T<'_>>> = lines.iter().map(|(_, l)| tokens(l)).collect();

    // Where each basename is last run: (line index, token index).
    let mut runs: HashMap<&[u8], (usize, usize)> = HashMap::new();
    for (li, t) in toks.iter().enumerate() {
        for k in 0..t.len() {
            if let T::W(w) = t[k]
                && exec_form(t, k)
            {
                runs.insert(basename(w), (li, k));
            }
        }
    }

    let mut set: BTreeSet<(u32, RemoteKind, String)> = BTreeSet::new();
    for (li, ((line_no, line), t)) in lines.iter().zip(&toks).enumerate() {
        let mut found: Vec<(RemoteKind, String)> = Vec::new();
        let head_of: Vec<Option<usize>> = {
            let mut v = vec![None; t.len()];
            let mut start = 0;
            for k in 0..=t.len() {
                if k == t.len() || matches!(t[k], T::Pipe | T::Seq | T::Open | T::Close) {
                    if let Some(h) = command_head(t, start) {
                        v[h] = Some(h);
                    }
                    start = k + 1;
                }
            }
            v
        };
        for k in 0..t.len() {
            let T::W(w) = t[k] else { continue };
            if is_fetch(w) {
                let end = command_end(t, k);
                let words: Vec<&[u8]> = t[k + 1..end]
                    .iter()
                    .filter_map(|x| match *x {
                        T::W(w) => Some(w),
                        _ => None,
                    })
                    .collect();
                let url = words
                    .iter()
                    .find(|w| find(w, b"://").is_some())
                    .or_else(|| words.iter().find(|w| !w.starts_with(b"-")))
                    .copied();
                let target = clean(url.unwrap_or(b"?"));
                if pipes_to_interp(t, k) || in_interp_subst(t, k) {
                    found.push((RemoteKind::PipeShell, target));
                } else if let Some(out) = output_of(t, k, url)
                    && runs.get(basename(&out)).is_some_and(|&pos| pos > (li, k))
                {
                    found.push((RemoteKind::DownloadExec, target));
                }
                continue;
            }
            if name(w) == b"base64" {
                let decodes = args(t, k).iter().any(|a| {
                    *a == b"--decode"
                        || (a.len() > 1
                            && a[0] == b'-'
                            && a[1] != b'-'
                            && a[1..].iter().any(|c| matches!(c, b'd' | b'D')))
                });
                if decodes && (pipes_to_interp(t, k) || in_interp_subst(t, k)) {
                    found.push((RemoteKind::Base64Shell, base64_blob(t, k)));
                }
                continue;
            }
            // Remote module specifiers: `from "https://…"`, `import("https://…")`, `npm:`.
            let loader = k > 0
                && (matches!(t[k - 1], T::W(p) if p == b"from" || p == b"import")
                    || (t[k - 1] == T::Open
                        && k > 1
                        && matches!(t[k - 2], T::W(p) if p == b"import" || p == b"require")));
            if loader {
                if w.starts_with(b"https://") || w.starts_with(b"http://") {
                    found.push((RemoteKind::DownloadExec, clean(w)));
                    continue;
                }
                if w.starts_with(b"npm:") || w.starts_with(b"jsr:") {
                    found.push((RemoteKind::Npm, clean(w)));
                    continue;
                }
            }
            if let Some(hit) = package_rule(t, k, head_of[k].is_some()) {
                found.push(hit);
            }
        }
        for inner in eval_substs(line) {
            found.push((RemoteKind::EvalSubst, inner));
        }
        language_rules(line, t, &mut found);
        set.extend(found.into_iter().map(|(k, s)| (*line_no, k, s)));
    }
    set.into_iter()
        .map(|(line, kind, target)| Remote {
            file,
            line,
            kind,
            target,
        })
        .collect()
}

/// The encoded text fed to `base64` at `t[k]`: the last word of an `echo`/`printf` earlier in its
/// pipeline, else `base64`.
fn base64_blob(t: &[T<'_>], k: usize) -> String {
    let lo = k.saturating_sub(LOOK_BACK);
    let mut j = k;
    while j > lo {
        j -= 1;
        match t[j] {
            T::W(w) if matches!(name(w).as_slice(), b"echo" | b"printf") => {
                let end = command_end(t, j);
                if let Some(T::W(last)) = t[j + 1..end].iter().rev().find(|x| matches!(x, T::W(_)))
                {
                    return clean(last);
                }
                break;
            }
            T::Seq | T::Open | T::Close => break,
            _ => {}
        }
    }
    clean(b"base64")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_split_words_and_operators() {
        let t = tokens(b"a \"b|c\" && d; e & f$(g) <(h) 2>&1 x?a=1&b=2");
        assert_eq!(
            t,
            vec![
                T::W(b"a"),
                T::W(b"b"),
                T::Pipe,
                T::W(b"c"),
                T::Seq,
                T::W(b"d"),
                T::Seq,
                T::W(b"e"),
                T::Seq,
                T::W(b"f"),
                T::Open,
                T::W(b"g"),
                T::Close,
                T::Redir,
                T::Open,
                T::W(b"h"),
                T::Close,
                T::W(b"2"),
                T::Redir,
                T::W(b"1"),
                T::W(b"x?a=1&b=2"),
            ]
        );
    }

    #[test]
    fn clean_keeps_printable_ascii_only() {
        assert_eq!(clean(b""), "?");
        assert_eq!(clean(b"  a  b "), "a b");
        assert_eq!(clean(b"a\x00b"), "a%00b");
        assert_eq!(clean(&[b'a'; 600]).len(), MAX_TARGET);
        let spaced = format!("{} b", "a".repeat(MAX_TARGET - 1));
        assert_eq!(clean(spaced.as_bytes()), "a".repeat(MAX_TARGET - 1));
    }
}

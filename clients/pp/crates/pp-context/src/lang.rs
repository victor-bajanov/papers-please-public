// SPDX-License-Identifier: BUSL-1.1
//! The language of a file (script-review design §3.2: "by the file's language, from the shebang,
//! then the extension") and whether its bytes are text or binary (§3.1: "a NUL byte in the first
//! 8 KiB, or an executable header").
//!
//! Pure functions over bytes: nothing here touches the file system.

/// What the import follower knows how to read. Task runner files have their own entries: their
/// names, not their extensions, say what they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Language {
    /// sh, bash, zsh and the other Bourne-family shells.
    Shell,
    Python,
    JavaScript,
    TypeScript,
    /// `Makefile`, `makefile`, `GNUmakefile`, `*.mk`.
    Make,
    /// `justfile`, `Justfile`, `.justfile`, `*.just`.
    Just,
    /// `Taskfile.yml` and its spellings.
    Taskfile,
    /// `package.json`.
    PackageJson,
    /// Anything else: not parsed for imports.
    Unknown,
}

/// How many leading bytes the binary check reads.
pub const SNIFF_BYTES: usize = 8192;

/// The executable headers that make a file binary: ELF, Mach-O (32 and 64 bit, both byte
/// orders) and fat Mach-O (32 and 64 bit). Exactly the headers of the V1 classification vectors
/// and the server's `classifyContent` (plan SR-D31).
const MAGICS: [[u8; 4]; 7] = [
    [0x7f, b'E', b'L', b'F'],
    [0xfe, 0xed, 0xfa, 0xce],
    [0xfe, 0xed, 0xfa, 0xcf],
    [0xce, 0xfa, 0xed, 0xfe],
    [0xcf, 0xfa, 0xed, 0xfe],
    [0xca, 0xfe, 0xba, 0xbe],
    [0xca, 0xfe, 0xba, 0xbf],
];

/// Whether `bytes` (the whole file, or at least its first [`SNIFF_BYTES`]) are binary, in the
/// order of plan SR-D31 and the server's `classifyContent`: an executable header is binary; else a
/// `#!` start is text (a script with an appended payload is still a script); else a NUL in the
/// first [`SNIFF_BYTES`] bytes is binary; else text.
pub fn is_binary(bytes: &[u8]) -> bool {
    if has_executable_header(bytes) {
        return true;
    }
    if bytes.starts_with(b"#!") {
        return false;
    }
    bytes[..bytes.len().min(SNIFF_BYTES)].contains(&0)
}

/// Whether `bytes` start with one of the executable headers. A file binary only by the NUL rule
/// is still read by the import follower (an interpreter runs it; plan SR-D33).
pub fn has_executable_header(bytes: &[u8]) -> bool {
    MAGICS.iter().any(|m| bytes.starts_with(m))
}

/// The basename of a path: the part after the last `/`, with trailing `/` dropped.
pub(crate) fn basename(path: &[u8]) -> &[u8] {
    let mut p = path;
    while p.len() > 1 && p.ends_with(b"/") {
        p = &p[..p.len() - 1];
    }
    match p.iter().rposition(|&c| c == b'/') {
        Some(i) => &p[i + 1..],
        None => p,
    }
}

/// The language named by an interpreter's basename, if pp knows it.
/// The language an interpreter (by basename, case-insensitively, a trailing version allowed)
/// runs its script operand as.
pub fn language_of_interpreter(name: &[u8]) -> Option<Language> {
    let name = name.to_ascii_lowercase();
    let n = name.as_slice();
    let stem_is = |stem: &[u8]| {
        n.strip_prefix(stem)
            .is_some_and(|rest| rest.iter().all(|c| c.is_ascii_digit() || *c == b'.'))
    };
    if [
        &b"sh"[..],
        b"bash",
        b"zsh",
        b"dash",
        b"ksh",
        b"mksh",
        b"ash",
        b"busybox",
    ]
    .contains(&n)
        || stem_is(b"bash")
        || stem_is(b"zsh")
        || stem_is(b"ksh")
    {
        Some(Language::Shell)
    } else if stem_is(b"python") || stem_is(b"pypy") || n == b"pythonw" {
        Some(Language::Python)
    } else if stem_is(b"node") || n == b"nodejs" || n == b"bun" {
        Some(Language::JavaScript)
    } else if [&b"deno"[..], b"ts-node", b"tsx"].contains(&n) {
        Some(Language::TypeScript)
    } else {
        None
    }
}

/// The interpreter a `#!` line names: its first word's basename, or for `env`, the first word
/// after `env`'s options and `NAME=value` words.
fn shebang_interpreter(head: &[u8]) -> Option<&[u8]> {
    let rest = head.strip_prefix(b"#!")?;
    let line = rest.split(|&c| c == b'\n').next().unwrap_or(rest);
    let mut words = line
        .split(|c| c.is_ascii_whitespace())
        .filter(|w| !w.is_empty());
    let first = basename(words.next()?);
    if first != b"env" {
        return Some(first);
    }
    words
        .find(|w| !w.starts_with(b"-") && !w.contains(&b'='))
        .map(basename)
}

/// The language a `#!` line names, when pp knows the interpreter.
pub fn shebang_language(head: &[u8]) -> Option<Language> {
    shebang_interpreter(head).and_then(language_of_interpreter)
}

/// The language the file name says: a task runner file name, else the extension (matched
/// case-insensitively).
pub fn name_language(path: &[u8]) -> Option<Language> {
    let name = basename(path);
    match name {
        b"Makefile" | b"makefile" | b"GNUmakefile" => return Some(Language::Make),
        b"justfile" | b"Justfile" | b".justfile" => return Some(Language::Just),
        b"Taskfile.yml" | b"Taskfile.yaml" | b"taskfile.yml" | b"taskfile.yaml" => {
            return Some(Language::Taskfile);
        }
        b"package.json" => return Some(Language::PackageJson),
        _ => {}
    }
    let ext = match name.iter().rposition(|&c| c == b'.') {
        Some(i) if i > 0 => name[i + 1..].to_ascii_lowercase(),
        _ => return None,
    };
    match ext.as_slice() {
        b"sh" | b"bash" | b"zsh" | b"ksh" => Some(Language::Shell),
        b"py" | b"pyw" => Some(Language::Python),
        b"js" | b"mjs" | b"cjs" | b"jsx" => Some(Language::JavaScript),
        b"ts" | b"mts" | b"cts" | b"tsx" => Some(Language::TypeScript),
        b"mk" => Some(Language::Make),
        b"just" => Some(Language::Just),
        _ => None,
    }
}

/// The language of the file at `path` whose first bytes are `head`: the shebang's interpreter when
/// pp knows it, else the file name (task runner files), else the extension, else
/// [`Language::Unknown`]. The import follower reads a file in every language these name (and the
/// interpreter's, when known), not only this one.
pub fn language_of(path: &[u8], head: &[u8]) -> Language {
    shebang_language(head)
        .or_else(|| name_language(path))
        .unwrap_or(Language::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basename_takes_the_last_component() {
        assert_eq!(basename(b"/usr/bin/env"), b"env");
        assert_eq!(basename(b"env"), b"env");
        assert_eq!(basename(b"/a/b/"), b"b");
        assert_eq!(basename(b"/"), b"");
        assert_eq!(basename(b""), b"");
    }

    #[test]
    fn versioned_interpreters_are_recognised() {
        assert_eq!(
            language_of_interpreter(b"python3.13"),
            Some(Language::Python)
        );
        assert_eq!(
            language_of_interpreter(b"node22"),
            Some(Language::JavaScript)
        );
        assert_eq!(language_of_interpreter(b"BASH"), Some(Language::Shell));
        assert_eq!(language_of_interpreter(b"python3-config"), None);
        assert_eq!(language_of_interpreter(b"perl"), None);
    }
}

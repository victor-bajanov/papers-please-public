// SPDX-License-Identifier: BUSL-1.1
//! The only module that writes to the terminal (plan H2).
//!
//! pp's own messages go to stderr as one line, `pp: <reason>`. Every reason is fixed text plus
//! names, references and ids from the binding, never a value, a line of `.pp.env` or server text;
//! as a last defence, any byte outside printable ASCII (except in the binding's display-quoted
//! form, which is ASCII already) is replaced with `?`. The child's output reaches the terminal
//! only through [`child_stdout`] and [`child_stderr`], after the masker, unless `pp run
//! --no-masking`: then the child writes to pp's own stdout and stderr directly, unmasked
//! (PROTOCOL.md §14.1). Write errors are ignored: there is nowhere left to report them.

use std::io::Write as _;

/// Printable ASCII and the `←` and `…` of the Display; anything else becomes `?`.
fn sanitise(s: &str) -> String {
    s.chars()
        .map(|c| {
            if (' '..='~').contains(&c) || c == '←' || c == '…' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

#[cfg(test)]
thread_local! {
    /// pp lines printed by this thread (tests run in parallel threads of one process, so a
    /// process-wide count would see other tests' lines; F-1).
    static LINES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many pp lines the calling thread printed (tests).
#[cfg(test)]
pub fn lines_printed() -> usize {
    LINES.with(std::cell::Cell::get)
}

/// One pp line on stderr: `pp: <msg>`.
pub fn line(msg: &str) {
    #[cfg(test)]
    LINES.with(|n| n.set(n.get() + 1));
    let text = format!("pp: {}\n", sanitise(msg));
    let mut e = std::io::stderr().lock();
    let _ = e.write_all(text.as_bytes());
    let _ = e.flush();
}

/// Several pp lines on stderr, written at once so no other thread's line falls between them.
pub fn lines(msgs: &[&str]) {
    #[cfg(test)]
    LINES.with(|n| n.set(n.get() + msgs.len()));
    let text: String = msgs
        .iter()
        .map(|m| format!("pp: {}\n", sanitise(m)))
        .collect();
    let mut e = std::io::stderr().lock();
    let _ = e.write_all(text.as_bytes());
    let _ = e.flush();
}

/// Text on stdout: `pp --version`, `pp run --dry-run` and `pp ssh-agent pending` only, whose
/// output is the answer.
pub fn stdout_text(text: &str) {
    let mut o = std::io::stdout().lock();
    let _ = o.write_all(sanitise_block(text).as_bytes());
    let _ = o.flush();
}

/// Like [`sanitise`], keeping newlines.
fn sanitise_block(text: &str) -> String {
    text.split('\n')
        .map(sanitise)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Masked child stdout bytes.
pub fn child_stdout(bytes: &[u8]) -> bool {
    let mut o = std::io::stdout().lock();
    o.write_all(bytes).and_then(|()| o.flush()).is_ok()
}

/// Masked child stderr bytes.
pub fn child_stderr(bytes: &[u8]) -> bool {
    let mut e = std::io::stderr().lock();
    e.write_all(bytes).and_then(|()| e.flush()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitise_replaces_control_and_non_ascii_but_keeps_the_display_arrows() {
        assert_eq!(sanitise("a\u{1b}[2Kb\u{202e}c"), "a?[2Kb?c");
        assert_eq!(sanitise("T ← vault://r/f …"), "T ← vault://r/f …");
        assert_eq!(sanitise_block("a\nb\u{7}"), "a\nb?");
    }
}

// SPDX-License-Identifier: BUSL-1.1
//! The stated intent (PROTOCOL.md §6.1, revision 3; plan SR-D1, SR-D30). Vectors: `intent.json`.
//!
//! The server's rule needs Unicode category tables (the display text cleaner), which pp does not
//! carry. pp checks a conservative subset that never refuses a valid intent:
//!
//! - [`intent_problem`] is the binding's check ([`crate::binding::CoreBinding::with_intent`]):
//!   empty, over 500 UTF-16 units, any of U+0000–U+001F, U+007F–U+009F, U+2028, U+2029, U+061C,
//!   U+200E, U+200F, U+202A–U+202E, U+2066–U+2069 or two consecutive U+0020 ("not clean text"),
//!   a private-use character, a leading or trailing U+0020, in the order of the server's checks.
//! - [`local_intent`] is the `--intent` check: it first trims `char::is_whitespace` (Unicode
//!   `White_Space`) at both ends, then applies [`intent_problem`] to what remains.
//!
//! Everything else (other Cf characters, other whitespace inside, combining overruns, visibly
//! blank text) is left to the server, which refuses it as `invalid_request`. Reasons are fixed
//! text and never quote the intent.

/// The intent's limit in UTF-16 code units (the contract's `LIMITS.reason`).
pub const INTENT_MAX: usize = 500;

/// Refusal: nothing is left.
pub const EMPTY: &str = "empty";
/// Refusal: over [`INTENT_MAX`] UTF-16 units.
pub const OVER_LIMIT: &str = "over 500 UTF-16 units";
/// Refusal: a control, separator or bidi character, or two consecutive spaces.
pub const NOT_CLEAN: &str = "not clean text";
/// Refusal: a private-use character (SR-D30).
pub const PRIVATE_USE: &str = "private-use character";
/// Refusal: the binding's intent starts or ends with U+0020.
pub const EDGE_SPACE: &str = "leading or trailing space";

/// A character the local subset refuses as "not clean text".
fn is_refused_char(c: char) -> bool {
    matches!(
        c,
        '\u{0000}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// The three private-use areas: U+E000–U+F8FF, U+F0000–U+FFFFD, U+100000–U+10FFFD.
pub fn is_private_use(c: char) -> bool {
    matches!(
        c,
        '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{FFFFD}' | '\u{100000}'..='\u{10FFFD}'
    )
}

/// Why the binding refuses `s` as its intent (a fixed reason), or `None` when the subset lets it
/// through. Never refuses an intent the server accepts.
pub fn intent_problem(s: &str) -> Option<&'static str> {
    if s.is_empty() {
        return Some(EMPTY);
    }
    if s.encode_utf16().count() > INTENT_MAX {
        return Some(OVER_LIMIT);
    }
    if s.chars().any(is_refused_char) || s.contains("  ") {
        return Some(NOT_CLEAN);
    }
    if s.chars().any(is_private_use) {
        return Some(PRIVATE_USE);
    }
    if s.starts_with(' ') || s.ends_with(' ') {
        return Some(EDGE_SPACE);
    }
    None
}

/// pp's check of `--intent`: the text to send (trimmed of `White_Space` at both ends), or the
/// fixed reason it is refused before any request. [`EMPTY`] means nothing was given.
pub fn local_intent(s: &str) -> Result<&str, &'static str> {
    let t = s.trim_matches(char::is_whitespace);
    match intent_problem(t) {
        None => Ok(t),
        Some(why) => Err(why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trimmed_text_never_fails_the_edge_space_rule() {
        for s in [" a ", "\u{a0}a\u{3000}", "\ta\n"] {
            assert_eq!(local_intent(s), Ok("a"));
        }
    }
}

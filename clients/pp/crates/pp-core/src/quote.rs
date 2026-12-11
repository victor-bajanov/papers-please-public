// SPDX-License-Identifier: BUSL-1.1
//! Display quoting `q(s)` (PROTOCOL.md §7, plan Q8 as amended by §13).
//!
//! The output is printable ASCII with no two consecutive spaces and never a backtick, so the
//! contract's `cleanDialogText` leaves it unchanged and it cannot open or close the backticks that
//! delimit the action's command and directory. Vectors: `display-quoting.json`.

use std::fmt::Write as _;

fn is_bare(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c)
}

/// `q(s)` of PROTOCOL.md §7.
pub fn q(s: &str) -> String {
    if s.is_empty() {
        return "''".to_owned();
    }
    if s.chars().all(is_bare) {
        return s.to_owned();
    }
    if s.chars().all(|c| matches!(c, ' '..='~') && c != '`') && !s.contains("  ") {
        return format!("'{}'", s.replace('\'', "'\\''"));
    }
    let mut out = String::from("$'");
    let mut prev_space = false;
    for c in s.chars() {
        if c == ' ' {
            out.push_str(if prev_space { "\\u0020" } else { " " });
            prev_space = true;
            continue;
        }
        prev_space = false;
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '`' => out.push_str("\\u0060"),
            '!'..='~' => out.push(c),
            _ => {
                let cp = u32::from(c);
                // Writing to a String cannot fail.
                let _ = if cp <= 0xffff {
                    write!(out, "\\u{cp:04X}")
                } else {
                    write!(out, "\\U{cp:08X}")
                };
            }
        }
    }
    out.push('\'');
    out
}

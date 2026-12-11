// SPDX-License-Identifier: BUSL-1.1
//! The `.pp.env` parser (PROTOCOL.md §4, plan Q5). Vectors: `env-file.json`.
//!
//! An error never carries text from the file, in its fields, its `Display` or its `Debug`, except
//! the variable name for `reserved_name`, `duplicate_name` and `too_many_variables`, which are
//! raised only after the whole line parsed as a mapping (C1 review M-3: a pasted token can look
//! like a name).

use crate::binding::Mapping;
use crate::childenv::is_code_loading;
use std::fmt;

/// Whole-file size limit, BOM included.
pub const MAX_FILE_BYTES: usize = 65_536;
/// Mappings per file (the Display `items` limit).
pub const MAX_VARIABLES: usize = 25;
/// Variable name length in bytes.
pub const MAX_NAME_BYTES: usize = 128;
/// Reference length in characters.
pub const MAX_REF_CHARS: usize = 128;
/// Decoded field length in bytes.
pub const MAX_FIELD_BYTES: usize = 128;

/// The error codes of PROTOCOL.md §4.3, in table order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    TooLarge,
    InvalidUtf8,
    ControlCharacter,
    MissingEquals,
    BadName,
    NameTooLong,
    BadQuotes,
    NotAVaultReference,
    QueryOrFragment,
    MissingField,
    BadRef,
    BadField,
    ReservedName,
    DuplicateName,
    TooManyVariables,
    NoVariables,
}

impl ErrorCode {
    /// Every code, in the order of PROTOCOL.md §4.3.
    pub const ALL: [ErrorCode; 16] = [
        Self::TooLarge,
        Self::InvalidUtf8,
        Self::ControlCharacter,
        Self::MissingEquals,
        Self::BadName,
        Self::NameTooLong,
        Self::BadQuotes,
        Self::NotAVaultReference,
        Self::QueryOrFragment,
        Self::MissingField,
        Self::BadRef,
        Self::BadField,
        Self::ReservedName,
        Self::DuplicateName,
        Self::TooManyVariables,
        Self::NoVariables,
    ];

    /// The wire spelling (`too_large`, …).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::ControlCharacter => "control_character",
            Self::MissingEquals => "missing_equals",
            Self::BadName => "bad_name",
            Self::NameTooLong => "name_too_long",
            Self::BadQuotes => "bad_quotes",
            Self::NotAVaultReference => "not_a_vault_reference",
            Self::QueryOrFragment => "query_or_fragment",
            Self::MissingField => "missing_field",
            Self::BadRef => "bad_ref",
            Self::BadField => "bad_field",
            Self::ReservedName => "reserved_name",
            Self::DuplicateName => "duplicate_name",
            Self::TooManyVariables => "too_many_variables",
            Self::NoVariables => "no_variables",
        }
    }

    fn sentence(self) -> &'static str {
        match self {
            Self::TooLarge => "the file is larger than 65536 bytes",
            Self::InvalidUtf8 => "the line is not valid UTF-8",
            Self::ControlCharacter => "the line contains a control character",
            Self::MissingEquals => "the line is not NAME=vault://<ref>/<field>",
            Self::BadName => "the variable name is not [A-Za-z_][A-Za-z0-9_]*",
            Self::NameTooLong => "the variable name is longer than 128 bytes",
            Self::BadQuotes => "the value's quotes do not match",
            Self::NotAVaultReference => "the value is not a vault:// reference",
            Self::QueryOrFragment => "the reference has a query or fragment",
            Self::MissingField => "the reference has no /<field>",
            Self::BadRef => "the reference's <ref> is malformed",
            Self::BadField => "the reference's <field> is malformed",
            Self::ReservedName => "the variable name cannot be mapped",
            Self::DuplicateName => "duplicate variable name",
            Self::TooManyVariables => "more than 25 variables",
            Self::NoVariables => "the file maps no variable",
        }
    }
}

/// A refused `.pp.env`: `{ code, line, name?, firstLine? }` of PROTOCOL.md §4.3.
#[derive(Clone, PartialEq, Eq)]
pub struct EnvFileError {
    pub code: ErrorCode,
    /// 1-based line, or `None` for `too_large` and `no_variables`.
    pub line: Option<u32>,
    /// Only for `reserved_name`, `duplicate_name` and `too_many_variables`.
    pub name: Option<String>,
    /// Only for `duplicate_name`: the line of the first occurrence.
    pub first_line: Option<u32>,
}

impl fmt::Display for EnvFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.code, self.line, &self.name, self.first_line) {
            (ErrorCode::ReservedName, Some(line), Some(name), _) => write!(
                f,
                ".pp.env line {line}: variable {name} can change what the command loads or where \
                 it connects, and cannot be mapped"
            ),
            (ErrorCode::DuplicateName, Some(line), Some(name), Some(first)) => write!(
                f,
                ".pp.env line {line}: variable {name} is already mapped on line {first}"
            ),
            (ErrorCode::TooManyVariables, Some(line), Some(name), _) => write!(
                f,
                ".pp.env line {line}: variable {name} is one more than the 25 allowed"
            ),
            (code, Some(line), _, _) => write!(f, ".pp.env line {line}: {}", code.sentence()),
            (code, None, _, _) => write!(f, ".pp.env: {}", code.sentence()),
        }
    }
}

impl fmt::Debug for EnvFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvFileError")
            .field("code", &self.code.as_str())
            .field("line", &self.line)
            .field("name", &self.name)
            .field("first_line", &self.first_line)
            .finish()
    }
}

impl std::error::Error for EnvFileError {}

/// One mapping and the line it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub line: u32,
    pub mapping: Mapping,
}

/// C0 except HTAB, DEL, and C1 (PROTOCOL.md §4.2).
pub(crate) fn is_control(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{8}' | '\u{a}'..='\u{1f}' | '\u{7f}'..='\u{9f}')
}

/// `[A-Za-z_][A-Za-z0-9_]*` and at most 128 bytes.
pub fn is_name(s: &str) -> bool {
    name_grammar(s) && s.len() <= MAX_NAME_BYTES
}

fn name_grammar(s: &str) -> bool {
    let mut b = s.bytes();
    matches!(b.next(), Some(c) if c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn is_unreserved(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~')
}

/// `1*128 ref-char`, and not `.` or `..`.
pub fn is_ref(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_REF_CHARS
        && s.bytes().all(is_unreserved)
        && s != "."
        && s != ".."
}

/// Checks a decoded field (PROTOCOL.md §4.2): 1–128 bytes, no control (HTAB included), no `/`,
/// not `.` or `..`.
pub fn is_decoded_field(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_FIELD_BYTES
        && !s.chars().any(|c| is_control(c) || c == '\t' || c == '/')
        && s != "."
        && s != ".."
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes a raw `field` and checks it; `None` is `bad_field`.
fn decode_field(raw: &str) -> Option<String> {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hi = hex_value(*b.get(i + 1)?)?;
            let lo = hex_value(*b.get(i + 2)?)?;
            out.push(hi << 4 | lo);
            i += 3;
        } else if is_unreserved(b[i]) {
            out.push(b[i]);
            i += 1;
        } else {
            return None;
        }
    }
    let s = String::from_utf8(out).ok()?;
    is_decoded_field(&s).then_some(s)
}

/// The canonical URL spelling of a decoded field: unreserved bytes bare, every other byte `%HH`
/// upper-case (PROTOCOL.md §8.2 items).
pub fn encode_field(field: &str) -> String {
    let mut out = String::with_capacity(field.len());
    for &b in field.as_bytes() {
        if is_unreserved(b) {
            out.push(char::from(b));
        } else {
            const H: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(char::from(H[usize::from(b >> 4)]));
            out.push(char::from(H[usize::from(b & 0x0f)]));
        }
    }
    out
}

/// Parses one non-blank, non-comment line into `(name, ref, field)`, or the code of its first
/// failing check (PROTOCOL.md §4.3 order).
fn parse_mapping(text: &str) -> Result<(&str, &str, String), ErrorCode> {
    let (name, value) = text.split_once('=').ok_or(ErrorCode::MissingEquals)?;
    if !name_grammar(name) {
        return Err(ErrorCode::BadName);
    }
    if name.len() > MAX_NAME_BYTES {
        return Err(ErrorCode::NameTooLong);
    }
    let value = match value.as_bytes().first() {
        Some(&q @ (b'"' | b'\'')) => {
            let inner = value[1..]
                .strip_suffix(char::from(q))
                .ok_or(ErrorCode::BadQuotes)?;
            if inner.as_bytes().contains(&q) {
                return Err(ErrorCode::BadQuotes);
            }
            inner
        }
        _ => value,
    };
    let rest = value
        .strip_prefix("vault://")
        .ok_or(ErrorCode::NotAVaultReference)?;
    if rest.contains(['?', '#']) {
        return Err(ErrorCode::QueryOrFragment);
    }
    let (reference, field) = rest.split_once('/').ok_or(ErrorCode::MissingField)?;
    if !is_ref(reference) {
        return Err(ErrorCode::BadRef);
    }
    let field = decode_field(field).ok_or(ErrorCode::BadField)?;
    Ok((name, reference, field))
}

/// A name a mapping may not use (PROTOCOL.md §4.3 `reserved_name`, C11 F1): `PATH`, and every
/// name `--pass-env` refuses as code-loading or traffic-redirecting (§14.1). Allow-listed names
/// (`HOME`, `TERM`, …) are not reserved: a released value overrides them by design.
pub fn is_reserved_mapping_name(name: &str) -> bool {
    name == "PATH" || is_code_loading(name)
}

/// Parses `.pp.env` bytes into its mappings, in file order (PROTOCOL.md §4).
pub fn parse(bytes: &[u8]) -> Result<Vec<Entry>, EnvFileError> {
    let err = |code, line| EnvFileError {
        code,
        line,
        name: None,
        first_line: None,
    };
    if bytes.len() > MAX_FILE_BYTES {
        return Err(err(ErrorCode::TooLarge, None));
    }
    let body = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let mut lines: Vec<&[u8]> = body.split(|&b| b == b'\n').collect();
    if lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop(); // the final LF ends a line; it does not start one
    }
    let mut entries: Vec<Entry> = Vec::new();
    for (i, raw) in lines.into_iter().enumerate() {
        // At most 65536 lines, so the line number fits a u32.
        let line_no = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        let text =
            std::str::from_utf8(raw).map_err(|_| err(ErrorCode::InvalidUtf8, Some(line_no)))?;
        if text.chars().any(is_control) {
            return Err(err(ErrorCode::ControlCharacter, Some(line_no)));
        }
        let trimmed = text.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (name, reference, field) =
            parse_mapping(text).map_err(|code| err(code, Some(line_no)))?;
        if is_reserved_mapping_name(name) {
            return Err(EnvFileError {
                code: ErrorCode::ReservedName,
                line: Some(line_no),
                name: Some(name.to_owned()),
                first_line: None,
            });
        }
        if let Some(first) = entries.iter().find(|e| e.mapping.name == name) {
            return Err(EnvFileError {
                code: ErrorCode::DuplicateName,
                line: Some(line_no),
                name: Some(name.to_owned()),
                first_line: Some(first.line),
            });
        }
        if entries.len() == MAX_VARIABLES {
            return Err(EnvFileError {
                code: ErrorCode::TooManyVariables,
                line: Some(line_no),
                name: Some(name.to_owned()),
                first_line: None,
            });
        }
        entries.push(Entry {
            line: line_no,
            mapping: Mapping {
                name: name.to_owned(),
                reference: reference.to_owned(),
                field,
                version: None,
            },
        });
    }
    if entries.is_empty() {
        return Err(err(ErrorCode::NoVariables, None));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code_of(value: &str) -> Result<(), ErrorCode> {
        parse(format!("X={value}\n").as_bytes())
            .map(|_| ())
            .map_err(|e| e.code)
    }

    /// Characterisation of the quoted branch (S8 simp-3, C8a-2): checked on the code before the
    /// `strip_suffix` rewrite, and unchanged after it.
    #[test]
    fn the_quoted_branch_gives_todays_codes() {
        use ErrorCode::*;
        let cases: [(&str, Result<(), ErrorCode>); 15] = [
            ("\"", Err(BadQuotes)),
            ("'", Err(BadQuotes)),
            ("\"\"", Err(NotAVaultReference)),
            ("''", Err(NotAVaultReference)),
            ("\"abc", Err(BadQuotes)),
            ("\"a\"b\"", Err(BadQuotes)),
            ("\"x'", Err(BadQuotes)),
            ("'x\"", Err(BadQuotes)),
            ("\"\u{e9}\"", Err(NotAVaultReference)),
            ("'\u{e9}'", Err(NotAVaultReference)),
            ("\"\u{e9}", Err(BadQuotes)),
            ("\"\u{e9}'", Err(BadQuotes)),
            ("\"vault://r/f\"", Ok(())),
            ("'vault://r/f'", Ok(())),
            ("\"vault://r/f\"\"", Err(BadQuotes)),
        ];
        for (value, want) in cases {
            assert_eq!(code_of(value), want, "{value:?}");
        }
    }
}

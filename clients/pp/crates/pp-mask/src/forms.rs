// SPDX-License-Identifier: BUSL-1.1
//! The encoded forms of a released value that the masker looks for (plan Q17).
//!
//! Every form is built in a [`SecretBuf`]: a `Zeroizing` buffer whose capacity
//! is fixed up front and that refuses to grow, so no reallocation ever frees a
//! copy of a value without zeroizing it.

use zeroize::Zeroizing;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Line widths at which base64 is commonly wrapped: `base64(1)` and MIME
/// (76), PEM and `openssl base64` (64).
const WRAP_WIDTHS: [usize; 2] = [76, 64];

/// A zeroized byte buffer with a fixed capacity. `push` past the capacity is
/// a bug and panics (with a fixed message) rather than reallocating.
pub(crate) struct SecretBuf(Zeroizing<Vec<u8>>);

impl SecretBuf {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        SecretBuf(Zeroizing::new(Vec::with_capacity(cap)))
    }

    fn push(&mut self, b: u8) {
        assert!(
            self.0.len() < self.0.capacity(),
            "pp-mask: form buffer capacity exceeded"
        );
        self.0.push(b);
    }

    fn extend(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.push(b);
        }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

/// Lines of a multi-line value at least this long are also masked on their
/// own (a PEM body line is 64 characters).
pub(crate) const MIN_LINE_LEN: usize = 64;

/// Calls `f` with `value` and with each variant of it that a tool commonly
/// prints instead (review C3 M1, L1):
/// - the value with ASCII whitespace trimmed from both ends, when that
///   differs and is still at least [`MIN_VALUE_LEN`](crate::MIN_VALUE_LEN)
///   bytes (config loaders trim);
/// - a multi-line value with LF line endings turned into CRLF, and with
///   CRLF turned into LF;
/// - each line of a multi-line value that is at least [`MIN_LINE_LEN`]
///   bytes long (without its line ending), for output printed line by line.
///
/// The value and its trimmed variant get every form (`all_forms` is true);
/// the line-ending conversions and the lines are matched raw only, which
/// keeps a large multi-line value (a PEM key) within the size bound.
/// Variants are slices of `value` except the line-ending conversions, which
/// are built in a [`SecretBuf`].
pub(crate) fn for_each_variant(value: &[u8], f: &mut dyn FnMut(&[u8], bool)) {
    f(value, true);
    let trimmed = value.trim_ascii();
    if trimmed.len() != value.len() && trimmed.len() >= crate::MIN_VALUE_LEN {
        f(trimmed, true);
    }
    if !value.contains(&b'\n') {
        return;
    }
    let lf_count = value.iter().filter(|&&b| b == b'\n').count();
    let mut crlf = SecretBuf::with_capacity(value.len() + lf_count);
    let mut lf = SecretBuf::with_capacity(value.len());
    for (i, &b) in value.iter().enumerate() {
        let after_cr = i > 0 && value[i - 1] == b'\r';
        if b == b'\n' && !after_cr {
            crlf.push(b'\r');
        }
        crlf.push(b);
        let before_lf = value.get(i + 1) == Some(&b'\n');
        if !(b == b'\r' && before_lf) {
            lf.push(b);
        }
    }
    for converted in [&crlf, &lf] {
        if converted.as_slice() != value {
            f(converted.as_slice(), false);
        }
    }
    for line in value.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() >= MIN_LINE_LEN && line.len() < value.len() {
            f(line, false);
        }
    }
}

/// Calls `f` once for every distinct form of `value`. Each form lives only for
/// the duration of the call and is zeroized afterwards.
pub(crate) fn for_each_form(value: &[u8], f: &mut dyn FnMut(&[u8])) {
    // Forms of one value are collected so that duplicates (for a plain
    // alphanumeric token most forms equal the raw value) are passed once.
    let mut forms: Vec<SecretBuf> = Vec::with_capacity(MAX_FORMS);
    let mut add = |form: SecretBuf| {
        if !form.as_slice().is_empty() && !forms.iter().any(|f| f.as_slice() == form.as_slice()) {
            assert!(forms.len() < MAX_FORMS, "pp-mask: too many forms");
            forms.push(form);
        }
    };

    add(raw(value));
    add(hex(value, HEX_LOWER));
    add(hex(value, HEX_UPPER));
    for opts in JsonOpts::all() {
        add(json(value, opts));
    }
    let minimal = json(value, JsonOpts::MINIMAL);
    add(json(minimal.as_slice(), JsonOpts::MINIMAL)); // JSON inside a JSON string
    for opts in UrlOpts::all() {
        add(url(value, opts));
    }
    for alphabet in [B64_STD, B64_URL] {
        for align in 0..3 {
            for tail in [Tail::Inner, Tail::Unpadded, Tail::Padded] {
                add(base64(value, alphabet, align, tail));
            }
        }
    }
    for width in WRAP_WIDTHS {
        if value.len() * 4 / 3 > width {
            add(wrap(&base64(value, B64_STD, 0, Tail::Inner), width));
            add(wrap(&base64(value, B64_STD, 0, Tail::Padded), width));
        }
    }

    for form in &forms {
        f(form.as_slice());
    }
}

/// An upper bound on the number of distinct forms `for_each_form` produces.
const MAX_FORMS: usize = 3 + 32 + 1 + 24 + 18 + 4;

fn raw(value: &[u8]) -> SecretBuf {
    let mut out = SecretBuf::with_capacity(value.len());
    out.extend(value);
    out
}

fn hex(value: &[u8], digits: &[u8; 16]) -> SecretBuf {
    let mut out = SecretBuf::with_capacity(value.len() * 2);
    for &b in value {
        out.push(digits[usize::from(b >> 4)]);
        out.push(digits[usize::from(b & 15)]);
    }
    out
}

/// How a JSON encoder writes a string. The combinations cover RFC 8259's
/// minimal escaping (JavaScript `JSON.stringify`, `serde_json`), PHP's
/// escaped solidus, Python's `ensure_ascii`, Go's HTML-safe escaping, and
/// encoders that write `\b` and `\f` as `\u0008` and `\u000c`.
#[derive(Clone, Copy)]
pub(crate) struct JsonOpts {
    upper_hex: bool,
    escape_slash: bool,
    escape_non_ascii: bool,
    html_safe: bool,
    short_bf: bool,
}

impl JsonOpts {
    const MINIMAL: JsonOpts = JsonOpts {
        upper_hex: false,
        escape_slash: false,
        escape_non_ascii: false,
        html_safe: false,
        short_bf: true,
    };

    fn all() -> impl Iterator<Item = JsonOpts> {
        (0u8..32).map(|bits| JsonOpts {
            upper_hex: bits & 1 != 0,
            escape_slash: bits & 2 != 0,
            escape_non_ascii: bits & 4 != 0,
            html_safe: bits & 8 != 0,
            short_bf: bits & 16 != 0,
        })
    }
}

/// Writes `\uXXXX`.
fn push_u_escape(out: &mut SecretBuf, unit: u16, digits: &[u8; 16]) {
    out.extend(b"\\u");
    for shift in [12, 8, 4, 0] {
        out.push(digits[usize::from((unit >> shift) & 15)]);
    }
}

/// JSON string escaping (without the surrounding quotes). At most 6 output
/// bytes per input byte: `\u00XX` for a control byte, and at most 12 for a
/// 4-byte UTF-8 sequence (a surrogate pair).
fn json(value: &[u8], o: JsonOpts) -> SecretBuf {
    let digits = if o.upper_hex { HEX_UPPER } else { HEX_LOWER };
    let mut out = SecretBuf::with_capacity(value.len() * 6);
    // Non-ASCII escaping applies only to valid UTF-8: an encoder that had to
    // decode invalid UTF-8 would have replaced it, which no form can match.
    let text = if o.escape_non_ascii || o.html_safe {
        std::str::from_utf8(value).ok()
    } else {
        None
    };
    let mut i = 0;
    while i < value.len() {
        let b = value[i];
        if b >= 0x80 {
            if let Some(text) = text {
                // `i` is on a character boundary because we advance by whole characters.
                let c = text[i..].chars().next().unwrap_or('\u{fffd}');
                let len = c.len_utf8();
                let is_line_sep = c == '\u{2028}' || c == '\u{2029}';
                if o.escape_non_ascii || (o.html_safe && is_line_sep) {
                    let mut units = [0u16; 2];
                    for &unit in c.encode_utf16(&mut units).iter() {
                        push_u_escape(&mut out, unit, digits);
                    }
                } else {
                    out.extend(&value[i..i + len]);
                }
                i += len;
                continue;
            }
            out.push(b);
            i += 1;
            continue;
        }
        match b {
            b'"' => out.extend(b"\\\""),
            b'\\' => out.extend(b"\\\\"),
            b'/' if o.escape_slash => out.extend(b"\\/"),
            b'\n' => out.extend(b"\\n"),
            b'\r' => out.extend(b"\\r"),
            b'\t' => out.extend(b"\\t"),
            0x08 if o.short_bf => out.extend(b"\\b"),
            0x0c if o.short_bf => out.extend(b"\\f"),
            b'<' | b'>' | b'&' if o.html_safe => push_u_escape(&mut out, u16::from(b), digits),
            0x00..=0x1f => push_u_escape(&mut out, u16::from(b), digits),
            _ => out.push(b),
        }
        i += 1;
    }
    out
}

/// How a URL encoder writes a component: which bytes it leaves alone, how it
/// writes a space, and the case of its hex digits.
#[derive(Clone, Copy)]
pub(crate) struct UrlOpts {
    safe: UrlSafe,
    space_plus: bool,
    upper_hex: bool,
}

#[derive(Clone, Copy)]
enum UrlSafe {
    /// RFC 3986 unreserved: `A-Z a-z 0-9 - . _ ~` (Python `quote(safe="")`, Go `QueryEscape`).
    Unreserved,
    /// JavaScript `encodeURIComponent`: unreserved plus `! ' ( ) *`.
    UriComponent,
    /// Python `quote()` default: unreserved plus `/`.
    UnreservedSlash,
    /// WHATWG `application/x-www-form-urlencoded`: `A-Z a-z 0-9 * - . _`.
    Form,
    /// PHP `urlencode`: `A-Z a-z 0-9 - . _` (`~` is encoded).
    Php,
    /// JavaScript `encodeURI`: unreserved, `! ' ( ) *` and `; / ? : @ & = + $ , #`.
    Uri,
}

impl UrlOpts {
    fn all() -> impl Iterator<Item = UrlOpts> {
        [
            UrlSafe::Unreserved,
            UrlSafe::UriComponent,
            UrlSafe::UnreservedSlash,
            UrlSafe::Form,
            UrlSafe::Php,
            UrlSafe::Uri,
        ]
        .into_iter()
        .flat_map(|safe| {
            (0u8..4).map(move |bits| UrlOpts {
                safe,
                space_plus: bits & 1 != 0,
                upper_hex: bits & 2 != 0,
            })
        })
    }
}

fn url(value: &[u8], o: UrlOpts) -> SecretBuf {
    let digits = if o.upper_hex { HEX_UPPER } else { HEX_LOWER };
    let mut out = SecretBuf::with_capacity(value.len() * 3);
    for &b in value {
        let safe = b.is_ascii_alphanumeric()
            || match o.safe {
                UrlSafe::Unreserved => matches!(b, b'-' | b'.' | b'_' | b'~'),
                UrlSafe::UriComponent => matches!(
                    b,
                    b'-' | b'.' | b'_' | b'~' | b'!' | b'\'' | b'(' | b')' | b'*'
                ),
                UrlSafe::UnreservedSlash => matches!(b, b'-' | b'.' | b'_' | b'~' | b'/'),
                UrlSafe::Form => matches!(b, b'*' | b'-' | b'.' | b'_'),
                UrlSafe::Php => matches!(b, b'-' | b'.' | b'_'),
                UrlSafe::Uri => matches!(
                    b,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b'!'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b';'
                        | b'/'
                        | b'?'
                        | b':'
                        | b'@'
                        | b'&'
                        | b'='
                        | b'+'
                        | b'$'
                        | b','
                        | b'#'
                ),
            };
        if safe {
            out.push(b);
        } else if b == b' ' && o.space_plus {
            out.push(b'+');
        } else {
            out.push(b'%');
            out.push(digits[usize::from(b >> 4)]);
            out.push(digits[usize::from(b & 15)]);
        }
    }
    out
}

/// Which end of a base64 form to produce.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tail {
    /// Only the characters that depend on the value alone: correct wherever
    /// the value sits inside longer encoded data.
    Inner,
    /// The value ends the data, unpadded: adds the last partial character.
    Unpadded,
    /// The value ends the data, padded: adds the last partial character and `=`.
    Padded,
}

/// The base64 form of `value` when it starts at byte offset `align` (mod 3)
/// of the encoded data. The first `[0, 2, 3][align]` characters of that
/// encoding also depend on the bytes before the value, so they are left out.
fn base64(value: &[u8], alphabet: &[u8; 64], align: usize, tail: Tail) -> SecretBuf {
    let total_bits = 8 * (align + value.len());
    let skip = (8 * align).div_ceil(6);
    let mut out = SecretBuf::with_capacity(value.len() * 4 / 3 + 8);
    // Character i covers bits [6i, 6i + 6) of `align` zero bytes ‖ value.
    let bit = |k: usize| -> u8 {
        if k < 8 * align || k >= total_bits {
            0
        } else {
            let byte = value[k / 8 - align];
            (byte >> (7 - k % 8)) & 1
        }
    };
    let full = total_bits / 6; // characters whose six bits are all inside the data
    let chars = if tail == Tail::Inner {
        full
    } else {
        total_bits.div_ceil(6)
    };
    for i in skip..chars {
        let mut v = 0u8;
        for k in 0..6 {
            v = (v << 1) | bit(6 * i + k);
        }
        out.push(alphabet[usize::from(v)]);
    }
    if tail == Tail::Padded {
        let rem = (align + value.len()) % 3;
        let pads = if rem == 0 { 0 } else { 3 - rem };
        for _ in 0..pads {
            out.push(b'=');
        }
    }
    out
}

/// Inserts `\n` after every `width` characters (not after the last).
fn wrap(encoded: &SecretBuf, width: usize) -> SecretBuf {
    let src = encoded.as_slice();
    let mut out = SecretBuf::with_capacity(src.len() + src.len() / width + 1);
    for (i, line) in src.chunks(width).enumerate() {
        if i > 0 {
            out.push(b'\n');
        }
        out.extend(line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_inner_matches_known_encoding_at_alignment_0() {
        // "12345678" -> "MTIzNDU2Nzg=": 10 full characters, then "g" and "=".
        assert_eq!(
            base64(b"12345678", B64_STD, 0, Tail::Inner).as_slice(),
            b"MTIzNDU2Nz"
        );
        assert_eq!(
            base64(b"12345678", B64_STD, 0, Tail::Unpadded).as_slice(),
            b"MTIzNDU2Nzg"
        );
        assert_eq!(
            base64(b"12345678", B64_STD, 0, Tail::Padded).as_slice(),
            b"MTIzNDU2Nzg="
        );
    }

    #[test]
    fn every_form_fits_its_buffer_for_worst_case_bytes() {
        let all: Vec<u8> = (0..=255u8).collect();
        let utf8 = "\u{1f600}\u{2028}\u{e9}<>&\"\\/\u{8}\u{c}\u{1}".repeat(4);
        for value in [all.as_slice(), utf8.as_bytes()] {
            let mut n = 0;
            for_each_form(value, &mut |_| n += 1);
            assert!(n > 10 && n <= MAX_FORMS);
        }
    }

    #[test]
    fn a_plain_token_has_few_distinct_forms() {
        let mut n = 0;
        for_each_form(b"ghp_R3alLyS3cretT0kenValue0123456789", &mut |_| n += 1);
        // raw, hex x2, base64 std/url x 3 alignments x inner/unpadded/padded (some equal).
        assert!(n <= 3 + 18, "{n}");
    }
}

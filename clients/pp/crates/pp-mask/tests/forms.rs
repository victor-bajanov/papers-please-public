// SPDX-License-Identifier: BUSL-1.1
//! Every Q17 form of a value is concealed. Expected encodings are written out
//! by hand or produced by the `base64` crate, never by `pp_mask::forms`.

mod common;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use common::{concealed, mask_once};
use pp_mask::{MARKER, Masker};

const TOKEN: &[u8] = b"ghp_R3alLyS3cretT0kenValue0123456789";

fn masker(values: &[&[u8]]) -> Masker {
    Masker::new(values).expect("valid values")
}

#[test]
fn raw_value_in_the_middle_of_a_line_is_concealed() {
    let m = masker(&[TOKEN]);
    let input = [b"export TOKEN=".as_slice(), TOKEN, b" # done\n"].concat();
    assert_eq!(
        mask_once(&m, &input),
        concealed(b"export TOKEN=", b" # done\n")
    );
}

#[test]
fn raw_value_at_the_start_and_end_of_output_is_concealed() {
    let m = masker(&[TOKEN]);
    assert_eq!(mask_once(&m, TOKEN), MARKER.to_vec());
    let twice = [TOKEN, b"\n", TOKEN].concat();
    assert_eq!(mask_once(&m, &twice), [MARKER, b"\n", MARKER].concat());
}

#[test]
fn json_escaped_value_with_quote_backslash_and_newline_is_concealed() {
    let value: &[u8] = b"pa\"ss\\wo\nrd/12\tx\x1by";
    let m = masker(&[value]);
    for escaped in [
        // RFC 8259 minimal, as JSON.stringify and serde_json write it.
        br#"pa\"ss\\wo\nrd/12\tx\u001by"#.as_slice(),
        // With the solidus escaped, as PHP's json_encode writes it.
        br#"pa\"ss\\wo\nrd\/12\tx\u001by"#.as_slice(),
        // Upper-case hex in \u escapes.
        br#"pa\"ss\\wo\nrd/12\tx\u001By"#.as_slice(),
        // JSON inside a JSON string: escaped twice.
        br#"pa\\\"ss\\\\wo\\nrd/12\\tx\\u001by"#.as_slice(),
    ] {
        let input = [br#"{"token":""#.as_slice(), escaped, b"\"}"].concat();
        let out = mask_once(&m, &input);
        assert_eq!(
            out,
            concealed(br#"{"token":""#, b"\"}"),
            "form {:?}",
            String::from_utf8_lossy(escaped)
        );
    }
}

#[test]
fn json_escaped_non_ascii_value_is_concealed_raw_and_as_u_escapes() {
    let value = "caf\u{e9}-\u{1f600}-secret<&>".as_bytes();
    let m = masker(&[value]);
    for escaped in [
        // Non-ASCII left as UTF-8.
        "caf\u{e9}-\u{1f600}-secret<&>".as_bytes().to_vec(),
        // ensure_ascii (Python), lower-case hex, with a surrogate pair.
        br"caf\u00e9-\ud83d\ude00-secret<&>".to_vec(),
        // Upper-case hex.
        br"caf\u00E9-\uD83D\uDE00-secret<&>".to_vec(),
        // Go's HTML-safe escaping of < > &.
        "caf\u{e9}-\u{1f600}-secret\\u003c\\u0026\\u003e"
            .as_bytes()
            .to_vec(),
    ] {
        let input = [b"[\"".as_slice(), &escaped, b"\"]"].concat();
        assert_eq!(
            mask_once(&m, &input),
            concealed(b"[\"", b"\"]"),
            "form {:?}",
            String::from_utf8_lossy(&escaped)
        );
    }
}

/// Indices of the base64 characters that depend only on the value's bits,
/// for a value of `n` bytes at byte offset `p` of the encoded data.
fn stable_chars(p: usize, n: usize) -> (usize, usize) {
    let first = (8 * p).div_ceil(6);
    let end = (8 * (p + n)) / 6; // exclusive: char i needs 6i + 6 <= 8(p + n)
    (first, end)
}

/// Encodes `prefix ‖ value ‖ suffix` and checks that exactly the characters
/// that depend only on the value are concealed (through the padding when the
/// value ends the data).
fn check_base64_alignment(engine: &impl Engine, prefix_len: usize, at_end: bool) {
    let m = masker(&[TOKEN]);
    let prefix: Vec<u8> = (0..prefix_len as u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    // The suffix starts with a byte whose top bits are set, so the character
    // shared with the value differs from the zero-padded one.
    let suffix: &[u8] = if at_end {
        b""
    } else {
        b"\xfe\x01\x99 trailing bytes"
    };
    let blob = engine.encode([prefix.as_slice(), TOKEN, suffix].concat());
    let head: &[u8] = b"data: ";
    let input = [head, blob.as_bytes(), b"\n"].concat();
    let (first, end) = stable_chars(prefix_len, TOKEN.len());
    let end = if at_end { blob.len() } else { end };
    let expected = concealed(&input[..head.len() + first], &input[head.len() + end..]);
    assert_eq!(
        mask_once(&m, &input),
        expected,
        "prefix {prefix_len} (alignment {}), at_end {at_end}, {blob}",
        prefix_len % 3
    );
}

#[test]
fn base64_at_alignment_0_1_and_2_inside_a_longer_base64_stream_is_concealed() {
    for prefix_len in [0, 1, 2, 3, 4, 5, 30, 31, 32] {
        for at_end in [false, true] {
            check_base64_alignment(&STANDARD, prefix_len, at_end);
            check_base64_alignment(&STANDARD_NO_PAD, prefix_len, at_end);
        }
    }
}

#[test]
fn base64url_at_alignment_0_1_and_2_inside_a_longer_stream_is_concealed() {
    for prefix_len in [0, 1, 2, 3, 4, 5, 30, 31, 32] {
        for at_end in [false, true] {
            check_base64_alignment(&URL_SAFE, prefix_len, at_end);
            check_base64_alignment(&URL_SAFE_NO_PAD, prefix_len, at_end);
        }
    }
}

#[test]
fn base64_and_base64url_padded_and_unpadded_at_the_end_are_concealed_to_the_last_character() {
    for value in [b"12345678".as_slice(), b"123456789", b"1234567890"] {
        let m = masker(&[value]);
        for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
            let enc = engine.encode(value);
            let input = [b"Authorization: Basic ".as_slice(), enc.as_bytes(), b"\n"].concat();
            assert_eq!(
                mask_once(&m, &input),
                concealed(b"Authorization: Basic ", b"\n"),
                "{enc}"
            );
        }
    }
}

#[test]
fn base64_wrapped_at_76_and_64_columns_is_concealed() {
    let value: Vec<u8> = (0..120u8)
        .map(|i| i.wrapping_mul(97).wrapping_add(3))
        .collect();
    let m = masker(&[&value]);
    for width in [76, 64] {
        let enc = STANDARD.encode(&value);
        let wrapped: Vec<u8> = enc
            .as_bytes()
            .chunks(width)
            .collect::<Vec<_>>()
            .join(&b'\n');
        let input = [wrapped.as_slice(), b"\n"].concat();
        assert_eq!(
            mask_once(&m, &input),
            [MARKER, b"\n"].concat(),
            "width {width}"
        );
    }
}

#[test]
fn url_encoded_upper_and_lower_case_is_concealed() {
    let value: &[u8] = b"p@ss w/rd+&=~*!x";
    let m = masker(&[value]);
    for encoded in [
        b"p%40ss%20w%2Frd%2B%26%3D~%2A%21x".as_slice(), // RFC 3986 unreserved only, upper
        b"p%40ss%20w%2frd%2b%26%3d~%2a%21x",            // lower
        b"p%40ss%20w%2Frd%2B%26%3D~*!x",                // encodeURIComponent
        b"p%40ss+w%2Frd%2B%26%3D%7E*%21x",              // WHATWG form encoding
        b"p%40ss%20w/rd%2B%26%3D~%2A%21x",              // Python quote(), safe="/"
        b"p%40ss+w%2Frd%2B%26%3D~%2A%21x",              // Python quote_plus()
    ] {
        let input = [b"GET /?q=".as_slice(), encoded, b" HTTP/1.1"].concat();
        assert_eq!(
            mask_once(&m, &input),
            concealed(b"GET /?q=", b" HTTP/1.1"),
            "{:?}",
            String::from_utf8_lossy(encoded)
        );
    }
}

#[test]
fn hex_upper_and_lower_is_concealed() {
    let m = masker(&[TOKEN]);
    let lower: String = TOKEN.iter().map(|b| format!("{b:02x}")).collect();
    let upper = lower.to_uppercase();
    for enc in [lower, upper] {
        let input = [b"hex=".as_slice(), enc.as_bytes(), b";"].concat();
        assert_eq!(mask_once(&m, &input), concealed(b"hex=", b";"));
    }
}

#[test]
fn a_value_with_edge_whitespace_is_concealed_when_printed_trimmed() {
    let value: &[u8] = b"  ghp_R3alLyS3cretT0kenValue0123456789\r\n";
    let m = masker(&[value]);
    let input = b"token=ghp_R3alLyS3cretT0kenValue0123456789 ok";
    assert_eq!(mask_once(&m, input), concealed(b"token=", b" ok"));
    let json = b"{\"t\":\"ghp_R3alLyS3cretT0kenValue0123456789\"}";
    assert_eq!(mask_once(&m, json), concealed(b"{\"t\":\"", b"\"}"));
}

#[test]
fn a_trimmed_value_under_8_bytes_is_not_a_form_documented_residual() {
    // "abcdefg\n" is 8 bytes; trimmed it is 7, too short to mask safely.
    let m = masker(&[b"abcdefg\n"]);
    assert_eq!(mask_once(&m, b"x abcdefg y"), b"x abcdefg y");
    assert_eq!(mask_once(&m, b"x abcdefg\n y"), concealed(b"x ", b" y"));
}

const PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgVcB0dkGNo3rNnmxQ\n\
hKdS4oS9eDw1i0XM4x2iZT5d1mGhRANCAAQ5rhWqT2kKz1mBl5Yp0jC9a1bEo3Wv\n\
-----END PRIVATE KEY-----\n";

#[test]
fn a_multi_line_value_printed_with_crlf_line_endings_is_concealed() {
    let m = masker(&[PEM.as_bytes()]);
    let crlf = PEM.replace('\n', "\r\n");
    let input = [b"key:\r\n".as_slice(), crlf.as_bytes(), b"done\r\n"].concat();
    assert_eq!(mask_once(&m, &input), concealed(b"key:\r\n", b"done\r\n"));
    // And a CRLF value printed with LF.
    let m = masker(&[crlf.as_bytes()]);
    let input = [b"key:\n".as_slice(), PEM.as_bytes(), b"done\n"].concat();
    assert_eq!(mask_once(&m, &input), concealed(b"key:\n", b"done\n"));
}

#[test]
fn lines_of_64_bytes_or_more_of_a_multi_line_value_are_concealed_one_by_one() {
    let m = masker(&[PEM.as_bytes()]);
    let mut input = Vec::new();
    let mut expected = Vec::new();
    for line in PEM.lines() {
        input.extend_from_slice(b"[log] ");
        input.extend_from_slice(line.as_bytes());
        input.push(b'\n');
        expected.extend_from_slice(b"[log] ");
        if line.len() >= 64 {
            expected.extend_from_slice(MARKER);
        } else {
            expected.extend_from_slice(line.as_bytes()); // short lines are not forms
        }
        expected.push(b'\n');
    }
    assert_eq!(mask_once(&m, &input), expected);
}

#[test]
fn php_urlencode_and_encode_uri_forms_are_concealed() {
    let value: &[u8] = b"s3cr3t/Tok en+with=odd&chars*~";
    let m = masker(&[value]);
    for encoded in [
        b"s3cr3t%2FTok+en%2Bwith%3Dodd%26chars%2A%7E".as_slice(), // PHP urlencode
        b"s3cr3t%2fTok+en%2bwith%3dodd%26chars%2a%7e",            // lower case
        b"s3cr3t/Tok%20en+with=odd&chars*~",                      // encodeURI
    ] {
        let input = [b"u=".as_slice(), encoded, b"&"].concat();
        assert_eq!(
            mask_once(&m, &input),
            concealed(b"u=", b"&"),
            "{:?}",
            String::from_utf8_lossy(encoded)
        );
    }
}

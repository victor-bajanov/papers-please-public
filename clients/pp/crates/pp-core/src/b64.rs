// SPDX-License-Identifier: BUSL-1.1
//! Canonical unpadded base64url (PROTOCOL.md §1).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Decodes canonical unpadded base64url: no padding, no other alphabet, canonical trailing bits.
pub fn decode_b64url(s: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(s).ok()?;
    (URL_SAFE_NO_PAD.encode(&bytes) == s).then_some(bytes)
}

/// Unpadded base64url.
pub fn encode_b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::{decode_b64url, encode_b64url};

    #[test]
    fn decoding_is_canonical_and_round_trips() {
        // C8a-3: each of these is refused.
        for bad in [
            "AA==", "+/8", "ab+/", "AB", "A", "AA AA", "AA\nAA", " AA", "AA\t",
        ] {
            assert_eq!(decode_b64url(bad), None, "{bad:?}");
        }
        assert_eq!(decode_b64url(""), Some(Vec::new()));
        assert_eq!(decode_b64url("AA"), Some(vec![0]));
        assert_eq!(decode_b64url("-_8"), Some(vec![0xfb, 0xff]));
        for len in 0..=66 {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let text = encode_b64url(&bytes);
            assert!(!text.contains('='), "{text}");
            assert_eq!(decode_b64url(&text), Some(bytes));
        }
    }
}

// SPDX-License-Identifier: BUSL-1.1
//! Card C7 behaviour through the public API only (generated keys, no key import).
//! The vector tests, which need to import the test recipient keys, are unit tests in
//! `src/vector_tests.rs` so that no key-import constructor exists outside `cfg(test)`.

#[cfg(feature = "seal")]
use std::cell::RefCell;

use pp_hpke::{
    CT_MAX, CT_MIN, ENC_LEN, MappingEntry, RecipientKey, ReleaseBinding, ReleaseError,
    ReleaseVerifier, ReleasedValue, release_info, value_aad,
};

const DEVICE: &str = "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w";
const APPROVAL: &str = "s4sjL-9Cycp7mqG-tLJbtQ";
const DIGEST: &str = "4847b7cd000beef509d2b3e80cb1daeef4708f6a4d62cb82d40af6b08bf5c88e";

/// A well-formed `serverSignature` (64 zero bytes) for the tests about the other checks, which
/// use [`TRUSTING`]; the signature check itself is tested below and in `release-signature.json`.
const SIG: Option<&str> =
    Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");

/// Accepts every signature (tests of checks other than §11.4 check 4 only).
struct Trusting;
const TRUSTING: Trusting = Trusting;

impl ReleaseVerifier for Trusting {
    fn verify_release(&self, _message: &[u8], _signature: &[u8; 64]) -> bool {
        true
    }
}

/// Records what it was asked and answers `answer` (used by the `seal` tests).
#[cfg(feature = "seal")]
struct Recording {
    answer: bool,
    seen: RefCell<Vec<(Vec<u8>, [u8; 64])>>,
}

#[cfg(feature = "seal")]
impl ReleaseVerifier for Recording {
    fn verify_release(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        self.seen.borrow_mut().push((message.to_vec(), *signature));
        self.answer
    }
}

fn binding() -> ReleaseBinding<'static> {
    ReleaseBinding {
        device_id: DEVICE,
        approval_id: APPROVAL,
        request_digest: DIGEST,
    }
}

#[test]
fn generate_gives_a_fresh_uncompressed_p256_point_each_time() {
    let a = RecipientKey::generate().expect("the OS RNG works in tests");
    let b = RecipientKey::generate().expect("the OS RNG works in tests");
    assert_eq!(a.public_key().len(), 65);
    assert_eq!(a.public_key()[0], 0x04);
    assert_ne!(a.public_key(), b.public_key());
}

#[test]
fn the_public_key_base64url_is_unpadded_and_decodes_to_the_point() {
    use base64::Engine as _;
    let key = RecipientKey::generate().expect("rng");
    let text = key.public_key_base64url();
    assert_eq!(text.len(), 87);
    assert!(!text.contains('='));
    let back = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&text)
        .expect("base64url");
    assert_eq!(back, key.public_key());
}

#[test]
fn debug_of_recipient_key_is_redacted() {
    let key = RecipientKey::generate().expect("rng");
    let shown = format!("{key:?}");
    assert_eq!(shown, "RecipientKey(<redacted>)");
}

#[test]
fn the_size_limits_are_those_of_protocol_section_3() {
    assert_eq!(ENC_LEN, 65);
    assert_eq!(CT_MIN, 24);
    assert_eq!(CT_MAX, 32_784);
}

#[test]
fn enc_other_than_65_bytes_is_refused() {
    let key = RecipientKey::generate().expect("rng");
    let ct = [0u8; 40];
    for len in [0usize, 1, 33, 64, 66, 97, 133] {
        let mut enc = vec![0u8; len];
        if let Some(first) = enc.first_mut() {
            *first = 0x04;
        }
        assert!(key.open(b"info", b"aad", &enc, &ct).is_err(), "enc {len}");
    }
}

#[test]
fn ct_outside_24_to_32784_bytes_is_refused() {
    let key = RecipientKey::generate().expect("rng");
    let enc = key.public_key();
    for len in [0usize, 16, 23, 32_785, 40_000] {
        let ct = vec![0u8; len];
        assert!(key.open(b"info", b"aad", &enc, &ct).is_err(), "ct {len}");
    }
}

#[test]
fn errors_display_as_fixed_strings_and_carry_their_codes() {
    let cases = [
        (ReleaseError::DuplicateName, "duplicate_name"),
        (ReleaseError::NameSetMismatch, "name_set_mismatch"),
        (ReleaseError::OpenFailed, "open_failed"),
        (ReleaseError::BadServerSignature, "bad_server_signature"),
        (ReleaseError::TooShort, "too_short"),
        (ReleaseError::TooLong, "too_long"),
        (ReleaseError::ContainsNul, "contains_nul"),
    ];
    for (err, code) in cases {
        assert_eq!(err.code(), code);
        assert!(!err.to_string().is_empty());
    }
}

#[test]
fn info_and_aad_use_the_lp_primitives_with_their_domains() {
    let info = release_info(DEVICE, APPROVAL, DIGEST).expect("small");
    let mut want = Vec::new();
    for part in ["papers-please-pp-release-v1", DEVICE, APPROVAL, DIGEST] {
        want.extend_from_slice(&(part.len() as u32).to_be_bytes());
        want.extend_from_slice(part.as_bytes());
    }
    assert_eq!(info, want);

    let aad = value_aad("N", "r", Some(""), "f").expect("small");
    let mut want = Vec::new();
    want.extend_from_slice(&25u32.to_be_bytes());
    want.extend_from_slice(b"papers-please-pp-value-v1");
    want.extend_from_slice(&[0, 0, 0, 1, b'N', 0, 0, 0, 1, b'r', 1, 0, 0, 0, 0]);
    want.extend_from_slice(&[0, 0, 0, 1, b'f']);
    assert_eq!(aad, want, "an empty version is present");
    assert_ne!(
        value_aad("N", "r", None, "f").expect("small"),
        aad,
        "absent and empty version differ"
    );
}

#[test]
fn an_empty_response_for_a_non_empty_mapping_is_a_name_set_mismatch() {
    let key = RecipientKey::generate().expect("rng");
    let mapping = [MappingEntry {
        name: "A",
        reference: "r",
        version: None,
        field: "f",
    }];
    let err = key
        .open_release(&binding(), &mapping, &[], SIG, &TRUSTING)
        .expect_err("refused");
    assert_eq!(err, ReleaseError::NameSetMismatch);
}

#[test]
fn a_response_value_with_padding_is_refused_before_any_open() {
    let key = RecipientKey::generate().expect("rng");
    let mapping = [MappingEntry {
        name: "A",
        reference: "r",
        version: None,
        field: "f",
    }];
    let values = [ReleasedValue {
        name: "A".to_owned(),
        enc: "AA==".to_owned(),
        ct: "AA".to_owned(),
    }];
    let err = key
        .open_release(&binding(), &mapping, &values, SIG, &TRUSTING)
        .expect_err("refused");
    assert_eq!(err, ReleaseError::OpenFailed);
}

#[cfg(feature = "seal")]
mod sealed {
    use super::*;
    use base64::Engine as _;
    use pp_hpke::{release_signature_message, seal_value};

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn entry<'a>(name: &'a str, reference: &'a str, field: &'a str) -> MappingEntry<'a> {
        MappingEntry {
            name,
            reference,
            version: None,
            field,
        }
    }

    fn seal_for(
        key: &RecipientKey,
        e: &MappingEntry<'_>,
        plaintext: &[u8],
        name: &str,
    ) -> ReleasedValue {
        let info = release_info(DEVICE, APPROVAL, DIGEST).expect("small");
        let aad = value_aad(e.name, e.reference, e.version, e.field).expect("small");
        let sealed = seal_value(&key.public_key(), &info, &aad, plaintext).expect("seal");
        ReleasedValue {
            name: name.to_owned(),
            enc: b64(&sealed.enc),
            ct: b64(&sealed.ct),
        }
    }

    #[test]
    fn seal_then_open_round_trips() {
        let key = RecipientKey::generate().expect("rng");
        let info = release_info(DEVICE, APPROVAL, DIGEST).expect("small");
        let aad = value_aad("A", "r", Some("3"), "f").expect("small");
        let sealed = seal_value(&key.public_key(), &info, &aad, b"round-trip-value").expect("seal");
        assert_eq!(sealed.enc.len(), 65);
        assert_eq!(sealed.ct.len(), 16 + 16);
        let value = key
            .open(&info, &aad, &sealed.enc, &sealed.ct)
            .expect("opens");
        assert_eq!(value.expose(), b"round-trip-value");
    }

    #[test]
    fn two_seals_of_the_same_value_differ() {
        let key = RecipientKey::generate().expect("rng");
        let a = seal_value(&key.public_key(), b"i", b"a", b"same-value").expect("seal");
        let b = seal_value(&key.public_key(), b"i", b"a", b"same-value").expect("seal");
        assert_ne!(a.enc, b.enc);
        assert_ne!(a.ct, b.ct);
    }

    #[test]
    fn opening_with_the_wrong_aad_wrong_info_or_another_key_fails() {
        let key = RecipientKey::generate().expect("rng");
        let other = RecipientKey::generate().expect("rng");
        let info = release_info(DEVICE, APPROVAL, DIGEST).expect("small");
        let aad = value_aad("A", "r", None, "f").expect("small");
        let s = seal_value(&key.public_key(), &info, &aad, b"a-secret-value").expect("seal");
        assert!(key.open(&info, &aad, &s.enc, &s.ct).is_ok());

        let wrong_aad = value_aad("B", "r", None, "f").expect("small");
        assert!(key.open(&info, &wrong_aad, &s.enc, &s.ct).is_err());
        let wrong_ref = value_aad("A", "r2", None, "f").expect("small");
        assert!(key.open(&info, &wrong_ref, &s.enc, &s.ct).is_err());
        let wrong_field = value_aad("A", "r", None, "g").expect("small");
        assert!(key.open(&info, &wrong_field, &s.enc, &s.ct).is_err());
        let with_version = value_aad("A", "r", Some("1"), "f").expect("small");
        assert!(key.open(&info, &with_version, &s.enc, &s.ct).is_err());

        let wrong_info = release_info(DEVICE, "another-approval-id00", DIGEST).expect("small");
        assert!(key.open(&wrong_info, &aad, &s.enc, &s.ct).is_err());
        assert!(other.open(&info, &aad, &s.enc, &s.ct).is_err());
    }

    #[test]
    fn seal_refuses_an_invalid_recipient_key() {
        assert!(seal_value(&[0u8; 65], b"i", b"a", b"some-value").is_err());
        assert!(seal_value(&[4u8; 64], b"i", b"a", b"some-value").is_err());
    }

    #[test]
    fn a_whole_response_opens_in_name_order() {
        let key = RecipientKey::generate().expect("rng");
        let mapping = [entry("ZETA", "r", "f"), entry("ALPHA", "r", "g")];
        let values = [
            seal_for(&key, &mapping[0], b"zeta-value-1", "ZETA"),
            seal_for(&key, &mapping[1], b"alpha-value-2", "ALPHA"),
        ];
        let opened = key
            .open_release(&binding(), &mapping, &values, SIG, &TRUSTING)
            .expect("opens");
        let names: Vec<&str> = opened.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["ALPHA", "ZETA"]);
        assert_eq!(opened[0].1.expose(), b"alpha-value-2");
        assert_eq!(opened[1].1.expose(), b"zeta-value-1");
    }

    #[test]
    fn two_values_swapped_between_names_fail_to_open() {
        let key = RecipientKey::generate().expect("rng");
        let mapping = [entry("A", "r", "f"), entry("B", "r", "f")];
        let values = [
            seal_for(&key, &mapping[1], b"value-for-b!", "A"),
            seal_for(&key, &mapping[0], b"value-for-a!", "B"),
        ];
        let err = key
            .open_release(&binding(), &mapping, &values, SIG, &TRUSTING)
            .expect_err("refused");
        assert_eq!(err, ReleaseError::OpenFailed);
    }

    #[test]
    fn a_response_missing_a_name_with_an_extra_name_or_a_duplicate_is_refused() {
        let key = RecipientKey::generate().expect("rng");
        let mapping = [entry("A", "r", "f"), entry("B", "r", "f")];
        let a = seal_for(&key, &mapping[0], b"value-for-a!", "A");
        let b = seal_for(&key, &mapping[1], b"value-for-b!", "B");
        let extra = seal_for(&key, &mapping[1], b"value-for-b!", "C");

        let missing = key.open_release(
            &binding(),
            &mapping,
            std::slice::from_ref(&a),
            SIG,
            &TRUSTING,
        );
        assert_eq!(missing.err(), Some(ReleaseError::NameSetMismatch));
        let with_extra = key.open_release(
            &binding(),
            &mapping,
            &[a.clone(), b.clone(), extra.clone()],
            SIG,
            &TRUSTING,
        );
        assert_eq!(with_extra.err(), Some(ReleaseError::NameSetMismatch));
        let replaced = key.open_release(&binding(), &mapping, &[a.clone(), extra], SIG, &TRUSTING);
        assert_eq!(replaced.err(), Some(ReleaseError::NameSetMismatch));
        let duplicate = key.open_release(&binding(), &mapping, &[a.clone(), b, a], SIG, &TRUSTING);
        assert_eq!(duplicate.err(), Some(ReleaseError::DuplicateName));
    }

    #[test]
    fn a_value_containing_nul_is_refused() {
        let key = RecipientKey::generate().expect("rng");
        let mapping = [entry("A", "r", "f")];
        let values = [seal_for(&key, &mapping[0], b"has\0a-nul-byte", "A")];
        let err = key
            .open_release(&binding(), &mapping, &values, SIG, &TRUSTING)
            .expect_err("refused");
        assert_eq!(err, ReleaseError::ContainsNul);
    }

    #[test]
    fn open_alone_refuses_a_plaintext_containing_nul() {
        // Review L3: no path to a SecretValue skips the plaintext checks.
        let key = RecipientKey::generate().expect("rng");
        let info = release_info(DEVICE, APPROVAL, DIGEST).expect("small");
        let aad = value_aad("A", "r", None, "f").expect("small");
        let s = seal_value(&key.public_key(), &info, &aad, b"has\0a-nul-byte").expect("seal");
        assert!(key.open(&info, &aad, &s.enc, &s.ct).is_err());
    }

    #[test]
    fn a_seven_byte_value_is_refused_by_size_before_opening() {
        let key = RecipientKey::generate().expect("rng");
        let mapping = [entry("A", "r", "f")];
        let values = [seal_for(&key, &mapping[0], b"7-bytes", "A")];
        let err = key
            .open_release(&binding(), &mapping, &values, SIG, &TRUSTING)
            .expect_err("refused");
        assert_eq!(err, ReleaseError::OpenFailed);
    }

    #[test]
    fn values_at_the_size_limits_open() {
        let key = RecipientKey::generate().expect("rng");
        let mapping = [entry("A", "r", "f"), entry("B", "r", "f")];
        let big = vec![b'x'; 32_768];
        let values = [
            seal_for(&key, &mapping[0], b"8-bytes!", "A"),
            seal_for(&key, &mapping[1], &big, "B"),
        ];
        let opened = key
            .open_release(&binding(), &mapping, &values, SIG, &TRUSTING)
            .expect("opens");
        assert_eq!(opened[0].1.expose().len(), 8);
        assert_eq!(opened[1].1.expose().len(), 32_768);
    }

    fn signing_inputs(values: &[ReleasedValue]) -> Vec<u8> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let info = release_info(DEVICE, APPROVAL, DIGEST).expect("small");
        let decoded: Vec<(String, Vec<u8>, Vec<u8>)> = values
            .iter()
            .map(|v| {
                (
                    v.name.clone(),
                    URL_SAFE_NO_PAD.decode(&v.enc).expect("enc"),
                    URL_SAFE_NO_PAD.decode(&v.ct).expect("ct"),
                )
            })
            .collect();
        let refs: Vec<(&str, &[u8], &[u8])> = decoded
            .iter()
            .map(|(n, e, c)| (n.as_str(), e.as_slice(), c.as_slice()))
            .collect();
        release_signature_message(&info, &refs).expect("small")
    }

    #[test]
    fn the_verifier_is_asked_once_with_the_name_ordered_message_and_the_decoded_signature() {
        let key = RecipientKey::generate().expect("rng");
        let mapping = [entry("ZETA", "r", "f"), entry("ALPHA", "r", "g")];
        let values = [
            seal_for(&key, &mapping[0], b"zeta-value-1", "ZETA"),
            seal_for(&key, &mapping[1], b"alpha-value-2", "ALPHA"),
        ];
        let sig = [7u8; 64];
        let text = b64(&sig);
        let v = Recording {
            answer: true,
            seen: RefCell::new(Vec::new()),
        };
        key.open_release(&binding(), &mapping, &values, Some(&text), &v)
            .expect("opens");
        let seen = v.seen.borrow();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1, sig);
        let reversed = [values[1].clone(), values[0].clone()];
        assert_eq!(seen[0].0, signing_inputs(&reversed));
        assert_eq!(seen[0].0, signing_inputs(&values));
        assert!(
            seen[0]
                .0
                .starts_with(b"\0\0\0\x1fpapers-please-pp-release-sig-v1")
        );
    }

    #[test]
    fn a_refused_missing_or_malformed_server_signature_opens_nothing() {
        let key = RecipientKey::generate().expect("rng");
        let mapping = [entry("A", "r", "f")];
        let values = [seal_for(&key, &mapping[0], b"a-good-value", "A")];
        let refuse = Recording {
            answer: false,
            seen: RefCell::new(Vec::new()),
        };
        assert_eq!(
            key.open_release(&binding(), &mapping, &values, SIG, &refuse)
                .err(),
            Some(ReleaseError::BadServerSignature)
        );
        assert_eq!(refuse.seen.borrow().len(), 1);
        let full = b64(&[1u8; 64]);
        for text in [
            None,
            Some(""),
            Some(&full[..85]),
            Some(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
            ),
            Some(&b64(&[1u8; 65])),
            Some(&b64(&[1u8; 63])),
            Some(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
            ),
        ] {
            let ask = Recording {
                answer: true,
                seen: RefCell::new(Vec::new()),
            };
            assert_eq!(
                key.open_release(&binding(), &mapping, &values, text, &ask)
                    .err(),
                Some(ReleaseError::BadServerSignature),
                "{text:?}"
            );
            assert!(ask.seen.borrow().is_empty(), "{text:?}: never verified");
        }
    }

    #[test]
    fn the_shape_checks_come_before_the_signature_check() {
        let key = RecipientKey::generate().expect("rng");
        let mapping = [entry("A", "r", "f"), entry("B", "r", "f")];
        let a = seal_for(&key, &mapping[0], b"value-for-a!", "A");
        let b = seal_for(&key, &mapping[1], b"value-for-b!", "B");
        let refuse = Recording {
            answer: false,
            seen: RefCell::new(Vec::new()),
        };
        let dup = key.open_release(
            &binding(),
            &mapping,
            &[a.clone(), b, a.clone()],
            None,
            &refuse,
        );
        assert_eq!(dup.err(), Some(ReleaseError::DuplicateName));
        let missing = key.open_release(
            &binding(),
            &mapping,
            std::slice::from_ref(&a),
            None,
            &refuse,
        );
        assert_eq!(missing.err(), Some(ReleaseError::NameSetMismatch));
        assert!(refuse.seen.borrow().is_empty());
    }
}

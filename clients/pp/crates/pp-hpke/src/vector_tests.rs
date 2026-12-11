// SPDX-License-Identifier: BUSL-1.1
//! Vector tests (PROTOCOL.md §11, plan H5). They live inside the crate because they import the
//! vectors' test recipient keys through `RecipientKey::from_ikm_for_tests` and
//! `RecipientKey::from_secret_for_tests`, which exist only under `cfg(test)`: no build of pp can
//! construct a recipient key from chosen bytes.

use crate::test_hooks;
use std::cell::Cell;

use crate::{
    MappingEntry, RecipientKey, ReleaseBinding, ReleaseError, ReleaseVerifier, ReleasedValue,
};
use crate::{SecretValue, release_info, release_signature_message, value_aad};
use serde_json::Value;

fn load(file: &str) -> Value {
    let path = format!("{}/../../testdata/{file}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect("vector file is readable");
    serde_json::from_str(&text).expect("vector file is JSON")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn hex_of(v: &Value, key: &str) -> Vec<u8> {
    unhex(
        v[key]
            .as_str()
            .unwrap_or_else(|| panic!("{key} is a string")),
    )
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is a string"))
}

fn secret_32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("32 bytes")
}

// ---------------------------------------------------------------- RFC 9180 A.3.1

#[test]
fn rfc9180_a3_derive_key_pair_from_ikm_r_gives_pk_rm() {
    let doc = load("hpke-rfc9180-a3.json");
    let v = &doc["vector"];
    assert_eq!(
        (&v["mode"], &v["kem_id"], &v["kdf_id"], &v["aead_id"]),
        (
            &Value::from(0),
            &Value::from(16),
            &Value::from(1),
            &Value::from(1)
        ),
        "the vector is the suite of PROTOCOL.md §11.1"
    );
    let key = RecipientKey::from_ikm_for_tests(&hex_of(v, "ikmR"));
    assert_eq!(key.public_key().to_vec(), hex_of(v, "pkRm"));
    let from_sk = RecipientKey::from_secret_for_tests(&secret_32(&hex_of(v, "skRm")));
    assert_eq!(from_sk.public_key().to_vec(), hex_of(v, "pkRm"));
}

#[test]
fn rfc9180_a3_vector_open_with_sk_r_gives_the_plaintext_of_every_listed_sequence_0_encryption() {
    let doc = load("hpke-rfc9180-a3.json");
    let v = &doc["vector"];
    let key = RecipientKey::from_secret_for_tests(&secret_32(&hex_of(v, "skRm")));
    let info = hex_of(v, "info");
    let enc = hex_of(v, "enc");
    let encryptions = v["encryptions"].as_array().expect("encryptions");
    assert_eq!(encryptions.len(), 6, "every listed encryption is consumed");
    let mut opened = 0;
    let mut refused = 0;
    for e in encryptions {
        let seq = e["sequence"].as_u64().expect("sequence");
        let result = key.open(&info, &hex_of(e, "aad"), &enc, &hex_of(e, "ct"));
        if seq == 0 {
            // Single-shot: one message per context, so only sequence 0 opens.
            let value = result.expect("sequence 0 opens");
            assert_eq!(value.expose(), hex_of(e, "pt").as_slice());
            opened += 1;
        } else {
            // A later-sequence ciphertext uses another nonce, so a single-shot open refuses it.
            assert!(result.is_err(), "sequence {seq} does not open single-shot");
            refused += 1;
        }
    }
    assert_eq!((opened, refused), (1, 5));
}

#[cfg(feature = "seal")]
#[test]
fn rfc9180_a3_seal_with_ikm_e_gives_enc_and_the_sequence_0_ciphertext() {
    let doc = load("hpke-rfc9180-a3.json");
    let v = &doc["vector"];
    let e0 = &v["encryptions"][0];
    assert_eq!(e0["sequence"], 0);
    let ikm_e = secret_32(&hex_of(v, "ikmE"));
    let sealed = crate::seal::seal_value_with_ikm(
        &hex_of(v, "pkRm"),
        &hex_of(v, "info"),
        &hex_of(e0, "aad"),
        &hex_of(e0, "pt"),
        &ikm_e,
    )
    .expect("seal");
    assert_eq!(sealed.enc.to_vec(), hex_of(v, "enc"));
    assert_eq!(sealed.ct, hex_of(e0, "ct"));
}

// ---------------------------------------------------------------- hpke-release.json

struct Release {
    doc: Value,
}

impl Release {
    fn load() -> Self {
        let doc = load("hpke-release.json");
        let s = &doc["suite"];
        assert_eq!(
            (&s["mode"], &s["kem_id"], &s["kdf_id"], &s["aead_id"]),
            (
                &Value::from(0),
                &Value::from(16),
                &Value::from(1),
                &Value::from(1)
            )
        );
        assert_eq!(doc["sizeLimits"]["enc"], crate::ENC_LEN);
        assert_eq!(doc["sizeLimits"]["ctMin"], crate::CT_MIN);
        assert_eq!(doc["sizeLimits"]["ctMax"], crate::CT_MAX);
        Self { doc }
    }

    fn recipient(&self) -> RecipientKey {
        let r = &self.doc["recipient"];
        let key = RecipientKey::from_secret_for_tests(&secret_32(&hex_of(r, "skR")));
        assert_eq!(key.public_key().to_vec(), hex_of(r, "pkR"));
        assert_eq!(key.public_key_base64url(), str_of(r, "pkRBase64url"));
        let from_ikm = RecipientKey::from_ikm_for_tests(&hex_of(r, "ikmR"));
        assert_eq!(from_ikm.public_key(), key.public_key());
        key
    }

    fn other(&self) -> RecipientKey {
        let r = &self.doc["otherRecipient"];
        let key = RecipientKey::from_secret_for_tests(&secret_32(&hex_of(r, "skR")));
        assert_eq!(key.public_key().to_vec(), hex_of(r, "pkR"));
        key
    }

    fn binding(&self) -> ReleaseBinding<'_> {
        ReleaseBinding {
            device_id: str_of(&self.doc, "deviceId"),
            approval_id: str_of(&self.doc, "approvalId"),
            request_digest: str_of(&self.doc, "requestDigest"),
        }
    }

    fn mapping(&self) -> Vec<MappingEntry<'_>> {
        self.doc["mapping"]
            .as_array()
            .expect("mapping")
            .iter()
            .map(entry)
            .collect()
    }
}

fn entry(m: &Value) -> MappingEntry<'_> {
    MappingEntry {
        name: str_of(m, "name"),
        reference: str_of(m, "ref"),
        version: m.get("version").and_then(Value::as_str),
        field: str_of(m, "field"),
    }
}

/// A verifier that accepts exactly the `(message, signature)` pairs the generator signed with the
/// test server key and verified with WebCrypto. pp-hpke has no ECDSA; pp-sign's
/// `verify_server_signature` is checked against the same pairs (`release-signature.json`), so this
/// table tests that pp-hpke builds the signed message byte for byte and asks before any open.
struct Table {
    pairs: Vec<(Vec<u8>, Vec<u8>)>,
    calls: Cell<usize>,
    opens_at_call: Cell<Option<usize>>,
}

impl Table {
    fn new(pairs: Vec<(Vec<u8>, Vec<u8>)>) -> Self {
        Table {
            pairs,
            calls: Cell::new(0),
            opens_at_call: Cell::new(None),
        }
    }

    /// The pair one `hpke-release.json` response case was signed with.
    fn for_case(case: &Value) -> Self {
        Table::new(vec![(
            hex_of(case, "signedMessageHex"),
            crate::release::decode_b64url(str_of(case, "serverSignature"), 64, 64)
                .expect("canonical"),
        )])
    }
}

impl ReleaseVerifier for Table {
    fn verify_release(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        self.calls.set(self.calls.get() + 1);
        self.opens_at_call.set(Some(test_hooks::opens()));
        self.pairs
            .iter()
            .any(|(m, s)| m.as_slice() == message && s.as_slice() == signature)
    }
}

fn signature_of(case: &Value) -> Option<&str> {
    case["serverSignature"].as_str()
}

fn response_values(case: &Value) -> Vec<ReleasedValue> {
    case["values"]
        .as_array()
        .expect("values")
        .iter()
        .map(|v| ReleasedValue {
            name: str_of(v, "name").to_owned(),
            enc: str_of(v, "enc").to_owned(),
            ct: str_of(v, "ct").to_owned(),
        })
        .collect()
}

#[test]
fn hpke_release_info_bytes_match() {
    let r = Release::load();
    let b = r.binding();
    let info = release_info(b.device_id, b.approval_id, b.request_digest).expect("small");
    assert_eq!(info, hex_of(&r.doc, "infoHex"));
}

#[test]
fn hpke_release_aad_bytes_match_and_each_value_opens_to_its_plaintext() {
    let r = Release::load();
    let key = r.recipient();
    let info = hex_of(&r.doc, "infoHex");
    let values = r.doc["values"].as_array().expect("values");
    assert_eq!(values.len(), 2);
    for v in values {
        let e = entry(&v["mapping"]);
        let aad = value_aad(e.name, e.reference, e.version, e.field).expect("small");
        assert_eq!(aad, hex_of(v, "aadHex"), "aad of {}", e.name);
        let enc = hex_of(v, "encHex");
        let ct = hex_of(v, "ctHex");
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        assert_eq!(b64.encode(&enc), str_of(v, "enc"));
        assert_eq!(b64.encode(&ct), str_of(v, "ct"));
        let value = key.open(&info, &aad, &enc, &ct).expect("opens");
        assert_eq!(value.expose(), hex_of(v, "plaintextHex").as_slice());
        assert_eq!(value.expose(), str_of(v, "plaintextText").as_bytes());
    }
}

#[cfg(feature = "seal")]
#[test]
fn hpke_release_seal_with_ikm_e_reproduces_enc_and_ct() {
    let r = Release::load();
    let pk = hex_of(&r.doc["recipient"], "pkR");
    let info = hex_of(&r.doc, "infoHex");
    for v in r.doc["values"].as_array().expect("values") {
        let sealed = crate::seal::seal_value_with_ikm(
            &pk,
            &info,
            &hex_of(v, "aadHex"),
            &hex_of(v, "plaintextHex"),
            &secret_32(&hex_of(v, "ikmE")),
        )
        .expect("seal");
        assert_eq!(sealed.enc.to_vec(), hex_of(v, "encHex"));
        assert_eq!(sealed.ct, hex_of(v, "ctHex"));
    }
}

#[test]
fn hpke_release_every_single_open_case_gives_its_expected_result() {
    let r = Release::load();
    let recipient = r.recipient();
    let other = r.other();
    let base_info = hex_of(&r.doc, "infoHex");
    let mut checked = 0;
    let mut failures = 0;
    for case in r.doc["opens"].as_array().expect("opens") {
        let name = str_of(case, "name");
        let key = match str_of(case, "skR") {
            "recipient" => &recipient,
            "other" => &other,
            k => panic!("unknown key {k} in {name}"),
        };
        let info = hex_of(case, "infoHex");
        let aad = hex_of(case, "aadHex");
        let result = key.open(&info, &aad, &hex_of(case, "encHex"), &hex_of(case, "ctHex"));
        if case["expect"]["ok"] == true {
            let value = result.unwrap_or_else(|_| panic!("{name} opens"));
            assert_eq!(
                value.expose(),
                hex_of(&case["expect"], "plaintextHex").as_slice(),
                "{name}"
            );
        } else {
            assert!(result.is_err(), "{name} must fail");
            failures += 1;
        }
        // The info of a wrong-info case differs from the release info only where its name says.
        if name.starts_with("wrong info") {
            assert_ne!(info, base_info, "{name}");
        }
        checked += 1;
    }
    assert_eq!((checked, failures), (14, 11), "every open case is consumed");
}

#[test]
fn hpke_release_aad_cases_differing_only_in_ref_field_or_version_are_built_by_value_aad() {
    // The single-open vectors give these aads as bytes; rebuild them from their parts so the
    // encoder is checked on the `ref`, `field` and `version` positions too.
    let r = Release::load();
    let opens = r.doc["opens"].as_array().expect("opens");
    let by_name = |n: &str| {
        let case = opens
            .iter()
            .find(|c| c["name"] == n)
            .unwrap_or_else(|| panic!("case {n}"));
        hex_of(case, "aadHex")
    };
    let token = "CLOUDFLARE_API_TOKEN";
    assert_eq!(
        by_name("aad differing only in ref (same name)"),
        value_aad(token, "cf-staging", None, "credential").expect("small")
    );
    assert_eq!(
        by_name("aad differing only in field (same name)"),
        value_aad(token, "cf-prod", None, "credential-2").expect("small")
    );
    assert_eq!(
        by_name("aad with a version opens with that aad"),
        value_aad(token, "cf-prod", Some("3"), "credential").expect("small")
    );
}

#[test]
fn hpke_release_every_whole_response_case_gives_its_expected_result() {
    let r = Release::load();
    let key = r.recipient();
    let mapping = r.mapping();
    let codes: Vec<&str> = r.doc["releaseCodesInCheckOrder"]
        .as_array()
        .expect("codes")
        .iter()
        .map(|c| c.as_str().expect("code"))
        .collect();
    let all = [
        ReleaseError::DuplicateName,
        ReleaseError::NameSetMismatch,
        ReleaseError::OpenFailed,
        ReleaseError::BadServerSignature,
        ReleaseError::OpenFailed,
        ReleaseError::TooShort,
        ReleaseError::TooLong,
        ReleaseError::ContainsNul,
    ];
    assert_eq!(codes, all.map(|e| e.code()));

    let mut checked = 0;
    for case in r.doc["responses"].as_array().expect("responses") {
        let name = str_of(case, "name");
        let values = response_values(case);
        test_hooks::reset();
        let table = Table::for_case(case);
        let result = key.open_release(&r.binding(), &mapping, &values, signature_of(case), &table);
        if table.calls.get() > 0 {
            assert_eq!(table.calls.get(), 1, "{name}: one signature check");
            assert_eq!(
                table.opens_at_call.get(),
                Some(0),
                "{name}: checked before any open"
            );
        }
        let expect = &case["expect"];
        if expect["ok"] == true {
            let opened = result.unwrap_or_else(|e| panic!("{name}: {e}"));
            let names: Vec<&str> = opened.iter().map(|(n, _)| n.as_str()).collect();
            let want: Vec<&str> = expect["names"]
                .as_array()
                .expect("names")
                .iter()
                .map(|n| n.as_str().expect("name"))
                .collect();
            assert_eq!(names, want, "{name}");
            for (_, value) in &opened {
                assert!(value.expose().len() >= 8, "{name}");
                assert!(!value.expose().contains(&0), "{name}");
            }
        } else {
            let err = result.err().unwrap_or_else(|| panic!("{name} must fail"));
            assert_eq!(err.code(), str_of(expect, "code"), "{name}");
            if name.contains("before opening")
                || name.starts_with("enc ")
                || name.contains("not base64url")
            {
                assert_eq!(test_hooks::opens(), 0, "{name}: refused before any open");
            }
            assert_eq!(
                test_hooks::values_created(),
                test_hooks::values_wiped(),
                "{name}: every opened value is wiped"
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 16, "every response case is consumed");
}

#[test]
fn hpke_release_main_response_opens_to_the_vector_plaintexts() {
    let r = Release::load();
    let key = r.recipient();
    let case = &r.doc["responses"][0];
    let opened = key
        .open_release(
            &r.binding(),
            &r.mapping(),
            &response_values(case),
            signature_of(case),
            &Table::for_case(case),
        )
        .expect("opens");
    let token = opened
        .iter()
        .find(|(n, _)| n == "CLOUDFLARE_API_TOKEN")
        .expect("token");
    assert_eq!(token.1.expose(), b"TEST-VALUE-not-a-real-token-0123456789");
    let account = opened
        .iter()
        .find(|(n, _)| n == "CLOUDFLARE_ACCOUNT_ID")
        .expect("account");
    assert_eq!(account.1.expose(), b"TEST-account-0000000000000000");
}

#[test]
fn a_failure_after_an_open_zeroizes_the_values_already_opened() {
    // "a value containing NUL": in name order CLOUDFLARE_ACCOUNT_ID opens first and is good,
    // then CLOUDFLARE_API_TOKEN opens and contains NUL. Both must be wiped.
    let r = Release::load();
    let key = r.recipient();
    let case = r.doc["responses"]
        .as_array()
        .expect("responses")
        .iter()
        .find(|c| c["name"] == "a value containing NUL")
        .expect("case");
    test_hooks::reset();
    let err = key
        .open_release(
            &r.binding(),
            &r.mapping(),
            &response_values(case),
            signature_of(case),
            &Table::for_case(case),
        )
        .expect_err("refused");
    assert_eq!(err, ReleaseError::ContainsNul);
    assert_eq!(test_hooks::opens(), 2);
    assert_eq!(test_hooks::values_created(), 2);
    assert_eq!(test_hooks::values_wiped(), 2);
}

#[test]
fn a_seven_byte_value_is_refused_before_any_open_and_nothing_stays_opened() {
    let r = Release::load();
    let key = r.recipient();
    let case = r.doc["responses"]
        .as_array()
        .expect("responses")
        .iter()
        .find(|c| str_of(c, "name").starts_with("a value of 7 bytes"))
        .expect("case");
    test_hooks::reset();
    let err = key
        .open_release(
            &r.binding(),
            &r.mapping(),
            &response_values(case),
            signature_of(case),
            &Table::for_case(case),
        )
        .expect_err("refused");
    assert_eq!(err, ReleaseError::OpenFailed);
    assert_eq!(test_hooks::opens(), 0);
    assert_eq!(test_hooks::values_created(), 0);
}

#[test]
fn a_too_short_plaintext_after_an_open_is_refused_and_wiped() {
    // Checks 6 and 7 cannot fail through `open_release` given check 3 (AES-GCM adds exactly 16
    // bytes); exercise the per-value check directly as defence in depth.
    test_hooks::reset();
    let short = SecretValue::from_plaintext(zeroize::Zeroizing::new(b"7-bytes".to_vec()));
    assert_eq!(
        crate::release::check_plaintext(&short).err(),
        Some(ReleaseError::TooShort)
    );
    let long = SecretValue::from_plaintext(zeroize::Zeroizing::new(vec![b'x'; 32_769]));
    assert_eq!(
        crate::release::check_plaintext(&long).err(),
        Some(ReleaseError::TooLong)
    );
    drop((short, long));
    assert_eq!(test_hooks::values_created(), 2);
    assert_eq!(test_hooks::values_wiped(), 2);
}

#[test]
fn debug_of_secret_value_is_redacted() {
    let value = SecretValue::from_plaintext(zeroize::Zeroizing::new(b"hunter2-hunter2".to_vec()));
    let shown = format!("{value:?}");
    assert_eq!(shown, "SecretValue(<redacted>)");
    assert!(!shown.contains("hunter2"));
    let pretty = format!("{value:#?}");
    assert_eq!(pretty, "SecretValue(<redacted>)");
}

#[test]
fn a_mapping_with_a_duplicate_name_is_refused() {
    let r = Release::load();
    let key = r.recipient();
    let mut mapping = r.mapping();
    mapping.push(mapping[0]);
    let err = key
        .open_release(
            &r.binding(),
            &mapping,
            &response_values(&r.doc["responses"][0]),
            signature_of(&r.doc["responses"][0]),
            &Table::for_case(&r.doc["responses"][0]),
        )
        .expect_err("refused");
    assert_eq!(err, ReleaseError::NameSetMismatch);
}

// ---------------------------------------------------------------- round 1 (review M1, L3, L4)

#[test]
fn wipe_zeroes_every_byte_of_a_secret_value_in_place() {
    // Observes bytes, not drop calls (review M1): goes red if `wipe` stops zeroizing.
    let mut value =
        SecretValue::from_plaintext(zeroize::Zeroizing::new(b"hunter2-hunter2".to_vec()));
    value.wipe();
    assert_eq!(value.expose().len(), 15, "wiped in place, length kept");
    assert!(value.expose().iter().all(|b| *b == 0), "every byte is zero");
}

#[test]
fn the_drop_hook_counts_a_value_as_wiped_only_when_its_bytes_are_zero() {
    test_hooks::reset();
    drop(SecretValue::from_plaintext(zeroize::Zeroizing::new(
        b"a-released-value".to_vec(),
    )));
    assert_eq!(test_hooks::values_created(), 1);
    assert_eq!(test_hooks::values_wiped(), 1);
    assert_eq!(test_hooks::values_dropped_dirty(), 0);
}

#[test]
fn generate_with_a_failing_rng_is_an_error_not_a_panic() {
    let result = RecipientKey::generate_with(|_| Err(()));
    assert_eq!(result.err(), Some(crate::KeyGenError));
}

#[test]
fn generate_with_uses_the_filled_bytes_as_ikm() {
    let doc = load("hpke-rfc9180-a3.json");
    let ikm = hex_of(&doc["vector"], "ikmR");
    let key = RecipientKey::generate_with(|buf: &mut [u8]| {
        buf.copy_from_slice(&ikm);
        Ok::<(), ()>(())
    })
    .expect("fill succeeds");
    assert_eq!(key.public_key().to_vec(), hex_of(&doc["vector"], "pkRm"));
}

// ---------------------------------------------------------------- release-signature.json (card G1)

struct Signed {
    doc: Value,
}

impl Signed {
    fn load() -> Self {
        let doc = load("release-signature.json");
        assert_eq!(str_of(&doc, "domain"), "papers-please-pp-release-sig-v1");
        Signed { doc }
    }

    fn binding(&self) -> ReleaseBinding<'_> {
        ReleaseBinding {
            device_id: str_of(&self.doc, "deviceId"),
            approval_id: str_of(&self.doc, "approvalId"),
            request_digest: str_of(&self.doc, "requestDigest"),
        }
    }

    /// Every pair the generator says the pinned server key validly signed.
    fn table(&self) -> Table {
        let pinned = str_of(&self.doc["serverKey"], "publicKey");
        Table::new(
            self.doc["signatures"]
                .as_array()
                .expect("signatures")
                .iter()
                .filter(|c| c["valid"] == true && str_of(c, "publicKey") == pinned)
                .map(|c| (hex_of(c, "messageHex"), hex_of(c, "signatureHex")))
                .collect(),
        )
    }
}

#[test]
fn release_signature_message_matches_the_vector_bytes() {
    let v = Signed::load();
    let info = hex_of(&v.doc, "infoHex");
    let b = v.binding();
    assert_eq!(
        info,
        release_info(b.device_id, b.approval_id, b.request_digest).expect("small")
    );
    let decoded: Vec<(String, Vec<u8>, Vec<u8>)> = v.doc["release"]["valuesInNameOrder"]
        .as_array()
        .expect("values")
        .iter()
        .map(|x| {
            (
                str_of(x, "name").to_owned(),
                crate::release::decode_b64url(str_of(x, "enc"), 65, 65).expect("enc"),
                crate::release::decode_b64url(str_of(x, "ct"), 24, 32_784).expect("ct"),
            )
        })
        .collect();
    let refs: Vec<(&str, &[u8], &[u8])> = decoded
        .iter()
        .map(|(n, e, c)| (n.as_str(), e.as_slice(), c.as_slice()))
        .collect();
    let want = hex_of(&v.doc["release"], "messageHex");
    assert_eq!(
        release_signature_message(&info, &refs).expect("small"),
        want
    );
    // n = 0 (review R2-7): LP(domain) ‖ LP(info) ‖ U32(0), pinned for the server's encoder.
    let empty = v.doc["signatures"]
        .as_array()
        .expect("signatures")
        .iter()
        .find(|c| str_of(c, "name").starts_with("an empty value set"))
        .expect("the n = 0 case");
    assert_eq!(
        release_signature_message(&info, &[]).expect("small"),
        hex_of(empty, "messageHex")
    );
    // The message is in name order whatever order the values come in.
    let reversed: Vec<_> = refs.iter().rev().copied().collect();
    assert_eq!(
        release_signature_message(&info, &reversed).expect("small"),
        want
    );
}

#[test]
fn release_signature_every_whole_response_case_gives_its_expected_result() {
    let v = Signed::load();
    let r = Release::load();
    let key = r.recipient();
    let mapping = r.mapping();
    assert_eq!(str_of(&v.doc, "infoHex"), str_of(&r.doc, "infoHex"));
    let mut checked = 0;
    for case in v.doc["responses"].as_array().expect("responses") {
        let name = str_of(case, "name");
        let table = v.table();
        test_hooks::reset();
        let result = key.open_release(
            &v.binding(),
            &mapping,
            &response_values(case),
            signature_of(case),
            &table,
        );
        let expect = &case["expect"];
        if expect["ok"] == true {
            let opened = result.unwrap_or_else(|e| panic!("{name}: {e}"));
            let names: Vec<&str> = opened.iter().map(|(n, _)| n.as_str()).collect();
            let want: Vec<&str> = expect["names"]
                .as_array()
                .expect("names")
                .iter()
                .map(|n| n.as_str().expect("name"))
                .collect();
            assert_eq!(names, want, "{name}");
        } else {
            let err = result.err().unwrap_or_else(|| panic!("{name} must fail"));
            assert_eq!(err.code(), str_of(expect, "code"), "{name}");
            assert_eq!(test_hooks::opens(), 0, "{name}: refused before any open");
            assert_eq!(test_hooks::values_created(), 0, "{name}: nothing opened");
        }
        if table.calls.get() > 0 {
            assert_eq!(table.opens_at_call.get(), Some(0), "{name}: checked first");
        }
        checked += 1;
    }
    assert_eq!(checked, 15, "every response case is consumed");
}

#[test]
fn release_signature_every_encoding_case_gives_its_verdict() {
    let v = Signed::load();
    let r = Release::load();
    let key = r.recipient();
    let values = response_values(&r.doc["responses"][0]);
    let mut checked = 0;
    for case in v.doc["encodings"].as_array().expect("encodings") {
        let name = str_of(case, "name");
        let result = key.open_release(
            &v.binding(),
            &r.mapping(),
            &values,
            signature_of(case),
            &v.table(),
        );
        if case["valid"] == true {
            assert!(result.is_ok(), "{name}");
        } else {
            assert_eq!(
                result.err(),
                Some(ReleaseError::BadServerSignature),
                "{name}"
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 9, "every encoding case is consumed");
}

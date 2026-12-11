// SPDX-License-Identifier: BUSL-1.1
//! PROTOCOL.md §9: the RFC 9421 profile, against `testdata/signature.json` (produced by WebCrypto in the
//! Node generator, an implementation independent of this crate).

mod common;

use base64::Engine as _;
use common::{FixedClock, QueueRng, load, str_of, vector_keys};
use pp_sign::{
    DeviceKey, NonceStore, ReceivedRequest, SoftwareKey, VerifyError, content_digest, sign_request,
    signature_base, verify_request,
};
use serde_json::Value;

const WINDOW: u64 = 60;

fn key_by_id(v: &Value, id: &str) -> SoftwareKey {
    let (_, der, pk, dev) = vector_keys(v)
        .into_iter()
        .find(|k| k.0 == id)
        .expect("vector key");
    let key = SoftwareKey::from_pkcs8_der(&der).expect("vector key parses");
    assert_eq!(key.public_key(), pk);
    assert_eq!(key.device_id(), dev);
    key
}

fn nonce_bytes(nonce: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(nonce)
        .expect("nonce is base64url")
}

fn lookup_for(v: &Value, enrolled: &[&str]) -> impl Fn(&str) -> Option<[u8; 65]> + use<> {
    let table: Vec<(String, [u8; 65])> = vector_keys(v)
        .into_iter()
        .filter(|k| enrolled.contains(&k.0.as_str()))
        .map(|k| (k.3, k.2))
        .collect();
    move |keyid: &str| table.iter().find(|(d, _)| d == keyid).map(|(_, pk)| *pk)
}

#[test]
fn signature_vectors_content_digest_and_signature_base_match_byte_for_byte() {
    let v = load("signature.json");
    let cases = v["signing"].as_array().expect("signing");
    assert_eq!(cases.len(), 3);
    for case in cases {
        let name = str_of(case, "name");
        let input = &case["input"];
        let expect = &case["expect"];
        let key = key_by_id(&v, str_of(case, "key"));
        let body = str_of(input, "bodyText").as_bytes();
        let created = input["created"].as_u64().expect("created");
        let nonce = str_of(input, "nonce");

        assert_eq!(
            content_digest(body),
            str_of(expect, "contentDigest"),
            "{name}"
        );

        let clock = FixedClock(created);
        let rng = QueueRng::new(vec![nonce_bytes(nonce)]);
        let signed = sign_request(
            &key,
            &clock,
            &rng,
            str_of(input, "method"),
            str_of(input, "authority"),
            str_of(input, "path"),
            body,
        )
        .expect(name);
        assert_eq!(
            signed.content_digest,
            str_of(expect, "contentDigest"),
            "{name}"
        );
        assert_eq!(
            signed.signature_input,
            str_of(expect, "signatureInput"),
            "{name}"
        );
        let params = signed
            .signature_input
            .strip_prefix("pp=")
            .expect("pp label");
        let base = signature_base(
            str_of(input, "method"),
            str_of(input, "authority"),
            str_of(input, "path"),
            &signed.content_digest,
            params,
        );
        assert_eq!(base, str_of(expect, "signatureBase"), "{name}");
        // RFC 6979 then low-S: the deterministic signer reproduces the WebCrypto vector's bytes.
        assert_eq!(signed.signature, str_of(expect, "signature"), "{name}");
    }
}

#[test]
fn our_signature_over_each_vector_request_verifies_with_our_verifier_and_the_vectors_signature_verifies_too()
 {
    let v = load("signature.json");
    for case in v["signing"].as_array().expect("signing") {
        let name = str_of(case, "name");
        let input = &case["input"];
        let expect = &case["expect"];
        let key = key_by_id(&v, str_of(case, "key"));
        let body = str_of(input, "bodyText").as_bytes();
        let created = input["created"].as_u64().expect("created");
        let lookup = lookup_for(&v, &["test-key-1", "test-key-2"]);

        // Ours, with a fresh random nonce.
        let signed = sign_request(
            &key,
            &FixedClock(created),
            &pp_sign::OsRng,
            "POST",
            str_of(input, "authority"),
            str_of(input, "path"),
            body,
        )
        .expect(name);
        let headers = [
            ("Content-Digest", signed.content_digest.as_str()),
            ("Signature-Input", signed.signature_input.as_str()),
            ("Signature", signed.signature.as_str()),
        ];
        let req = ReceivedRequest {
            method: "POST",
            authority: str_of(input, "authority"),
            path: str_of(input, "path"),
            query: None,
            headers: &headers,
            body,
        };
        let mut store = NonceStore::new();
        let got = verify_request(&lookup, created + 5, WINDOW, &req, |k, n, until| {
            store.seen(created + 5, k, n, until)
        })
        .expect(name);
        assert_eq!(got.as_str(), key.device_id());

        // The vector's own signature.
        let headers = [
            ("content-digest", str_of(expect, "contentDigest")),
            ("signature-input", str_of(expect, "signatureInput")),
            ("signature", str_of(expect, "signature")),
        ];
        let req = ReceivedRequest {
            headers: &headers,
            ..req
        };
        let mut store = NonceStore::new();
        let got = verify_request(&lookup, created, WINDOW, &req, |k, n, until| {
            store.seen(created, k, n, until)
        })
        .expect(name);
        assert_eq!(got.as_str(), key.device_id());
    }
}

#[test]
fn every_verification_vector_gives_the_expected_result_and_step() {
    let v = load("signature.json");
    let order: Vec<&str> = v["errorCodesInCheckOrder"]
        .as_array()
        .expect("order")
        .iter()
        .map(|x| x.as_str().expect("code"))
        .collect();
    let cases = v["verification"].as_array().expect("verification");
    assert_eq!(cases.len(), 41);
    let mut consumed = 0;
    for case in cases {
        let name = str_of(case, "name");
        let now = case["now"].as_u64().expect("now");
        let enrolled: Vec<&str> = case["enrolledKeys"]
            .as_array()
            .expect("enrolledKeys")
            .iter()
            .map(|x| x.as_str().expect("key id"))
            .collect();
        let lookup = lookup_for(&v, &enrolled);
        let mut store = NonceStore::new();
        for seen in case["seenNonces"].as_array().expect("seenNonces") {
            let s = seen.as_array().expect("triple");
            let k = s[0].as_str().expect("keyid");
            let n = s[1].as_str().expect("nonce");
            let created = s[2].as_u64().expect("created");
            assert!(!store.seen(created, k, n, created + WINDOW), "{name}");
        }
        let r = &case["request"];
        let headers: Vec<(&str, &str)> = r["headers"]
            .as_object()
            .expect("headers")
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str().expect("header value")))
            .collect();
        let req = ReceivedRequest {
            method: str_of(r, "method"),
            authority: str_of(r, "authority"),
            path: str_of(r, "path"),
            query: r["query"].as_str(),
            headers: &headers,
            body: str_of(r, "bodyText").as_bytes(),
        };
        let got = verify_request(&lookup, now, WINDOW, &req, |k, n, until| {
            store.seen(now, k, n, until)
        });
        let expect = &case["expect"];
        if expect["ok"].as_bool() == Some(true) {
            let id = got.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(id.as_str(), str_of(expect, "keyid"), "{name}");
        } else {
            let err: VerifyError = got.err().unwrap_or_else(|| panic!("{name}: accepted"));
            assert_eq!(err.code(), str_of(expect, "error"), "{name}");
            let step = expect["step"].as_u64().expect("step");
            assert_eq!(u64::from(err.step()), step, "{name}");
            assert_eq!(order[(step - 1) as usize], err.code(), "{name}");
        }
        consumed += 1;
    }
    assert_eq!(consumed, cases.len());
}

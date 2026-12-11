// SPDX-License-Identifier: BUSL-1.1
//! Verifier hardening beyond the vectors: malformed `Signature` values, `@path` targets, header handling and
//! nonce retention (plan §13, card C6 additions).

mod common;

use common::{FixedClock, load, vector_keys};
use pp_sign::{
    DeviceKey, NonceStore, OsRng, ReceivedRequest, SignedHeaders, SoftwareKey, TARGETS,
    VerifyError, sign_request, verify_request,
};

const NOW: u64 = 1_795_510_800;
const AUTH: &str = "approve-test.invalid";
const PATH: &str = "/device/v1/approvals/get";
const BODY: &[u8] = b"{\"approvalId\":\"s4sjL-9Cycp7mqG-tLJbtQ\",\"waitMs\":25000}";

fn key() -> SoftwareKey {
    let v = load("signature.json");
    SoftwareKey::from_pkcs8_der(&vector_keys(&v)[0].1).expect("vector key")
}

fn signed(key: &SoftwareKey) -> SignedHeaders {
    sign_request(key, &FixedClock(NOW), &OsRng, "POST", AUTH, PATH, BODY).expect("sign")
}

fn verify_with(
    key: &SoftwareKey,
    headers: &[(&str, &str)],
    path: &str,
    now: u64,
    store: &mut NonceStore,
) -> Result<String, VerifyError> {
    let pk = key.public_key();
    let id = key.device_id();
    let lookup = move |k: &str| (k == id).then_some(pk);
    let req = ReceivedRequest {
        method: "POST",
        authority: AUTH,
        path,
        query: None,
        headers,
        body: BODY,
    };
    verify_request(lookup, now, 60, &req, |k, n, until| {
        store.seen(now, k, n, until)
    })
    .map(|v| v.as_str().to_string())
}

fn headers(s: &SignedHeaders) -> Vec<(&str, &str)> {
    vec![
        ("content-digest", s.content_digest.as_str()),
        ("signature-input", s.signature_input.as_str()),
        ("signature", s.signature.as_str()),
    ]
}

#[test]
fn the_verifier_returns_bad_signature_never_panics_for_every_malformed_signature() {
    let key = key();
    let s = signed(&key);
    let b64 = s
        .signature
        .strip_prefix("pp=:")
        .and_then(|x| x.strip_suffix(':'))
        .expect("shape")
        .to_string();
    let last = &b64[85..86];
    let other_last = if last == "Z" { "Y" } else { "Z" };
    let mut cases: Vec<String> = vec![
        String::new(),
        "pp".into(),
        "pp=".into(),
        "pp=:".into(),
        "pp=::".into(),
        format!("pp=:{b64}"),
        format!("pp={b64}:"),
        format!("pp=:{b64}:x"),
        format!(" pp=:{b64}:"),
        format!("pp=:{b64}: "),
        format!("PP=:{b64}:"),
        format!("sig=:{b64}:"),
        format!("pp=:{b64}:, pp=:{b64}:"),
        format!("pp=:{}:", &b64[..86]),
        format!("pp=:{}=:", &b64[..86]),
        format!("pp=:{}:", &b64[..84]),
        format!("pp=:{b64}AAAA:"),
        // base64url characters are outside the alphabet
        format!("pp=:-{}:", &b64[1..]),
        format!("pp=:_{}:", &b64[1..]),
        // a non-canonical last character (non-zero trailing bits)
        format!("pp=:{}{}==:", &b64[..85], other_last),
        format!("pp=:{}B==:", &b64[..85]),
        // 88 characters with a character outside the alphabet
        format!("pp=:{}*==:", &b64[..85]),
        format!("pp=:{}\u{e9}=:", &b64[..85]),
        // all zero and all 0xff
        format!("pp=:{}==:", "A".repeat(85) + "A"),
        format!("pp=:{}w==:", "/".repeat(85)),
        // unicode and control bytes
        "pp=:\u{0}:".into(),
        "pp=:\u{202e}:".into(),
        "\u{ff}\u{fe}".into(),
        "pp=:".to_string() + &"A".repeat(10_000) + ":",
    ];
    // a valid-shape signature from a different message
    let other = key.sign(b"another message").expect("sign");
    use base64::Engine as _;
    cases.push(format!(
        "pp=:{}:",
        base64::engine::general_purpose::STANDARD.encode(other)
    ));
    for case in &cases {
        assert_ne!(
            case, &s.signature,
            "every case differs from the valid header"
        );
        let mut h = headers(&s);
        h[2] = ("signature", case.as_str());
        let mut store = NonceStore::new();
        let got = verify_with(&key, &h, PATH, NOW, &mut store);
        assert_eq!(got, Err(VerifyError::BadSignature), "{case:?}");
        assert_eq!(store.len(), 0, "no nonce recorded for {case:?}");
    }
}

#[test]
fn a_signature_header_sent_twice_is_refused() {
    let key = key();
    let s = signed(&key);
    let mut h = headers(&s);
    h.push(("Signature", s.signature.as_str()));
    let mut store = NonceStore::new();
    assert_eq!(
        verify_with(&key, &h, PATH, NOW, &mut store),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn a_content_digest_header_sent_twice_is_refused() {
    let key = key();
    let s = signed(&key);
    let mut h = headers(&s);
    h.push(("CONTENT-DIGEST", s.content_digest.as_str()));
    let mut store = NonceStore::new();
    assert_eq!(
        verify_with(&key, &h, PATH, NOW, &mut store),
        Err(VerifyError::BadContentDigest)
    );
}

#[test]
fn header_names_are_case_insensitive() {
    let key = key();
    let s = signed(&key);
    let h = vec![
        ("Content-Digest", s.content_digest.as_str()),
        ("SIGNATURE-INPUT", s.signature_input.as_str()),
        ("sIgNaTuRe", s.signature.as_str()),
    ];
    let mut store = NonceStore::new();
    assert_eq!(
        verify_with(&key, &h, PATH, NOW, &mut store),
        Ok(key.device_id())
    );
}

#[test]
fn a_nonce_seen_twice_is_refused() {
    let key = key();
    let s = signed(&key);
    let h = headers(&s);
    let mut store = NonceStore::new();
    assert_eq!(
        verify_with(&key, &h, PATH, NOW, &mut store),
        Ok(key.device_id())
    );
    assert_eq!(
        verify_with(&key, &h, PATH, NOW + 1, &mut store),
        Err(VerifyError::ReplayedNonce)
    );
}

#[test]
fn nonce_retention_boundary_at_created_plus_60_and_plus_61() {
    let key = key();
    let s = signed(&key); // created = NOW
    let h = headers(&s);
    let mut store = NonceStore::new();
    assert_eq!(
        verify_with(&key, &h, PATH, NOW, &mut store),
        Ok(key.device_id())
    );
    // Unrelated traffic at created + 60 must not purge the record.
    store.seen(NOW + 60, "ppd_other", "AAAAAAAAAAAAAAAAAAAAAA", NOW + 120);
    assert!(store.contains(&key.device_id(), nonce_of(&s)));
    assert_eq!(
        verify_with(&key, &h, PATH, NOW + 60, &mut store),
        Err(VerifyError::ReplayedNonce)
    );
    // At created + 61 the request is stale, and the record may go.
    assert_eq!(
        verify_with(&key, &h, PATH, NOW + 61, &mut store),
        Err(VerifyError::Stale)
    );
    store.seen(NOW + 61, "ppd_other", "BAAAAAAAAAAAAAAAAAAAAA", NOW + 121);
    assert!(!store.contains(&key.device_id(), nonce_of(&s)));
}

fn nonce_of(s: &SignedHeaders) -> &str {
    s.signature_input
        .split("nonce=\"")
        .nth(1)
        .and_then(|x| x.split('"').next())
        .expect("nonce")
}

#[test]
fn a_nonce_store_purges_only_expired_records() {
    let mut store = NonceStore::new();
    assert!(!store.seen(100, "k", "n1", 160));
    assert!(!store.seen(100, "k", "n2", 200));
    assert!(store.seen(160, "k", "n1", 160));
    assert!(!store.seen(161, "k", "n3", 221));
    assert!(!store.contains("k", "n1"));
    assert!(store.contains("k", "n2"));
    assert_eq!(store.len(), 2);
}

#[test]
fn at_path_other_than_the_seven_targets_is_refused_before_verification() {
    assert_eq!(TARGETS.len(), 7);
    let key = key();
    let s = signed(&key);
    let h = headers(&s);
    for p in [
        "/device/v1//approvals/get",
        "/device/v1/%61pprovals/get",
        "/device/v1/approvals/get/",
        "/device/v1/APPROVALS/GET",
        "/device/v1/approvals/get#x",
        "device/v1/approvals/get",
        "",
        "/",
        "/device/v2/approvals/get",
    ] {
        let mut store = NonceStore::new();
        let got = verify_with(&key, &h, p, NOW, &mut store);
        assert_eq!(got, Err(VerifyError::NotFound), "{p:?}");
        assert_eq!(got.err().map(|e| e.code()), Some("not_found"));
    }
    // Garbage headers on a bad path are still not_found: the path is checked first.
    let mut store = NonceStore::new();
    let req = ReceivedRequest {
        method: "GET",
        authority: AUTH,
        path: "/nope",
        query: Some("x"),
        headers: &[],
        body: b"",
    };
    assert_eq!(
        verify_request(|_| None, NOW, 60, &req, |k, n, u| store.seen(NOW, k, n, u)),
        Err(VerifyError::NotFound)
    );
}

#[test]
fn every_one_of_the_seven_targets_is_signable_and_verifiable() {
    let key = key();
    for path in TARGETS {
        let s =
            sign_request(&key, &FixedClock(NOW), &OsRng, "POST", AUTH, path, BODY).expect("sign");
        let h = headers(&s);
        let mut store = NonceStore::new();
        assert_eq!(
            verify_with(&key, &h, path, NOW, &mut store),
            Ok(key.device_id()),
            "{path}"
        );
    }
}

#[test]
fn a_lookup_returning_a_key_that_does_not_match_the_keyid_is_unknown_key() {
    let v = load("signature.json");
    let keys = vector_keys(&v);
    let key = key();
    let s = signed(&key);
    let h = headers(&s);
    let wrong = keys[1].2;
    let req = ReceivedRequest {
        method: "POST",
        authority: AUTH,
        path: PATH,
        query: None,
        headers: &h,
        body: BODY,
    };
    let mut store = NonceStore::new();
    assert_eq!(
        verify_request(
            |_| Some(wrong),
            NOW,
            60,
            &req,
            |k, n, u| store.seen(NOW, k, n, u)
        ),
        Err(VerifyError::UnknownKey)
    );
    assert_eq!(
        verify_request(
            |_| Some([0u8; 65]),
            NOW,
            60,
            &req,
            |k, n, u| store.seen(NOW, k, n, u)
        ),
        Err(VerifyError::UnknownKey)
    );
}

#[test]
fn a_huge_created_value_does_not_overflow() {
    let key = key();
    let s = signed(&key);
    let input = s
        .signature_input
        .replace("created=1795510800", "created=999999999999999");
    let h = vec![
        ("content-digest", s.content_digest.as_str()),
        ("signature-input", input.as_str()),
        ("signature", s.signature.as_str()),
    ];
    let mut store = NonceStore::new();
    assert_eq!(
        verify_with(&key, &h, PATH, u64::MAX, &mut store),
        Err(VerifyError::Stale)
    );
    assert_eq!(
        verify_with(&key, &h, PATH, 999_999_999_999_999, &mut store),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn verify_error_codes_and_steps_are_fixed() {
    let all = [
        (VerifyError::NotFound, "not_found", 0),
        (VerifyError::MethodNotAllowed, "method_not_allowed", 1),
        (VerifyError::QueryNotAllowed, "query_not_allowed", 2),
        (VerifyError::MissingHeader, "missing_header", 3),
        (VerifyError::BadSignatureInput, "bad_signature_input", 4),
        (VerifyError::Stale, "stale", 5),
        (VerifyError::UnknownKey, "unknown_key", 6),
        (VerifyError::BadContentDigest, "bad_content_digest", 7),
        (VerifyError::BadSignature, "bad_signature", 8),
        (VerifyError::ReplayedNonce, "replayed_nonce", 9),
    ];
    for (e, code, step) in all {
        assert_eq!(e.code(), code);
        assert_eq!(e.step(), step);
        assert_eq!(e.to_string(), code);
    }
}

/// A small deterministic generator for the hostile-input sweep (no test dependency needed).
struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn mutated_headers_never_panic_and_never_verify() {
    let key = key();
    let s = signed(&key);
    let originals = [
        s.content_digest.clone(),
        s.signature_input.clone(),
        s.signature.clone(),
    ];
    let alphabet: Vec<char> = "pp=:\"();,_-+/AQgwZz09 \t\u{0}\u{7f}\u{e9}\u{202e}ppd_"
        .chars()
        .collect();
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    for _ in 0..20_000 {
        let which = (rng.next() % 3) as usize;
        let mut chars: Vec<char> = originals[which].chars().collect();
        for _ in 0..=(rng.next() % 3) {
            let op = rng.next() % 3;
            let pos = (rng.next() as usize) % (chars.len() + 1);
            let c = alphabet[(rng.next() as usize) % alphabet.len()];
            match op {
                0 if pos < chars.len() => chars[pos] = c,
                1 => chars.insert(pos, c),
                _ if pos < chars.len() => {
                    chars.remove(pos);
                }
                _ => chars.push(c),
            }
        }
        let mutated: String = chars.into_iter().collect();
        if mutated == originals[which] {
            continue;
        }
        let mut h = headers(&s);
        h[which].1 = mutated.as_str();
        let mut store = NonceStore::new();
        let got = verify_with(&key, &h, PATH, NOW, &mut store);
        assert!(got.is_err(), "{which} {mutated:?}");
        assert_eq!(store.len(), 0);
    }
}

// ---- Round 1 (C6 review) ----

/// Signs a request by hand over `authority` with `key`, but claiming `keyid` (bypasses the signer's checks).
fn hand_signed(key: &SoftwareKey, keyid: &str, authority: &str) -> SignedHeaders {
    use base64::Engine as _;
    let digest = pp_sign::content_digest(BODY);
    let params = pp_sign::signature_params(NOW, "5JFzlB3uGmXnN4tfaoZR7A", keyid);
    let base = pp_sign::signature_base("POST", authority, PATH, &digest, &params);
    let sig = key.sign(base.as_bytes()).expect("sign");
    SignedHeaders {
        content_digest: digest,
        signature_input: format!("pp={params}"),
        signature: format!(
            "pp=:{}:",
            base64::engine::general_purpose::STANDARD.encode(sig)
        ),
    }
}

#[test]
fn the_verifier_refuses_a_non_canonical_authority_even_when_the_signature_matches_it() {
    let key = key();
    let id = key.device_id();
    let pk = key.public_key();
    for authority in [
        "APPROVE-TEST.INVALID",
        "approve-test.invalid:443",
        "",
        "exa mple",
        "a\n\"@path\": /x",
    ] {
        let s = hand_signed(&key, &id, authority);
        let h = headers(&s);
        let req = ReceivedRequest {
            method: "POST",
            authority,
            path: PATH,
            query: None,
            headers: &h,
            body: BODY,
        };
        let mut store = NonceStore::new();
        let got = verify_request(
            |k: &str| (k == id).then_some(pk),
            NOW,
            60,
            &req,
            |k, n, u| store.seen(NOW, k, n, u),
        );
        assert_eq!(got, Err(VerifyError::BadSignature), "{authority:?}");
        assert_eq!(store.len(), 0);
    }
    // The canonical authority signed the same way verifies (the helper itself is sound).
    let s = hand_signed(&key, &id, AUTH);
    let mut store = NonceStore::new();
    assert_eq!(
        verify_with(&key, &headers(&s), PATH, NOW, &mut store),
        Ok(id)
    );
}

#[test]
fn a_keyid_naming_another_device_with_the_lookup_returning_the_signers_key_is_unknown_key() {
    // Key B signs, claims key A's id; a sloppy lookup hands back B's key for A's id. Without the
    // device_id(lookup(keyid)) == keyid check this would verify as device A.
    let v = load("signature.json");
    let keys = vector_keys(&v);
    let a_id = keys[0].3.clone();
    let b = SoftwareKey::from_pkcs8_der(&keys[1].1).expect("key b");
    let b_pk = b.public_key();
    let s = hand_signed(&b, &a_id, AUTH);
    let h = headers(&s);
    let req = ReceivedRequest {
        method: "POST",
        authority: AUTH,
        path: PATH,
        query: None,
        headers: &h,
        body: BODY,
    };
    let mut store = NonceStore::new();
    assert_eq!(
        verify_request(
            |_| Some(b_pk),
            NOW,
            60,
            &req,
            |k, n, u| store.seen(NOW, k, n, u)
        ),
        Err(VerifyError::UnknownKey)
    );
}

#[test]
fn a_clock_step_backwards_does_not_let_a_purged_nonce_replay() {
    let key = key();
    let s = signed(&key); // created = NOW
    let h = headers(&s);
    let mut store = NonceStore::new();
    assert_eq!(
        verify_with(&key, &h, PATH, NOW, &mut store),
        Ok(key.device_id())
    );
    // Unrelated traffic at NOW + 61 (a forward clock) ...
    store.seen(NOW + 61, "ppd_other", "AAAAAAAAAAAAAAAAAAAAAA", NOW + 121);
    // ... then the clock steps back to NOW + 60: the first request must still be a replay.
    assert_eq!(
        verify_with(&key, &h, PATH, NOW + 60, &mut store),
        Err(VerifyError::ReplayedNonce)
    );
}

#[test]
fn a_full_nonce_store_fails_closed() {
    let mut store = NonceStore::with_limit(2);
    assert!(!store.seen(100, "k", "n1", 160));
    assert!(!store.seen(100, "k", "n2", 160));
    // Full: a new pair is refused (treated as seen) and not recorded.
    assert!(store.seen(100, "k", "n3", 160));
    assert_eq!(store.len(), 2);
    // Once the records expire there is room again.
    assert!(!store.seen(161, "k", "n3", 221));
    assert_eq!(store.len(), 1);
    // The default store has a finite limit.
    assert!(NonceStore::new().limit() > 0);
    assert!(NonceStore::new().limit() <= 1_000_000);
}

#[test]
fn a_full_nonce_store_makes_the_verifier_refuse() {
    let key = key();
    let s = signed(&key);
    let h = headers(&s);
    let mut store = NonceStore::with_limit(1);
    assert!(!store.seen(NOW, "ppd_other", "AAAAAAAAAAAAAAAAAAAAAA", NOW + 60));
    assert_eq!(
        verify_with(&key, &h, PATH, NOW, &mut store),
        Err(VerifyError::ReplayedNonce)
    );
}

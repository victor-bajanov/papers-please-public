// SPDX-License-Identifier: BUSL-1.1
//! Cross-check against `httpsig 0.0.27`, an RFC 9421 implementation independent of this crate's code.
//!
//! What httpsig can and cannot express of our profile (PROTOCOL.md §9):
//! - It parses our `Signature` and `Signature-Input` headers (with `sfv`) into the label, the covered
//!   components, `created`, `nonce`, `keyid`, `alg`, `tag` and the raw signature bytes.
//! - It cannot rebuild our `@signature-params` line: `HttpSignatureParams` keeps the parameters in fields and
//!   re-serialises them in its own fixed order (`created`, `expires`, `nonce`, `alg`, `keyid`, `tag`), while
//!   our profile fixes `keyid` before `alg`, and RFC 9421 §2.3 requires the received serialisation. So its
//!   own `verify_signature_headers` over a request carrying our headers fails, and a signature it builds
//!   end to end carries a `Signature-Input` our strict verifier refuses (`bad_signature_input`). Both are
//!   asserted below so that a future httpsig that preserves order is noticed.
//! - Its key parsing (PKCS#8 DER) and its ECDSA sign/verify over a signature base are usable, so: httpsig
//!   verifies our signatures over the base we build, and we verify httpsig's signatures (after low-S
//!   normalisation, which httpsig does not do) over that base.
//!
//! The WebCrypto vectors (`signature_vectors.rs`) remain the primary independent check.

mod common;

use base64::Engine as _;
use common::{FixedClock, QueueRng, load, str_of, vector_keys};
use httpsig::prelude::message_component::{HttpMessageComponent, HttpMessageComponentId};
use httpsig::prelude::{
    AlgorithmName, HttpSignatureBase, HttpSignatureHeaders, HttpSignatureParams, SecretKey,
    VerifyingKey,
};
use pp_sign::{
    DeviceKey, NonceStore, OsRng, ReceivedRequest, SoftwareKey, VerifyError, sign_request,
    signature_base, verify_request,
};

const ALG: AlgorithmName = AlgorithmName::EcdsaP256Sha256;

struct Case {
    name: String,
    key: SoftwareKey,
    der: Vec<u8>,
    authority: String,
    path: String,
    body: Vec<u8>,
    created: u64,
    nonce: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let v = load("signature.json");
    let keys = vector_keys(&v);
    v["signing"]
        .as_array()
        .expect("signing")
        .iter()
        .map(|c| {
            let input = &c["input"];
            let k = keys.iter().find(|k| k.0 == str_of(c, "key")).expect("key");
            Case {
                name: str_of(c, "name").to_string(),
                key: SoftwareKey::from_pkcs8_der(&k.1).expect("key"),
                der: k.1.clone(),
                authority: str_of(input, "authority").to_string(),
                path: str_of(input, "path").to_string(),
                body: str_of(input, "bodyText").as_bytes().to_vec(),
                created: input["created"].as_u64().expect("created"),
                nonce: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(str_of(input, "nonce"))
                    .expect("nonce"),
            }
        })
        .collect()
}

#[test]
fn httpsig_parses_our_headers_into_the_profile_fields() {
    for c in cases() {
        let s = sign_request(
            &c.key,
            &FixedClock(c.created),
            &QueueRng::new(vec![c.nonce.clone()]),
            "POST",
            &c.authority,
            &c.path,
            &c.body,
        )
        .expect("sign");
        let map = HttpSignatureHeaders::try_parse(&s.signature, &s.signature_input)
            .unwrap_or_else(|e| panic!("{}: {e}", c.name));
        assert_eq!(map.len(), 1);
        let h = map.get("pp").expect("label pp");
        let p = h.signature_params();
        let comps: Vec<String> = p.covered_components.iter().map(|c| c.to_string()).collect();
        assert_eq!(
            comps,
            [
                "\"@method\"",
                "\"@authority\"",
                "\"@path\"",
                "\"content-digest\""
            ]
        );
        assert_eq!(p.created, Some(c.created));
        assert_eq!(p.keyid.as_deref(), Some(c.key.device_id().as_str()));
        assert_eq!(p.alg.as_deref(), Some("ecdsa-p256-sha256"));
        assert_eq!(p.tag.as_deref(), Some("papers-please-device-v1"));
        assert_eq!(p.expires, None);
        // The raw signature bytes httpsig extracts are the ones we produced.
        let ours = base64::engine::general_purpose::STANDARD
            .decode(&s.signature[4..s.signature.len() - 1])
            .expect("b64");
        assert_eq!(ours.len(), 64);
        assert_eq!(
            h.signature().to_string(),
            base64::engine::general_purpose::STANDARD.encode(&ours)
        );
        assert_eq!(h.signature_header_value(), s.signature);
    }
}

fn our_base(c: &Case, signature_input: &str, content_digest: &str) -> String {
    signature_base(
        "POST",
        &c.authority,
        &c.path,
        content_digest,
        signature_input.strip_prefix("pp=").expect("label"),
    )
}

#[test]
fn httpsig_verifies_our_signature_over_our_signature_base() {
    for c in cases() {
        let s = sign_request(
            &c.key,
            &FixedClock(c.created),
            &OsRng,
            "POST",
            &c.authority,
            &c.path,
            &c.body,
        )
        .expect("sign");
        let base = our_base(&c, &s.signature_input, &s.content_digest);
        let pk = httpsig::prelude::PublicKey::from_bytes(&ALG, &c.key.public_key())
            .expect("httpsig public key");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&s.signature[4..s.signature.len() - 1])
            .expect("b64");
        assert!(pk.verify(base.as_bytes(), &raw).is_ok(), "{}", c.name);
        // and a single changed byte fails there too
        let mut tampered = base.clone().into_bytes();
        tampered[0] ^= 1;
        assert!(pk.verify(&tampered, &raw).is_err(), "{}", c.name);
    }
}

#[test]
fn we_verify_httpsigs_signature_over_our_signature_base_after_low_s_normalisation() {
    for c in cases() {
        let sk = SecretKey::from_der(&ALG, &c.der).expect("httpsig parses our PKCS#8");
        let their_pk =
            httpsig::prelude::PublicKey::from_bytes(&ALG, &c.key.public_key()).expect("pk");
        assert_eq!(
            sk.public_key().key_id(),
            their_pk.key_id(),
            "same key on both sides"
        );
        // Our Signature-Input for this request, then httpsig's signature over our base.
        let s = sign_request(
            &c.key,
            &FixedClock(c.created),
            &OsRng,
            "POST",
            &c.authority,
            &c.path,
            &c.body,
        )
        .expect("sign");
        let base = our_base(&c, &s.signature_input, &s.content_digest);
        let theirs =
            httpsig::prelude::SigningKey::sign(&sk, base.as_bytes()).expect("httpsig sign");
        let sig = p256::ecdsa::Signature::from_slice(&theirs).expect("r||s");
        let low = sig.normalize_s();
        if low != sig {
            // httpsig emitted high S: our verifier refuses it as is.
            assert_eq!(
                verify_one(&c, &s.content_digest, &s.signature_input, &theirs),
                Err(VerifyError::BadSignature),
                "{}",
                c.name
            );
        }
        assert_eq!(
            verify_one(&c, &s.content_digest, &s.signature_input, &low.to_bytes()),
            Ok(c.key.device_id()),
            "{}",
            c.name
        );
        // RFC 6979 on both sides: after normalisation, httpsig's bytes equal ours.
        assert_eq!(
            low.to_bytes().to_vec(),
            c.key.sign(base.as_bytes()).expect("sign").to_vec()
        );
    }
}

fn verify_one(
    c: &Case,
    content_digest: &str,
    signature_input: &str,
    sig: &[u8],
) -> Result<String, VerifyError> {
    let sig = format!(
        "pp=:{}:",
        base64::engine::general_purpose::STANDARD.encode(sig)
    );
    verify_with_headers(c, content_digest, signature_input, &sig)
}

#[test]
fn httpsig_cannot_rebuild_our_signature_params_because_it_reorders_keyid_and_alg() {
    for c in cases() {
        let s = sign_request(
            &c.key,
            &FixedClock(c.created),
            &OsRng,
            "POST",
            &c.authority,
            &c.path,
            &c.body,
        )
        .expect("sign");
        let ours = our_base(&c, &s.signature_input, &s.content_digest);
        let params =
            HttpSignatureParams::try_from(s.signature_input.strip_prefix("pp=").expect("label"))
                .expect("httpsig parses our params");
        let lines: Vec<HttpMessageComponent> = ours
            .lines()
            .take(4)
            .map(|l| HttpMessageComponent::try_from(l).expect("component line"))
            .collect();
        let ids: Vec<HttpMessageComponentId> = lines.iter().map(|l| l.id.clone()).collect();
        assert_eq!(ids, params.covered_components);
        let theirs = HttpSignatureBase::try_new(&lines, &params)
            .expect("httpsig base")
            .to_string();
        // Identical component lines; only the parameter order of @signature-params differs.
        let (ours_head, ours_params) = ours.rsplit_once('\n').expect("5 lines");
        let (theirs_head, theirs_params) = theirs.rsplit_once('\n').expect("5 lines");
        assert_eq!(ours_head, theirs_head, "{}", c.name);
        assert_ne!(ours_params, theirs_params, "{}", c.name);
        let reordered = ours_params.replace(
            &format!(";keyid=\"{}\";alg=\"ecdsa-p256-sha256\"", c.key.device_id()),
            &format!(";alg=\"ecdsa-p256-sha256\";keyid=\"{}\"", c.key.device_id()),
        );
        assert_eq!(reordered, theirs_params, "{}", c.name);

        // So a signature httpsig builds end to end uses a Signature-Input our strict verifier refuses.
        let sk = SecretKey::from_der(&ALG, &c.der).expect("sk");
        let built = HttpSignatureBase::try_new(&lines, &params)
            .expect("base")
            .build_signature_headers(&sk, Some("pp"))
            .expect("httpsig headers");
        assert_eq!(
            verify_with_headers(
                &c,
                &s.content_digest,
                &built.signature_input_header_value(),
                &built.signature_header_value()
            ),
            Err(VerifyError::BadSignatureInput)
        );
    }
}

fn verify_with_headers(
    c: &Case,
    content_digest: &str,
    signature_input: &str,
    signature: &str,
) -> Result<String, VerifyError> {
    let headers = [
        ("content-digest", content_digest),
        ("signature-input", signature_input),
        ("signature", signature),
    ];
    let pk = c.key.public_key();
    let id = c.key.device_id();
    let req = ReceivedRequest {
        method: "POST",
        authority: &c.authority,
        path: &c.path,
        query: None,
        headers: &headers,
        body: &c.body,
    };
    let mut store = NonceStore::new();
    verify_request(
        move |k: &str| (k == id).then_some(pk),
        c.created,
        60,
        &req,
        |k, n, u| store.seen(c.created, k, n, u),
    )
    .map(|v| v.as_str().to_string())
}

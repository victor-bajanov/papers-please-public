// SPDX-License-Identifier: BUSL-1.1
//! `testdata/wire/*.json`, consumed in full: every request body round-trips byte for byte, every
//! example response parses as the vector says (hostile ones are refused), every HTTP error maps
//! to its error, and (feature `fake`) the client reproduces every signed request exactly and the
//! fake answers every positive and negative request as the vector says.

mod common;

use common::{NOW, load, str_of};
use pp_api::wire::{
    self, CancelApprovalRequest, EmptyRequest, Endpoint, GetApprovalRequest, format_rfc3339,
};
use pp_api::{
    ApiError, CreateApprovalRequest, CreateOutcome, EnrolOutcome, EnrolRequest, EnrolStatus,
    Platform, ReleaseOutcome, ReleaseRequest, Unexpected,
};
use pp_core::wire::WireBinding;
use serde_json::{Value, json};

const FILES: [(&str, Endpoint); 8] = [
    ("hello", Endpoint::Hello),
    ("enrol", Endpoint::Enrol),
    ("enrol-status", Endpoint::EnrolStatus),
    ("approvals", Endpoint::Approvals),
    ("approvals-v3", Endpoint::Approvals),
    ("approvals-get", Endpoint::ApprovalsGet),
    ("approvals-cancel", Endpoint::ApprovalsCancel),
    ("release", Endpoint::Release),
];

fn file(name: &str) -> Value {
    load(&format!("wire/{name}.json"))
}

/// Deserialises `text` as the endpoint's request type and serialises it again.
fn reserialise(endpoint: Endpoint, text: &str) -> String {
    fn rt<T: serde::de::DeserializeOwned + serde::Serialize>(text: &str) -> String {
        let v: T = serde_json::from_str(text).expect("request parses");
        serde_json::to_string(&v).expect("request serialises")
    }
    match endpoint {
        Endpoint::Hello | Endpoint::EnrolStatus => rt::<EmptyRequest>(text),
        Endpoint::Enrol => rt::<EnrolRequest>(text),
        Endpoint::Approvals => rt::<CreateApprovalRequest>(text),
        Endpoint::ApprovalsGet => rt::<GetApprovalRequest>(text),
        Endpoint::ApprovalsCancel => rt::<CancelApprovalRequest>(text),
        Endpoint::Release => rt::<ReleaseRequest>(text),
        Endpoint::SignApproval | Endpoint::Sign => {
            unreachable!("the sign targets are not in FILES")
        }
    }
}

#[test]
fn every_wire_request_body_round_trips_byte_for_byte() {
    let mut cases = 0;
    for (name, endpoint) in FILES {
        let v = file(name);
        assert_eq!(
            str_of(&v, "endpoint"),
            &endpoint.path()["/device/v1/".len()..]
        );
        let mut requests = vec![v["request"].clone()];
        for n in v["negativeRequests"].as_array().into_iter().flatten() {
            requests.push(n["request"].clone());
        }
        for r in requests {
            let text = str_of(&r, "bodyText");
            assert_eq!(reserialise(endpoint, text), text, "{name}");
            assert_eq!(
                reserialise(endpoint, &serde_json::to_string(&r["body"]).expect("json")),
                text,
                "{name} body member"
            );
            let url = str_of(&r, "url");
            assert_eq!(
                url,
                format!("https://approve-test.invalid{}", endpoint.path())
            );
            cases += 1;
        }
    }
    assert_eq!(cases, 7 + 1 + 2 + 3 + 5 + 6, "every request of every file");
}

#[test]
fn the_request_constructors_build_the_vector_bodies() {
    // enrol, from the key, name, assurance and platform.
    let v = file("enrol");
    let key = common::test_key("test-key-3");
    let req = EnrolRequest::new(
        &pp_sign::DeviceKey::public_key(key.as_ref()),
        "build-box",
        pp_sign::Assurance::Software,
        Platform::Linux,
    )
    .expect("valid name");
    assert_eq!(
        serde_json::to_string(&req).expect("json"),
        str_of(&v["request"], "bodyText")
    );
    assert!(
        EnrolRequest::new(
            &pp_sign::DeviceKey::public_key(key.as_ref()),
            "MacBook with NPM_TOKEN",
            pp_sign::Assurance::Software,
            Platform::Linux,
        )
        .is_none(),
        "a device name containing `with` is refused before sending"
    );

    // approvals, from the validated binding (requestDigest recomputed by pp-core).
    let v = file("approvals");
    let req = CreateApprovalRequest::new(&common::vector_binding()).expect("request");
    assert_eq!(
        serde_json::to_string(&req).expect("json"),
        str_of(&v["request"], "bodyText")
    );

    // release, from the id, digest and recipient key.
    let v = file("release");
    let body = &v["request"]["body"];
    let id = pp_api::ApprovalId::parse(str_of(body, "approvalId")).expect("id");
    let rk: [u8; 65] = pp_core::wire::decode_b64url(str_of(body, "recipientKey"))
        .expect("b64url")
        .try_into()
        .expect("65 bytes");
    let req = ReleaseRequest::new(&id, str_of(body, "requestDigest"), &rk);
    assert_eq!(
        serde_json::to_string(&req).expect("json"),
        str_of(&v["request"], "bodyText")
    );
}

/// What the client keeps of a response, as JSON comparable with the vector body.
fn summary(endpoint: Endpoint, status: u16, body: &Value) -> Result<Value, ApiError> {
    let bytes = serde_json::to_vec(body).expect("json");
    Ok(match endpoint {
        Endpoint::Hello => {
            let h = wire::parse_hello(status, &bytes)?;
            json!({ "contract": h.contract, "minContract": h.min_contract })
        }
        Endpoint::Enrol => match wire::parse_enrol(status, &bytes)? {
            EnrolOutcome::Pending {
                user_code,
                expires_at,
                poll_after_seconds,
            } => json!({
                "status": "pending",
                "userCode": user_code.as_str(),
                "expiresAt": format_rfc3339(expires_at),
                "pollAfterSeconds": poll_after_seconds,
            }),
            EnrolOutcome::RateLimited { retry_after } => {
                json!({ "status": "rate_limited", "retryAfterSeconds": retry_after })
            }
            EnrolOutcome::Refused(r) => json!({
                "status": "refused",
                "code": match r {
                    pp_api::EnrolRefusal::InvalidRequest => "invalid_request",
                    pp_api::EnrolRefusal::Policy => "policy",
                },
            }),
        },
        Endpoint::EnrolStatus => match wire::parse_enrol_status(status, &bytes)? {
            EnrolStatus::Pending => json!({ "status": "pending" }),
            EnrolStatus::Enrolled(key) => json!({
                "status": "enrolled",
                "serverKey": key.base64url(),
                "serverKeyId": key.id(),
            }),
            EnrolStatus::Expired => json!({ "status": "expired" }),
        },
        Endpoint::Approvals => match wire::parse_create(status, &bytes)? {
            CreateOutcome::Pending {
                approval_id,
                expires_at,
            } => json!({
                "status": "pending",
                "approvalId": approval_id.as_str(),
                "expiresAt": format_rfc3339(expires_at),
            }),
            CreateOutcome::NotEnrolled => json!({ "status": "not_enrolled" }),
            CreateOutcome::CoolingDown { retry_after } => {
                json!({ "status": "cooling_down", "retryAfterSeconds": retry_after })
            }
            CreateOutcome::RateLimited { retry_after } => {
                json!({ "status": "rate_limited", "retryAfterSeconds": retry_after })
            }
            CreateOutcome::SessionLocked { retry_after } => {
                json!({ "status": "session_locked", "retryAfterSeconds": retry_after })
            }
            CreateOutcome::Refused(c) => json!({ "status": "refused", "code": c.code() }),
        },
        Endpoint::ApprovalsGet => {
            let s = wire::parse_get(status, &bytes)?;
            let mut v = json!({ "status": s.state.as_str() });
            if let Some(t) = s.expires_at {
                v["expiresAt"] = json!(format_rfc3339(t));
            }
            if let Some(r) = s.retry_after {
                v["retryAfterSeconds"] = json!(r);
            }
            v
        }
        Endpoint::ApprovalsCancel => {
            json!({ "status": wire::parse_cancel(status, &bytes)?.as_str() })
        }
        Endpoint::Release => match wire::parse_release(status, &bytes)? {
            ReleaseOutcome::Released {
                values,
                server_signature,
            } => {
                let mut v = json!({
                    "ok": true,
                    "values": values
                        .iter()
                        .map(|v| json!({ "name": v.name, "enc": v.enc, "ct": v.ct }))
                        .collect::<Vec<_>>(),
                });
                if let Some(sig) = server_signature {
                    v["serverSignature"] = json!(sig);
                }
                v
            }
            ReleaseOutcome::Refused { code, retry_after } => {
                let mut v = json!({ "ok": false, "code": code.code() });
                if let Some(r) = retry_after {
                    v["retryAfterSeconds"] = json!(r);
                }
                v
            }
        },
        Endpoint::SignApproval | Endpoint::Sign => {
            unreachable!("the sign targets are not in FILES")
        }
    })
}

/// The vector body minus what the client drops, with `retryAfterSeconds` capped: at a day for
/// an `approvals` create refusal (#56), at 60 everywhere else.
fn expected(endpoint: Endpoint, body: &Value) -> Value {
    let cap = match (endpoint, body["status"].as_str()) {
        (Endpoint::Approvals, Some("cooling_down" | "rate_limited" | "session_locked")) => 86_400,
        _ => 60,
    };
    let mut v = body.clone();
    if let Some(o) = v.as_object_mut() {
        for dropped in [
            "action",
            "url",
            "tier",
            "notified",
            "enrolUrl",
            "leaseSeconds",
            "features",
        ] {
            o.remove(dropped);
        }
        if let Some(r) = o.get("retryAfterSeconds").and_then(Value::as_u64) {
            o.insert("retryAfterSeconds".into(), json!(r.min(cap)));
        }
    }
    v
}

#[test]
fn every_wire_response_parses_as_the_vector_says() {
    let mut cases = 0;
    let mut hostile = 0;
    let mut gated = 0;
    for (name, endpoint) in FILES {
        let v = file(name);
        for r in v["responses"].as_array().expect("responses") {
            let case = format!("{name}: {}", str_of(r, "name"));
            let status = u16::try_from(r["httpStatus"].as_u64().expect("status")).expect("u16");
            let got = summary(endpoint, status, &r["body"]);
            let rule = r["client"]["rule"].as_str().unwrap_or("");
            match r["client"]["exit"].as_u64() {
                // Parsed as received; pp-hpke's open_release refuses it at §11.4 check 4
                // (release-signature.json and the pp-hpke vector tests).
                Some(71) if rule.contains("bad_server_signature") => {
                    hostile += 1;
                    assert_eq!(got, Ok(expected(endpoint, &r["body"])), "{case}");
                    assert!(r["body"].get("serverSignature").is_none(), "{case}");
                }
                Some(71) => {
                    hostile += 1;
                    assert!(
                        matches!(got, Err(ApiError::Unexpected(_))),
                        "{case}: refused as an unexpected response, got {got:?}"
                    );
                    let msg = got.err().map(|e| e.to_string()).unwrap_or_default();
                    assert!(!msg.contains('\u{1b}'), "{case}: no server text in {msg:?}");
                }
                // A server before revision 3: hello parses (the enrol range is unchanged) and
                // `pp run` refuses its contract (plan SR-D4).
                Some(69) => {
                    let h = got.expect("hello parses");
                    assert_eq!(endpoint, Endpoint::Hello, "{case}");
                    assert!(
                        h["contract"].as_u64().expect("contract") < wire::INTENT_CONTRACT,
                        "{case}"
                    );
                    gated += 1;
                }
                Some(other) => panic!("{case}: unhandled client exit {other}"),
                None if status == 401 => {
                    assert_eq!(got, Err(ApiError::UnknownDevice), "{case}");
                }
                None => {
                    assert_eq!(got, Ok(expected(endpoint, &r["body"])), "{case}");
                }
            }
            cases += 1;
        }
    }
    assert_eq!(
        cases,
        2 + 9 + 9 + 12 + 1 + 11 + 3 + 8,
        "every response of every file"
    );
    assert_eq!(hostile, 4 + 5 + 3 + 3 + 1, "every hostile response");
    assert_eq!(gated, 1, "the contract-2 hello");
}

#[test]
fn every_http_error_of_errors_json_maps_to_its_error() {
    let v = load("wire/errors.json");
    let responses = v["responses"].as_array().expect("responses");
    let want = [
        ApiError::Rejected { status: 400 },
        ApiError::Rejected { status: 400 },
        ApiError::UnknownDevice,
        ApiError::Stale,
        ApiError::InvalidSignature,
        ApiError::Revoked,
        ApiError::Rejected { status: 404 },
        ApiError::Rejected { status: 405 },
        ApiError::Rejected { status: 413 },
        ApiError::RateLimited {
            retry_after: Some(30),
        },
        ApiError::Unavailable {
            retry_after: Some(10),
        },
    ];
    assert_eq!(responses.len(), want.len(), "every error response");
    for (r, want) in responses.iter().zip(want) {
        let status = u16::try_from(r["httpStatus"].as_u64().expect("status")).expect("u16");
        let body = serde_json::to_vec(&r["body"]).expect("json");
        // The same mapping on every path.
        assert_eq!(
            wire::http_error(status, &body),
            want,
            "{}",
            str_of(r, "name")
        );
        assert_eq!(wire::parse_release(status, &body), Err(want.clone()));
        assert_eq!(wire::parse_hello(status, &body), Err(want));
    }
    // A 5xx with no body is still unavailable; an unknown 401 reason or 418 is unexpected.
    assert_eq!(
        wire::http_error(502, b"<html>bad gateway</html>"),
        ApiError::Unavailable { retry_after: None }
    );
    assert_eq!(
        wire::http_error(503, br#"{"error":"unavailable","retryAfterSeconds":3600}"#),
        ApiError::Unavailable {
            retry_after: Some(60)
        }
    );
    assert_eq!(
        wire::http_error(401, br#"{"error":"unauthorized","reason":"\u001b[2J"}"#),
        ApiError::Unexpected(Unexpected::UnknownReason)
    );
    assert_eq!(
        wire::http_error(418, b"{}"),
        ApiError::Unexpected(Unexpected::HttpStatus)
    );
    assert_eq!(
        wire::http_error(302, b"{}"),
        ApiError::Unexpected(Unexpected::Redirect)
    );
}

#[test]
fn the_vector_binding_is_the_request_digest_scenario() {
    let v = file("approvals");
    let wb: WireBinding =
        serde_json::from_value(v["request"]["body"]["binding"].clone()).expect("binding");
    let core = wb.into_core().expect("valid");
    assert_eq!(
        pp_core::digest::request_digest_hex(&core).expect("digest"),
        str_of(&v["request"]["body"], "requestDigest")
    );
    assert_eq!(NOW, v["now"].as_u64().expect("now"));
}

#[cfg(feature = "fake")]
mod with_fake {
    use super::*;
    use common::{QueueRng, TestClock, nonce_bytes, nonce_of, test_key};
    use pp_api::fake::{FakeDeviceApi, FakeRequest};
    use pp_api::{ApprovalId, ApprovalState, DeviceApi};
    use pp_sign::DeviceKey;

    /// A fake at the vector authority and time, with test-key-1 and test-key-2 enrolled and
    /// test-key-3 pending.
    fn vector_fake() -> FakeDeviceApi {
        let fake = FakeDeviceApi::with_clock("approve-test.invalid", TestClock::at(NOW));
        fake.enrol_device(&test_key("test-key-1").public_key());
        fake.enrol_device(&test_key("test-key-2").public_key());
        fake.add_pending_enrolment(&test_key("test-key-3").public_key());
        fake
    }

    fn headers_of(r: &Value) -> Vec<(String, String)> {
        r["headers"]
            .as_object()
            .expect("headers")
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().expect("header").to_owned()))
            .collect()
    }

    fn raw(r: &Value) -> FakeRequest {
        let url = str_of(r, "url");
        let target = url
            .strip_prefix("https://approve-test.invalid")
            .expect("vector host");
        FakeRequest::post(
            target,
            headers_of(r),
            str_of(r, "bodyText").as_bytes().to_vec(),
        )
    }

    const ID: &str = "s4sjL-9Cycp7mqG-tLJbtQ";

    #[test]
    fn the_client_reproduces_every_vector_request_byte_for_byte() {
        for (name, endpoint) in FILES {
            let v = file(name);
            let r = &v["request"];
            let fake = vector_fake();
            fake.seed_approval(
                ID,
                &common::vector_binding(),
                ApprovalState::Approved,
                false,
            );
            let signer = v["signedBy"].as_str().unwrap_or("test-key-1");
            let key = test_key(signer);
            let rng = QueueRng::new(match r["headers"]["signature-input"].as_str() {
                Some(si) => vec![nonce_bytes(&nonce_of(si))],
                None => vec![],
            });
            let api = fake.client(key, TestClock::at(NOW), rng);
            let body = &r["body"];
            let id = || ApprovalId::parse(ID).expect("id");
            match endpoint {
                Endpoint::Hello => drop(api.hello().expect("hello")),
                Endpoint::Enrol => {
                    let req: EnrolRequest = serde_json::from_value(body.clone()).expect("req");
                    drop(api.enrol(&req).expect("enrol"));
                }
                Endpoint::EnrolStatus => drop(api.enrol_status().expect("status")),
                Endpoint::Approvals => {
                    let req: CreateApprovalRequest =
                        serde_json::from_value(body.clone()).expect("req");
                    drop(api.create_approval(&req).expect("create"));
                }
                Endpoint::ApprovalsGet => drop(api.get_approval(&id(), 25_000).expect("get")),
                Endpoint::ApprovalsCancel => drop(api.cancel_approval(&id()).expect("cancel")),
                Endpoint::Release => {
                    let req: ReleaseRequest = serde_json::from_value(body.clone()).expect("req");
                    drop(api.release(&req).expect("release"));
                }
                Endpoint::SignApproval | Endpoint::Sign => {
                    unreachable!("the sign targets are not in FILES")
                }
            }
            let calls = fake.calls();
            assert_eq!(calls.len(), 1, "{name}");
            let call = &calls[0];
            assert_eq!(call.target, endpoint.path(), "{name}");
            assert_eq!(
                call.body,
                str_of(r, "bodyText").as_bytes(),
                "{name}: exact body"
            );
            assert_eq!(call.status, 200, "{name}");
            for (h, value) in headers_of(r) {
                assert_eq!(call.header(&h), Some(value.as_str()), "{name}: header {h}");
            }
            if endpoint.is_signed() {
                assert_eq!(
                    call.verified,
                    Some(Ok(
                        pp_sign::device_id(&test_key(signer).public_key()).expect("id")
                    )),
                    "{name}"
                );
            } else {
                assert_eq!(call.header("signature"), None, "hello is unsigned");
            }
        }
    }

    fn seed_from_state(fake: &FakeDeviceApi, state: Option<&str>) {
        let Some(state) = state else { return };
        let approval = if state.contains("pending") {
            ApprovalState::Pending
        } else {
            ApprovalState::Approved
        };
        let redeemed = state.contains("grant redeemed");
        fake.seed_approval(ID, &common::vector_binding(), approval, redeemed);
    }

    #[test]
    fn the_fake_answers_every_vector_request_as_the_vector_says() {
        let mut cases = 0;
        for (name, endpoint) in FILES {
            let v = file(name);
            // The positive request is accepted and verified.
            let fake = vector_fake();
            fake.seed_approval(ID, &common::vector_binding(), ApprovalState::Pending, false);
            let resp = fake.handle(&raw(&v["request"]));
            assert_eq!(resp.status, 200, "{name}: {:?}", resp.json());
            if endpoint.is_signed() {
                assert!(matches!(fake.calls()[0].verified, Some(Ok(_))), "{name}");
            }
            cases += 1;
            for n in v["negativeRequests"].as_array().into_iter().flatten() {
                let case = format!("{name}: {}", str_of(n, "name"));
                let fake = vector_fake();
                seed_from_state(&fake, n["state"].as_str());
                let resp = fake.handle(&raw(&n["request"]));
                assert_eq!(
                    u64::from(resp.status),
                    n["server"]["httpStatus"].as_u64().expect("status"),
                    "{case}"
                );
                assert_eq!(resp.json(), n["server"]["body"], "{case}");
                cases += 1;
            }
        }
        assert_eq!(cases, 7 + 1 + 2 + 3 + 5 + 6);
    }

    /// Revision 3 (plan R1): the fake accepts the revision 3 body, records its review member and
    /// intent; at contract 2 (`set_contract(2)`, a server before the intent) it refuses the same
    /// body as unknown members, so the CLI's hello gate is testable against it.
    #[test]
    fn the_fake_records_a_revision_3_review_and_refuses_it_below_contract_3() {
        let v = file("approvals-v3");
        let r = &v["request"];
        let fake = vector_fake();
        let resp = fake.handle(&raw(r));
        assert_eq!(resp.status, 200);
        let body = resp.json();
        assert_eq!(body["status"], "pending", "{body}");
        let id = str_of(&body, "approvalId").to_owned();
        let sent: pp_api::wire::WireReview =
            serde_json::from_value(r["body"]["review"].clone()).expect("review");
        assert_eq!(fake.approval_review(&id), Some(sent));
        assert_eq!(
            fake.approval_intent(&id).as_deref(),
            Some("Deploys the site build to staging")
        );

        let old = vector_fake();
        old.set_contract(2);
        let resp = old.handle(&raw(r));
        assert_eq!(resp.status, 400);
        assert_eq!(resp.json(), json!({ "error": "invalid_request" }));
        // A revision 1/2 body is served as before.
        let resp = old.handle(&raw(&file("approvals")["request"]));
        assert_eq!(resp.status, 200);
        assert_eq!(resp.json()["status"], "pending");
    }

    #[test]
    fn the_fake_refuses_every_bad_target_and_a_duplicate_member() {
        let v = load("wire/errors.json");
        let targets = v["targets"].as_array().expect("targets");
        for t in targets {
            let target = str_of(t, "target");
            let resp = vector_fake().handle(&FakeRequest::post(target, vec![], b"{}".to_vec()));
            if t["accepted"].as_bool() == Some(true) {
                assert_ne!(resp.status, 404, "{target}");
            } else {
                assert_eq!(
                    u64::from(resp.status),
                    t["server"]["httpStatus"].as_u64().expect("s")
                );
                assert_eq!(resp.json(), t["server"]["body"], "{target}");
            }
        }
        assert_eq!(targets.len(), 13);
        let bodies = v["bodies"].as_array().expect("bodies");
        for b in bodies {
            let fake = vector_fake();
            fake.seed_approval(ID, &common::vector_binding(), ApprovalState::Pending, false);
            let text = str_of(b, "bodyText");
            let key = test_key("test-key-1");
            let signed = pp_sign::sign_request(
                key.as_ref(),
                TestClock::at(NOW).as_ref(),
                &pp_sign::OsRng,
                "POST",
                "approve-test.invalid",
                str_of(b, "path"),
                text.as_bytes(),
            )
            .expect("sign");
            let headers = vec![
                ("content-digest".to_owned(), signed.content_digest),
                ("signature-input".to_owned(), signed.signature_input),
                ("signature".to_owned(), signed.signature),
            ];
            let resp = fake.handle(&FakeRequest::post(
                str_of(b, "path"),
                headers,
                text.as_bytes().to_vec(),
            ));
            assert_eq!(
                u64::from(resp.status),
                b["server"]["httpStatus"].as_u64().expect("s")
            );
            assert_eq!(resp.json(), b["server"]["body"]);
            assert!(
                matches!(fake.calls()[0].verified, Some(Ok(_))),
                "signature was fine"
            );
        }
        assert_eq!(bodies.len(), 1);
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Card G1: the key the enrolled answer carries is the test server key of
/// `release-signature.json`, and `ServerKey` as a `ReleaseVerifier` gives every byte-level verdict
/// of that file (pp-sign's verifier underneath, with the pinned key).
#[test]
fn the_enrolled_server_key_is_the_vector_key_and_verifies_releases_as_the_vectors_say() {
    use pp_hpke::ReleaseVerifier as _;
    let enrolled = file("enrol-status")["responses"]
        .as_array()
        .expect("responses")
        .iter()
        .find(|r| str_of(r, "name").starts_with("enrolled (carries"))
        .expect("enrolled case")
        .clone();
    let body = serde_json::to_vec(&enrolled["body"]).expect("json");
    let Ok(EnrolStatus::Enrolled(key)) = wire::parse_enrol_status(200, &body) else {
        panic!("enrolled parses");
    };
    let sig = load("release-signature.json");
    let server = &sig["serverKey"];
    assert_eq!(key.id(), str_of(server, "serverKeyId"));
    assert_eq!(key.base64url(), str_of(server, "publicKeyBase64url"));
    assert_eq!(
        key.public_key().to_vec(),
        unhex(str_of(server, "publicKey"))
    );
    assert_eq!(key.fingerprint(), str_of(server, "fingerprint"));
    let mut checked = 0;
    for c in sig["signatures"].as_array().expect("signatures") {
        if str_of(c, "publicKey") != str_of(server, "publicKey") {
            continue;
        }
        let Ok(raw) = <[u8; 64]>::try_from(unhex(str_of(c, "signatureHex"))) else {
            continue;
        };
        let got = key.verify_release(&unhex(str_of(c, "messageHex")), &raw);
        assert_eq!(got, c["valid"] == true, "{}", str_of(c, "name"));
        checked += 1;
    }
    assert!(checked >= 10, "{checked}");
    // The wire release's ok response carries the vector signature.
    let ok = &file("release")["responses"][0];
    assert_eq!(
        str_of(&ok["body"], "serverSignature"),
        str_of(&sig["release"], "serverSignature")
    );
}

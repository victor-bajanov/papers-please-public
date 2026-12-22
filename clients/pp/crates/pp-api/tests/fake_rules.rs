// SPDX-License-Identifier: BUSL-1.1
//! The fake's server rules (signature, replay, digest, ownership, grants) and its scripts, driven
//! through the real client over the in-memory transport.

#![cfg(feature = "fake")]

mod common;

use std::sync::Arc;

use common::{NOW, QueueRng, TestClock, binding_for};
use pp_api::fake::{
    ApprovalScript, CreateScript, EnrolCreate, EnrolDecision, EnrolScript, FakeDeviceApi,
    FakeRequest, Tamper,
};
use pp_api::wire::Endpoint;
use pp_api::{
    ApiError, ApprovalId, ApprovalState, CreateApprovalRequest, CreateOutcome, CreateRefusal,
    DeviceApi, EnrolOutcome, EnrolRefusal, EnrolRequest, EnrolStatus, HttpDeviceApi, Platform,
    ReleaseOutcome, ReleaseRefusal, ReleaseRequest, Unexpected,
};
use pp_core::binding::CoreBinding;
use pp_hpke::{MappingEntry, RecipientKey, ReleaseBinding, ReleaseError};
use pp_sign::{Assurance, DeviceKey, OsRng, SoftwareKey, VerifyError};

const TOKEN: &[u8] = b"cf-token-0123456789abcdef";
const ACCOUNT: &[u8] = b"account-00042";

struct Setup {
    fake: FakeDeviceApi,
    clock: Arc<TestClock>,
    key: Arc<SoftwareKey>,
    device_id: String,
    api: HttpDeviceApi,
    recipient: RecipientKey,
    binding: CoreBinding,
}

fn new_key() -> Arc<SoftwareKey> {
    Arc::new(SoftwareKey::generate(&OsRng).expect("key"))
}

fn setup() -> Setup {
    let clock = TestClock::at(NOW);
    let fake = FakeDeviceApi::with_clock("approve-test.invalid", clock.clone());
    fake.vault_entry("cf-prod", "credential", TOKEN);
    fake.vault_entry("cf-prod", "account id", ACCOUNT);
    let key = new_key();
    let device_id = fake.enrol_device(&key.public_key());
    let api = fake.client(key.clone(), clock.clone(), Arc::new(OsRng));
    let recipient = RecipientKey::generate().expect("recipient key");
    let binding = binding_for(&device_id, &recipient.public_key());
    Setup {
        fake,
        clock,
        key,
        device_id,
        api,
        recipient,
        binding,
    }
}

impl Setup {
    fn create(&self) -> ApprovalId {
        let req = CreateApprovalRequest::new(&self.binding).expect("request");
        match self.api.create_approval(&req).expect("create") {
            CreateOutcome::Pending { approval_id, .. } => approval_id,
            other => panic!("expected pending, got {other:?}"),
        }
    }

    fn digest(&self) -> String {
        pp_core::digest::request_digest_hex(&self.binding).expect("digest")
    }

    fn release_req(&self, id: &ApprovalId) -> ReleaseRequest {
        ReleaseRequest::new(id, &self.digest(), &self.recipient.public_key())
    }

    fn other_client(&self) -> HttpDeviceApi {
        let other = new_key();
        self.fake.enrol_device(&other.public_key());
        self.fake.client(other, self.clock.clone(), Arc::new(OsRng))
    }

    fn open(
        &self,
        id: &ApprovalId,
        (values, signature): &(Vec<pp_hpke::ReleasedValue>, Option<String>),
    ) -> Result<Vec<(String, pp_hpke::SecretValue)>, ReleaseError> {
        let digest = self.digest();
        let mapping: Vec<MappingEntry<'_>> = self
            .binding
            .env()
            .iter()
            .map(|m| MappingEntry {
                name: &m.name,
                reference: &m.reference,
                version: m.version.as_deref(),
                field: &m.field,
            })
            .collect();
        self.recipient.open_release(
            &ReleaseBinding {
                device_id: &self.device_id,
                approval_id: id.as_str(),
                request_digest: &digest,
            },
            &mapping,
            values,
            signature.as_deref(),
            // The key pp pinned at enrolment.
            &self.fake.server_key(),
        )
    }
}

fn released(o: ReleaseOutcome) -> (Vec<pp_hpke::ReleasedValue>, Option<String>) {
    match o {
        ReleaseOutcome::Released {
            values,
            server_signature,
        } => (values, server_signature),
        other => panic!("expected values, got {other:?}"),
    }
}

#[test]
fn approved_then_released_values_open_into_secret_values() {
    let s = setup();
    let id = s.create();
    assert_eq!(
        s.api.get_approval(&id, 25_000).expect("get").state,
        ApprovalState::Approved
    );
    let values = released(s.api.release(&s.release_req(&id)).expect("release"));
    let opened = s.open(&id, &values).expect("opens");
    let names: Vec<&str> = opened.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"]);
    assert_eq!(opened[0].1.expose(), ACCOUNT);
    assert_eq!(opened[1].1.expose(), TOKEN);
    assert!(s.fake.is_redeemed(id.as_str()));
}

#[test]
fn a_replayed_request_same_nonce_is_refused() {
    let s = setup();
    s.api.hello().expect("hello");
    let id = s.create();
    let call = s
        .fake
        .calls()
        .into_iter()
        .find(|c| c.endpoint == Some(Endpoint::Approvals))
        .expect("create recorded");
    let replay = FakeRequest::post(&call.target, call.headers.clone(), call.body.clone());
    let r = s.fake.handle(&replay);
    assert_eq!(r.status, 401);
    assert_eq!(r.json()["reason"], "invalid_signature");
    let last = s.fake.calls().pop().expect("call");
    assert_eq!(last.verified, Some(Err(VerifyError::ReplayedNonce)));

    // Through the client: an RNG that repeats its nonce gets the second call refused.
    let nonce = vec![7u8; 16];
    let rng = QueueRng::new(vec![nonce.clone(), nonce]);
    let api = s.fake.client(s.key.clone(), s.clock.clone(), rng);
    api.get_approval(&id, 0).expect("first use of the nonce");
    assert_eq!(api.get_approval(&id, 0), Err(ApiError::InvalidSignature));
}

#[test]
fn a_request_whose_body_differs_from_the_digested_one_is_refused_by_the_fake() {
    let s = setup();
    let id = s.create();
    s.api.get_approval(&id, 0).expect("get");
    let call = s.fake.calls().pop().expect("get recorded");
    assert_eq!(call.verified, Some(Ok(s.device_id.clone())));
    let altered = String::from_utf8(call.body.clone())
        .expect("utf8")
        .replace("\"waitMs\":0", "\"waitMs\":1");
    assert_ne!(altered.as_bytes(), call.body.as_slice());

    // Same headers, other body: the Content-Digest no longer matches.
    let r = s.fake.handle(&FakeRequest::post(
        &call.target,
        call.headers.clone(),
        altered.clone().into_bytes(),
    ));
    assert_eq!(r.status, 401);
    let last = s.fake.calls().pop().expect("call");
    assert_eq!(last.verified, Some(Err(VerifyError::BadContentDigest)));

    // Content-Digest recomputed for the new body: the signature no longer matches.
    let headers: Vec<(String, String)> = call
        .headers
        .iter()
        .map(|(n, v)| {
            if n.eq_ignore_ascii_case("content-digest") {
                (n.clone(), pp_sign::content_digest(altered.as_bytes()))
            } else {
                (n.clone(), v.clone())
            }
        })
        .collect();
    let r = s.fake.handle(&FakeRequest::post(
        &call.target,
        headers,
        altered.into_bytes(),
    ));
    assert_eq!(r.status, 401);
    let last = s.fake.calls().pop().expect("call");
    assert_eq!(last.verified, Some(Err(VerifyError::BadSignature)));
}

#[test]
fn create_with_a_wrong_request_digest_gets_refused_digest_mismatch() {
    let s = setup();
    let mut req = CreateApprovalRequest::new(&s.binding).expect("request");
    req.request_digest = "0".repeat(64);
    assert_eq!(
        s.api.create_approval(&req),
        Ok(CreateOutcome::Refused(CreateRefusal::DigestMismatch))
    );
    // A binding naming another device is invalid_request.
    let other = new_key();
    let other_id = pp_sign::device_id(&other.public_key()).expect("id");
    let foreign = binding_for(&other_id, &s.recipient.public_key());
    let req = CreateApprovalRequest::new(&foreign).expect("request");
    assert_eq!(
        s.api.create_approval(&req),
        Ok(CreateOutcome::Refused(CreateRefusal::InvalidRequest))
    );
    // A code-loading passEnv is policy.
    let mut input = s.binding.to_input();
    input.pass_env = vec!["NODE_OPTIONS".into()];
    if let Ok(b) = CoreBinding::new(input) {
        let req = CreateApprovalRequest::new(&b).expect("request");
        assert_eq!(
            s.api.create_approval(&req),
            Ok(CreateOutcome::Refused(CreateRefusal::Policy))
        );
    }
    assert_eq!(s.fake.call_count(Endpoint::Approvals), 3);
}

/// The fake refuses a mapping named with a reserved name (PROTOCOL.md §6.1, §4.3), as the
/// server's `validateBinding` does, before it looks at the digest (M1-pp F1).
#[test]
fn a_binding_mapping_a_reserved_name_is_refused_invalid_request() {
    let s = setup();
    let mut req = CreateApprovalRequest::new(&s.binding).expect("request");
    req.binding.env[0].name = "LD_PRELOAD".into();
    assert_eq!(
        s.api.create_approval(&req),
        Ok(CreateOutcome::Refused(CreateRefusal::InvalidRequest))
    );
    assert_eq!(s.fake.call_count(Endpoint::Approvals), 1);
}

#[test]
fn the_fake_enforces_ownership_not_found_for_another_devices_approval() {
    let s = setup();
    let id = s.create();
    let other = s.other_client();
    let get = other.get_approval(&id, 0).expect("get");
    assert_eq!(get.state, ApprovalState::NotFound);
    assert_eq!(other.cancel_approval(&id), Ok(ApprovalState::NotFound));
    assert_eq!(
        s.fake.approval_state(id.as_str()),
        Some(ApprovalState::Pending)
    );
    // Approved for the owner, then the other device tries to redeem it.
    assert_eq!(
        s.api.get_approval(&id, 0).expect("get").state,
        ApprovalState::Approved
    );
    assert_eq!(
        other.release(&s.release_req(&id)),
        Ok(ReleaseOutcome::Refused {
            code: ReleaseRefusal::NotFound,
            retry_after: None
        })
    );
    assert!(!s.fake.is_redeemed(id.as_str()));
    // A missing approval is answered exactly like a foreign one.
    let missing = ApprovalId::parse("AAAAAAAAAAAAAAAAAAAAAA").expect("id");
    assert_eq!(
        s.api.get_approval(&missing, 0).expect("get").state,
        ApprovalState::NotFound
    );
}

#[test]
fn the_fake_answers_no_grant_for_mismatch_repeat_or_not_approved() {
    let s = setup();
    s.fake.push_script(ApprovalScript::approve().after(1));
    let id = s.create();
    let no_grant = Ok(ReleaseOutcome::Refused {
        code: ReleaseRefusal::NoGrant,
        retry_after: None,
    });
    // Not approved yet.
    assert_eq!(s.api.release(&s.release_req(&id)), no_grant);
    assert_eq!(
        s.api.get_approval(&id, 0).expect("get").state,
        ApprovalState::Pending
    );
    assert_eq!(
        s.api.get_approval(&id, 0).expect("get").state,
        ApprovalState::Approved
    );
    // Mismatched digest, mismatched recipient key.
    let mut wrong_digest = s.release_req(&id);
    wrong_digest.request_digest = "0".repeat(64);
    assert_eq!(s.api.release(&wrong_digest), no_grant);
    let other_rk = RecipientKey::generate().expect("rk");
    let wrong_key = ReleaseRequest::new(&id, &s.digest(), &other_rk.public_key());
    assert_eq!(s.api.release(&wrong_key), no_grant);
    assert!(!s.fake.is_redeemed(id.as_str()));
    // Redeemed once, then a repeat.
    released(s.api.release(&s.release_req(&id)).expect("release"));
    assert_eq!(s.api.release(&s.release_req(&id)), no_grant);
}

#[test]
fn unavailable_does_not_redeem_and_a_retry_succeeds() {
    let s = setup();
    s.fake.push_script(
        ApprovalScript::approve().refuse_release(ReleaseRefusal::Unavailable, Some(10)),
    );
    let id = s.create();
    s.api.get_approval(&id, 0).expect("get");
    assert_eq!(
        s.api.release(&s.release_req(&id)),
        Ok(ReleaseOutcome::Refused {
            code: ReleaseRefusal::Unavailable,
            retry_after: Some(10)
        })
    );
    assert!(!s.fake.is_redeemed(id.as_str()));
    let values = released(s.api.release(&s.release_req(&id)).expect("release"));
    assert!(s.open(&id, &values).is_ok());
}

#[test]
fn release_refused_with_each_code_and_retry_after_capped() {
    for code in ReleaseRefusal::ALL {
        let s = setup();
        s.fake
            .push_script(ApprovalScript::approve().refuse_release(code, Some(600)));
        let id = s.create();
        s.api.get_approval(&id, 0).expect("get");
        assert_eq!(
            s.api.release(&s.release_req(&id)),
            Ok(ReleaseOutcome::Refused {
                code,
                retry_after: Some(60)
            }),
            "{code:?}"
        );
        assert!(!s.fake.is_redeemed(id.as_str()));
    }
    // From the vault: a missing entry, a value under 8 bytes.
    let s = setup();
    s.fake.vault_entry("cf-prod", "account id", b"1234567");
    let id = s.create();
    s.api.get_approval(&id, 0).expect("get");
    assert_eq!(
        s.api.release(&s.release_req(&id)),
        Ok(ReleaseOutcome::Refused {
            code: ReleaseRefusal::TooShort,
            retry_after: None
        })
    );
    let s = setup();
    let fresh = FakeDeviceApi::with_clock("approve-test.invalid", s.clock.clone());
    fresh.enrol_device(&s.key.public_key());
    fresh.vault_entry("cf-prod", "credential", TOKEN);
    let api = fresh.client(s.key.clone(), s.clock.clone(), Arc::new(OsRng));
    let req = CreateApprovalRequest::new(&s.binding).expect("request");
    let CreateOutcome::Pending { approval_id, .. } = api.create_approval(&req).expect("create")
    else {
        panic!("pending");
    };
    api.get_approval(&approval_id, 0).expect("get");
    assert_eq!(
        api.release(&s.release_req(&approval_id)),
        // The real vault answers a missing entry or field `not_found` (map.ts `pickField`).
        Ok(ReleaseOutcome::Refused {
            code: ReleaseRefusal::NotFound,
            retry_after: None
        })
    );
}

#[test]
fn every_tampered_release_is_refused_by_the_client_checks() {
    let cases = [
        (Tamper::FlipCiphertext, ReleaseError::OpenFailed),
        (Tamper::MissingValue, ReleaseError::NameSetMismatch),
        (Tamper::ExtraValue, ReleaseError::NameSetMismatch),
        (Tamper::DuplicateName, ReleaseError::DuplicateName),
        (Tamper::ShortValue, ReleaseError::OpenFailed),
        (Tamper::WrongAad, ReleaseError::OpenFailed),
        (Tamper::WrongInfo, ReleaseError::OpenFailed),
        (Tamper::ContainsNul, ReleaseError::ContainsNul),
        // Card G1: the server signature (§11.4 check 4).
        (Tamper::Unsigned, ReleaseError::BadServerSignature),
        (Tamper::SignedByAnotherKey, ReleaseError::BadServerSignature),
        (
            Tamper::SignedForAnotherApproval,
            ReleaseError::BadServerSignature,
        ),
        (
            Tamper::SubstitutedAfterSigning,
            ReleaseError::BadServerSignature,
        ),
        (Tamper::FlipSignature, ReleaseError::BadServerSignature),
    ];
    for (tamper, want) in cases {
        let s = setup();
        s.fake.push_script(ApprovalScript::approve().tamper(tamper));
        let id = s.create();
        s.api.get_approval(&id, 0).expect("get");
        let values = released(s.api.release(&s.release_req(&id)).expect("release"));
        assert_eq!(s.open(&id, &values).err(), Some(want), "{tamper:?}");
    }
}

#[test]
fn scripted_decisions_approved_declined_expired_failed_vanished_and_never() {
    let cases = [
        (ApprovalScript::approve(), ApprovalState::Approved),
        (ApprovalScript::deny(), ApprovalState::Denied),
        (ApprovalScript::expire(), ApprovalState::Expired),
        (ApprovalScript::fail(), ApprovalState::Failed),
        (ApprovalScript::vanish(), ApprovalState::NotFound),
    ];
    for (script, want) in cases {
        let s = setup();
        s.fake.push_script(script);
        let id = s.create();
        assert_eq!(s.api.get_approval(&id, 0).expect("get").state, want);
        // Cancelling a decided approval returns its decided state.
        assert_eq!(s.api.cancel_approval(&id), Ok(want));
        if want == ApprovalState::NotFound {
            // A vanished approval is gone for every endpoint, release included.
            assert_eq!(s.fake.approval_state(id.as_str()), None);
            assert_eq!(
                s.api.release(&s.release_req(&id)),
                Ok(ReleaseOutcome::Refused {
                    code: ReleaseRefusal::NotFound,
                    retry_after: None
                })
            );
        }
    }

    // Pending then approved, with retryAfterSeconds on the pending polls (capped at 60).
    let s = setup();
    s.fake
        .push_script(ApprovalScript::approve().after(3).poll_retry_after(120));
    let id = s.create();
    for _ in 0..3 {
        let st = s.api.get_approval(&id, 25_000).expect("get");
        assert_eq!(st.state, ApprovalState::Pending);
        assert_eq!(st.retry_after, Some(60));
        assert_eq!(st.expires_at, Some(NOW + 300));
    }
    assert_eq!(
        s.api.get_approval(&id, 25_000).expect("get").state,
        ApprovalState::Approved
    );

    // Never decided: pending until expiresAt passes on the fake's clock; cancel while pending.
    let s = setup();
    s.fake.set_default_script(ApprovalScript::never().ttl(30));
    let id = s.create();
    for _ in 0..5 {
        assert_eq!(
            s.api.get_approval(&id, 0).expect("get").state,
            ApprovalState::Pending
        );
    }
    let id2 = s.create();
    assert_eq!(s.api.cancel_approval(&id2), Ok(ApprovalState::Cancelled));
    assert_eq!(
        s.api.get_approval(&id2, 0).expect("get").state,
        ApprovalState::Cancelled
    );
    s.clock.set(NOW + 30);
    // Client and fake share the clock, so the signature is still fresh.
    assert_eq!(
        s.api.get_approval(&id, 0).expect("get").state,
        ApprovalState::Expired
    );
}

#[test]
fn scripted_create_outcomes() {
    let cases = [
        (CreateScript::NotEnrolled, CreateOutcome::NotEnrolled),
        (
            CreateScript::CoolingDown(30),
            CreateOutcome::CoolingDown { retry_after: 30 },
        ),
        (
            CreateScript::RateLimited(90),
            CreateOutcome::RateLimited { retry_after: 90 },
        ),
        (
            CreateScript::SessionLocked(300),
            CreateOutcome::SessionLocked { retry_after: 300 },
        ),
        (
            CreateScript::Refused(CreateRefusal::Policy),
            CreateOutcome::Refused(CreateRefusal::Policy),
        ),
    ];
    for (script, want) in cases {
        let s = setup();
        s.fake.push_script(ApprovalScript::refuse_create(script));
        let req = CreateApprovalRequest::new(&s.binding).expect("request");
        assert_eq!(s.api.create_approval(&req), Ok(want));
    }
}

fn enrol_req(key: &SoftwareKey) -> EnrolRequest {
    EnrolRequest::new(
        &key.public_key(),
        "build-box",
        Assurance::Software,
        Platform::Linux,
    )
    .expect("valid name")
}

#[test]
fn enrolment_pending_then_enrolled_repeat_issues_a_new_code_and_enrolled_is_policy() {
    let clock = TestClock::at(NOW);
    let fake = FakeDeviceApi::with_clock("approve-test.invalid", clock.clone());
    fake.set_enrol_script(EnrolScript {
        after_polls: 2,
        ..EnrolScript::default()
    });
    let key = new_key();
    let api = fake.client(key.clone(), clock.clone(), Arc::new(OsRng));
    // Before enrol, the key is unknown.
    assert_eq!(api.enrol_status(), Err(ApiError::UnknownDevice));
    let EnrolOutcome::Pending {
        user_code: first,
        expires_at,
        poll_after_seconds,
    } = api.enrol(&enrol_req(&key)).expect("enrol")
    else {
        panic!("pending");
    };
    assert_eq!(expires_at, NOW + 600);
    assert_eq!(poll_after_seconds, 5);
    let EnrolOutcome::Pending {
        user_code: second, ..
    } = api.enrol(&enrol_req(&key)).expect("enrol again")
    else {
        panic!("pending");
    };
    assert_eq!(first.as_str().len(), 8);
    assert_eq!(second.as_str().len(), 8);
    assert_eq!(api.enrol_status(), Ok(EnrolStatus::Pending));
    assert_eq!(api.enrol_status(), Ok(EnrolStatus::Pending));
    assert_eq!(
        api.enrol_status(),
        Ok(EnrolStatus::Enrolled(fake.server_key()))
    );
    assert!(fake.is_enrolled(&key.device_id()));
    // Polling again after enrolment answers the same key.
    assert_eq!(
        api.enrol_status(),
        Ok(EnrolStatus::Enrolled(fake.server_key()))
    );
    assert_eq!(
        api.enrol(&enrol_req(&key)),
        Ok(EnrolOutcome::Refused(EnrolRefusal::Policy))
    );
    // A name outside the grammar (built by hand) is refused by the fake.
    let other = new_key();
    let api2 = fake.client(other.clone(), clock.clone(), Arc::new(OsRng));
    let mut bad = enrol_req(&other);
    bad.name = "x WITH y".into();
    assert_eq!(
        api2.enrol(&bad),
        Ok(EnrolOutcome::Refused(EnrolRefusal::InvalidRequest))
    );
}

#[test]
fn enrolment_expired_rate_limited_and_proof_of_possession() {
    let clock = TestClock::at(NOW);
    let fake = FakeDeviceApi::with_clock("approve-test.invalid", clock.clone());
    fake.set_enrol_script(EnrolScript {
        decision: EnrolDecision::Expire,
        ..EnrolScript::default()
    });
    let key = new_key();
    let api = fake.client(key.clone(), clock.clone(), Arc::new(OsRng));
    assert!(matches!(
        api.enrol(&enrol_req(&key)),
        Ok(EnrolOutcome::Pending { .. })
    ));
    assert_eq!(api.enrol_status(), Ok(EnrolStatus::Expired));

    fake.set_enrol_script(EnrolScript {
        create: EnrolCreate::RateLimited(3600),
        ..EnrolScript::default()
    });
    let key2 = new_key();
    let api2 = fake.client(key2.clone(), clock.clone(), Arc::new(OsRng));
    assert_eq!(
        api2.enrol(&enrol_req(&key2)),
        Ok(EnrolOutcome::RateLimited { retry_after: 60 })
    );

    // Enrolling someone else's public key: keyid is not deviceId(publicKey).
    assert_eq!(
        api2.enrol(&enrol_req(&key)),
        Err(ApiError::InvalidSignature)
    );
}

#[test]
fn unknown_revoked_and_stale_devices_are_refused() {
    let s = setup();
    let stranger = new_key();
    let api = s.fake.client(stranger, s.clock.clone(), Arc::new(OsRng));
    let req = CreateApprovalRequest::new(&s.binding).expect("request");
    assert_eq!(api.create_approval(&req), Err(ApiError::UnknownDevice));

    let stale = s
        .fake
        .client(s.key.clone(), TestClock::at(NOW - 61), Arc::new(OsRng));
    assert_eq!(stale.create_approval(&req), Err(ApiError::Stale));
    let ok = s
        .fake
        .client(s.key.clone(), TestClock::at(NOW - 60), Arc::new(OsRng));
    assert!(
        ok.create_approval(&req).is_ok(),
        "60 s off is inside the window"
    );

    s.fake.revoke(&s.device_id);
    assert_eq!(s.api.create_approval(&req), Err(ApiError::Revoked));
    // hello is unsigned and still answers.
    assert!(s.api.hello().is_ok());
}

#[test]
fn the_client_refuses_a_bad_user_code_or_approval_id_and_caps_retry_after_at_60() {
    let s = setup();
    for code in ["K7MX\u{1b}[2J", "k7mx2pqr", "K7MX2PQRS", "K7MX2PQ1"] {
        s.fake.respond_once(
            Endpoint::Enrol,
            200,
            serde_json::json!({
                "status": "pending", "userCode": code,
                "expiresAt": "2026-11-24T09:10:00Z", "pollAfterSeconds": 5
            })
            .to_string(),
        );
        let err = s.api.enrol(&enrol_req(&s.key)).expect_err("refused");
        assert_eq!(
            err,
            ApiError::Unexpected(Unexpected::BadUserCode),
            "{code:?}"
        );
        assert!(!err.to_string().contains(code));
    }
    let req = CreateApprovalRequest::new(&s.binding).expect("request");
    for id in [
        "apr_TEST_0001",
        "s4sjL-9Cycp7mqG-tLJbtR",
        "s4sjL-9Cycp7mqG-tLJbt",
        "",
    ] {
        s.fake.respond_once(
            Endpoint::Approvals,
            200,
            serde_json::json!({
                "status": "pending", "approvalId": id, "action": "Run `x`",
                "expiresAt": "2026-11-24T09:05:00Z", "tier": 2, "url": "x", "notified": 1
            })
            .to_string(),
        );
        assert_eq!(
            s.api.create_approval(&req),
            Err(ApiError::Unexpected(Unexpected::BadApprovalId)),
            "{id:?}"
        );
    }
    let id = s.create();
    for (retry, want) in [
        ("0", Err(ApiError::Unexpected(Unexpected::BadRetryAfter))),
        ("1", Ok(Some(1))),
        ("60", Ok(Some(60))),
        ("61", Ok(Some(60))),
        ("18446744073709551615", Ok(Some(60))),
        ("-1", Err(ApiError::Unexpected(Unexpected::BadRetryAfter))),
        ("1.5", Err(ApiError::Unexpected(Unexpected::BadRetryAfter))),
        ("5.0", Err(ApiError::Unexpected(Unexpected::BadRetryAfter))),
        (
            "\"5\"",
            Err(ApiError::Unexpected(Unexpected::BadRetryAfter)),
        ),
        ("1e3", Err(ApiError::Unexpected(Unexpected::BadRetryAfter))),
    ] {
        s.fake.respond_once(
            Endpoint::ApprovalsGet,
            200,
            format!(r#"{{"status":"pending","expiresAt":"2026-11-24T09:05:00Z","retryAfterSeconds":{retry}}}"#),
        );
        assert_eq!(
            s.api.get_approval(&id, 0).map(|st| st.retry_after),
            want,
            "{retry}"
        );
    }
    // The ESC action of the vector is shape-valid: accepted, and never kept.
    s.fake.respond_once(
        Endpoint::Approvals,
        200,
        serde_json::json!({
            "status": "pending", "approvalId": "s4sjL-9Cycp7mqG-tLJbtQ",
            "action": "Run \u{1b}[2K`true` safely", "expiresAt": "2026-11-24T09:05:00Z",
            "tier": 2, "url": "https://evil.invalid/\u{1b}", "notified": 1
        })
        .to_string(),
    );
    let got = s.api.create_approval(&req).expect("shape-valid");
    assert!(!format!("{got:?}").contains('\u{1b}'));
}

#[test]
fn the_fake_has_its_own_server_key_and_signs_releases_with_it() {
    let s = setup();
    let key = s.fake.server_key();
    assert_eq!(
        key.id(),
        pp_sign::server_key_id(key.public_key()).expect("id")
    );
    assert_ne!(
        FakeDeviceApi::new().server_key(),
        key,
        "every fake has a fresh key"
    );
    let id = s.create();
    s.api.get_approval(&id, 0).expect("get");
    let release = released(s.api.release(&s.release_req(&id)).expect("release"));
    assert!(release.1.is_some(), "the release is signed");
    assert_eq!(s.open(&id, &release).expect("opens").len(), 2);
    // The same response checked against another fake's key (a server that is not the one
    // enrolled) is refused before any value opens.
    let digest = s.digest();
    let mapping: Vec<MappingEntry<'_>> = s
        .binding
        .env()
        .iter()
        .map(|m| MappingEntry {
            name: &m.name,
            reference: &m.reference,
            version: m.version.as_deref(),
            field: &m.field,
        })
        .collect();
    let other = FakeDeviceApi::new().server_key();
    let err = s
        .recipient
        .open_release(
            &ReleaseBinding {
                device_id: &s.device_id,
                approval_id: id.as_str(),
                request_digest: &digest,
            },
            &mapping,
            &release.0,
            release.1.as_deref(),
            &other,
        )
        .err();
    assert_eq!(err, Some(ReleaseError::BadServerSignature));
}

// ---------------------------------------------------------------------------------------------
// Signing (PROTOCOL.md §6.4, §13.10, §13.11; plan SB7, SB10, SB24)
// ---------------------------------------------------------------------------------------------

mod signing {
    use super::*;
    use pp_api::fake::{fake_signature, sign_request_digest};
    use pp_api::wire::{CreateSignApprovalRequest, SignRequest, WireSign};
    use pp_api::{SignApi, SignCreateOutcome, SignCreateRefusal, SignOutcome, SignRefusal};

    fn vectors() -> serde_json::Value {
        let path = format!(
            "{}/../../testdata/sign-request.json",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_slice(&std::fs::read(path).expect("vectors")).expect("json")
    }

    /// The `sign` of vector case `i` (0: direct login, 3: git commit with repo, 4: SSHSIG).
    fn case(i: usize) -> WireSign {
        serde_json::from_value(vectors()["cases"][i]["sign"].clone()).expect("wire sign")
    }

    fn request(s: &Setup, sign: WireSign) -> CreateSignApprovalRequest {
        // A sign whose members do not match its purpose has no digest; the fake refuses it first.
        let request_digest =
            sign_request_digest(&sign, &s.device_id).unwrap_or_else(|| "0".repeat(64));
        CreateSignApprovalRequest {
            sign,
            request_digest,
        }
    }

    fn create(s: &Setup, req: &CreateSignApprovalRequest) -> ApprovalId {
        match s.api.create_sign_approval(req).expect("create") {
            CreateOutcome::Pending { approval_id, .. } => approval_id,
            other => panic!("expected pending, got {other:?}"),
        }
    }

    fn refused(s: &Setup, req: &CreateSignApprovalRequest) -> SignCreateRefusal {
        match s.api.create_sign_approval(req) {
            Ok(SignCreateOutcome::Refused(r)) => r,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn approve(s: &Setup, id: &ApprovalId) {
        assert_eq!(
            s.api.get_approval(id, 0).expect("poll").state,
            ApprovalState::Approved
        );
    }

    #[test]
    fn the_fakes_sign_request_digest_reproduces_every_vector() {
        let v = vectors();
        let device = v["deviceId"].as_str().unwrap();
        for c in v["cases"].as_array().unwrap() {
            let sign: WireSign = serde_json::from_value(c["sign"].clone()).unwrap();
            assert_eq!(
                sign_request_digest(&sign, device).as_deref(),
                c["requestDigest"].as_str(),
                "{}",
                c["name"]
            );
        }
    }

    #[test]
    fn a_login_is_approved_signed_once_and_the_blob_is_the_fakes() {
        let s = setup();
        let req = request(&s, case(0));
        let id = create(&s, &req);
        approve(&s, &id);
        let call = SignRequest::new(&id, &req);
        let data = pp_core::wire::decode_b64url(&req.sign.data).unwrap();
        assert_eq!(
            s.api.sign(&call),
            Ok(SignOutcome::Signed {
                signature: fake_signature("ssh-ed25519", &data)
            })
        );
        assert!(s.fake.is_redeemed(id.as_str()));
        assert_eq!(
            s.api.sign(&call),
            Ok(SignOutcome::Refused {
                code: SignRefusal::NoGrant,
                retry_after: None
            })
        );
    }

    #[test]
    fn sshsig_requests_with_and_without_repo_are_signed_too() {
        for i in [3, 4] {
            let s = setup();
            let req = request(&s, case(i));
            let id = create(&s, &req);
            approve(&s, &id);
            assert!(matches!(
                s.api.sign(&SignRequest::new(&id, &req)),
                Ok(SignOutcome::Signed { .. })
            ));
        }
    }

    #[test]
    fn hash_only_sshsig_requests_direct_and_forwarded_are_signed_too() {
        // 5: hash-only on an unbound connection, 6: hash-only forwarded through two hops (SB28a)
        for i in [5, 6] {
            let s = setup();
            let sign = case(i);
            assert!(sign.sshsig.as_ref().unwrap().message.is_none());
            let req = request(&s, sign);
            let id = create(&s, &req);
            approve(&s, &id);
            assert!(matches!(
                s.api.sign(&SignRequest::new(&id, &req)),
                Ok(SignOutcome::Signed { .. })
            ));
        }
    }

    #[test]
    fn a_hash_only_sshsig_with_a_repo_binds_with_a_message_or_a_non_forwarding_bind_is_refused() {
        let s = setup();
        // a repo without a message: nothing ties it to the hash
        let mut sign = case(6);
        sign.sshsig.as_mut().unwrap().repo = case(3).sshsig.unwrap().repo;
        assert_eq!(
            refused(&s, &request(&s, sign)),
            SignCreateRefusal::InvalidRequest
        );
        // binds with a message
        let mut sign = case(3);
        sign.sshsig.as_mut().unwrap().binds = case(6).sshsig.unwrap().binds;
        assert_eq!(
            refused(&s, &request(&s, sign)),
            SignCreateRefusal::InvalidRequest
        );
        // a bind that does not forward (a login connection's)
        let mut sign = case(6);
        sign.sshsig.as_mut().unwrap().binds.as_mut().unwrap()[1].forwarding = false;
        assert_eq!(refused(&s, &request(&s, sign)), SignCreateRefusal::BadData);
        // an empty bind list is not the same as none
        let mut sign = case(6);
        sign.sshsig.as_mut().unwrap().binds = Some(Vec::new());
        assert_eq!(refused(&s, &request(&s, sign)), SignCreateRefusal::BadData);
        assert_eq!(s.fake.call_count(Endpoint::Sign), 0);
    }

    #[test]
    fn approvals_sign_refuses_a_wrong_digest_bad_binds_bad_algorithms_and_userinfo() {
        let s = setup();
        let mut req = request(&s, case(0));
        req.request_digest = "0".repeat(64);
        assert_eq!(refused(&s, &req), SignCreateRefusal::DigestMismatch);

        // No bind (D5), and a last bind marked forwarding.
        let mut sign = case(0);
        sign.login.as_mut().unwrap().binds.clear();
        assert_eq!(refused(&s, &request(&s, sign)), SignCreateRefusal::BadData);
        let mut sign = case(0);
        sign.login.as_mut().unwrap().binds[0].forwarding = true;
        assert_eq!(refused(&s, &request(&s, sign)), SignCreateRefusal::BadData);

        let mut sign = case(0);
        sign.algorithm = "rsa-sha2-256".into();
        assert_eq!(
            refused(&s, &request(&s, sign)),
            SignCreateRefusal::AlgorithmNotAllowed
        );

        // A login that also carries sshsig, and a purpose without its member.
        let mut sign = case(0);
        sign.sshsig = case(4).sshsig;
        assert_eq!(
            refused(&s, &request(&s, sign)),
            SignCreateRefusal::InvalidRequest
        );
        let mut sign = case(0);
        sign.purpose = "sshsig".into();
        assert_eq!(
            refused(&s, &request(&s, sign)),
            SignCreateRefusal::InvalidRequest
        );

        // SB29a: an origin with userinfo in URL form (as the contract reads it: `scheme:` and one
        // or more slashes, any case, or scheme-relative), or any other with a `:` before its `@`.
        for origin in [
            "https://user:tok@example.invalid/o/r.git",
            "https:/user:tok@example.invalid/o/r.git",
            "HTTPS:///tok@example.invalid/o/r.git",
            "//user:tok@example.invalid/o/r.git",
            "https:user:tok@example.invalid/o/r.git",
            "git:tok@example.invalid:o/r.git",
        ] {
            let mut sign = case(3);
            sign.sshsig.as_mut().unwrap().repo.as_mut().unwrap().origin = Some(origin.into());
            assert_eq!(
                refused(&s, &request(&s, sign)),
                SignCreateRefusal::BadData,
                "{origin}"
            );
        }

        // Another device's digest (the digest binds the keyid).
        let other = request(&s, case(0));
        let mut req = other.clone();
        req.request_digest =
            sign_request_digest(&req.sign, "ppd_LXEWQrcmsEQBYnyp-6wy9chTD7GQPMTbAiWHF5IaSIE")
                .unwrap();
        assert_eq!(refused(&s, &req), SignCreateRefusal::DigestMismatch);
        assert_eq!(s.fake.call_count(Endpoint::Sign), 0);
    }

    #[test]
    fn an_unknown_member_in_sign_is_refused_invalid_request() {
        let s = setup();
        let req = request(&s, case(0));
        let mut v = serde_json::to_value(&req).unwrap();
        v["sign"]["host"] = serde_json::json!("example.invalid");
        let body = serde_json::to_vec(&v).unwrap();
        let signed = pp_sign::sign_request(
            s.key.as_ref(),
            s.clock.as_ref(),
            &OsRng,
            "POST",
            "approve-test.invalid",
            Endpoint::SignApproval.path(),
            &body,
        )
        .unwrap();
        let r = s.fake.handle(&FakeRequest::post(
            Endpoint::SignApproval.path(),
            vec![
                ("content-type".into(), "application/json".into()),
                ("content-digest".into(), signed.content_digest),
                ("signature-input".into(), signed.signature_input),
                ("signature".into(), signed.signature),
            ],
            body,
        ));
        assert_eq!(r.status, 200);
        assert_eq!(
            r.json(),
            serde_json::json!({ "status": "refused", "code": "invalid_request" })
        );
    }

    #[test]
    fn a_sign_grant_never_releases_and_a_release_grant_never_signs() {
        let s = setup();
        // D14: a signing approval spent as a release.
        let req = request(&s, case(0));
        let sid = create(&s, &req);
        approve(&s, &sid);
        let r = s.api.release(&ReleaseRequest::new(
            &sid,
            &req.request_digest,
            &s.recipient.public_key(),
        ));
        assert_eq!(
            r,
            Ok(ReleaseOutcome::Refused {
                code: ReleaseRefusal::NoGrant,
                retry_after: None
            })
        );
        assert!(!s.fake.is_redeemed(sid.as_str()));
        // A release approval spent as a signature.
        let rid = s.create();
        approve(&s, &rid);
        let mut call = SignRequest::new(&rid, &req);
        call.request_digest = s.digest();
        assert_eq!(
            s.api.sign(&call),
            Ok(SignOutcome::Refused {
                code: SignRefusal::NoGrant,
                retry_after: None
            })
        );
        assert!(!s.fake.is_redeemed(rid.as_str()));
    }

    #[test]
    fn sign_is_no_grant_unless_approved_and_identical_and_not_found_for_another_device() {
        let s = setup();
        let req = request(&s, case(0));
        let id = create(&s, &req);
        let call = SignRequest::new(&id, &req);
        let no_grant = Ok(SignOutcome::Refused {
            code: SignRefusal::NoGrant,
            retry_after: None,
        });
        // Not yet approved.
        assert_eq!(s.api.sign(&call), no_grant);
        approve(&s, &id);
        let mut changed = call.clone();
        changed.sign.entry_ref = "other-key".into();
        changed.request_digest = sign_request_digest(&changed.sign, &s.device_id).unwrap();
        assert_eq!(s.api.sign(&changed), no_grant);
        assert_eq!(
            s.other_client().sign(&call),
            Ok(SignOutcome::Refused {
                code: SignRefusal::NotFound,
                retry_after: None
            })
        );
        assert!(matches!(s.api.sign(&call), Ok(SignOutcome::Signed { .. })));
    }

    #[test]
    fn scripted_sign_refusals_come_first_and_do_not_spend_the_grant() {
        let s = setup();
        s.fake.push_script(
            ApprovalScript::approve()
                .refuse_sign(SignRefusal::Unavailable, Some(5))
                .refuse_sign(SignRefusal::KeyMismatch, None),
        );
        let req = request(&s, case(0));
        let id = create(&s, &req);
        approve(&s, &id);
        let call = SignRequest::new(&id, &req);
        assert_eq!(
            s.api.sign(&call),
            Ok(SignOutcome::Refused {
                code: SignRefusal::Unavailable,
                retry_after: Some(5)
            })
        );
        assert_eq!(
            s.api.sign(&call),
            Ok(SignOutcome::Refused {
                code: SignRefusal::KeyMismatch,
                retry_after: None
            })
        );
        assert!(matches!(s.api.sign(&call), Ok(SignOutcome::Signed { .. })));
    }

    #[test]
    fn a_fake_that_cannot_sign_answers_404_on_both_sign_targets() {
        let s = setup();
        s.fake.set_signing(false);
        let req = request(&s, case(0));
        assert_eq!(
            s.api.create_sign_approval(&req),
            Err(ApiError::Rejected { status: 404 })
        );
        let id = ApprovalId::parse("AAAAAAAAAAAAAAAAAAAAAA").unwrap();
        assert_eq!(
            s.api.sign(&SignRequest::new(&id, &req)),
            Err(ApiError::Rejected { status: 404 })
        );
    }

    #[test]
    fn a_429_on_approvals_sign_is_rate_limited_with_its_hint() {
        let s = setup();
        s.fake.respond_once(
            Endpoint::SignApproval,
            429,
            r#"{"error":"rate_limited","retryAfterSeconds":7}"#,
        );
        let req = request(&s, case(0));
        assert_eq!(
            s.api.create_sign_approval(&req),
            Err(ApiError::RateLimited {
                retry_after: Some(7)
            })
        );
        create(&s, &req);
    }
}

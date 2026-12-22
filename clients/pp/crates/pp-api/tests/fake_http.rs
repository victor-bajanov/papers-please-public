// SPDX-License-Identifier: BUSL-1.1
//! `HttpDeviceApi` over real HTTP against `FakeServer` on 127.0.0.1: the full flow, redirects,
//! transport failures and the 1 MiB response cap. Nothing here leaves the loopback interface.

#![cfg(feature = "fake")]

mod common;

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::binding_for;
use pp_api::fake::{ApprovalScript, FakeDeviceApi, FakeServer, Scripted};
use pp_api::wire::Endpoint;
use pp_api::{
    ApiError, ApprovalState, CreateApprovalRequest, CreateOutcome, DeviceApi, EnrolOutcome,
    EnrolRequest, EnrolStatus, HttpDeviceApi, Platform, ReleaseOutcome, ReleaseRequest, ServerUrl,
    Unexpected,
};
use pp_hpke::{MappingEntry, RecipientKey, ReleaseBinding};
use pp_sign::{Assurance, DeviceKey, OsRng, SoftwareKey, SystemClock};

const TOKEN: &[u8] = b"http-token-value-0001";
const ACCOUNT: &[u8] = b"http-account-0001";
const BODY_MARKER: &str = "SERVER-BODY-MARKER-7f3a";

fn client(server: ServerUrl, key: Arc<SoftwareKey>) -> HttpDeviceApi {
    HttpDeviceApi::new(server, key, Arc::new(SystemClock), Arc::new(OsRng))
}

fn start() -> (FakeDeviceApi, FakeServer) {
    let fake = FakeDeviceApi::new();
    let (addr, server) = FakeServer::start(fake.clone()).expect("fake server");
    assert!(addr.ip().is_loopback());
    assert_eq!(fake.authority(), format!("127.0.0.1:{}", addr.port()));
    (fake, server)
}

#[test]
fn http_device_api_against_fake_server_every_call_succeeds_with_a_valid_signature_over_the_exact_body()
 {
    let (fake, server) = start();
    fake.vault_entry("cf-prod", "credential", TOKEN);
    fake.vault_entry("cf-prod", "account id", ACCOUNT);
    let key = Arc::new(SoftwareKey::generate(&OsRng).expect("key"));
    let api = client(server.server_url(), key.clone());

    let hello = api.hello().expect("hello");
    assert_eq!((hello.contract, hello.min_contract), (3, 1));

    let enrol = EnrolRequest::new(
        &key.public_key(),
        "ci-box",
        Assurance::Software,
        Platform::Linux,
    )
    .expect("name");
    assert!(matches!(
        api.enrol(&enrol).expect("enrol"),
        EnrolOutcome::Pending { .. }
    ));
    // The completed enrolment carries the server's release-signing key, which pp pins.
    let Ok(EnrolStatus::Enrolled(server_key)) = api.enrol_status() else {
        panic!("enrolled");
    };
    assert_eq!(server_key, fake.server_key());

    let recipient = RecipientKey::generate().expect("recipient");
    let device_id = key.device_id();
    let binding = binding_for(&device_id, &recipient.public_key());
    let req = CreateApprovalRequest::new(&binding).expect("request");
    let CreateOutcome::Pending { approval_id, .. } = api.create_approval(&req).expect("create")
    else {
        panic!("pending");
    };
    assert_eq!(
        api.get_approval(&approval_id, 25_000).expect("get").state,
        ApprovalState::Approved
    );
    let digest = pp_core::digest::request_digest_hex(&binding).expect("digest");
    let ReleaseOutcome::Released {
        values,
        server_signature,
    } = api
        .release(&ReleaseRequest::new(
            &approval_id,
            &digest,
            &recipient.public_key(),
        ))
        .expect("release")
    else {
        panic!("released");
    };
    let mapping: Vec<MappingEntry<'_>> = binding
        .env()
        .iter()
        .map(|m| MappingEntry {
            name: &m.name,
            reference: &m.reference,
            version: m.version.as_deref(),
            field: &m.field,
        })
        .collect();
    let opened = recipient
        .open_release(
            &ReleaseBinding {
                device_id: &device_id,
                approval_id: approval_id.as_str(),
                request_digest: &digest,
            },
            &mapping,
            &values,
            server_signature.as_deref(),
            &server_key,
        )
        .expect("opens");
    assert_eq!(opened[1].1.expose(), TOKEN);

    fake.push_script(ApprovalScript::never());
    let CreateOutcome::Pending { approval_id, .. } = api.create_approval(&req).expect("create")
    else {
        panic!("pending");
    };
    assert_eq!(
        api.cancel_approval(&approval_id),
        Ok(ApprovalState::Cancelled)
    );

    let calls = fake.calls();
    let endpoints: Vec<Endpoint> = calls.iter().filter_map(|c| c.endpoint).collect();
    assert_eq!(
        endpoints,
        [
            Endpoint::Hello,
            Endpoint::Enrol,
            Endpoint::EnrolStatus,
            Endpoint::Approvals,
            Endpoint::ApprovalsGet,
            Endpoint::Release,
            Endpoint::Approvals,
            Endpoint::ApprovalsCancel,
        ]
    );
    for c in &calls {
        assert_eq!(c.status, 200, "{}", c.target);
        assert_eq!(c.header("content-type"), Some("application/json"));
        if c.endpoint == Some(Endpoint::Hello) {
            assert_eq!(c.verified, None);
            continue;
        }
        assert_eq!(c.verified, Some(Ok(device_id.clone())), "{}", c.target);
        assert_eq!(
            c.header("content-digest"),
            Some(pp_sign::content_digest(&c.body).as_str()),
            "{}: the digest covers the exact bytes received",
            c.target
        );
        assert!(!c.target.contains('?'));
    }
}

#[test]
fn a_redirect_response_is_not_followed() {
    let (fake, server) = start();
    fake.respond_with(Scripted {
        endpoint: Endpoint::Hello,
        status: 302,
        headers: vec![(
            "location".into(),
            format!("{}/device/v1/hello", server.url()),
        )],
        body: br#"{"contract":1,"minContract":1,"features":["pp-v1"]}"#.to_vec(),
    });
    let api = client(
        server.server_url(),
        Arc::new(SoftwareKey::generate(&OsRng).expect("key")),
    );
    assert_eq!(api.hello(), Err(ApiError::Unexpected(Unexpected::Redirect)));
    assert_eq!(
        fake.call_count(Endpoint::Hello),
        1,
        "the Location was never requested"
    );
    // Every 3xx, including 307/308 which would re-POST the signed body.
    for status in [301, 303, 307, 308] {
        fake.respond_with(Scripted {
            endpoint: Endpoint::Hello,
            status,
            headers: vec![(
                "location".into(),
                format!("{}/device/v1/hello", server.url()),
            )],
            body: Vec::new(),
        });
        assert_eq!(api.hello(), Err(ApiError::Unexpected(Unexpected::Redirect)));
    }
    assert_eq!(fake.call_count(Endpoint::Hello), 5);
}

/// A one-shot raw HTTP server on 127.0.0.1 that answers the first connection with `reply`.
fn raw_server(reply: &'static [u8]) -> (ServerUrl, std::thread::JoinHandle<()>) {
    raw_server_scheme("http", reply)
}

fn raw_server_scheme(
    scheme: &str,
    reply: &'static [u8],
) -> (ServerUrl, std::thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    let t = std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(reply);
        }
    });
    (
        ServerUrl::parse(&format!("{scheme}://127.0.0.1:{port}")).expect("url"),
        t,
    )
}

#[test]
fn a_tls_failure_is_its_own_fail_fast_error_not_unavailable() {
    let key = Arc::new(SoftwareKey::generate(&OsRng).expect("key"));
    // An https origin answered in plain text, and one answered with a TLS handshake_failure alert.
    for reply in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"[..],
        &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28][..],
    ] {
        let (url, t) = raw_server_scheme("https", reply);
        let err = client(url, key.clone()).hello().expect_err("TLS refused");
        t.join().expect("thread");
        assert_eq!(err, ApiError::Tls);
        assert!(err.to_string().contains("TLS"));
    }
    // A connection closed during the handshake is a network failure, retried as unavailable.
    let (url, t) = raw_server_scheme("https", b"");
    let err = client(url, key).hello().expect_err("closed");
    t.join().expect("thread");
    assert_eq!(err, ApiError::Unavailable { retry_after: None });
}

#[test]
fn a_transport_failure_maps_to_unavailable_and_its_message_contains_no_body_text() {
    let key = Arc::new(SoftwareKey::generate(&OsRng).expect("key"));

    // Connection refused: a port that was just released.
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let api = client(
        ServerUrl::parse(&format!("http://127.0.0.1:{port}")).expect("url"),
        key.clone(),
    );
    assert_eq!(
        api.hello(),
        Err(ApiError::Unavailable { retry_after: None })
    );

    // A response cut short after a body fragment.
    let (url, t) = raw_server(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 400\r\n\r\n{\"contract\":\"SERVER-BODY-MARKER-7f3a",
    );
    let err = client(url, key.clone()).hello().expect_err("cut short");
    t.join().expect("thread");
    assert_eq!(err, ApiError::Unavailable { retry_after: None });
    assert!(!err.to_string().contains(BODY_MARKER));

    // Garbage instead of HTTP: not retried, a malformed HTTP response (71).
    let (url, t) = raw_server(b"SERVER-BODY-MARKER-7f3a\r\n\r\n");
    let err = client(url, key.clone()).hello().expect_err("not HTTP");
    t.join().expect("thread");
    assert_eq!(err, ApiError::Unexpected(Unexpected::BadHttp));
    assert!(!err.to_string().contains(BODY_MARKER));

    // 5xx with a body, and a 200 with a malformed body: fixed messages only.
    let (fake, server) = start();
    let api = client(server.server_url(), key.clone());
    fake.respond_once(
        Endpoint::Hello,
        503,
        format!(r#"{{"error":"unavailable","retryAfterSeconds":7,"detail":"{BODY_MARKER}"}}"#),
    );
    let err = api.hello().expect_err("503");
    assert_eq!(
        err,
        ApiError::Unavailable {
            retry_after: Some(7)
        }
    );
    assert!(!err.to_string().contains(BODY_MARKER));
    assert!(!format!("{err:?}").contains(BODY_MARKER));
    fake.respond_once(Endpoint::Hello, 200, format!("{BODY_MARKER} \u{1b}[2J"));
    let err = api.hello().expect_err("malformed");
    assert_eq!(err, ApiError::Unexpected(Unexpected::Malformed));
    assert!(!err.to_string().contains(BODY_MARKER));
    assert!(!err.to_string().contains('\u{1b}'));
}

#[test]
fn an_oversize_response_is_refused() {
    let (fake, server) = start();
    let api = client(
        server.server_url(),
        Arc::new(SoftwareKey::generate(&OsRng).expect("key")),
    );
    let hello = br#"{"contract":1,"minContract":1,"features":["pp-v1"]}"#;
    let padded = |len: usize| {
        let mut b = hello.to_vec();
        b.resize(len, b' ');
        b
    };
    fake.respond_once(Endpoint::Hello, 200, padded(1_048_576));
    assert!(api.hello().is_ok(), "exactly 1 MiB is read");
    fake.respond_once(Endpoint::Hello, 200, padded(1_048_577));
    assert_eq!(api.hello(), Err(ApiError::Unexpected(Unexpected::TooLarge)));
    fake.respond_once(Endpoint::Hello, 200, padded(8 * 1_048_576));
    assert_eq!(api.hello(), Err(ApiError::Unexpected(Unexpected::TooLarge)));

    // The in-process transport applies the same cap.
    let local = FakeDeviceApi::new();
    let api = local.client(
        Arc::new(SoftwareKey::generate(&OsRng).expect("key")),
        Arc::new(SystemClock),
        Arc::new(OsRng),
    );
    local.respond_once(Endpoint::Hello, 200, padded(1_048_577));
    assert_eq!(api.hello(), Err(ApiError::Unexpected(Unexpected::TooLarge)));
}

#[test]
fn a_held_long_poll_returns_pending_after_the_hold() {
    let (fake, server) = start();
    let key = Arc::new(SoftwareKey::generate(&OsRng).expect("key"));
    fake.enrol_device(&key.public_key());
    fake.push_script(ApprovalScript::never().hold(Duration::from_secs(5)));
    let api = client(server.server_url(), key.clone());
    let recipient = RecipientKey::generate().expect("rk");
    let binding = binding_for(&key.device_id(), &recipient.public_key());
    let CreateOutcome::Pending { approval_id, .. } = api
        .create_approval(&CreateApprovalRequest::new(&binding).expect("req"))
        .expect("create")
    else {
        panic!("pending");
    };
    let t = Instant::now();
    let st = api.get_approval(&approval_id, 300).expect("get");
    assert_eq!(st.state, ApprovalState::Pending);
    let took = t.elapsed();
    assert!(
        took >= Duration::from_millis(300),
        "held for waitMs: {took:?}"
    );
    assert!(
        took < Duration::from_secs(5),
        "never longer than waitMs: {took:?}"
    );
    assert_eq!(
        api.get_approval(&approval_id, 25_001),
        Err(ApiError::Local(pp_api::LocalError::BadWaitMs))
    );
}

#[test]
fn the_fake_server_refuses_queries_and_odd_targets_over_http() {
    let (_fake, server) = start();
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build(),
    );
    for (target, status) in [
        ("/device/v1/hello?x=1", 400),
        ("/device/v1//approvals", 404),
        ("/device/v1/%61pprovals", 404),
        ("/device/v1/approvals/", 404),
    ] {
        let r = agent
            .post(format!("{}{target}", server.url()).as_str())
            .send(&b"{}"[..])
            .expect("response");
        assert_eq!(r.status().as_u16(), status, "{target}");
    }
}

/// The sign targets take bodies up to 1.75 MiB over HTTP (PROTOCOL.md §13.1, plan SB8): an
/// SSHSIG with a 1 MiB message is approved and signed; the client refuses a body over the cap
/// before sending it.
#[test]
fn a_one_mib_sshsig_goes_through_both_sign_targets_over_http() {
    use pp_api::fake::sign_request_digest;
    use pp_api::wire::{CreateSignApprovalRequest, SignRequest, WireSign, WireSshsig};
    use pp_api::{LocalError, SignApi, SignOutcome};
    use pp_core::wire::encode_b64url;

    let (fake, server) = start();
    let key = Arc::new(SoftwareKey::generate(&OsRng).expect("key"));
    let device_id = fake.enrol_device(&key.public_key());
    let api = client(server.server_url(), key);
    // The test user key of `sign-request.json`, and a signed-data blob (the fake checks the magic
    // only).
    let public_key = "AAAAC3NzaC1lZDI1NTE5AAAAIBycdjSFEjiwhkxR6FRi89SxrJK-8buUerzeepu6LuL_";
    let sign = |message: &[u8]| WireSign {
        entry_ref: "ssh-key".into(),
        entry_version: None,
        public_key: public_key.into(),
        algorithm: "ssh-ed25519".into(),
        purpose: "sshsig".into(),
        data: encode_b64url(b"SSHSIG-signed-data"),
        login: None,
        sshsig: Some(WireSshsig {
            message: Some(encode_b64url(message)),
            repo: None,
            binds: None,
        }),
    };
    let s = sign(&vec![b'm'; 1_048_576]);
    let req = CreateSignApprovalRequest {
        request_digest: sign_request_digest(&s, &device_id).expect("digest"),
        sign: s,
    };
    assert!(serde_json::to_vec(&req).unwrap().len() > 1_048_576 + 65_536);
    let id = match api.create_sign_approval(&req).expect("approvals/sign") {
        CreateOutcome::Pending { approval_id, .. } => approval_id,
        other => panic!("expected pending, got {other:?}"),
    };
    assert_eq!(
        api.get_approval(&id, 0).expect("poll").state,
        ApprovalState::Approved
    );
    assert!(matches!(
        api.sign(&SignRequest::new(&id, &req)),
        Ok(SignOutcome::Signed { .. })
    ));
    // Over 1.75 MiB: refused locally, nothing sent.
    let before = fake.calls().len();
    let s = sign(&vec![b'm'; 1_400_000]);
    let big = CreateSignApprovalRequest {
        request_digest: "0".repeat(64),
        sign: s,
    };
    assert_eq!(
        api.create_sign_approval(&big),
        Err(ApiError::Local(LocalError::BodyTooLarge))
    );
    assert_eq!(fake.calls().len(), before);
}

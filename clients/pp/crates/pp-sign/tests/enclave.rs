// SPDX-License-Identifier: BUSL-1.1
//! `EnclaveKey` over `AgentTransport` (plan 2026-11-27 §2.5, §2.8, D8, D35): it trusts nothing the agent
//! returns. The agent is played by a scripted transport over a `SoftwareKey` that records every call.

mod common;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use common::{FixedClock, load, vector_keys};
use p256::ecdsa::Signature;
use p256::ecdsa::signature::Verifier as _;
use pp_sign::{
    AgentTransport, Assurance, DeviceKey, EnclaveKey, KeyError, NonceStore, OsRng, ReceivedRequest,
    SoftwareKey, UnsupportedAgent, device_id, sign_request, signature_base, verify_request,
};

const NOW: u64 = 1_795_510_800;
const AUTH: &str = "approve-test.invalid";
const PATH: &str = "/device/v1/approvals/get";
const BODY: &[u8] = b"{\"approvalId\":\"s4sjL-9Cycp7mqG-tLJbtQ\",\"waitMs\":25000}";

/// The P-256 group order `n`, big-endian.
const N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    PublicKey,
    CreateKey,
    Sign(Vec<u8>),
}

/// What the scripted agent answers to one `sign` (an empty script signs honestly).
enum SignReply {
    /// These exact bytes.
    Bytes(Vec<u8>),
    /// This error.
    Err(KeyError),
}

/// A scripted agent. Each call takes the next scripted answer; an empty script answers honestly.
struct FakeAgent {
    key: SoftwareKey,
    public: Mutex<VecDeque<Result<Vec<u8>, KeyError>>>,
    create: Mutex<VecDeque<Result<Vec<u8>, KeyError>>>,
    sign: Mutex<VecDeque<SignReply>>,
    log: Arc<Mutex<Vec<Call>>>,
}

impl FakeAgent {
    fn new(key: SoftwareKey) -> (FakeAgent, Arc<Mutex<Vec<Call>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let agent = FakeAgent {
            key,
            public: Mutex::new(VecDeque::new()),
            create: Mutex::new(VecDeque::new()),
            sign: Mutex::new(VecDeque::new()),
            log: log.clone(),
        };
        (agent, log)
    }

    fn public_replies(self, r: Vec<Result<Vec<u8>, KeyError>>) -> Self {
        *self.public.lock().expect("lock") = r.into();
        self
    }

    fn create_replies(self, r: Vec<Result<Vec<u8>, KeyError>>) -> Self {
        *self.create.lock().expect("lock") = r.into();
        self
    }

    fn sign_replies(self, r: Vec<SignReply>) -> Self {
        *self.sign.lock().expect("lock") = r.into();
        self
    }

    fn record(&self, c: Call) {
        self.log.lock().expect("lock").push(c);
    }
}

impl AgentTransport for FakeAgent {
    fn public_key(&self) -> Result<Vec<u8>, KeyError> {
        self.record(Call::PublicKey);
        self.public
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or_else(|| Ok(self.key.public_key().to_vec()))
    }

    fn create_key(&self) -> Result<Vec<u8>, KeyError> {
        self.record(Call::CreateKey);
        self.create
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or_else(|| Ok(self.key.public_key().to_vec()))
    }

    fn sign(&self, base: &[u8]) -> Result<Vec<u8>, KeyError> {
        self.record(Call::Sign(base.to_vec()));
        match self.sign.lock().expect("lock").pop_front() {
            None => self.key.sign(base).map(|s| s.to_vec()),
            Some(SignReply::Bytes(b)) => Ok(b),
            Some(SignReply::Err(e)) => Err(e),
        }
    }
}

fn vector_key(i: usize) -> SoftwareKey {
    let v = load("signature.json");
    SoftwareKey::from_pkcs8_der(&vector_keys(&v)[i].1).expect("vector key")
}

fn calls(log: &Arc<Mutex<Vec<Call>>>) -> Vec<Call> {
    log.lock().expect("lock").clone()
}

/// An `EnclaveKey` opened over an honest agent with vector key 0, and the agent's call log.
fn opened() -> (EnclaveKey, Arc<Mutex<Vec<Call>>>, SoftwareKey) {
    let (agent, log) = FakeAgent::new(vector_key(0));
    let key = EnclaveKey::open(Box::new(agent)).expect("open");
    (key, log, vector_key(0))
}

/// Opens over an agent whose sign script is `replies`.
fn opened_with_sign(replies: Vec<SignReply>) -> (EnclaveKey, Arc<Mutex<Vec<Call>>>) {
    let (agent, log) = FakeAgent::new(vector_key(0));
    let key = EnclaveKey::open(Box::new(agent.sign_replies(replies))).expect("open");
    (key, log)
}

/// `n - s` for a big-endian 32-byte `s` below `n`.
fn n_minus(s: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = i16::from(N[i]) - i16::from(s[i]) - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = u8::try_from(d).expect("byte");
    }
    assert_eq!(borrow, 0, "s < n");
    out
}

#[test]
fn open_reads_the_agents_point_once_and_device_id_is_its_ppd_id() {
    let (key, log, soft) = opened();
    assert_eq!(key.public_key(), soft.public_key());
    assert_eq!(key.public_key(), soft.public_key());
    let id = device_id(&soft.public_key()).expect("id");
    assert!(id.starts_with("ppd_"));
    assert_eq!(key.device_id(), id);
    assert_eq!(key.device_id(), id);
    assert_eq!(calls(&log), vec![Call::PublicKey]);
}

#[test]
fn open_passes_agent_no_key_agent_unavailable_agent_timeout_and_agent_unsupported_through_unchanged()
 {
    for e in [
        KeyError::AgentNoKey,
        KeyError::AgentUnavailable,
        KeyError::AgentTimeout,
        KeyError::AgentUnsupported,
    ] {
        let (agent, log) = FakeAgent::new(vector_key(0));
        let agent = agent.public_replies(vec![Err(e.clone())]);
        assert_eq!(EnclaveKey::open(Box::new(agent)).err(), Some(e.clone()));
        assert_eq!(calls(&log), vec![Call::PublicKey], "{e:?}");
    }
}

fn bad_points() -> Vec<(&'static str, Vec<u8>)> {
    let good = vector_key(0).public_key();
    let mut off_curve = good.to_vec();
    off_curve[64] ^= 0x01;
    let mut compressed = vec![0x02 | (good[64] & 1)];
    compressed.extend_from_slice(&good[1..33]);
    let mut zero_point = vec![0x04];
    zero_point.extend_from_slice(&[0u8; 64]);
    vec![
        ("64 bytes", good[1..].to_vec()),
        ("compressed", compressed),
        ("off the curve", off_curve),
        ("the identity", vec![0x00]),
        ("the zero point", zero_point),
        ("empty", Vec::new()),
    ]
}

#[test]
fn a_reply_point_that_is_64_bytes_compressed_off_the_curve_or_the_identity_is_agent_bad_reply() {
    for (name, point) in bad_points() {
        let (agent, _) = FakeAgent::new(vector_key(0));
        let agent = agent.public_replies(vec![Ok(point.clone())]);
        assert_eq!(
            EnclaveKey::open(Box::new(agent)).err(),
            Some(KeyError::AgentBadReply),
            "open: {name}"
        );
        let (agent, _) = FakeAgent::new(vector_key(0));
        let agent = agent.create_replies(vec![Ok(point.clone())]);
        assert_eq!(
            EnclaveKey::create(Box::new(agent)).err(),
            Some(KeyError::AgentBadReply),
            "create: {name}"
        );
        let (agent, log) = FakeAgent::new(vector_key(0));
        let agent = agent.public_replies(vec![Ok(point)]);
        assert_eq!(
            EnclaveKey::open_or_create(Box::new(agent)).err(),
            Some(KeyError::AgentBadReply),
            "open_or_create: {name}"
        );
        assert_eq!(calls(&log), vec![Call::PublicKey], "no create after {name}");
    }
}

#[test]
fn create_calls_create_key_only() {
    let (agent, log) = FakeAgent::new(vector_key(1));
    let key = EnclaveKey::create(Box::new(agent)).expect("create");
    assert_eq!(key.public_key(), vector_key(1).public_key());
    assert_eq!(key.device_id(), vector_key(1).device_id());
    assert_eq!(calls(&log), vec![Call::CreateKey]);

    let (agent, log) = FakeAgent::new(vector_key(1));
    let agent = agent.create_replies(vec![Err(KeyError::AgentKeyExists)]);
    assert_eq!(
        EnclaveKey::create(Box::new(agent)).err(),
        Some(KeyError::AgentKeyExists)
    );
    assert_eq!(calls(&log), vec![Call::CreateKey]);
}

#[test]
fn open_or_create_creates_on_agent_no_key_re_reads_once_on_agent_key_exists_and_passes_any_other_error_through()
 {
    let point = vector_key(0).public_key().to_vec();

    // An existing key is reused.
    let (agent, log) = FakeAgent::new(vector_key(0));
    let key = EnclaveKey::open_or_create(Box::new(agent)).expect("existing");
    assert_eq!(key.public_key(), vector_key(0).public_key());
    assert_eq!(calls(&log), vec![Call::PublicKey]);

    // No key: one is created.
    let (agent, log) = FakeAgent::new(vector_key(0));
    let agent = agent.public_replies(vec![Err(KeyError::AgentNoKey)]);
    let key = EnclaveKey::open_or_create(Box::new(agent)).expect("created");
    assert_eq!(key.public_key(), vector_key(0).public_key());
    assert_eq!(calls(&log), vec![Call::PublicKey, Call::CreateKey]);

    // A race: created elsewhere between the read and the create; read once more.
    let (agent, log) = FakeAgent::new(vector_key(0));
    let agent = agent
        .public_replies(vec![Err(KeyError::AgentNoKey), Ok(point.clone())])
        .create_replies(vec![Err(KeyError::AgentKeyExists)]);
    let key = EnclaveKey::open_or_create(Box::new(agent)).expect("re-read");
    assert_eq!(key.public_key(), vector_key(0).public_key());
    assert_eq!(
        calls(&log),
        vec![Call::PublicKey, Call::CreateKey, Call::PublicKey]
    );

    // Only once: a second miss is the answer.
    let (agent, log) = FakeAgent::new(vector_key(0));
    let agent = agent
        .public_replies(vec![Err(KeyError::AgentNoKey), Err(KeyError::AgentNoKey)])
        .create_replies(vec![
            Err(KeyError::AgentKeyExists),
            Err(KeyError::AgentKeyExists),
        ]);
    assert_eq!(
        EnclaveKey::open_or_create(Box::new(agent)).err(),
        Some(KeyError::AgentNoKey)
    );
    assert_eq!(
        calls(&log),
        vec![Call::PublicKey, Call::CreateKey, Call::PublicKey]
    );

    // Any other error from public_key passes through, with no create.
    for e in [
        KeyError::AgentUnavailable,
        KeyError::AgentTimeout,
        KeyError::AgentUnsupported,
        KeyError::AgentFailed,
        KeyError::AgentRefused,
        KeyError::AgentBadReply,
        KeyError::AgentKeyExists,
    ] {
        let (agent, log) = FakeAgent::new(vector_key(0));
        let agent = agent.public_replies(vec![Err(e.clone())]);
        assert_eq!(
            EnclaveKey::open_or_create(Box::new(agent)).err(),
            Some(e.clone())
        );
        assert_eq!(calls(&log), vec![Call::PublicKey], "{e:?}");
    }

    // Any other error from create_key passes through, with no re-read.
    for e in [
        KeyError::AgentUnavailable,
        KeyError::AgentTimeout,
        KeyError::AgentFailed,
        KeyError::AgentNoKey,
    ] {
        let (agent, log) = FakeAgent::new(vector_key(0));
        let agent = agent
            .public_replies(vec![Err(KeyError::AgentNoKey)])
            .create_replies(vec![Err(e.clone())]);
        assert_eq!(
            EnclaveKey::open_or_create(Box::new(agent)).err(),
            Some(e.clone())
        );
        assert_eq!(calls(&log), vec![Call::PublicKey, Call::CreateKey], "{e:?}");
    }

    // A bad point from create_key or the re-read is AgentBadReply.
    let (agent, _) = FakeAgent::new(vector_key(0));
    let agent = agent
        .public_replies(vec![Err(KeyError::AgentNoKey)])
        .create_replies(vec![Ok(vec![0x04; 65])]);
    assert_eq!(
        EnclaveKey::open_or_create(Box::new(agent)).err(),
        Some(KeyError::AgentBadReply)
    );
    let (agent, _) = FakeAgent::new(vector_key(0));
    let agent = agent
        .public_replies(vec![Err(KeyError::AgentNoKey), Ok(vec![0x04; 65])])
        .create_replies(vec![Err(KeyError::AgentKeyExists)]);
    assert_eq!(
        EnclaveKey::open_or_create(Box::new(agent)).err(),
        Some(KeyError::AgentBadReply)
    );
}

#[test]
fn sign_sends_exactly_the_signature_base_bytes() {
    let (key, log, _) = opened();
    let h = sign_request(&key, &FixedClock(NOW), &OsRng, "POST", AUTH, PATH, BODY).expect("sign");
    let params = h.signature_input.strip_prefix("pp=").expect("pp=");
    let base = signature_base("POST", AUTH, PATH, &h.content_digest, params);
    assert_eq!(
        calls(&log),
        vec![Call::PublicKey, Call::Sign(base.into_bytes())]
    );

    let (key, log, _) = opened();
    key.sign(b"exact bytes \x00\xff").expect("sign");
    assert_eq!(
        calls(&log),
        vec![
            Call::PublicKey,
            Call::Sign(b"exact bytes \x00\xff".to_vec())
        ]
    );
}

#[test]
fn sign_returns_a_64_byte_low_s_signature_that_verifies_under_the_cached_key() {
    let (key, _, soft) = opened();
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&soft.public_key()).expect("vk");
    for i in 0u32..32 {
        let msg = format!("message {i}");
        let sig = key.sign(msg.as_bytes()).expect("sign");
        assert_eq!(sig, soft.sign(msg.as_bytes()).expect("soft sign"));
        let parsed = Signature::from_slice(&sig).expect("r||s");
        assert_eq!(parsed.normalize_s(), parsed);
        assert!(vk.verify(msg.as_bytes(), &parsed).is_ok());
    }
}

#[test]
fn sign_passes_the_agents_errors_through_unchanged() {
    for e in [
        KeyError::AgentRefused,
        KeyError::AgentTimeout,
        KeyError::AgentUnavailable,
        KeyError::AgentFailed,
        KeyError::AgentNoKey,
    ] {
        let (key, _) = opened_with_sign(vec![SignReply::Err(e.clone())]);
        assert_eq!(key.sign(b"m").err(), Some(e));
    }
}

#[test]
fn a_reply_of_63_65_or_72_bytes_a_der_encoding_high_s_r_0_s_n_or_a_valid_signature_by_another_key_or_over_another_message_is_agent_bad_reply()
 {
    let msg: &[u8] = b"the signature base";
    let soft = vector_key(0);
    let good = soft.sign(msg).expect("sign");
    let parsed = Signature::from_slice(&good).expect("r||s");
    let (r, s) = good.split_at(32);

    let mut high = r.to_vec();
    high.extend_from_slice(&n_minus(s));
    let mut r_zero = vec![0u8; 32];
    r_zero.extend_from_slice(s);
    let mut s_n = r.to_vec();
    s_n.extend_from_slice(&N);
    let mut long = good.to_vec();
    long.push(0);
    let mut der72 = parsed.to_der().as_bytes().to_vec();
    der72.resize(72, 0);
    let other_key = vector_key(1).sign(msg).expect("sign").to_vec();
    let other_msg = soft.sign(b"another message").expect("sign").to_vec();

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("63 bytes", good[..63].to_vec()),
        ("65 bytes", long),
        ("72 bytes", der72),
        ("DER", parsed.to_der().as_bytes().to_vec()),
        ("empty", Vec::new()),
        ("high-S", high),
        ("r = 0", r_zero),
        ("s = n", s_n),
        ("all zero", vec![0u8; 64]),
        ("another key", other_key),
        ("another message", other_msg),
    ];
    for (name, bytes) in cases {
        let (key, _) = opened_with_sign(vec![SignReply::Bytes(bytes)]);
        assert_eq!(key.sign(msg).err(), Some(KeyError::AgentBadReply), "{name}");
    }

    // The honest reply is accepted (the cases above differ from it only in the named way).
    let (key, _) = opened_with_sign(vec![SignReply::Bytes(good.to_vec())]);
    assert_eq!(key.sign(msg), Ok(good));
}

#[test]
fn sign_request_through_an_enclave_key_verifies_with_verify_request() {
    let (key, _, soft) = opened();
    let h = sign_request(&key, &FixedClock(NOW), &OsRng, "POST", AUTH, PATH, BODY).expect("sign");
    let headers = [
        ("content-digest", h.content_digest.as_str()),
        ("signature-input", h.signature_input.as_str()),
        ("signature", h.signature.as_str()),
    ];
    let req = ReceivedRequest {
        method: "POST",
        authority: AUTH,
        path: PATH,
        query: None,
        headers: &headers,
        body: BODY,
    };
    let pk = soft.public_key();
    let id = soft.device_id();
    let mut store = NonceStore::new();
    let verified = verify_request(
        |k| (k == id).then_some(pk),
        NOW,
        60,
        &req,
        |k, n, until| store.seen(NOW, k, n, until),
    )
    .expect("verifies");
    assert_eq!(verified.as_str(), soft.device_id());
}

#[test]
fn a_bad_agent_signature_fails_sign_request_with_agent_bad_reply() {
    let (key, _) = opened_with_sign(vec![SignReply::Bytes(vec![0u8; 64])]);
    assert_eq!(
        sign_request(&key, &FixedClock(NOW), &OsRng, "POST", AUTH, PATH, BODY).err(),
        Some(KeyError::AgentBadReply)
    );
}

#[test]
fn assurance_is_enclave_app_bound() {
    let (key, _, _) = opened();
    assert_eq!(key.assurance(), Assurance::EnclaveAppBound);
    assert_eq!(key.assurance().as_str(), "enclave-app-bound");
}

#[test]
fn debug_shows_the_device_id_only() {
    let (key, _, soft) = opened();
    let d = format!("{key:?}");
    assert!(d.starts_with("EnclaveKey {"), "{d}");
    assert!(d.contains(&soft.device_id()), "{d}");
    assert!(d.ends_with(".. }"), "{d}");
    assert!(!d.contains("transport"), "{d}");
    assert!(!d.contains("verifying"), "{d}");
}

#[test]
fn every_key_error_message_is_the_plans_fixed_text() {
    let cases = [
        (
            KeyError::AgentUnsupported,
            "the Secure Enclave key needs pp-agent, which runs on macOS 14 or later only",
        ),
        (
            KeyError::AgentUnavailable,
            "pp-agent is not reachable: it is not installed or not running, or it and this pp do not accept each other's code signature",
        ),
        (
            KeyError::AgentTimeout,
            "pp-agent did not answer within 10 seconds",
        ),
        (
            KeyError::AgentNoKey,
            "pp-agent holds no device key; run pp enrol",
        ),
        (
            KeyError::AgentKeyExists,
            "pp-agent already holds a device key",
        ),
        (
            KeyError::AgentRefused,
            "pp-agent refused to sign this request",
        ),
        (
            KeyError::AgentFailed,
            "pp-agent could not use the Secure Enclave key",
        ),
        (KeyError::AgentBadReply, "pp-agent sent a malformed answer"),
    ];
    for (e, text) in cases {
        assert_eq!(e.to_string(), text, "{e:?}");
    }
}

#[test]
fn unsupported_agent_answers_agent_unsupported_for_all_three_calls() {
    let a = UnsupportedAgent;
    assert_eq!(a.public_key(), Err(KeyError::AgentUnsupported));
    assert_eq!(a.create_key(), Err(KeyError::AgentUnsupported));
    assert_eq!(a.sign(b"base"), Err(KeyError::AgentUnsupported));
    for r in [
        EnclaveKey::open(Box::new(UnsupportedAgent)).err(),
        EnclaveKey::create(Box::new(UnsupportedAgent)).err(),
        EnclaveKey::open_or_create(Box::new(UnsupportedAgent)).err(),
    ] {
        assert_eq!(r, Some(KeyError::AgentUnsupported));
    }
}

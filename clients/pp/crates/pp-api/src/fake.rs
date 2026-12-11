// SPDX-License-Identifier: BUSL-1.1
//! A scriptable fake `DeviceApi` server (feature `fake`; tests only, never in the shipped binary).
//!
//! [`FakeDeviceApi`] is the server side of PROTOCOL.md §9 and §13 in memory. Every call goes
//! through [`FakeDeviceApi::handle`], which applies the exact-target, method, query and size rules,
//! verifies the RFC 9421 signature with `pp-sign`'s reference verifier and a [`NonceStore`],
//! parses the body strictly (unknown and duplicate members are `invalid_request`), enforces
//! ownership (another device's approval is `not_found`), recomputes `requestDigest` from the
//! binding with `pp-core`, and seals released values with `pp-hpke`'s `seal_value`. Every call is
//! recorded.
//!
//! Each fake holds its own release-signing key (card G1, plan E5): the completed `enrol/status`
//! answer carries it ([`FakeDeviceApi::server_key`]), and every `release` response is signed with
//! it over `info ‖ values` (PROTOCOL.md §11.5), unless a [`Tamper`] script says otherwise.
//!
//! Approvals follow an [`ApprovalScript`]: approve, deny, expire, fail, vanish or never decide
//! after N polls, refuse `create` or `release` with any code, or return a tampered release.
//! [`FakeDeviceApi::respond_once`] replaces one answer with arbitrary (hostile) bytes.
//!
//! Use it in process with [`FakeDeviceApi::client`] (the real client and its response validation
//! over an in-memory transport), or over HTTP on `127.0.0.1` with [`FakeServer::start`].

use std::collections::{HashMap, VecDeque};
use std::io::Read as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::json;
use zeroize::Zeroizing;

use pp_core::binding::CoreBinding;
use pp_core::wire::{decode_b64url, encode_b64url};
use pp_hpke::{release_info, release_signature_message, seal_value, value_aad};
use pp_sign::{
    Clock, DeviceKey, NonceStore, OsRng, ReceivedRequest, Rng, SoftwareKey, SystemClock,
    VerifyError, WINDOW_SECONDS, device_id, validate_public_key, verify_request,
};

use crate::client::{HttpDeviceApi, Incoming, Outgoing, ServerUrl, Transport};
use crate::error::{ApiError, Unexpected};
use crate::wire::{
    ApprovalState, CancelApprovalRequest, CreateApprovalRequest, CreateRefusal, EmptyRequest,
    Endpoint, EnrolRefusal, EnrolRequest, GetApprovalRequest, Platform, REQUEST_MAX, RESPONSE_MAX,
    ReleaseRefusal, ReleaseRequest, ServerKey, USER_CODE_ALPHABET, WAIT_MS_MAX, format_rfc3339,
    is_approval_id,
};

/// The authority a new fake serves (PROTOCOL.md test host; never a real tenant).
pub const DEFAULT_AUTHORITY: &str = "approve-test.invalid";
/// The fixed action the fake returns; pp never prints it (PROTOCOL.md §14.1).
pub const FAKE_ACTION: &str = "Run a command (fake approval server)";

// ---------------------------------------------------------------------------------------------
// Scripts
// ---------------------------------------------------------------------------------------------

/// How `approvals` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateScript {
    Pending,
    NotEnrolled,
    CoolingDown(u64),
    RateLimited(u64),
    SessionLocked(u64),
    Refused(CreateRefusal),
}

/// What a pending approval becomes after `after_polls` pending polls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Deny,
    Expire,
    Fail,
    /// `approvals/get` starts answering `not_found`.
    Vanish,
    /// Stays pending (until its `expiresAt` passes on the fake's clock).
    Never,
}

/// A deliberately broken `release` response (the §11.4 checks must refuse each).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tamper {
    /// One bit of the first value's `ct` is flipped.
    FlipCiphertext,
    /// The last value is left out.
    MissingValue,
    /// A value for an unrequested name is added.
    ExtraValue,
    /// The first value appears twice.
    DuplicateName,
    /// The first value is sealed as 7 bytes (so `ct` is 23 bytes).
    ShortValue,
    /// The first value is sealed with the `aad` of another field.
    WrongAad,
    /// Every value is sealed with the `info` of another approval.
    WrongInfo,
    /// The first value is sealed with a NUL byte appended.
    ContainsNul,
    /// No `serverSignature` (card G1).
    Unsigned,
    /// Signed by a key other than the one returned at enrolment.
    SignedByAnotherKey,
    /// Values sealed for this approval, signature over the `info` of another approval.
    SignedForAnotherApproval,
    /// Signed, then the first value is replaced by one an interceptor sealed to `recipientKey`
    /// with the right `info` and `aad` (it opens; only the signature catches it).
    SubstitutedAfterSigning,
    /// One bit of the signature flipped.
    FlipSignature,
}

/// The value [`Tamper::SubstitutedAfterSigning`] puts in place of the first one.
pub const SUBSTITUTED_VALUE: &[u8] = b"attacker-substituted-value";

/// The script for one approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalScript {
    pub create: CreateScript,
    pub decision: Decision,
    /// Polls answered `pending` before the decision.
    pub after_polls: u32,
    /// `retryAfterSeconds` on pending polls.
    pub poll_retry_after: Option<u64>,
    /// How long a pending poll is held (at most `waitMs`), like a real long poll.
    pub hold: Duration,
    /// Refusals answered, in order, before `release` succeeds. Only success redeems the grant.
    pub release_refusals: Vec<(ReleaseRefusal, Option<u64>)>,
    pub tamper: Option<Tamper>,
    /// `expiresAt` = creation + this.
    pub ttl_seconds: u64,
}

impl Default for ApprovalScript {
    fn default() -> Self {
        ApprovalScript {
            create: CreateScript::Pending,
            decision: Decision::Approve,
            after_polls: 0,
            poll_retry_after: None,
            hold: Duration::ZERO,
            release_refusals: Vec::new(),
            tamper: None,
            ttl_seconds: 300,
        }
    }
}

impl ApprovalScript {
    fn deciding(decision: Decision) -> Self {
        ApprovalScript {
            decision,
            ..ApprovalScript::default()
        }
    }
    /// Approved on the first poll.
    pub fn approve() -> Self {
        Self::deciding(Decision::Approve)
    }
    /// Denied on the first poll.
    pub fn deny() -> Self {
        Self::deciding(Decision::Deny)
    }
    /// Expired on the first poll.
    pub fn expire() -> Self {
        Self::deciding(Decision::Expire)
    }
    /// Failed on the first poll.
    pub fn fail() -> Self {
        Self::deciding(Decision::Fail)
    }
    /// `not_found` from the first poll.
    pub fn vanish() -> Self {
        Self::deciding(Decision::Vanish)
    }
    /// Never decided.
    pub fn never() -> Self {
        Self::deciding(Decision::Never)
    }
    /// `approvals` answers `create` instead of creating an approval.
    pub fn refuse_create(create: CreateScript) -> Self {
        ApprovalScript {
            create,
            ..ApprovalScript::default()
        }
    }
    /// The decision comes after `n` pending polls.
    pub fn after(mut self, n: u32) -> Self {
        self.after_polls = n;
        self
    }
    /// Pending polls carry `retryAfterSeconds`.
    pub fn poll_retry_after(mut self, s: u64) -> Self {
        self.poll_retry_after = Some(s);
        self
    }
    /// Pending polls are held this long (at most `waitMs`).
    pub fn hold(mut self, d: Duration) -> Self {
        self.hold = d;
        self
    }
    /// `release` is refused once with `code` (more calls queue more refusals).
    pub fn refuse_release(mut self, code: ReleaseRefusal, retry_after: Option<u64>) -> Self {
        self.release_refusals.push((code, retry_after));
        self
    }
    /// `release` answers with a tampered response.
    pub fn tamper(mut self, t: Tamper) -> Self {
        self.tamper = Some(t);
        self
    }
    /// `expiresAt` = creation + `s`.
    pub fn ttl(mut self, s: u64) -> Self {
        self.ttl_seconds = s;
        self
    }
}

/// How `enrol` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolCreate {
    Pending,
    RateLimited(u64),
    Refused(EnrolRefusal),
}

/// What a pending enrolment becomes after `after_polls` pending `enrol/status` polls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolDecision {
    Enrol,
    Expire,
    Never,
}

/// The enrolment script (the same for every key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrolScript {
    pub create: EnrolCreate,
    pub decision: EnrolDecision,
    pub after_polls: u32,
    pub poll_after_seconds: u64,
}

impl Default for EnrolScript {
    fn default() -> Self {
        EnrolScript {
            create: EnrolCreate::Pending,
            decision: EnrolDecision::Enrol,
            after_polls: 0,
            poll_after_seconds: 5,
        }
    }
}

/// A raw response that replaces the next answer for its endpoint (after signature verification,
/// with no state change).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scripted {
    pub endpoint: Endpoint,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

// ---------------------------------------------------------------------------------------------
// Requests, responses and records
// ---------------------------------------------------------------------------------------------

/// A request as the fake receives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeRequest {
    pub method: String,
    /// The raw request target, query included.
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl FakeRequest {
    /// A `POST` to `target`.
    pub fn post(target: &str, headers: Vec<(String, String)>, body: Vec<u8>) -> FakeRequest {
        FakeRequest {
            method: "POST".into(),
            target: target.into(),
            headers,
            body,
        }
    }
}

/// The fake's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl FakeResponse {
    /// The body as JSON (`Null` if it is not JSON).
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

/// One call the fake received. Request bodies carry no secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCall {
    pub target: String,
    pub endpoint: Option<Endpoint>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// `None` for `hello` and for requests refused before verification; else the verifier's
    /// result (the `keyid`, or the error).
    pub verified: Option<Result<String, VerifyError>>,
    pub status: u16,
}

impl RecordedCall {
    /// The first header named `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

// ---------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------

struct Device {
    public_key: [u8; 65],
    revoked: bool,
}

struct PendingEnrol {
    public_key: [u8; 65],
    polls: u32,
    expires_at: u64,
}

struct Approval {
    owner: String,
    binding: CoreBinding,
    request_digest: String,
    recipient_key: String,
    state: ApprovalState,
    polls: u32,
    expires_at: u64,
    redeemed: bool,
    script: ApprovalScript,
}

struct State {
    authority: String,
    server_key: Arc<SoftwareKey>,
    clock: Arc<dyn Clock + Send + Sync>,
    nonces: NonceStore,
    devices: HashMap<String, Device>,
    pending: HashMap<String, PendingEnrol>,
    enrol_script: EnrolScript,
    approvals: HashMap<String, Approval>,
    scripts: VecDeque<ApprovalScript>,
    default_script: ApprovalScript,
    vault: HashMap<(String, String), Zeroizing<Vec<u8>>>,
    overrides: VecDeque<Scripted>,
    calls: Vec<RecordedCall>,
}

/// The fake server. Clones share state.
#[derive(Clone)]
pub struct FakeDeviceApi {
    inner: Arc<Mutex<State>>,
}

impl std::fmt::Debug for FakeDeviceApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeDeviceApi(<state>)")
    }
}

impl Default for FakeDeviceApi {
    fn default() -> Self {
        FakeDeviceApi::new()
    }
}

fn http_json(status: u16, v: serde_json::Value) -> FakeResponse {
    FakeResponse {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: serde_json::to_vec(&v).unwrap_or_default(),
    }
}

fn ok(v: serde_json::Value) -> FakeResponse {
    http_json(200, v)
}

fn error(status: u16, code: &str) -> FakeResponse {
    http_json(status, json!({ "error": code }))
}

fn unauthorized(reason: &str) -> FakeResponse {
    http_json(401, json!({ "error": "unauthorized", "reason": reason }))
}

fn invalid_request() -> FakeResponse {
    error(400, "invalid_request")
}

fn strict<T: DeserializeOwned>(body: &[u8]) -> Option<T> {
    serde_json::from_slice(body).ok()
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    // Tests only: if the OS RNG fails the bytes stay zero, which still fits every grammar.
    let _ = getrandom::fill(&mut b);
    b
}

fn new_approval_id() -> String {
    // 16 random bytes, base64url: 21 free characters then one of [AQgw] (PROTOCOL.md §13.1).
    encode_b64url(&random_bytes::<16>())
}

fn new_user_code() -> String {
    random_bytes::<8>()
        .iter()
        .map(|b| char::from(USER_CODE_ALPHABET[usize::from(*b) % USER_CODE_ALPHABET.len()]))
        .collect()
}

impl FakeDeviceApi {
    /// A fake serving [`DEFAULT_AUTHORITY`] on the system clock.
    pub fn new() -> FakeDeviceApi {
        FakeDeviceApi::with_clock(DEFAULT_AUTHORITY, Arc::new(SystemClock))
    }

    /// A fake serving `authority` on `clock`.
    pub fn with_clock(authority: &str, clock: Arc<dyn Clock + Send + Sync>) -> FakeDeviceApi {
        FakeDeviceApi {
            inner: Arc::new(Mutex::new(State {
                authority: authority.to_owned(),
                // Tests only: a fake whose RNG fails cannot sign anything, so this panics early.
                server_key: Arc::new(SoftwareKey::generate(&OsRng).expect("server key")),
                clock,
                nonces: NonceStore::new(),
                devices: HashMap::new(),
                pending: HashMap::new(),
                enrol_script: EnrolScript::default(),
                approvals: HashMap::new(),
                scripts: VecDeque::new(),
                default_script: ApprovalScript::default(),
                vault: HashMap::new(),
                overrides: VecDeque::new(),
                calls: Vec::new(),
            })),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The release-signing key the completed `enrol/status` answer carries.
    pub fn server_key(&self) -> ServerKey {
        let public = self.state().server_key.public_key();
        // A SoftwareKey's public key is always a valid point.
        ServerKey::from_public_key(&public).unwrap_or_else(|| unreachable!())
    }

    /// The authority the verifier uses (the configured one, never the `Host` header).
    pub fn authority(&self) -> String {
        self.state().authority.clone()
    }

    pub(crate) fn set_authority(&self, authority: &str) {
        authority.clone_into(&mut self.state().authority);
    }

    /// Enrols `public_key`; returns its device id.
    pub fn enrol_device(&self, public_key: &[u8; 65]) -> String {
        let id = device_id(public_key).unwrap_or_default();
        let mut s = self.state();
        s.pending.remove(&id);
        s.devices.insert(
            id.clone(),
            Device {
                public_key: *public_key,
                revoked: false,
            },
        );
        id
    }

    /// Records `public_key` as pending enrolment (as if `enrol` had been called).
    pub fn add_pending_enrolment(&self, public_key: &[u8; 65]) -> String {
        let id = device_id(public_key).unwrap_or_default();
        let mut s = self.state();
        let expires_at = s.clock.now_unix() + 600;
        s.pending.insert(
            id.clone(),
            PendingEnrol {
                public_key: *public_key,
                polls: 0,
                expires_at,
            },
        );
        id
    }

    /// Marks an enrolled device revoked (HTTP 403 on every signed call).
    pub fn revoke(&self, device_id: &str) {
        if let Some(d) = self.state().devices.get_mut(device_id) {
            d.revoked = true;
        }
    }

    /// Whether `device_id` is enrolled.
    pub fn is_enrolled(&self, device_id: &str) -> bool {
        self.state().devices.contains_key(device_id)
    }

    /// Stores the value `release` seals for `vault://<reference>/<field>`.
    pub fn vault_entry(&self, reference: &str, field: &str, value: &[u8]) {
        self.state().vault.insert(
            (reference.to_owned(), field.to_owned()),
            Zeroizing::new(value.to_vec()),
        );
    }

    /// The script for the next approval created (FIFO; then the default script).
    pub fn push_script(&self, script: ApprovalScript) {
        self.state().scripts.push_back(script);
    }

    /// The script for approvals with no queued script.
    pub fn set_default_script(&self, script: ApprovalScript) {
        self.state().default_script = script;
    }

    /// The enrolment script.
    pub fn set_enrol_script(&self, script: EnrolScript) {
        self.state().enrol_script = script;
    }

    /// The next call to `endpoint` (after verification) gets exactly `status` and `body`.
    pub fn respond_once(&self, endpoint: Endpoint, status: u16, body: impl Into<Vec<u8>>) {
        self.respond_with(Scripted {
            endpoint,
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.into(),
        });
    }

    /// Queues an arbitrary raw response.
    pub fn respond_with(&self, scripted: Scripted) {
        self.state().overrides.push_back(scripted);
    }

    /// Inserts an approval with id `id` for `binding` (owner: `binding.device_id()`), as if
    /// created and then driven to `state`.
    pub fn seed_approval(
        &self,
        id: &str,
        binding: &CoreBinding,
        state: ApprovalState,
        redeemed: bool,
    ) {
        let request_digest = pp_core::digest::request_digest_hex(binding).unwrap_or_default();
        let mut s = self.state();
        let expires_at = s.clock.now_unix() + 300;
        s.approvals.insert(
            id.to_owned(),
            Approval {
                owner: binding.device_id().to_owned(),
                binding: binding.clone(),
                request_digest,
                recipient_key: encode_b64url(binding.recipient_key()),
                state,
                polls: 0,
                expires_at,
                redeemed,
                script: ApprovalScript::never(),
            },
        );
    }

    /// The current state of approval `id`.
    pub fn approval_state(&self, id: &str) -> Option<ApprovalState> {
        self.state().approvals.get(id).map(|a| a.state)
    }

    /// Whether approval `id`'s grant was redeemed.
    pub fn is_redeemed(&self, id: &str) -> bool {
        self.state().approvals.get(id).is_some_and(|a| a.redeemed)
    }

    /// Every call received, in order.
    pub fn calls(&self) -> Vec<RecordedCall> {
        self.state().calls.clone()
    }

    /// The number of calls received for `endpoint`.
    pub fn call_count(&self, endpoint: Endpoint) -> usize {
        self.state()
            .calls
            .iter()
            .filter(|c| c.endpoint == Some(endpoint))
            .count()
    }

    /// The real client over an in-memory transport to this fake, signing with `key`. The
    /// authority is the fake's.
    pub fn client(
        &self,
        key: Arc<dyn DeviceKey>,
        clock: Arc<dyn Clock + Send + Sync>,
        rng: Arc<dyn Rng + Send + Sync>,
    ) -> HttpDeviceApi {
        let server = ServerUrl::in_process(&self.authority());
        HttpDeviceApi::with_transport(server, key, clock, rng, Box::new(InProcess(self.clone())))
    }

    /// Serves one request. A held long poll sleeps without holding the state lock.
    pub fn handle(&self, req: &FakeRequest) -> FakeResponse {
        let (response, hold) = {
            let mut s = self.state();
            let (endpoint, verified, response, hold) = s.handle(req);
            s.calls.push(RecordedCall {
                target: req.target.clone(),
                endpoint,
                headers: req.headers.clone(),
                body: req.body.clone(),
                verified,
                status: response.status,
            });
            (response, hold)
        };
        if !hold.is_zero() {
            std::thread::sleep(hold);
        }
        response
    }
}

type Handled = (
    Option<Endpoint>,
    Option<Result<String, VerifyError>>,
    FakeResponse,
    Duration,
);

impl State {
    fn handle(&mut self, req: &FakeRequest) -> Handled {
        let (path, query) = match req.target.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (req.target.as_str(), None),
        };
        let Some(endpoint) = Endpoint::from_path(path) else {
            return (None, None, error(404, "not_found"), Duration::ZERO);
        };
        let early = if req.method != "POST" {
            Some(error(405, "method_not_allowed"))
        } else if query.is_some() {
            Some(invalid_request())
        } else if req.body.len() > REQUEST_MAX {
            Some(error(413, "too_large"))
        } else {
            None
        };
        if let Some(r) = early {
            return (Some(endpoint), None, r, Duration::ZERO);
        }

        if endpoint == Endpoint::Hello {
            if strict::<EmptyRequest>(&req.body).is_none() {
                return (Some(endpoint), None, invalid_request(), Duration::ZERO);
            }
            let r = self.take_override(endpoint).unwrap_or_else(|| {
                ok(json!({ "contract": 1, "minContract": 1, "features": ["pp-v1"] }))
            });
            return (Some(endpoint), None, r, Duration::ZERO);
        }

        // For enrol the key comes from the body (proof of possession, §13.3).
        let enrol_key = if endpoint == Endpoint::Enrol {
            let Some(body) = strict::<EnrolRequest>(&req.body) else {
                return (Some(endpoint), None, invalid_request(), Duration::ZERO);
            };
            let Some(pk) =
                decode_b64url(&body.public_key).and_then(|b| validate_public_key(&b).ok())
            else {
                return (Some(endpoint), None, invalid_request(), Duration::ZERO);
            };
            Some(pk)
        } else {
            None
        };

        let now = self.clock.now_unix();
        let headers: Vec<(&str, &str)> = req
            .headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let received = ReceivedRequest {
            method: &req.method,
            authority: &self.authority,
            path,
            query,
            headers: &headers,
            body: &req.body,
        };
        let devices = &self.devices;
        let pending = &self.pending;
        let nonces = &mut self.nonces;
        let lookup = |keyid: &str| -> Option<[u8; 65]> {
            match endpoint {
                Endpoint::Enrol => enrol_key,
                Endpoint::EnrolStatus => devices
                    .get(keyid)
                    .map(|d| d.public_key)
                    .or_else(|| pending.get(keyid).map(|p| p.public_key)),
                _ => devices.get(keyid).map(|d| d.public_key),
            }
        };
        let result = verify_request(lookup, now, WINDOW_SECONDS, &received, |k, n, until| {
            nonces.seen(now, k, n, until)
        });
        let keyid = match result {
            Ok(k) => k.as_str().to_owned(),
            Err(e) => {
                let r = match e {
                    VerifyError::NotFound => error(404, "not_found"),
                    VerifyError::MethodNotAllowed => error(405, "method_not_allowed"),
                    VerifyError::QueryNotAllowed => invalid_request(),
                    VerifyError::Stale => unauthorized("stale"),
                    VerifyError::UnknownKey if endpoint != Endpoint::Enrol => {
                        unauthorized("unknown_device")
                    }
                    _ => unauthorized("invalid_signature"),
                };
                return (Some(endpoint), Some(Err(e)), r, Duration::ZERO);
            }
        };
        let verified = Some(Ok(keyid.clone()));
        if endpoint != Endpoint::Enrol && self.devices.get(&keyid).is_some_and(|d| d.revoked) {
            return (
                Some(endpoint),
                verified,
                error(403, "revoked"),
                Duration::ZERO,
            );
        }
        if let Some(r) = self.take_override(endpoint) {
            return (Some(endpoint), verified, r, Duration::ZERO);
        }
        let (r, hold) = match endpoint {
            Endpoint::Hello => (invalid_request(), Duration::ZERO),
            Endpoint::Enrol => (self.enrol(&keyid, &req.body, now), Duration::ZERO),
            Endpoint::EnrolStatus => (self.enrol_status(&keyid, &req.body, now), Duration::ZERO),
            Endpoint::Approvals => (self.create(&keyid, &req.body, now), Duration::ZERO),
            Endpoint::ApprovalsGet => self.get(&keyid, &req.body, now),
            Endpoint::ApprovalsCancel => (self.cancel(&keyid, &req.body), Duration::ZERO),
            Endpoint::Release => (self.release(&keyid, &req.body), Duration::ZERO),
        };
        (Some(endpoint), verified, r, hold)
    }

    fn take_override(&mut self, endpoint: Endpoint) -> Option<FakeResponse> {
        let i = self.overrides.iter().position(|o| o.endpoint == endpoint)?;
        let o = self.overrides.remove(i)?;
        Some(FakeResponse {
            status: o.status,
            headers: o.headers,
            body: o.body,
        })
    }

    fn enrol(&mut self, keyid: &str, body: &[u8], now: u64) -> FakeResponse {
        let Some(req) = strict::<EnrolRequest>(body) else {
            return invalid_request();
        };
        let valid = pp_core::display::is_device_name(&req.name)
            && pp_core::display::Assurance::parse(&req.assurance).is_some()
            && Platform::parse(&req.platform).is_some();
        if !valid {
            return ok(json!({ "status": "refused", "code": EnrolRefusal::InvalidRequest.code() }));
        }
        if self.devices.contains_key(keyid) {
            return ok(json!({ "status": "refused", "code": EnrolRefusal::Policy.code() }));
        }
        match self.enrol_script.create {
            EnrolCreate::RateLimited(n) => {
                ok(json!({ "status": "rate_limited", "retryAfterSeconds": n }))
            }
            EnrolCreate::Refused(c) => ok(json!({ "status": "refused", "code": c.code() })),
            EnrolCreate::Pending => {
                let Some(public_key) =
                    decode_b64url(&req.public_key).and_then(|b| validate_public_key(&b).ok())
                else {
                    return invalid_request();
                };
                // A repeat while pending issues a new code (the old one is invalid).
                let expires_at = now + 600;
                self.pending.insert(
                    keyid.to_owned(),
                    PendingEnrol {
                        public_key,
                        polls: 0,
                        expires_at,
                    },
                );
                ok(json!({
                    "status": "pending",
                    "userCode": new_user_code(),
                    "expiresAt": format_rfc3339(expires_at),
                    "pollAfterSeconds": self.enrol_script.poll_after_seconds,
                }))
            }
        }
    }

    fn enrol_status(&mut self, keyid: &str, body: &[u8], now: u64) -> FakeResponse {
        if strict::<EmptyRequest>(body).is_none() {
            return invalid_request();
        }
        if self.devices.contains_key(keyid) {
            return self.enrolled();
        }
        let script = self.enrol_script;
        let Some(p) = self.pending.get_mut(keyid) else {
            return unauthorized("unknown_device");
        };
        p.polls += 1;
        let decided = p.polls > script.after_polls;
        let status = if now > p.expires_at || (decided && script.decision == EnrolDecision::Expire)
        {
            "expired"
        } else if decided && script.decision == EnrolDecision::Enrol {
            "enrolled"
        } else {
            "pending"
        };
        if status == "enrolled" {
            let public_key = p.public_key;
            self.pending.remove(keyid);
            self.devices.insert(
                keyid.to_owned(),
                Device {
                    public_key,
                    revoked: false,
                },
            );
            return self.enrolled();
        }
        ok(json!({ "status": status }))
    }

    /// `{ status: "enrolled", serverKey, serverKeyId }` (PROTOCOL.md §13.4).
    fn enrolled(&self) -> FakeResponse {
        let public = self.server_key.public_key();
        ok(json!({
            "status": "enrolled",
            "serverKey": encode_b64url(&public),
            "serverKeyId": pp_sign::server_key_id(&public).unwrap_or_default(),
        }))
    }

    fn create(&mut self, keyid: &str, body: &[u8], now: u64) -> FakeResponse {
        let Some(req) = strict::<CreateApprovalRequest>(body) else {
            return invalid_request();
        };
        let refused = |code: &str| ok(json!({ "status": "refused", "code": code }));
        if req.binding.device_id != keyid {
            return refused("invalid_request");
        }
        let Ok(binding) = req.binding.into_core() else {
            return refused("invalid_request");
        };
        let digest = pp_core::digest::request_digest_hex(&binding).unwrap_or_default();
        if digest != req.request_digest {
            return refused("digest_mismatch");
        }
        if binding
            .pass_env()
            .iter()
            .any(|n| pp_core::childenv::is_code_loading(n))
        {
            return refused("policy");
        }
        let script = self
            .scripts
            .pop_front()
            .unwrap_or_else(|| self.default_script.clone());
        match script.create {
            CreateScript::Pending => {}
            CreateScript::NotEnrolled => {
                return ok(json!({
                    "status": "not_enrolled",
                    "enrolUrl": format!("https://{}/enrol", self.authority),
                }));
            }
            CreateScript::CoolingDown(n) => {
                return ok(json!({ "status": "cooling_down", "retryAfterSeconds": n }));
            }
            CreateScript::RateLimited(n) => {
                return ok(json!({ "status": "rate_limited", "retryAfterSeconds": n }));
            }
            CreateScript::SessionLocked(n) => {
                return ok(json!({ "status": "session_locked", "retryAfterSeconds": n }));
            }
            CreateScript::Refused(c) => return refused(c.code()),
        }
        let id = new_approval_id();
        let expires_at = now + script.ttl_seconds;
        let recipient_key = encode_b64url(binding.recipient_key());
        self.approvals.insert(
            id.clone(),
            Approval {
                owner: keyid.to_owned(),
                binding,
                request_digest: digest,
                recipient_key,
                state: ApprovalState::Pending,
                polls: 0,
                expires_at,
                redeemed: false,
                script,
            },
        );
        ok(json!({
            "status": "pending",
            "approvalId": id,
            "action": FAKE_ACTION,
            "expiresAt": format_rfc3339(expires_at),
            "tier": 2,
            "url": format!("https://{}/a/{}", self.authority, id),
            "notified": 1,
        }))
    }

    /// The approval `id` if it exists and belongs to `keyid` (§13.1 ownership).
    fn owned(&mut self, keyid: &str, id: &str) -> Option<&mut Approval> {
        self.approvals.get_mut(id).filter(|a| a.owner == keyid)
    }

    fn get(&mut self, keyid: &str, body: &[u8], now: u64) -> (FakeResponse, Duration) {
        let Some(req) = strict::<GetApprovalRequest>(body) else {
            return (invalid_request(), Duration::ZERO);
        };
        if !is_approval_id(&req.approval_id) || req.wait_ms > WAIT_MS_MAX {
            return (invalid_request(), Duration::ZERO);
        }
        let Some(a) = self.owned(keyid, &req.approval_id) else {
            return (ok(json!({ "status": "not_found" })), Duration::ZERO);
        };
        if a.state == ApprovalState::Pending {
            a.polls += 1;
            if a.polls > a.script.after_polls {
                a.state = match a.script.decision {
                    Decision::Approve => ApprovalState::Approved,
                    Decision::Deny => ApprovalState::Denied,
                    Decision::Expire => ApprovalState::Expired,
                    Decision::Fail => ApprovalState::Failed,
                    Decision::Vanish => ApprovalState::NotFound,
                    Decision::Never => ApprovalState::Pending,
                };
            }
            if a.state == ApprovalState::Pending && now >= a.expires_at {
                a.state = ApprovalState::Expired;
            }
        }
        if a.state == ApprovalState::NotFound {
            // Vanished: gone for every endpoint from now on, release included.
            self.approvals.remove(&req.approval_id);
            return (ok(json!({ "status": "not_found" })), Duration::ZERO);
        }
        if a.state != ApprovalState::Pending {
            return (ok(json!({ "status": a.state.as_str() })), Duration::ZERO);
        }
        let mut v = json!({ "status": "pending", "expiresAt": format_rfc3339(a.expires_at) });
        if let Some(n) = a.script.poll_retry_after {
            v["retryAfterSeconds"] = json!(n);
        }
        let hold = a
            .script
            .hold
            .min(Duration::from_millis(u64::from(req.wait_ms)));
        (ok(v), hold)
    }

    fn cancel(&mut self, keyid: &str, body: &[u8]) -> FakeResponse {
        let Some(req) = strict::<CancelApprovalRequest>(body) else {
            return invalid_request();
        };
        if !is_approval_id(&req.approval_id) {
            return invalid_request();
        }
        let Some(a) = self.owned(keyid, &req.approval_id) else {
            return ok(json!({ "status": "not_found" }));
        };
        if a.state == ApprovalState::Pending {
            a.state = ApprovalState::Cancelled;
        }
        ok(json!({ "status": a.state.as_str() }))
    }

    fn release(&mut self, keyid: &str, body: &[u8]) -> FakeResponse {
        let Some(req) = strict::<ReleaseRequest>(body) else {
            return invalid_request();
        };
        if !is_approval_id(&req.approval_id) {
            return invalid_request();
        }
        let refuse = |code: ReleaseRefusal, retry: Option<u64>| {
            let mut v = json!({ "ok": false, "code": code.code() });
            if let Some(n) = retry {
                v["retryAfterSeconds"] = json!(n);
            }
            ok(v)
        };
        let vault = &self.vault;
        let Some(a) = self
            .approvals
            .get_mut(&req.approval_id)
            .filter(|a| a.owner == keyid)
        else {
            return refuse(ReleaseRefusal::NotFound, None);
        };
        if a.state != ApprovalState::Approved
            || a.redeemed
            || a.request_digest != req.request_digest
            || a.recipient_key != req.recipient_key
        {
            return refuse(ReleaseRefusal::NoGrant, None);
        }
        if !a.script.release_refusals.is_empty() {
            let (code, retry) = a.script.release_refusals.remove(0);
            return refuse(code, retry);
        }
        let mut plain: Vec<(&pp_core::binding::Mapping, Zeroizing<Vec<u8>>)> = Vec::new();
        for m in a.binding.env() {
            // As the real vault (`pickField`): a missing entry or field is `not_found`.
            let Some(v) = vault.get(&(m.reference.clone(), m.field.clone())) else {
                return refuse(ReleaseRefusal::NotFound, None);
            };
            if v.len() < pp_hpke::VALUE_MIN {
                return refuse(ReleaseRefusal::TooShort, None);
            }
            plain.push((m, Zeroizing::new(v.to_vec())));
        }
        let Some(mut body) = seal_all(a, &req.approval_id, plain, &self.server_key) else {
            return error(503, "unavailable");
        };
        a.redeemed = true;
        body["ok"] = json!(true);
        body["leaseSeconds"] = json!(600);
        ok(body)
    }
}

/// The server's signature over `values` (PROTOCOL.md §11.5), base64url.
fn sign_release(
    key: &SoftwareKey,
    info: &[u8],
    values: &[(String, String, Vec<u8>)],
) -> Option<String> {
    let decoded: Vec<(String, Vec<u8>, Vec<u8>)> = values
        .iter()
        .map(|(n, enc, ct)| Some((n.clone(), decode_b64url(enc)?, ct.clone())))
        .collect::<Option<_>>()?;
    let refs: Vec<(&str, &[u8], &[u8])> = decoded
        .iter()
        .map(|(n, e, c)| (n.as_str(), e.as_slice(), c.as_slice()))
        .collect();
    let message = release_signature_message(info, &refs).ok()?;
    Some(encode_b64url(&key.sign(&message).ok()?))
}

/// Seals and signs every value for approval `a`, applying its tamper script. Returns the body's
/// `values` and `serverSignature` members.
fn seal_all(
    a: &Approval,
    approval_id: &str,
    mut plain: Vec<(&pp_core::binding::Mapping, Zeroizing<Vec<u8>>)>,
    server_key: &SoftwareKey,
) -> Option<serde_json::Value> {
    let tamper = a.script.tamper;
    let info_id = if tamper == Some(Tamper::WrongInfo) {
        "AAAAAAAAAAAAAAAAAAAAAA"
    } else {
        approval_id
    };
    let info = release_info(&a.owner, info_id, &a.request_digest).ok()?;
    let rk = a.binding.recipient_key();
    if let Some(first) = plain.first_mut() {
        match tamper {
            Some(Tamper::ShortValue) => first.1.truncate(7),
            Some(Tamper::ContainsNul) => first.1.push(0),
            _ => {}
        }
    }
    let mut out: Vec<(String, String, Vec<u8>)> = Vec::new();
    for (i, (m, value)) in plain.iter().enumerate() {
        let field = if i == 0 && tamper == Some(Tamper::WrongAad) {
            format!("{}x", m.field)
        } else {
            m.field.clone()
        };
        let aad = value_aad(&m.name, &m.reference, m.version.as_deref(), &field).ok()?;
        let sealed = seal_value(rk, &info, &aad, value).ok()?;
        out.push((m.name.clone(), encode_b64url(&sealed.enc), sealed.ct));
    }
    match tamper {
        Some(Tamper::FlipCiphertext) => {
            if let Some(b) = out.first_mut().and_then(|v| v.2.first_mut()) {
                *b ^= 0x01;
            }
        }
        Some(Tamper::MissingValue) => {
            out.pop();
        }
        Some(Tamper::ExtraValue) => {
            if let Some(v) = out.first().cloned() {
                out.push(("PP_FAKE_EXTRA".into(), v.1, v.2));
            }
        }
        Some(Tamper::DuplicateName) => {
            if let Some(v) = out.first().cloned() {
                out.push(v);
            }
        }
        _ => {}
    }
    // Card G1: the server signs exactly what it sends, under the genuine `info`.
    let genuine = release_info(&a.owner, approval_id, &a.request_digest).ok()?;
    let signature = match tamper {
        Some(Tamper::Unsigned) => None,
        Some(Tamper::SignedByAnotherKey) => {
            let other = SoftwareKey::generate(&OsRng).ok()?;
            sign_release(&other, &genuine, &out)
        }
        Some(Tamper::SignedForAnotherApproval) => {
            let other = release_info(&a.owner, "AAAAAAAAAAAAAAAAAAAAAA", &a.request_digest).ok()?;
            sign_release(server_key, &other, &out)
        }
        _ => sign_release(server_key, &genuine, &out),
    };
    let signature = match (tamper, signature) {
        (Some(Tamper::FlipSignature), Some(sig)) => {
            let mut raw = decode_b64url(&sig)?;
            *raw.get_mut(40)? ^= 0x01;
            Some(encode_b64url(&raw))
        }
        (_, sig) => sig,
    };
    if tamper == Some(Tamper::SubstitutedAfterSigning) {
        // An interceptor seals its own value to this run's recipient key, for the first
        // variable, with everything public: the real info and aad.
        let (m, _) = plain.first()?;
        let aad = value_aad(&m.name, &m.reference, m.version.as_deref(), &m.field).ok()?;
        let sealed = seal_value(rk, &genuine, &aad, SUBSTITUTED_VALUE).ok()?;
        let first = out.iter_mut().find(|v| v.0 == m.name)?;
        first.1 = encode_b64url(&sealed.enc);
        first.2 = sealed.ct;
    }
    let values: Vec<serde_json::Value> = out
        .into_iter()
        .map(|(name, enc, ct)| json!({ "name": name, "enc": enc, "ct": encode_b64url(&ct) }))
        .collect();
    let mut body = json!({ "values": values });
    if let Some(sig) = signature {
        body["serverSignature"] = json!(sig);
    }
    Some(body)
}

// ---------------------------------------------------------------------------------------------
// Transports
// ---------------------------------------------------------------------------------------------

/// The in-memory transport behind [`FakeDeviceApi::client`].
struct InProcess(FakeDeviceApi);

impl Transport for InProcess {
    fn send(&self, req: &Outgoing<'_>) -> Result<Incoming, ApiError> {
        let r = self.0.handle(&FakeRequest::post(
            req.endpoint.path(),
            req.headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), v.clone()))
                .collect(),
            req.body.to_vec(),
        ));
        if r.body.len() > RESPONSE_MAX {
            return Err(ApiError::Unexpected(Unexpected::TooLarge));
        }
        Ok(Incoming {
            status: r.status,
            body: r.body,
        })
    }
}

/// The fake served over HTTP on `127.0.0.1` (an ephemeral port). Dropping it stops the server.
pub struct FakeServer {
    addr: SocketAddr,
    server: Arc<tiny_http::Server>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for FakeServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeServer")
            .field("addr", &self.addr)
            .finish()
    }
}

impl FakeServer {
    /// Binds `127.0.0.1:0`, points `fake`'s authority at the bound `127.0.0.1:<port>`, and serves
    /// each request on its own thread.
    pub fn start(fake: FakeDeviceApi) -> std::io::Result<(SocketAddr, FakeServer)> {
        let server = tiny_http::Server::http("127.0.0.1:0").map_err(std::io::Error::other)?;
        let addr = server
            .server_addr()
            .to_ip()
            .ok_or_else(|| std::io::Error::other("not an IP listener"))?;
        fake.set_authority(&format!("127.0.0.1:{}", addr.port()));
        let server = Arc::new(server);
        let s = Arc::clone(&server);
        let thread = std::thread::spawn(move || {
            while let Ok(rq) = s.recv() {
                let fake = fake.clone();
                std::thread::spawn(move || serve_one(&fake, rq));
            }
        });
        Ok((
            addr,
            FakeServer {
                addr,
                server,
                thread: Some(thread),
            },
        ))
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// `http://127.0.0.1:<port>`.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The client configuration for this server.
    pub fn server_url(&self) -> ServerUrl {
        // Tests only: a loopback origin with an ephemeral port always parses in a `fake` build;
        // there is deliberately no fallback to any other origin.
        ServerUrl::parse(&self.url()).expect("the fake server's loopback origin parses")
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.server.unblock();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn serve_one(fake: &FakeDeviceApi, mut rq: tiny_http::Request) {
    let mut body = Vec::new();
    // Read one byte past the limit so that an oversize body is seen as such (PROTOCOL.md §13.9).
    let _ = rq
        .as_reader()
        .take(REQUEST_MAX as u64 + 1)
        .read_to_end(&mut body);
    let req = FakeRequest {
        method: rq.method().as_str().to_owned(),
        target: rq.url().to_owned(),
        headers: rq
            .headers()
            .iter()
            .map(|h| {
                (
                    h.field.as_str().as_str().to_owned(),
                    h.value.as_str().to_owned(),
                )
            })
            .collect(),
        body,
    };
    let r = fake.handle(&req);
    let mut response = tiny_http::Response::from_data(r.body).with_status_code(r.status);
    for (n, v) in &r.headers {
        if let Ok(h) = tiny_http::Header::from_bytes(n.as_bytes(), v.as_bytes()) {
            response.add_header(h);
        }
    }
    let _ = rq.respond(response);
}

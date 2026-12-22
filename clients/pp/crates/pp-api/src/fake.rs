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
//! after N polls, refuse `create`, `release` or `sign` with any code, or return a tampered release.
//!
//! The sign targets (PROTOCOL.md §13.10, §13.11) are served too: `approvals/sign` reads `sign`
//! strictly, recomputes `requestDigest` with its own implementation of plan SB10
//! ([`sign_request_digest`], pinned by `sign-request.json`), refuses an algorithm outside the
//! contract list and runs the structural §6.4 checks it can without a host-key verifier (bind
//! count and forwarding flags, unique session ids, the key's type, SSHSIG magic, an origin with
//! userinfo). `sign` redeems the `once` grant and answers [`fake_signature`]: a blob of the right
//! algorithm and length that is not a real signature (pp checks only those, plan SB24). A sign
//! grant never releases and a release grant never signs (D14). [`FakeDeviceApi::set_signing`]
//! turns both targets into 404, as a server that cannot sign.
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
use pp_core::lp::Writer;
use pp_core::wire::{decode_b64url, encode_b64url};
use pp_hpke::{release_info, release_signature_message, seal_value, value_aad};
use pp_sign::{
    Clock, DeviceKey, NonceStore, OsRng, ReceivedRequest, Rng, SoftwareKey, SystemClock,
    VerifyError, WINDOW_SECONDS, content_digest, device_id, validate_public_key, verify_request,
};

use crate::client::{HttpDeviceApi, Incoming, Outgoing, ServerUrl, Transport};
use crate::error::{ApiError, Unexpected};
use crate::wire::{
    ApprovalState, CancelApprovalRequest, CreateApprovalRequest, CreateRefusal,
    CreateSignApprovalRequest, EmptyRequest, Endpoint, EnrolRefusal, EnrolRequest,
    GetApprovalRequest, INTENT_CONTRACT, Platform, RESPONSE_MAX, REVIEW_CONTENT_MAX,
    REVIEW_MAX_ARGUMENTS, REVIEW_MAX_FILES, REVIEW_MAX_IMPORTS, REVIEW_MAX_INLINE,
    REVIEW_MAX_REMOTE, REVIEW_MAX_UNRESOLVED, REVIEW_PATH_MAX, REVIEW_TARGET_MAX, ReleaseRefusal,
    ReleaseRequest, ReviewBinding, ReviewKind, ReviewRole, SIGNATURE_LENGTHS, ServerKey,
    SignRefusal, SignRequest, USER_CODE_ALPHABET, WAIT_MS_MAX, WireReview, WireSign,
    format_rfc3339, is_approval_id,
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
    /// Refusals answered, in order, before `sign` succeeds. Only success redeems the grant.
    pub sign_refusals: Vec<(SignRefusal, Option<u64>)>,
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
            sign_refusals: Vec::new(),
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
    /// `sign` is refused once with `code` (more calls queue more refusals).
    pub fn refuse_sign(mut self, code: SignRefusal, retry_after: Option<u64>) -> Self {
        self.sign_refusals.push((code, retry_after));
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

/// The contract a current server answers in `hello` (protocol revision 3, the stated intent and
/// the review member).
pub const CURRENT_CONTRACT: u64 = 3;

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

/// What an approval grants: a release of a binding's values, or one signature (D14).
enum Grant {
    Release {
        binding: CoreBinding,
        recipient_key: String,
    },
    Sign(WireSign),
}

struct Approval {
    owner: String,
    grant: Grant,
    request_digest: String,
    state: ApprovalState,
    polls: u32,
    expires_at: u64,
    redeemed: bool,
    script: ApprovalScript,
    /// Revision 3: the review member the approval was created with.
    review: Option<WireReview>,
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
    /// Whether the sign targets are served (else 404, as a server that cannot sign).
    signing: bool,
    /// How long each `approvals/sign` answer is held after the call is recorded.
    sign_create_hold: Duration,
    /// The `contract` that `hello` answers (minContract is always 1).
    contract: u64,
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
                signing: true,
                sign_create_hold: Duration::ZERO,
                contract: CURRENT_CONTRACT,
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

    /// Whether `approvals/sign` and `sign` are served (the default) or answer 404 after
    /// verification, as a server that cannot sign (PROTOCOL.md §13.1).
    pub fn set_signing(&self, enabled: bool) {
        self.state().signing = enabled;
    }

    /// The `contract` that `hello` answers: [`CURRENT_CONTRACT`] by default, 1 to stand in for a
    /// server from before `--no-masking`, 2 for one from before the intent (PROTOCOL.md §13.2).
    /// minContract stays 1. Below 3 the fake also refuses `binding.intent` and `review` as
    /// unknown members (HTTP 400 `invalid_request`), as such a server does.
    pub fn set_contract(&self, contract: u64) {
        self.state().contract = contract;
    }

    /// Holds every `approvals/sign` answer for `d` after the call is recorded, so a test can look
    /// at the agent while the server has not answered yet.
    pub fn hold_sign_create(&self, d: Duration) {
        self.state().sign_create_hold = d;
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
                grant: Grant::Release {
                    binding: binding.clone(),
                    recipient_key: encode_b64url(binding.recipient_key()),
                },
                request_digest,
                state,
                polls: 0,
                expires_at,
                redeemed,
                script: ApprovalScript::never(),
                review: None,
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

    /// The review member approval `id` was created with (revision 3), if any.
    pub fn approval_review(&self, id: &str) -> Option<WireReview> {
        self.state()
            .approvals
            .get(id)
            .and_then(|a| a.review.clone())
    }

    /// The stated intent of approval `id`'s binding (revision 3), if any.
    pub fn approval_intent(&self, id: &str) -> Option<String> {
        self.state().approvals.get(id).and_then(|a| match &a.grant {
            Grant::Release { binding, .. } => binding.intent().map(str::to_owned),
            Grant::Sign(_) => None,
        })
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
        } else if req.body.len() > endpoint.request_max() {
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
            let contract = self.contract;
            let r = self.take_override(endpoint).unwrap_or_else(|| {
                ok(json!({ "contract": contract, "minContract": 1, "features": ["pp-v1"] }))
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
            Endpoint::SignApproval | Endpoint::Sign if !self.signing => {
                (error(404, "not_found"), Duration::ZERO)
            }
            Endpoint::SignApproval => (
                self.create_sign(&keyid, &req.body, now),
                self.sign_create_hold,
            ),
            Endpoint::Sign => (self.sign(&keyid, &req.body), Duration::ZERO),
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
        // A server before revision 3 does not know either member.
        if self.contract < INTENT_CONTRACT && (req.review.is_some() || req.binding.intent.is_some())
        {
            return invalid_request();
        }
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
        // Revision 3 (plan SR-D3, SR-D8): the intent and the review member go together, and the
        // member must recompute the bound script digestInput.
        if binding.intent().is_some() != req.review.is_some() {
            return refused("invalid_request");
        }
        if let Some(review) = &req.review
            && !review_matches_binding(review, &binding)
        {
            return refused("invalid_request");
        }
        let review = req.review;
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
                grant: Grant::Release {
                    binding,
                    recipient_key,
                },
                request_digest: digest,
                state: ApprovalState::Pending,
                polls: 0,
                expires_at,
                redeemed: false,
                script,
                review,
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
        let Grant::Release {
            binding,
            recipient_key,
        } = &a.grant
        else {
            // A signing grant is never spent as a release (D14).
            return refuse(ReleaseRefusal::NoGrant, None);
        };
        if a.state != ApprovalState::Approved
            || a.redeemed
            || a.request_digest != req.request_digest
            || *recipient_key != req.recipient_key
        {
            return refuse(ReleaseRefusal::NoGrant, None);
        }
        let binding = binding.clone();
        if !a.script.release_refusals.is_empty() {
            let (code, retry) = a.script.release_refusals.remove(0);
            return refuse(code, retry);
        }
        let mut plain: Vec<(&pp_core::binding::Mapping, Zeroizing<Vec<u8>>)> = Vec::new();
        for m in binding.env() {
            // As the real vault (`pickField`): a missing entry or field is `not_found`.
            let Some(v) = vault.get(&(m.reference.clone(), m.field.clone())) else {
                return refuse(ReleaseRefusal::NotFound, None);
            };
            if v.len() < pp_hpke::VALUE_MIN {
                return refuse(ReleaseRefusal::TooShort, None);
            }
            plain.push((m, Zeroizing::new(v.to_vec())));
        }
        let Some(mut body) = seal_all(a, &binding, &req.approval_id, plain, &self.server_key)
        else {
            return error(503, "unavailable");
        };
        a.redeemed = true;
        body["ok"] = json!(true);
        body["leaseSeconds"] = json!(600);
        ok(body)
    }

    /// `approvals/sign` (PROTOCOL.md §13.10): strict read, digest, algorithm, structural checks,
    /// then the script, as `approvals`.
    fn create_sign(&mut self, keyid: &str, body: &[u8], now: u64) -> FakeResponse {
        let refused = |code: &str| ok(json!({ "status": "refused", "code": code }));
        let Some(req) = strict::<CreateSignApprovalRequest>(body) else {
            return refused("invalid_request");
        };
        let decoded = match decode_sign(&req.sign) {
            Ok(d) => d,
            Err(code) => return refused(code),
        };
        if sign_request_digest(&req.sign, keyid).as_deref() != Some(req.request_digest.as_str()) {
            return refused("digest_mismatch");
        }
        if !SIGNATURE_LENGTHS
            .iter()
            .any(|(a, _)| *a == req.sign.algorithm)
        {
            return refused("algorithm_not_allowed");
        }
        if let Err(code) = check_sign(&req.sign, &decoded) {
            return refused(code);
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
        self.approvals.insert(
            id.clone(),
            Approval {
                owner: keyid.to_owned(),
                grant: Grant::Sign(req.sign),
                request_digest: req.request_digest,
                state: ApprovalState::Pending,
                polls: 0,
                expires_at,
                redeemed: false,
                script,
                review: None,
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

    /// `sign` (PROTOCOL.md §13.11): ownership, then the grant must be this exact signing request,
    /// approved and not yet redeemed; scripted refusals first; success redeems it.
    fn sign(&mut self, keyid: &str, body: &[u8]) -> FakeResponse {
        let Some(req) = strict::<SignRequest>(body) else {
            return invalid_request();
        };
        if !is_approval_id(&req.approval_id) {
            return invalid_request();
        }
        let refuse = |code: SignRefusal, retry: Option<u64>| {
            let mut v = json!({ "ok": false, "code": code.code() });
            if let Some(n) = retry {
                v["retryAfterSeconds"] = json!(n);
            }
            ok(v)
        };
        let Some(a) = self.owned(keyid, &req.approval_id) else {
            return refuse(SignRefusal::NotFound, None);
        };
        // A release grant is never spent as a signature (D14).
        let Grant::Sign(approved) = &a.grant else {
            return refuse(SignRefusal::NoGrant, None);
        };
        if a.state != ApprovalState::Approved
            || a.redeemed
            || a.request_digest != req.request_digest
            || *approved != req.sign
        {
            return refuse(SignRefusal::NoGrant, None);
        }
        if !a.script.sign_refusals.is_empty() {
            let (code, retry) = a.script.sign_refusals.remove(0);
            return refuse(code, retry);
        }
        let Some(data) = decode_b64url(&approved.data) else {
            return refuse(SignRefusal::BadData, None);
        };
        let signature = fake_signature(&approved.algorithm, &data);
        a.redeemed = true;
        ok(json!({ "ok": true, "signature": encode_b64url(&signature) }))
    }
}

/// One bind, decoded.
struct DecodedBind {
    host_key: Vec<u8>,
    session_id: Vec<u8>,
    signature: Vec<u8>,
    forwarding: bool,
}

/// The fields of a `sign` member, decoded.
struct DecodedSign {
    public_key: Vec<u8>,
    data: Vec<u8>,
    binds: Vec<DecodedBind>,
    message: Option<Vec<u8>>,
}

/// The strict reader's half of PROTOCOL.md §6.4: refs and version by grammar, `login` and
/// `sshsig` exactly as `purpose` says, every byte field canonical base64url (`invalid_request`);
/// caps and the bind count (`bad_data`).
fn decode_sign(sign: &WireSign) -> Result<DecodedSign, &'static str> {
    const INVALID: &str = "invalid_request";
    const BAD: &str = "bad_data";
    if !pp_core::envfile::is_ref(&sign.entry_ref)
        || sign
            .entry_version
            .as_deref()
            .is_some_and(|v| !pp_core::binding::is_version(v))
    {
        return Err(INVALID);
    }
    let b = |t: &str| decode_b64url(t).ok_or(INVALID);
    let public_key = b(&sign.public_key)?;
    let data = b(&sign.data)?;
    let (binds, message, data_max) = match (sign.purpose.as_str(), &sign.login, &sign.sshsig) {
        ("login", Some(login), None) => {
            let mut binds = Vec::new();
            for x in &login.binds {
                binds.push(DecodedBind {
                    host_key: b(&x.host_key)?,
                    session_id: b(&x.session_id)?,
                    signature: b(&x.signature)?,
                    forwarding: x.forwarding,
                });
            }
            (binds, None, 65_536)
        }
        ("sshsig", None, Some(s)) => match (&s.message, &s.binds) {
            // hash-only (SB28a): no repo; the connection's binds, if any (1..8 when present)
            (None, binds) => {
                if s.repo.is_some() {
                    return Err(INVALID);
                }
                let mut out = Vec::new();
                for x in binds.iter().flatten() {
                    out.push(DecodedBind {
                        host_key: b(&x.host_key)?,
                        session_id: b(&x.session_id)?,
                        signature: b(&x.signature)?,
                        forwarding: x.forwarding,
                    });
                }
                if binds.as_ref().is_some_and(|v| !(1..=8).contains(&v.len())) {
                    return Err(BAD);
                }
                (out, None, 1024)
            }
            (Some(m), None) => (Vec::new(), Some(b(m)?), 1024),
            (Some(_), Some(_)) => return Err(INVALID),
        },
        _ => return Err(INVALID),
    };
    let binds_ok = binds.iter().all(|x| {
        !x.host_key.is_empty()
            && x.host_key.len() <= 4096
            && (1..=128).contains(&x.session_id.len())
            && x.signature.len() <= 4096
    });
    if public_key.len() > 2048
        || data.len() > data_max
        || message.as_ref().is_some_and(|m| m.len() > 1_048_576)
        || (sign.purpose == "login" && !(1..=8).contains(&binds.len()))
        || !binds_ok
    {
        return Err(BAD);
    }
    Ok(DecodedSign {
        public_key,
        data,
        binds,
        message,
    })
}

/// The first SSH string of `blob` (a key blob's type name).
fn ssh_string(blob: &[u8]) -> Option<&[u8]> {
    let (len, rest) = blob.split_first_chunk::<4>()?;
    rest.get(..usize::try_from(u32::from_be_bytes(*len)).ok()?)
}

/// Whether `origin` carries userinfo as the contract's `isCleanOrigin` reads it (plan SB29a): in
/// URL form (`scheme:` and one or more slashes, any letter case, or scheme-relative `//`), an `@`
/// before the first `/` of the authority; in any other form, a `:` before its first `@`.
fn has_userinfo(origin: &str) -> bool {
    let b = origin.as_bytes();
    let prefix = if b.starts_with(b"//") {
        Some(0)
    } else if b.first().is_some_and(u8::is_ascii_alphabetic) {
        let scheme = 1 + b[1..]
            .iter()
            .take_while(|&&c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-'))
            .count();
        (b.get(scheme) == Some(&b':') && b.get(scheme + 1) == Some(&b'/')).then_some(scheme + 1)
    } else {
        None
    };
    match prefix {
        Some(p) => {
            let rest = origin[p..].trim_start_matches('/');
            rest[..rest.find('/').unwrap_or(rest.len())].contains('@')
        }
        None => origin.find('@').is_some_and(|i| origin[..i].contains(':')),
    }
}

/// The §6.4 checks the fake can run without a host-key verifier: the key's type is the
/// algorithm; unique session ids; for a login, the last bind not forwarding and every earlier
/// one forwarding; for a hash-only SSHSIG, every bind forwarding; for an SSHSIG, the magic, and
/// a repo with an absolute root and no userinfo in its origin. Anything else is `bad_data`.
fn check_sign(sign: &WireSign, d: &DecodedSign) -> Result<(), &'static str> {
    const BAD: &str = "bad_data";
    if ssh_string(&d.public_key) != Some(sign.algorithm.as_bytes()) {
        return Err(BAD);
    }
    let mut ids: Vec<&[u8]> = d.binds.iter().map(|b| b.session_id.as_slice()).collect();
    ids.sort_unstable();
    ids.dedup();
    if ids.len() != d.binds.len() {
        return Err(BAD);
    }
    if sign.purpose == "login" {
        if let Some((last, earlier)) = d.binds.split_last()
            && (last.forwarding || earlier.iter().any(|b| !b.forwarding))
        {
            return Err(BAD);
        }
    } else if d.binds.iter().any(|b| !b.forwarding) {
        // a hash-only SSHSIG's binds are all forwarding hops (SB28a)
        return Err(BAD);
    }
    if sign.purpose == "sshsig" && !d.data.starts_with(b"SSHSIG") {
        return Err(BAD);
    }
    if d.message.is_some()
        && let Some(repo) = sign.sshsig.as_ref().and_then(|s| s.repo.as_ref())
    {
        let text_ok =
            |t: &str| !t.is_empty() && t.len() <= 1024 && !t.chars().any(char::is_control);
        if !repo.root.starts_with('/')
            || !text_ok(&repo.root)
            || repo
                .origin
                .as_deref()
                .is_some_and(|o| !text_ok(o) || has_userinfo(o))
        {
            return Err(BAD);
        }
    }
    Ok(())
}

/// Lower-case hex SHA-256, through `pp-sign`'s `Content-Digest` (the fake's only SHA-256 without
/// a new dependency): `sha-256=:<standard base64>:`.
fn sha256_hex(bytes: &[u8]) -> Option<String> {
    let header = content_digest(bytes);
    let b64 = header.strip_prefix("sha-256=:")?.strip_suffix(':')?;
    let url: String = b64
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    Some(pp_core::hex::encode(&decode_b64url(&url)?))
}

/// The fake's own `requestDigest` of a sign request for `device_id` (plan SB10, PROTOCOL.md
/// §6.4), written independently of `pp-ssh` and pinned by `testdata/sign-request.json`. `None`
/// when a byte field is not canonical base64url or `login`/`sshsig` do not match `purpose`.
pub fn sign_request_digest(sign: &WireSign, device_id: &str) -> Option<String> {
    let b = |t: &str| decode_b64url(t);
    let mut w = Writer::new();
    w.lp("papers-please-pp-sign-request-v1")
        .lp(device_id)
        .lp(&sign.entry_ref)
        .opt(sign.entry_version.as_deref().map(str::as_bytes))
        .lp(b(&sign.public_key)?)
        .lp(&sign.algorithm)
        .lp(&sign.purpose)
        .lp(b(&sign.data)?);
    match (sign.purpose.as_str(), &sign.login, &sign.sshsig) {
        ("login", Some(login), None) => {
            w.count(login.binds.len());
            for x in &login.binds {
                w.lp(b(&x.host_key)?)
                    .lp(b(&x.session_id)?)
                    .lp(b(&x.signature)?)
                    .byte(u8::from(x.forwarding));
            }
        }
        ("sshsig", None, Some(s)) if s.message.is_none() => {
            // hash-only (SB28a): LP("") ‖ U8(2) ‖ U32(n) ‖ binds…
            let binds = s.binds.as_deref().unwrap_or_default();
            w.lp(b"").byte(2).count(binds.len());
            for x in binds {
                w.lp(b(&x.host_key)?)
                    .lp(b(&x.session_id)?)
                    .lp(b(&x.signature)?)
                    .byte(u8::from(x.forwarding));
            }
        }
        ("sshsig", None, Some(s)) => {
            w.lp(b(s.message.as_deref()?)?);
            match &s.repo {
                None => {
                    w.byte(0);
                }
                Some(r) => {
                    w.byte(1)
                        .lp(&r.root)
                        .opt(r.origin.as_deref().map(str::as_bytes));
                }
            }
        }
        _ => return None,
    }
    sha256_hex(&w.finish().ok()?)
}

/// The blob the fake answers `sign` with: `string algorithm ‖ string signature`, the signature
/// of the algorithm's length (PROTOCOL.md §13.11), filled from SHA-256 of `data`. Not a
/// signature; deterministic, so a test can expect it.
pub fn fake_signature(algorithm: &str, data: &[u8]) -> Vec<u8> {
    let len = SIGNATURE_LENGTHS
        .iter()
        .find(|(a, _)| *a == algorithm)
        .map_or(64, |(_, n)| *n);
    let seed = sha256_hex(data).unwrap_or_default().into_bytes();
    let sig: Vec<u8> = seed.iter().copied().cycle().take(len).collect();
    let mut out = Vec::with_capacity(len + algorithm.len() + 8);
    for field in [algorithm.as_bytes(), sig.as_slice()] {
        out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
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
    binding: &CoreBinding,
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
    let rk = binding.recipient_key();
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
    // Read one byte past the target's limit so that an oversize body is seen as such
    // (PROTOCOL.md §13.9).
    let max = Endpoint::from_path(rq.url().split('?').next().unwrap_or_default())
        .map_or(crate::wire::REQUEST_MAX, Endpoint::request_max);
    let _ = rq.as_reader().take(max as u64 + 1).read_to_end(&mut body);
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

// ---------------------------------------------------------------------------------------------
// The review member, as the server reads it (protocol revision 3, plan SR-D6 to SR-D8, SR-D32)
// ---------------------------------------------------------------------------------------------
//
// The fake's own port of the reference reader (`testdata/gen/lib/script-v2.mjs`, `readReview`),
// pinned by `script-digest-v2.json` and `wire/approvals-v3.json`. Test code only: the client never
// reads a review member.

/// Domain of the script provider's version 2 `digestInput`.
const SCRIPT_V2_DOMAIN: &str = "papers-please-ctx-script-v2";
/// Files up to this size are bound by content (PROTOCOL.md §10.3).
const SCRIPT_CONTENT_LIMIT: u64 = 256 * 1024 * 1024;
/// The first bytes classified.
const CLASSIFY_PREFIX: usize = 8192;
/// Executable headers: ELF, Mach-O (32/64, both byte orders), fat Mach-O (32/64).
const MAGICS: [[u8; 4]; 7] = [
    [0x7f, 0x45, 0x4c, 0x46],
    [0xfe, 0xed, 0xfa, 0xce],
    [0xfe, 0xed, 0xfa, 0xcf],
    [0xce, 0xfa, 0xed, 0xfe],
    [0xcf, 0xfa, 0xed, 0xfe],
    [0xca, 0xfe, 0xba, 0xbe],
    [0xca, 0xfe, 0xba, 0xbf],
];

/// A file's kind from its bytes (plan SR-D31): an executable header is binary, else a `#!`
/// start is text, else a NUL in the first 8 KiB is binary, else text.
fn classify_content(bytes: &[u8]) -> &'static str {
    if MAGICS.iter().any(|m| bytes.starts_with(m)) {
        return "binary";
    }
    if bytes.starts_with(b"#!") {
        return "text";
    }
    if bytes[..bytes.len().min(CLASSIFY_PREFIX)].contains(&0) {
        "binary"
    } else {
        "text"
    }
}

/// One decoded record.
struct ParsedFile {
    path: Vec<u8>,
    real: Vec<u8>,
    role: ReviewRole,
    size: u64,
    x: bool,
    kind: ReviewKind,
    binding: ReviewBinding,
    sha256: Option<[u8; 32]>,
}

/// A decoded, canonical review member.
struct ParsedReview {
    files: Vec<ParsedFile>,
    inline: Vec<u32>,
    unresolved: Vec<(Vec<u8>, &'static str)>,
    remote: Vec<(Vec<u8>, u32, &'static str, String)>,
}

fn role_byte(r: ReviewRole) -> u8 {
    match r {
        ReviewRole::Program => 0,
        ReviewRole::Argument => 1,
        ReviewRole::Import => 2,
    }
}

fn b64(s: &str) -> Result<Vec<u8>, &'static str> {
    decode_b64url(s).ok_or("bad base64url")
}

fn is_size(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let canonical = !b.is_empty()
        && b.len() <= 20
        && b.iter().all(u8::is_ascii_digit)
        && (b[0] != b'0' || b.len() == 1);
    if canonical { s.parse().ok() } else { None }
}

fn is_path(p: &[u8]) -> bool {
    (1..=REVIEW_PATH_MAX).contains(&p.len())
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Reads and checks a member for a command of `argc` words: list caps first (before any path or
/// content is base64-decoded; serde has already parsed the records, which only the body cap
/// bounds here, so a server must not copy this shape), then each record and its content, then
/// canonical order and bounds.
fn parse_review(review: &WireReview, argc: usize) -> Result<ParsedReview, &'static str> {
    if review.files.is_empty() || review.files.len() > REVIEW_MAX_FILES {
        return Err("review: file count");
    }
    if review.inline.len() > REVIEW_MAX_INLINE {
        return Err("inline: over 16");
    }
    if review.unresolved.len() > REVIEW_MAX_UNRESOLVED {
        return Err("unresolved: over 64");
    }
    if review.remote.len() > REVIEW_MAX_REMOTE {
        return Err("remote: over 64");
    }
    let mut total = 0usize;
    let mut files = Vec::with_capacity(review.files.len());
    for r in &review.files {
        let size = is_size(&r.size).ok_or("review: size")?;
        let want = if r.binding == ReviewBinding::Unreadable {
            ReviewBinding::Unreadable
        } else if size <= SCRIPT_CONTENT_LIMIT {
            ReviewBinding::Content
        } else {
            ReviewBinding::Over
        };
        if r.binding != want {
            return Err("review: binding does not match size");
        }
        if (r.binding == ReviewBinding::Content) != r.sha256.is_some() {
            return Err("review: sha256 iff bound by content");
        }
        let sha256 = match &r.sha256 {
            Some(h) => Some(hex32(h).ok_or("review: sha256")?),
            None => None,
        };
        let path = b64(&r.path)?;
        let real = b64(&r.real)?;
        if let Some(c) = &r.content {
            if r.kind != ReviewKind::Text || r.binding != ReviewBinding::Content {
                return Err("review: content only for a text file bound by content");
            }
            // Checked on the encoded length before decoding.
            if total + c.len() * 3 / 4 > REVIEW_CONTENT_MAX {
                return Err("review: content over 1 MiB in total");
            }
            let bytes = b64(c)?;
            total += bytes.len();
            if bytes.len() as u64 != size {
                return Err("review: content size");
            }
            if Some(pp_core::digest::sha256(&bytes)) != sha256 {
                return Err("review: content does not match its sha256");
            }
            if classify_content(&bytes) != "text" {
                return Err("review: content classifies as binary");
            }
        }
        files.push(ParsedFile {
            path,
            real,
            role: r.role,
            size,
            x: r.x,
            kind: r.kind,
            binding: r.binding,
            sha256,
        });
    }
    let mut unresolved = Vec::with_capacity(review.unresolved.len());
    for u in &review.unresolved {
        unresolved.push((b64(&u.path)?, u.why.as_str()));
    }
    let mut remote = Vec::with_capacity(review.remote.len());
    for r in &review.remote {
        remote.push((b64(&r.file)?, r.line, r.kind.as_str(), r.target.clone()));
    }
    let parsed = ParsedReview {
        files,
        inline: review.inline.clone(),
        unresolved,
        remote,
    };
    check_canonical(&parsed, argc)?;
    Ok(parsed)
}

fn check_canonical(c: &ParsedReview, argc: usize) -> Result<(), &'static str> {
    let f = &c.files;
    if f.first().map(|x| x.role) != Some(ReviewRole::Program) {
        return Err("files: the program comes first");
    }
    let (mut programs, mut arguments, mut imports) = (0, 0, 0);
    for (i, r) in f.iter().enumerate() {
        if i > 0 && role_byte(r.role) < role_byte(f[i - 1].role) {
            return Err("files: roles out of order");
        }
        match r.role {
            ReviewRole::Program => programs += 1,
            ReviewRole::Argument => arguments += 1,
            ReviewRole::Import => imports += 1,
        }
        if !is_path(&r.path) {
            return Err("files: bad path");
        }
        if r.real.len() > REVIEW_PATH_MAX {
            return Err("files: bad real");
        }
        if i > 0
            && r.role != ReviewRole::Program
            && r.role == f[i - 1].role
            && f[i - 1].path >= r.path
        {
            return Err("files: not sorted or duplicate");
        }
    }
    if programs != 1 {
        return Err("files: one program");
    }
    if arguments > REVIEW_MAX_ARGUMENTS {
        return Err("files: over 255 arguments");
    }
    if imports > REVIEW_MAX_IMPORTS {
        return Err("files: over 32 imports");
    }
    for (i, r) in f.iter().enumerate() {
        if f[..i].iter().any(|x| x.path == r.path) {
            return Err("files: a path repeats an earlier one");
        }
    }
    for (i, &n) in c.inline.iter().enumerate() {
        if n < 1 || n as usize >= argc {
            return Err("inline: index outside 1..argc-1");
        }
        if i > 0 && c.inline[i - 1] >= n {
            return Err("inline: not ascending or duplicate");
        }
    }
    for (i, u) in c.unresolved.iter().enumerate() {
        if !is_path(&u.0) {
            return Err("unresolved: bad path");
        }
        if i > 0
            && (&c.unresolved[i - 1].0, c.unresolved[i - 1].1.as_bytes()) >= (&u.0, u.1.as_bytes())
        {
            return Err("unresolved: not sorted or duplicate");
        }
    }
    for (i, r) in c.remote.iter().enumerate() {
        if !is_path(&r.0) {
            return Err("remote: bad file");
        }
        if !f.iter().any(|x| x.path == r.0) {
            return Err("remote: file not in the set");
        }
        if r.1 < 1 {
            return Err("remote: bad line");
        }
        if !pp_core::binding::is_clean_ascii(&r.3) || r.3.len() > REVIEW_TARGET_MAX {
            return Err("remote: bad target");
        }
        if i > 0 {
            let p = &c.remote[i - 1];
            if (&p.0, p.1, p.2.as_bytes(), p.3.as_bytes())
                >= (&r.0, r.1, r.2.as_bytes(), r.3.as_bytes())
            {
                return Err("remote: not sorted or duplicate");
            }
        }
    }
    Ok(())
}

/// `digestInput` of a canonical member (plan SR-D6).
fn review_digest_input(c: &ParsedReview) -> [u8; 32] {
    let mut w = Writer::new();
    w.lp(SCRIPT_V2_DOMAIN).count(c.files.len());
    for f in &c.files {
        w.lp(&f.path)
            .lp(&f.real)
            .byte(role_byte(f.role))
            .byte(if f.x { 0x04 } else { 0x01 })
            .u64(f.size)
            .byte(match f.kind {
                ReviewKind::Binary => 0x00,
                ReviewKind::Text => 0x01,
            });
        // The tag comes from the binding (the reference's `scriptBinding`): an unreadable file
        // is 0x02 whatever its size. parse_review guarantees sha256 iff bound by content.
        match (f.binding, f.sha256) {
            (ReviewBinding::Content, Some(h)) => {
                w.byte(0x01).lp(h);
            }
            (ReviewBinding::Over, _) => {
                w.byte(0x00);
            }
            _ => {
                w.byte(0x02);
            }
        }
    }
    w.count(c.inline.len());
    for n in &c.inline {
        w.u32(*n);
    }
    w.count(c.unresolved.len());
    for (path, why) in &c.unresolved {
        w.lp(path).lp(why);
    }
    w.count(c.remote.len());
    for (file, line, kind, target) in &c.remote {
        w.lp(file).u32(*line).lp(kind).lp(target);
    }
    // Bounded inputs: every length fits a U32.
    pp_core::digest::sha256(&w.finish().unwrap_or_default())
}

/// The argument paths of a binding: each `argv[1..]` element as given when absolute, else
/// `cwd + "/" + element`.
fn argument_paths(b: &CoreBinding) -> Vec<Vec<u8>> {
    b.argv()
        .iter()
        .skip(1)
        .map(|a| {
            if a.starts_with('/') {
                a.as_bytes().to_vec()
            } else {
                format!("{}/{a}", b.cwd()).into_bytes()
            }
        })
        .collect()
}

/// What the server does with a review member and its binding: reads it, checks the program
/// record is `binding.program` and every argument record an argv path, and rebuilds
/// `digestInput` (the caller compares it with the binding's script entry). Fixed reasons only.
fn read_review(review: &WireReview, b: &CoreBinding) -> Result<[u8; 32], &'static str> {
    let parsed = parse_review(review, b.argv().len())?;
    if parsed.files[0].path != b.program().as_bytes() {
        return Err("review: the program record is not binding.program");
    }
    let args = argument_paths(b);
    if parsed
        .files
        .iter()
        .any(|f| f.role == ReviewRole::Argument && !args.contains(&f.path))
    {
        return Err("review: an argument record is not an argv path");
    }
    Ok(review_digest_input(&parsed))
}

/// Whether `review` reads and recomputes the binding's `script` entry's `digestInput` (SR-D8).
fn review_matches_binding(review: &WireReview, b: &CoreBinding) -> bool {
    let Ok(digest) = read_review(review, b) else {
        return false;
    };
    b.context().iter().any(|c| {
        c.name == "script"
            && matches!(&c.outcome, pp_core::binding::ContextOutcome::Collected { digest_input, .. }
                if digest_input.as_slice() == digest)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(fake: &FakeDeviceApi) -> serde_json::Value {
        let r = fake.handle(&FakeRequest::post(
            "/device/v1/hello",
            vec![("content-type".into(), "application/json".into())],
            b"{}".to_vec(),
        ));
        assert_eq!(r.status, 200);
        r.json()
    }

    /// Protocol revision 3 (PROTOCOL.md §13.2): the fake answers as a current server, contract 3
    /// with minContract 1.
    #[test]
    fn the_fakes_hello_answers_contract_3_and_min_contract_1() {
        assert_eq!(
            hello(&FakeDeviceApi::new()),
            json!({ "contract": 3, "minContract": 1, "features": ["pp-v1"] })
        );
    }

    /// `set_contract` lets a test stand in for an older server (contract 1 cannot take
    /// `--no-masking`, contract 2 cannot take an intent); minContract stays 1.
    #[test]
    fn set_contract_changes_the_contract_the_fakes_hello_answers() {
        let fake = FakeDeviceApi::new();
        fake.set_contract(1);
        assert_eq!(
            hello(&fake),
            json!({ "contract": 1, "minContract": 1, "features": ["pp-v1"] })
        );
        fake.set_contract(2);
        assert_eq!(hello(&fake)["contract"], 2);
    }

    fn vectors(name: &str) -> serde_json::Value {
        let path = format!("{}/../../testdata/{name}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_slice(&std::fs::read(path).expect("vector")).expect("json")
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn v3_binding() -> (CoreBinding, crate::wire::WireReview) {
        let v = vectors("wire/approvals-v3.json");
        let body = &v["request"]["body"];
        let wb: pp_core::wire::WireBinding =
            serde_json::from_value(body["binding"].clone()).expect("binding");
        (
            wb.into_core().expect("valid"),
            serde_json::from_value(body["review"].clone()).expect("review"),
        )
    }

    /// The fake's own version 2 digest (plan SR-D6) reproduces every built case of
    /// `script-digest-v2.json`, from the records the review member would carry.
    #[test]
    fn the_fakes_v2_digest_reproduces_every_vector_case() {
        let v = vectors("script-digest-v2.json");
        let mut n = 0;
        for case in v["cases"].as_array().expect("cases") {
            let name = case["name"].as_str().expect("name");
            let e = &case["expect"];
            let all: Vec<&serde_json::Value> = std::iter::once(&case["program"])
                .chain(case["argumentFiles"].as_array().expect("a"))
                .chain(case["importFiles"].as_array().expect("i"))
                .collect();
            let files = e["files"]
                .as_array()
                .expect("files")
                .iter()
                .map(|f| {
                    let path = f["pathHex"].as_str().expect("path");
                    let src = all
                        .iter()
                        .find(|x| x["pathHex"] == path)
                        .expect("input file");
                    let bound = match f["binding"].as_str() {
                        Some("content") => crate::wire::FileBound::Content {
                            sha256: pp_core::digest::sha256(&unhex(
                                src["contentHex"].as_str().expect("content"),
                            )),
                            content: None,
                        },
                        Some("over") => crate::wire::FileBound::Over,
                        _ => crate::wire::FileBound::Unreadable,
                    };
                    crate::wire::WireReviewFile::new(
                        &unhex(path),
                        &unhex(src["realHex"].as_str().expect("real")),
                        serde_json::from_value(f["role"].clone()).expect("role"),
                        src["size"].as_str().expect("size").parse().expect("u64"),
                        src["executable"].as_bool().expect("x"),
                        serde_json::from_value(f["kind"].clone()).expect("kind"),
                        bound,
                    )
                })
                .collect();
            let review = crate::wire::WireReview {
                files,
                inline: serde_json::from_value(e["inline"].clone()).expect("inline"),
                unresolved: e["unresolved"]
                    .as_array()
                    .expect("u")
                    .iter()
                    .map(|u| {
                        crate::wire::WireUnresolved::new(
                            &unhex(u["pathHex"].as_str().expect("p")),
                            serde_json::from_value(u["why"].clone()).expect("why"),
                        )
                    })
                    .collect(),
                remote: e["remote"]
                    .as_array()
                    .expect("r")
                    .iter()
                    .map(|r| {
                        crate::wire::WireRemote::new(
                            &unhex(r["fileHex"].as_str().expect("f")),
                            u32::try_from(r["line"].as_u64().expect("line")).expect("u32"),
                            serde_json::from_value(r["kind"].clone()).expect("kind"),
                            r["target"].as_str().expect("t"),
                        )
                    })
                    .collect(),
            };
            let argc = usize::try_from(case["argc"].as_u64().expect("argc")).expect("usize");
            let parsed = parse_review(&review, argc).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                pp_core::hex::encode(&review_digest_input(&parsed)),
                e["digestInput"].as_str().expect("digestInput"),
                "{name}"
            );
            n += 1;
        }
        assert_eq!(n, 22);
    }

    /// The fake reads the review member as the reference reader does: the vector's member
    /// recomputes the binding's script `digestInput`, and every malformed member is refused,
    /// with the reference reason whenever it gets past the strict parse.
    #[test]
    fn the_fake_reads_the_review_member_as_the_reference_reader() {
        let (binding, review) = v3_binding();
        let digest = read_review(&review, &binding).expect("the vector member");
        let script = binding
            .context()
            .iter()
            .find(|c| c.name == "script")
            .expect("script entry");
        let pp_core::binding::ContextOutcome::Collected { digest_input, .. } = &script.outcome
        else {
            panic!("collected");
        };
        assert_eq!(digest.to_vec(), *digest_input);
        let v = vectors("script-digest-v2.json");
        let (mut parsed, mut strict) = (0, 0);
        for m in v["malformed"].as_array().expect("malformed") {
            let name = m["name"].as_str().expect("name");
            let Ok(r) = serde_json::from_value::<crate::wire::WireReview>(m["review"].clone())
            else {
                strict += 1;
                continue;
            };
            let mut input = binding.to_input();
            input.cwd = m["cwd"].as_str().expect("cwd").to_owned();
            input.program = m["program"].as_str().expect("program").to_owned();
            input.argv = serde_json::from_value(m["argv"].clone()).expect("argv");
            let b = CoreBinding::new(input).expect("valid binding");
            assert_eq!(
                read_review(&r, &b).err(),
                m["reasonForHumans"].as_str(),
                "{name}"
            );
            parsed += 1;
        }
        assert_eq!(parsed + strict, v["malformed"].as_array().expect("m").len());
        assert!(parsed >= 30, "{parsed}");
    }

    /// An unreadable record is tagged 0x02 whatever its size (the reference's `scriptBinding`):
    /// an unreadable argument over 256 MiB is not digested as "over" (sec-R1 MAJOR-1).
    #[test]
    fn an_unreadable_record_over_256_mib_is_tagged_unreadable() {
        let sha = pp_core::digest::sha256(b"\x7fELF");
        let review = crate::wire::WireReview {
            files: vec![
                crate::wire::WireReviewFile::new(
                    b"/usr/bin/bash",
                    b"/usr/bin/bash",
                    ReviewRole::Program,
                    4,
                    true,
                    ReviewKind::Binary,
                    crate::wire::FileBound::Content {
                        sha256: sha,
                        content: None,
                    },
                ),
                crate::wire::WireReviewFile::new(
                    b"/tmp/big",
                    b"/tmp/big",
                    ReviewRole::Argument,
                    300_000_000,
                    false,
                    ReviewKind::Binary,
                    crate::wire::FileBound::Unreadable,
                ),
            ],
            inline: vec![],
            unresolved: vec![],
            remote: vec![],
        };
        let parsed = parse_review(&review, 2).expect("canonical");
        let mut w = Writer::new();
        w.lp("papers-please-ctx-script-v2").count(2);
        w.lp("/usr/bin/bash")
            .lp("/usr/bin/bash")
            .byte(0)
            .byte(4)
            .u64(4)
            .byte(0)
            .byte(1)
            .lp(sha);
        w.lp("/tmp/big")
            .lp("/tmp/big")
            .byte(1)
            .byte(1)
            .u64(300_000_000)
            .byte(0)
            .byte(2);
        w.count(0).count(0).count(0);
        let want = pp_core::digest::sha256(&w.finish().expect("bytes"));
        assert_eq!(review_digest_input(&parsed), want);
    }

    /// `null` for an optional member is refused, as the reference refuses it (sec-R1 MINOR-1).
    #[test]
    fn null_for_an_optional_review_member_is_refused() {
        let v = vectors("wire/approvals-v3.json");
        let review = &v["request"]["body"]["review"];
        for (i, member) in ["sha256", "content"].into_iter().enumerate() {
            let mut x = review.clone();
            x["files"][0][member] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<crate::wire::WireReview>(x).is_err(),
                "{i}"
            );
        }
        let mut body = v["request"]["body"].clone();
        body["review"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<CreateApprovalRequest>(body).is_err());
    }

    /// The content checks of SR-D8: a content must hash to its sha256, be `size` bytes and classify
    /// as text; the program record must be `binding.program`.
    #[test]
    fn the_fake_checks_every_sent_content_and_the_program_record() {
        let (binding, review) = v3_binding();
        let mut r = review.clone();
        r.files[1].content = Some(encode_b64url(b"#!/bin/sh\necho other\n"));
        assert_eq!(read_review(&r, &binding), Err("review: content size"));
        let mut r = review.clone();
        let content = decode_b64url(r.files[2].content.as_deref().expect("c")).expect("b64");
        let mut swapped = content.clone();
        swapped[0] ^= 1;
        r.files[2].content = Some(encode_b64url(&swapped));
        assert_eq!(
            read_review(&r, &binding),
            Err("review: content does not match its sha256")
        );
        let mut r = review.clone();
        let elf = b"\x7fELF and more bytes...".to_vec();
        r.files[2].size = elf.len().to_string();
        r.files[2].sha256 = Some(pp_core::hex::encode(&pp_core::digest::sha256(&elf)));
        r.files[2].content = Some(encode_b64url(&elf));
        assert_eq!(
            read_review(&r, &binding),
            Err("review: content classifies as binary")
        );
        for (bytes, kind) in [
            (&b"echo hi\n"[..], "text"),
            (b"", "text"),
            (b"\x7fELF", "binary"),
            (b"\xca\xfe\xba\xbf", "binary"),
            (b"#!\0", "text"),
            (b"a\0", "binary"),
        ] {
            assert_eq!(classify_content(bytes), kind, "{bytes:?}");
        }
        let v = vectors("script-digest-v2.json");
        for c in v["classify"].as_array().expect("classify") {
            let bytes = unhex(c["contentHex"].as_str().expect("hex"));
            assert_eq!(
                classify_content(&bytes),
                c["kind"].as_str().expect("kind"),
                "{}",
                c["name"]
            );
        }
        let mut late = vec![b'a'; 8192];
        late.push(0);
        assert_eq!(classify_content(&late), "text", "a NUL after 8 KiB");
    }
}

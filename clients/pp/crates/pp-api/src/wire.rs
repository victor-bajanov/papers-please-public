// SPDX-License-Identifier: BUSL-1.1
//! Typed `DeviceApi` requests and responses (PROTOCOL.md §13; plan Q14), round-tripping
//! `testdata/wire/*.json`.
//!
//! Requests are serde structs whose member order and spelling reproduce the vectors' `bodyText`
//! byte for byte. Responses are parsed strictly by the `parse_*` functions: every `status`,
//! `code` and `reason` is mapped to an enum, every id, code and time is checked against its
//! grammar, and anything else is [`ApiError::Unexpected`] (exit 71). No text from a response is
//! ever kept for display: `action`, `url`, `enrolUrl` and `features` are checked and dropped.

use serde::{Deserialize, Serialize};

use pp_core::binding::CoreBinding;
use pp_core::wire::{WireBinding, decode_b64url, encode_b64url};
use pp_hpke::{ReleaseVerifier, ReleasedValue, SIGNATURE_LEN};
use pp_sign::{
    Assurance, fingerprint, server_key_id, validate_public_key, verify_server_signature,
};

use crate::error::{ApiError, Unexpected};

/// The `retryAfterSeconds` the client uses is at most this (PROTOCOL.md §14.1).
pub const RETRY_AFTER_CAP: u64 = 60;
/// `waitMs` is at most this (PROTOCOL.md §13.6).
pub const WAIT_MS_MAX: u32 = 25_000;
/// The client reads at most this many bytes of a response (PROTOCOL.md §3).
pub const RESPONSE_MAX: usize = 1_048_576;
/// Request bodies are at most this many bytes (PROTOCOL.md §3).
pub const REQUEST_MAX: usize = 65_536;
/// The action a server returns is at most this many UTF-16 code units (PROTOCOL.md §13.5).
pub const ACTION_MAX_UNITS: usize = pp_core::display::MAX_ACTION;

// ---------------------------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------------------------

/// The seven endpoints (PROTOCOL.md §13.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Hello,
    Enrol,
    EnrolStatus,
    Approvals,
    ApprovalsGet,
    ApprovalsCancel,
    Release,
}

impl Endpoint {
    /// Every endpoint, in PROTOCOL.md order.
    pub const ALL: [Endpoint; 7] = [
        Endpoint::Hello,
        Endpoint::Enrol,
        Endpoint::EnrolStatus,
        Endpoint::Approvals,
        Endpoint::ApprovalsGet,
        Endpoint::ApprovalsCancel,
        Endpoint::Release,
    ];

    /// The exact request target, which is also `@path`.
    pub fn path(self) -> &'static str {
        match self {
            Endpoint::Hello => "/device/v1/hello",
            Endpoint::Enrol => "/device/v1/enrol",
            Endpoint::EnrolStatus => "/device/v1/enrol/status",
            Endpoint::Approvals => "/device/v1/approvals",
            Endpoint::ApprovalsGet => "/device/v1/approvals/get",
            Endpoint::ApprovalsCancel => "/device/v1/approvals/cancel",
            Endpoint::Release => "/device/v1/release",
        }
    }

    /// The endpoint whose target is exactly `path` (byte comparison).
    pub fn from_path(path: &str) -> Option<Endpoint> {
        Endpoint::ALL.into_iter().find(|e| e.path() == path)
    }

    /// `hello` is the only unsigned call (PROTOCOL.md §13.2).
    pub fn is_signed(self) -> bool {
        self != Endpoint::Hello
    }
}

// ---------------------------------------------------------------------------------------------
// Validated identifiers
// ---------------------------------------------------------------------------------------------

/// An `approvalId`: `^[A-Za-z0-9_-]{21}[AQgw]$` (PROTOCOL.md §13.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ApprovalId(String);

impl ApprovalId {
    /// The id, if `s` matches the grammar.
    pub fn parse(s: &str) -> Option<ApprovalId> {
        is_approval_id(s).then(|| ApprovalId(s.to_owned()))
    }

    /// The full id (what `release` takes; pp prints `approvalRef` instead, §14.2).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `^[A-Za-z0-9_-]{21}[AQgw]$`.
pub fn is_approval_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 22
        && b[..21]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
        && b"AQgw".contains(&b[21])
}

/// The enrolment `userCode`: `^[ABCDEFGHJKMNPQRSTVWXYZ23456789]{8}$` (PROTOCOL.md §13.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserCode(String);

/// The `userCode` alphabet (design §3.3).
pub const USER_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";

impl UserCode {
    /// The code, if `s` matches the grammar.
    pub fn parse(s: &str) -> Option<UserCode> {
        (s.len() == 8 && s.bytes().all(|c| USER_CODE_ALPHABET.contains(&c)))
            .then(|| UserCode(s.to_owned()))
    }

    /// The code, safe to print (eight characters of the alphabet).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// ---------------------------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------------------------

/// `{}`: the body of `hello` and `enrol/status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyRequest {}

/// The platform stated at enrolment (PROTOCOL.md §13.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Macos,
    Linux,
    Other,
}

impl Platform {
    /// Every platform.
    pub const ALL: [Platform; 3] = [Platform::Macos, Platform::Linux, Platform::Other];

    /// The wire string.
    pub fn as_str(self) -> &'static str {
        match self {
            Platform::Macos => "macos",
            Platform::Linux => "linux",
            Platform::Other => "other",
        }
    }

    /// The platform pp was built for.
    pub fn current() -> Platform {
        if cfg!(target_os = "macos") {
            Platform::Macos
        } else if cfg!(target_os = "linux") {
            Platform::Linux
        } else {
            Platform::Other
        }
    }

    /// Parses the wire string.
    pub fn parse(s: &str) -> Option<Platform> {
        Platform::ALL.into_iter().find(|p| p.as_str() == s)
    }
}

/// `enrol`: `{ publicKey, name, assurance, platform }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnrolRequest {
    pub public_key: String,
    pub name: String,
    pub assurance: String,
    pub platform: String,
}

impl EnrolRequest {
    /// Builds the request; `None` if `name` breaks the device-name grammar (PROTOCOL.md §5).
    pub fn new(
        public_key: &[u8; 65],
        name: &str,
        assurance: Assurance,
        platform: Platform,
    ) -> Option<EnrolRequest> {
        pp_core::display::is_device_name(name).then(|| EnrolRequest {
            public_key: encode_b64url(public_key),
            name: name.to_owned(),
            assurance: assurance.as_str().to_owned(),
            platform: platform.as_str().to_owned(),
        })
    }
}

/// `approvals`: `{ binding, requestDigest }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateApprovalRequest {
    pub binding: WireBinding,
    pub request_digest: String,
}

impl CreateApprovalRequest {
    /// The request for a validated binding, with its `requestDigest` (PROTOCOL.md §6).
    pub fn new(binding: &CoreBinding) -> Result<CreateApprovalRequest, ApiError> {
        let request_digest = pp_core::digest::request_digest_hex(binding)
            .map_err(|_| ApiError::Local(crate::error::LocalError::Encode))?;
        Ok(CreateApprovalRequest {
            binding: WireBinding::from_core(binding),
            request_digest,
        })
    }
}

/// `approvals/get`: `{ approvalId, waitMs }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GetApprovalRequest {
    pub approval_id: String,
    pub wait_ms: u32,
}

/// `approvals/cancel`: `{ approvalId }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CancelApprovalRequest {
    pub approval_id: String,
}

/// `release`: `{ approvalId, requestDigest, recipientKey }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleaseRequest {
    pub approval_id: String,
    pub request_digest: String,
    pub recipient_key: String,
}

impl ReleaseRequest {
    /// The request for `approval_id`, with the binding's digest and this run's recipient key.
    pub fn new(
        approval_id: &ApprovalId,
        request_digest: &str,
        recipient_key: &[u8; 65],
    ) -> ReleaseRequest {
        ReleaseRequest {
            approval_id: approval_id.as_str().to_owned(),
            request_digest: request_digest.to_owned(),
            recipient_key: encode_b64url(recipient_key),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------------------------

/// A `hello` answer within pp's range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    pub contract: u64,
    pub min_contract: u64,
}

/// The answer to `enrol`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrolOutcome {
    /// Show `user_code` to the owner; poll `enrol/status` every `poll_after_seconds` (≤ 60).
    Pending {
        user_code: UserCode,
        /// Unix seconds.
        expires_at: u64,
        poll_after_seconds: u64,
    },
    /// `retry_after` is capped at 60.
    RateLimited {
        retry_after: u64,
    },
    Refused(EnrolRefusal),
}

/// `refused` codes of `enrol`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolRefusal {
    InvalidRequest,
    /// Includes "this key is already enrolled".
    Policy,
}

impl EnrolRefusal {
    /// Every code.
    pub const ALL: [EnrolRefusal; 2] = [EnrolRefusal::InvalidRequest, EnrolRefusal::Policy];

    /// The wire code.
    pub fn code(self) -> &'static str {
        match self {
            EnrolRefusal::InvalidRequest => "invalid_request",
            EnrolRefusal::Policy => "policy",
        }
    }

    fn parse(s: &str) -> Option<EnrolRefusal> {
        EnrolRefusal::ALL.into_iter().find(|c| c.code() == s)
    }
}

/// The approval server's release-signing key (card G1, plan E5; PROTOCOL.md §11.5, §13.4):
/// received once, in the completed `enrol/status` answer, pinned in `config.json`, and used as
/// the [`ReleaseVerifier`] of every `release` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerKey {
    point: [u8; 65],
    id: String,
}

impl ServerKey {
    /// A key from a valid 65-byte uncompressed P-256 point; its id is derived.
    pub fn from_public_key(point: &[u8]) -> Option<ServerKey> {
        let point = validate_public_key(point).ok()?;
        let id = server_key_id(&point).ok()?;
        Some(ServerKey { point, id })
    }

    /// `serverKey` (canonical base64url of the point) and `serverKeyId` as received or stored.
    /// The id must be the key's own (`pps_` ‖ base64url(SHA-256(point))).
    pub fn parse(server_key: &str, server_key_id: &str) -> Option<ServerKey> {
        let key = ServerKey::from_public_key(&decode_b64url(server_key)?)?;
        (key.id == server_key_id).then_some(key)
    }

    /// The 65-byte point.
    pub fn public_key(&self) -> &[u8; 65] {
        &self.point
    }

    /// `pps_…`.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The point as base64url (`serverKey`).
    pub fn base64url(&self) -> String {
        encode_b64url(&self.point)
    }

    /// The fingerprint of PROTOCOL.md §5 over the server's point, which `pp enrol` prints so the
    /// owner can compare it with the one the approval page shows.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.point).unwrap_or_default()
    }
}

impl ReleaseVerifier for ServerKey {
    fn verify_release(&self, message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
        verify_server_signature(&self.point, message, signature)
    }
}

/// The answer to `enrol/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrolStatus {
    Pending,
    /// Carries the server's release-signing key, checked (a valid point whose id matches).
    Enrolled(ServerKey),
    Expired,
}

/// The answer to `approvals` (design §4.2 `RequestResult` minus `link_required`, plus `refused`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateOutcome {
    /// The server's `action`, `url`, `tier` and `notified` are checked or ignored, never kept.
    Pending {
        approval_id: ApprovalId,
        /// Unix seconds.
        expires_at: u64,
    },
    /// The owner has no passkey. `enrolUrl` is never kept.
    NotEnrolled,
    CoolingDown {
        retry_after: u64,
    },
    RateLimited {
        retry_after: u64,
    },
    SessionLocked {
        retry_after: u64,
    },
    Refused(CreateRefusal),
}

/// `refused` codes of `approvals`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateRefusal {
    InvalidRequest,
    Policy,
    DigestMismatch,
}

impl CreateRefusal {
    /// Every code.
    pub const ALL: [CreateRefusal; 3] = [
        CreateRefusal::InvalidRequest,
        CreateRefusal::Policy,
        CreateRefusal::DigestMismatch,
    ];

    /// The wire code.
    pub fn code(self) -> &'static str {
        match self {
            CreateRefusal::InvalidRequest => "invalid_request",
            CreateRefusal::Policy => "policy",
            CreateRefusal::DigestMismatch => "digest_mismatch",
        }
    }

    fn parse(s: &str) -> Option<CreateRefusal> {
        CreateRefusal::ALL.into_iter().find(|c| c.code() == s)
    }
}

/// `ApprovalState | "not_found"` (design §4.2; PROTOCOL.md §13.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Expired,
    Failed,
    Cancelled,
    NotFound,
}

impl ApprovalState {
    /// Every state.
    pub const ALL: [ApprovalState; 7] = [
        ApprovalState::Pending,
        ApprovalState::Approved,
        ApprovalState::Denied,
        ApprovalState::Expired,
        ApprovalState::Failed,
        ApprovalState::Cancelled,
        ApprovalState::NotFound,
    ];

    /// The wire string.
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalState::Pending => "pending",
            ApprovalState::Approved => "approved",
            ApprovalState::Denied => "denied",
            ApprovalState::Expired => "expired",
            ApprovalState::Failed => "failed",
            ApprovalState::Cancelled => "cancelled",
            ApprovalState::NotFound => "not_found",
        }
    }

    fn parse(s: &str) -> Option<ApprovalState> {
        ApprovalState::ALL.into_iter().find(|x| x.as_str() == s)
    }

    /// Whether polling stops here.
    pub fn is_final(self) -> bool {
        self != ApprovalState::Pending
    }
}

/// The answer to `approvals/get`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalStatus {
    pub state: ApprovalState,
    /// Unix seconds, when the server sent it.
    pub expires_at: Option<u64>,
    /// Capped at 60.
    pub retry_after: Option<u64>,
}

/// The answer to `release`. `values` hold ciphertext only; open them with
/// `pp_hpke::RecipientKey::open_release`, which yields `SecretValue`s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseOutcome {
    Released {
        values: Vec<ReleasedValue>,
        /// `serverSignature` as received; checked by `open_release` (§11.4 check 4), so that a
        /// missing or malformed one is refused there with every other signature failure.
        server_signature: Option<String>,
    },
    Refused {
        code: ReleaseRefusal,
        /// Capped at 60.
        retry_after: Option<u64>,
    },
}

/// `{ ok: false, code }` codes of `release` (PROTOCOL.md §13.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseRefusal {
    NoGrant,
    NotFound,
    EntryInactive,
    TooShort,
    Unavailable,
    Policy,
}

impl ReleaseRefusal {
    /// Every code.
    pub const ALL: [ReleaseRefusal; 6] = [
        ReleaseRefusal::NoGrant,
        ReleaseRefusal::NotFound,
        ReleaseRefusal::EntryInactive,
        ReleaseRefusal::TooShort,
        ReleaseRefusal::Unavailable,
        ReleaseRefusal::Policy,
    ];

    /// The wire code.
    pub fn code(self) -> &'static str {
        match self {
            ReleaseRefusal::NoGrant => "no_grant",
            ReleaseRefusal::NotFound => "not_found",
            ReleaseRefusal::EntryInactive => "entry_inactive",
            ReleaseRefusal::TooShort => "too_short",
            ReleaseRefusal::Unavailable => "unavailable",
            ReleaseRefusal::Policy => "policy",
        }
    }

    fn parse(s: &str) -> Option<ReleaseRefusal> {
        ReleaseRefusal::ALL.into_iter().find(|c| c.code() == s)
    }
}

// ---------------------------------------------------------------------------------------------
// Response parsing
// ---------------------------------------------------------------------------------------------

/// Parses a 200 body as `T`. Malformed JSON, a wrong type, a duplicate member or a lone
/// surrogate is [`Unexpected::Malformed`]. Unknown members are ignored (PROTOCOL.md §13.1).
fn json<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|_| ApiError::Unexpected(Unexpected::Malformed))
}

fn unexpected(u: Unexpected) -> ApiError {
    ApiError::Unexpected(u)
}

/// `retryAfterSeconds` as used: a non-negative integer (serde refuses `-1` and `1.5`), capped.
fn cap(v: u64) -> u64 {
    v.min(RETRY_AFTER_CAP)
}

/// An optional `retryAfterSeconds`: absent is `None`; present, it must be a JSON integer ≥ 1
/// (`0`, `-1`, `1.5` and `5.0` are refused), and is capped at 60 (PROTOCOL.md §14.1).
fn retry(v: Option<&serde_json::Value>) -> Result<Option<u64>, ApiError> {
    match v {
        None => Ok(None),
        Some(n) => seconds(n)
            .map(Some)
            .ok_or(unexpected(Unexpected::BadRetryAfter)),
    }
}

/// A delay in seconds: a JSON integer of at least 1, capped at 60. `0` is refused so that a
/// hostile server cannot make the client loop without pause.
fn seconds(v: &serde_json::Value) -> Option<u64> {
    v.as_u64().filter(|n| v.is_u64() && *n >= 1).map(cap)
}

fn required_retry(v: Option<&serde_json::Value>) -> Result<u64, ApiError> {
    retry(v)?.ok_or(unexpected(Unexpected::BadRetryAfter))
}

fn time(s: Option<&str>) -> Result<u64, ApiError> {
    s.and_then(parse_rfc3339)
        .ok_or(unexpected(Unexpected::BadTime))
}

/// Maps a non-200 status to its error (PROTOCOL.md §13.9). The body is read only for the 401
/// `reason` and the 429/5xx `retryAfterSeconds`, and never kept.
pub fn http_error(status: u16, body: &[u8]) -> ApiError {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ErrorBody {
        reason: Option<String>,
        retry_after_seconds: Option<u64>,
    }
    let parsed: Option<ErrorBody> = serde_json::from_slice(body).ok();
    let retry_after = parsed
        .as_ref()
        .and_then(|b| b.retry_after_seconds)
        .filter(|n| *n >= 1)
        .map(cap);
    match status {
        300..=399 => unexpected(Unexpected::Redirect),
        400 | 404 | 405 | 413 => ApiError::Rejected { status },
        401 => match parsed.as_ref().and_then(|b| b.reason.as_deref()) {
            Some("unknown_device") => ApiError::UnknownDevice,
            Some("stale") => ApiError::Stale,
            Some("invalid_signature") => ApiError::InvalidSignature,
            _ => unexpected(Unexpected::UnknownReason),
        },
        403 => ApiError::Revoked,
        // The status is the information; a body that is not the error object gives no hint.
        429 => ApiError::RateLimited { retry_after },
        // "or no body": a 5xx whose body is not the error object still means "unavailable".
        500..=599 => ApiError::Unavailable { retry_after },
        _ => unexpected(Unexpected::HttpStatus),
    }
}

fn ok_or_http(status: u16, body: &[u8]) -> Result<(), ApiError> {
    if status == 200 {
        Ok(())
    } else {
        Err(http_error(status, body))
    }
}

/// `hello` (PROTOCOL.md §13.2): requires `"pp-v1"` in `features` and `minContract ≤ 1 ≤ contract`.
pub fn parse_hello(status: u16, body: &[u8]) -> Result<Hello, ApiError> {
    ok_or_http(status, body)?;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Raw {
        contract: u64,
        min_contract: u64,
        features: Vec<String>,
    }
    let r: Raw = json(body)?;
    if r.min_contract <= 1 && 1 <= r.contract && r.features.iter().any(|f| f == "pp-v1") {
        Ok(Hello {
            contract: r.contract,
            min_contract: r.min_contract,
        })
    } else {
        Err(unexpected(Unexpected::HelloOutOfRange))
    }
}

/// `{ status }`: `approvals/cancel`. Other members are ignored, whatever their
/// type (PROTOCOL.md §13.1).
#[derive(Deserialize)]
struct StatusOnly {
    status: String,
}

/// `enrol` (PROTOCOL.md §13.3).
pub fn parse_enrol(status: u16, body: &[u8]) -> Result<EnrolOutcome, ApiError> {
    ok_or_http(status, body)?;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Raw {
        status: String,
        code: Option<String>,
        user_code: Option<String>,
        expires_at: Option<String>,
        poll_after_seconds: Option<serde_json::Value>,
        retry_after_seconds: Option<serde_json::Value>,
    }
    let r: Raw = json(body)?;
    match r.status.as_str() {
        "pending" => {
            let user_code = r
                .user_code
                .as_deref()
                .and_then(UserCode::parse)
                .ok_or(unexpected(Unexpected::BadUserCode))?;
            Ok(EnrolOutcome::Pending {
                user_code,
                expires_at: time(r.expires_at.as_deref())?,
                poll_after_seconds: r
                    .poll_after_seconds
                    .as_ref()
                    .and_then(seconds)
                    .ok_or(unexpected(Unexpected::BadPollAfter))?,
            })
        }
        "rate_limited" => Ok(EnrolOutcome::RateLimited {
            retry_after: required_retry(r.retry_after_seconds.as_ref())?,
        }),
        "refused" => r
            .code
            .as_deref()
            .and_then(EnrolRefusal::parse)
            .map(EnrolOutcome::Refused)
            .ok_or(unexpected(Unexpected::UnknownCode)),
        _ => Err(unexpected(Unexpected::UnknownStatus)),
    }
}

/// `enrol/status` (PROTOCOL.md §13.4).
/// `enrolled` must carry `serverKey` (a valid uncompressed point) and `serverKeyId` (its own id),
/// else [`Unexpected::BadServerKey`].
pub fn parse_enrol_status(status: u16, body: &[u8]) -> Result<EnrolStatus, ApiError> {
    ok_or_http(status, body)?;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Raw {
        status: String,
        server_key: Option<serde_json::Value>,
        server_key_id: Option<serde_json::Value>,
    }
    let r: Raw = json(body)?;
    match r.status.as_str() {
        "pending" => Ok(EnrolStatus::Pending),
        "enrolled" => {
            let key = match (r.server_key.as_ref(), r.server_key_id.as_ref()) {
                (Some(serde_json::Value::String(k)), Some(serde_json::Value::String(id))) => {
                    ServerKey::parse(k, id)
                }
                _ => None,
            };
            key.map(EnrolStatus::Enrolled)
                .ok_or(unexpected(Unexpected::BadServerKey))
        }
        "expired" => Ok(EnrolStatus::Expired),
        _ => Err(unexpected(Unexpected::UnknownStatus)),
    }
}

/// `approvals` (PROTOCOL.md §13.5). For `pending`, `approvalId` must match its grammar and
/// `action` must be a string of at most 160 UTF-16 units; `action` is then dropped.
pub fn parse_create(status: u16, body: &[u8]) -> Result<CreateOutcome, ApiError> {
    ok_or_http(status, body)?;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Raw {
        status: String,
        code: Option<String>,
        approval_id: Option<String>,
        action: Option<String>,
        expires_at: Option<String>,
        retry_after_seconds: Option<serde_json::Value>,
    }
    let r: Raw = json(body)?;
    match r.status.as_str() {
        "pending" => {
            let approval_id = r
                .approval_id
                .as_deref()
                .and_then(ApprovalId::parse)
                .ok_or(unexpected(Unexpected::BadApprovalId))?;
            match r.action.as_deref() {
                Some(a) if pp_core::display::utf16_units(a) <= ACTION_MAX_UNITS => {}
                _ => return Err(unexpected(Unexpected::BadAction)),
            }
            Ok(CreateOutcome::Pending {
                approval_id,
                expires_at: time(r.expires_at.as_deref())?,
            })
        }
        "not_enrolled" => Ok(CreateOutcome::NotEnrolled),
        "cooling_down" => Ok(CreateOutcome::CoolingDown {
            retry_after: required_retry(r.retry_after_seconds.as_ref())?,
        }),
        "rate_limited" => Ok(CreateOutcome::RateLimited {
            retry_after: required_retry(r.retry_after_seconds.as_ref())?,
        }),
        "session_locked" => Ok(CreateOutcome::SessionLocked {
            retry_after: required_retry(r.retry_after_seconds.as_ref())?,
        }),
        "refused" => r
            .code
            .as_deref()
            .and_then(CreateRefusal::parse)
            .map(CreateOutcome::Refused)
            .ok_or(unexpected(Unexpected::UnknownCode)),
        _ => Err(unexpected(Unexpected::UnknownStatus)),
    }
}

/// `approvals/get` (PROTOCOL.md §13.6).
pub fn parse_get(status: u16, body: &[u8]) -> Result<ApprovalStatus, ApiError> {
    ok_or_http(status, body)?;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Raw {
        status: String,
        expires_at: Option<String>,
        retry_after_seconds: Option<serde_json::Value>,
    }
    let r: Raw = json(body)?;
    let state = ApprovalState::parse(&r.status).ok_or(unexpected(Unexpected::UnknownStatus))?;
    let expires_at = r.expires_at.as_deref().map(|s| time(Some(s))).transpose()?;
    Ok(ApprovalStatus {
        state,
        expires_at,
        retry_after: retry(r.retry_after_seconds.as_ref())?,
    })
}

/// `approvals/cancel` (PROTOCOL.md §13.7): the state after the call.
pub fn parse_cancel(status: u16, body: &[u8]) -> Result<ApprovalState, ApiError> {
    ok_or_http(status, body)?;
    let r: StatusOnly = json(body)?;
    ApprovalState::parse(&r.status).ok_or(unexpected(Unexpected::UnknownStatus))
}

/// `release` (PROTOCOL.md §13.8). The values are handed over as received; the §11.4 checks run
/// in `pp_hpke::RecipientKey::open_release`.
pub fn parse_release(status: u16, body: &[u8]) -> Result<ReleaseOutcome, ApiError> {
    ok_or_http(status, body)?;
    #[derive(Deserialize)]
    struct RawValue {
        name: String,
        enc: String,
        ct: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Raw {
        ok: bool,
        values: Option<Vec<RawValue>>,
        code: Option<String>,
        retry_after_seconds: Option<serde_json::Value>,
        server_signature: Option<String>,
    }
    let r: Raw = json(body)?;
    if r.ok {
        let values = r.values.ok_or(unexpected(Unexpected::Malformed))?;
        Ok(ReleaseOutcome::Released {
            values: values
                .into_iter()
                .map(|v| ReleasedValue {
                    name: v.name,
                    enc: v.enc,
                    ct: v.ct,
                })
                .collect(),
            server_signature: r.server_signature,
        })
    } else {
        let code = r
            .code
            .as_deref()
            .and_then(ReleaseRefusal::parse)
            .ok_or(unexpected(Unexpected::UnknownCode))?;
        Ok(ReleaseOutcome::Refused {
            code,
            retry_after: retry(r.retry_after_seconds.as_ref())?,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// RFC 3339 times
// ---------------------------------------------------------------------------------------------

/// Parses `YYYY-MM-DDTHH:MM:SS[.f+]Z` (UTC only, as `Date#toISOString` writes it) into Unix
/// seconds, floored. Anything else, including a year before 1970, is `None`.
pub fn parse_rfc3339(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[b.len() - 1] != b'Z' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u64> {
        let part = b.get(r)?;
        if part.iter().all(u8::is_ascii_digit) {
            std::str::from_utf8(part).ok()?.parse().ok()
        } else {
            None
        }
    };
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let frac = &b[19..b.len() - 1];
    if !frac.is_empty()
        && (frac[0] != b'.' || frac.len() < 2 || !frac[1..].iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    if day < 1 || day > days_in_month(year, month) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Formats Unix seconds as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_rfc3339(t: u64) -> String {
    let days = t / 86_400;
    let rem = t % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

fn is_leap(y: u64) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

fn days_in_month(y: u64, m: u64) -> u64 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm, years ≥ 1970).
fn days_from_civil(y: u64, m: u64, d: u64) -> u64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: u64) -> (u64, u64, u64) {
    let z = z + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks a code table: `all` is exactly `expected` (every variant once, in that order), each
    /// wire string parses back to its variant, and near misses parse to nothing.
    fn check_table<T: Copy + PartialEq + std::fmt::Debug>(
        all: &[T],
        expected: &[(T, &str)],
        wire: fn(T) -> &'static str,
        parse: fn(&str) -> Option<T>,
    ) {
        assert_eq!(all.len(), expected.len());
        for (i, (x, s)) in expected.iter().enumerate() {
            assert_eq!(all[i], *x);
            assert_eq!(wire(*x), *s, "{x:?}");
            assert_eq!(parse(s), Some(*x), "{s:?}");
            assert_eq!(all.iter().filter(|y| *y == x).count(), 1, "{x:?} once");
            let upper = s.to_ascii_uppercase();
            assert_eq!(parse(&upper), None, "{upper:?}");
            assert_eq!(parse(&format!("{s} ")), None);
            assert_eq!(parse(&format!(" {s}")), None);
        }
        for near in ["Approved", "", "policy ", "approved ", "POLICY"] {
            assert_eq!(parse(near), None, "{near:?}");
        }
    }

    #[test]
    fn the_create_refusal_table_is_exact() {
        // Exhaustive: a new variant breaks the build here.
        let wire = |x: CreateRefusal| match x {
            CreateRefusal::InvalidRequest => "invalid_request",
            CreateRefusal::Policy => "policy",
            CreateRefusal::DigestMismatch => "digest_mismatch",
        };
        let expected = [
            CreateRefusal::InvalidRequest,
            CreateRefusal::Policy,
            CreateRefusal::DigestMismatch,
        ]
        .map(|x| (x, wire(x)));
        check_table(
            &CreateRefusal::ALL,
            &expected,
            CreateRefusal::code,
            CreateRefusal::parse,
        );
    }

    #[test]
    fn the_enrol_refusal_table_is_exact() {
        let wire = |x: EnrolRefusal| match x {
            EnrolRefusal::InvalidRequest => "invalid_request",
            EnrolRefusal::Policy => "policy",
        };
        let expected = [EnrolRefusal::InvalidRequest, EnrolRefusal::Policy].map(|x| (x, wire(x)));
        check_table(
            &EnrolRefusal::ALL,
            &expected,
            EnrolRefusal::code,
            EnrolRefusal::parse,
        );
    }

    #[test]
    fn the_approval_state_table_is_exact() {
        let wire = |x: ApprovalState| match x {
            ApprovalState::Pending => "pending",
            ApprovalState::Approved => "approved",
            ApprovalState::Denied => "denied",
            ApprovalState::Expired => "expired",
            ApprovalState::Failed => "failed",
            ApprovalState::Cancelled => "cancelled",
            ApprovalState::NotFound => "not_found",
        };
        let expected = [
            ApprovalState::Pending,
            ApprovalState::Approved,
            ApprovalState::Denied,
            ApprovalState::Expired,
            ApprovalState::Failed,
            ApprovalState::Cancelled,
            ApprovalState::NotFound,
        ]
        .map(|x| (x, wire(x)));
        check_table(
            &ApprovalState::ALL,
            &expected,
            ApprovalState::as_str,
            ApprovalState::parse,
        );
    }

    #[test]
    fn the_platform_table_is_exact() {
        let wire = |x: Platform| match x {
            Platform::Macos => "macos",
            Platform::Linux => "linux",
            Platform::Other => "other",
        };
        let expected = [Platform::Macos, Platform::Linux, Platform::Other].map(|x| (x, wire(x)));
        check_table(&Platform::ALL, &expected, Platform::as_str, Platform::parse);
    }

    /// C8b-1: one table's codes are never accepted by another parser.
    #[test]
    fn codes_of_one_table_are_unknown_to_the_others() {
        let code = Some(ApiError::Unexpected(Unexpected::UnknownCode));
        for c in ["digest_mismatch", "no_grant", "Policy", ""] {
            let body = format!(r#"{{"status":"refused","code":"{c}"}}"#);
            assert_eq!(parse_enrol(200, body.as_bytes()).err(), code, "enrol {c:?}");
        }
        for c in ["no_grant", "entry_inactive", "Policy", ""] {
            let body = format!(r#"{{"status":"refused","code":"{c}"}}"#);
            assert_eq!(
                parse_create(200, body.as_bytes()).err(),
                code,
                "create {c:?}"
            );
        }
        assert_eq!(parse_enrol(200, br#"{"status":"refused"}"#).err(), code);
        assert_eq!(parse_create(200, br#"{"status":"refused"}"#).err(), code);
        let unknown = Some(ApiError::Unexpected(Unexpected::UnknownStatus));
        for s in ["Approved", "approved ", "", "policy"] {
            let body = format!(r#"{{"status":"{s}"}}"#);
            assert_eq!(parse_get(200, body.as_bytes()).err(), unknown, "get {s:?}");
        }
        assert_eq!(
            parse_enrol(200, br#"{"status":"refused","code":"policy"}"#),
            Ok(EnrolOutcome::Refused(EnrolRefusal::Policy))
        );
        assert_eq!(
            parse_create(200, br#"{"status":"refused","code":"digest_mismatch"}"#),
            Ok(CreateOutcome::Refused(CreateRefusal::DigestMismatch))
        );
    }

    #[test]
    fn the_action_limit_is_the_display_limit() {
        assert_eq!(ACTION_MAX_UNITS, pp_core::display::MAX_ACTION);
    }

    #[test]
    fn rfc3339_round_trips_and_refuses_bad_forms() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2026-11-24T09:05:00Z"), Some(1_795_511_100));
        assert_eq!(
            parse_rfc3339("2026-11-24T09:05:00.999Z"),
            Some(1_795_511_100)
        );
        assert_eq!(parse_rfc3339("2024-02-29T00:00:00Z"), Some(1_709_164_800));
        for t in [0, 1_795_511_100, 1_709_164_800, 4_102_444_799, 951_782_400] {
            assert_eq!(parse_rfc3339(&format_rfc3339(t)), Some(t));
        }
        for bad in [
            "2026-11-24T09:05:00",
            "2026-11-24T09:05:00+00:00",
            "2026-11-24 09:05:00Z",
            "2026-11-24T09:05:00.Z",
            "2026-11-24T24:00:00Z",
            "2026-11-24T09:60:00Z",
            "2026-11-24T09:05:60Z",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "1969-12-31T23:59:59Z",
            "+026-11-24T09:05:00Z",
            "2026-11-24t09:05:00Z",
            "2026-11-24T09:05:00z",
            "2026-11-24T09:05:00.1\u{1b}Z",
            "",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn approval_id_and_user_code_grammars() {
        assert!(ApprovalId::parse("s4sjL-9Cycp7mqG-tLJbtQ").is_some());
        assert!(ApprovalId::parse("s4sjL-9Cycp7mqG-tLJbtR").is_none());
        assert!(ApprovalId::parse("apr_TEST_0001").is_none());
        assert!(ApprovalId::parse("s4sjL-9Cycp7mqG-tLJbtQA").is_none());
        assert!(ApprovalId::parse("s4sjL+9Cycp7mqG-tLJbtQ").is_none());
        assert!(UserCode::parse("K7MX2PQR").is_some());
        for bad in [
            "k7mx2pqr",
            "K7MX2PQRS",
            "K7MX2PQ",
            "K7MX2PQI",
            "K7MX2PQ0",
            "K7MX\u{1b}[2J",
        ] {
            assert!(UserCode::parse(bad).is_none(), "{bad:?}");
        }
    }

    fn pending_with_action(action: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "status": "pending", "approvalId": "s4sjL-9Cycp7mqG-tLJbtQ", "action": action,
            "expiresAt": "2026-11-24T09:05:00Z", "tier": 2, "url": "x", "notified": 1
        }))
        .expect("json")
    }

    #[test]
    fn the_action_is_bounded_in_utf16_units_and_never_kept() {
        let bad = Err(ApiError::Unexpected(Unexpected::BadAction));
        assert!(parse_create(200, &pending_with_action(&"x".repeat(160))).is_ok());
        assert_eq!(
            parse_create(200, &pending_with_action(&"x".repeat(161))),
            bad
        );
        // A non-BMP character is two units: 80 of them fit, 80 plus one ASCII do not.
        assert!(parse_create(200, &pending_with_action(&"\u{1F600}".repeat(80))).is_ok());
        let over = format!("{}x", "\u{1F600}".repeat(80));
        assert_eq!(parse_create(200, &pending_with_action(&over)), bad);
        // Missing or not a string.
        let no_action = br#"{"status":"pending","approvalId":"s4sjL-9Cycp7mqG-tLJbtQ","expiresAt":"2026-11-24T09:05:00Z"}"#;
        assert_eq!(parse_create(200, no_action), bad);
        let number = br#"{"status":"pending","approvalId":"s4sjL-9Cycp7mqG-tLJbtQ","action":1,"expiresAt":"2026-11-24T09:05:00Z"}"#;
        assert_eq!(
            parse_create(200, number),
            Err(ApiError::Unexpected(Unexpected::Malformed))
        );
    }

    #[test]
    fn duplicate_members_lone_surrogates_and_unknown_values_are_unexpected() {
        let malformed = Some(ApiError::Unexpected(Unexpected::Malformed));
        assert_eq!(
            parse_get(200, br#"{"status":"approved","status":"denied"}"#).err(),
            malformed
        );
        assert_eq!(
            parse_cancel(200, br#"{"status":"\ud800"}"#).err(),
            malformed
        );
        assert_eq!(parse_get(200, b"not json").err(), malformed);
        assert_eq!(parse_get(200, b"[]").err(), malformed);
        assert_eq!(
            parse_release(200, br#"{"ok":true}"#).err(),
            malformed,
            "ok without values"
        );
        let unknown = Some(ApiError::Unexpected(Unexpected::UnknownStatus));
        assert_eq!(
            parse_enrol(200, br#"{"status":"\u001b[2J"}"#).err(),
            unknown
        );
        assert_eq!(
            parse_enrol_status(200, br#"{"status":"not_found"}"#).err(),
            unknown
        );
        assert_eq!(
            parse_create(200, br#"{"status":"link_required"}"#).err(),
            unknown
        );
        assert_eq!(parse_get(200, br#"{"status":"Approved"}"#).err(), unknown);
        let code = Some(ApiError::Unexpected(Unexpected::UnknownCode));
        assert_eq!(
            parse_release(200, br#"{"ok":false,"code":"nope"}"#).err(),
            code
        );
        assert_eq!(parse_create(200, br#"{"status":"refused"}"#).err(), code);
        assert_eq!(
            parse_get(200, br#"{"status":"pending","expiresAt":"tomorrow"}"#),
            Err(ApiError::Unexpected(Unexpected::BadTime))
        );
        assert_eq!(
            parse_create(200, br#"{"status":"cooling_down"}"#),
            Err(ApiError::Unexpected(Unexpected::BadRetryAfter)),
            "retryAfterSeconds is required there"
        );
    }

    #[test]
    fn hello_outside_the_contract_range_or_without_pp_v1_is_refused() {
        let out = Err(ApiError::Unexpected(Unexpected::HelloOutOfRange));
        for body in [
            r#"{"contract":1,"minContract":2,"features":["pp-v1"]}"#,
            r#"{"contract":0,"minContract":0,"features":["pp-v1"]}"#,
            r#"{"contract":1,"minContract":1,"features":[]}"#,
            r#"{"contract":1,"minContract":1,"features":["PP-V1"]}"#,
        ] {
            assert_eq!(parse_hello(200, body.as_bytes()), out, "{body}");
        }
        assert_eq!(
            parse_hello(
                200,
                br#"{"contract":3,"minContract":1,"features":["x","pp-v1"]}"#
            ),
            Ok(Hello {
                contract: 3,
                min_contract: 1
            })
        );
    }

    #[test]
    fn each_parser_ignores_members_unknown_for_its_endpoint_whatever_their_type() {
        // Members of other endpoints, with types that would not fit them anywhere.
        let alien = r#""action":5,"userCode":1,"pollAfterSeconds":1.5,"code":1,"approvalId":2,"values":"x","enrolUrl":7,"ok":"yes""#;
        let with = |base: &str| format!("{{{base},{alien}}}").into_bytes();
        assert_eq!(
            parse_enrol_status(
                200,
                &with(r#""status":"pending","retryAfterSeconds":"x","expiresAt":3"#)
            ),
            Ok(EnrolStatus::Pending)
        );
        assert_eq!(
            parse_cancel(
                200,
                &with(r#""status":"cancelled","expiresAt":1,"retryAfterSeconds":-1"#)
            ),
            Ok(ApprovalState::Cancelled)
        );
        assert_eq!(
            parse_get(200, &with(r#""status":"approved""#)).map(|s| s.state),
            Ok(ApprovalState::Approved)
        );
        let enrol_alien = r#""action":5,"approvalId":2,"values":"x","ok":"yes","enrolUrl":7"#;
        let enrol = format!(
            r#"{{"status":"pending","userCode":"K7MX2PQR","expiresAt":"2026-11-24T09:10:00Z","pollAfterSeconds":5,{enrol_alien}}}"#
        );
        assert!(parse_enrol(200, enrol.as_bytes()).is_ok());
        let create = r#"{"status":"pending","approvalId":"s4sjL-9Cycp7mqG-tLJbtQ","action":"Run","expiresAt":"2026-11-24T09:05:00Z","userCode":1,"pollAfterSeconds":1.5,"values":2,"ok":3}"#;
        assert!(parse_create(200, create.as_bytes()).is_ok());
        let hello = r#"{"contract":1,"minContract":1,"features":["pp-v1"],"status":5,"ok":"x"}"#;
        assert!(parse_hello(200, hello.as_bytes()).is_ok());
        let release = r#"{"ok":false,"code":"no_grant","status":5,"userCode":1,"expiresAt":2}"#;
        assert!(parse_release(200, release.as_bytes()).is_ok());
    }

    #[test]
    fn poll_after_and_retry_after_must_be_1_to_60_after_the_cap() {
        let enrol = |poll: &str| {
            format!(
                r#"{{"status":"pending","userCode":"K7MX2PQR","expiresAt":"2026-11-24T09:10:00Z","pollAfterSeconds":{poll}}}"#
            )
        };
        let poll_of = |poll: &str| match parse_enrol(200, enrol(poll).as_bytes()) {
            Ok(EnrolOutcome::Pending {
                poll_after_seconds, ..
            }) => Ok(poll_after_seconds),
            Ok(other) => panic!("{other:?}"),
            Err(e) => Err(e),
        };
        let bad_poll = Err(ApiError::Unexpected(Unexpected::BadPollAfter));
        assert_eq!(poll_of("0"), bad_poll);
        assert_eq!(poll_of("-1"), bad_poll);
        assert_eq!(poll_of("1.5"), bad_poll);
        assert_eq!(poll_of("null"), bad_poll);
        assert_eq!(poll_of("1"), Ok(1));
        assert_eq!(poll_of("61"), Ok(60));
        let missing =
            br#"{"status":"pending","userCode":"K7MX2PQR","expiresAt":"2026-11-24T09:10:00Z"}"#;
        assert_eq!(parse_enrol(200, missing).err(), bad_poll.err());

        let bad_retry = Some(ApiError::Unexpected(Unexpected::BadRetryAfter));
        assert_eq!(
            parse_get(200, br#"{"status":"pending","retryAfterSeconds":0}"#).err(),
            bad_retry
        );
        assert_eq!(
            parse_create(200, br#"{"status":"cooling_down","retryAfterSeconds":0}"#).err(),
            bad_retry
        );
        assert_eq!(
            parse_enrol(200, br#"{"status":"rate_limited","retryAfterSeconds":0}"#).err(),
            bad_retry
        );
        assert_eq!(
            parse_release(
                200,
                br#"{"ok":false,"code":"unavailable","retryAfterSeconds":0}"#
            )
            .err(),
            bad_retry
        );
        assert_eq!(
            parse_get(200, br#"{"status":"pending","retryAfterSeconds":1}"#).map(|s| s.retry_after),
            Ok(Some(1))
        );
        // HTTP-level bodies are lenient: a 0 there is no hint at all.
        assert_eq!(
            http_error(503, br#"{"error":"unavailable","retryAfterSeconds":0}"#),
            ApiError::Unavailable { retry_after: None }
        );
        assert_eq!(
            http_error(429, br#"{"error":"rate_limited","retryAfterSeconds":0}"#),
            ApiError::RateLimited { retry_after: None }
        );
    }

    #[test]
    fn endpoint_paths_are_the_seven_targets() {
        let paths: Vec<&str> = Endpoint::ALL.iter().map(|e| e.path()).collect();
        assert_eq!(paths, pp_sign::TARGETS);
        for e in Endpoint::ALL {
            assert_eq!(Endpoint::from_path(e.path()), Some(e));
        }
        assert_eq!(Endpoint::from_path("/device/v1/approvals/"), None);
    }
}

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
/// An `approvals` create refusal's `retryAfterSeconds` is at most this: a day, the longest
/// limit window. The client prints it and exits rather than sleeping (PROTOCOL.md §14.1).
pub const CREATE_WAIT_CAP: u64 = 86_400;
/// `waitMs` is at most this (PROTOCOL.md §13.6).
pub const WAIT_MS_MAX: u32 = 25_000;
/// The client reads at most this many bytes of a response (PROTOCOL.md §3).
pub const RESPONSE_MAX: usize = 1_048_576;
/// Request bodies are at most this many bytes (PROTOCOL.md §3).
pub const REQUEST_MAX: usize = 65_536;
/// Request bodies of `approvals/sign` and `sign` are at most this many bytes (PROTOCOL.md §3, plan
/// SB8).
pub const SIGN_REQUEST_MAX: usize = 1_835_008;
/// Request bodies of `approvals` are at most this many bytes (protocol revision 3, plan SR-D5): the
/// review member carries up to 1 MiB of text as base64url.
pub const APPROVALS_REQUEST_MAX: usize = 1_835_008;
/// The lowest `hello` contract that takes `binding.intent` and the review member (protocol
/// revision 3, plan SR-D4). `pp run` sends neither to a server below it.
pub const INTENT_CONTRACT: u64 = 3;
/// The action a server returns is at most this many UTF-16 code units (PROTOCOL.md §13.5).
pub const ACTION_MAX_UNITS: usize = pp_core::display::MAX_ACTION;

// ---------------------------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------------------------

/// The nine endpoints (PROTOCOL.md §13.1); the client calls the first seven.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Hello,
    Enrol,
    EnrolStatus,
    Approvals,
    ApprovalsGet,
    ApprovalsCancel,
    Release,
    /// `approvals/sign` (PROTOCOL.md §13.10).
    SignApproval,
    /// `sign` (PROTOCOL.md §13.11).
    Sign,
}

impl Endpoint {
    /// Every endpoint, in PROTOCOL.md order.
    pub const ALL: [Endpoint; 9] = [
        Endpoint::Hello,
        Endpoint::Enrol,
        Endpoint::EnrolStatus,
        Endpoint::Approvals,
        Endpoint::ApprovalsGet,
        Endpoint::ApprovalsCancel,
        Endpoint::Release,
        Endpoint::SignApproval,
        Endpoint::Sign,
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
            Endpoint::SignApproval => "/device/v1/approvals/sign",
            Endpoint::Sign => "/device/v1/sign",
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

    /// The largest request body the target takes (PROTOCOL.md §13.1).
    pub fn request_max(self) -> usize {
        match self {
            Endpoint::SignApproval | Endpoint::Sign => SIGN_REQUEST_MAX,
            Endpoint::Approvals => APPROVALS_REQUEST_MAX,
            _ => REQUEST_MAX,
        }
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

/// `approvals`: `{ binding, requestDigest }`, or at revision 3 `{ binding, requestDigest, review }`
/// with `binding.intent` (plan SR-D3: the two go together).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateApprovalRequest {
    pub binding: WireBinding,
    pub request_digest: String,
    /// Revision 3: the script provider's records and text content (plan SR-D7).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub review: Option<WireReview>,
}

/// Present means `Some`: `null` is refused, as the reference reader refuses it, instead of being
/// read as absent (absent members default to `None`).
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn encode_error() -> ApiError {
    ApiError::Local(crate::error::LocalError::Encode)
}

impl CreateApprovalRequest {
    /// The revision 1/2 request for a validated binding without an intent, with its
    /// `requestDigest` (PROTOCOL.md §6). A binding with an intent needs
    /// [`CreateApprovalRequest::with_review`].
    pub fn new(binding: &CoreBinding) -> Result<CreateApprovalRequest, ApiError> {
        if binding.intent().is_some() {
            return Err(encode_error());
        }
        let request_digest =
            pp_core::digest::request_digest_hex(binding).map_err(|_| encode_error())?;
        Ok(CreateApprovalRequest {
            binding: WireBinding::from_core(binding),
            request_digest,
            review: None,
        })
    }

    /// The revision 3 request: a binding with an intent and the review member. Refused locally
    /// (never sent) when the binding has no intent, a list is over its cap, a record carries
    /// content without being a text file bound by content, or the content is over 1 MiB in total
    /// (plan SR-D7).
    pub fn with_review(
        binding: &CoreBinding,
        review: WireReview,
    ) -> Result<CreateApprovalRequest, ApiError> {
        if binding.intent().is_none() || !review.within_caps() || !review.content_ok() {
            return Err(encode_error());
        }
        let request_digest =
            pp_core::digest::request_digest_hex(binding).map_err(|_| encode_error())?;
        Ok(CreateApprovalRequest {
            binding: WireBinding::from_core(binding),
            request_digest,
            review: Some(review),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The review member (protocol revision 3, plan SR-D7)
// ---------------------------------------------------------------------------------------------

/// Most file records: the program, 255 argument files and 32 imports.
pub const REVIEW_MAX_FILES: usize = 288;
/// Most argument files.
pub const REVIEW_MAX_ARGUMENTS: usize = 255;
/// Most followed imports.
pub const REVIEW_MAX_IMPORTS: usize = 32;
/// Most inline argv indices.
pub const REVIEW_MAX_INLINE: usize = 16;
/// Most unresolved entries.
pub const REVIEW_MAX_UNRESOLVED: usize = 64;
/// Most remote entries.
pub const REVIEW_MAX_REMOTE: usize = 64;
/// Longest path, in bytes.
pub const REVIEW_PATH_MAX: usize = 4096;
/// Longest remote target, in characters (clean ASCII).
pub const REVIEW_TARGET_MAX: usize = 512;
/// Most decoded text content one review member carries, in total.
pub const REVIEW_CONTENT_MAX: usize = 1_048_576;

/// `{ files, inline, unresolved, remote }`, in that order. Paths are base64url of the raw bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireReview {
    pub files: Vec<WireReviewFile>,
    /// argv indices of inline code (`bash -c`), ascending.
    pub inline: Vec<u32>,
    pub unresolved: Vec<WireUnresolved>,
    pub remote: Vec<WireRemote>,
}

impl WireReview {
    /// Whether every list is within its cap (files 1 to 288, inline 16, unresolved 64, remote
    /// 64). The server checks these before it decodes any element (plan SR-D32).
    pub fn within_caps(&self) -> bool {
        (1..=REVIEW_MAX_FILES).contains(&self.files.len())
            && self.inline.len() <= REVIEW_MAX_INLINE
            && self.unresolved.len() <= REVIEW_MAX_UNRESOLVED
            && self.remote.len() <= REVIEW_MAX_REMOTE
    }

    /// Whether content rides only on text files bound by content, at most
    /// [`REVIEW_CONTENT_MAX`] decoded bytes in total (counted from the canonical base64url
    /// length, as the server counts it).
    pub fn content_ok(&self) -> bool {
        let mut total = 0usize;
        for f in &self.files {
            if let Some(c) = &f.content {
                if f.kind != ReviewKind::Text || f.binding != ReviewBinding::Content {
                    return false;
                }
                total = total.saturating_add(c.len() / 4 * 3 + (c.len() % 4).saturating_sub(1));
            }
        }
        total <= REVIEW_CONTENT_MAX
    }
}

/// The role byte of a record: program 0x00, argument 0x01, import 0x02.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReviewRole {
    Program,
    Argument,
    Import,
}

/// The kind byte of a record: binary 0x00, text 0x01.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReviewKind {
    Binary,
    Text,
}

/// How a file is bound: by content (with its SHA-256), by size only over 256 MiB, or by size only
/// because it could not be read (PROTOCOL.md §10.3 tags 0x01, 0x00, 0x02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReviewBinding {
    Content,
    Over,
    Unreadable,
}

/// A file's binding as the client builds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileBound {
    /// Bound by content; `content` is the text sent for review (from the same read that hashed
    /// it), `None` for a binary file or one past the content budget.
    Content {
        sha256: [u8; 32],
        content: Option<Vec<u8>>,
    },
    Over,
    Unreadable,
}

/// `{ path, real, role, size, x, kind, binding, sha256?, content? }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireReviewFile {
    pub path: String,
    pub real: String,
    pub role: ReviewRole,
    /// Decimal.
    pub size: String,
    pub x: bool,
    pub kind: ReviewKind,
    pub binding: ReviewBinding,
    /// Lower-case hex; present exactly when bound by content.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub sha256: Option<String>,
    /// Canonical base64url of the bytes; only for a text file bound by content.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub content: Option<String>,
}

impl WireReviewFile {
    /// A record from raw bytes.
    pub fn new(
        path: &[u8],
        real: &[u8],
        role: ReviewRole,
        size: u64,
        x: bool,
        kind: ReviewKind,
        bound: FileBound,
    ) -> WireReviewFile {
        let (binding, sha256, content) = match bound {
            FileBound::Content { sha256, content } => (
                ReviewBinding::Content,
                Some(pp_core::hex::encode(&sha256)),
                content.map(|c| encode_b64url(&c)),
            ),
            FileBound::Over => (ReviewBinding::Over, None, None),
            FileBound::Unreadable => (ReviewBinding::Unreadable, None, None),
        };
        WireReviewFile {
            path: encode_b64url(path),
            real: encode_b64url(real),
            role,
            size: size.to_string(),
            x,
            kind,
            binding,
            sha256,
            content,
        }
    }
}

/// Why a local import was not followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnresolvedWhy {
    Dynamic,
    Outside,
    Depth,
    Count,
    Size,
    Unreadable,
}

impl UnresolvedWhy {
    /// Every reason, in the vectors' order.
    pub const ALL: [UnresolvedWhy; 6] = [
        UnresolvedWhy::Dynamic,
        UnresolvedWhy::Outside,
        UnresolvedWhy::Depth,
        UnresolvedWhy::Count,
        UnresolvedWhy::Size,
        UnresolvedWhy::Unreadable,
    ];

    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            UnresolvedWhy::Dynamic => "dynamic",
            UnresolvedWhy::Outside => "outside",
            UnresolvedWhy::Depth => "depth",
            UnresolvedWhy::Count => "count",
            UnresolvedWhy::Size => "size",
            UnresolvedWhy::Unreadable => "unreadable",
        }
    }
}

/// `{ path, why }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireUnresolved {
    pub path: String,
    pub why: UnresolvedWhy,
}

impl WireUnresolved {
    pub fn new(path: &[u8], why: UnresolvedWhy) -> WireUnresolved {
        WireUnresolved {
            path: encode_b64url(path),
            why,
        }
    }
}

/// What a line that fetches and runs remote code does (heuristic).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteKind {
    #[serde(rename = "pipe-shell")]
    PipeShell,
    #[serde(rename = "download-exec")]
    DownloadExec,
    #[serde(rename = "pip")]
    Pip,
    #[serde(rename = "npm")]
    Npm,
    #[serde(rename = "git-clone")]
    GitClone,
    #[serde(rename = "docker")]
    Docker,
    #[serde(rename = "go-run")]
    GoRun,
    #[serde(rename = "eval-subst")]
    EvalSubst,
    #[serde(rename = "base64-shell")]
    Base64Shell,
}

impl RemoteKind {
    /// Every kind, in the vectors' order.
    pub const ALL: [RemoteKind; 9] = [
        RemoteKind::PipeShell,
        RemoteKind::DownloadExec,
        RemoteKind::Pip,
        RemoteKind::Npm,
        RemoteKind::GitClone,
        RemoteKind::Docker,
        RemoteKind::GoRun,
        RemoteKind::EvalSubst,
        RemoteKind::Base64Shell,
    ];

    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            RemoteKind::PipeShell => "pipe-shell",
            RemoteKind::DownloadExec => "download-exec",
            RemoteKind::Pip => "pip",
            RemoteKind::Npm => "npm",
            RemoteKind::GitClone => "git-clone",
            RemoteKind::Docker => "docker",
            RemoteKind::GoRun => "go-run",
            RemoteKind::EvalSubst => "eval-subst",
            RemoteKind::Base64Shell => "base64-shell",
        }
    }
}

/// `{ file, line, kind, target }`; `file` names a record of the set (plan SR-D32).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireRemote {
    pub file: String,
    pub line: u32,
    pub kind: RemoteKind,
    pub target: String,
}

impl WireRemote {
    pub fn new(file: &[u8], line: u32, kind: RemoteKind, target: &str) -> WireRemote {
        WireRemote {
            file: encode_b64url(file),
            line,
            kind,
            target: target.to_owned(),
        }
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

/// The length of a base64url text, for hand-written `Debug` impls: data, messages, signatures,
/// host keys and session ids never reach a log through `{:?}` (plan §4 invariant 5).
struct Chars(usize);

impl std::fmt::Debug for Chars {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} chars", self.0)
    }
}

/// One `session-bind@openssh.com` as received (PROTOCOL.md §6.4): base64url of the host key blob,
/// the session id and the host's signature blob, and the forwarding flag. `Debug` shows lengths.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireBind {
    pub host_key: String,
    pub session_id: String,
    pub signature: String,
    pub forwarding: bool,
}

/// `login = { binds }`: every bind of the agent connection, in the order received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireLogin {
    pub binds: Vec<WireBind>,
}

/// `repo = { root, origin? }`, as `pp ssh-sign` collected it (D15, SB29a). `Debug` shows lengths:
/// a path can name a person.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireRepo {
    pub root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

/// `sshsig = { message, repo? }`: base64url of the message the signed data hashes; or, hash-only
/// (plan SB28a, an SSHSIG asked for on the agent socket), `{ binds? }`: no message, no repo, and
/// the session binds received on that agent connection when there were any.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireSshsig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<WireRepo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binds: Option<Vec<WireBind>>,
}

/// The `sign` member of `approvals/sign` and `sign` (PROTOCOL.md §6.4, plan SB7), byte fields as
/// canonical base64url. Member order is the vectors'. The caller checks every field against its
/// cap before encoding it (plan SB9). `Debug` shows the refs, the algorithm, the purpose and
/// lengths only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireSign {
    pub entry_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_version: Option<String>,
    pub public_key: String,
    pub algorithm: String,
    pub purpose: String,
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<WireLogin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sshsig: Option<WireSshsig>,
}

impl std::fmt::Debug for WireBind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireBind")
            .field("host_key", &Chars(self.host_key.len()))
            .field("session_id", &Chars(self.session_id.len()))
            .field("signature", &Chars(self.signature.len()))
            .field("forwarding", &self.forwarding)
            .finish()
    }
}

impl std::fmt::Debug for WireRepo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireRepo")
            .field("root", &Chars(self.root.len()))
            .field("origin", &self.origin.as_ref().map(|o| Chars(o.len())))
            .finish()
    }
}

impl std::fmt::Debug for WireSshsig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireSshsig")
            .field("message", &self.message.as_ref().map(|m| Chars(m.len())))
            .field("repo", &self.repo)
            .field("binds", &self.binds)
            .finish()
    }
}

impl std::fmt::Debug for WireSign {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireSign")
            .field("entry_ref", &self.entry_ref)
            .field("entry_version", &self.entry_version)
            .field("public_key", &Chars(self.public_key.len()))
            .field("algorithm", &self.algorithm)
            .field("purpose", &self.purpose)
            .field("data", &Chars(self.data.len()))
            .field("login", &self.login)
            .field("sshsig", &self.sshsig)
            .finish()
    }
}

/// `approvals/sign`: `{ sign, requestDigest }` (PROTOCOL.md §13.10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSignApprovalRequest {
    pub sign: WireSign,
    pub request_digest: String,
}

/// `sign`: `{ approvalId, requestDigest, sign }` (PROTOCOL.md §13.11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignRequest {
    pub approval_id: String,
    pub request_digest: String,
    pub sign: WireSign,
}

impl SignRequest {
    /// The sign call for `approval_id`, with exactly the request that was approved.
    pub fn new(approval_id: &ApprovalId, approved: &CreateSignApprovalRequest) -> SignRequest {
        SignRequest {
            approval_id: approval_id.as_str().to_owned(),
            request_digest: approved.request_digest.clone(),
            sign: approved.sign.clone(),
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

/// The answer to `approvals` (design §4.2 `RequestResult` minus `link_required`, plus `refused`),
/// and, with `R` = [`SignCreateRefusal`], to `approvals/sign` (PROTOCOL.md §13.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateOutcome<R = CreateRefusal> {
    /// The server's `action`, `url`, `tier` and `notified` are checked or ignored, never kept.
    Pending {
        approval_id: ApprovalId,
        /// Unix seconds.
        expires_at: u64,
    },
    /// The owner has no passkey. `enrolUrl` is never kept.
    NotEnrolled,
    /// `retry_after` here and in the next two is the real wait, capped at a day, not 60.
    CoolingDown {
        retry_after: u64,
    },
    RateLimited {
        retry_after: u64,
    },
    SessionLocked {
        retry_after: u64,
    },
    Refused(R),
}

/// The answer to `approvals/sign`.
pub type SignCreateOutcome = CreateOutcome<SignCreateRefusal>;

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

/// `refused` codes of `approvals/sign`: those of `approvals` plus `bad_data` (a §6.4 check
/// failed) and `algorithm_not_allowed` (PROTOCOL.md §13.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignCreateRefusal {
    InvalidRequest,
    Policy,
    DigestMismatch,
    BadData,
    AlgorithmNotAllowed,
}

impl SignCreateRefusal {
    /// Every code, in PROTOCOL.md order.
    pub const ALL: [SignCreateRefusal; 5] = [
        SignCreateRefusal::InvalidRequest,
        SignCreateRefusal::Policy,
        SignCreateRefusal::DigestMismatch,
        SignCreateRefusal::BadData,
        SignCreateRefusal::AlgorithmNotAllowed,
    ];

    /// The wire code.
    pub fn code(self) -> &'static str {
        match self {
            SignCreateRefusal::InvalidRequest => "invalid_request",
            SignCreateRefusal::Policy => "policy",
            SignCreateRefusal::DigestMismatch => "digest_mismatch",
            SignCreateRefusal::BadData => "bad_data",
            SignCreateRefusal::AlgorithmNotAllowed => "algorithm_not_allowed",
        }
    }

    fn parse(s: &str) -> Option<SignCreateRefusal> {
        SignCreateRefusal::ALL.into_iter().find(|c| c.code() == s)
    }
}

/// `{ ok: false, code }` codes of `sign`: those of `release` plus four (PROTOCOL.md §13.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignRefusal {
    NoGrant,
    NotFound,
    EntryInactive,
    TooShort,
    Unavailable,
    Policy,
    AlgorithmNotAllowed,
    /// The entry's key is not `publicKey`.
    KeyMismatch,
    /// A §6.4 check failed in the vault.
    BadData,
    /// The entry holds no signing key (D19).
    NotSigningKey,
}

impl SignRefusal {
    /// Every code, in PROTOCOL.md order.
    pub const ALL: [SignRefusal; 10] = [
        SignRefusal::NoGrant,
        SignRefusal::NotFound,
        SignRefusal::EntryInactive,
        SignRefusal::TooShort,
        SignRefusal::Unavailable,
        SignRefusal::Policy,
        SignRefusal::AlgorithmNotAllowed,
        SignRefusal::KeyMismatch,
        SignRefusal::BadData,
        SignRefusal::NotSigningKey,
    ];

    /// The wire code.
    pub fn code(self) -> &'static str {
        match self {
            SignRefusal::NoGrant => "no_grant",
            SignRefusal::NotFound => "not_found",
            SignRefusal::EntryInactive => "entry_inactive",
            SignRefusal::TooShort => "too_short",
            SignRefusal::Unavailable => "unavailable",
            SignRefusal::Policy => "policy",
            SignRefusal::AlgorithmNotAllowed => "algorithm_not_allowed",
            SignRefusal::KeyMismatch => "key_mismatch",
            SignRefusal::BadData => "bad_data",
            SignRefusal::NotSigningKey => "not_signing_key",
        }
    }

    /// The code for the wire string.
    pub fn parse(s: &str) -> Option<SignRefusal> {
        SignRefusal::ALL.into_iter().find(|c| c.code() == s)
    }
}

/// The answer to `sign`. `Debug` shows the signature's length only.
#[derive(Clone, PartialEq, Eq)]
pub enum SignOutcome {
    /// The SSH signature blob (`string algorithm ‖ string signature`), checked for the request's
    /// algorithm and its length (plan SB24) and otherwise returned as is.
    Signed { signature: Vec<u8> },
    Refused {
        code: SignRefusal,
        /// Capped at 60.
        retry_after: Option<u64>,
    },
}

impl std::fmt::Debug for SignOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignOutcome::Signed { signature } => f
                .debug_struct("Signed")
                .field("signature", &format_args!("{} bytes", signature.len()))
                .finish(),
            SignOutcome::Refused { code, retry_after } => f
                .debug_struct("Refused")
                .field("code", code)
                .field("retry_after", retry_after)
                .finish(),
        }
    }
}

/// The signature length of each algorithm pp asks for (PROTOCOL.md §13.11; `ssh-agent.json`
/// `signatureLengths`).
pub const SIGNATURE_LENGTHS: [(&str, usize); 2] =
    [("ssh-ed25519", 64), ("ssh-mldsa44-ed25519", 2484)];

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

/// A create refusal's required `retryAfterSeconds`: like [`required_retry`], but capped at
/// [`CREATE_WAIT_CAP`], since the client only prints it (#56).
fn required_wait(v: Option<&serde_json::Value>) -> Result<u64, ApiError> {
    v.and_then(|n| n.as_u64().filter(|s| n.is_u64() && *s >= 1))
        .map(|s| s.min(CREATE_WAIT_CAP))
        .ok_or(unexpected(Unexpected::BadRetryAfter))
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
fn parse_create_with<R>(
    status: u16,
    body: &[u8],
    refusal: fn(&str) -> Option<R>,
) -> Result<CreateOutcome<R>, ApiError> {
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
            retry_after: required_wait(r.retry_after_seconds.as_ref())?,
        }),
        "rate_limited" => Ok(CreateOutcome::RateLimited {
            retry_after: required_wait(r.retry_after_seconds.as_ref())?,
        }),
        "session_locked" => Ok(CreateOutcome::SessionLocked {
            retry_after: required_wait(r.retry_after_seconds.as_ref())?,
        }),
        "refused" => r
            .code
            .as_deref()
            .and_then(refusal)
            .map(CreateOutcome::Refused)
            .ok_or(unexpected(Unexpected::UnknownCode)),
        _ => Err(unexpected(Unexpected::UnknownStatus)),
    }
}

/// Parses an `approvals` answer.
pub fn parse_create(status: u16, body: &[u8]) -> Result<CreateOutcome, ApiError> {
    parse_create_with(status, body, CreateRefusal::parse)
}

/// Parses an `approvals/sign` answer: as `approvals`, with the sign refusal codes (PROTOCOL.md
/// §13.10). A 404 is `Rejected { status: 404 }`: the server cannot sign.
pub fn parse_sign_create(status: u16, body: &[u8]) -> Result<SignCreateOutcome, ApiError> {
    parse_create_with(status, body, SignCreateRefusal::parse)
}

/// Checks a signature blob for `algorithm` (plan SB24): `string algorithm ‖ string signature`,
/// the algorithm the request's, the signature of its fixed length, nothing after. No
/// cryptographic check: the signature is not secret, and a bad one only fails the login.
fn signature_blob_ok(blob: &[u8], algorithm: &str) -> bool {
    fn string(b: &[u8]) -> Option<(&[u8], &[u8])> {
        let (len, rest) = b.split_first_chunk::<4>()?;
        let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
        (len <= rest.len()).then(|| rest.split_at(len))
    }
    let Some(&(_, want_len)) = SIGNATURE_LENGTHS.iter().find(|(a, _)| *a == algorithm) else {
        return false;
    };
    let Some((alg, rest)) = string(blob) else {
        return false;
    };
    let Some((sig, rest)) = string(rest) else {
        return false;
    };
    alg == algorithm.as_bytes() && sig.len() == want_len && rest.is_empty()
}

/// Parses a `sign` answer for a request whose algorithm is `algorithm` (PROTOCOL.md §13.11). A
/// signature that is not canonical base64url, or whose blob fails the SB24 check, is
/// `Unexpected::Malformed` (exit 71).
pub fn parse_sign(status: u16, body: &[u8], algorithm: &str) -> Result<SignOutcome, ApiError> {
    ok_or_http(status, body)?;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Raw {
        ok: bool,
        signature: Option<String>,
        code: Option<String>,
        retry_after_seconds: Option<serde_json::Value>,
    }
    let r: Raw = json(body)?;
    if r.ok {
        let signature = r
            .signature
            .as_deref()
            .and_then(decode_b64url)
            .filter(|b| signature_blob_ok(b, algorithm))
            .ok_or(unexpected(Unexpected::Malformed))?;
        Ok(SignOutcome::Signed { signature })
    } else {
        let code = r
            .code
            .as_deref()
            .and_then(SignRefusal::parse)
            .ok_or(unexpected(Unexpected::UnknownCode))?;
        Ok(SignOutcome::Refused {
            code,
            retry_after: retry(r.retry_after_seconds.as_ref())?,
        })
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
    fn a_create_refusal_keeps_the_real_wait_up_to_a_day() {
        // #56: `pp` prints the wait and exits, so it is not capped at the 60 s poll cap.
        assert_eq!(
            parse_create(200, br#"{"status":"rate_limited","retryAfterSeconds":155}"#),
            Ok(CreateOutcome::RateLimited { retry_after: 155 })
        );
        assert_eq!(
            parse_create(200, br#"{"status":"cooling_down","retryAfterSeconds":600}"#),
            Ok(CreateOutcome::CoolingDown { retry_after: 600 })
        );
        assert_eq!(
            parse_create(
                200,
                br#"{"status":"session_locked","retryAfterSeconds":3600}"#
            ),
            Ok(CreateOutcome::SessionLocked { retry_after: 3600 })
        );
        assert_eq!(
            parse_create(
                200,
                br#"{"status":"rate_limited","retryAfterSeconds":200000}"#
            ),
            Ok(CreateOutcome::RateLimited {
                retry_after: CREATE_WAIT_CAP
            })
        );
        assert_eq!(CREATE_WAIT_CAP, 86_400);
        // Everything else the client waits on is still capped at 60.
        assert_eq!(
            parse_enrol(200, br#"{"status":"rate_limited","retryAfterSeconds":600}"#),
            Ok(EnrolOutcome::RateLimited { retry_after: 60 })
        );
        assert_eq!(
            http_error(429, br#"{"error":"rate_limited","retryAfterSeconds":600}"#),
            ApiError::RateLimited {
                retry_after: Some(60)
            }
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

    /// Protocol revision 2 (`--no-masking`): the server answers contract 2 with minContract 1,
    /// which the unchanged enrol range accepts; the client reads the contract to gate the flag.
    #[test]
    fn hello_with_contract_2_and_min_contract_1_is_accepted() {
        assert_eq!(
            parse_hello(
                200,
                br#"{"contract":2,"minContract":1,"features":["pp-v1"]}"#
            ),
            Ok(Hello {
                contract: 2,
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
    fn endpoint_paths_are_the_nine_targets() {
        let paths: Vec<&str> = Endpoint::ALL.iter().map(|e| e.path()).collect();
        assert_eq!(paths, pp_sign::TARGETS);
        for e in Endpoint::ALL {
            assert_eq!(Endpoint::from_path(e.path()), Some(e));
        }
        assert_eq!(Endpoint::from_path("/device/v1/approvals/"), None);
    }
}

/// The sign targets (PROTOCOL.md §6.4, §13.10, §13.11; plan SB7, SB24).
#[cfg(test)]
mod sign_tests {
    use super::*;

    fn vector(name: &str) -> serde_json::Value {
        let path = format!(
            "{}/../../testdata/wire/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_slice(&std::fs::read(path).expect("vector")).expect("json")
    }

    fn body_text(v: &serde_json::Value) -> &str {
        v["request"]["bodyText"].as_str().expect("bodyText")
    }

    #[test]
    fn both_sign_bodies_round_trip_the_vectors_byte_for_byte() {
        let v = vector("approvals-sign");
        let req: CreateSignApprovalRequest =
            serde_json::from_str(body_text(&v)).expect("approvals/sign body");
        assert_eq!(serde_json::to_string(&req).unwrap(), body_text(&v));
        let v = vector("sign");
        let req: SignRequest = serde_json::from_str(body_text(&v)).expect("sign body");
        assert_eq!(serde_json::to_string(&req).unwrap(), body_text(&v));
        // Every negative request of both files parses, except the one with an unknown member,
        // which the strict reader refuses.
        for name in ["approvals-sign", "sign"] {
            let v = vector(name);
            for n in v["negativeRequests"].as_array().unwrap() {
                let text = n["request"]["bodyText"].as_str().unwrap();
                let parsed = if name == "sign" {
                    serde_json::from_str::<SignRequest>(text).is_ok()
                } else {
                    serde_json::from_str::<CreateSignApprovalRequest>(text).is_ok()
                };
                assert_eq!(parsed, n["rule"] != "§6.4 strict reader", "{}", n["name"]);
            }
        }
    }

    #[test]
    fn optional_members_are_left_out_not_null() {
        let sign = WireSign {
            entry_ref: "r".into(),
            entry_version: None,
            public_key: "AA".into(),
            algorithm: "ssh-ed25519".into(),
            purpose: "sshsig".into(),
            data: "AA".into(),
            login: None,
            sshsig: Some(WireSshsig {
                message: Some("AA".into()),
                repo: Some(WireRepo {
                    root: "/w".into(),
                    origin: None,
                }),
                binds: None,
            }),
        };
        assert_eq!(
            serde_json::to_string(&sign).unwrap(),
            r#"{"entryRef":"r","publicKey":"AA","algorithm":"ssh-ed25519","purpose":"sshsig","data":"AA","sshsig":{"message":"AA","repo":{"root":"/w"}}}"#
        );
    }

    #[test]
    fn a_hash_only_sshsig_has_no_message_member() {
        let mut sign = WireSign {
            entry_ref: "r".into(),
            entry_version: None,
            public_key: "AA".into(),
            algorithm: "ssh-ed25519".into(),
            purpose: "sshsig".into(),
            data: "AA".into(),
            login: None,
            sshsig: Some(WireSshsig {
                message: None,
                repo: None,
                binds: None,
            }),
        };
        assert_eq!(
            serde_json::to_string(&sign).unwrap(),
            r#"{"entryRef":"r","publicKey":"AA","algorithm":"ssh-ed25519","purpose":"sshsig","data":"AA","sshsig":{}}"#
        );
        sign.sshsig = Some(WireSshsig {
            message: None,
            repo: None,
            binds: Some(vec![WireBind {
                host_key: "AA".into(),
                session_id: "AA".into(),
                signature: "AA".into(),
                forwarding: true,
            }]),
        });
        let text = serde_json::to_string(&sign).unwrap();
        assert!(
            text.ends_with(r#""sshsig":{"binds":[{"hostKey":"AA","sessionId":"AA","signature":"AA","forwarding":true}]}}"#),
            "{text}"
        );
        assert_eq!(serde_json::from_str::<WireSign>(&text).unwrap(), sign);
    }

    #[test]
    fn debug_never_shows_data_message_or_signatures() {
        let marker = "MARKERMARKERMARKER";
        let sign = WireSign {
            entry_ref: "r".into(),
            entry_version: Some("v1".into()),
            public_key: marker.into(),
            algorithm: "ssh-ed25519".into(),
            purpose: "login".into(),
            data: marker.into(),
            login: Some(WireLogin {
                binds: vec![WireBind {
                    host_key: marker.into(),
                    session_id: marker.into(),
                    signature: marker.into(),
                    forwarding: false,
                }],
            }),
            sshsig: Some(WireSshsig {
                message: Some(marker.into()),
                repo: Some(WireRepo {
                    root: marker.into(),
                    origin: Some(marker.into()),
                }),
                binds: Some(vec![WireBind {
                    host_key: marker.into(),
                    session_id: marker.into(),
                    signature: marker.into(),
                    forwarding: true,
                }]),
            }),
        };
        let a = CreateSignApprovalRequest {
            sign: sign.clone(),
            request_digest: "d".into(),
        };
        let s = SignRequest {
            approval_id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            request_digest: "d".into(),
            sign,
        };
        for text in [format!("{a:?}"), format!("{s:#?}")] {
            assert!(!text.contains(marker), "{text}");
            assert!(text.contains("ssh-ed25519"), "{text}");
        }
        let o = SignOutcome::Signed {
            signature: marker.as_bytes().to_vec(),
        };
        let text = format!("{o:?}");
        assert!(!text.contains(marker) && !text.contains("77, 65"), "{text}");
    }

    #[test]
    fn the_sign_targets_take_bodies_up_to_1_75_mib() {
        assert_eq!(SIGN_REQUEST_MAX, 1_835_008);
        for e in Endpoint::ALL {
            let want = match e {
                Endpoint::SignApproval | Endpoint::Sign => SIGN_REQUEST_MAX,
                Endpoint::Approvals => APPROVALS_REQUEST_MAX,
                _ => REQUEST_MAX,
            };
            assert_eq!(e.request_max(), want, "{e:?}");
        }
    }

    #[test]
    fn approvals_sign_answers_parse_like_approvals_plus_the_sign_codes() {
        let v = vector("approvals-sign");
        for r in v["responses"].as_array().unwrap() {
            let body = serde_json::to_vec(&r["body"]).unwrap();
            let got = parse_sign_create(200, &body);
            let name = r["name"].as_str().unwrap();
            if r.get("client").is_some() {
                assert!(got.is_err(), "{name}");
                continue;
            }
            let got = got.expect("parses");
            match name {
                "pending" => assert!(matches!(got, CreateOutcome::Pending { .. })),
                "not_enrolled" => assert_eq!(got, CreateOutcome::NotEnrolled),
                "cooling_down" => assert_eq!(got, CreateOutcome::CoolingDown { retry_after: 30 }),
                "rate_limited" => assert_eq!(got, CreateOutcome::RateLimited { retry_after: 60 }),
                "session_locked" => {
                    assert_eq!(got, CreateOutcome::SessionLocked { retry_after: 300 })
                }
                n => {
                    let code = n.strip_prefix("refused: ").expect("a refusal");
                    assert_eq!(
                        got,
                        CreateOutcome::Refused(SignCreateRefusal::parse(code).unwrap()),
                        "{n}"
                    );
                }
            }
        }
        for c in SignCreateRefusal::ALL {
            let body = format!(r#"{{"status":"refused","code":"{}"}}"#, c.code());
            assert_eq!(
                parse_sign_create(200, body.as_bytes()),
                Ok(CreateOutcome::Refused(c))
            );
        }
        for code in ["bad_data", "algorithm_not_allowed"] {
            let body = format!(r#"{{"status":"refused","code":"{code}"}}"#);
            // `approvals` (release) does not know the sign codes.
            assert_eq!(
                parse_create(200, body.as_bytes()),
                Err(ApiError::Unexpected(Unexpected::UnknownCode))
            );
        }
        assert_eq!(
            parse_sign_create(200, br#"{"status":"refused","code":"no_grant"}"#),
            Err(ApiError::Unexpected(Unexpected::UnknownCode))
        );
        assert_eq!(
            parse_sign_create(404, br#"{"error":"not_found"}"#),
            Err(ApiError::Rejected { status: 404 })
        );
    }

    #[test]
    fn the_sign_refusal_tables_are_exact() {
        let create: Vec<&str> = SignCreateRefusal::ALL.iter().map(|c| c.code()).collect();
        assert_eq!(
            create,
            [
                "invalid_request",
                "policy",
                "digest_mismatch",
                "bad_data",
                "algorithm_not_allowed"
            ]
        );
        let sign: Vec<&str> = SignRefusal::ALL.iter().map(|c| c.code()).collect();
        assert_eq!(
            sign,
            [
                "no_grant",
                "not_found",
                "entry_inactive",
                "too_short",
                "unavailable",
                "policy",
                "algorithm_not_allowed",
                "key_mismatch",
                "bad_data",
                "not_signing_key"
            ]
        );
    }

    #[test]
    fn sign_answers_follow_the_vectors_and_the_blob_is_checked() {
        let v = vector("sign");
        for r in v["responses"].as_array().unwrap() {
            let body = serde_json::to_vec(&r["body"]).unwrap();
            let got = parse_sign(200, &body, "ssh-ed25519");
            let name = r["name"].as_str().unwrap();
            if r.get("client").is_some() {
                assert_eq!(
                    got,
                    Err(ApiError::Unexpected(Unexpected::Malformed)),
                    "{name}"
                );
                continue;
            }
            match name {
                "ok" => {
                    let want =
                        pp_core::wire::decode_b64url(r["body"]["signature"].as_str().unwrap())
                            .unwrap();
                    assert_eq!(got, Ok(SignOutcome::Signed { signature: want }));
                }
                _ => {
                    let code = r["body"]["code"].as_str().unwrap();
                    assert_eq!(
                        got,
                        Ok(SignOutcome::Refused {
                            code: SignRefusal::parse(code).unwrap(),
                            retry_after: r["body"]["retryAfterSeconds"].as_u64()
                        }),
                        "{name}"
                    );
                }
            }
        }
        // The right blob for another request's algorithm is refused too.
        let ok = &v["responses"][0]["body"];
        assert_eq!(
            parse_sign(200, &serde_json::to_vec(ok).unwrap(), "ssh-mldsa44-ed25519"),
            Err(ApiError::Unexpected(Unexpected::Malformed))
        );
    }

    fn blob(alg: &str, sig_len: usize, extra: &[u8]) -> String {
        let mut b = Vec::new();
        b.extend_from_slice(&u32::try_from(alg.len()).unwrap().to_be_bytes());
        b.extend_from_slice(alg.as_bytes());
        b.extend_from_slice(&u32::try_from(sig_len).unwrap().to_be_bytes());
        b.extend(std::iter::repeat_n(7u8, sig_len));
        b.extend_from_slice(extra);
        pp_core::wire::encode_b64url(&b)
    }

    #[test]
    fn a_signature_blob_must_have_the_algorithm_and_length_of_the_request() {
        let ok = |alg: &str, len: usize, extra: &[u8], want: &str| {
            let body = format!(r#"{{"ok":true,"signature":"{}"}}"#, blob(alg, len, extra));
            parse_sign(200, body.as_bytes(), want)
        };
        assert!(matches!(
            ok("ssh-ed25519", 64, b"", "ssh-ed25519"),
            Ok(SignOutcome::Signed { .. })
        ));
        assert!(matches!(
            ok("ssh-mldsa44-ed25519", 2484, b"", "ssh-mldsa44-ed25519"),
            Ok(SignOutcome::Signed { .. })
        ));
        let bad = Err(ApiError::Unexpected(Unexpected::Malformed));
        assert_eq!(ok("ssh-ed25519", 65, b"", "ssh-ed25519"), bad);
        assert_eq!(ok("ssh-ed25519", 64, b"\0", "ssh-ed25519"), bad);
        assert_eq!(
            ok("ssh-mldsa44-ed25519", 2483, b"", "ssh-mldsa44-ed25519"),
            bad
        );
        assert_eq!(ok("ssh-ed25519", 64, b"", "ssh-rsa"), bad);
        assert_eq!(ok("ssh-rsa", 64, b"", "ssh-rsa"), bad);
        for body in [
            r#"{"ok":true}"#,
            r#"{"ok":true,"signature":"AA=="}"#,
            r#"{"ok":true,"signature":7}"#,
            r#"{"ok":false,"code":"frob"}"#,
            r#"{"ok":false,"code":"key_mismatch","retryAfterSeconds":0}"#,
        ] {
            assert!(
                parse_sign(200, body.as_bytes(), "ssh-ed25519").is_err(),
                "{body}"
            );
        }
        assert_eq!(
            parse_sign(
                200,
                br#"{"ok":false,"code":"unavailable","retryAfterSeconds":90}"#,
                "ssh-ed25519"
            ),
            Ok(SignOutcome::Refused {
                code: SignRefusal::Unavailable,
                retry_after: Some(60)
            })
        );
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;

    fn vector(name: &str) -> serde_json::Value {
        let path = format!(
            "{}/../../testdata/wire/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_slice(&std::fs::read(path).expect("vector")).expect("json")
    }

    fn b64(v: &serde_json::Value) -> Vec<u8> {
        decode_b64url(v.as_str().expect("string")).expect("base64url")
    }

    fn unhex(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect();
        v.try_into().expect("32 bytes")
    }

    fn parse<T: serde::de::DeserializeOwned>(v: &serde_json::Value) -> T {
        serde_json::from_value(v.clone()).expect("parses")
    }

    /// The review member of `approvals-v3.json`, rebuilt from raw bytes with the constructors.
    fn review_from_raw(m: &serde_json::Value) -> WireReview {
        let files = m["files"]
            .as_array()
            .expect("files")
            .iter()
            .map(|f| {
                let bound = match f["binding"].as_str() {
                    Some("content") => FileBound::Content {
                        sha256: unhex(f["sha256"].as_str().expect("sha256")),
                        content: f.get("content").map(b64),
                    },
                    Some("over") => FileBound::Over,
                    _ => FileBound::Unreadable,
                };
                WireReviewFile::new(
                    &b64(&f["path"]),
                    &b64(&f["real"]),
                    parse(&f["role"]),
                    f["size"].as_str().expect("size").parse().expect("u64"),
                    f["x"].as_bool().expect("x"),
                    parse(&f["kind"]),
                    bound,
                )
            })
            .collect();
        let unresolved = m["unresolved"]
            .as_array()
            .expect("unresolved")
            .iter()
            .map(|u| WireUnresolved::new(&b64(&u["path"]), parse(&u["why"])))
            .collect();
        let remote = m["remote"]
            .as_array()
            .expect("remote")
            .iter()
            .map(|r| {
                WireRemote::new(
                    &b64(&r["file"]),
                    u32::try_from(r["line"].as_u64().expect("line")).expect("u32"),
                    parse(&r["kind"]),
                    r["target"].as_str().expect("target"),
                )
            })
            .collect();
        WireReview {
            files,
            inline: parse(&m["inline"]),
            unresolved,
            remote,
        }
    }

    /// Revision 3 (plan R1): the approvals body with a review member, built from the validated
    /// binding (intent included) and raw bytes, serialises byte for byte as the vector.
    #[test]
    fn the_approvals_body_with_a_review_member_serialises_as_approvals_v3() {
        let v = vector("approvals-v3");
        let body = &v["request"]["body"];
        let text = v["request"]["bodyText"].as_str().expect("bodyText");
        let core = parse::<WireBinding>(&body["binding"])
            .into_core()
            .expect("valid binding");
        assert_eq!(core.intent(), Some("Deploys the site build to staging"));
        let req = CreateApprovalRequest::with_review(&core, review_from_raw(&body["review"]))
            .expect("request");
        assert_eq!(serde_json::to_string(&req).expect("json"), text);
        assert_eq!(
            req.request_digest,
            body["requestDigest"].as_str().expect("d")
        );
        // And the text parses strictly back to the same request.
        let back: CreateApprovalRequest = serde_json::from_str(text).expect("parses");
        assert_eq!(back, req);
        assert!(text.len() <= APPROVALS_REQUEST_MAX);
    }

    /// The review member and `binding.intent` go together (plan SR-D3): a binding with an intent
    /// is not sent without a review, nor a review without an intent.
    #[test]
    fn intent_and_review_are_sent_together_or_not_at_all() {
        let v = vector("approvals-v3");
        let body = &v["request"]["body"];
        let core = parse::<WireBinding>(&body["binding"])
            .into_core()
            .expect("valid binding");
        assert_eq!(
            CreateApprovalRequest::new(&core),
            Err(ApiError::Local(crate::error::LocalError::Encode))
        );
        let plain = CoreBinding::new(core.to_input()).expect("valid");
        assert_eq!(
            CreateApprovalRequest::with_review(&plain, review_from_raw(&body["review"])),
            Err(ApiError::Local(crate::error::LocalError::Encode))
        );
        // A revision 1/2 request carries no review member at all.
        let req = CreateApprovalRequest::new(&plain).expect("request");
        assert_eq!(req.review, None);
        assert!(
            !serde_json::to_string(&req)
                .expect("json")
                .contains("review")
        );
    }

    /// A list over its cap is not sent (plan SR-D7): files 1 to 288, inline 16, unresolved 64,
    /// remote 64.
    #[test]
    fn a_review_member_over_a_list_cap_is_not_sent() {
        let v = vector("approvals-v3");
        let body = &v["request"]["body"];
        let core = parse::<WireBinding>(&body["binding"])
            .into_core()
            .expect("valid binding");
        let base = review_from_raw(&body["review"]);
        let over: [fn(&mut WireReview); 8] = [
            // Content on a binary record, or on one not bound by content (sec-R1 MINOR-3).
            |r| r.files[0].content = Some(encode_b64url(b"x")),
            |r| {
                r.files[2].binding = ReviewBinding::Over;
                r.files[2].sha256 = None;
            },
            // Over 1 MiB of decoded content in total.
            |r| {
                let big = encode_b64url(&vec![b'a'; REVIEW_CONTENT_MAX]);
                r.files[1].content = Some(big);
            },
            |r| r.files.clear(),
            |r| {
                let f = r.files[0].clone();
                r.files.resize(REVIEW_MAX_FILES + 1, f);
            },
            |r| r.inline = (1..=17).collect(),
            |r| {
                let u = r.unresolved[0].clone();
                r.unresolved.resize(REVIEW_MAX_UNRESOLVED + 1, u);
            },
            |r| {
                let x = r.remote[0].clone();
                r.remote.resize(REVIEW_MAX_REMOTE + 1, x);
            },
        ];
        for (i, f) in over.iter().enumerate() {
            let mut r = base.clone();
            f(&mut r);
            assert_eq!(
                CreateApprovalRequest::with_review(&core, r),
                Err(ApiError::Local(crate::error::LocalError::Encode)),
                "{i}"
            );
        }
        assert!(CreateApprovalRequest::with_review(&core, base).is_ok());
    }

    /// The member is read strictly: unknown or missing members and strings outside the fixed
    /// vocabularies are refused (a role is never an inherited name).
    #[test]
    fn the_review_member_is_parsed_strictly() {
        let v = vector("approvals-v3");
        let review = &v["request"]["body"]["review"];
        assert!(serde_json::from_value::<WireReview>(review.clone()).is_ok());
        let mut bad = Vec::new();
        let mut x = review.clone();
        x["extra"] = serde_json::json!(1);
        bad.push(x);
        let mut x = review.clone();
        x.as_object_mut().expect("o").remove("remote");
        bad.push(x);
        for (member, value) in [
            ("role", serde_json::json!("constructor")),
            ("role", serde_json::json!("__proto__")),
            ("kind", serde_json::json!("data")),
            ("binding", serde_json::json!("hash")),
            ("x", serde_json::json!(1)),
            ("size", serde_json::json!(19)),
            ("note", serde_json::json!("x")),
        ] {
            let mut x = review.clone();
            x["files"][0][member] = value;
            bad.push(x);
        }
        let mut x = review.clone();
        x["unresolved"][0]["why"] = serde_json::json!("missing");
        bad.push(x);
        let mut x = review.clone();
        x["remote"][0]["kind"] = serde_json::json!("curl");
        bad.push(x);
        let mut x = review.clone();
        x["remote"][0]["line"] = serde_json::json!(1.5);
        bad.push(x);
        let mut x = review.clone();
        x["inline"] = serde_json::json!(["1"]);
        bad.push(x);
        for (i, b) in bad.into_iter().enumerate() {
            assert!(serde_json::from_value::<WireReview>(b).is_err(), "{i}");
        }
        // Every fixed vocabulary serialises as the vector files spell it.
        let kinds: Vec<String> = RemoteKind::ALL
            .iter()
            .map(|k| serde_json::to_string(k).expect("json"))
            .collect();
        assert_eq!(
            kinds.join(","),
            "\"pipe-shell\",\"download-exec\",\"pip\",\"npm\",\"git-clone\",\"docker\",\"go-run\",\"eval-subst\",\"base64-shell\""
        );
        let whys: Vec<String> = UnresolvedWhy::ALL
            .iter()
            .map(|k| serde_json::to_string(k).expect("json"))
            .collect();
        assert_eq!(
            whys.join(","),
            "\"dynamic\",\"outside\",\"depth\",\"count\",\"size\",\"unreadable\""
        );
    }

    /// Revision 3: a server at contract 3 parses; contract 2 parses too (the enrol range is
    /// unchanged) and is below [`INTENT_CONTRACT`], which is what `pp run` gates on (SR-D4).
    #[test]
    fn hello_contract_3_parses_and_contract_2_is_below_the_intent_contract() {
        let v = vector("hello");
        let responses = v["responses"].as_array().expect("responses");
        let ok = serde_json::to_vec(&responses[0]["body"]).expect("json");
        assert_eq!(
            parse_hello(200, &ok),
            Ok(Hello {
                contract: 3,
                min_contract: 1
            })
        );
        assert_eq!(INTENT_CONTRACT, 3);
        let old = serde_json::to_vec(&responses[1]["body"]).expect("json");
        assert_eq!(responses[1]["client"]["exit"], 69);
        let h = parse_hello(200, &old).expect("parses");
        assert!(h.contract < INTENT_CONTRACT);
    }

    #[test]
    fn approvals_take_bodies_up_to_1_75_mib() {
        assert_eq!(APPROVALS_REQUEST_MAX, 1_835_008);
        assert_eq!(Endpoint::Approvals.request_max(), APPROVALS_REQUEST_MAX);
    }
}

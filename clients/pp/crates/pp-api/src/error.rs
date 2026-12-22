// SPDX-License-Identifier: BUSL-1.1
//! The crate's one error enum. Every message is fixed text: never a response body, never a
//! server-supplied string, never a value (plan H1, H2; PROTOCOL.md §13.1).

use std::fmt;

use pp_sign::KeyError;

/// Why a `DeviceApi` call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    /// A transport failure (connect, TLS, timeout, reset) or an HTTP 5xx. A failed poll is
    /// "still pending" (design §4.4); the caller backs off. `retry_after` is capped at 60.
    Unavailable { retry_after: Option<u64> },
    /// HTTP 429. `retry_after` is capped at 60.
    RateLimited { retry_after: Option<u64> },
    /// HTTP 401 `unknown_device`: this key is neither enrolled nor pending.
    UnknownDevice,
    /// HTTP 401 `stale`: the clock is off by more than 60 s.
    Stale,
    /// HTTP 401 `invalid_signature` (replays included).
    InvalidSignature,
    /// HTTP 403: the device is revoked or expired.
    Revoked,
    /// The TLS handshake or the server's certificate was refused. Not retried: it may be an
    /// interceptor (plan E5), and waiting does not fix a certificate.
    Tls,
    /// HTTP 400, 404, 405 or 413: the server refused the request as malformed.
    Rejected { status: u16 },
    /// The response broke the protocol (exit 71).
    Unexpected(Unexpected),
    /// The request could not be built or signed; nothing was sent.
    Local(LocalError),
}

/// How a response broke the protocol. Each names a rule, never the offending text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unexpected {
    /// A 3xx response (redirects are never followed).
    Redirect,
    /// An HTTP status outside PROTOCOL.md §13.9.
    HttpStatus,
    /// Not a well-formed HTTP response (bad status line or headers, oversize headers).
    BadHttp,
    /// The response is over 1 MiB.
    TooLarge,
    /// Not JSON of the expected shape (including duplicate members and lone surrogates).
    Malformed,
    /// An unknown `status`.
    UnknownStatus,
    /// An unknown `code`.
    UnknownCode,
    /// An unknown 401 `reason`.
    UnknownReason,
    /// `userCode` outside its grammar.
    BadUserCode,
    /// `approvalId` outside its grammar.
    BadApprovalId,
    /// `action` missing, not a string, or over 160 units.
    BadAction,
    /// `retryAfterSeconds` missing where required, or not an integer in 1.. (capped at 60, or at a
    /// day on an `approvals` create refusal).
    BadRetryAfter,
    /// `pollAfterSeconds` missing, or not an integer in 1.. (capped at 60).
    BadPollAfter,
    /// A time that is not RFC 3339 UTC.
    BadTime,
    /// `hello` outside pp's contract range or without `pp-v1`.
    HelloOutOfRange,
    /// `enrolled` without a valid `serverKey` or with a `serverKeyId` that is not its own.
    BadServerKey,
}

impl Unexpected {
    /// A short fixed description.
    pub fn as_str(self) -> &'static str {
        match self {
            Unexpected::Redirect => "a redirect",
            Unexpected::HttpStatus => "an unexpected HTTP status",
            Unexpected::BadHttp => "a malformed HTTP response",
            Unexpected::TooLarge => "a response over 1 MiB",
            Unexpected::Malformed => "a malformed response",
            Unexpected::UnknownStatus => "an unknown status",
            Unexpected::UnknownCode => "an unknown code",
            Unexpected::UnknownReason => "an unknown reason",
            Unexpected::BadUserCode => "an invalid enrolment code",
            Unexpected::BadApprovalId => "an invalid approval id",
            Unexpected::BadAction => "an invalid action",
            Unexpected::BadRetryAfter => "an invalid retry delay",
            Unexpected::BadPollAfter => "an invalid polling interval",
            Unexpected::BadTime => "an invalid time",
            Unexpected::HelloOutOfRange => "an unsupported protocol version",
            Unexpected::BadServerKey => "an invalid server key",
        }
    }
}

/// Why a request was not sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalError {
    /// The device key or the random source failed, or the request is outside the signing profile.
    Sign(KeyError),
    /// The body is over 64 KiB.
    BodyTooLarge,
    /// The body could not be encoded.
    Encode,
    /// `waitMs` over 25 000.
    BadWaitMs,
    /// The HTTP client refused the request before sending it (an address it cannot use, a plain
    /// `http` URL under `https_only`, a proxy setting). Not retried.
    Transport,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Unavailable { .. } => f.write_str("the approval server is unavailable"),
            ApiError::RateLimited { .. } => f.write_str("the approval server is rate limiting"),
            ApiError::UnknownDevice => f.write_str("this device is not enrolled"),
            ApiError::Stale => f.write_str("the request was refused as stale; check the clock"),
            ApiError::InvalidSignature => f.write_str("the request signature was refused"),
            ApiError::Revoked => f.write_str("this device is revoked"),
            ApiError::Tls => f.write_str(
                "the TLS connection to the approval server was refused (certificate or handshake)",
            ),
            ApiError::Rejected { status } => {
                write!(f, "the approval server refused the request (HTTP {status})")
            }
            ApiError::Unexpected(u) => {
                write!(
                    f,
                    "unexpected response from the approval server: {}",
                    u.as_str()
                )
            }
            ApiError::Local(LocalError::Sign(e)) => write!(f, "could not sign the request: {e}"),
            ApiError::Local(LocalError::BodyTooLarge) => {
                f.write_str("the request is larger than 64 KiB")
            }
            ApiError::Local(LocalError::Encode) => f.write_str("the request could not be encoded"),
            ApiError::Local(LocalError::BadWaitMs) => {
                f.write_str("the long-poll wait is over 25000 ms")
            }
            ApiError::Local(LocalError::Transport) => {
                f.write_str("the HTTP client refused the approval server address")
            }
        }
    }
}

impl std::error::Error for ApiError {}

impl From<KeyError> for ApiError {
    fn from(e: KeyError) -> Self {
        ApiError::Local(LocalError::Sign(e))
    }
}

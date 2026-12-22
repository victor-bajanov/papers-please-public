// SPDX-License-Identifier: BUSL-1.1
//! The HTTP `DeviceApi` client (plan C8, Q12, Q14; PROTOCOL.md §9, §13).
//!
//! Each call serialises its body once, signs exactly those bytes with `pp-sign` (every call but
//! `hello`), sends them as `POST` with no query, refuses redirects, reads at most 1 MiB of the
//! response and parses it strictly (`wire::parse_*`). Transport failures are
//! [`ApiError::Unavailable`], and no message ever carries response text.

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use pp_sign::{Clock, DeviceKey, Rng, sign_request};

use crate::error::{ApiError, LocalError, Unexpected};
use crate::wire::{
    self, ApprovalId, ApprovalState, ApprovalStatus, CancelApprovalRequest, CreateApprovalRequest,
    CreateOutcome, EmptyRequest, Endpoint, EnrolOutcome, EnrolRequest, EnrolStatus,
    GetApprovalRequest, Hello, RESPONSE_MAX, ReleaseOutcome, ReleaseRequest, WAIT_MS_MAX,
};
use crate::wire::{CreateSignApprovalRequest, SignCreateOutcome, SignOutcome, SignRequest};
use crate::{DeviceApi, SignApi};

/// Connect timeout (plan C8).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Read timeout added to `waitMs` (plan C8): 10 s for every call, `waitMs + 10 s` for a poll.
pub const READ_MARGIN: Duration = Duration::from_secs(10);
/// `approvals/cancel` is best effort with a 3 s cap (plan Q15).
pub const CANCEL_CAP: Duration = Duration::from_secs(3);

/// The configured approval server: `https://<host>[:port]`, or `http://127.0.0.1:<port>` for
/// tests (PROTOCOL.md §13.1). Requests go to `<origin>/device/v1/<endpoint>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUrl {
    https: bool,
    authority: String,
}

impl ServerUrl {
    /// Parses an origin with an optional trailing `/`. The host is lower-cased and `:443` is
    /// dropped for `https`. Refused: any other scheme, user info, a path, query or fragment, an
    /// IPv6 literal, port 0, 80 or a leading zero, and every `http` origin, except
    /// `http://127.0.0.1:<port>` in builds with the `fake` feature (tests only).
    pub fn parse(s: &str) -> Option<ServerUrl> {
        let (https, rest) = match s.strip_prefix("https://") {
            Some(r) => (true, r),
            None => (false, s.strip_prefix("http://")?),
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let lowered = rest.to_ascii_lowercase();
        let (host, port) = match lowered.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (lowered.as_str(), None),
        };
        let port = match port {
            None => None,
            Some(p) => {
                let ok = !p.is_empty()
                    && p.len() <= 5
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && !p.starts_with('0');
                let n: u32 = if ok { p.parse().ok()? } else { return None };
                if n == 0 || n > 65_535 || n == 80 {
                    return None;
                }
                Some(n)
            }
        };
        if !is_dns_name(host) {
            return None;
        }
        let authority = if https {
            match port {
                None | Some(443) => host.to_owned(),
                Some(p) => format!("{host}:{p}"),
            }
        } else if cfg!(feature = "fake") {
            // Builds with the test fakes only: the loopback fake, always with its explicit port
            // (PROTOCOL.md §9.2, §13.1). A normal build refuses every `http` origin.
            match port {
                Some(p) if host == "127.0.0.1" && p != 443 => format!("{host}:{p}"),
                _ => return None,
            }
        } else {
            return None;
        };
        Some(ServerUrl { https, authority })
    }

    /// The fake's in-memory origin: `https://<authority>`, unchecked (the signer still refuses a
    /// non-canonical authority).
    #[cfg(feature = "fake")]
    pub(crate) fn in_process(authority: &str) -> ServerUrl {
        ServerUrl {
            https: true,
            authority: authority.to_owned(),
        }
    }

    /// The signed `@authority`: lower-case host, `:port` unless 443.
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// `https://<authority>` (or `http://127.0.0.1:<port>`), with no trailing `/`. pp prints
    /// `<origin>/devices` at enrolment, never a server-supplied URL (PROTOCOL.md §13.3).
    pub fn origin(&self) -> String {
        format!(
            "{}://{}",
            if self.https { "https" } else { "http" },
            self.authority
        )
    }

    /// Whether the scheme is `https`.
    pub fn is_https(&self) -> bool {
        self.https
    }
}

/// Lower-case DNS name (dotted IPv4 fits): labels of 1–63 `[a-z0-9-]`, not starting or ending
/// with `-`, at most 253 characters.
fn is_dns_name(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// One prepared request.
pub(crate) struct Outgoing<'a> {
    pub endpoint: Endpoint,
    /// `content-type` and, when signed, `content-digest`, `signature-input`, `signature`.
    pub headers: Vec<(&'static str, String)>,
    pub body: &'a [u8],
    /// Read timeout for the response.
    pub read_timeout: Duration,
    /// Overall cap, when shorter than connect + read.
    pub cap: Option<Duration>,
}

/// One received response: the status and at most [`RESPONSE_MAX`] bytes of body.
pub(crate) struct Incoming {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Where prepared requests go: `ureq` in production, the in-process fake in tests.
pub(crate) trait Transport: Send + Sync {
    fn send(&self, req: &Outgoing<'_>) -> Result<Incoming, ApiError>;
}

/// The `DeviceApi` client. Cheap to share; holds no secret but the device key handle.
pub struct HttpDeviceApi {
    server: ServerUrl,
    key: Arc<dyn DeviceKey>,
    clock: Arc<dyn Clock + Send + Sync>,
    rng: Arc<dyn Rng + Send + Sync>,
    transport: Box<dyn Transport>,
}

impl std::fmt::Debug for HttpDeviceApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpDeviceApi")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl HttpDeviceApi {
    /// A client for `server` over HTTPS (or the loopback test origin), signing with `key`.
    ///
    /// The `ureq` agent follows no redirect, uses no proxy (so an inherited `HTTPS_PROXY` cannot
    /// redirect device traffic), treats every HTTP status as a response, and connects within 10 s.
    pub fn new(
        server: ServerUrl,
        key: Arc<dyn DeviceKey>,
        clock: Arc<dyn Clock + Send + Sync>,
        rng: Arc<dyn Rng + Send + Sync>,
    ) -> HttpDeviceApi {
        let transport = Box::new(UreqTransport::new(&server));
        HttpDeviceApi::with_transport(server, key, clock, rng, transport)
    }

    pub(crate) fn with_transport(
        server: ServerUrl,
        key: Arc<dyn DeviceKey>,
        clock: Arc<dyn Clock + Send + Sync>,
        rng: Arc<dyn Rng + Send + Sync>,
        transport: Box<dyn Transport>,
    ) -> HttpDeviceApi {
        HttpDeviceApi {
            server,
            key,
            clock,
            rng,
            transport,
        }
    }

    /// The configured server.
    pub fn server(&self) -> &ServerUrl {
        &self.server
    }

    /// Serialises `body` once, signs those bytes (unless `hello`) and sends them.
    fn call<B: Serialize>(
        &self,
        endpoint: Endpoint,
        body: &B,
        read_timeout: Duration,
        cap: Option<Duration>,
    ) -> Result<Incoming, ApiError> {
        let bytes = serde_json::to_vec(body).map_err(|_| ApiError::Local(LocalError::Encode))?;
        if bytes.len() > endpoint.request_max() {
            return Err(ApiError::Local(LocalError::BodyTooLarge));
        }
        let mut headers = vec![("content-type", "application/json".to_owned())];
        if endpoint.is_signed() {
            let signed = sign_request(
                self.key.as_ref(),
                self.clock.as_ref(),
                self.rng.as_ref(),
                "POST",
                self.server.authority(),
                endpoint.path(),
                &bytes,
            )?;
            headers.push(("content-digest", signed.content_digest));
            headers.push(("signature-input", signed.signature_input));
            headers.push(("signature", signed.signature));
        }
        self.transport.send(&Outgoing {
            endpoint,
            headers,
            body: &bytes,
            read_timeout,
            cap,
        })
    }
}

impl DeviceApi for HttpDeviceApi {
    fn hello(&self) -> Result<Hello, ApiError> {
        let r = self.call(Endpoint::Hello, &EmptyRequest {}, READ_MARGIN, None)?;
        wire::parse_hello(r.status, &r.body)
    }

    fn enrol(&self, req: &EnrolRequest) -> Result<EnrolOutcome, ApiError> {
        let r = self.call(Endpoint::Enrol, req, READ_MARGIN, None)?;
        wire::parse_enrol(r.status, &r.body)
    }

    fn enrol_status(&self) -> Result<EnrolStatus, ApiError> {
        let r = self.call(Endpoint::EnrolStatus, &EmptyRequest {}, READ_MARGIN, None)?;
        wire::parse_enrol_status(r.status, &r.body)
    }

    fn create_approval(&self, req: &CreateApprovalRequest) -> Result<CreateOutcome, ApiError> {
        let r = self.call(Endpoint::Approvals, req, READ_MARGIN, None)?;
        wire::parse_create(r.status, &r.body)
    }

    fn get_approval(&self, id: &ApprovalId, wait_ms: u32) -> Result<ApprovalStatus, ApiError> {
        if wait_ms > WAIT_MS_MAX {
            return Err(ApiError::Local(LocalError::BadWaitMs));
        }
        let req = GetApprovalRequest {
            approval_id: id.as_str().to_owned(),
            wait_ms,
        };
        let read = READ_MARGIN + Duration::from_millis(u64::from(wait_ms));
        let r = self.call(Endpoint::ApprovalsGet, &req, read, None)?;
        wire::parse_get(r.status, &r.body)
    }

    fn cancel_approval(&self, id: &ApprovalId) -> Result<ApprovalState, ApiError> {
        let req = CancelApprovalRequest {
            approval_id: id.as_str().to_owned(),
        };
        let r = self.call(
            Endpoint::ApprovalsCancel,
            &req,
            CANCEL_CAP,
            Some(CANCEL_CAP),
        )?;
        wire::parse_cancel(r.status, &r.body)
    }

    fn release(&self, req: &ReleaseRequest) -> Result<ReleaseOutcome, ApiError> {
        let r = self.call(Endpoint::Release, req, READ_MARGIN, None)?;
        wire::parse_release(r.status, &r.body)
    }
}

impl SignApi for HttpDeviceApi {
    fn create_sign_approval(
        &self,
        req: &CreateSignApprovalRequest,
    ) -> Result<SignCreateOutcome, ApiError> {
        let r = self.call(Endpoint::SignApproval, req, READ_MARGIN, None)?;
        wire::parse_sign_create(r.status, &r.body)
    }

    fn sign(&self, req: &SignRequest) -> Result<SignOutcome, ApiError> {
        let r = self.call(Endpoint::Sign, req, READ_MARGIN, None)?;
        wire::parse_sign(r.status, &r.body, &req.sign.algorithm)
    }
}

/// The production transport.
struct UreqTransport {
    agent: ureq::Agent,
    origin: String,
    /// `server.is_https()`: a TLS-shaped I/O error is a TLS failure only on an https origin.
    https: bool,
}

impl UreqTransport {
    fn new(server: &ServerUrl) -> UreqTransport {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(None)
            .https_only(server.is_https())
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .user_agent("pp")
            .build();
        UreqTransport {
            agent: ureq::Agent::new_with_config(config),
            origin: server.origin(),
            https: server.is_https(),
        }
    }
}

impl Transport for UreqTransport {
    fn send(&self, req: &Outgoing<'_>) -> Result<Incoming, ApiError> {
        let url = format!("{}{}", self.origin, req.endpoint.path());
        let mut builder = self.agent.post(url.as_str());
        for (name, value) in &req.headers {
            builder = builder.header(*name, value.as_str());
        }
        let global = req
            .cap
            .unwrap_or(CONNECT_TIMEOUT + req.read_timeout + READ_MARGIN);
        let builder = builder
            .config()
            .timeout_recv_response(Some(req.read_timeout))
            .timeout_recv_body(Some(req.read_timeout))
            .timeout_global(Some(global))
            .build();
        let response = builder
            .send(req.body)
            .map_err(|e| classify(e, self.https))?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .into_with_config()
            .limit(RESPONSE_MAX as u64)
            .read_to_vec()
            .map_err(|e| classify(e, self.https))?;
        Ok(Incoming { status, body })
    }
}

/// Maps a `ureq` error to the error pp acts on. Only network failures (refused, reset, timed out,
/// unreachable, closed early) are [`ApiError::Unavailable`] and so retried; a refused TLS
/// handshake or certificate, an unusable address and a malformed HTTP response fail fast. The
/// error's own text is never kept.
pub(crate) fn classify(e: ureq::Error, https: bool) -> ApiError {
    use ureq::Error as E;
    let unavailable = ApiError::Unavailable { retry_after: None };
    match e {
        E::Timeout(_) | E::HostNotFound | E::ConnectionFailed | E::BodyStalled => unavailable,
        // rustls reports handshake and certificate failures as `InvalidData` I/O errors.
        E::Io(io) if io.kind() == std::io::ErrorKind::InvalidData => {
            if https {
                ApiError::Tls
            } else {
                ApiError::Unexpected(Unexpected::BadHttp)
            }
        }
        E::Io(_) => unavailable,
        E::Tls(_) | E::TlsRequired | E::Rustls(_) | E::Pem(_) => ApiError::Tls,
        E::RequireHttpsOnly(_)
        | E::BadUri(_)
        | E::Http(_)
        | E::InvalidProxyUrl
        | E::ConnectProxyFailed(_) => ApiError::Local(LocalError::Transport),
        E::BodyExceedsLimit(_) => ApiError::Unexpected(Unexpected::TooLarge),
        // Protocol, LargeResponseHeader, redirects, StatusCode, Other and anything newer: fail
        // fast rather than retry something that is not a network failure.
        _ => ApiError::Unexpected(Unexpected::BadHttp),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_url_accepts_origins_and_refuses_everything_else() {
        let ok = [
            ("https://approve-test.invalid", "approve-test.invalid"),
            ("https://approve-test.invalid/", "approve-test.invalid"),
            ("https://Approve-Test.Invalid:443", "approve-test.invalid"),
            (
                "https://approve-test.invalid:8443",
                "approve-test.invalid:8443",
            ),
            ("https://127.0.0.1:8443", "127.0.0.1:8443"),
        ];
        for (s, authority) in ok {
            let u = ServerUrl::parse(s).unwrap_or_else(|| panic!("{s} parses"));
            assert_eq!(u.authority(), authority);
        }
        assert_eq!(
            ServerUrl::parse("https://approve-test.invalid:443")
                .map(|u| u.origin())
                .as_deref(),
            Some("https://approve-test.invalid")
        );
        for bad in [
            "approve-test.invalid",
            "ftp://approve-test.invalid",
            "https://",
            "https://user@approve-test.invalid",
            "https://approve-test.invalid/device/v1/",
            "https://approve-test.invalid?x",
            "https://approve-test.invalid#x",
            "https://approve-test.invalid:80",
            "https://approve-test.invalid:0",
            "https://approve-test.invalid:08443",
            "https://approve-test.invalid:65536",
            "https://approve-test.invalid:",
            "https://approve_test.invalid",
            "https://-a.invalid",
            "https://a..invalid",
            "https://[::1]:8443",
            "https://approve-test.invalid//",
            "http://approve-test.invalid:8787",
            "http://127.0.0.1",
            "http://localhost:8787",
            "https://approve-test.invalid\r\nx",
        ] {
            assert!(ServerUrl::parse(bad).is_none(), "{bad:?}");
        }
        // The loopback http origin exists only in builds with the test fakes (decision L4).
        assert_eq!(
            ServerUrl::parse("http://127.0.0.1:8787").map(|u| u.authority().to_owned()),
            cfg!(feature = "fake").then(|| "127.0.0.1:8787".to_owned())
        );
    }

    /// C8b-2: whether TLS failures are possible comes from the server URL, set once in `new`.
    #[test]
    #[cfg(feature = "fake")]
    fn the_transport_knows_whether_its_origin_is_https() {
        let http = ServerUrl::parse("http://127.0.0.1:8787").expect("loopback origin");
        assert!(!UreqTransport::new(&http).https);
        let https = ServerUrl::parse("https://approve-test.invalid").expect("https origin");
        assert!(UreqTransport::new(&https).https);
    }

    #[test]
    fn transport_errors_are_split_into_retryable_and_fail_fast() {
        use std::io::{Error as IoError, ErrorKind};
        let unavailable = ApiError::Unavailable { retry_after: None };
        for (e, https) in [
            (ureq::Error::Timeout(ureq::Timeout::Connect), true),
            (ureq::Error::Timeout(ureq::Timeout::RecvResponse), false),
            (ureq::Error::HostNotFound, true),
            (ureq::Error::ConnectionFailed, true),
            (ureq::Error::BodyStalled, true),
            (
                ureq::Error::Io(IoError::from(ErrorKind::ConnectionRefused)),
                true,
            ),
            (
                ureq::Error::Io(IoError::from(ErrorKind::ConnectionReset)),
                true,
            ),
            (
                ureq::Error::Io(IoError::from(ErrorKind::UnexpectedEof)),
                true,
            ),
        ] {
            assert_eq!(classify(e, https), unavailable);
        }
        for e in [
            ureq::Error::Tls("x"),
            ureq::Error::TlsRequired,
            ureq::Error::Io(IoError::new(ErrorKind::InvalidData, "certificate")),
        ] {
            assert_eq!(classify(e, true), ApiError::Tls);
        }
        assert_eq!(
            classify(
                ureq::Error::Io(IoError::new(ErrorKind::InvalidData, "x")),
                false
            ),
            ApiError::Unexpected(Unexpected::BadHttp)
        );
        for e in [
            ureq::Error::RequireHttpsOnly("http://x".into()),
            ureq::Error::BadUri("x".into()),
            ureq::Error::InvalidProxyUrl,
            ureq::Error::ConnectProxyFailed("x".into()),
        ] {
            assert_eq!(classify(e, true), ApiError::Local(LocalError::Transport));
        }
        for e in [
            ureq::Error::TooManyRedirects,
            ureq::Error::RedirectFailed,
            ureq::Error::LargeResponseHeader(1, 2),
            ureq::Error::StatusCode(500),
        ] {
            assert_eq!(classify(e, true), ApiError::Unexpected(Unexpected::BadHttp));
        }
        assert_eq!(
            classify(ureq::Error::BodyExceedsLimit(1), true),
            ApiError::Unexpected(Unexpected::TooLarge)
        );
        for e in [ApiError::Tls, ApiError::Local(LocalError::Transport)] {
            assert!(!e.to_string().is_empty());
        }
    }
}

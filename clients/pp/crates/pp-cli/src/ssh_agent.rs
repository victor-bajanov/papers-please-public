// SPDX-License-Identifier: BUSL-1.1
//! `pp ssh-agent` (plan SB28, D4, D5, D7) and the signing flow it shares with `pp ssh-sign`.
//!
//! The agent listens on a Unix socket (default `<config dir>/ssh/agent.sock`; the directory 0700,
//! created; the socket 0600; the path at most 100 bytes and refused if it exists), prints
//! `SSH_AUTH_SOCK=<path>; export SSH_AUTH_SOCK;` once listening, runs in the foreground and
//! removes the socket on SIGINT, SIGTERM, SIGHUP or SIGQUIT (after a best-effort cancel of every
//! approval still waiting).
//!
//! Per connection, at most 16 at once (a 17th is closed at once): every message is read with a
//! deadline of [`IO_TIMEOUT`] from the moment pp starts waiting for it, so an idle or half-sent
//! connection is closed and cannot hold a slot; a length over 262 144 closes the connection
//! before any allocation (`pp_ssh::agent::read_message`). The agent answers:
//!
//! - `REQUEST_IDENTITIES`: the keys of `ssh-keys.json` whose type pp knows (D7);
//! - `EXTENSION session-bind@openssh.com`: recorded by `pp_ssh::binds::Connection` (SB28); a bind
//!   that does not parse fails the connection (`Connection::fail`);
//! - `SIGN_REQUEST`: for a known key, a login with at least one bind and the last one not
//!   forwarding (D5) goes to the approval server ([`request_signature`]): `approvals/sign`, the
//!   wait of `pp run`, then `sign`; the blob is returned as the vault sent it, after the SB24
//!   check in pp-api. Every refusal, timeout or decline answers `FAILURE` and prints one line on
//!   stderr, with no data, user name or host;
//! - `EXTENSION pp-pending@papers-please` (plan SB28b): the hash-only SSHSIG requests waiting
//!   (namespace, hash algorithm, full hash, key fingerprint, hops, age), for
//!   `pp ssh-agent pending`: all of them on a connection with no bind; on a bound connection only
//!   those asked with exactly its binds, and a count of the rest;
//! - everything else (add, remove, lock, other extensions): `FAILURE`.
//!
//! An `SSHSIG` signed-data blob arriving on the socket (`ssh-keygen -Y sign` direct or through a
//! forwarded agent) goes out **hash-only** (plan SB28a): `purpose: "sshsig"` with no message and no
//! repo, carrying the connection's session binds (every one forwarding; a non-forwarding bind
//! marks a login's connection, refused). The agent never sees the message, only its hash, so the
//! phone shows the hash and the requester compares it with the hash it computed itself. The
//! connection's failed state is checked first (`Connection::may_sign`), as for any sign. Each such
//! request prints one stderr line with its namespace and full hash, then [`HASH_LINE_WARNING`]:
//! the line is for diagnosis, never for a requester to find its own request by, since another
//! process may ask at the same moment.
//!
//! `pp ssh-agent pending` reads the waiting hash-only requests over the agent's own socket with
//! the `pp-pending@papers-please` extension, rather than from a status file: only the running
//! agent answers it (another agent answers `FAILURE`, so pp can say so), the answer is the
//! agent's live state (a status file would go stale after a crash or a killed agent, and would
//! need its own write, rename and permission checks), and it reaches exactly the processes that
//! can already ask the agent to sign (the socket is 0600 in a 0700 directory). A forwarded
//! connection sees only its own forwarding path's requests, so a host holding a forwarded socket
//! learns no other requester's hash or hops (P14 review M2).
//!
//! A request is listed once `approvals/sign` answered pending, until it is answered, declined, or
//! its requester hangs up; a hang-up while waiting cancels the approval (any sign request).

use std::io::{self, Read, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pp_api::wire::{WireBind, WireLogin, WireRepo, WireSign, WireSshsig};
use pp_api::{
    ApiError, ApprovalId, ApprovalState, CreateOutcome, CreateSignApprovalRequest, HttpDeviceApi,
    SignApi, SignOutcome, SignRefusal, SignRequest as WireSignCall,
};
use pp_core::refs::approval_ref;
use pp_core::wire::encode_b64url;
use pp_sign::{Clock, OsRng, SystemClock};
use pp_ssh::agent::{self, AgentError, Message, PendingAnswer, PendingSshsig, Reply};
use pp_ssh::binds::{Bind, Connection, MAX_BINDS, SignRefusal as BindSignRefusal};
use pp_ssh::request::{Detail, SignRequest};
use pp_ssh::{keys, sshsig};

use crate::args::{SshAgentArgs, SshAgentPendingArgs};
use crate::config;
use crate::exit::{
    DECLINED, EXPIRED, Failure, INTERNAL, NOT_ENROLLED, REFUSED, UNAVAILABLE, api_failure,
    interrupted, sign_api_failure, sign_create_refusal, sign_refusal,
};
use crate::out;
use crate::run::{Outcome, load_key};
use crate::signals::{SIGHUP, Signals};
use crate::ssh_keys::{self, SshKey};
use crate::sys;
use crate::wait::{self, Api, Waited, backoff};

/// The longest wait for one whole agent message, from the moment pp starts waiting for it; also
/// the write timeout. An idle or half-sent connection is closed after it (P5 review N2).
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Connections served at once (plan SB28).
pub const MAX_CONNECTIONS: usize = 16;
/// The longest socket path (`sun_path` is 104 bytes on macOS, 108 on Linux; plan SB28).
pub const MAX_SOCKET_PATH: usize = 100;

/// `publicKey` is at most this many bytes (plan SB9).
pub const PUBLIC_KEY_MAX: usize = 2048;
/// `data` of a login is at most this many bytes (plan SB9).
pub const LOGIN_DATA_MAX: usize = 65_536;
/// `data` of an SSHSIG is at most this many bytes (plan SB9).
pub const SSHSIG_DATA_MAX: usize = 1024;
/// `sshsig.message` is at most this many bytes (plan SB9).
pub const MESSAGE_MAX: usize = 1_048_576;
/// `repo.root` and `repo.origin` are at most this many UTF-8 bytes (plan SB9).
pub const REPO_TEXT_MAX: usize = 1024;

/// The fixed line printed after each hash-only SSHSIG's stderr line (plan SB28a), `pp: ` before it.
pub const HASH_LINE_WARNING: &str = "do not use this line to identify your own request; compare the hash you computed from your own data with the phone";
/// How often a waiting connection is checked for its requester having hung up.
const HANGUP_TICK: Duration = Duration::from_millis(100);
/// How long `pp ssh-agent pending` waits for the agent's answer.
const PENDING_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------------------------
// The signing flow, shared with `pp ssh-sign`
// ---------------------------------------------------------------------------------------------

/// Checks every field of `req` against its cap (plan SB9), before any base64 or request.
pub fn check_caps(req: &SignRequest) -> Result<(), Failure> {
    let too = |what: &str| Failure::new(REFUSED, format!("the {what} is too large to sign"));
    if req.public_key.len() > PUBLIC_KEY_MAX {
        return Err(too("public key"));
    }
    match &req.detail {
        Detail::Login { binds } => {
            if req.data.len() > LOGIN_DATA_MAX {
                return Err(too("login request"));
            }
            if binds.is_empty() || binds.len() > MAX_BINDS || !binds.iter().all(|b| b.within_caps())
            {
                return Err(Failure::new(
                    REFUSED,
                    "the session binds are outside their limits",
                ));
            }
        }
        Detail::SshsigHash { binds } => {
            if req.data.len() > SSHSIG_DATA_MAX {
                return Err(too("signed data"));
            }
            if binds.len() > MAX_BINDS || !binds.iter().all(|b| b.within_caps() && b.forwarding) {
                return Err(Failure::new(
                    REFUSED,
                    "the session binds are outside their limits",
                ));
            }
        }
        Detail::Sshsig { message, repo } => {
            if req.data.len() > SSHSIG_DATA_MAX {
                return Err(too("signed data"));
            }
            if message.len() > MESSAGE_MAX {
                return Err(too("message (over 1 MiB)"));
            }
            let text_ok = |t: &str| {
                !t.is_empty() && t.len() <= REPO_TEXT_MAX && !t.chars().any(char::is_control)
            };
            if let Some(r) = repo
                && (!r.root.starts_with('/')
                    || !text_ok(&r.root)
                    || r.origin.as_deref().is_some_and(|o| !text_ok(o)))
            {
                return Err(Failure::new(
                    REFUSED,
                    "the repository path or origin is outside its limits",
                ));
            }
        }
    }
    Ok(())
}

fn wire_binds(binds: &[Bind]) -> Vec<WireBind> {
    binds
        .iter()
        .map(|b| WireBind {
            host_key: encode_b64url(&b.host_key),
            session_id: encode_b64url(&b.session_id),
            signature: encode_b64url(&b.signature),
            forwarding: b.forwarding,
        })
        .collect()
}

/// The wire form of `req` (canonical base64url byte fields). Call [`check_caps`] first.
pub fn to_wire(req: &SignRequest) -> WireSign {
    let (login, sshsig) = match &req.detail {
        Detail::Login { binds } => (
            Some(WireLogin {
                binds: wire_binds(binds),
            }),
            None,
        ),
        Detail::Sshsig { message, repo } => (
            None,
            Some(WireSshsig {
                message: Some(encode_b64url(message)),
                repo: repo.as_ref().map(|r| WireRepo {
                    root: r.root.clone(),
                    origin: r.origin.clone(),
                }),
                binds: None,
            }),
        ),
        // SB28a: no message and no repo; the binds only when the connection had any
        Detail::SshsigHash { binds } => (
            None,
            Some(WireSshsig {
                message: None,
                repo: None,
                binds: (!binds.is_empty()).then(|| wire_binds(binds)),
            }),
        ),
    };
    WireSign {
        entry_ref: req.entry_ref.clone(),
        entry_version: req.entry_version.clone(),
        public_key: encode_b64url(&req.public_key),
        algorithm: req.algorithm.clone(),
        purpose: req.purpose().to_owned(),
        data: encode_b64url(&req.data),
        login,
        sshsig,
    }
}

/// What signing needs: the client, this device's id, and the approvals still waiting (cancelled
/// when the agent stops).
pub struct Signer {
    pub api: Arc<HttpDeviceApi>,
    pub device_id: String,
    pending: Mutex<Vec<ApprovalId>>,
}

impl Signer {
    pub fn new(api: Arc<HttpDeviceApi>, device_id: String) -> Signer {
        Signer {
            api,
            device_id,
            pending: Mutex::new(Vec::new()),
        }
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, Vec<ApprovalId>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Best-effort `approvals/cancel` of every approval still waiting (3 s cap each).
    pub fn cancel_pending(&self) {
        let ids: Vec<ApprovalId> = std::mem::take(&mut *self.pending());
        for id in ids {
            let _ = pp_api::DeviceApi::cancel_approval(self.api.as_ref(), &id);
        }
    }
}

/// Sleeps `d`, unless a watched signal arrives (returned).
fn sleep_or_signal(d: Duration, signals: &Signals) -> Option<i32> {
    let end = Instant::now() + d;
    while Instant::now() < end {
        if let Some(s) = signals.take_any() {
            return Some(s);
        }
        std::thread::sleep(wait::TICK);
    }
    None
}

/// `f`, retried once after the server's `retryAfterSeconds` (at most 60 s) when it answers 429,
/// or, with `transient`, also 5xx or a network failure (plan SB31). `approvals/sign` creates an
/// approval, so it is retried only on 429: a 5xx may have created one already. `on_interrupt`
/// runs when a signal ends the back-off (the caller cancels its approval there, if it has one).
fn once_more<T>(
    signals: &Signals,
    what: &str,
    transient: bool,
    on_interrupt: &dyn Fn(),
    f: impl Fn() -> Result<T, ApiError>,
) -> Result<T, Failure> {
    match f() {
        Err(ApiError::RateLimited { retry_after }) => {
            if let Some(sig) = sleep_or_signal(backoff(0, retry_after), signals) {
                on_interrupt();
                return Err(interrupted(sig, what));
            }
            f().map_err(|e| sign_api_failure(&e))
        }
        Err(ApiError::Unavailable { retry_after }) if transient => {
            if let Some(sig) = sleep_or_signal(backoff(0, retry_after), signals) {
                on_interrupt();
                return Err(interrupted(sig, what));
            }
            f().map_err(|e| sign_api_failure(&e))
        }
        r => r.map_err(|e| sign_api_failure(&e)),
    }
}

fn wait_text(seconds: u64) -> String {
    if seconds <= 60 {
        format!("{seconds} s")
    } else {
        format!("{} min", seconds.div_ceil(60))
    }
}

/// Asks the approval server to sign `req`: caps (SB9), `approvals/sign` (one retry on 429 or a
/// transient failure), the waiting line `Waiting for approval <ref>: <what>`, the wait of
/// `pp run` (cancelled on a timeout, a signal or a protocol error), then `sign` (one retry
/// likewise). Returns the SSH signature blob, already checked by pp-api for the request's
/// algorithm and length (SB24). `on_pending` runs once `approvals/sign` answered pending (the
/// approval exists), before the wait.
pub fn request_signature(
    signer: &Signer,
    req: &SignRequest,
    what: &str,
    signals: &Signals,
    on_pending: &mut dyn FnMut(),
) -> Result<Vec<u8>, Failure> {
    check_caps(req)?;
    let request_digest = req
        .digest_hex(&signer.device_id)
        .map_err(|_| Failure::new(INTERNAL, "the sign request cannot be encoded"))?;
    let create = CreateSignApprovalRequest {
        sign: to_wire(req),
        request_digest,
    };
    let api = &signer.api;
    let start = Instant::now();
    let (id, expires_at) =
        match once_more(signals, "while asking for approval", false, &|| {}, || {
            api.create_sign_approval(&create)
        })? {
            CreateOutcome::Pending {
                approval_id,
                expires_at,
            } => (approval_id, expires_at),
            CreateOutcome::NotEnrolled => {
                return Err(Failure::new(
                    NOT_ENROLLED,
                    "the owner has no passkey on the approval server; enrol one first",
                ));
            }
            CreateOutcome::CoolingDown { retry_after } => {
                return Err(Failure::new(
                    UNAVAILABLE,
                    format!(
                        "the approval server is cooling down; try again in {}",
                        wait_text(retry_after)
                    ),
                ));
            }
            CreateOutcome::RateLimited { retry_after } => {
                return Err(Failure::new(
                    UNAVAILABLE,
                    format!(
                        "the approval server is rate limiting; try again in {}",
                        wait_text(retry_after)
                    ),
                ));
            }
            CreateOutcome::SessionLocked { retry_after } => {
                return Err(Failure::new(
                    UNAVAILABLE,
                    format!(
                        "the approval session is locked; try again in {}",
                        wait_text(retry_after)
                    ),
                ));
            }
            CreateOutcome::Refused(r) => return Err(sign_create_refusal(r)),
        };
    let aref = approval_ref(id.as_str());
    out::line(&format!("Waiting for approval {aref}: {what}"));
    signer.pending().push(id.clone());
    on_pending();
    let api_dyn: Api = api.clone();
    let deadline = wait::deadline(start, SystemClock.now_unix(), expires_at, None);
    let waited = wait::wait(&api_dyn, &id, deadline, signals);
    signer.pending().retain(|p| *p != id);
    let cancel = || {
        let _ = pp_api::DeviceApi::cancel_approval(api.as_ref(), &id);
    };
    match waited {
        Waited::Decided(ApprovalState::Approved) => {}
        Waited::Decided(ApprovalState::Denied) => {
            return Err(Failure::new(
                DECLINED,
                format!("approval {aref} was declined"),
            ));
        }
        Waited::Decided(ApprovalState::Cancelled) => {
            return Err(Failure::new(
                DECLINED,
                format!("approval {aref} was cancelled"),
            ));
        }
        Waited::Decided(ApprovalState::Expired) => {
            return Err(Failure::new(EXPIRED, format!("approval {aref} expired")));
        }
        Waited::Decided(ApprovalState::Failed) => {
            return Err(Failure::new(
                UNAVAILABLE,
                format!("approval {aref} failed on the approval server"),
            ));
        }
        Waited::Decided(ApprovalState::NotFound | ApprovalState::Pending) => {
            return Err(Failure::new(
                INTERNAL,
                format!("the approval server no longer knows approval {aref}"),
            ));
        }
        Waited::TimedOut => {
            cancel();
            return Err(Failure::new(
                EXPIRED,
                format!("timed out waiting for approval {aref}; it was cancelled"),
            ));
        }
        Waited::Interrupted(sig) => {
            cancel();
            return Err(interrupted(
                sig,
                &format!("while waiting for approval {aref}; it was cancelled"),
            ));
        }
        Waited::Failed(e) => {
            if !matches!(
                e,
                ApiError::Unavailable { .. } | ApiError::RateLimited { .. }
            ) {
                cancel();
            }
            return Err(api_failure(&e));
        }
    }
    // The approved request, unchanged (PROTOCOL.md §13.11). A signal (or, in the agent, the
    // requester hanging up) during a back-off cancels the approved, unspent approval (P14 R2).
    let call = WireSignCall::new(&id, &create);
    let first = once_more(
        signals,
        "while signing; the approval was cancelled",
        true,
        &cancel,
        || api.sign(&call),
    )?;
    let outcome = match first {
        SignOutcome::Refused {
            code: SignRefusal::Unavailable,
            retry_after,
        } => {
            if let Some(sig) = sleep_or_signal(backoff(0, retry_after), signals) {
                cancel();
                return Err(interrupted(
                    sig,
                    "while signing; the approval was cancelled",
                ));
            }
            api.sign(&call).map_err(|e| sign_api_failure(&e))?
        }
        o => o,
    };
    match outcome {
        SignOutcome::Signed { signature } => Ok(signature),
        SignOutcome::Refused { code, .. } => Err(sign_refusal(code)),
    }
}

// ---------------------------------------------------------------------------------------------
// The agent
// ---------------------------------------------------------------------------------------------

/// A reader that gives up when `deadline` passes: each read waits at most the time left.
struct DeadlineReader<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        self.stream.set_read_timeout(Some(left))?;
        let mut s = self.stream;
        s.read(buf)
    }
}

/// The hash-only SSHSIG requests the agent is waiting on (plan SB28b), each from the moment
/// `approvals/sign` answered pending until its answer (P14 review L2), with the binds of the
/// connection it came on: its forwarding path (`host key`, `session id`, `forwarding`).
#[derive(Default)]
pub struct PendingList {
    next: AtomicUsize,
    entries: Mutex<Vec<Listed>>,
}

/// A bind as a path element: what names the hop and the session, without the host's signature.
type PathHop = (Vec<u8>, Vec<u8>, bool);

struct Listed {
    id: usize,
    since: Instant,
    entry: PendingSshsig,
    path: Vec<PathHop>,
}

fn path_of(binds: &[Bind]) -> Vec<PathHop> {
    binds
        .iter()
        .map(|b| (b.host_key.clone(), b.session_id.clone(), b.forwarding))
        .collect()
}

/// Removes its entry from the list when dropped.
pub struct PendingGuard<'a> {
    list: &'a PendingList,
    id: usize,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.list.lock().retain(|l| l.id != self.id);
    }
}

impl PendingList {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Listed>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records `e`, asked for on a connection with `binds`, until the guard is dropped.
    pub fn add(&self, e: PendingSshsig, binds: &[Bind]) -> PendingGuard<'_> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        self.lock().push(Listed {
            id,
            since: Instant::now(),
            entry: e,
            path: path_of(binds),
        });
        PendingGuard { list: self, id }
    }

    /// What a connection with `binds` is told (P14 review M2): with no bind, every waiting
    /// request, oldest first, with its age; with binds, only the requests whose binds are exactly
    /// these (the same forwarding path), and the count of the others, without their hashes, keys
    /// or hops.
    pub fn answer_for(&self, binds: &[Bind]) -> PendingAnswer {
        let path = path_of(binds);
        let list = self.lock();
        let mut answer = PendingAnswer::default();
        for l in list.iter() {
            if path.is_empty() || l.path == path {
                answer.entries.push(PendingSshsig {
                    age_seconds: l.since.elapsed().as_secs(),
                    ..l.entry.clone()
                });
            } else {
                answer.others = answer.others.saturating_add(1);
            }
        }
        answer
    }
}

/// What the agent serves: the keys, the signer, how long a message may take, and the hash-only
/// requests waiting.
pub struct AgentCtx {
    pub keys: Vec<SshKey>,
    pub signer: Signer,
    pub io_timeout: Duration,
    pub pending: PendingList,
}

/// The keys the agent offers (D7: `ssh-keys.json` holds only types pp knows after loading).
fn identities(ctx: &AgentCtx) -> Vec<(&[u8], &str)> {
    ctx.keys
        .iter()
        .map(|k| (k.key.blob.as_slice(), k.comment.as_str()))
        .collect()
}

/// Runs `ask` with signal flags that a watcher raises (as SIGHUP) once the requester has hung up
/// (its end of `stream` reads end of file), so the wait stops and the approval is cancelled.
/// Returns `ask`'s result and whether the requester hung up. The watcher only peeks: it never
/// takes a byte from the stream.
fn watching_hangup<T>(stream: &UnixStream, ask: impl FnOnce(&Signals) -> T) -> (T, bool) {
    let signals = Signals::default();
    let done = AtomicBool::new(false);
    let gone = AtomicBool::new(false);
    let fd = stream.as_raw_fd();
    /// Stops the watcher when dropped: after `ask` returns, and when it panics (P14 R1).
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let r = std::thread::scope(|scope| {
        let stop = Stop(&done);
        let watcher = std::thread::Builder::new()
            .name("pp-agent-hangup".to_owned())
            .spawn_scoped(scope, || {
                let tick = i32::try_from(HANGUP_TICK.as_millis()).unwrap_or(100);
                while !done.load(Ordering::SeqCst) {
                    if sys::wait_readable(fd, tick) {
                        if sys::peer_closed(fd) {
                            gone.store(true, Ordering::SeqCst);
                            signals.raise_flag(SIGHUP);
                            return;
                        }
                        // The requester sent more while waiting: still there.
                        std::thread::sleep(HANGUP_TICK);
                    }
                }
            });
        let r = ask(&signals);
        drop(stop);
        if let Ok(t) = watcher {
            let _ = t.join();
        }
        r
    });
    (r, gone.load(Ordering::SeqCst))
}

/// The agent's line for a request that was not signed.
fn not_signed(f: &Failure, hung_up: bool) -> Option<Vec<u8>> {
    if hung_up {
        out::line(&format!("ssh-agent: the requester hung up; {}", f.reason));
    } else {
        out::line(&format!("ssh-agent: {}", f.reason));
    }
    None
}

/// A `SIGN_REQUEST`: the signature blob, or `None` for `FAILURE` (one line on stderr, no data).
fn sign(
    ctx: &AgentCtx,
    stream: &UnixStream,
    conn: &Connection,
    key_blob: &[u8],
    data: Vec<u8>,
) -> Option<Vec<u8>> {
    let refuse = |why: &str| {
        out::line(&format!("ssh-agent: {why}"));
        None
    };
    if key_blob.len() > PUBLIC_KEY_MAX {
        return refuse("a sign request for an unknown key was refused");
    }
    let Some(key) = ssh_keys::find(&ctx.keys, key_blob) else {
        return refuse("a sign request for a key not in ssh-keys.json was refused");
    };
    if sshsig::is_signed_data(&data) {
        return sign_hash_only(ctx, stream, conn, key, data);
    }
    let binds = match conn.login_binds() {
        Ok(b) => b.to_vec(),
        Err(BindSignRefusal::NoBind) => {
            return refuse("a login without session-bind was refused (the destination is unknown)");
        }
        Err(BindSignRefusal::AfterFailure) => {
            return refuse("a sign request after a refused session-bind was refused");
        }
        Err(BindSignRefusal::LastForwarding | BindSignRefusal::NotForwarding) => {
            return refuse("a login whose last session-bind is a forwarding hop was refused");
        }
    };
    if data.len() > LOGIN_DATA_MAX {
        return refuse("a login request over 64 KiB was refused");
    }
    let hops = binds.len() - 1;
    let req = SignRequest {
        entry_ref: key.entry.clone(),
        entry_version: key.version.clone(),
        public_key: key.key.blob.clone(),
        algorithm: key.key.key_type.name().to_owned(),
        data,
        detail: Detail::Login { binds },
    };
    let what = if hops == 0 {
        format!("SSH login with {}", key.key.fingerprint())
    } else {
        format!(
            "SSH login with {} forwarded through {hops} hop{}",
            key.key.fingerprint(),
            if hops == 1 { "" } else { "s" }
        )
    };
    // A connection thread never takes the process's signal flags (the main loop does): its own
    // are raised only when its requester hangs up.
    match watching_hangup(stream, |signals| {
        request_signature(&ctx.signer, &req, &what, signals, &mut || {})
    }) {
        (Ok(blob), _) => Some(blob),
        (Err(f), hung_up) => not_signed(&f, hung_up),
    }
}

/// Lower-case hex.
fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// ` forwarded through N hop(s)`, or nothing for none.
fn forwarded_text(hops: usize) -> String {
    match hops {
        0 => String::new(),
        1 => " forwarded through 1 hop".to_owned(),
        n => format!(" forwarded through {n} hops"),
    }
}

/// An SSHSIG on the socket (plan SB28a): sent hash-only with the connection's forwarding binds,
/// after one stderr line with the namespace and the full hash and the fixed warning line; listed
/// for `pp ssh-agent pending` from the moment the approval exists until the request is answered,
/// declined or its requester hangs up.
fn sign_hash_only(
    ctx: &AgentCtx,
    stream: &UnixStream,
    conn: &Connection,
    key: &SshKey,
    data: Vec<u8>,
) -> Option<Vec<u8>> {
    let refuse = |why: &str| {
        out::line(&format!("ssh-agent: {why}"));
        None
    };
    let binds = match conn.sshsig_binds() {
        Ok(b) => b.to_vec(),
        Err(BindSignRefusal::NotForwarding) => {
            return refuse(
                "an SSHSIG request on a login connection (a session-bind that does not forward) was refused",
            );
        }
        Err(_) => return refuse("a sign request after a refused session-bind was refused"),
    };
    if data.len() > SSHSIG_DATA_MAX {
        return refuse("an SSHSIG request over 1 KiB was refused");
    }
    let Some(parsed) = sshsig::parse_signed_data(&data) else {
        return refuse("an SSHSIG request that does not parse was refused");
    };
    let hash = hex_of(&parsed.hash);
    let hops: Vec<String> = binds
        .iter()
        .map(|b| keys::fingerprint(&b.host_key))
        .collect();
    let fingerprint = key.key.fingerprint();
    out::lines(&[
        &format!(
            "ssh-agent: SSHSIG request (hash only{}): namespace {}, {} {hash}",
            forwarded_text(hops.len()),
            parsed.namespace,
            parsed.hash_alg.name()
        ),
        HASH_LINE_WARNING,
    ]);
    let what = format!(
        "sign `{}` data by its hash with {fingerprint}{}",
        parsed.namespace,
        forwarded_text(hops.len())
    );
    let req = SignRequest {
        entry_ref: key.entry.clone(),
        entry_version: key.version.clone(),
        public_key: key.key.blob.clone(),
        algorithm: key.key.key_type.name().to_owned(),
        data,
        detail: Detail::SshsigHash {
            binds: binds.clone(),
        },
    };
    let entry = PendingSshsig {
        namespace: parsed.namespace,
        hash_alg: parsed.hash_alg,
        hash: parsed.hash,
        key_fingerprint: fingerprint,
        hops,
        age_seconds: 0,
    };
    // Listed only once `approvals/sign` answered pending (P14 review L2): a request the server
    // refuses, or whose binds it finds false, never appears.
    let mut listed = None;
    let (r, hung_up) = watching_hangup(stream, |signals| {
        request_signature(&ctx.signer, &req, &what, signals, &mut || {
            listed = Some(ctx.pending.add(entry.clone(), &binds));
        })
    });
    drop(listed);
    match r {
        Ok(blob) => Some(blob),
        Err(f) => not_signed(&f, hung_up),
    }
}

/// Serves one connection until it closes, breaks the protocol, or a message takes longer than
/// `ctx.io_timeout`.
pub fn serve(stream: &UnixStream, ctx: &AgentCtx) {
    if stream.set_nonblocking(false).is_err()
        || stream.set_write_timeout(Some(ctx.io_timeout)).is_err()
    {
        return;
    }
    let mut conn = Connection::new();
    loop {
        let msg = agent::read_message(&mut DeadlineReader {
            stream,
            deadline: Instant::now() + ctx.io_timeout,
        });
        let mut w = stream;
        let written = match msg {
            Ok(Message::RequestIdentities) => {
                agent::write_identities_answer(&mut w, &identities(ctx))
            }
            Ok(Message::SessionBind(b)) => match conn.bind(b) {
                Ok(_) => agent::write_success(&mut w),
                Err(_) => {
                    out::line(
                        "ssh-agent: a session-bind was refused; this connection signs nothing more",
                    );
                    agent::write_failure(&mut w)
                }
            },
            Ok(Message::SignRequest { key_blob, data, .. }) => {
                match sign(ctx, stream, &conn, &key_blob, data) {
                    Some(blob) => agent::write_sign_response(&mut w, &blob),
                    None => agent::write_failure(&mut w),
                }
            }
            // Read-only; refused on a connection that failed, as a sign is.
            Ok(Message::PendingQuery) if !conn.is_failed() => {
                agent::write_pending_answer(&mut w, &ctx.pending.answer_for(conn.binds()))
            }
            Ok(Message::PendingQuery | Message::Other(_)) => agent::write_failure(&mut w),
            Err(AgentError::BadSessionBind) => {
                // After a bind that does not parse, every sign on the connection fails (SB28).
                conn.fail();
                out::line(
                    "ssh-agent: a malformed session-bind was refused; this connection signs nothing more",
                );
                agent::write_failure(&mut w)
            }
            Err(e) if !e.is_fatal() => agent::write_failure(&mut w),
            Err(_) => return,
        };
        if written.and_then(|()| w.flush()).is_err() {
            return;
        }
    }
}

/// The socket path: `--socket`, else `<config dir>/ssh/agent.sock`. Its directory is created 0700
/// (or must already be 0700 and the user's); the path is absolute, at most 100 bytes, made of
/// characters a shell takes as they are (so the printed line can be `eval`ed), and must not exist
/// unless it is a stale socket (see `take_lock` and `clear_stale`). Returns the path and the lock
/// on `<path>.lock`, which the agent holds until it exits.
fn socket_path(
    dir: &Path,
    given: Option<&Path>,
    euid: u32,
) -> Result<(PathBuf, std::fs::File), Failure> {
    let path: PathBuf = match given {
        Some(p) => p.components().collect(),
        None => dir.join("ssh").join("agent.sock"),
    };
    let bytes = path.as_os_str().as_encoded_bytes();
    if !path.is_absolute() {
        return Err(Failure::new(REFUSED, "the socket path must be absolute"));
    }
    if bytes.len() > MAX_SOCKET_PATH {
        return Err(Failure::new(
            REFUSED,
            "the socket path is longer than 100 bytes; give a shorter --socket",
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-+@%=:,".contains(b))
    {
        return Err(Failure::new(
            REFUSED,
            "the socket path may hold only letters, digits and / . _ - + @ % = : ,; give another --socket",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| Failure::new(REFUSED, "the socket path has no directory"))?;
    // `--socket` may name a directory to create, but not its ancestors.
    if given.is_some() && !parent.is_dir() && !parent.parent().is_some_and(Path::is_dir) {
        return Err(Failure::new(
            REFUSED,
            "the socket directory's parent does not exist; create it or give another --socket",
        ));
    }
    config::ensure_dir(parent, euid).map_err(|f| {
        Failure::new(
            f.code,
            f.reason
                .replace("the config directory", "the socket directory"),
        )
    })?;
    let lock = take_lock(&path, euid)?;
    clear_stale(&path, euid)?;
    Ok((path, lock))
}

/// Takes the agent's lifetime lock on `<socket>.lock` (0600, beside the socket in its 0700
/// directory, never followed through a link, never removed). Busy means another agent holds that
/// socket: refuse, so a live agent's socket is never touched, however slow or stopped it is
/// (an accept queue that is full answers `ECONNREFUSED` just as no listener does), and of two
/// agents started together exactly one goes on.
fn take_lock(path: &Path, euid: u32) -> Result<std::fs::File, Failure> {
    let bad = || {
        Failure::new(
            REFUSED,
            "the agent lock file cannot be opened (it must be a plain file of yours)",
        )
    };
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path(path))
        .map_err(|_| bad())?;
    let m = f.metadata().map_err(|_| bad())?;
    if !m.file_type().is_file() || m.uid() != euid {
        return Err(bad());
    }
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => Err(Failure::new(
            REFUSED,
            "another agent is running on this socket; stop it first",
        )),
        Err(std::fs::TryLockError::Error(_)) => Err(Failure::new(
            REFUSED,
            "the agent lock file cannot be locked",
        )),
    }
}

/// With the lock held, a socket at the path is one an agent left behind when it was killed
/// (SIGKILL skips the cleanup), so it is removed and the agent says so. Only a socket of this
/// user's is: a file, a link or another user's socket is refused and never followed or removed.
/// A socket that still answers belongs to an agent from a release without the lock: refused.
fn clear_stale(path: &Path, euid: u32) -> Result<(), Failure> {
    let Ok(m) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    let exists = || {
        Failure::new(
            REFUSED,
            "the socket path already exists; another agent may be running (remove it if not)",
        )
    };
    if !(m.file_type().is_socket() && m.uid() == euid) {
        return Err(exists());
    }
    match UnixStream::connect(path) {
        Ok(_) => Err(Failure::new(
            REFUSED,
            "another agent is running on this socket; stop it first",
        )),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            std::fs::remove_file(path).map_err(|_| {
                Failure::new(
                    REFUSED,
                    "a stale socket is at the socket path and cannot be removed",
                )
            })?;
            out::line("ssh-agent: removed a stale socket left by an agent that stopped");
            Ok(())
        }
        Err(_) => Err(exists()),
    }
}

/// `<socket>.lock`: the agent's lock file, beside its socket.
fn lock_path(socket: &Path) -> PathBuf {
    let mut name = socket.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

/// The file at `path` (not followed through a link) is still the one this agent locked.
fn same_file(path: &Path, dev: u64, ino: u64) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| m.file_type().is_file() && m.dev() == dev && m.ino() == ino)
}

/// The socket at `path` is still the one this agent bound (device and inode).
fn same_socket(path: &Path, dev: u64, ino: u64) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| m.file_type().is_socket() && m.dev() == dev && m.ino() == ino)
}

/// `pp ssh-agent`.
pub fn ssh_agent(a: SshAgentArgs) -> Result<Outcome, Failure> {
    let euid = sys::geteuid();
    let dir = config::config_dir(|n| std::env::var_os(n))?;
    if !config::check_dir(&dir, euid)? {
        return Err(Failure::new(
            NOT_ENROLLED,
            "this device is not enrolled (no config directory); run pp enrol",
        ));
    }
    let cfg = config::load(&dir, euid)?;
    let keys = ssh_keys::load(&dir, euid)?;
    let key = load_key(cfg.key, &dir, euid)?;
    if key.device_id() != cfg.device_id {
        return Err(Failure::new(
            REFUSED,
            "config.json deviceId does not match the device key",
        ));
    }
    // `lock` is held until the agent exits (the kernel drops it on any exit, SIGKILL included).
    let (path, lock) = socket_path(&dir, a.socket.as_deref(), euid)?;
    let lock_meta = lock
        .metadata()
        .map_err(|_| Failure::new(REFUSED, "the agent lock file cannot be read"))?;
    let (lock_dev, lock_ino) = (lock_meta.dev(), lock_meta.ino());
    let api = Arc::new(HttpDeviceApi::new(
        cfg.server.clone(),
        key,
        Arc::new(SystemClock),
        Arc::new(OsRng),
    ));
    let ctx = Arc::new(AgentCtx {
        keys,
        signer: Signer::new(api, cfg.device_id.clone()),
        io_timeout: IO_TIMEOUT,
        pending: PendingList::default(),
    });

    let signals = Signals::register();
    let listener = UnixListener::bind(&path)
        .map_err(|_| Failure::new(REFUSED, "the agent socket cannot be created"))?;
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|_| Failure::new(REFUSED, "the agent socket cannot be read"))?;
    let (dev, ino) = (meta.dev(), meta.ino());
    let cleanup = || {
        if same_socket(&path, dev, ino) {
            let _ = std::fs::remove_file(&path);
        }
    };
    if std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).is_err()
        || listener.set_nonblocking(true).is_err()
    {
        cleanup();
        return Err(Failure::new(
            REFUSED,
            "the agent socket cannot be set to mode 0600",
        ));
    }
    out::stdout_text(&format!(
        "SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;\n",
        path.display()
    ));

    let active = Arc::new(AtomicUsize::new(0));
    loop {
        if signals.take_any().is_some() {
            break;
        }
        if !same_socket(&path, dev, ino) {
            out::line("ssh-agent: the socket was removed or replaced; stopping");
            ctx.signer.cancel_pending();
            return Ok(Outcome::Exit(UNAVAILABLE));
        }
        // Without its lock file at the path, a second start could read this live socket as stale.
        if !same_file(&lock_path(&path), lock_dev, lock_ino) {
            out::line("ssh-agent: the agent lock file was removed or replaced; stopping");
            ctx.signer.cancel_pending();
            return Ok(Outcome::Exit(UNAVAILABLE));
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                    out::line("ssh-agent: 16 connections are open; one more was refused");
                    drop(stream);
                    continue;
                }
                active.fetch_add(1, Ordering::SeqCst);
                let (ctx, slot) = (Arc::clone(&ctx), Arc::clone(&active));
                let spawned = std::thread::Builder::new()
                    .name("pp-ssh-conn".to_owned())
                    .spawn(move || in_slot(slot, || serve(&stream, &ctx)));
                if spawned.is_err() {
                    // The closure (and its stream) was dropped; give the slot back.
                    active.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(wait::TICK),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => std::thread::sleep(wait::TICK),
        }
    }
    cleanup();
    ctx.signer.cancel_pending();
    Ok(Outcome::Exit(0))
}

/// Gives one connection slot back when dropped, so a connection thread that panics still frees
/// its slot (sec-final L2).
struct SlotGuard(Arc<AtomicUsize>);

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Runs `f` holding the slot `slot` already counted, and gives the slot back however `f` ends.
fn in_slot(slot: Arc<AtomicUsize>, f: impl FnOnce()) {
    let _guard = SlotGuard(slot);
    f();
}

// ---------------------------------------------------------------------------------------------
// pp ssh-agent pending (plan SB28b)
// ---------------------------------------------------------------------------------------------

/// The warning and the instructions `pp ssh-agent pending` prints before the list.
const PENDING_HEAD: &str = "\
pp ssh-agent pending: the hash-only SSHSIG requests this agent is waiting on

WARNING: do not use this list to find your own request by when it arrived: another process
may have asked at the same moment. Only the hash you computed from your own data tells.

How to use it:
  1. Before asking for a signature, compute the hash of the exact bytes to be signed, for
     example `sha512sum <file>` before `ssh-keygen -Y sign -n file <file>`; for a git
     commit: make it unsigned with `git commit --no-gpg-sign`, then
     `git cat-file commit HEAD | sha512sum`, then, with nothing staged in between,
     `GIT_COMMITTER_DATE=\"$(git log -1 --format=%cd --date=raw)\" git commit --amend --no-edit -S`
     (a tag likewise; see the pp documentation, PROTOCOL.md section 14.4).
  2. After the request starts waiting (for example once `git commit --amend --no-edit -S` waits), run
     `pp ssh-agent pending` and check that the hash you computed is in the list below, under
     the namespace you signed in (`pp ssh-agent pending --check <hash> --namespace <ns>`
     exits 0 only when exactly one waiting request matches; see --help).
  3. Then tell the user: \"look for this hash in your approval: <hash>, and this namespace:
     <ns>\". The phone shows the hash in groups of 8 hex digits.
  4. If your hash is not in the list, if it is there more than once, or if other requests are
     waiting that you did not make (those you cannot see are counted at the end), tell the
     user so and do not ask them to approve.
";

/// The zero-bind wording, as the contract's Display (P14 review M3): no bind is not a verified
/// \"local\".
const NO_SESSION_BIND: &str =
    "no session bind (local, or forwarded by a client that does not bind)";

/// `N other request(s)`.
fn requests(n: usize) -> String {
    format!("{n} other request{}", if n == 1 { "" } else { "s" })
}

/// One waiting request: namespace, hash algorithm, full hash, key, hops (or no session bind),
/// age.
fn entry_text(e: &PendingSshsig) -> String {
    let mut out = format!(
        "  namespace {}, {}\n  hash      {}\n  key       {}\n",
        e.namespace,
        e.hash_alg.name(),
        hex_of(&e.hash),
        e.key_fingerprint
    );
    if e.hops.is_empty() {
        out.push_str(&format!("  hops      {NO_SESSION_BIND}\n"));
    } else {
        out.push_str(&format!(
            "  hops      {}: via {}\n",
            forwarded_text(e.hops.len()).trim_start(),
            e.hops.join(", ")
        ));
    }
    out.push_str(&format!("  waiting   {} s\n", e.age_seconds));
    out
}

fn pending_text(answer: &PendingAnswer) -> String {
    let list = &answer.entries;
    let mut out = String::from(PENDING_HEAD);
    if list.is_empty() && answer.others == 0 {
        out.push_str("\nno hash-only SSHSIG request is waiting.\n");
        return out;
    }
    if list.is_empty() {
        out.push_str("\nno request you can see is waiting.\n");
    } else {
        out.push_str(&format!(
            "\n{} request{} waiting:\n",
            list.len(),
            if list.len() == 1 { "" } else { "s" }
        ));
    }
    for e in list {
        out.push('\n');
        out.push_str(&entry_text(e));
    }
    if answer.others > 0 {
        let n = usize::try_from(answer.others).unwrap_or(usize::MAX);
        out.push_str(&format!(
            "\n{} waiting that you cannot see (asked on another forwarding path).\n",
            requests(n)
        ));
    }
    out
}

/// `pp ssh-agent pending --help`.
const PENDING_HELP: &str = "\
usage: pp ssh-agent pending [--socket=<path>] [--check <hash> [--namespace <ns>]]
       pp ssh-agent pending --help

Lists the hash-only SSHSIG requests the running pp ssh-agent is waiting on (read-only).

  --socket=<path>   the agent's socket (default $SSH_AUTH_SOCK, else <config dir>/ssh/agent.sock)
  --check <hash>    a SHA-256 or SHA-512 hash, 64 or 128 hex digits: is exactly one waiting
                    request for it? On success prints its namespace, hash algorithm, key and
                    hops, and how many other requests are waiting that do not match.
  --namespace <ns>  with --check: the request's namespace must also be exactly <ns>

Exit codes:
  0  exactly one waiting request matches (--check), or the list was printed
  1  no waiting request matches (--check)
  2  more than one waiting request matches (--check): do not ask the user to approve
  64 usage error
  65 no socket to ask: no --socket or $SSH_AUTH_SOCK, and no config directory
     (PP_CONFIG_DIR, XDG_CONFIG_HOME or HOME, as an absolute path) for the default
  69 no agent answers at the socket, or it is not a pp ssh-agent
";

/// The socket `pp ssh-agent pending` asks: `--socket`, else `$SSH_AUTH_SOCK`, else the agent's
/// default `<config dir>/ssh/agent.sock`.
fn pending_socket(given: Option<&Path>) -> Result<PathBuf, Failure> {
    if let Some(p) = given {
        return Ok(p.to_path_buf());
    }
    if let Some(s) = std::env::var_os("SSH_AUTH_SOCK").filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(s));
    }
    Ok(config::config_dir(|n| std::env::var_os(n))?
        .join("ssh")
        .join("agent.sock"))
}

/// The pending list from the agent at `path`.
fn ask_pending(path: &Path) -> Result<PendingAnswer, Failure> {
    let none = || Failure::new(UNAVAILABLE, "no agent answers at the socket");
    let s = UnixStream::connect(path).map_err(|_| none())?;
    s.set_read_timeout(Some(PENDING_TIMEOUT))
        .map_err(|_| none())?;
    s.set_write_timeout(Some(PENDING_TIMEOUT))
        .map_err(|_| none())?;
    let mut w = &s;
    agent::write_pending_query(&mut w).map_err(|_| none())?;
    let mut r = &s;
    match agent::read_reply(&mut r) {
        Ok(Reply::Pending(list)) => Ok(list),
        Ok(_) | Err(AgentError::Malformed(_)) => Err(Failure::new(
            UNAVAILABLE,
            "the agent at the socket is not a pp ssh-agent (it does not answer the pending query)",
        )),
        Err(_) => Err(none()),
    }
}

/// `pp ssh-agent pending --help`: the usage and the exit codes; no agent is asked.
pub fn ssh_agent_pending_help() -> Result<Outcome, Failure> {
    out::stdout_text(PENDING_HELP);
    Ok(Outcome::Exit(0))
}

/// `--check` found the hash listed more than once (P14 review M1).
pub const CHECK_DUPLICATE: u8 = 2;

/// `pp ssh-agent pending [--socket=<path>] [--check <hash> [--namespace <ns>]]` (plan SB28b):
/// read-only. Never prints data, messages or signatures: only what the phone shows of each
/// waiting hash-only request. `--check` exits 0 only when exactly one waiting request has the
/// hash (and the namespace, when given), 1 when none has, [`CHECK_DUPLICATE`] when more than one
/// has (P14 review M1).
pub fn ssh_agent_pending(a: SshAgentPendingArgs) -> Result<Outcome, Failure> {
    let path = pending_socket(a.socket.as_deref())?;
    let answer = ask_pending(&path)?;
    let Some(want) = a.check else {
        out::stdout_text(&pending_text(&answer));
        return Ok(Outcome::Exit(0));
    };
    out::line(
        "do not use the pending list to find your own request by when it arrived; only the hash you computed from your own data tells",
    );
    let ns = a.namespace.as_deref();
    let matched: Vec<&PendingSshsig> = answer
        .entries
        .iter()
        .filter(|e| hex_of(&e.hash) == want && ns.is_none_or(|n| e.namespace == n))
        .collect();
    let others = (answer.entries.len() - matched.len())
        .saturating_add(usize::try_from(answer.others).unwrap_or(usize::MAX));
    match matched.as_slice() {
        [] => {
            out::line(&format!(
                "the hash is not pending{}: tell the user, and do not ask them to approve",
                ns.map(|n| format!(" in namespace {n}")).unwrap_or_default()
            ));
            Ok(Outcome::Exit(1))
        }
        [e] => {
            out::stdout_text(&format!(
                "{}{others} other request(s) waiting that do not match\n",
                entry_text(e)
            ));
            out::line(
                "the hash is pending: tell the user to look for this hash and this namespace in the approval",
            );
            if others > 0 {
                out::line(&format!(
                    "{} waiting: if you did not make them, tell the user and do not ask them to approve",
                    requests(others)
                ));
            }
            Ok(Outcome::Exit(0))
        }
        _ => {
            out::line(&format!(
                "the hash is listed more than once ({} requests): tell the user, and do not ask them to approve",
                matched.len()
            ));
            Ok(Outcome::Exit(CHECK_DUPLICATE))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pp_api::fake::FakeDeviceApi;
    use pp_sign::{DeviceKey, SoftwareKey};
    use pp_ssh::binds::Bind;
    use pp_ssh::request::Repo;

    /// sec-final L2: a connection thread gives its slot back however it ends, a panic included.
    #[test]
    fn a_connection_that_panics_gives_its_slot_back() {
        let active = Arc::new(AtomicUsize::new(1));
        let slot = Arc::clone(&active);
        let joined = std::thread::spawn(move || in_slot(slot, || panic!("planted panic"))).join();
        assert!(joined.is_err());
        assert_eq!(active.load(Ordering::SeqCst), 0);
        let slot = Arc::clone(&active);
        active.fetch_add(1, Ordering::SeqCst);
        in_slot(slot, || {});
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    /// Final code review, item 5: the git recipe `pending` prints is PROTOCOL.md §14.4's
    /// (unsigned commit, hash HEAD, amend with the committer date pinned), never "hash HEAD, then
    /// `git commit -S`", which would hash the previous commit.
    #[test]
    fn the_pending_head_gives_protocol_14_4s_commit_recipe() {
        let flat = PENDING_HEAD
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let recipe = "for a git commit: make it unsigned with `git commit --no-gpg-sign`, then \
            `git cat-file commit HEAD | sha512sum`, then, with nothing staged in between, \
            `GIT_COMMITTER_DATE=\"$(git log -1 --format=%cd --date=raw)\" git commit --amend --no-edit -S`";
        let recipe = recipe.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains(&recipe), "{PENDING_HEAD}");
        assert!(
            flat.contains("(for example once `git commit --amend --no-edit -S` waits)"),
            "{PENDING_HEAD}"
        );
        assert!(
            !flat.contains("once `git commit -S` waits"),
            "{PENDING_HEAD}"
        );
    }

    fn login(data: usize, binds: usize) -> SignRequest {
        SignRequest {
            entry_ref: "ssh-key".into(),
            entry_version: None,
            public_key: vec![1; 51],
            algorithm: "ssh-ed25519".into(),
            data: vec![2; data],
            detail: Detail::Login {
                binds: (0..binds)
                    .map(|i| Bind {
                        host_key: vec![3; 51],
                        session_id: vec![u8::try_from(i).unwrap(); 32],
                        signature: vec![4; 83],
                        forwarding: i + 1 < binds,
                    })
                    .collect(),
            },
        }
    }

    fn sshsig_req(data: usize, message: usize, repo: Option<Repo>) -> SignRequest {
        SignRequest {
            entry_ref: "ssh-key".into(),
            entry_version: None,
            public_key: vec![1; 51],
            algorithm: "ssh-ed25519".into(),
            data: vec![2; data],
            detail: Detail::Sshsig {
                message: vec![5; message],
                repo,
            },
        }
    }

    /// P5 review N1, plan SB9: every cap is checked before base64 and before any request.
    #[test]
    fn caps_are_checked_before_anything_is_encoded() {
        assert!(check_caps(&login(65_536, 8)).is_ok());
        assert!(check_caps(&sshsig_req(1024, 1_048_576, None)).is_ok());
        let mut big_key = login(10, 1);
        big_key.public_key = vec![1; 2049];
        for (req, why) in [
            (login(65_537, 1), "login data"),
            (login(10, 0), "no bind"),
            (login(10, 9), "nine binds"),
            (big_key, "public key"),
            (sshsig_req(1025, 10, None), "sshsig data"),
            (sshsig_req(10, 1_048_577, None), "message"),
            (
                sshsig_req(
                    10,
                    10,
                    Some(Repo {
                        root: "relative".into(),
                        origin: None,
                    }),
                ),
                "relative root",
            ),
            (
                sshsig_req(
                    10,
                    10,
                    Some(Repo {
                        root: format!("/{}", "a".repeat(1024)),
                        origin: None,
                    }),
                ),
                "long root",
            ),
            (
                sshsig_req(
                    10,
                    10,
                    Some(Repo {
                        root: "/w".into(),
                        origin: Some("x\u{7}".into()),
                    }),
                ),
                "control in origin",
            ),
        ] {
            assert_eq!(check_caps(&req).map_err(|f| f.code), Err(65), "{why}");
        }
    }

    #[test]
    fn the_wire_form_is_canonical_base64url_in_received_order() {
        let req = login(10, 3);
        let w = to_wire(&req);
        assert_eq!(w.purpose, "login");
        assert!(w.sshsig.is_none());
        let binds = &w.login.as_ref().unwrap().binds;
        assert_eq!(binds.len(), 3);
        assert_eq!(
            binds.iter().map(|b| b.forwarding).collect::<Vec<_>>(),
            [true, true, false]
        );
        assert_eq!(binds[1].session_id, encode_b64url(&[1; 32]));
        assert_eq!(w.data, encode_b64url(&[2; 10]));
    }

    /// A forwarding bind whose session id is `n` repeated.
    fn fwd(n: u8) -> Bind {
        Bind {
            host_key: vec![3; 51],
            session_id: vec![n; 32],
            signature: vec![4; 83],
            forwarding: true,
        }
    }

    fn hash_only(binds: Vec<Bind>) -> SignRequest {
        SignRequest {
            detail: Detail::SshsigHash { binds },
            ..sshsig_req(100, 0, None)
        }
    }

    /// SB28a: a hash-only request carries no message or repo; its binds must all forward.
    #[test]
    fn a_hash_only_request_is_capped_and_sent_without_message_or_repo() {
        assert!(check_caps(&hash_only(Vec::new())).is_ok());
        assert!(check_caps(&hash_only((0..8).map(fwd).collect())).is_ok());
        let mut login_bind = fwd(1);
        login_bind.forwarding = false;
        for (req, why) in [
            (hash_only((0..9).map(fwd).collect()), "nine binds"),
            (hash_only(vec![login_bind]), "a non-forwarding bind"),
            (
                SignRequest {
                    data: vec![2; 1025],
                    ..hash_only(Vec::new())
                },
                "data over 1 KiB",
            ),
        ] {
            assert_eq!(check_caps(&req).map_err(|f| f.code), Err(65), "{why}");
        }
        let w = to_wire(&hash_only(Vec::new()));
        assert_eq!(w.purpose, "sshsig");
        let s = w.sshsig.unwrap();
        assert_eq!((s.message, s.repo, s.binds), (None, None, None));
        let w = to_wire(&hash_only(vec![fwd(1), fwd(2)]));
        let binds = w.sshsig.unwrap().binds.unwrap();
        assert_eq!(binds.len(), 2);
        assert_eq!(binds[1].session_id, encode_b64url(&[2; 32]));
    }

    /// SB28b: the list holds an entry only while its guard lives; the text shows the warning and
    /// instructions first and only what the phone shows. A bound connection gets only the entries
    /// whose binds are its own, and the count of the rest (P14 review M2).
    #[test]
    fn the_pending_list_and_its_text() {
        let list = PendingList::default();
        let e = PendingSshsig {
            namespace: "file".into(),
            hash_alg: sshsig::HashAlg::Sha256,
            hash: vec![0xab; 32],
            key_fingerprint: "SHA256:key".into(),
            hops: vec!["SHA256:hop".into()],
            age_seconds: 99,
        };
        let local = PendingSshsig {
            hash: vec![0xcd; 32],
            hops: Vec::new(),
            ..e.clone()
        };
        {
            let _g = list.add(e.clone(), &[fwd(1)]);
            let _l = list.add(local.clone(), &[]);
            let all = list.answer_for(&[]);
            assert_eq!((all.entries.len(), all.others), (2, 0));
            assert_eq!(all.entries[0].age_seconds, 0);
            let mine = list.answer_for(&[fwd(1)]);
            assert_eq!(mine.others, 1);
            assert_eq!(mine.entries.len(), 1);
            assert_eq!(mine.entries[0].hash, e.hash);
            // the same host key on another session is another path
            let other = Bind {
                session_id: vec![9; 32],
                ..fwd(1)
            };
            let theirs = list.answer_for(&[other]);
            assert_eq!((theirs.entries.len(), theirs.others), (0, 2));
            let text = pending_text(&mine);
            let at = text.find(&"ab".repeat(32)).unwrap();
            assert!(text.find("WARNING").unwrap() < at, "{text}");
            assert!(text.contains("namespace file, sha256"), "{text}");
            assert!(
                text.contains("forwarded through 1 hop: via SHA256:hop"),
                "{text}"
            );
            assert!(
                text.contains("1 other request waiting that you cannot see"),
                "{text}"
            );
            let text = pending_text(&all);
            assert!(!text.contains("not forwarded"), "{text}");
            assert!(!text.contains("local "), "{text}");
        }
        assert!(list.answer_for(&[]).entries.is_empty());
        assert!(
            pending_text(&PendingAnswer::default())
                .contains("no hash-only SSHSIG request is waiting")
        );
    }

    /// P14 review M3: with no session bind, `pending` says what the contract's Display says
    /// (`sign-request.json`'s `forwardedFact`), never "local" or "not forwarded".
    #[test]
    fn an_unbound_request_is_worded_as_the_display_words_it() {
        let v: serde_json::Value = serde_json::from_slice(
            &std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../testdata/sign-request.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "sshsig hash-only, direct")
            .unwrap();
        let want = case["expect"]["forwardedFact"].as_str().unwrap();
        assert_eq!(NO_SESSION_BIND, want);
        let text = pending_text(&PendingAnswer {
            entries: vec![PendingSshsig {
                namespace: "file".into(),
                hash_alg: sshsig::HashAlg::Sha512,
                hash: vec![1; 64],
                key_fingerprint: "SHA256:key".into(),
                hops: Vec::new(),
                age_seconds: 1,
            }],
            others: 0,
        });
        assert!(text.contains(want), "{text}");
    }

    fn ctx(fake: &FakeDeviceApi, timeout: Duration) -> AgentCtx {
        let key = Arc::new(SoftwareKey::generate(&OsRng).unwrap());
        let device_id = fake.enrol_device(&key.public_key());
        let api = Arc::new(fake.client(key, Arc::new(SystemClock), Arc::new(OsRng)));
        AgentCtx {
            keys: Vec::new(),
            signer: Signer::new(api, device_id),
            io_timeout: timeout,
            pending: PendingList::default(),
        }
    }

    /// P14 re-check R1: however the request ends, a panic included, the hang-up watcher stops and
    /// the panic reaches the caller (the scope would otherwise wait for the watcher for ever).
    #[test]
    fn a_panic_inside_the_request_stops_the_hangup_watcher() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                watching_hangup(&theirs, |_| -> () { panic!("inside the request") })
            }));
            let _ = tx.send(r.is_err());
        });
        // The requester stays connected: only the guard can stop the watcher.
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
        drop(ours);
        // And a request that returns normally: the result, no hang-up.
        let (ours, theirs) = UnixStream::pair().unwrap();
        assert_eq!(watching_hangup(&theirs, |_| 7), (7, false));
        drop(ours);
    }

    /// P5 review N2: an idle connection and a half-sent message are closed after the timeout.
    #[test]
    fn idle_and_half_sent_connections_are_closed_after_the_io_timeout() {
        let fake = FakeDeviceApi::new();
        let ctx = Arc::new(ctx(&fake, Duration::from_millis(200)));
        for sent in [&b""[..], &[0, 0, 0, 9, 11, 0][..]] {
            let (ours, theirs) = UnixStream::pair().unwrap();
            // Before the agent closes its end: macOS refuses setsockopt (EINVAL) once the peer is gone.
            ours.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let c = Arc::clone(&ctx);
            let started = Instant::now();
            let t = std::thread::spawn(move || serve(&theirs, &c));
            (&ours).write_all(sent).unwrap();
            t.join().unwrap();
            let took = started.elapsed();
            assert!(took >= Duration::from_millis(150), "{took:?}");
            assert!(took < Duration::from_secs(5), "{took:?}");
            // The agent closed its end: EOF, nothing written.
            let mut rest = Vec::new();
            (&ours).read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty());
        }
        assert!(fake.calls().is_empty());
    }

    /// A slow sender cannot stretch one message past the timeout by trickling bytes.
    #[test]
    fn a_trickled_message_is_bounded_by_one_deadline() {
        let fake = FakeDeviceApi::new();
        let ctx = Arc::new(ctx(&fake, Duration::from_millis(300)));
        let (ours, theirs) = UnixStream::pair().unwrap();
        let c = Arc::clone(&ctx);
        let started = Instant::now();
        let t = std::thread::spawn(move || serve(&theirs, &c));
        for b in [0u8, 0, 0, 20, 11] {
            if (&ours).write_all(&[b]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        t.join().unwrap();
        assert!(started.elapsed() < Duration::from_millis(900));
    }
}

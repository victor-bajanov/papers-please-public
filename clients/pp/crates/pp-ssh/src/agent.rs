// SPDX-License-Identifier: BUSL-1.1
//! The agent protocol's wire codec (draft-miller-ssh-agent; OpenSSH `PROTOCOL.agent`).
//!
//! A message is `uint32 length ‖ byte type ‖ contents`. [`read_message`] checks the length against
//! [`MAX_MESSAGE`] before reading anything else, then reads the body in chunks of at most
//! [`READ_CHUNK`] bytes, so the buffer only grows with bytes that actually arrived: a length longer
//! than the stream costs at most what the stream held.
//!
//! The agent understands `REQUEST_IDENTITIES`, `SIGN_REQUEST`, the `session-bind@openssh.com`
//! extension and pp's own [`PENDING_EXTENSION`] (plan SB28b); every other type, and every other
//! extension, is [`Message::Other`] (answered with `FAILURE`).
//!
//! The pending query and its answer (`SSH_AGENT_EXTENSION_RESPONSE`, draft-miller-ssh-agent):
//!
//! ```text
//! query   byte 27 ‖ string "pp-pending@papers-please"
//! answer  byte 29 ‖ string "pp-pending@papers-please" ‖ uint32 others ‖ uint32 n ‖ n × (
//!           string namespace ‖ string hash_algorithm ‖ string hash ‖ string key fingerprint
//!           ‖ uint32 h ‖ h × string hop fingerprint ‖ uint64 age in seconds )
//! ```
//!
//! `others` counts the waiting requests the asking connection may not see (another forwarding
//! path); both counts are checked against [`MAX_PENDING`] before any entry is read.
//!
//! A body that does not parse is an error after the whole frame was consumed, so the stream
//! stays in step and the caller answers `FAILURE`; see [`AgentError::is_fatal`].

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};

use crate::Len;

use crate::binds::{Bind, MAX_BIND_SIGNATURE, MAX_BINDS, MAX_HOST_KEY, MAX_SESSION_ID};
use crate::sshsig::{HashAlg, MAX_NAMESPACE};
use crate::wire::{Reader, put_string, put_u32};

/// Largest message, length prefix excluded (OpenSSH `AGENT_MAX_LEN`, plan SB28).
pub const MAX_MESSAGE: u32 = 262_144;
/// The most bytes read into the message buffer at once.
pub const READ_CHUNK: usize = 4096;

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENTC_EXTENSION: u8 = 27;
pub const SSH_AGENT_EXTENSION_RESPONSE: u8 = 29;
/// OpenSSH's session-bind extension.
pub const SESSION_BIND: &str = "session-bind@openssh.com";
/// pp's own query for the hash-only SSHSIG requests the agent is waiting on (plan SB28b). Only a
/// pp agent answers it; any other agent answers `FAILURE`.
pub const PENDING_EXTENSION: &str = "pp-pending@papers-please";
/// Most entries, and most others, read from a pending answer (the agent serves at most 16
/// connections).
pub const MAX_PENDING: usize = 64;
/// Longest fingerprint text read (`SHA256:` and 43 characters in practice).
const MAX_FINGERPRINT: usize = 128;

/// Longest extension name read (OpenSSH's names are far shorter).
const MAX_EXTENSION_NAME: usize = 256;
/// Most identities read from an answer (test and client side only).
const MAX_IDENTITIES: usize = 1024;

/// A message from a client to the agent. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub enum Message {
    RequestIdentities,
    SignRequest {
        key_blob: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
    },
    SessionBind(Bind),
    /// [`PENDING_EXTENSION`] with nothing after its name.
    PendingQuery,
    /// Any other type, or an `EXTENSION` other than `session-bind@openssh.com` or
    /// [`PENDING_EXTENSION`] (type 27).
    Other(u8),
}

/// One hash-only SSHSIG request the agent is waiting on (plan SB28b): what the owner's phone
/// shows of it. Never data, a message or a signature. `Debug` shows the hash's length only.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingSshsig {
    pub namespace: String,
    pub hash_alg: HashAlg,
    /// `H(message)`, as the signed data carries it.
    pub hash: Vec<u8>,
    /// The signing key's `SHA256:` fingerprint.
    pub key_fingerprint: String,
    /// The forwarding hops' host-key fingerprints, in order; empty for a local request.
    pub hops: Vec<String>,
    pub age_seconds: u64,
}

impl fmt::Debug for PendingSshsig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSshsig")
            .field("namespace", &self.namespace)
            .field("hash_alg", &self.hash_alg)
            .field("hash", &Len(self.hash.len()))
            .field("key_fingerprint", &self.key_fingerprint)
            .field("hops", &self.hops.len())
            .field("age_seconds", &self.age_seconds)
            .finish()
    }
}

/// A pp agent's answer to [`Message::PendingQuery`]: the waiting requests the asking connection
/// may see, and how many others are waiting (no hash, hop or key of those).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingAnswer {
    pub entries: Vec<PendingSshsig>,
    pub others: u32,
}

/// A message from the agent to a client. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub enum Reply {
    /// `(key blob, comment)` pairs.
    IdentitiesAnswer(Vec<(Vec<u8>, String)>),
    SignResponse(Vec<u8>),
    Success,
    Failure,
    /// A pp agent's answer to [`Message::PendingQuery`].
    Pending(PendingAnswer),
    Other(u8),
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Message::RequestIdentities => f.write_str("RequestIdentities"),
            Message::SignRequest {
                key_blob,
                data,
                flags,
            } => f
                .debug_struct("SignRequest")
                .field("key_blob", &Len(key_blob.len()))
                .field("data", &Len(data.len()))
                .field("flags", flags)
                .finish(),
            Message::SessionBind(b) => f.debug_tuple("SessionBind").field(b).finish(),
            Message::PendingQuery => f.write_str("PendingQuery"),
            Message::Other(t) => f.debug_tuple("Other").field(t).finish(),
        }
    }
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reply::IdentitiesAnswer(keys) => f
                .debug_tuple("IdentitiesAnswer")
                .field(&keys.iter().map(|(k, _)| Len(k.len())).collect::<Vec<_>>())
                .finish(),
            Reply::SignResponse(sig) => f
                .debug_tuple("SignResponse")
                .field(&Len(sig.len()))
                .finish(),
            Reply::Success => f.write_str("Success"),
            Reply::Failure => f.write_str("Failure"),
            Reply::Pending(answer) => f.debug_tuple("Pending").field(answer).finish(),
            Reply::Other(t) => f.debug_tuple("Other").field(t).finish(),
        }
    }
}

/// Why a message could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentError {
    /// The stream ended cleanly before a message began.
    Closed,
    /// The stream ended inside a message.
    Truncated,
    /// Reading failed.
    Io(ErrorKind),
    /// The length is over [`MAX_MESSAGE`].
    TooLong,
    /// The length is zero: no type byte.
    Empty,
    /// A message of this type whose body does not parse (the frame was consumed).
    Malformed(u8),
    /// A `session-bind@openssh.com` whose body does not parse or is outside the caps (the frame
    /// was consumed). The caller **must** call [`crate::binds::Connection::fail`]: after a failed
    /// bind every sign on the connection is refused (SB28).
    BadSessionBind,
}

impl AgentError {
    /// Whether the connection must be closed: the stream is no longer in step, or ended. A
    /// non-fatal error is answered with `FAILURE` and the connection goes on.
    pub fn is_fatal(&self) -> bool {
        !matches!(self, AgentError::Malformed(_) | AgentError::BadSessionBind)
    }
}

/// Reads one frame: `(type, contents)`.
fn read_frame(r: &mut impl Read) -> Result<(u8, Vec<u8>), AgentError> {
    let mut prefix = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut prefix[got..]) {
            Ok(0) if got == 0 => return Err(AgentError::Closed),
            Ok(0) => return Err(AgentError::Truncated),
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(AgentError::Io(e.kind())),
        }
    }
    let len = u32::from_be_bytes(prefix);
    if len > MAX_MESSAGE {
        return Err(AgentError::TooLong);
    }
    if len == 0 {
        return Err(AgentError::Empty);
    }
    let len = len as usize;
    let mut body = Vec::new();
    let mut chunk = [0u8; READ_CHUNK];
    while body.len() < len {
        let want = (len - body.len()).min(READ_CHUNK);
        match r.read(&mut chunk[..want]) {
            Ok(0) => return Err(AgentError::Truncated),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(AgentError::Io(e.kind())),
        }
    }
    let msg_type = body[0];
    body.remove(0);
    Ok((msg_type, body))
}

/// Reads one client message. See [`AgentError::is_fatal`] for what to do with an error.
pub fn read_message(r: &mut impl Read) -> Result<Message, AgentError> {
    let (msg_type, body) = read_frame(r)?;
    let mut p = Reader::new(&body);
    match msg_type {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            if p.done() {
                Ok(Message::RequestIdentities)
            } else {
                Err(AgentError::Malformed(msg_type))
            }
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let parsed = (|| {
                let key_blob = p.string(MAX_MESSAGE as usize)?.to_vec();
                let data = p.string(MAX_MESSAGE as usize)?.to_vec();
                let flags = p.u32()?;
                p.done().then_some(Message::SignRequest {
                    key_blob,
                    data,
                    flags,
                })
            })();
            parsed.ok_or(AgentError::Malformed(msg_type))
        }
        SSH_AGENTC_EXTENSION => {
            let name = p
                .string(MAX_EXTENSION_NAME)
                .ok_or(AgentError::Malformed(msg_type))?;
            if name == PENDING_EXTENSION.as_bytes() {
                return if p.done() {
                    Ok(Message::PendingQuery)
                } else {
                    Err(AgentError::Malformed(msg_type))
                };
            }
            if name != SESSION_BIND.as_bytes() {
                return Ok(Message::Other(msg_type));
            }
            let parsed = (|| {
                let host_key = p.string(MAX_HOST_KEY)?.to_vec();
                let session_id = p.string(MAX_SESSION_ID)?.to_vec();
                let signature = p.string(MAX_BIND_SIGNATURE)?.to_vec();
                let forwarding = p.strict_bool()?;
                let b = Bind {
                    host_key,
                    session_id,
                    signature,
                    forwarding,
                };
                (p.done() && b.within_caps()).then_some(Message::SessionBind(b))
            })();
            parsed.ok_or(AgentError::BadSessionBind)
        }
        other => Ok(Message::Other(other)),
    }
}

/// Reads one agent reply (the client side: tests, the attack suite).
pub fn read_reply(r: &mut impl Read) -> Result<Reply, AgentError> {
    let (msg_type, body) = read_frame(r)?;
    let mut p = Reader::new(&body);
    let parsed = match msg_type {
        SSH_AGENT_SUCCESS => p.done().then_some(Reply::Success),
        SSH_AGENT_FAILURE => p.done().then_some(Reply::Failure),
        SSH_AGENT_SIGN_RESPONSE => (|| {
            let sig = p.string(MAX_MESSAGE as usize)?.to_vec();
            p.done().then_some(Reply::SignResponse(sig))
        })(),
        SSH_AGENT_IDENTITIES_ANSWER => (|| {
            let n = usize::try_from(p.u32()?).ok()?;
            if n > MAX_IDENTITIES {
                return None;
            }
            let mut keys = Vec::new();
            for _ in 0..n {
                let blob = p.string(MAX_MESSAGE as usize)?.to_vec();
                let comment = std::str::from_utf8(p.string(MAX_MESSAGE as usize)?).ok()?;
                keys.push((blob, comment.to_owned()));
            }
            p.done().then_some(Reply::IdentitiesAnswer(keys))
        })(),
        SSH_AGENT_EXTENSION_RESPONSE => (|| {
            if p.string(MAX_EXTENSION_NAME)? != PENDING_EXTENSION.as_bytes() {
                return Some(Reply::Other(msg_type));
            }
            let others = p.u32()?;
            let n = usize::try_from(p.u32()?).ok()?;
            if n > MAX_PENDING || usize::try_from(others).ok()? > MAX_PENDING {
                return None;
            }
            let text = |p: &mut Reader<'_>, max: usize| -> Option<String> {
                let b = p.string(max)?;
                (b.iter().all(|c| (0x21..=0x7e).contains(c)) && !b.is_empty())
                    .then(|| String::from_utf8_lossy(b).into_owned())
            };
            let mut list = Vec::new();
            for _ in 0..n {
                let namespace = text(&mut p, MAX_NAMESPACE)?;
                let hash_alg = HashAlg::from_name(p.string(16)?)?;
                let hash = p.string(64)?.to_vec();
                if hash.len() != hash_alg.hash_len() {
                    return None;
                }
                let key_fingerprint = text(&mut p, MAX_FINGERPRINT)?;
                let h = usize::try_from(p.u32()?).ok()?;
                if h > MAX_BINDS {
                    return None;
                }
                let mut hops = Vec::new();
                for _ in 0..h {
                    hops.push(text(&mut p, MAX_FINGERPRINT)?);
                }
                let age_seconds = p.u64()?;
                list.push(PendingSshsig {
                    namespace,
                    hash_alg,
                    hash,
                    key_fingerprint,
                    hops,
                    age_seconds,
                });
            }
            p.done().then_some(Reply::Pending(PendingAnswer {
                entries: list,
                others,
            }))
        })(),
        other => Some(Reply::Other(other)),
    };
    parsed.ok_or(AgentError::Malformed(msg_type))
}

/// Writes one frame with a single `write_all`, or refuses (writing nothing) when it would be over
/// [`MAX_MESSAGE`].
fn write_frame(w: &mut impl Write, msg_type: u8, contents: &[u8]) -> io::Result<()> {
    let too_long = || io::Error::new(ErrorKind::InvalidInput, "agent message over the cap");
    let len = u32::try_from(contents.len() + 1).map_err(|_| too_long())?;
    if len > MAX_MESSAGE {
        return Err(too_long());
    }
    let mut out = Vec::with_capacity(contents.len() + 5);
    put_u32(&mut out, len);
    out.push(msg_type);
    out.extend_from_slice(contents);
    w.write_all(&out)
}

fn strings(parts: &[&[u8]]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    for p in parts {
        put_string(&mut out, p)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "field too long"))?;
    }
    Ok(out)
}

pub fn write_request_identities(w: &mut impl Write) -> io::Result<()> {
    write_frame(w, SSH_AGENTC_REQUEST_IDENTITIES, &[])
}

pub fn write_sign_request(
    w: &mut impl Write,
    key_blob: &[u8],
    data: &[u8],
    flags: u32,
) -> io::Result<()> {
    let mut body = strings(&[key_blob, data])?;
    put_u32(&mut body, flags);
    write_frame(w, SSH_AGENTC_SIGN_REQUEST, &body)
}

pub fn write_session_bind(w: &mut impl Write, b: &Bind) -> io::Result<()> {
    let mut body = strings(&[
        SESSION_BIND.as_bytes(),
        &b.host_key,
        &b.session_id,
        &b.signature,
    ])?;
    body.push(u8::from(b.forwarding));
    write_frame(w, SSH_AGENTC_EXTENSION, &body)
}

/// [`PENDING_EXTENSION`]: the query `pp ssh-agent pending` sends.
pub fn write_pending_query(w: &mut impl Write) -> io::Result<()> {
    write_frame(
        w,
        SSH_AGENTC_EXTENSION,
        &strings(&[PENDING_EXTENSION.as_bytes()])?,
    )
}

/// The agent's answer to [`Message::PendingQuery`]: the hash-only SSHSIG requests the asking
/// connection may see, and the count of the others.
pub fn write_pending_answer(w: &mut impl Write, answer: &PendingAnswer) -> io::Result<()> {
    let count = |n: usize| {
        u32::try_from(n).map_err(|_| io::Error::new(ErrorKind::InvalidInput, "too many entries"))
    };
    let mut body = strings(&[PENDING_EXTENSION.as_bytes()])?;
    put_u32(&mut body, answer.others);
    put_u32(&mut body, count(answer.entries.len())?);
    for e in &answer.entries {
        body.extend(strings(&[
            e.namespace.as_bytes(),
            e.hash_alg.name().as_bytes(),
            &e.hash,
            e.key_fingerprint.as_bytes(),
        ])?);
        put_u32(&mut body, count(e.hops.len())?);
        for h in &e.hops {
            body.extend(strings(&[h.as_bytes()])?);
        }
        body.extend_from_slice(&e.age_seconds.to_be_bytes());
    }
    write_frame(w, SSH_AGENT_EXTENSION_RESPONSE, &body)
}

/// `IDENTITIES_ANSWER` with `(key blob, comment)` pairs.
pub fn write_identities_answer(w: &mut impl Write, keys: &[(&[u8], &str)]) -> io::Result<()> {
    let n = u32::try_from(keys.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "too many keys"))?;
    let mut body = Vec::new();
    put_u32(&mut body, n);
    for (blob, comment) in keys {
        body.extend(strings(&[blob, comment.as_bytes()])?);
    }
    write_frame(w, SSH_AGENT_IDENTITIES_ANSWER, &body)
}

/// `SIGN_RESPONSE` carrying the signature blob as is.
pub fn write_sign_response(w: &mut impl Write, signature_blob: &[u8]) -> io::Result<()> {
    write_frame(w, SSH_AGENT_SIGN_RESPONSE, &strings(&[signature_blob])?)
}

pub fn write_success(w: &mut impl Write) -> io::Result<()> {
    write_frame(w, SSH_AGENT_SUCCESS, &[])
}

pub fn write_failure(w: &mut impl Write) -> io::Result<()> {
    write_frame(w, SSH_AGENT_FAILURE, &[])
}

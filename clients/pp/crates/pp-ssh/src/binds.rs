// SPDX-License-Identifier: BUSL-1.1
//! pp's record of the `session-bind@openssh.com` messages received on one agent connection (plan
//! SB11, SB28), following OpenSSH's `ssh-agent.c` (`process_ext_session_bind`,
//! `identity_permitted`).
//!
//! pp cannot verify a host's signature (no new crate, SB30); the server does that (D13). What pp
//! keeps here is the order and the rules that make the list it sends well formed:
//!
//! - at most [`MAX_BINDS`] binds; each within the caps of PROTOCOL.md §6.4;
//! - no bind after a non-forwarding one (that session is the one being authenticated);
//! - a repeated session id is a no-op when everything else is identical too, and is refused
//!   otherwise, so the list never carries a duplicate session id (the server refuses one);
//! - after any refused bind, every later bind and every login sign on the connection is refused;
//! - a login sign needs at least one bind, and the last one must not be forwarding.

use crate::Len;

/// Binds per connection (plan SB9, SB28).
pub const MAX_BINDS: usize = 8;
/// A session id is 1 to this many bytes (OpenSSH `AGENT_MAX_SID_LEN`).
pub const MAX_SESSION_ID: usize = 128;
/// A bind's host key blob.
pub const MAX_HOST_KEY: usize = 4096;
/// A bind's host signature blob.
pub const MAX_BIND_SIGNATURE: usize = 4096;

/// One received `session-bind@openssh.com`, as received. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct Bind {
    pub host_key: Vec<u8>,
    pub session_id: Vec<u8>,
    pub signature: Vec<u8>,
    pub forwarding: bool,
}

impl std::fmt::Debug for Bind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bind")
            .field("host_key", &Len(self.host_key.len()))
            .field("session_id", &Len(self.session_id.len()))
            .field("signature", &Len(self.signature.len()))
            .field("forwarding", &self.forwarding)
            .finish()
    }
}

impl Bind {
    /// Whether every field is within the caps of PROTOCOL.md §6.4 (each 1 byte at least, as the
    /// contract's `readBinds` reads them).
    pub fn within_caps(&self) -> bool {
        !self.host_key.is_empty()
            && self.host_key.len() <= MAX_HOST_KEY
            && !self.session_id.is_empty()
            && self.session_id.len() <= MAX_SESSION_ID
            && !self.signature.is_empty()
            && self.signature.len() <= MAX_BIND_SIGNATURE
    }
}

/// A bind that was accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindOutcome {
    /// Appended to the list.
    Recorded,
    /// Identical to one already recorded; the list is unchanged.
    AlreadyRecorded,
}

/// Why a bind was refused. Every refusal fails the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindRefusal {
    /// The connection had already failed.
    AfterFailure,
    /// A non-forwarding bind was already recorded.
    AfterNonForwarding,
    /// The session id was recorded with another host key, signature or forwarding flag.
    SessionIdConflict,
    /// [`MAX_BINDS`] binds were already recorded.
    TooMany,
    /// A field is outside its cap.
    Malformed,
}

/// Why a login sign is refused on this connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignRefusal {
    /// No bind was received (D5).
    NoBind,
    /// A bind (or a bind message) on this connection was refused.
    AfterFailure,
    /// The last bind is a forwarding hop: nothing authenticates through it.
    LastForwarding,
    /// An SSHSIG on a connection with a non-forwarding bind (a login's connection, SB28a).
    NotForwarding,
}

/// The binds of one agent connection.
#[derive(Debug, Default)]
pub struct Connection {
    binds: Vec<Bind>,
    failed: bool,
}

impl Connection {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `b`, or refuses it and fails the connection.
    pub fn bind(&mut self, b: Bind) -> Result<BindOutcome, BindRefusal> {
        let r = self.check(&b);
        match r {
            Ok(BindOutcome::Recorded) => self.binds.push(b),
            Ok(BindOutcome::AlreadyRecorded) => {}
            Err(_) => self.failed = true,
        }
        r
    }

    fn check(&self, b: &Bind) -> Result<BindOutcome, BindRefusal> {
        if self.failed {
            return Err(BindRefusal::AfterFailure);
        }
        if !b.within_caps() {
            return Err(BindRefusal::Malformed);
        }
        // OpenSSH's order: a recorded non-forwarding bind refuses before the session id is looked at.
        for seen in &self.binds {
            if !seen.forwarding {
                return Err(BindRefusal::AfterNonForwarding);
            }
            if seen.session_id == b.session_id {
                return if seen == b {
                    Ok(BindOutcome::AlreadyRecorded)
                } else {
                    Err(BindRefusal::SessionIdConflict)
                };
            }
        }
        if self.binds.len() >= MAX_BINDS {
            return Err(BindRefusal::TooMany);
        }
        Ok(BindOutcome::Recorded)
    }

    /// Fails the connection: a bind message that could not be parsed, or any other reason the
    /// caller has to stop trusting it.
    pub fn fail(&mut self) {
        self.failed = true;
    }

    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Every recorded bind, in the order received.
    pub fn binds(&self) -> &[Bind] {
        &self.binds
    }

    /// Whether any sign may go out on this connection: refused once it failed (SB28). An SSHSIG
    /// sign needs no bind but calls this; a login sign calls [`Connection::login_binds`].
    pub fn may_sign(&self) -> Result<(), SignRefusal> {
        if self.failed {
            Err(SignRefusal::AfterFailure)
        } else {
            Ok(())
        }
    }

    /// The binds a hash-only SSHSIG sign request carries (plan SB28a): every recorded bind, when
    /// each one is a forwarding hop (`ssh` binds each channel it forwards that way); none on a
    /// connection with no bind (local, or forwarded by a client that does not bind). A
    /// non-forwarding bind marks a login's connection: refused.
    pub fn sshsig_binds(&self) -> Result<&[Bind], SignRefusal> {
        self.may_sign()?;
        if self.binds.iter().any(|b| !b.forwarding) {
            return Err(SignRefusal::NotForwarding);
        }
        Ok(&self.binds)
    }

    /// The binds a login sign request carries, or why the connection may not sign a login.
    pub fn login_binds(&self) -> Result<&[Bind], SignRefusal> {
        self.may_sign()?;
        match self.binds.last() {
            None => Err(SignRefusal::NoBind),
            Some(last) if last.forwarding => Err(SignRefusal::LastForwarding),
            Some(_) => Ok(&self.binds),
        }
    }
}

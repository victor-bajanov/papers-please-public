// SPDX-License-Identifier: BUSL-1.1
//! The sign request of `approvals/sign` and `sign` (PROTOCOL.md §6.4) in decoded form, and its
//! `requestDigest` (plan SB10):
//!
//! ```text
//! requestDigest = hex(SHA-256(
//!     LP("papers-please-pp-sign-request-v1") ‖ LP(deviceId)
//!   ‖ LP(entryRef) ‖ OPT(entryVersion)
//!   ‖ LP(publicKey) ‖ LP(algorithm) ‖ LP(purpose) ‖ LP(data)
//!   ‖ tail ))
//! tail = U32(n) ‖ ( LP(hostKey) ‖ LP(sessionId) ‖ LP(signature) ‖ U8(forwarding) )…   login
//!      | LP(message) ‖ 0x00                                                             sshsig
//!      | LP(message) ‖ 0x01 ‖ LP(root) ‖ OPT(origin)                                     sshsig with repo
//!      | LP("") ‖ 0x02 ‖ U32(n) ‖ ( LP(hostKey) ‖ LP(sessionId) ‖ LP(signature) ‖ U8(forwarding) )…
//!                                                            sshsig hash-only (SB28a), n may be 0
//! ```
//!
//! Every `sshsig` tail is `LP(message or "") ‖ tag`, so a hash-only request never shares its bytes
//! with one that carries a message.
//!
//! Byte fields enter decoded. The server recomputes it with the request's `keyid` (D13), so the
//! bytes here must be exactly the contract's `signRequestBytes`; `testdata/sign-request.json` pins
//! them.

use std::fmt;

use pp_core::device::is_device_id;
use pp_core::hex;
use pp_core::lp::Writer;
use sha2::{Digest, Sha256};

use crate::Len;
use crate::binds::Bind;

/// The domain of `requestDigest` for a sign request (PROTOCOL.md §2).
pub const SIGN_REQUEST_DOMAIN: &str = "papers-please-pp-sign-request-v1";

/// The repository `pp ssh-sign` reports for namespace `git` (D15): as the device saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repo {
    /// The top-level path, absolute.
    pub root: String,
    /// `remote.origin.url`, if set.
    pub origin: Option<String>,
}

/// What a request is for, with the members of that purpose. `Debug` shows lengths and counts
/// only.
#[derive(Clone, PartialEq, Eq)]
pub enum Detail {
    /// `purpose: "login"`: every bind of the connection, in the order received.
    Login { binds: Vec<Bind> },
    /// `purpose: "sshsig"`: the message the signed data hashes.
    Sshsig {
        message: Vec<u8>,
        repo: Option<Repo>,
    },
    /// `purpose: "sshsig"` without a message (SB28a): an SSHSIG asked for on the agent socket,
    /// whose message the agent never sees. `binds` are the session binds received on that
    /// connection (every one forwarding), empty on an unbound (local) connection.
    SshsigHash { binds: Vec<Bind> },
}

/// A sign request, byte fields decoded. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct SignRequest {
    pub entry_ref: String,
    pub entry_version: Option<String>,
    /// The SSH public key blob.
    pub public_key: Vec<u8>,
    /// `ssh-ed25519` or `ssh-mldsa44-ed25519` (D6).
    pub algorithm: String,
    /// The userauth request (`login`) or the SSHSIG signed-data blob (`sshsig`).
    pub data: Vec<u8>,
    pub detail: Detail,
}

impl fmt::Debug for Detail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Detail::Login { binds } => f.debug_struct("Login").field("binds", binds).finish(),
            Detail::Sshsig { message, repo } => f
                .debug_struct("Sshsig")
                .field("message", &Len(message.len()))
                .field("repo", &repo.is_some())
                .finish(),
            Detail::SshsigHash { binds } => {
                f.debug_struct("SshsigHash").field("binds", binds).finish()
            }
        }
    }
}

impl fmt::Debug for SignRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignRequest")
            .field("entry_ref", &self.entry_ref)
            .field("entry_version", &self.entry_version)
            .field("public_key", &Len(self.public_key.len()))
            .field("algorithm", &self.algorithm)
            .field("data", &Len(self.data.len()))
            .field("detail", &self.detail)
            .finish()
    }
}

/// Why the canonical bytes could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// The device id is outside its grammar (PROTOCOL.md §5).
    BadDeviceId,
    /// A field or count has no `U32` length.
    TooLong,
}

impl SignRequest {
    /// `login` or `sshsig`.
    pub fn purpose(&self) -> &'static str {
        match self.detail {
            Detail::Login { .. } => "login",
            Detail::Sshsig { .. } | Detail::SshsigHash { .. } => "sshsig",
        }
    }

    /// The bytes `requestDigest` hashes, for the device `device_id`.
    pub fn canonical_bytes(&self, device_id: &str) -> Result<Vec<u8>, RequestError> {
        if !is_device_id(device_id) {
            return Err(RequestError::BadDeviceId);
        }
        let mut w = Writer::new();
        w.lp(SIGN_REQUEST_DOMAIN)
            .lp(device_id)
            .lp(&self.entry_ref)
            .opt(self.entry_version.as_deref().map(str::as_bytes))
            .lp(&self.public_key)
            .lp(&self.algorithm)
            .lp(self.purpose())
            .lp(&self.data);
        let binds_tail = |w: &mut Writer, binds: &[Bind]| {
            w.count(binds.len());
            for b in binds {
                w.lp(&b.host_key)
                    .lp(&b.session_id)
                    .lp(&b.signature)
                    .byte(u8::from(b.forwarding));
            }
        };
        match &self.detail {
            Detail::Login { binds } => binds_tail(&mut w, binds),
            Detail::SshsigHash { binds } => {
                w.lp(b"").byte(2);
                binds_tail(&mut w, binds);
            }
            Detail::Sshsig { message, repo } => {
                w.lp(message);
                match repo {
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
        }
        w.finish().map_err(|_| RequestError::TooLong)
    }

    /// `requestDigest`: lower-case hex SHA-256 of [`SignRequest::canonical_bytes`].
    pub fn digest_hex(&self, device_id: &str) -> Result<String, RequestError> {
        Ok(hex::encode(&Sha256::digest(
            self.canonical_bytes(device_id)?,
        )))
    }
}

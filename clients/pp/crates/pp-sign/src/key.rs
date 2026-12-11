// SPDX-License-Identifier: BUSL-1.1
//! The `DeviceKey` trait, the assurance levels (re-exported from pp-core), the crate's key error, and device
//! id / fingerprint (plan Q4, Q18; PROTOCOL.md §5).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

pub use pp_core::device::Assurance;

/// The device's ECDSA P-256 key (plan Q18).
pub trait DeviceKey: Send + Sync {
    /// The 65-byte SEC1 uncompressed public key.
    fn public_key(&self) -> [u8; 65];
    /// `ppd_…` (plan Q4); also the RFC 9421 `keyid`.
    fn device_id(&self) -> String;
    /// The assurance level stated at enrolment.
    fn assurance(&self) -> Assurance;
    /// ECDSA P-256 with SHA-256 over `message`: raw `r ‖ s`, low-S.
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], KeyError>;
}

/// Every error of this crate except verification results ([`crate::VerifyError`]). Messages are fixed text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// This build has no pp-agent transport (not macOS 14 or later).
    AgentUnsupported,
    /// pp-agent is not installed, not running, or one side refused the other's code signature.
    AgentUnavailable,
    /// pp-agent did not answer within 10 seconds.
    AgentTimeout,
    /// pp-agent holds no device key.
    AgentNoKey,
    /// pp-agent already holds a device key; nothing was created.
    AgentKeyExists,
    /// pp-agent refused to sign the signature base it was sent.
    AgentRefused,
    /// pp-agent could not use its Secure Enclave key.
    AgentFailed,
    /// pp-agent's answer was malformed: a bad point, or a signature that is not 64-byte low-S and valid.
    AgentBadReply,
    /// Not a valid 65-byte uncompressed P-256 point.
    InvalidPublicKey,
    /// `create` found something already at the key path; nothing was written.
    KeyFileExists,
    /// The key file's mode allows group or other access.
    InsecurePermissions,
    /// The key file is not owned by the expected user.
    WrongOwner,
    /// The key path is a symlink, a directory or another non-regular file.
    NotARegularFile,
    /// The key file is not one base64 PKCS#8 P-256 private key.
    MalformedKeyFile,
    /// An I/O error, by kind only (no path, no content).
    Io(std::io::ErrorKind),
    /// The random source failed.
    Rng,
    /// Signing failed.
    Sign,
    /// `sign_request` was given a method other than `POST`, a path other than the seven targets, or a
    /// non-canonical authority (PROTOCOL.md §9.2, §13.1).
    InvalidRequest,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            KeyError::AgentUnsupported => {
                "the Secure Enclave key needs pp-agent, which runs on macOS 14 or later only"
            }
            KeyError::AgentUnavailable => {
                "pp-agent is not reachable: it is not installed or not running, or it and this pp do not accept each other's code signature"
            }
            KeyError::AgentTimeout => "pp-agent did not answer within 10 seconds",
            KeyError::AgentNoKey => "pp-agent holds no device key; run pp enrol",
            KeyError::AgentKeyExists => "pp-agent already holds a device key",
            KeyError::AgentRefused => "pp-agent refused to sign this request",
            KeyError::AgentFailed => "pp-agent could not use the Secure Enclave key",
            KeyError::AgentBadReply => "pp-agent sent a malformed answer",
            KeyError::InvalidPublicKey => "the public key is not an uncompressed P-256 point",
            KeyError::KeyFileExists => "a device key file already exists; it is never overwritten",
            KeyError::InsecurePermissions => {
                "the device key file is readable or writable by group or others (must be 0600)"
            }
            KeyError::WrongOwner => "the device key file is not owned by the current user",
            KeyError::NotARegularFile => "the device key path is not a regular file",
            KeyError::MalformedKeyFile => "the device key file is malformed",
            KeyError::Io(kind) => return write!(f, "device key file I/O error ({kind})"),
            KeyError::Rng => "the random number generator failed",
            KeyError::Sign => "signing with the device key failed",
            KeyError::InvalidRequest => "refusing to sign a request outside the protocol profile",
        };
        f.write_str(s)
    }
}

impl std::error::Error for KeyError {}

impl From<crate::RngError> for KeyError {
    fn from(_: crate::RngError) -> Self {
        KeyError::Rng
    }
}

/// Checks that `bytes` is a 65-byte SEC1 uncompressed point on P-256 (prefix `0x04`, coordinates below `p`,
/// on the curve, not the identity) and returns it.
pub fn validate_public_key(bytes: &[u8]) -> Result<[u8; 65], KeyError> {
    let point: [u8; 65] = bytes.try_into().map_err(|_| KeyError::InvalidPublicKey)?;
    if point[0] != 0x04 {
        return Err(KeyError::InvalidPublicKey);
    }
    p256::PublicKey::from_sec1_bytes(&point).map_err(|_| KeyError::InvalidPublicKey)?;
    Ok(point)
}

/// SHA-256 of a validated point: the input of the device id, the server key id and the
/// fingerprint.
pub(crate) fn point_hash(bytes: &[u8]) -> Result<[u8; 32], KeyError> {
    let point = validate_public_key(bytes)?;
    Ok(Sha256::digest(point).into())
}

/// `"ppd_" ‖ base64url(SHA-256(point))` (47 characters).
pub fn device_id(public_key: &[u8]) -> Result<String, KeyError> {
    let h = point_hash(public_key)?;
    Ok(format!("ppd_{}", URL_SAFE_NO_PAD.encode(h)))
}

/// The first 10 bytes of SHA-256(point), upper-case hex, five groups of four joined by `-`.
pub fn fingerprint(public_key: &[u8]) -> Result<String, KeyError> {
    let h = point_hash(public_key)?;
    let groups: Vec<String> = h[..10]
        .chunks(2)
        .map(|c| format!("{:02X}{:02X}", c[0], c[1]))
        .collect();
    Ok(groups.join("-"))
}

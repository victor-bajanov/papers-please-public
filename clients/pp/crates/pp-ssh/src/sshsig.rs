// SPDX-License-Identifier: BUSL-1.1
//! SSHSIG (OpenSSH `PROTOCOL.sshsig`): the signed-data blob a signer signs, and the armoured
//! signature `ssh-keygen -Y sign` writes.
//!
//! ```text
//! signed data  byte[6] "SSHSIG" ‖ string namespace ‖ string reserved ("")
//!              ‖ string hash_algorithm ("sha256" | "sha512") ‖ string H(message)
//! signature    byte[6] "SSHSIG" ‖ uint32 1 ‖ string public key ‖ string namespace
//!              ‖ string reserved ("") ‖ string hash_algorithm ‖ string signature blob
//! armour       "-----BEGIN SSH SIGNATURE-----\n" ‖ base64, 70 columns ‖ "\n-----END SSH SIGNATURE-----\n"
//! ```
//!
//! The namespace is 1 to 64 printable ASCII characters without space (PROTOCOL.md §6.4). Mirrors
//! `packages/contract/src/ssh/sshsig.ts`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256, Sha512};

use crate::wire::{Reader, is_name, put_string, put_u32};

pub const MAGIC: &[u8; 6] = b"SSHSIG";
/// Longest namespace (PROTOCOL.md §3).
pub const MAX_NAMESPACE: usize = 64;
const SIG_VERSION: u32 = 1;
const ARMOUR_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----\n";
const ARMOUR_END: &str = "\n-----END SSH SIGNATURE-----\n";
const ARMOUR_COLUMNS: usize = 70;

/// The message hash of an SSHSIG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha512,
}

impl HashAlg {
    pub fn name(self) -> &'static str {
        match self {
            HashAlg::Sha256 => "sha256",
            HashAlg::Sha512 => "sha512",
        }
    }

    /// The algorithm named `b` (`sha256` or `sha512`).
    pub fn from_name(b: &[u8]) -> Option<HashAlg> {
        match b {
            b"sha256" => Some(HashAlg::Sha256),
            b"sha512" => Some(HashAlg::Sha512),
            _ => None,
        }
    }

    /// The hash's length in bytes.
    pub fn hash_len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha512 => 64,
        }
    }

    /// `H(message)`.
    pub fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => Sha256::digest(message).to_vec(),
            HashAlg::Sha512 => Sha512::digest(message).to_vec(),
        }
    }
}

/// Why an SSHSIG could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshsigError {
    /// The namespace is empty, too long, or not printable ASCII without space.
    BadNamespace,
    /// A field is longer than an SSH string can be.
    TooLong,
}

/// The fields of a signed-data blob. `Debug` shows the hash's length only.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedData {
    pub namespace: String,
    pub hash_alg: HashAlg,
    pub hash: Vec<u8>,
}

impl std::fmt::Debug for SignedData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedData")
            .field("namespace", &self.namespace)
            .field("hash_alg", &self.hash_alg)
            .field("hash", &crate::Len(self.hash.len()))
            .finish()
    }
}

fn valid_namespace(ns: &str) -> bool {
    ns.len() <= MAX_NAMESPACE && is_name(ns.as_bytes())
}

/// The fields of an SSHSIG signed-data blob, or `None` for any fault (trailing bytes included).
pub fn parse_signed_data(data: &[u8]) -> Option<SignedData> {
    let mut r = Reader::new(data);
    if r.raw(MAGIC.len())? != MAGIC {
        return None;
    }
    let namespace = r.name(MAX_NAMESPACE)?.to_owned();
    if !r.string(0)?.is_empty() {
        return None;
    }
    let hash_alg = HashAlg::from_name(r.string(16)?)?;
    let hash = r.string(hash_alg.hash_len())?;
    if hash.len() != hash_alg.hash_len() || !r.done() {
        return None;
    }
    Some(SignedData {
        namespace,
        hash_alg,
        hash: hash.to_vec(),
    })
}

/// Whether `data` is an SSHSIG signed-data blob (an agent sign request for `ssh-keygen -Y sign`
/// rather than a login).
pub fn is_signed_data(data: &[u8]) -> bool {
    parse_signed_data(data).is_some()
}

/// The signed-data blob for `message` under `namespace`.
pub fn signed_data(
    namespace: &str,
    hash_alg: HashAlg,
    message: &[u8],
) -> Result<Vec<u8>, SshsigError> {
    if !valid_namespace(namespace) {
        return Err(SshsigError::BadNamespace);
    }
    let mut out = MAGIC.to_vec();
    for field in [
        namespace.as_bytes(),
        b"",
        hash_alg.name().as_bytes(),
        &hash_alg.digest(message),
    ] {
        put_string(&mut out, field).ok_or(SshsigError::TooLong)?;
    }
    Ok(out)
}

/// The armoured signature `ssh-keygen -Y sign` writes to `<file>.sig`, byte for byte.
pub fn armour(
    public_blob: &[u8],
    namespace: &str,
    hash_alg: HashAlg,
    signature_blob: &[u8],
) -> Result<String, SshsigError> {
    if !valid_namespace(namespace) {
        return Err(SshsigError::BadNamespace);
    }
    let mut blob = MAGIC.to_vec();
    put_u32(&mut blob, SIG_VERSION);
    for field in [
        public_blob,
        namespace.as_bytes(),
        b"",
        hash_alg.name().as_bytes(),
        signature_blob,
    ] {
        put_string(&mut blob, field).ok_or(SshsigError::TooLong)?;
    }
    let b64 = STANDARD.encode(&blob);
    let mut out = String::with_capacity(b64.len() + b64.len() / ARMOUR_COLUMNS + 64);
    out.push_str(ARMOUR_BEGIN);
    let mut rest = b64.as_str();
    while !rest.is_empty() {
        // base64 is ASCII: every index is a character boundary.
        let (line, tail) = rest.split_at(rest.len().min(ARMOUR_COLUMNS));
        out.push_str(line);
        if !tail.is_empty() {
            out.push('\n');
        }
        rest = tail;
    }
    out.push_str(ARMOUR_END);
    Ok(out)
}

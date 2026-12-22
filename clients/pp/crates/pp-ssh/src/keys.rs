// SPDX-License-Identifier: BUSL-1.1
//! The user key types pp knows (D2, D7) and OpenSSH fingerprints.
//!
//! ```text
//! ssh-ed25519          string type ‖ string key(32)                                   RFC 8709 §4
//! ssh-mldsa44-ed25519  string type ‖ string (ML-DSA-44 pk(1312) ‖ Ed25519 pk(32))     OpenSSH
//! ```
//!
//! A `.pub` line is `type ‖ SP ‖ base64(blob) [‖ SP ‖ comment]`, standard padded base64. Host keys
//! are never parsed here: pp sends them as received and the server checks them (D13). A
//! fingerprint is OpenSSH's default form, `SHA256:` and unpadded standard base64 of SHA-256(blob),
//! for any blob.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use sha2::{Digest, Sha256};

use crate::wire::Reader;

pub const ED25519_PUBLIC: usize = 32;
pub const MLDSA44_PUBLIC: usize = 1312;
/// Longest `.pub` line accepted (a hybrid key's line is about 1.8 KiB).
pub const MAX_LINE: usize = 8192;

/// A user key type pp can ask the vault to sign with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    Ed25519,
    MlDsa44Ed25519,
}

impl KeyType {
    /// OpenSSH's name, which is also the signature algorithm's (D6).
    pub fn name(self) -> &'static str {
        match self {
            KeyType::Ed25519 => "ssh-ed25519",
            KeyType::MlDsa44Ed25519 => "ssh-mldsa44-ed25519",
        }
    }

    pub fn from_name(name: &str) -> Option<KeyType> {
        match name {
            "ssh-ed25519" => Some(KeyType::Ed25519),
            "ssh-mldsa44-ed25519" => Some(KeyType::MlDsa44Ed25519),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            KeyType::Ed25519 => ED25519_PUBLIC,
            KeyType::MlDsa44Ed25519 => MLDSA44_PUBLIC + ED25519_PUBLIC,
        }
    }
}

/// Why a key blob or `.pub` line was refused (no detail: the text is the user's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// Not a key pp knows, or not well formed.
    Malformed,
}

/// A user public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub key_type: KeyType,
    /// The SSH wire blob.
    pub blob: Vec<u8>,
    /// The `.pub` line's comment, if any.
    pub comment: Option<String>,
}

impl PublicKey {
    /// A key blob of a type pp knows, exactly sized, with nothing after.
    pub fn parse_blob(blob: &[u8]) -> Result<PublicKey, KeyError> {
        let mut r = Reader::new(blob);
        let key_type = r
            .name(64)
            .and_then(KeyType::from_name)
            .ok_or(KeyError::Malformed)?;
        let key = r.string(key_type.key_len()).ok_or(KeyError::Malformed)?;
        if key.len() != key_type.key_len() || !r.done() {
            return Err(KeyError::Malformed);
        }
        Ok(PublicKey {
            key_type,
            blob: blob.to_vec(),
            comment: None,
        })
    }

    /// One `.pub` line (surrounding whitespace ignored): its type must be the blob's, the base64
    /// canonical, and the comment free of control characters.
    pub fn parse_line(line: &str) -> Result<PublicKey, KeyError> {
        if line.len() > MAX_LINE {
            return Err(KeyError::Malformed);
        }
        let line = line.trim_matches(|c: char| c == ' ' || c == '\t' || c == '\r' || c == '\n');
        let mut parts = line.splitn(3, [' ', '\t']);
        let (Some(type_name), Some(b64)) = (parts.next(), parts.next()) else {
            return Err(KeyError::Malformed);
        };
        let comment = parts
            .next()
            .map(|c| c.trim_matches([' ', '\t']))
            .filter(|c| !c.is_empty());
        if comment.is_some_and(|c| c.chars().any(char::is_control)) {
            return Err(KeyError::Malformed);
        }
        let blob = STANDARD.decode(b64).map_err(|_| KeyError::Malformed)?;
        if STANDARD.encode(&blob) != b64 {
            return Err(KeyError::Malformed);
        }
        let mut key = PublicKey::parse_blob(&blob)?;
        if key.key_type.name() != type_name {
            return Err(KeyError::Malformed);
        }
        key.comment = comment.map(str::to_owned);
        Ok(key)
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.blob)
    }
}

/// OpenSSH's default fingerprint of any key blob: `SHA256:` and 43 characters of unpadded base64.
pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

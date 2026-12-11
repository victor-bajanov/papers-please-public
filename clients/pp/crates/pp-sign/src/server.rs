// SPDX-License-Identifier: BUSL-1.1
//! The approval server's release-signing key (card G1, plan E5; PROTOCOL.md §11.5, §13.4).
//!
//! pp pins the server's P-256 public key at enrolment and verifies the server's ECDSA P-256 /
//! SHA-256 signature over every `release` response before opening any value. The signature is
//! raw `r ‖ s` (IEEE P1363, WebCrypto's format). Unlike request signatures (§9.3), both S forms
//! are accepted: WebCrypto does not normalise S, and a response signature is never used as an
//! identifier, so malleability gains an attacker nothing.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};

use crate::KeyError;
use crate::key::point_hash;

/// `"pps_" ‖ base64url(SHA-256(point))` (47 characters), the server key id of PROTOCOL.md §13.4.
pub fn server_key_id(public_key: &[u8]) -> Result<String, KeyError> {
    let h = point_hash(public_key)?;
    Ok(format!("pps_{}", URL_SAFE_NO_PAD.encode(h)))
}

/// Whether `signature` (64 bytes, `r ‖ s`, `0 < r < n`, `0 < s < n`, either S form) is a valid
/// ECDSA P-256 / SHA-256 signature of `message` by `public_key`. Never panics.
pub fn verify_server_signature(public_key: &[u8; 65], message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != 64 {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_sec1_bytes(public_key) else {
        return false;
    };
    // from_slice refuses r or s equal to 0 or ≥ n.
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    // (r, s) and (r, n − s) verify alike; normalise so the verifier's own S policy never matters.
    vk.verify(message, &sig.normalize_s()).is_ok()
}

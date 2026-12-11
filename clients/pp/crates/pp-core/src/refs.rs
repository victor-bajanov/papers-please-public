// SPDX-License-Identifier: BUSL-1.1
//! `approvalRef` (PROTOCOL.md §14.2, the contract's `approval-ref.ts`) and `sessionRef` (§12).

use crate::lp::{LengthOverflow, Writer};
use sha2::{Digest, Sha256};

/// Domain of `sessionRef` (PROTOCOL.md §2).
pub const SESSION_DOMAIN: &str = "papers-please-pp-session-v1";

/// `hex(SHA-256(UTF-8 approvalId))[0..12]`: what pp prints instead of the full id.
pub fn approval_ref(approval_id: &str) -> String {
    let digest = Sha256::digest(approval_id.as_bytes());
    crate::hex::encode(&digest[..6])
}

/// `LP(domain) ‖ LP(deviceId) ‖ LP(recipientKey)`.
pub fn session_ref_canonical_bytes(
    device_id: &str,
    recipient_key: &[u8],
) -> Result<Vec<u8>, LengthOverflow> {
    let mut w = Writer::new();
    w.lp(SESSION_DOMAIN).lp(device_id).lp(recipient_key);
    w.finish()
}

/// `hex(SHA-256(LP(domain) ‖ LP(deviceId) ‖ LP(recipientKey)))[0..16]`.
pub fn session_ref(device_id: &str, recipient_key: &[u8]) -> Result<String, LengthOverflow> {
    let digest = Sha256::digest(session_ref_canonical_bytes(device_id, recipient_key)?);
    Ok(crate::hex::encode(&digest[..8]))
}

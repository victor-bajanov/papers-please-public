// SPDX-License-Identifier: BUSL-1.1
//! `requestDigest` (PROTOCOL.md §6.2). Vectors: `request-digest.json`.

use crate::binding::{ContextOutcome, CoreBinding};
use crate::lp::{LengthOverflow, Writer};
use sha2::{Digest, Sha256};

/// Domain of `requestDigest` (PROTOCOL.md §2).
pub const REQUEST_DOMAIN: &str = "papers-please-pp-request-v1";

/// The canonical request bytes that `requestDigest` hashes.
pub fn canonical_request_bytes(b: &CoreBinding) -> Result<Vec<u8>, LengthOverflow> {
    let mut w = Writer::new();
    w.lp(REQUEST_DOMAIN)
        .lp(b.device_id())
        .lp(b.recipient_key())
        .lp(b.cwd())
        .lp(b.program());
    w.count(b.argv().len());
    for a in b.argv() {
        w.lp(a);
    }
    let env = b.env_sorted();
    w.count(env.len());
    for m in env {
        w.lp(&m.name)
            .lp(&m.reference)
            .opt(m.version.as_deref().map(str::as_bytes))
            .lp(&m.field);
    }
    w.count(b.pass_env().len());
    for n in b.pass_env() {
        w.lp(n);
    }
    w.count(b.context().len());
    for c in b.context() {
        w.lp(&c.name);
        match &c.outcome {
            ContextOutcome::Collected {
                digest_input,
                facts,
            } => {
                w.byte(0x01).lp(digest_input).count(facts.len());
                for (label, value) in facts {
                    w.lp(label).lp(value);
                }
            }
            ContextOutcome::Unavailable { reason } => {
                w.byte(0x00).lp(reason);
            }
        }
    }
    w.finish()
}

/// `SHA-256(canonical_request_bytes(b))`.
pub fn request_digest(b: &CoreBinding) -> Result<[u8; 32], LengthOverflow> {
    Ok(Sha256::digest(canonical_request_bytes(b)?).into())
}

/// `requestDigest` as on the wire: lower-case hex.
pub fn request_digest_hex(b: &CoreBinding) -> Result<String, LengthOverflow> {
    Ok(crate::hex::encode(&request_digest(b)?))
}

// SPDX-License-Identifier: BUSL-1.1
//! Opening a whole `release` response with the client checks of PROTOCOL.md §11.4.
//!
//! The response shape lives here, not in `pp-api`, so that `pp-api` can depend on `pp-hpke`
//! without a cycle (plan §13.2). `pp-api` parses the JSON and hands over [`ReleasedValue`]s and
//! the `serverSignature` text.
//!
//! Card G1 (plan E5): every response is signed by the approval server's key, pinned at
//! enrolment. [`RecipientKey::open_release`] builds the signed message
//! ([`release_signature_message`]) and asks a [`ReleaseVerifier`] (pp-sign's ECDSA verifier with
//! the pinned key, wired by pp-cli) after the shape checks and before any value is opened.

use std::collections::BTreeSet;
use std::fmt;

use pp_core::lp::{LengthOverflow, Writer};

use crate::binding::{MappingEntry, ReleaseBinding};
use crate::recipient::{CT_MAX, CT_MIN, ENC_LEN, RecipientKey};
use crate::secret::SecretValue;

/// A released value is at least this many bytes (design §5.10 `too_short`).
pub const VALUE_MIN: usize = 8;
/// A released value is at most this many bytes.
pub const VALUE_MAX: usize = 32_768;
/// The server signature is raw `r ‖ s` (IEEE P1363), 64 bytes.
pub const SIGNATURE_LEN: usize = 64;

const RELEASE_SIG_DOMAIN: &str = "papers-please-pp-release-sig-v1";

/// Checks the approval server's signature over a release (PROTOCOL.md §11.5). pp-cli passes one
/// that holds the server key pinned at enrolment and verifies ECDSA P-256 / SHA-256.
pub trait ReleaseVerifier {
    /// Whether `signature` (`r ‖ s`) is the pinned server key's signature of `message`.
    fn verify_release(&self, message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool;
}

/// The message the server signs (PROTOCOL.md §11.5):
/// `LP("papers-please-pp-release-sig-v1") ‖ LP(info) ‖ U32(n) ‖` then, for each value in name
/// order (UTF-8 bytes), `LP(name) ‖ LP(enc) ‖ LP(ct)`, with `enc` and `ct` the decoded bytes.
/// `values` may come in any order.
pub fn release_signature_message(
    info: &[u8],
    values: &[(&str, &[u8], &[u8])],
) -> Result<Vec<u8>, LengthOverflow> {
    let mut sorted: Vec<&(&str, &[u8], &[u8])> = values.iter().collect();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let n = u32::try_from(sorted.len()).map_err(|_| LengthOverflow)?;
    let mut w = Writer::new();
    w.lp(RELEASE_SIG_DOMAIN).lp(info).u32(n);
    for (name, enc, ct) in sorted {
        w.lp(*name).lp(*enc).lp(*ct);
    }
    w.finish()
}

/// One element of `values` in a `{ ok: true, values: [...] }` release response, as received:
/// `enc` and `ct` are still base64url text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasedValue {
    pub name: String,
    pub enc: String,
    pub ct: String,
}

/// Why a release response was refused (PROTOCOL.md §11.4). Messages are fixed strings: they
/// never carry a value, nor any text the server sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseError {
    /// Check 1: a name appears twice in the response.
    DuplicateName,
    /// Check 2: the response's names differ from the mapping's (or the mapping repeats a name).
    NameSetMismatch,
    /// Checks 3 and 5: bad encoding or size, an invalid `enc`, or a value that does not open.
    OpenFailed,
    /// Check 4: `serverSignature` is missing, malformed, or not the pinned server key's
    /// signature of this release (card G1, plan E5).
    BadServerSignature,
    /// Check 6: a plaintext shorter than 8 bytes.
    TooShort,
    /// Check 7: a plaintext longer than 32 768 bytes.
    TooLong,
    /// Check 8: a plaintext containing NUL.
    ContainsNul,
}

impl ReleaseError {
    /// The protocol code (`releaseCodesInCheckOrder` in `hpke-release.json`).
    pub fn code(&self) -> &'static str {
        match self {
            Self::DuplicateName => "duplicate_name",
            Self::NameSetMismatch => "name_set_mismatch",
            Self::OpenFailed => "open_failed",
            Self::BadServerSignature => "bad_server_signature",
            Self::TooShort => "too_short",
            Self::TooLong => "too_long",
            Self::ContainsNul => "contains_nul",
        }
    }
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DuplicateName => "the release response names a variable twice",
            Self::NameSetMismatch => "the release response does not match the requested variables",
            Self::OpenFailed => "a released value did not open",
            Self::BadServerSignature => {
                "the release response is not signed by the enrolled server key"
            }
            Self::TooShort => "a released value is shorter than 8 bytes",
            Self::TooLong => "a released value is longer than 32768 bytes",
            Self::ContainsNul => "a released value contains a NUL byte",
        })
    }
}

impl std::error::Error for ReleaseError {}

/// Canonical base64url (RFC 4648 §5, no padding, no stray trailing bits), with the decoded
/// length limited to `min..=max` before decoding.
pub(crate) fn decode_b64url(text: &str, min: usize, max: usize) -> Option<Vec<u8>> {
    // Unpadded base64 of n bytes has 4n/3 rounded up characters, and length 1 mod 4 is never valid.
    let decoded_len = text.len() / 4 * 3 + (text.len() % 4).saturating_sub(1);
    if text.len() % 4 == 1 || !(min..=max).contains(&decoded_len) {
        return None;
    }
    // Decode-then-encode must give the same string (PROTOCOL.md §1).
    let bytes = pp_core::wire::decode_b64url(text)?;
    (bytes.len() == decoded_len).then_some(bytes)
}

/// Checks 6 to 8 on one opened value.
pub(crate) fn check_plaintext(value: &SecretValue) -> Result<(), ReleaseError> {
    let bytes = value.expose();
    if bytes.len() < VALUE_MIN {
        Err(ReleaseError::TooShort)
    } else if bytes.len() > VALUE_MAX {
        Err(ReleaseError::TooLong)
    } else if bytes.contains(&0) {
        Err(ReleaseError::ContainsNul)
    } else {
        Ok(())
    }
}

impl RecipientKey {
    /// Opens every value of a `release` response for `mapping`, applying PROTOCOL.md §11.4 in
    /// order: (1) no duplicate name, (2) the name set equals the mapping's, (3) every `enc` and
    /// `ct` is canonical base64url of the right size, (4) `server_signature` is canonical
    /// base64url of 64 bytes and `verifier` accepts it over [`release_signature_message`] — all
    /// before any open — then (5) per value in name order, it opens with `info` and its own
    /// `aad`, and (6–8) its plaintext is 8 to 32 768 bytes with no NUL.
    ///
    /// Returns `(name, value)` pairs sorted by name (byte order). On any failure every value
    /// already opened is zeroized before the error is returned.
    pub fn open_release(
        &self,
        binding: &ReleaseBinding<'_>,
        mapping: &[MappingEntry<'_>],
        values: &[ReleasedValue],
        server_signature: Option<&str>,
        verifier: &dyn ReleaseVerifier,
    ) -> Result<Vec<(String, SecretValue)>, ReleaseError> {
        // 1. No name appears twice.
        let mut response_names = BTreeSet::new();
        for v in values {
            if !response_names.insert(v.name.as_str()) {
                return Err(ReleaseError::DuplicateName);
            }
        }

        // 2. The set of names equals the mapping's. A mapping that repeats a name has no
        //    well-defined set and is refused the same way (pp-core never builds one).
        let mut entries: Vec<&MappingEntry<'_>> = mapping.iter().collect();
        entries.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        let mapping_names: BTreeSet<&str> = entries.iter().map(|e| e.name).collect();
        if mapping_names.len() != mapping.len() || mapping_names != response_names {
            return Err(ReleaseError::NameSetMismatch);
        }

        // 3. Before any open: every enc and ct decodes canonically to an allowed size.
        let mut decoded = Vec::with_capacity(values.len());
        for v in values {
            let enc = decode_b64url(&v.enc, ENC_LEN, ENC_LEN).ok_or(ReleaseError::OpenFailed)?;
            let ct = decode_b64url(&v.ct, CT_MIN, CT_MAX).ok_or(ReleaseError::OpenFailed)?;
            decoded.push((v.name.as_str(), enc, ct));
        }

        let info = binding.info().map_err(|_| ReleaseError::OpenFailed)?;

        // 4. Before any open: the pinned server key signed exactly these values for this `info`.
        let signature: [u8; SIGNATURE_LEN] = server_signature
            .and_then(|t| decode_b64url(t, SIGNATURE_LEN, SIGNATURE_LEN))
            .and_then(|b| b.try_into().ok())
            .ok_or(ReleaseError::BadServerSignature)?;
        let signed: Vec<(&str, &[u8], &[u8])> = decoded
            .iter()
            .map(|(name, enc, ct)| (*name, enc.as_slice(), ct.as_slice()))
            .collect();
        let message = release_signature_message(&info, &signed)
            .map_err(|_| ReleaseError::BadServerSignature)?;
        if !verifier.verify_release(&message, &signature) {
            return Err(ReleaseError::BadServerSignature);
        }

        // 5–8. Per value, in name order. On failure `opened` is dropped, which zeroizes every
        //      value already opened (`SecretValue`'s `Drop`), before the error is returned.
        let mut opened: Vec<(String, SecretValue)> = Vec::with_capacity(entries.len());
        for entry in entries {
            match self.open_entry(&info, entry, &decoded) {
                Ok(value) => opened.push((entry.name.to_owned(), value)),
                Err(err) => {
                    drop(opened);
                    return Err(err);
                }
            }
        }
        Ok(opened)
    }

    /// Checks 5 to 8 for one mapping entry.
    fn open_entry(
        &self,
        info: &[u8],
        entry: &MappingEntry<'_>,
        decoded: &[(&str, Vec<u8>, Vec<u8>)],
    ) -> Result<SecretValue, ReleaseError> {
        let (_, enc, ct) = decoded
            .iter()
            .find(|(name, _, _)| *name == entry.name)
            .ok_or(ReleaseError::NameSetMismatch)?;
        let aad = entry.aad().map_err(|_| ReleaseError::OpenFailed)?;
        self.open_checked(info, &aad, enc, ct)
    }
}

// SPDX-License-Identifier: BUSL-1.1
//! HPKE unwrap of released values and [`SecretValue`] (card C7, PROTOCOL.md §11).
//!
//! Suite (plan Q13): RFC 9180 `mode_base`, `DHKEM(P-256, HKDF-SHA256)` / `HKDF-SHA256` /
//! `AES-128-GCM`, one single-shot seal per value. pp generates a [`RecipientKey`] once per run,
//! in memory, sends its public key as `recipientKey`, and opens the `release` response with
//! [`RecipientKey::open_release`], which applies the checks of PROTOCOL.md §11.4 in order.
//!
//! Base mode gives confidentiality, not sender authentication; the sender is authenticated by the
//! approval server's ECDSA signature over the whole response, checked before any open with a
//! [`ReleaseVerifier`] holding the key pinned at enrolment (card G1, plan E5).
//!
//! Feature `seal` adds `seal_value`, for the fakes (`pp-api/fake`) and tests only.

#![forbid(unsafe_code)]

mod binding;
mod recipient;
mod release;
#[cfg(feature = "seal")]
mod seal;
mod secret;
#[cfg(test)]
mod test_hooks;
#[cfg(test)]
mod vector_tests;

pub use binding::{MappingEntry, ReleaseBinding, release_info, value_aad};
pub use pp_core::lp::LengthOverflow;
pub use recipient::{CT_MAX, CT_MIN, ENC_LEN, KeyGenError, OpenError, RecipientKey};
pub use release::{
    ReleaseError, ReleaseVerifier, ReleasedValue, SIGNATURE_LEN, VALUE_MAX, VALUE_MIN,
    release_signature_message,
};
#[cfg(feature = "seal")]
pub use seal::{SealError, SealedValue, seal_value};
pub use secret::SecretValue;

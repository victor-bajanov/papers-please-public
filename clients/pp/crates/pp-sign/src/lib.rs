// SPDX-License-Identifier: BUSL-1.1
//! Device key and RFC 9421 request signatures (card C6; plan Q4, Q12, Q18, §13; PROTOCOL.md §5 and §9).
//!
//! - [`DeviceKey`]: the device's P-256 key. [`SoftwareKey`] is the phase 4a implementation (a PKCS#8 file,
//!   mode 0600); [`EnclaveKey`] is the Secure Enclave key held by pp-agent, reached through an
//!   [`AgentTransport`] ([`UnsupportedAgent`] where there is no agent), and checks every reply.
//! - [`device_id`] and [`fingerprint`] (PROTOCOL.md §5).
//! - [`sign_request`] and [`verify_request`]: the one RFC 9421 profile of PROTOCOL.md §9. Both build the
//!   signature base with [`signature_base`].
//! - [`server_key_id`] and [`verify_server_signature`]: the approval server's pinned release-signing key
//!   (card G1, PROTOCOL.md §11.5).
//! - [`Clock`] and [`Rng`]: injected time and randomness, with OS implementations.

#![forbid(unsafe_code)]

mod enclave;
mod inject;
mod key;
mod request;
mod server;
mod software;

pub use enclave::{AgentTransport, EnclaveKey, UnsupportedAgent};
pub use inject::{Clock, OsRng, Rng, RngError, SystemClock};
pub use key::{Assurance, DeviceKey, KeyError, device_id, fingerprint, validate_public_key};
pub use request::{
    NONCE_STORE_LIMIT, NonceStore, ReceivedRequest, SignedHeaders, TARGETS, VerifiedKeyId,
    VerifyError, WINDOW_SECONDS, content_digest, sign_request, signature_base, signature_params,
    verify_request,
};
pub use server::{server_key_id, verify_server_signature};
pub use software::SoftwareKey;

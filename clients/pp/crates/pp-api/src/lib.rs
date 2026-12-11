// SPDX-License-Identifier: BUSL-1.1
//! The provisional `DeviceApi` client and its fakes (card C8; plan Q12, Q14, Q15; PROTOCOL.md §9
//! and §13).
//!
//! - [`DeviceApi`]: the seven calls, with typed requests and responses ([`wire`]).
//! - [`HttpDeviceApi`]: signs every call but `hello` with `pp-sign`'s RFC 9421 signer over the
//!   exact body bytes, sends it with `ureq` (no redirects, no proxy, 1 MiB response cap) and
//!   validates the response strictly. Hostile server text never reaches an error message.
//! - Feature `fake` (tests only, never in the shipped binary): [`fake::FakeDeviceApi`], a
//!   scriptable in-process server that verifies every signature with `pp-sign`'s verifier,
//!   recomputes `requestDigest` with `pp-core` and seals values with `pp-hpke/seal`; and
//!   [`fake::FakeServer`], the same fake over HTTP on `127.0.0.1`.
//!
//! Released values exist here only as HPKE ciphertext ([`pp_hpke::ReleasedValue`]); they are
//! opened into `SecretValue`s by `pp_hpke::RecipientKey::open_release`.

#![forbid(unsafe_code)]

mod client;
mod error;
#[cfg(feature = "fake")]
pub mod fake;
pub mod wire;

pub use client::{CANCEL_CAP, CONNECT_TIMEOUT, HttpDeviceApi, READ_MARGIN, ServerUrl};
pub use error::{ApiError, LocalError, Unexpected};
pub use wire::{
    ApprovalId, ApprovalState, ApprovalStatus, CreateApprovalRequest, CreateOutcome, CreateRefusal,
    EnrolOutcome, EnrolRefusal, EnrolRequest, EnrolStatus, Hello, Platform, ReleaseOutcome,
    ReleaseRefusal, ReleaseRequest, ServerKey, UserCode,
};

/// The provisional `DeviceApi` (PROTOCOL.md §13). Every method is one `POST`.
pub trait DeviceApi {
    /// `hello`, unsigned: fails unless the server speaks `pp-v1` within pp's contract range.
    fn hello(&self) -> Result<Hello, ApiError>;
    /// `enrol`, signed by the key being enrolled.
    fn enrol(&self, req: &EnrolRequest) -> Result<EnrolOutcome, ApiError>;
    /// `enrol/status`, signed by the pending key.
    fn enrol_status(&self) -> Result<EnrolStatus, ApiError>;
    /// `approvals`.
    fn create_approval(&self, req: &CreateApprovalRequest) -> Result<CreateOutcome, ApiError>;
    /// `approvals/get`, long-polling up to `wait_ms` (at most 25 000).
    fn get_approval(&self, id: &ApprovalId, wait_ms: u32) -> Result<ApprovalStatus, ApiError>;
    /// `approvals/cancel`, best effort (3 s cap over HTTP).
    fn cancel_approval(&self, id: &ApprovalId) -> Result<ApprovalState, ApiError>;
    /// `release`: ciphertexts for every mapped variable, or a refusal.
    fn release(&self, req: &ReleaseRequest) -> Result<ReleaseOutcome, ApiError>;
}

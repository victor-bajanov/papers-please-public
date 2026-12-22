// SPDX-License-Identifier: BUSL-1.1
//! SSH for `pp` (plan SB30).
#![forbid(unsafe_code)]

pub mod agent;
pub mod binds;
pub mod keys;
pub mod request;
pub mod sshsig;
pub mod wire;

/// A byte string's length, for hand-written `Debug` impls: data, messages, signatures and user
/// names never reach a log through `{:?}` (invariant 5).
pub(crate) struct Len(pub(crate) usize);

impl std::fmt::Debug for Len {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} bytes", self.0)
    }
}

// SPDX-License-Identifier: BUSL-1.1
//! Injected time and randomness (plan §6), so that signer, poller and fake tests are deterministic.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// A source of the current time in integer Unix seconds.
pub trait Clock {
    /// Seconds since the Unix epoch, floored.
    fn now_unix(&self) -> u64;
}

/// The system clock. A clock set before 1970 reads as 0 (every signature is then stale; never a panic).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// A cryptographically secure random source. A failure is an error, never a panic.
pub trait Rng {
    /// Fills `buf` entirely with random bytes, or fails.
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError>;
}

/// The operating system's random source (`getrandom`).
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

impl Rng for OsRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        getrandom::fill(buf).map_err(|_| RngError)
    }
}

/// The random source failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngError;

impl fmt::Display for RngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the random number generator failed")
    }
}

impl std::error::Error for RngError {}

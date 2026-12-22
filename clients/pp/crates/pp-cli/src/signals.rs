// SPDX-License-Identifier: BUSL-1.1
//! Signal flags (plan Q15, Q16), with `signal-hook`'s safe registration.
//!
//! pp installs flag-setting handlers for SIGINT, SIGTERM, SIGHUP and SIGQUIT just before it asks
//! for approval. A handler (not `SIG_IGN`) is used so that the child, after `exec`, gets the
//! default dispositions back. While waiting, any of them interrupts the wait (cancel, then exit
//! 128 + N). While the child runs, SIGTERM and SIGHUP are forwarded to it, and SIGINT and SIGQUIT
//! are left to the terminal, which sends them to the whole foreground group.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub const SIGINT: i32 = signal_hook::consts::SIGINT;
pub const SIGTERM: i32 = signal_hook::consts::SIGTERM;
pub const SIGHUP: i32 = signal_hook::consts::SIGHUP;
pub const SIGQUIT: i32 = signal_hook::consts::SIGQUIT;

const WATCHED: [i32; 4] = [SIGINT, SIGTERM, SIGHUP, SIGQUIT];

/// One pending flag per watched signal.
#[derive(Clone, Debug, Default)]
pub struct Signals {
    flags: [Arc<AtomicBool>; 4],
}

impl Signals {
    /// Flags with no handler installed (tests set them directly).
    #[cfg(test)]
    pub fn unregistered() -> Signals {
        Signals::default()
    }

    /// Installs the handlers. A registration failure leaves that signal's default action, which
    /// is fail-closed (pp dies, and no child runs while waiting).
    pub fn register() -> Signals {
        let s = Signals::default();
        for (sig, flag) in WATCHED.iter().zip(&s.flags) {
            let _ = signal_hook::flag::register(*sig, Arc::clone(flag));
        }
        s
    }

    fn index(sig: i32) -> Option<usize> {
        WATCHED.iter().position(|s| *s == sig)
    }

    /// Marks `sig` pending (tests, and `pp ssh-agent` when a requester hangs up while waiting).
    pub fn raise_flag(&self, sig: i32) {
        if let Some(i) = Self::index(sig) {
            self.flags[i].store(true, Ordering::SeqCst);
        }
    }

    /// Takes `sig` if pending.
    pub fn take(&self, sig: i32) -> bool {
        Self::index(sig).is_some_and(|i| self.flags[i].swap(false, Ordering::SeqCst))
    }

    /// Takes the first pending signal of any kind (SIGINT first).
    pub fn take_any(&self) -> Option<i32> {
        WATCHED.into_iter().find(|s| self.take(*s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_are_taken_once() {
        let s = Signals::unregistered();
        assert_eq!(s.take_any(), None);
        s.raise_flag(SIGTERM);
        assert!(!s.take(SIGINT));
        assert_eq!(s.take_any(), Some(SIGTERM));
        assert_eq!(s.take_any(), None);
    }
}

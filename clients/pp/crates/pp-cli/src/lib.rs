// SPDX-License-Identifier: BUSL-1.1
//! The `pp` library: `pp run`, `pp enrol` and child handling (card C9), and `pp ssh-agent` and
//! `pp ssh-sign` (the pp ssh-agent build, P8).
//!
//! [`main_entry`] is the whole program; `main.rs` only calls it. Modules:
//! `args` (Q21), `config` (Q19), `out` (the only printer, H2), `sys` (the only `unsafe`, H6),
//! `signals`, `wait` (Q15), `run` (the `pp run` flow), `child` (Q16 spawn, masking, signals),
//! `enrol` (Q20), `exit` (Q22), `agent` (the pp-agent XPC transport for the Secure Enclave key,
//! plan 2026-11-27 §2.8), `ssh_keys` (`ssh-keys.json`), `ssh_agent` (the agent and the signing
//! flow) and `ssh_sign` (git's `gpg.ssh.program`). With the test-only `test-agent` feature, `probe` is the
//! `pp-agent-probe` binary (D27).
//!
//! No `forbid(unsafe_code)` here: `sys.rs` is the one module allowed to opt out of the workspace
//! `deny(unsafe_code)` (plan H6).

mod agent;
mod args;
mod child;
mod config;
mod enrol;
mod exit;
mod out;
#[cfg(feature = "test-agent")]
pub mod probe;
mod run;
mod signals;
mod ssh_agent;
mod ssh_keys;
mod ssh_sign;
mod sys;
mod wait;

use std::ffi::OsString;
use std::process::ExitCode;

use crate::exit::{Failure, INTERNAL};
use crate::run::Outcome;

fn dispatch(args: &[OsString]) -> Result<Outcome, Failure> {
    let cmd = args::parse(args.get(1..).unwrap_or(&[]))?;
    match cmd {
        args::Cmd::Version => {
            out::stdout_text(&format!("pp {}\n", env!("CARGO_PKG_VERSION")));
            Ok(Outcome::Exit(0))
        }
        args::Cmd::Run(r) => run::run(r),
        args::Cmd::Enrol(e) => enrol::enrol(e),
        args::Cmd::SshAgent(a) => ssh_agent::ssh_agent(a),
        args::Cmd::SshAgentPending(a) => ssh_agent::ssh_agent_pending(a),
        args::Cmd::SshAgentPendingHelp => ssh_agent::ssh_agent_pending_help(),
        args::Cmd::SshSign(a) => ssh_sign::ssh_sign(a),
    }
}

/// A silent panic hook: no panic message ever reaches the terminal (H2). Panics that a crate
/// catches on purpose (pp-context's providers) stay silent; one that reaches `main_entry`'s
/// `catch_unwind` prints `pp: internal error` there (C10 #5).
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|_| {}));
}

/// The `pp` program. `args` is the full argument vector, program name first
/// (`std::env::args_os().collect()`).
///
/// Before anything else it sets `RLIMIT_CORE` to 0 and makes the process non-dumpable (plan Q16)
/// and replaces the panic hook with one that prints a fixed line, so no panic message reaches the
/// terminal (H2). Every failure prints exactly one line, `pp: <reason>`, and exits with its
/// Q22 code. A child killed by a signal makes pp die of the same signal (else 128 + N).
pub fn main_entry(args: Vec<OsString>) -> ExitCode {
    sys::harden();
    install_panic_hook();
    match std::panic::catch_unwind(|| dispatch(&args)) {
        Ok(Ok(Outcome::Exit(c))) => ExitCode::from(c),
        Ok(Ok(Outcome::Signal(s))) => {
            sys::reraise(s);
            ExitCode::from(u8::try_from(128 + s).unwrap_or(INTERNAL))
        }
        Ok(Err(f)) => {
            out::line(&f.reason);
            ExitCode::from(f.code)
        }
        Err(_) => {
            out::line("internal error");
            ExitCode::from(INTERNAL)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c10_5_a_panic_caught_elsewhere_prints_nothing() {
        install_panic_hook();
        // The hook runs on the panicking thread, so that thread counts its own lines (F-1).
        let printed = std::thread::spawn(|| {
            let before = out::lines_printed();
            let r = std::panic::catch_unwind(|| panic!("caught by its caller, like pp-context"));
            assert!(r.is_err());
            out::lines_printed() - before
        })
        .join()
        .expect("the panic was caught on its own thread");
        assert_eq!(printed, 0);
    }

    /// F-1: the count a test reads is its own thread's, so a line another test prints in the
    /// meantime (the enrol tests print "pp: Server key …") cannot fail it. Reproduces the race
    /// deterministically: a line printed by another thread inside the window.
    #[test]
    fn f_1_a_line_printed_by_another_thread_does_not_count_here() {
        let before = out::lines_printed();
        std::thread::spawn(|| out::line("from another test"))
            .join()
            .expect("the other thread");
        assert_eq!(out::lines_printed(), before);
    }
}

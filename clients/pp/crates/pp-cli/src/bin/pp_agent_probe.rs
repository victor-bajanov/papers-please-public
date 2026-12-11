// SPDX-License-Identifier: BUSL-1.1
//! `pp-agent-probe`: test-only, built only with the `test-agent` feature (plan 2026-11-27 D27).
//! The whole program is `pp_cli::probe::entry`.

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    pp_cli::probe::entry(std::env::args_os().collect())
}

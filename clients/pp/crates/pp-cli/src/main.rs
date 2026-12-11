// SPDX-License-Identifier: BUSL-1.1
//! The `pp` binary: a thin call into [`pp_cli::main_entry`] (plan §13.2, C2 L2/I5).

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    pp_cli::main_entry(std::env::args_os().collect())
}

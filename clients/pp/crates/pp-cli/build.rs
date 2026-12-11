// SPDX-License-Identifier: BUSL-1.1
//! Compiles the pp-agent XPC shim (`shim/pp_agent_xpc.m`) on macOS only and links Foundation (plan
//! 2026-11-27 D3, D20, K6). Elsewhere there is no agent, and `agent.rs` uses `UnsupportedAgent`.
//! Cargo lines are written with `writeln!` (the workspace denies the print lints).

use std::io::Write as _;

fn main() -> std::io::Result<()> {
    let mut out = std::io::stdout();
    for path in ["build.rs", "shim/pp_agent_xpc.m", "shim/pp_agent_xpc.h"] {
        writeln!(out, "cargo:rerun-if-changed={path}")?;
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        // `-mmacosx-version-min=11.0` is pp's own deployment target (rustc's aarch64-apple-darwin
        // default, `minos 11.0` in `otool -l`), not the SDK's: the shim's `@available` check stays
        // a run-time check (review R-B1; pinned by workspace_policy.rs and agent_interface.rs).
        cc::Build::new()
            .file("shim/pp_agent_xpc.m")
            .flag("-fobjc-arc")
            .flag("-Wall")
            .flag("-Wextra")
            .flag("-Werror")
            .flag("-mmacosx-version-min=11.0")
            .compile("pp_agent_xpc");
        writeln!(out, "cargo:rustc-link-lib=framework=Foundation")?;
    }
    Ok(())
}

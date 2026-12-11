// SPDX-License-Identifier: BUSL-1.1
//! XPC interface v1 is pinned on both sides (plan 2026-11-27 §2.3, D19): the shim header, the shim
//! implementation, the agent's `XPCProtocol.swift` and `agent.rs` agree on the protocol name, the
//! three selectors, the reply types, the op numbers and the status codes. The files are read as
//! text; nothing is built or run.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn header() -> String {
    read(&crate_dir().join("shim/pp_agent_xpc.h"))
}

fn shim() -> String {
    read(&crate_dir().join("shim/pp_agent_xpc.m"))
}

fn swift() -> String {
    read(&crate_dir().join("../../../pp-agent/Sources/PPAgentCore/XPCProtocol.swift"))
}

fn agent_rs() -> String {
    read(&crate_dir().join("src/agent.rs"))
}

/// `#define PP_AGENT_<NAME> <number>` lines.
fn defines(text: &str) -> BTreeMap<String, i64> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            match (w.next(), w.next(), w.next(), w.next()) {
                (Some("#define"), Some(name), Some(value), None)
                    if name.starts_with("PP_AGENT_") =>
                {
                    value.parse().ok().map(|v| (name.to_owned(), v))
                }
                _ => None,
            }
        })
        .collect()
}

/// `pub const <NAME>: <int type> = <number>;` lines.
fn rust_consts(text: &str) -> BTreeMap<String, i64> {
    text.lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("pub const ")?;
            let (name, rest) = rest.split_once(':')?;
            let (ty, value) = rest.split_once('=')?;
            if !["u32", "i32", "usize"].contains(&ty.trim()) {
                return None;
            }
            let value = value.trim().strip_suffix(';')?.replace('_', "");
            Some((name.trim().to_owned(), value.parse().ok()?))
        })
        .collect()
}

/// Swift's `case ok = 0, noKey = 1, …` of `AgentCode`.
fn swift_codes(text: &str) -> BTreeMap<String, i64> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("case ok = "))
        .expect("AgentCode's case line");
    line["case ".len()..]
        .split(',')
        .map(|c| {
            let (name, value) = c.split_once('=').expect("name = value");
            (
                name.trim().to_owned(),
                value.trim().parse().expect("a number"),
            )
        })
        .collect()
}

/// The text with every parenthesised group removed (nested ones included).
fn without_parens(text: &str) -> String {
    let mut depth = 0usize;
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// The `@protocol PPAgentXPC … @end` block of the shim: its method lines.
fn objc_methods(text: &str) -> Vec<String> {
    let start = text
        .find("@protocol PPAgentXPC\n")
        .expect("@protocol PPAgentXPC in the shim");
    let block = &text[start..];
    let end = block.find("@end").expect("@end");
    block[..end]
        .lines()
        .filter(|l| l.trim_start().starts_with("- (void)"))
        .map(str::to_owned)
        .collect()
}

/// The Objective-C selector of a method declaration.
fn objc_selector(method: &str) -> String {
    without_parens(method)
        .split_whitespace()
        .filter_map(|w| w.split_once(':').map(|(name, _)| format!("{name}:")))
        .filter(|p| p != "-:")
        .collect()
}

/// Swift's `@objc(PPAgentXPC) public protocol PPAgentXPC { … }` block.
fn swift_protocol(text: &str) -> String {
    let start = text
        .find("@objc(PPAgentXPC) public protocol PPAgentXPC {")
        .expect("the Swift protocol");
    let block = &text[start..];
    block[..=block.find('}').expect("}")].to_owned()
}

/// Swift's `@objc(<selector>)` names other than the protocol's.
fn swift_selectors(text: &str) -> Vec<String> {
    text.match_indices("@objc(")
        .filter_map(|(i, _)| {
            let rest = &text[i + "@objc(".len()..];
            let name = &rest[..rest.find(')')?];
            (name != "PPAgentXPC").then(|| name.to_owned())
        })
        .collect()
}

const SELECTORS: [&str; 3] = [
    "publicKeyWithReply:",
    "createKeyWithReply:",
    "signBase:withReply:",
];

#[test]
fn the_shim_header_the_shim_implementation_the_swift_xpc_protocol_and_agent_rs_agree_on_the_protocol_name_the_three_selectors_the_op_numbers_and_the_status_codes()
 {
    let (h, m, s, a) = (header(), shim(), swift(), agent_rs());

    // The protocol name.
    assert!(m.contains("\n@protocol PPAgentXPC\n"), "shim protocol name");
    assert!(
        s.contains("@objc(PPAgentXPC) public protocol PPAgentXPC {"),
        "Swift protocol name"
    );
    assert!(m.contains("interfaceWithProtocol:@protocol(PPAgentXPC)"));

    // The three selectors, on both sides, in the same order.
    let objc: Vec<String> = objc_methods(&m).iter().map(|l| objc_selector(l)).collect();
    assert_eq!(objc, SELECTORS, "shim selectors");
    let proto = swift_protocol(&s);
    assert_eq!(swift_selectors(&proto), SELECTORS, "Swift selectors");
    // The shim calls each one.
    for call in [
        "[proxy publicKeyWithReply:reply]",
        "[proxy createKeyWithReply:reply]",
        "[proxy signBase:input withReply:reply]",
    ] {
        assert!(m.contains(call), "the shim sends {call}");
    }

    // The reply is (NSData *, NSInteger) / (Data?, Int) for each.
    for line in objc_methods(&m) {
        assert!(
            line.ends_with("Reply:(void (^)(NSData *_Nullable data, NSInteger code))reply;"),
            "{line}"
        );
    }
    assert_eq!(
        proto
            .matches("reply: @escaping (Data?, Int) -> Void")
            .count(),
        3
    );
    assert!(proto.contains("func sign(base: Data, reply:"));
    assert!(m.contains("- (void)signBase:(NSData *)base withReply:"));

    // The op numbers and the input cap.
    let d = defines(&h);
    let r = rust_consts(&a);
    for (c, rust) in [
        ("PP_AGENT_OP_PUBLIC_KEY", "OP_PUBLIC_KEY"),
        ("PP_AGENT_OP_CREATE_KEY", "OP_CREATE_KEY"),
        ("PP_AGENT_OP_SIGN", "OP_SIGN"),
        ("PP_AGENT_MAX_INPUT", "MAX_INPUT"),
    ] {
        assert_eq!(d.get(c), r.get(rust), "{c} / {rust}");
        assert!(d.contains_key(c), "{c}");
    }
    assert_eq!(
        [
            d["PP_AGENT_OP_PUBLIC_KEY"],
            d["PP_AGENT_OP_CREATE_KEY"],
            d["PP_AGENT_OP_SIGN"],
            d["PP_AGENT_MAX_INPUT"]
        ],
        [1, 2, 3, 4096]
    );

    // The agent's codes: Swift, the header and agent.rs.
    let sw = swift_codes(&s);
    for (swift_name, c, rust) in [
        ("ok", "PP_AGENT_OK", "STATUS_OK"),
        ("noKey", "PP_AGENT_NO_KEY", "STATUS_NO_KEY"),
        ("keyExists", "PP_AGENT_KEY_EXISTS", "STATUS_KEY_EXISTS"),
        ("refused", "PP_AGENT_REFUSED", "STATUS_REFUSED"),
        ("failed", "PP_AGENT_FAILED", "STATUS_FAILED"),
    ] {
        assert_eq!(sw.get(swift_name), d.get(c), "{swift_name} / {c}");
        assert_eq!(d.get(c), r.get(rust), "{c} / {rust}");
        assert!(d.contains_key(c), "{c}");
    }
    assert_eq!(sw.len(), 5, "AgentCode has exactly five cases: {sw:?}");
    // The shim's own statuses: the header and agent.rs.
    for (c, rust, n) in [
        ("PP_AGENT_UNAVAILABLE", "STATUS_UNAVAILABLE", 100),
        ("PP_AGENT_TIMEOUT", "STATUS_TIMEOUT", 101),
        ("PP_AGENT_BAD_REPLY", "STATUS_BAD_REPLY", 102),
        ("PP_AGENT_UNSUPPORTED", "STATUS_UNSUPPORTED", 103),
        ("PP_AGENT_BAD_ARGUMENT", "STATUS_BAD_ARGUMENT", 104),
    ] {
        assert_eq!(d.get(c), Some(&n), "{c}");
        assert_eq!(r.get(rust), Some(&n), "{rust}");
    }
    // Nothing else is defined on either side.
    assert_eq!(d.len(), 4 + 5 + 5, "header defines: {d:?}");

    // The C signature of §2.3, declared once and implemented with the same parameters.
    let signature = "int32_t pp_agent_call(uint32_t op, const char *service, const char *requirement,\n                      const uint8_t *input, size_t input_len, uint8_t *out, size_t out_cap,\n                      size_t *out_len, uint32_t timeout_ms)";
    assert!(h.contains(&format!("{signature};")), "header signature");
    assert!(m.contains(&format!("{signature} {{")), "shim signature");
}

#[test]
fn the_selector_parsers_read_what_they_claim() {
    assert_eq!(
        objc_selector(
            "- (void)signBase:(NSData *)base withReply:(void (^)(NSData *_Nullable data, NSInteger code))reply;"
        ),
        "signBase:withReply:"
    );
    assert_eq!(
        objc_selector(
            "- (void)publicKeyWithReply:(void (^)(NSData *_Nullable data, NSInteger code))reply;"
        ),
        "publicKeyWithReply:"
    );
    assert_eq!(
        swift_selectors("@objc(PPAgentXPC) p {\n @objc(a:b:) f\n @objc(c:) g }"),
        ["a:b:", "c:"]
    );
    assert_eq!(
        rust_consts(
            "pub const A: u32 = 10_000;\npub const B: &str = \"x\";\npub const C: i32 = -1;"
        ),
        BTreeMap::from([("A".to_owned(), 10_000), ("C".to_owned(), -1)])
    );
    assert_eq!(
        defines("#define PP_AGENT_A 7\n#define OTHER 1\n#define PP_AGENT_H_GUARD\n"),
        BTreeMap::from([("PP_AGENT_A".to_owned(), 7)])
    );
}

/// The text of `pp_agent_call_13`, up to the next function.
fn call_13(m: &str) -> &str {
    let start = m
        .find("static int32_t pp_agent_call_13(")
        .expect("pp_agent_call_13");
    let rest = &m[start..];
    let end = rest
        .find("\nint32_t pp_agent_call(")
        .expect("pp_agent_call after it");
    &rest[..end]
}

fn squeeze(text: &str) -> String {
    text.split_whitespace().collect()
}

/// The `{ … }` body of every block literal (`^(…) {` or `^{`) in `text`.
fn block_bodies(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, _) in text.match_indices('^') {
        let after = &text[i + 1..];
        if !(after.starts_with('(') || after.starts_with('{') || after.starts_with(" {")) {
            continue;
        }
        let Some(open) = after.find('{') else {
            continue;
        };
        // A parameter list without a body (a block type) has a `;` or `)` first.
        if after[..open].contains(';') {
            continue;
        }
        let mut depth = 0usize;
        for (j, c) in after[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        out.push(after[open..open + j + 1].to_owned());
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn has_ident(hay: &str, token: &str) -> bool {
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    hay.match_indices(token).any(|(i, _)| {
        let before = hay[..i].chars().next_back();
        let after = hay[i + token.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

/// The shim's control-flow problems (R2 review S2, N1); empty when the pinned shape holds.
fn shim_flow_problems(m: &str) -> Vec<String> {
    let mut p = Vec::new();
    let f = call_13(m);
    let order = [
        "[connection setCodeSigningRequirement:requirement]",
        "connection.remoteObjectInterface =",
        "[connection resume]",
        "remoteObjectProxyWithErrorHandler:",
    ];
    let at: Vec<Option<usize>> = order.iter().map(|s| f.find(s)).collect();
    if at.iter().any(Option::is_none) || at.windows(2).any(|w| w[0] >= w[1]) {
        p.push(format!(
            "requirement, interface, resume, proxy out of order: {at:?}"
        ));
    }
    if m.matches("resume]").count() != 1 {
        p.push("not exactly one resume".to_owned());
    }
    if m.matches("setCodeSigningRequirement:requirement]").count() != 1 {
        p.push("not exactly one setCodeSigningRequirement".to_owned());
    }
    // Fail closed below macOS 14 (the agent's deployment target): the @available block is
    // followed directly by 103.
    let sq = squeeze(m);
    match sq.find("if(@available(macOS14.0,*)){") {
        Some(i) => {
            let rest = &sq[i..];
            let close = rest.find('}').map(|c| c + 1).unwrap_or(rest.len());
            if !rest[close..].starts_with("returnPP_AGENT_UNSUPPORTED;") {
                p.push(
                    "the @available block is not followed by return PP_AGENT_UNSUPPORTED"
                        .to_owned(),
                );
            }
        }
        None => p.push("no @available(macOS 14.0, *) check".to_owned()),
    }
    // One copy into the caller's buffer, after teardown; teardown on every path.
    let fsq = squeeze(f);
    if m.matches("memcpy(").count() != 1 {
        p.push("not exactly one memcpy".to_owned());
    }
    match (
        fsq.find("@finally{[connectioninvalidate];}"),
        fsq.find("memcpy("),
    ) {
        (Some(inv), Some(cp)) if inv < cp => {}
        _ => p.push("invalidate is not in an @finally before the memcpy".to_owned()),
    }
    if m.matches("[connection invalidate]").count() != 1 {
        p.push("not exactly one invalidate".to_owned());
    }
    // Nothing unwinds into Rust.
    if !sq.contains("@catch(...){") || sq.contains("@catch(id") {
        p.push("the boundary does not catch (...)".to_owned());
    }
    // No block (which can run after the wait) touches the caller's buffer or length.
    for body in block_bodies(m) {
        if has_ident(&body, "out") || has_ident(&body, "out_len") || body.contains("memcpy") {
            p.push(format!("a block captures the caller's buffer: {body}"));
        }
    }
    // The reply goes through the pure classification.
    // The reply block classifies what it got before anything else (review R-N1): the call is in
    // the reply block's body, and the wrapper hands the bytes to the pure classification.
    let reply = block_bodies(m)
        .into_iter()
        .find(|b| b.contains("finishWithStatus:status"));
    match reply {
        Some(b) if b.contains("int32_t status = pp_agent_classify_reply(data, code, out_cap);") => {
        }
        _ => p.push("the reply block does not classify with pp_agent_classify_reply".to_owned()),
    }
    if !sq
        .contains("returnpp_agent_classify(1,(size_t)[(NSData*)datalength],(int64_t)code,out_cap);")
    {
        p.push("pp_agent_classify_reply does not call pp_agent_classify".to_owned());
    }
    p
}

#[test]
fn the_shim_pins_the_requirement_before_resume_fails_closed_and_copies_only_after_teardown() {
    let m = shim();
    assert_eq!(shim_flow_problems(&m), Vec::<String>::new());
    assert!(header().contains(
        "int32_t pp_agent_classify(int has_data, size_t data_len, int64_t code, size_t out_cap);"
    ));
}

#[test]
fn the_shim_flow_scan_flags_each_planted_change() {
    let m = shim();
    let mutations: Vec<(&str, String)> = vec![
        (
            "resume before the requirement",
            m.replace("    [connection resume];\n", "")
                .replace(
                    "    [connection setCodeSigningRequirement:requirement];",
                    "    [connection resume];\n    [connection setCodeSigningRequirement:requirement];",
                ),
        ),
        ("a second resume", m.replace("[connection resume];", "[connection resume];\n        [connection resume];")),
        (
            "no fail-closed return",
            m.replace("            return PP_AGENT_UNSUPPORTED;\n", ""),
        ),
        ("no @finally", m.replace("@finally", "@catch (id e)")),
        ("a block copying", m.replace("dispatch_semaphore_signal(done);\n            }\n        };", "dispatch_semaphore_signal(done);\n            }\n            *out_len = 0;\n        };")),
        ("catch (id)", m.replace("@catch (...)", "@catch (id exception)")),
        (
            "reply not classified",
            m.replace(
                "int32_t status = pp_agent_classify_reply(data, code, out_cap);",
                "int32_t status = code == 0 ? PP_AGENT_OK : (int32_t)code;",
            ),
        ),
        ("a second memcpy", m.replace("*out_len = data.length;", "*out_len = data.length;\n    memcpy(out, data.bytes, 0);")),
    ];
    for (what, planted) in mutations {
        assert!(planted != m, "{what}: the plant did not apply");
        assert!(
            !shim_flow_problems(&planted).is_empty(),
            "not flagged: {what}"
        );
    }
}

/// Every deployment target (`minos`) `otool -l` reports for `path`: `LC_BUILD_VERSION`'s `minos`
/// and `LC_VERSION_MIN_MACOSX`'s `version`, one per object (an archive has one per member).
#[cfg(target_os = "macos")]
fn deployment_targets(path: &std::path::Path) -> Vec<String> {
    let out = std::process::Command::new("/usr/bin/otool")
        .arg("-l")
        .arg(path)
        .output()
        .expect("otool runs");
    assert!(out.status.success(), "otool -l {}", path.display());
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut found = Vec::new();
    let mut in_cmd: Option<&str> = None;
    for line in text.lines().map(str::trim) {
        if let Some(cmd) = line.strip_prefix("cmd ") {
            in_cmd = Some(if cmd == "LC_BUILD_VERSION" {
                "minos "
            } else if cmd == "LC_VERSION_MIN_MACOSX" {
                "version "
            } else {
                ""
            });
            continue;
        }
        if let Some(key) = in_cmd.filter(|k| !k.is_empty())
            && let Some(v) = line.strip_prefix(key)
        {
            found.push(v.trim().to_owned());
            in_cmd = None;
        }
    }
    found
}

/// Review R-B1: the shim object is compiled for the same deployment target as `pp` itself, so the
/// shim's `@available(macOS 14.0, *)` check is a run-time check and its 103 branch is reachable.
/// Read-only inspection with `otool` (nothing is signed).
#[cfg(target_os = "macos")]
#[test]
fn the_shim_object_and_pp_are_built_for_the_same_macos_deployment_target() {
    let pp = deployment_targets(Path::new(env!("CARGO_BIN_EXE_pp")));
    assert_eq!(pp.len(), 1, "pp: {pp:?}");
    let archive = Path::new(env!("OUT_DIR")).join("libpp_agent_xpc.a");
    let shim = deployment_targets(&archive);
    assert!(!shim.is_empty(), "no load command in {}", archive.display());
    assert!(shim.iter().all(|v| *v == pp[0]), "shim {shim:?}, pp {pp:?}");
    // Below the agent's macOS 14, so the @available check is not folded away.
    let major: u32 = pp[0]
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .expect("x.y");
    assert!(major < 14, "pp's deployment target {}", pp[0]);
}

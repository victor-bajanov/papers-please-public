// SPDX-License-Identifier: BUSL-1.1
//! Reproduces `testdata/env-file.json` (PROTOCOL.md §4) and checks that errors never echo file text.

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]

mod common;

use common::{cases, unhex, vectors};
use pp_core::envfile::{self, EnvFileError, ErrorCode};
use serde_json::{Value, json};

fn error_json(e: &EnvFileError) -> Value {
    let mut v = json!({ "code": e.code.as_str(), "line": e.line });
    if let Some(name) = &e.name {
        v["name"] = json!(name);
    }
    if let Some(first) = e.first_line {
        v["firstLine"] = json!(first);
    }
    v
}

#[test]
fn every_env_file_vector_parses_to_the_same_mappings_or_the_same_line_and_code() {
    let v = vectors("env-file.json");
    let codes: Vec<&str> = cases(&v, "errorCodes")
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert_eq!(
        codes,
        ErrorCode::ALL
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>(),
        "error code list and order"
    );
    let mut seen = 0;
    for case in cases(&v, "cases") {
        let name = case["name"].as_str().unwrap();
        let input = unhex(case["inputHex"].as_str().unwrap());
        let got = match envfile::parse(&input) {
            Ok(entries) => json!({
                "ok": true,
                "mappings": entries.iter().map(|e| json!({
                    "line": e.line,
                    "name": e.mapping.name,
                    "ref": e.mapping.reference,
                    "field": e.mapping.field,
                })).collect::<Vec<_>>(),
            }),
            Err(e) => json!({ "ok": false, "error": error_json(&e) }),
        };
        assert_eq!(got, case["expect"], "case {name}");
        seen += 1;
    }
    assert_eq!(seen, 78, "every case was checked");
}

/// No error message echoes 8 consecutive bytes of the file, except the name for the three codes
/// that carry one (PROTOCOL.md §4.3).
/// The fixed text of every message (no file text), to tell a coincidence from an echo.
fn fixed_texts() -> String {
    ErrorCode::ALL
        .iter()
        .map(|&code| {
            EnvFileError {
                code,
                line: Some(1),
                name: None,
                first_line: None,
            }
            .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn an_env_file_error_message_never_contains_the_value_text() {
    let fixed = fixed_texts();
    let v = vectors("env-file.json");
    for case in cases(&v, "cases") {
        let input = unhex(case["inputHex"].as_str().unwrap());
        let Err(e) = envfile::parse(&input) else {
            continue;
        };
        let mut msg = e.to_string();
        let dbg = format!("{e:?}");
        if let Some(n) = &e.name {
            msg = msg.replace(n.as_str(), "");
        }
        for text in [msg.as_bytes(), dbg.as_bytes()] {
            for w in input.windows(8) {
                if e.name
                    .as_ref()
                    .is_some_and(|n| n.as_bytes().windows(8).any(|x| x == w))
                {
                    continue;
                }
                if fixed.as_bytes().windows(8).any(|x| x == w) {
                    continue; // fixed text such as "vault://"
                }
                assert!(
                    !text.windows(8).any(|x| x == w),
                    "case {}: error text {:?} echoes the input",
                    case["name"],
                    String::from_utf8_lossy(text)
                );
            }
        }
    }
    // A pasted token as a value: nothing of it appears.
    let token = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
    let e = envfile::parse(format!("TOKEN={token}\n").as_bytes()).unwrap_err();
    assert_eq!(e.code, ErrorCode::NotAVaultReference);
    assert!(!e.to_string().contains("ghp_"));
    assert!(
        !e.to_string().contains("TOKEN"),
        "the name is not echoed either"
    );
    assert!(!format!("{e:?}").contains("ghp_"));
}

#[test]
fn an_env_file_error_carries_name_only_for_reserved_name_duplicate_name_and_too_many_variables() {
    let v = vectors("env-file.json");
    for case in cases(&v, "cases") {
        let input = unhex(case["inputHex"].as_str().unwrap());
        if let Err(e) = envfile::parse(&input) {
            let named = matches!(
                e.code,
                ErrorCode::DuplicateName | ErrorCode::TooManyVariables | ErrorCode::ReservedName
            );
            assert_eq!(e.name.is_some(), named, "case {}", case["name"]);
            assert_eq!(
                e.first_line.is_some(),
                e.code == ErrorCode::DuplicateName,
                "case {}",
                case["name"]
            );
        }
    }
    let e = envfile::parse(b"A=vault://r/f\nA=vault://r/g\n").unwrap_err();
    assert_eq!(
        e.to_string(),
        ".pp.env line 2: variable A is already mapped on line 1"
    );
}

/// C1 review M-3: a token can look like a name. These lines fail before they parse as a mapping,
/// so their error carries no name, and the message has no text from the line.
#[test]
fn the_m3_lines_carry_no_name() {
    for line in [
        "c2VjcmV0dG9rZW4xMjM0NTY3OA==",
        "ghp_AbCdEfGhIjKlMnOpQrSt=x",
        "ghp_AbCdEfGhIjKlMnOpQrSt",
        "sk_live_51HxYzAbCdEf=",
    ] {
        let e = envfile::parse(format!("{line}\n").as_bytes()).unwrap_err();
        assert_eq!(e.name, None, "{line}");
        assert_eq!(e.line, Some(1));
        let msg = e.to_string();
        assert!(!msg.contains(&line[..8]), "{msg}");
        assert!(msg.starts_with(".pp.env line 1: "), "{msg}");
    }
}

#[test]
fn a_26th_variable_is_refused() {
    let mut text = String::new();
    for i in 1..=25 {
        text.push_str(&format!("V{i}=vault://ref{i}/f\n"));
    }
    assert_eq!(envfile::parse(text.as_bytes()).unwrap().len(), 25);
    text.push_str("V26=vault://ref26/f\n");
    let e = envfile::parse(text.as_bytes()).unwrap_err();
    assert_eq!(e.code, ErrorCode::TooManyVariables);
    assert_eq!(e.line, Some(26));
    assert_eq!(e.name.as_deref(), Some("V26"));
}

/// C11 F1: a mapping may not use a name on the refused list of PROTOCOL.md §14.1 (exact names
/// and prefixes) or `PATH`; the released value would otherwise reach the child under that name.
/// The error is raised after the line parsed as a mapping, so it carries the name (as
/// `duplicate_name` does) and never the reference.
#[test]
fn a_code_loading_name_or_path_is_refused_as_a_mapping() {
    for name in [
        "NODE_OPTIONS",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "PATH",
        "PYTHONPATH",
        "GIT_SSH_COMMAND",
        "PP_SERVER",
        "BASH_ENV",
        "HTTPS_PROXY",
        "LUA_INIT_5_4",
        "npm_config_registry",
    ] {
        let text = format!("OK=vault://r/f\n{name}=vault://secret-ref/secret-field\n");
        let e = envfile::parse(text.as_bytes()).unwrap_err();
        assert_eq!(e.code, ErrorCode::ReservedName, "{name}");
        assert_eq!(e.code.as_str(), "reserved_name");
        assert_eq!(e.line, Some(2), "{name}");
        assert_eq!(e.name.as_deref(), Some(name));
        assert_eq!(e.first_line, None);
        let msg = e.to_string();
        assert_eq!(
            msg,
            format!(
                ".pp.env line 2: variable {name} can change what the command loads or where it \
                 connects, and cannot be mapped"
            )
        );
        assert!(!msg.contains("secret-"), "{msg}");
        assert!(!format!("{e:?}").contains("secret-"));
    }
    // Allow-listed names stay mappable (released values override them by design), and so do
    // names that only look like a prefix.
    for name in [
        "HOME",
        "TERM",
        "LC_ALL",
        "TMPDIR",
        "LDFLAGS",
        "GITHUB_TOKEN",
        "path",
        "PATHS",
    ] {
        let text = format!("{name}=vault://r/f\n");
        assert!(envfile::parse(text.as_bytes()).is_ok(), "{name}");
    }
    // The grammar and the reference are checked first: a reserved name with a bad value is the
    // value's error, with no name.
    let e = envfile::parse(b"LD_PRELOAD=/tmp/x.so\n").unwrap_err();
    assert_eq!(e.code, ErrorCode::NotAVaultReference);
    assert_eq!(e.name, None);
}

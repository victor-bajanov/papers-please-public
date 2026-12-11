// SPDX-License-Identifier: BUSL-1.1
//! Reproduces `testdata/request-digest.json` (PROTOCOL.md §6) through the wire form, and the
//! binding rules that the vectors do not enumerate.

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]

mod common;

use common::{cases, hex, vectors};
use pp_core::binding::{BindingInput, CoreBinding, Mapping};
use pp_core::digest::{canonical_request_bytes, request_digest, request_digest_hex};
use pp_core::wire::WireBinding;
use serde_json::Value;

fn core(binding: &Value) -> Result<CoreBinding, String> {
    let wire: WireBinding = serde_json::from_value(binding.clone()).map_err(|e| e.to_string())?;
    wire.into_core().map_err(|e| e.to_string())
}

#[test]
fn every_request_digest_vector_gives_the_same_canonical_bytes_and_digest() {
    let v = vectors("request-digest.json");
    assert_eq!(v["domain"], pp_core::digest::REQUEST_DOMAIN);
    let (mut built, mut refused) = (0, 0);
    for case in cases(&v, "cases") {
        let name = case["name"].as_str().unwrap();
        let got = core(&case["binding"]);
        if case["refused"] == true {
            let reason = got.expect_err(name);
            assert_eq!(
                reason,
                case["reasonForHumans"].as_str().unwrap(),
                "case {name}"
            );
            refused += 1;
            continue;
        }
        let b = got.unwrap_or_else(|e| panic!("case {name}: {e}"));
        let bytes = canonical_request_bytes(&b).unwrap();
        assert_eq!(
            hex(&bytes),
            case["canonicalHex"].as_str().unwrap(),
            "case {name}"
        );
        assert_eq!(
            request_digest_hex(&b).unwrap(),
            case["requestDigest"].as_str().unwrap(),
            "case {name}"
        );
        // The core binding converts back to the same wire value.
        let back = serde_json::to_value(WireBinding::from_core(&b)).unwrap();
        assert_eq!(back, case["binding"], "case {name}: wire round trip");
        built += 1;
    }
    assert_eq!((built, refused), (12, 35));
}

fn base() -> BindingInput {
    let v = vectors("request-digest.json");
    let c = &cases(&v, "cases")[0];
    let wire: WireBinding = serde_json::from_value(c["binding"].clone()).unwrap();
    wire.into_core().unwrap().to_input()
}

fn m(name: &str, r: &str, f: &str) -> Mapping {
    Mapping {
        name: name.into(),
        reference: r.into(),
        field: f.into(),
        version: None,
    }
}

#[test]
fn mapping_order_in_the_file_does_not_change_the_digest() {
    let mut a = base();
    a.env = vec![m("B", "r", "f"), m("A", "r", "g"), m("C_1", "s", "h")];
    let mut b = base();
    b.env = vec![m("C_1", "s", "h"), m("B", "r", "f"), m("A", "r", "g")];
    let (a, b) = (CoreBinding::new(a).unwrap(), CoreBinding::new(b).unwrap());
    assert_eq!(request_digest(&a).unwrap(), request_digest(&b).unwrap());
    assert_eq!(
        a.env()[0].name,
        "B",
        "the binding keeps file order; only the digest sorts"
    );
}

#[test]
fn pass_env_unsorted_or_duplicated_is_refused_and_pass_env_changes_the_digest() {
    let mut x = base();
    x.pass_env = vec!["B".into(), "A".into()];
    assert_eq!(
        CoreBinding::new(x).unwrap_err().to_string(),
        "passEnv: not sorted or duplicate"
    );
    let mut x = base();
    x.pass_env = vec!["A".into(), "A".into()];
    assert_eq!(
        CoreBinding::new(x).unwrap_err().to_string(),
        "passEnv: not sorted or duplicate"
    );
    let none = CoreBinding::new(base()).unwrap();
    let mut x = base();
    x.pass_env = vec!["AWS_REGION".into()];
    let one = CoreBinding::new(x).unwrap();
    assert_ne!(
        request_digest(&none).unwrap(),
        request_digest(&one).unwrap()
    );
}

#[test]
fn version_grammar() {
    for (ok, version) in [
        (true, "3"),
        (true, "v1.2_rc-3"),
        (true, &*"v".repeat(64)),
        (false, ""),
        (false, &*"v".repeat(65)),
        (false, "a/b"),
        (false, "a b"),
        (false, "é"),
    ] {
        let mut x = base();
        x.env[0].version = Some(version.into());
        let got = CoreBinding::new(x);
        assert_eq!(got.is_ok(), ok, "{version:?}");
        if !ok {
            assert_eq!(got.unwrap_err().to_string(), "env: bad version");
        }
    }
    // A version changes the digest (the OPT slot).
    let plain = CoreBinding::new(base()).unwrap();
    let mut x = base();
    x.env[0].version = Some("3".into());
    let versioned = CoreBinding::new(x).unwrap();
    assert_ne!(
        request_digest(&plain).unwrap(),
        request_digest(&versioned).unwrap()
    );
}

#[test]
fn non_utf8_os_strings_are_refused_locally() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"a\xffb");
    let e = pp_core::binding::utf8(bad, "argv[1]").unwrap_err();
    assert_eq!(e.to_string(), "argv[1]: not valid UTF-8");
    assert_eq!(
        pp_core::binding::utf8(OsStr::new("ok"), "cwd").unwrap(),
        "ok"
    );
}

#[test]
fn a_recipient_key_must_be_a_valid_point() {
    let mut x = base();
    x.recipient_key[64] ^= 1;
    assert_eq!(
        CoreBinding::new(x).unwrap_err().to_string(),
        "recipientKey: not an uncompressed P-256 point"
    );
}

/// The wire binding serialises to the exact JSON text of `wire/approvals.json` (member order,
/// env in file order), and its digest is the request's `requestDigest`.
#[test]
fn the_wire_binding_serialises_to_the_approvals_example_text() {
    let v = vectors("wire/approvals.json");
    let body_text = v["request"]["bodyText"].as_str().unwrap();
    let wire: WireBinding =
        serde_json::from_value(v["request"]["body"]["binding"].clone()).unwrap();
    let b = wire.into_core().unwrap();
    let text = serde_json::to_string(&WireBinding::from_core(&b)).unwrap();
    let digest = request_digest_hex(&b).unwrap();
    assert_eq!(
        body_text,
        format!("{{\"binding\":{text},\"requestDigest\":\"{digest}\"}}")
    );
}

#[test]
fn duplicate_or_unknown_json_members_are_refused() {
    let v = vectors("wire/approvals.json");
    let body = v["request"]["bodyText"].as_str().unwrap();
    let text = &body["{\"binding\":".len()..body.rfind(",\"requestDigest\"").unwrap()];
    assert!(serde_json::from_str::<WireBinding>(text).is_ok());
    let dup = text.replacen("{\"deviceId\"", "{\"cwd\":\"/x\",\"deviceId\"", 1);
    assert!(serde_json::from_str::<WireBinding>(&dup).is_err());
    let extra = text.replacen("{\"deviceId\"", "{\"extra\":1,\"deviceId\"", 1);
    assert!(serde_json::from_str::<WireBinding>(&extra).is_err());
    assert_ne!(dup, text);
    assert_ne!(extra, text);
    let lone = text.replacen("\"wrangler\"", "\"\\ud800\"", 1);
    assert!(serde_json::from_str::<WireBinding>(&lone).is_err());
}

/// PROTOCOL.md §6.1 refuses a mapping name §4.3 would refuse (`reserved_name`), as the
/// contract's `validateBinding` does: the binding, not only `.pp.env`, holds the line (M1-pp F1).
#[test]
fn a_reserved_mapping_name_is_refused_after_the_duplicate_check() {
    for name in [
        "PATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "NODE_OPTIONS",
        "BASH_ENV",
        "GIT_SSH_COMMAND",
        "PP_CONFIG_DIR",
        "HTTPS_PROXY",
    ] {
        assert!(pp_core::envfile::is_reserved_mapping_name(name), "{name}");
        let mut x = base();
        x.env = vec![m(name, "r", "f")];
        assert_eq!(
            CoreBinding::new(x).unwrap_err().to_string(),
            "env: reserved name",
            "{name}"
        );
    }
    // An allow-listed name may be mapped: a released value overrides it by design.
    let mut x = base();
    x.env = vec![m("HOME", "r", "f")];
    assert!(CoreBinding::new(x).is_ok());
    // Per entry the order is grammar, duplicate (of an earlier entry), reserved, ref, as in
    // packages/contract/src/pp/binding.ts: a reserved name given twice is refused at its first
    // entry, and a reserved name is refused before its ref is looked at.
    for (env, want) in [
        (
            vec![m("LD_PRELOAD", "r", "f"), m("LD_PRELOAD", "r", "g")],
            "env: reserved name",
        ),
        (vec![m("LD_PRELOAD", "..", "f")], "env: reserved name"),
        (vec![m("LD PRELOAD", "r", "f")], "env: bad name"),
        (
            vec![m("K", "r", "f"), m("K", "r", "g")],
            "env: duplicate name",
        ),
    ] {
        let mut x = base();
        x.env = env;
        assert_eq!(CoreBinding::new(x).unwrap_err().to_string(), want);
    }
}

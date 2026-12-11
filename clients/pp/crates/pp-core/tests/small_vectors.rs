// SPDX-License-Identifier: BUSL-1.1
//! `approval-ref.json`, `session-ref.json`, `device-id.json` (point validity and the deviceId
//! pattern) and `child-env.json`.

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]

mod common;

use common::{cases, hex, unhex, vectors};
use pp_core::childenv::{OsFamily, PassEnvVerdict, child_path, pass_env_verdict};
use pp_core::refs::{approval_ref, session_ref, session_ref_canonical_bytes};

#[test]
fn every_approval_ref_vector_matches() {
    let v = vectors("approval-ref.json");
    let mut n = 0;
    for case in cases(&v, "cases") {
        let id = case["approvalId"].as_str().unwrap();
        assert_eq!(
            approval_ref(id),
            case["approvalRef"].as_str().unwrap(),
            "{id}"
        );
        n += 1;
    }
    assert_eq!(n, 4);
}

#[test]
fn every_session_ref_vector_matches() {
    let v = vectors("session-ref.json");
    assert_eq!(v["domain"], pp_core::refs::SESSION_DOMAIN);
    let mut n = 0;
    for case in cases(&v, "cases") {
        let device_id = case["deviceId"].as_str().unwrap();
        let key = pp_core::wire::decode_b64url(case["recipientKey"].as_str().unwrap()).unwrap();
        let bytes = session_ref_canonical_bytes(device_id, &key).unwrap();
        assert_eq!(hex(&bytes), case["canonicalHex"].as_str().unwrap());
        assert_eq!(
            session_ref(device_id, &key).unwrap(),
            case["sessionRef"].as_str().unwrap()
        );
        n += 1;
    }
    assert_eq!(n, 3);
}

/// pp-core validates points and the deviceId pattern for the binding (PROTOCOL.md §5, §6.1). The
/// deviceId and fingerprint derivation itself is pp-sign's (card C6).
#[test]
fn every_device_id_vector_point_is_accepted_or_refused_and_valid_ids_match_the_pattern() {
    let v = vectors("device-id.json");
    let (mut ok, mut bad) = (0, 0);
    for case in cases(&v, "cases") {
        let point = unhex(case["publicKey"].as_str().unwrap());
        let valid = pp_core::point::is_valid_p256_point(&point);
        if case["refused"] == true {
            assert!(!valid, "{}", case["name"]);
            bad += 1;
        } else {
            assert!(valid, "{}", case["name"]);
            assert!(pp_core::device::is_device_id(
                case["deviceId"].as_str().unwrap()
            ));
            ok += 1;
        }
    }
    assert_eq!((ok, bad), (4, 6));
}

#[test]
fn the_device_id_pattern_refuses_malformed_ids() {
    let good = "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w";
    assert!(pp_core::device::is_device_id(good));
    for bad in [
        "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0B", // non-canonical last character
        "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0",
        "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0ww",
        "PPD_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w",
        "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4+zeO0BEtaT1r0w",
        "",
    ] {
        assert!(!pp_core::device::is_device_id(bad), "{bad}");
    }
}

#[test]
fn every_child_env_vector_gives_the_same_pass_env_verdict_and_child_path() {
    let v = vectors("child-env.json");
    let mapped: Vec<&str> = cases(&v, "mappedNames")
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect();
    let mut n = 0;
    for case in cases(&v, "passEnv") {
        let name = case["name"].as_str().unwrap();
        let got = pass_env_verdict(name, &mapped);
        let (expect, exit) = match got {
            PassEnvVerdict::Ok => ("ok", None),
            PassEnvVerdict::Usage => ("usage", Some(64)),
            PassEnvVerdict::Refused => ("refused", Some(65)),
        };
        assert_eq!(expect, case["expect"].as_str().unwrap(), "{name}");
        assert_eq!(exit, case["exit"].as_u64().map(|e| e as u8), "{name}");
        assert_eq!(got.exit_code(), exit, "{name}");
        n += 1;
    }
    for case in cases(&v, "childPath") {
        let os = match case["os"].as_str().unwrap() {
            "macos" => OsFamily::MacOs,
            "linux" => OsFamily::Linux,
            "other" => OsFamily::OtherUnix,
            o => panic!("os {o}"),
        };
        assert_eq!(
            child_path(case["program"].as_str().unwrap(), os),
            case["expect"].as_str().unwrap()
        );
        n += 1;
    }
    assert_eq!(n, 43);
}

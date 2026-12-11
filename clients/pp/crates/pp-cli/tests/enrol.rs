// SPDX-License-Identifier: BUSL-1.1
//! `pp enrol` end to end against `FakeServer` (plan Q20, §13).

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use common::*;
use pp_api::fake::{EnrolCreate, EnrolDecision, EnrolScript, FakeDeviceApi, FakeServer};
use pp_api::wire::Endpoint;
use pp_sign::{DeviceKey, SoftwareKey};

struct Enrol {
    root: tempfile::TempDir,
    config: std::path::PathBuf,
    fake: FakeDeviceApi,
    server: FakeServer,
}

impl Enrol {
    fn new(script: EnrolScript) -> Enrol {
        let root = tempfile::tempdir().unwrap();
        let config = fs::canonicalize(root.path()).unwrap().join("config");
        let fake = FakeDeviceApi::new();
        fake.set_enrol_script(script);
        let (_, server) = FakeServer::start(fake.clone()).unwrap();
        Enrol {
            root,
            config,
            fake,
            server,
        }
    }

    fn run(&self, extra: &[&str]) -> std::process::Output {
        let server = format!("--server={}", self.server.url());
        let mut args = vec!["enrol", server.as_str(), "--name=test box"];
        args.extend_from_slice(extra);
        std::process::Command::new(env!("CARGO_BIN_EXE_pp"))
            .env_clear()
            .env("PP_CONFIG_DIR", &self.config)
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.root.path())
            .current_dir(self.root.path())
            .args(&args)
            .output()
            .unwrap()
    }
}

fn quick(decision: EnrolDecision) -> EnrolScript {
    EnrolScript {
        create: EnrolCreate::Pending,
        decision,
        after_polls: 1,
        poll_after_seconds: 1,
    }
}

#[test]
fn pp_enrol_prints_code_and_fingerprint_and_writes_config_json_0600_after_enrolled() {
    let e = Enrol::new(quick(EnrolDecision::Enrol));
    let o = e.run(&["--key=software"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let err = stderr(&o);
    let key_path = e.config.join("device-key.p256");
    let uid = std::os::unix::fs::MetadataExt::uid(&fs::metadata(&key_path).unwrap());
    let key = SoftwareKey::load(&key_path, uid).unwrap();
    let fp = pp_sign::fingerprint(&key.public_key()).unwrap();
    let code_line = err
        .lines()
        .find(|l| l.starts_with("pp: Enter code "))
        .unwrap_or_else(|| panic!("{err}"));
    let expected_suffix = format!(" on {}/devices", e.server.url());
    assert!(code_line.ends_with(&expected_suffix), "{code_line}");
    let user_code = &code_line["pp: Enter code ".len()..code_line.len() - expected_suffix.len()];
    assert_eq!(user_code.len(), 8);
    assert!(
        err.contains(&format!("pp: Fingerprint {fp} (software key)")),
        "{err}"
    );
    assert!(e.fake.is_enrolled(&key.device_id()));
    // config.json, 0600, with what `pp run` needs.
    let cfg_path = e.config.join("config.json");
    let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let cfg: serde_json::Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    assert_eq!(cfg["server"], e.server.url());
    assert_eq!(cfg["deviceId"], key.device_id());
    assert_eq!(cfg["name"], "test box");
    assert_eq!(cfg["assurance"], "software");
    assert_eq!(cfg["key"], "software");
    // Card G1: the server's release-signing key is pinned, and its fingerprint shown once so the
    // owner can compare it with the approval page.
    let server_key = e.fake.server_key();
    assert_eq!(cfg["serverKey"], server_key.base64url());
    assert_eq!(cfg["serverKeyId"], server_key.id());
    assert!(
        err.contains(&format!(
            "pp: Server key {} (compare with the approval page)",
            server_key.fingerprint()
        )),
        "{err}"
    );
    let dir_mode = fs::metadata(&e.config).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert!(stdout(&o).is_empty());
}

#[test]
fn pp_enrol_exits_68_when_the_code_expires_and_can_be_retried_with_the_same_key() {
    let e = Enrol::new(quick(EnrolDecision::Expire));
    let o = e.run(&["--key=software"]);
    assert_eq!(code(&o), 68, "{}", stderr(&o));
    assert!(!e.config.join("config.json").exists());
    // A second run reuses the pending key and asks for a new code.
    e.fake.set_enrol_script(quick(EnrolDecision::Enrol));
    let o = e.run(&["--key=software"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(e.fake.call_count(Endpoint::Enrol), 2);
}

#[test]
fn pp_enrol_refuses_when_already_enrolled() {
    let e = Enrol::new(quick(EnrolDecision::Enrol));
    assert_eq!(code(&e.run(&["--key=software"])), 0);
    let o = e.run(&["--key=software"]);
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert_eq!(e.fake.call_count(Endpoint::Enrol), 1);
}

/// Plan 2026-11-27 R2: the test `pp` is ad hoc signed, so even an installed agent refuses it, and
/// its `test-agent` service is not registered: on macOS the agent is unreachable; elsewhere there
/// is no agent. On macOS only `test-agent` builds run it: without the feature the built `pp` would
/// dial the real agent's service (review S1, K1).
#[cfg(any(not(target_os = "macos"), feature = "test-agent"))]
#[test]
fn pp_enrol_with_the_enclave_key_and_no_reachable_agent_exits_71_and_calls_nothing() {
    let e = Enrol::new(quick(EnrolDecision::Enrol));
    let o = e.run(&["--key=enclave"]);
    assert_eq!(code(&o), 71, "{}", stderr(&o));
    #[cfg(target_os = "macos")]
    let line = "pp: pp-agent is not reachable: it is not installed or not running, or it and this pp do not accept each other's code signature";
    #[cfg(not(target_os = "macos"))]
    let line = "pp: the Secure Enclave key needs pp-agent, which runs on macOS 14 or later only";
    assert_eq!(pp_lines(&o), [line], "{}", stderr(&o));
    assert_eq!(e.fake.calls().len(), 0);
    assert!(!e.config.join("config.json").exists());
    assert!(!e.config.join("device-key.p256").exists());
    // Review CR 6: without an agent transport nothing is created, not even the directory.
    #[cfg(not(target_os = "macos"))]
    assert!(!e.config.exists());
}

/// Plan 2026-11-27 D8 (R1 review): an enrolled device is refused before pp-agent is asked, so the
/// refusal is 65 whatever the agent's state, never the agent's 71.
#[cfg(any(not(target_os = "macos"), feature = "test-agent"))]
#[test]
fn pp_enrol_with_the_enclave_key_when_config_json_exists_exits_65_before_asking_the_agent() {
    let e = Enrol::new(quick(EnrolDecision::Enrol));
    assert_eq!(code(&e.run(&["--key=software"])), 0);
    let calls = e.fake.calls().len();
    let o = e.run(&["--key=enclave"]);
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("this device is already enrolled (config.json exists)"),
        "{}",
        stderr(&o)
    );
    assert!(!stderr(&o).contains("pp-agent"), "{}", stderr(&o));
    assert_eq!(e.fake.calls().len(), calls);
}

#[test]
fn a_bad_user_code_from_the_server_exits_71_and_is_never_printed() {
    let e = Enrol::new(quick(EnrolDecision::Enrol));
    e.fake.respond_once(
        Endpoint::Enrol,
        200,
        r#"{"status":"pending","userCode":"EVIL\u001b[0m","expiresAt":"2099-01-01T00:00:00Z","pollAfterSeconds":1,"url":"https://evil.invalid/devices"}"#,
    );
    let o = e.run(&["--key=software"]);
    assert_eq!(code(&o), 71, "{}", stderr(&o));
    let err = stderr(&o);
    assert!(!err.contains("EVIL") && !err.contains('\u{1b}') && !err.contains("evil.invalid"));
    assert_eq!(failure_lines(&o).len(), 1, "{err}");
}

#[test]
fn pp_enrol_rate_limited_exits_69() {
    let e = Enrol::new(EnrolScript {
        create: EnrolCreate::RateLimited(5),
        ..quick(EnrolDecision::Enrol)
    });
    let o = e.run(&["--key=software"]);
    assert_eq!(code(&o), 69, "{}", stderr(&o));
}

#[test]
fn pp_enrol_refuses_a_bad_device_name_and_a_plain_http_server() {
    let e = Enrol::new(quick(EnrolDecision::Enrol));
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_pp"))
        .env_clear()
        .env("PP_CONFIG_DIR", &e.config)
        .args([
            "enrol",
            &format!("--server={}", e.server.url()),
            "--name=MacBook with NPM_TOKEN",
            "--key=software",
        ])
        .output()
        .unwrap();
    assert_eq!(code(&o), 64, "{}", stderr(&o));
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_pp"))
        .env_clear()
        .env("PP_CONFIG_DIR", &e.config)
        .args([
            "enrol",
            "--server=http://approve-test.invalid",
            "--name=box",
            "--key=software",
        ])
        .output()
        .unwrap();
    assert_eq!(code(&o), 64, "{}", stderr(&o));
    assert_eq!(e.fake.calls().len(), 0);
}

#[test]
fn c10_4_a_timeout_shorter_than_poll_after_still_polls_once_at_the_deadline() {
    let e = Enrol::new(EnrolScript {
        create: EnrolCreate::Pending,
        decision: EnrolDecision::Enrol,
        after_polls: 0,
        poll_after_seconds: 5,
    });
    let t = std::time::Instant::now();
    let o = e.run(&["--key=software", "--timeout=1"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(t.elapsed() < std::time::Duration::from_secs(4));
    assert_eq!(e.fake.call_count(Endpoint::EnrolStatus), 1);
    assert!(e.config.join("config.json").exists());
}

#[test]
fn pp_enrol_refuses_an_enrolled_answer_without_a_valid_server_key_and_writes_no_config() {
    let e = Enrol::new(quick(EnrolDecision::Enrol));
    // The first poll is pending (after_polls 1); the second is replaced by a hostile answer.
    e.fake
        .respond_once(Endpoint::EnrolStatus, 200, r#"{"status":"pending"}"#);
    e.fake
        .respond_once(Endpoint::EnrolStatus, 200, r#"{"status":"enrolled"}"#);
    let o = e.run(&["--key=software"]);
    assert_eq!(code(&o), 71, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("an invalid server key"),
        "{}",
        stderr(&o)
    );
    assert!(!e.config.join("config.json").exists());
}

/// Review R2-4: `--server-key=<fingerprint>` turns trust on first use into a check for owners who
/// have the fingerprint out of band. A match enrols as usual (any letter case is accepted).
#[test]
fn pp_enrol_with_the_matching_server_key_fingerprint_enrols() {
    let e = Enrol::new(quick(EnrolDecision::Enrol));
    let fp = e.fake.server_key().fingerprint().to_ascii_lowercase();
    let o = e.run(&["--key=software", &format!("--server-key={fp}")]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(e.config.join("config.json").exists());
}

/// Review R2-4: a different server key (an interceptor at enrolment) is refused before
/// `config.json` is written: exit 71, one line naming both fingerprints, nothing pinned.
#[test]
fn pp_enrol_refuses_a_server_key_whose_fingerprint_differs_and_writes_nothing() {
    let e = Enrol::new(quick(EnrolDecision::Enrol));
    let expected = FakeDeviceApi::new().server_key().fingerprint();
    let got = e.fake.server_key().fingerprint();
    assert_ne!(expected, got);
    let o = e.run(&["--key=software", &format!("--server-key={expected}")]);
    assert_eq!(code(&o), 71, "{}", stderr(&o));
    assert!(!e.config.join("config.json").exists());
    let lines = pp_lines(&o);
    let last = lines.last().expect("a failure line");
    assert!(
        last.starts_with(&format!(
            "pp: the approval server's key {got} does not match --server-key {expected}"
        )),
        "{last}"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("pp: Server key ")),
        "the refused key is not presented as the pinned one: {lines:?}"
    );
}

/// A `--server-key` that is not a fingerprint is a usage error before any key or request.
#[test]
fn pp_enrol_refuses_a_malformed_server_key_flag_before_any_request() {
    let e = Enrol::new(quick(EnrolDecision::Enrol));
    for bad in [
        "--server-key=",
        "--server-key=EFAA-8143-65E5-7924",
        "--server-key=EFAA814365E579243A85",
        "--server-key=EFAA-8143-65E5-7924-3A8G",
        "--server-key=EFAA-8143-65E5-7924-3A85-",
    ] {
        let o = e.run(&["--key=software", bad]);
        assert_eq!(code(&o), 64, "{bad}: {}", stderr(&o));
    }
    assert_eq!(e.fake.calls().len(), 0);
    assert!(!e.config.join("device-key.p256").exists());
}

// SPDX-License-Identifier: BUSL-1.1
//! `pp enrol` (plan Q20 as amended; PROTOCOL.md §13.3, §13.4; plan 2026-11-27 D8).
//!
//! Refuses (65) if `config.json` exists, before any key is made or pp-agent is asked. Then gets the
//! device key: with `--key=software`, the key file (reused if an enrolment never completed, else
//! created); with `--key=enclave`, pp-agent's Secure Enclave key through the XPC transport
//! (`EnclaveKey::open_or_create(…)`: the agent's existing key is reused, else it creates one), enrolled
//! at `enclave-app-bound` with `key: enclave` in `config.json`. An agent that cannot be reached or
//! answers badly is its `KeyError` exit (71) before any request. Then it calls `hello` and `enrol`, prints `Enter code <userCode> on <configured
//! server>/devices` and the fingerprint with the assurance, then polls `enrol/status` every
//! `pollAfterSeconds` until `enrolled` (writes `config.json` 0600 with the server's release-signing
//! key pinned, prints that key's fingerprint, exit 0), `expired` (68) or the deadline (68). The user code has passed pp-api's grammar check (else 71); the URL printed is
//! always the configured origin, never a server-supplied one.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pp_api::{
    ApiError, DeviceApi, EnrolOutcome, EnrolRefusal, EnrolRequest, EnrolStatus, HttpDeviceApi,
    Platform,
};
use pp_sign::{
    AgentTransport, Assurance, Clock, DeviceKey, EnclaveKey, KeyError, OsRng, SoftwareKey,
    SystemClock, fingerprint,
};

use crate::agent;
use crate::args::{EnrolArgs, KeyKind};
use crate::config::{self, CONFIG_FILE, KEY_FILE};
use crate::exit::{
    EXPIRED, Failure, INTERNAL, NOT_ENROLLED, REFUSED, UNAVAILABLE, api_failure, key_error,
};
use crate::out;
use crate::run::Outcome;
use crate::sys;
use crate::wait::{self, backoff};

/// `pp enrol`.
pub fn enrol(a: EnrolArgs) -> Result<Outcome, Failure> {
    let dir = config::config_dir(|n| std::env::var_os(n))?;
    enrol_with(
        a,
        &dir,
        agent::HAS_AGENT_TRANSPORT,
        agent::enclave_transport,
    )
}

/// `pp enrol` with the config directory and the agent transport given (tests pass fakes).
/// `has_transport` is false in a build with no agent transport (not macOS).
fn enrol_with(
    a: EnrolArgs,
    dir: &Path,
    has_transport: bool,
    transport: impl FnOnce() -> Box<dyn AgentTransport>,
) -> Result<Outcome, Failure> {
    // A build without an agent transport refuses the Enclave key before it touches anything
    // (review CR 6).
    if a.key == KeyKind::Enclave && !has_transport {
        return Err(key_error(&KeyError::AgentUnsupported));
    }
    // The directory and `config.json` are checked before any key is made or the agent is asked
    // (plan 2026-11-27 D8).
    let euid = sys::geteuid();
    config::ensure_dir(dir, euid)?;
    if dir.join(CONFIG_FILE).exists() {
        return Err(Failure::new(
            REFUSED,
            "this device is already enrolled (config.json exists); remove the config directory to enrol again",
        ));
    }
    let (key, assurance): (Arc<dyn DeviceKey>, Assurance) = match a.key {
        KeyKind::Software => {
            let key_path = dir.join(KEY_FILE);
            let key = match std::fs::symlink_metadata(&key_path) {
                // A key from an enrolment that never completed: ask for a new code for it.
                Ok(_) => SoftwareKey::load(&key_path, euid),
                Err(_) => SoftwareKey::create(&key_path, &OsRng),
            }
            .map_err(|e| key_error(&e))?;
            (Arc::new(key), KeyKind::Software.assurance())
        }
        // The agent's key is reused if it holds one, as a pending software key file is (D35).
        KeyKind::Enclave => {
            let key = EnclaveKey::open_or_create(transport()).map_err(|e| key_error(&e))?;
            (Arc::new(key), KeyKind::Enclave.assurance())
        }
    };
    let public_key = key.public_key();
    let device_id = key.device_id();
    let fp = fingerprint(&public_key).map_err(|e| key_error(&e))?;

    let clock = Arc::new(SystemClock);
    let api = HttpDeviceApi::new(a.server.clone(), key, clock.clone(), Arc::new(OsRng));
    api.hello().map_err(|e| api_failure(&e))?;
    let req = EnrolRequest::new(&public_key, &a.name, assurance, Platform::current())
        .ok_or_else(|| Failure::new(REFUSED, "the device name is not allowed"))?;
    let start = Instant::now();
    let (user_code, expires_at, poll_after) = match api.enrol(&req).map_err(|e| api_failure(&e))? {
        EnrolOutcome::Pending {
            user_code,
            expires_at,
            poll_after_seconds,
        } => (user_code, expires_at, poll_after_seconds),
        EnrolOutcome::RateLimited { retry_after } => {
            return Err(Failure::new(
                UNAVAILABLE,
                format!(
                    "the approval server is rate limiting enrolment; try again in {retry_after} s"
                ),
            ));
        }
        EnrolOutcome::Refused(EnrolRefusal::Policy) => {
            return Err(Failure::new(
                NOT_ENROLLED,
                "the approval server refused to enrol this device",
            ));
        }
        EnrolOutcome::Refused(EnrolRefusal::InvalidRequest) => {
            return Err(Failure::new(
                INTERNAL,
                "the approval server refused the enrolment request as invalid",
            ));
        }
    };
    out::line(&format!(
        "Enter code {} on {}/devices",
        user_code.as_str(),
        a.server.origin()
    ));
    out::line(&format!("Fingerprint {fp} ({} key)", assurance.as_str()));

    let deadline = wait::deadline(start, clock.now_unix(), expires_at, a.timeout);
    let mut attempt = 0usize;
    let poll_delay = Duration::from_secs(poll_after.max(1));
    let mut delay = poll_delay;
    let not_in_time = || Failure::new(EXPIRED, "the enrolment code was not entered in time");
    let server_key = loop {
        // Sleep at most until the deadline, and poll once more there before giving up (C10 #4).
        let now = Instant::now();
        let last = now + delay >= deadline;
        std::thread::sleep(if last {
            deadline.saturating_duration_since(now)
        } else {
            delay
        });
        match api.enrol_status() {
            Ok(EnrolStatus::Pending) if last => return Err(not_in_time()),
            Err(ApiError::Unavailable { .. } | ApiError::RateLimited { .. }) if last => {
                return Err(not_in_time());
            }
            Ok(EnrolStatus::Pending) => {
                attempt = 0;
                delay = poll_delay;
            }
            Ok(EnrolStatus::Enrolled(key)) => break key,
            Ok(EnrolStatus::Expired) => {
                return Err(Failure::new(EXPIRED, "the enrolment code expired"));
            }
            Err(ApiError::Unavailable { retry_after } | ApiError::RateLimited { retry_after }) => {
                delay = backoff(attempt, retry_after);
                attempt += 1;
            }
            Err(e) => return Err(api_failure(&e)),
        }
    };
    // Review R2-4: an owner who has the fingerprint out of band turns trust on first use into a
    // check, before anything is pinned. Both fingerprints are computed locally (no server text).
    let got = server_key.fingerprint();
    if let Some(expected) = &a.server_key
        && *expected != got
    {
        return Err(Failure::new(
            INTERNAL,
            format!(
                "the approval server's key {got} does not match --server-key {expected}; config.json was not written (a possible interception: revoke this device on the approval page)"
            ),
        ));
    }
    config::write_new(dir, &a.server, &device_id, &a.name, a.key, &server_key)?;
    // Pinned on first use: the owner compares this with the fingerprint the approval page shows.
    out::line(&format!(
        "Server key {got} ({})",
        if a.server_key.is_some() {
            "matches --server-key"
        } else {
            "compare with the approval page"
        }
    ));
    out::line(&format!("Enrolled this device as {} ({device_id})", a.name));
    Ok(Outcome::Exit(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pp_api::fake::{EnrolCreate, EnrolDecision, EnrolScript, FakeDeviceApi, FakeServer};
    use pp_api::wire::Endpoint;
    use std::sync::Mutex;

    /// A pp-agent over a `SoftwareKey`, recording every call (`"public_key"`, `"create_key"`,
    /// `"sign"`).
    #[derive(Clone)]
    struct FakeAgent {
        key: Arc<SoftwareKey>,
        has_key: Arc<Mutex<bool>>,
        calls: Arc<Mutex<Vec<&'static str>>>,
    }

    impl FakeAgent {
        fn new(has_key: bool) -> FakeAgent {
            FakeAgent {
                key: Arc::new(SoftwareKey::generate(&OsRng).expect("key")),
                has_key: Arc::new(Mutex::new(has_key)),
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn calls(&self) -> Vec<&'static str> {
            self.calls.lock().expect("calls").clone()
        }

        fn record(&self, call: &'static str) {
            self.calls.lock().expect("calls").push(call);
        }
    }

    impl AgentTransport for FakeAgent {
        fn public_key(&self) -> Result<Vec<u8>, KeyError> {
            self.record("public_key");
            if *self.has_key.lock().expect("has_key") {
                Ok(self.key.public_key().to_vec())
            } else {
                Err(KeyError::AgentNoKey)
            }
        }
        fn create_key(&self) -> Result<Vec<u8>, KeyError> {
            self.record("create_key");
            let mut has = self.has_key.lock().expect("has_key");
            if *has {
                return Err(KeyError::AgentKeyExists);
            }
            *has = true;
            Ok(self.key.public_key().to_vec())
        }
        fn sign(&self, base: &[u8]) -> Result<Vec<u8>, KeyError> {
            self.record("sign");
            self.key.sign(base).map(|s| s.to_vec())
        }
    }

    use pp_sign::KeyError;

    struct World {
        _root: tempfile::TempDir,
        dir: std::path::PathBuf,
        fake: FakeDeviceApi,
        server: FakeServer,
    }

    fn world() -> World {
        let root = tempfile::tempdir().expect("tempdir");
        let dir = std::fs::canonicalize(root.path())
            .expect("canonical")
            .join("config");
        let fake = FakeDeviceApi::new();
        fake.set_enrol_script(EnrolScript {
            create: EnrolCreate::Pending,
            decision: EnrolDecision::Enrol,
            after_polls: 0,
            poll_after_seconds: 1,
        });
        let (_, server) = FakeServer::start(fake.clone()).expect("fake server");
        World {
            _root: root,
            dir,
            fake,
            server,
        }
    }

    fn args(w: &World, key: KeyKind) -> EnrolArgs {
        EnrolArgs {
            server: w.server.server_url(),
            name: "test box".to_owned(),
            key,
            timeout: Some(10),
            server_key: None,
        }
    }

    fn config_json(w: &World) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(w.dir.join(CONFIG_FILE)).expect("config.json"))
            .expect("json")
    }

    fn enrol_body(w: &World) -> serde_json::Value {
        let calls = w.fake.calls();
        let call = calls
            .iter()
            .find(|c| c.endpoint == Some(Endpoint::Enrol))
            .expect("an enrol call");
        serde_json::from_slice(&call.body).expect("enrol body")
    }

    #[test]
    fn enrol_with_the_enclave_key_and_no_agent_key_creates_one_sends_enclave_app_bound_and_the_agents_point_and_writes_key_enclave()
     {
        let w = world();
        let agent = FakeAgent::new(false);
        let a2 = agent.clone();
        let r = enrol_with(args(&w, KeyKind::Enclave), &w.dir, true, move || {
            Box::new(a2)
        });
        assert_eq!(r, Ok(Outcome::Exit(0)));
        let calls = agent.calls();
        assert_eq!(&calls[..2], ["public_key", "create_key"], "{calls:?}");
        assert!(calls[2..].iter().all(|c| *c == "sign"), "{calls:?}");
        let device_id = agent.key.device_id();
        // The server enrolled the agent's point, at enclave-app-bound, and every signed request
        // verified under it.
        assert!(w.fake.is_enrolled(&device_id));
        assert_eq!(enrol_body(&w)["assurance"], "enclave-app-bound");
        assert!(
            w.fake
                .calls()
                .iter()
                .filter(|c| c.verified.is_some())
                .all(|c| c.verified == Some(Ok(device_id.clone())))
        );
        let cfg = config_json(&w);
        assert_eq!(cfg["deviceId"], device_id);
        assert_eq!(cfg["assurance"], "enclave-app-bound");
        assert_eq!(cfg["key"], "enclave");
        // No software key file is made for an Enclave enrolment.
        assert!(!w.dir.join(KEY_FILE).exists());
    }

    #[test]
    fn enrol_with_the_enclave_key_reuses_the_agents_key_when_config_json_is_absent_and_never_calls_create_key()
     {
        let w = world();
        let agent = FakeAgent::new(true);
        let a2 = agent.clone();
        let r = enrol_with(args(&w, KeyKind::Enclave), &w.dir, true, move || {
            Box::new(a2)
        });
        assert_eq!(r, Ok(Outcome::Exit(0)));
        let calls = agent.calls();
        assert_eq!(calls[0], "public_key");
        assert!(!calls.contains(&"create_key"), "{calls:?}");
        assert!(w.fake.is_enrolled(&agent.key.device_id()));
        assert_eq!(config_json(&w)["key"], "enclave");
    }

    /// Review CR 6: a build with no agent transport (not macOS) refuses the Enclave key (71,
    /// AgentUnsupported) before it creates the config directory or asks anything.
    #[test]
    fn enrol_without_an_agent_transport_refuses_71_before_creating_the_config_directory() {
        let w = world();
        let asked = Arc::new(Mutex::new(false));
        let asked2 = asked.clone();
        let r = enrol_with(args(&w, KeyKind::Enclave), &w.dir, false, move || {
            *asked2.lock().expect("asked") = true;
            Box::new(FakeAgent::new(true))
        });
        let f = r.expect_err("refused");
        assert_eq!(f.code, 71);
        assert_eq!(f.reason, KeyError::AgentUnsupported.to_string());
        assert!(!w.dir.exists(), "the config directory was created");
        assert!(!*asked.lock().expect("asked"));
        assert_eq!(w.fake.calls().len(), 0);
    }

    /// With an agent transport (macOS), config.json is checked first, so an enrolled device is 65
    /// whatever the agent would answer; and a software enrolment never needs a transport.
    #[test]
    fn enrol_without_an_agent_transport_still_enrols_the_software_key() {
        let w = world();
        let r = enrol_with(args(&w, KeyKind::Software), &w.dir, false, || {
            panic!("the agent was asked for a software enrolment")
        });
        assert_eq!(r, Ok(Outcome::Exit(0)));
    }

    #[test]
    fn enrol_refuses_65_when_config_json_exists_before_asking_the_agent() {
        let w = world();
        config::ensure_dir(&w.dir, sys::geteuid()).expect("dir");
        std::fs::write(w.dir.join(CONFIG_FILE), b"{}").expect("config.json");
        let agent = FakeAgent::new(true);
        let a2 = agent.clone();
        let asked = Arc::new(Mutex::new(false));
        let asked2 = asked.clone();
        let r = enrol_with(args(&w, KeyKind::Enclave), &w.dir, true, move || {
            *asked2.lock().expect("asked") = true;
            Box::new(a2)
        });
        assert_eq!(r.map_err(|f| f.code), Err(65));
        assert!(!*asked.lock().expect("asked"));
        assert_eq!(agent.calls(), Vec::<&str>::new());
        assert_eq!(w.fake.calls().len(), 0);
    }

    #[test]
    fn enrol_with_the_software_key_never_asks_the_agent() {
        let w = world();
        let r = enrol_with(args(&w, KeyKind::Software), &w.dir, true, || {
            panic!("the agent was asked for a software enrolment")
        });
        assert_eq!(r, Ok(Outcome::Exit(0)));
        let cfg = config_json(&w);
        assert_eq!(cfg["assurance"], "software");
        assert_eq!(cfg["key"], "software");
        assert_eq!(enrol_body(&w)["assurance"], "software");
    }

    #[test]
    fn an_agent_error_at_enrolment_is_its_key_error_exit_and_calls_no_server() {
        let w = world();
        struct Down;
        impl AgentTransport for Down {
            fn public_key(&self) -> Result<Vec<u8>, KeyError> {
                Err(KeyError::AgentUnavailable)
            }
            fn create_key(&self) -> Result<Vec<u8>, KeyError> {
                Err(KeyError::AgentUnavailable)
            }
            fn sign(&self, _: &[u8]) -> Result<Vec<u8>, KeyError> {
                Err(KeyError::AgentUnavailable)
            }
        }
        let r = enrol_with(args(&w, KeyKind::Enclave), &w.dir, true, || Box::new(Down));
        let f = r.expect_err("refused");
        assert_eq!(f.code, 71);
        assert_eq!(f.reason, KeyError::AgentUnavailable.to_string());
        assert_eq!(w.fake.calls().len(), 0);
        assert!(!w.dir.join(CONFIG_FILE).exists());
    }

    /// Enrols with `kind` (an agent without a key for the Enclave), and returns the world, the
    /// agent and the device key pp enrolled.
    fn enrolled(kind: KeyKind) -> (World, FakeAgent, Arc<dyn DeviceKey>) {
        let w = world();
        let agent = FakeAgent::new(false);
        let a2 = agent.clone();
        let r = enrol_with(args(&w, kind), &w.dir, true, move || Box::new(a2));
        assert_eq!(r, Ok(Outcome::Exit(0)));
        let key: Arc<dyn DeviceKey> = match kind {
            KeyKind::Software => Arc::new(
                SoftwareKey::load(&w.dir.join(KEY_FILE), sys::geteuid()).expect("key file"),
            ),
            KeyKind::Enclave => {
                Arc::new(EnclaveKey::open(Box::new(agent.clone())).expect("the agent's key"))
            }
        };
        (w, agent, key)
    }

    /// C9c-1: `config.json` is byte for byte what `pp enrol` has always written: keys sorted, the
    /// providers `["git", "script"]`, two-space indent and a trailing newline.
    #[test]
    fn enrol_writes_config_json_byte_for_byte() {
        for (kind, assurance) in [
            (KeyKind::Software, "software"),
            (KeyKind::Enclave, "enclave-app-bound"),
        ] {
            let (w, _agent, key) = enrolled(kind);
            let cfg = config_json(&w);
            let s = |k: &str| cfg[k].as_str().expect(k).to_owned();
            assert_eq!(s("deviceId"), key.device_id());
            assert_eq!(s("server"), w.server.server_url().origin());
            let want = format!(
                "{{\n  \"assurance\": \"{assurance}\",\n  \"budgetMs\": 2000,\n  \"deviceId\": \"{}\",\n  \"key\": \"{}\",\n  \"name\": \"test box\",\n  \"providers\": [\n    \"git\",\n    \"script\"\n  ],\n  \"server\": \"{}\",\n  \"serverKey\": \"{}\",\n  \"serverKeyId\": \"{}\"\n}}\n",
                key.device_id(),
                kind.as_str(),
                s("server"),
                s("serverKey"),
                s("serverKeyId"),
            );
            let got = std::fs::read(w.dir.join(CONFIG_FILE)).expect("config.json");
            assert_eq!(String::from_utf8(got).expect("utf-8"), want);
        }
    }
    /// C9c-1: the assurance the server is sent, the key's own and the key kind's agree.
    #[test]
    fn the_enrolled_assurance_is_the_keys_and_the_key_kinds() {
        for kind in [KeyKind::Software, KeyKind::Enclave] {
            let (w, _agent, key) = enrolled(kind);
            assert_eq!(enrol_body(&w)["assurance"], key.assurance().as_str());
            assert_eq!(key.assurance(), kind.assurance());
            assert_eq!(config_json(&w)["assurance"], kind.assurance().as_str());
        }
    }
}

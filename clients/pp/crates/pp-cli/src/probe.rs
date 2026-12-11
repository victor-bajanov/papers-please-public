// SPDX-License-Identifier: BUSL-1.1
//! `pp-agent-probe` (plan 2026-11-27 D27): a test-only binary, built only with the `test-agent`
//! feature, that drives the real shim, `sys::agent_call` and `EnclaveKey` against the test agent
//! exactly as `pp` does. I1's integration script runs it (signed and unsigned copies).
//!
//! - `public-key`: `EnclaveKey::open(…)`, prints `deviceId=<id>`.
//! - `create`: `EnclaveKey::open_or_create(…)`, prints `deviceId=<id>`.
//! - `create-key`: one raw `create_key`, prints `deviceId=<id>` of the validated point.
//! - `sign`: `sign_request` of a fixed request, checked with `verify_request`; prints one JSON line
//!   with the signed request (the one test-only print of a signature, K5). Exit 1 if it does not
//!   verify locally.
//! - `sign-raw <file>`: one raw `sign` of the file's bytes (at most 4096), prints `signed`.
//!
//! Output goes through `out`; key errors exit through `key_error`; usage errors are 64.

use std::ffi::OsString;
use std::io::Read as _;
use std::process::ExitCode;

use pp_core::b64::encode_b64url;
use pp_sign::{
    AgentTransport, Clock, DeviceKey, EnclaveKey, KeyError, NonceStore, OsRng, ReceivedRequest,
    SystemClock, WINDOW_SECONDS, device_id, sign_request, validate_public_key, verify_request,
};

use crate::agent::MAX_INPUT;
use crate::exit::{Failure, USAGE, key_error};

/// The fixed request `sign` signs.
const SIGN_AUTHORITY: &str = "approve-test.invalid";
const SIGN_PATH: &str = "/device/v1/approvals";
const SIGN_BODY: &[u8] = b"{\"probe\":\"pp-agent-integration\"}";

fn usage() -> Failure {
    Failure::new(
        USAGE,
        "usage: pp-agent-probe public-key | create | create-key | sign | sign-raw <file>",
    )
}

/// `deviceId=<id>` of a point the agent sent (validated first).
fn device_id_line(point: &[u8]) -> Result<String, Failure> {
    let id = validate_public_key(point)
        .and_then(|p| device_id(&p))
        .map_err(|_| key_error(&KeyError::AgentBadReply))?;
    Ok(format!("deviceId={id}\n"))
}

/// Signs the fixed request through `key` and checks it with `verify_request`; the JSON line.
fn sign_line(key: &EnclaveKey) -> Result<String, Failure> {
    let clock = SystemClock;
    let h = sign_request(
        key,
        &clock,
        &OsRng,
        "POST",
        SIGN_AUTHORITY,
        SIGN_PATH,
        SIGN_BODY,
    )
    .map_err(|e| key_error(&e))?;
    let headers = [
        ("content-digest", h.content_digest.as_str()),
        ("signature-input", h.signature_input.as_str()),
        ("signature", h.signature.as_str()),
    ];
    let req = ReceivedRequest {
        method: "POST",
        authority: SIGN_AUTHORITY,
        path: SIGN_PATH,
        query: None,
        headers: &headers,
        body: SIGN_BODY,
    };
    let point = key.public_key();
    let id = key.device_id();
    let now = clock.now_unix();
    let mut nonces = NonceStore::new();
    verify_request(
        |k| (k == id).then_some(point),
        now,
        WINDOW_SECONDS,
        &req,
        |k, n, until| nonces.seen(now, k, n, until),
    )
    .map_err(|_| Failure::new(1, "the signed request does not verify locally"))?;
    let line = serde_json::json!({
        "authority": SIGN_AUTHORITY,
        "path": SIGN_PATH,
        "body": encode_b64url(SIGN_BODY),
        "contentDigest": h.content_digest,
        "signatureInput": h.signature_input,
        "signature": h.signature,
        "publicKey": encode_b64url(&point),
        "deviceId": id,
    });
    Ok(format!("{line}\n"))
}

/// The bytes of `path`, at most [`MAX_INPUT`] (else, or unreadable, a usage error).
fn read_base(path: &OsString) -> Result<Vec<u8>, Failure> {
    let file = std::fs::File::open(path).map_err(|_| usage())?;
    let mut bytes = Vec::new();
    file.take(MAX_INPUT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| usage())?;
    if bytes.len() > MAX_INPUT {
        return Err(usage());
    }
    Ok(bytes)
}

/// Runs one probe command against `transport`; the text for stdout, or the failure.
fn run_probe(
    args: &[OsString],
    transport: impl FnOnce() -> Box<dyn AgentTransport>,
) -> Result<String, Failure> {
    let words: Vec<&str> = args.iter().map(|a| a.to_str().unwrap_or("")).collect();
    match words.as_slice() {
        ["public-key"] => {
            let key = EnclaveKey::open(transport()).map_err(|e| key_error(&e))?;
            Ok(format!("deviceId={}\n", key.device_id()))
        }
        ["create"] => {
            let key = EnclaveKey::open_or_create(transport()).map_err(|e| key_error(&e))?;
            Ok(format!("deviceId={}\n", key.device_id()))
        }
        ["create-key"] => {
            let point = transport().create_key().map_err(|e| key_error(&e))?;
            device_id_line(&point)
        }
        ["sign"] => {
            let key = EnclaveKey::open(transport()).map_err(|e| key_error(&e))?;
            sign_line(&key)
        }
        ["sign-raw", _] => {
            let base = read_base(&args[1])?;
            transport().sign(&base).map_err(|e| key_error(&e))?;
            Ok("signed\n".to_owned())
        }
        _ => Err(usage()),
    }
}

/// The probe program; `args` is the full argument vector, program name first.
pub fn entry(args: Vec<OsString>) -> ExitCode {
    crate::sys::harden();
    match run_probe(
        args.get(1..).unwrap_or(&[]),
        crate::agent::enclave_transport,
    ) {
        Ok(text) => {
            crate::out::stdout_text(&text);
            ExitCode::SUCCESS
        }
        Err(f) => {
            crate::out::line(&f.reason);
            ExitCode::from(f.code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pp_sign::{DeviceKey, KeyError, OsRng, SoftwareKey};
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct Agent {
        key: Arc<SoftwareKey>,
        has_key: Arc<Mutex<bool>>,
        calls: Arc<Mutex<Vec<String>>>,
        /// Replaces the signature bytes when set.
        sign_reply: Option<Vec<u8>>,
    }

    impl Agent {
        fn new(has_key: bool) -> Agent {
            Agent {
                key: Arc::new(SoftwareKey::generate(&OsRng).expect("key")),
                has_key: Arc::new(Mutex::new(has_key)),
                calls: Arc::new(Mutex::new(Vec::new())),
                sign_reply: None,
            }
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls").clone()
        }
        fn factory(&self) -> impl FnOnce() -> Box<dyn AgentTransport> + use<> {
            let a = self.clone();
            move || Box::new(a)
        }
    }

    impl AgentTransport for Agent {
        fn public_key(&self) -> Result<Vec<u8>, KeyError> {
            self.calls.lock().expect("calls").push("public_key".into());
            if *self.has_key.lock().expect("has") {
                Ok(self.key.public_key().to_vec())
            } else {
                Err(KeyError::AgentNoKey)
            }
        }
        fn create_key(&self) -> Result<Vec<u8>, KeyError> {
            self.calls.lock().expect("calls").push("create_key".into());
            let mut has = self.has_key.lock().expect("has");
            if *has {
                return Err(KeyError::AgentKeyExists);
            }
            *has = true;
            Ok(self.key.public_key().to_vec())
        }
        fn sign(&self, base: &[u8]) -> Result<Vec<u8>, KeyError> {
            self.calls
                .lock()
                .expect("calls")
                .push(format!("sign {}", String::from_utf8_lossy(base)));
            match &self.sign_reply {
                Some(b) => Ok(b.clone()),
                None => self.key.sign(base).map(|s| s.to_vec()),
            }
        }
    }

    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    #[test]
    fn b64url_is_unpadded_rfc_4648_base64url() {
        assert_eq!(encode_b64url(b""), "");
        assert_eq!(encode_b64url(b"f"), "Zg");
        assert_eq!(encode_b64url(b"fo"), "Zm8");
        assert_eq!(encode_b64url(b"foo"), "Zm9v");
        assert_eq!(encode_b64url(b"foob"), "Zm9vYg");
        assert_eq!(encode_b64url(b"fooba"), "Zm9vYmE");
        assert_eq!(encode_b64url(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode_b64url(&[0xfb, 0xff, 0xfe]), "-__-");
    }

    #[test]
    fn public_key_and_create_print_the_device_id() {
        let a = Agent::new(true);
        let id = a.key.device_id();
        assert_eq!(
            run_probe(&args(&["public-key"]), a.factory()),
            Ok(format!("deviceId={id}\n"))
        );
        assert_eq!(a.calls(), ["public_key"]);

        let b = Agent::new(false);
        assert_eq!(
            run_probe(&args(&["public-key"]), b.factory()).map_err(|f| f.code),
            Err(66)
        );
        let id = b.key.device_id();
        assert_eq!(
            run_probe(&args(&["create"]), b.factory()),
            Ok(format!("deviceId={id}\n"))
        );
        assert_eq!(b.calls(), ["public_key", "public_key", "create_key"]);
    }

    #[test]
    fn create_key_is_one_raw_create_key_call() {
        let a = Agent::new(false);
        let id = a.key.device_id();
        assert_eq!(
            run_probe(&args(&["create-key"]), a.factory()),
            Ok(format!("deviceId={id}\n"))
        );
        assert_eq!(a.calls(), ["create_key"]);
        // A second one meets the existing key: the KeyError's exit.
        let f = run_probe(&args(&["create-key"]), a.factory()).expect_err("exists");
        assert_eq!(
            (f.code, f.reason.as_str()),
            (71, "pp-agent already holds a device key")
        );
    }

    #[test]
    fn sign_prints_one_json_line_of_a_request_that_verifies() {
        let a = Agent::new(true);
        let text = run_probe(&args(&["sign"]), a.factory()).expect("sign");
        assert!(
            text.ends_with('\n') && text.matches('\n').count() == 1,
            "{text}"
        );
        let v: serde_json::Value = serde_json::from_str(&text).expect("json");
        let keys: Vec<&str> = v
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        let mut want = vec![
            "authority",
            "path",
            "body",
            "contentDigest",
            "signatureInput",
            "signature",
            "publicKey",
            "deviceId",
        ];
        want.sort_unstable();
        let mut got = keys.clone();
        got.sort_unstable();
        assert_eq!(got, want);
        assert_eq!(v["authority"], SIGN_AUTHORITY);
        assert_eq!(v["path"], SIGN_PATH);
        assert_eq!(v["body"], encode_b64url(SIGN_BODY));
        assert_eq!(v["publicKey"], encode_b64url(&a.key.public_key()));
        assert_eq!(v["deviceId"], a.key.device_id());
        assert_eq!(v["contentDigest"], pp_sign::content_digest(SIGN_BODY));
        assert!(
            v["signature"]
                .as_str()
                .is_some_and(|s| s.starts_with("pp=:"))
        );
        assert!(
            v["signatureInput"]
                .as_str()
                .is_some_and(|s| s.starts_with("pp=(") && s.contains(&a.key.device_id()))
        );
        let calls = a.calls();
        assert_eq!(calls[0], "public_key");
        assert!(calls[1].starts_with("sign \"@method\": POST\n\"@authority\": approve-test.invalid\n\"@path\": /device/v1/approvals\n"), "{calls:?}");
    }

    #[test]
    fn sign_with_a_signature_by_another_key_is_agent_bad_reply_and_prints_nothing() {
        let mut a = Agent::new(true);
        let other = SoftwareKey::generate(&OsRng).expect("key");
        a.sign_reply = Some(other.sign(b"x").expect("sign").to_vec());
        let f = run_probe(&args(&["sign"]), a.factory()).expect_err("refused");
        assert_eq!(
            (f.code, f.reason.as_str()),
            (71, "pp-agent sent a malformed answer")
        );
    }

    #[test]
    fn sign_raw_signs_the_files_bytes_and_refuses_more_than_4096() {
        let dir = tempfile::tempdir().expect("dir");
        let base = dir.path().join("base");
        std::fs::write(&base, b"any bytes at all").expect("write");
        let a = Agent::new(true);
        let p = base.to_str().expect("utf8");
        assert_eq!(
            run_probe(&args(&["sign-raw", p]), a.factory()),
            Ok("signed\n".to_owned())
        );
        assert_eq!(a.calls(), ["sign any bytes at all"]);

        std::fs::write(&base, vec![b'a'; 4097]).expect("write");
        let b = Agent::new(true);
        assert_eq!(
            run_probe(&args(&["sign-raw", p]), b.factory()).map_err(|f| f.code),
            Err(64)
        );
        assert!(b.calls().is_empty());
        std::fs::write(&base, vec![b'a'; 4096]).expect("write");
        assert_eq!(
            run_probe(&args(&["sign-raw", p]), b.factory()),
            Ok("signed\n".to_owned())
        );
        // An agent refusal is its KeyError exit.
        struct Refusing;
        impl AgentTransport for Refusing {
            fn public_key(&self) -> Result<Vec<u8>, KeyError> {
                Err(KeyError::AgentNoKey)
            }
            fn create_key(&self) -> Result<Vec<u8>, KeyError> {
                Err(KeyError::AgentFailed)
            }
            fn sign(&self, _: &[u8]) -> Result<Vec<u8>, KeyError> {
                Err(KeyError::AgentRefused)
            }
        }
        let f = run_probe(&args(&["sign-raw", p]), || Box::new(Refusing)).expect_err("refused");
        assert_eq!(
            (f.code, f.reason.as_str()),
            (71, "pp-agent refused to sign this request")
        );
    }

    #[test]
    fn usage_errors_exit_64_and_ask_nothing() {
        let a = Agent::new(true);
        for bad in [
            &[][..],
            &["help"][..],
            &["public-key", "x"][..],
            &["create", "x"][..],
            &["create-key", "x"][..],
            &["sign", "x"][..],
            &["sign-raw"][..],
            &["sign-raw", "/nonexistent/for/the/probe"][..],
            &["sign-raw", "a", "b"][..],
            &["--public-key"][..],
        ] {
            let f = run_probe(&args(bad), a.factory()).expect_err("usage");
            assert_eq!(f.code, 64, "{bad:?}");
        }
        assert!(a.calls().is_empty());
    }
}

// SPDX-License-Identifier: BUSL-1.1
//! pp's side of pp-agent (plan 2026-11-27 §2.1–§2.3, §2.8; D3, D8, D14, D15, D19; K4, K9, K10).
//!
//! The Mach service name and the code-signing requirement the agent must satisfy are the constants
//! below and nothing else: no environment variable, file or argument changes them (K9). The
//! `test-agent` feature switches both to the test agent's names; it never ships (K10, checked by
//! the workspace policy test).
//!
//! [`XpcAgent`] (macOS) calls the Objective-C shim through `sys::agent_call` and trusts nothing it
//! answers: [`map_reply`] turns every status into a fixed [`KeyError`], refuses a status that makes
//! no sense for the operation, and refuses an `ok` whose payload has the wrong length. `EnclaveKey`
//! then validates the point and every signature again (pp-sign, D8).

// Without the shim (not macOS) only `enclave_transport` and the constants' tests use these.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use pp_sign::{AgentTransport, KeyError};

#[cfg(not(feature = "test-agent"))]
mod names {
    use std::ffi::CStr;

    /// `U8Q784665S.` + the agent's bundle id + `.xpc` (§2.1).
    pub const SERVICE: &CStr = c"U8Q784665S.dev.papers-please.pp-agent.xpc";
    /// The agent `pp` accepts (§2.2, D15): one form for both agent signing modes.
    pub const AGENT_REQUIREMENT: &CStr = c"anchor apple generic and identifier \"dev.papers-please.pp-agent\" and certificate leaf[subject.OU] = \"U8Q784665S\" and ! entitlement[\"com.apple.security.get-task-allow\"] exists and ! entitlement[\"com.apple.security.cs.allow-dyld-environment-variables\"] exists and ! entitlement[\"com.apple.security.cs.disable-library-validation\"] exists";
}

#[cfg(feature = "test-agent")]
mod names {
    use std::ffi::CStr;

    /// The test agent's service (§2.1): `PPAgentTest.app`, used only by tests and the probe.
    pub const SERVICE: &CStr = c"U8Q784665S.dev.papers-please.pp-agent.test.xpc";
    /// The test agent `pp` accepts (§2.2).
    pub const AGENT_REQUIREMENT: &CStr = c"anchor apple generic and identifier \"dev.papers-please.pp-agent.test\" and certificate leaf[subject.OU] = \"U8Q784665S\" and ! entitlement[\"com.apple.security.get-task-allow\"] exists and ! entitlement[\"com.apple.security.cs.allow-dyld-environment-variables\"] exists and ! entitlement[\"com.apple.security.cs.disable-library-validation\"] exists";
}

#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
pub use names::{AGENT_REQUIREMENT, SERVICE};

/// How long one call waits for the agent (D3, K4).
pub const AGENT_TIMEOUT_MS: u32 = 10_000;

/// The shim's operations (§2.3, `PP_AGENT_OP_*`).
pub const OP_PUBLIC_KEY: u32 = 1;
pub const OP_CREATE_KEY: u32 = 2;
pub const OP_SIGN: u32 = 3;
/// The largest input the shim sends (`PP_AGENT_MAX_INPUT`, D18).
pub const MAX_INPUT: usize = 4096;

/// The agent's codes, passed through by the shim (§2.3, `AgentCode`).
pub const STATUS_OK: i32 = 0;
pub const STATUS_NO_KEY: i32 = 1;
pub const STATUS_KEY_EXISTS: i32 = 2;
pub const STATUS_REFUSED: i32 = 3;
pub const STATUS_FAILED: i32 = 4;
/// The shim's own statuses (§2.3).
pub const STATUS_UNAVAILABLE: i32 = 100;
pub const STATUS_TIMEOUT: i32 = 101;
pub const STATUS_BAD_REPLY: i32 = 102;
pub const STATUS_UNSUPPORTED: i32 = 103;
pub const STATUS_BAD_ARGUMENT: i32 = 104;

/// An X9.63 uncompressed point, and a raw `r ‖ s` signature.
const POINT_LEN: usize = 65;
const SIGNATURE_LEN: usize = 64;

/// A shim status as a result, whatever the operation (R2): 0 carries the bytes; 102, 104 and any
/// unknown status are a malformed answer.
pub(crate) fn map_status(status: i32, out: Vec<u8>) -> Result<Vec<u8>, KeyError> {
    Err(match status {
        STATUS_OK => return Ok(out),
        STATUS_NO_KEY => KeyError::AgentNoKey,
        STATUS_KEY_EXISTS => KeyError::AgentKeyExists,
        STATUS_REFUSED => KeyError::AgentRefused,
        STATUS_FAILED => KeyError::AgentFailed,
        STATUS_UNAVAILABLE => KeyError::AgentUnavailable,
        STATUS_TIMEOUT => KeyError::AgentTimeout,
        STATUS_UNSUPPORTED => KeyError::AgentUnsupported,
        // The shim's malformed answer and bad argument, and any status it never returns.
        STATUS_BAD_REPLY | STATUS_BAD_ARGUMENT => KeyError::AgentBadReply,
        _ => KeyError::AgentBadReply,
    })
}

/// A shim status in the context of `op` (R2 security review): a status the agent never sends for
/// that operation (`keyExists` to a sign, `noKey` to a create, `refused` to anything but a sign)
/// and an `ok` whose payload is not a 65-byte point (public key, create) or a 64-byte signature
/// (sign) are [`KeyError::AgentBadReply`].
pub(crate) fn map_reply(op: u32, status: i32, out: Vec<u8>) -> Result<Vec<u8>, KeyError> {
    let (len, answers): (usize, &[KeyError]) = match op {
        OP_PUBLIC_KEY => (POINT_LEN, &[KeyError::AgentNoKey, KeyError::AgentFailed]),
        OP_CREATE_KEY => (
            POINT_LEN,
            &[KeyError::AgentKeyExists, KeyError::AgentFailed],
        ),
        OP_SIGN => (
            SIGNATURE_LEN,
            &[
                KeyError::AgentNoKey,
                KeyError::AgentRefused,
                KeyError::AgentFailed,
            ],
        ),
        _ => return Err(KeyError::AgentBadReply),
    };
    match map_status(status, out) {
        Ok(bytes) if bytes.len() == len => Ok(bytes),
        Ok(_) => Err(KeyError::AgentBadReply),
        // The shim's own statuses: the same for every operation.
        Err(
            e @ (KeyError::AgentUnavailable
            | KeyError::AgentTimeout
            | KeyError::AgentUnsupported
            | KeyError::AgentBadReply),
        ) => Err(e),
        Err(e) if answers.contains(&e) => Err(e),
        Err(_) => Err(KeyError::AgentBadReply),
    }
}

/// The shim call [`XpcAgent`] makes: `sys::agent_call`, or a recording fake in tests.
#[cfg(target_os = "macos")]
type AgentCall = fn(u32, &std::ffi::CStr, &std::ffi::CStr, &[u8], u32) -> (i32, Vec<u8>);

/// pp-agent over XPC (macOS): each call is one connection to [`SERVICE`], pinned to
/// [`AGENT_REQUIREMENT`], waiting at most [`AGENT_TIMEOUT_MS`].
#[cfg(target_os = "macos")]
pub struct XpcAgent {
    call: AgentCall,
}

#[cfg(target_os = "macos")]
impl XpcAgent {
    /// The transport through the shim.
    pub fn new() -> XpcAgent {
        XpcAgent {
            call: crate::sys::agent_call,
        }
    }

    fn request(&self, op: u32, input: &[u8]) -> Result<Vec<u8>, KeyError> {
        // The shim refuses it too (104); a base this long is never sent (D18). It is pp's own
        // refusal, not a malformed answer (review CR 5).
        if input.len() > MAX_INPUT {
            return Err(KeyError::InvalidRequest);
        }
        let (status, out) = (self.call)(op, SERVICE, AGENT_REQUIREMENT, input, AGENT_TIMEOUT_MS);
        map_reply(op, status, out)
    }
}

#[cfg(target_os = "macos")]
impl AgentTransport for XpcAgent {
    fn public_key(&self) -> Result<Vec<u8>, KeyError> {
        self.request(OP_PUBLIC_KEY, &[])
    }
    fn create_key(&self) -> Result<Vec<u8>, KeyError> {
        self.request(OP_CREATE_KEY, &[])
    }
    fn sign(&self, base: &[u8]) -> Result<Vec<u8>, KeyError> {
        self.request(OP_SIGN, base)
    }
}

/// Whether this build has an agent transport ([`XpcAgent`], macOS only). Without one, `pp enrol
/// --key=enclave` refuses before it touches the config directory (review CR 6).
pub const HAS_AGENT_TRANSPORT: bool = cfg!(target_os = "macos");

/// The transport to the Secure Enclave key: [`XpcAgent`] on macOS, `UnsupportedAgent` elsewhere.
pub fn enclave_transport() -> Box<dyn AgentTransport> {
    #[cfg(target_os = "macos")]
    {
        Box::new(XpcAgent::new())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Box::new(pp_sign::UnsupportedAgent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_status_maps_every_shim_status_to_the_plans_key_error() {
        let bytes = vec![1u8, 2, 3];
        assert_eq!(map_status(0, bytes.clone()), Ok(bytes));
        let cases = [
            (1, KeyError::AgentNoKey),
            (2, KeyError::AgentKeyExists),
            (3, KeyError::AgentRefused),
            (4, KeyError::AgentFailed),
            (100, KeyError::AgentUnavailable),
            (101, KeyError::AgentTimeout),
            (102, KeyError::AgentBadReply),
            (103, KeyError::AgentUnsupported),
            (104, KeyError::AgentBadReply),
            (5, KeyError::AgentBadReply),
            (-1, KeyError::AgentBadReply),
            (999, KeyError::AgentBadReply),
            (i32::MIN, KeyError::AgentBadReply),
        ];
        for (status, want) in cases {
            assert_eq!(map_status(status, vec![]), Err(want.clone()), "{status}");
            // Bytes beside a non-ok status are never passed on.
            assert_eq!(map_status(status, vec![9; 65]), Err(want), "{status}");
        }
    }

    #[test]
    fn the_status_constants_are_the_plans_numbers() {
        assert_eq!(
            [
                STATUS_OK,
                STATUS_NO_KEY,
                STATUS_KEY_EXISTS,
                STATUS_REFUSED,
                STATUS_FAILED,
                STATUS_UNAVAILABLE,
                STATUS_TIMEOUT,
                STATUS_BAD_REPLY,
                STATUS_UNSUPPORTED,
                STATUS_BAD_ARGUMENT
            ],
            [0, 1, 2, 3, 4, 100, 101, 102, 103, 104]
        );
        assert_eq!([OP_PUBLIC_KEY, OP_CREATE_KEY, OP_SIGN], [1, 2, 3]);
        assert_eq!(MAX_INPUT, 4096);
        assert_eq!(AGENT_TIMEOUT_MS, 10_000);
    }

    fn point() -> Vec<u8> {
        let mut p = vec![4u8];
        p.extend([0x11; 64]);
        p
    }

    #[test]
    fn map_reply_passes_the_statuses_each_operation_can_answer() {
        assert_eq!(map_reply(OP_PUBLIC_KEY, 0, point()), Ok(point()));
        assert_eq!(map_reply(OP_CREATE_KEY, 0, point()), Ok(point()));
        assert_eq!(map_reply(OP_SIGN, 0, vec![5; 64]), Ok(vec![5; 64]));
        let ok = [
            (OP_PUBLIC_KEY, 1, KeyError::AgentNoKey),
            (OP_PUBLIC_KEY, 4, KeyError::AgentFailed),
            (OP_CREATE_KEY, 2, KeyError::AgentKeyExists),
            (OP_CREATE_KEY, 4, KeyError::AgentFailed),
            (OP_SIGN, 1, KeyError::AgentNoKey),
            (OP_SIGN, 3, KeyError::AgentRefused),
            (OP_SIGN, 4, KeyError::AgentFailed),
        ];
        for (op, status, want) in ok {
            assert_eq!(
                map_reply(op, status, vec![]),
                Err(want),
                "op {op} status {status}"
            );
        }
        // The shim's own statuses mean the same for every operation.
        for op in [OP_PUBLIC_KEY, OP_CREATE_KEY, OP_SIGN] {
            for (status, want) in [
                (100, KeyError::AgentUnavailable),
                (101, KeyError::AgentTimeout),
                (102, KeyError::AgentBadReply),
                (103, KeyError::AgentUnsupported),
                (104, KeyError::AgentBadReply),
            ] {
                assert_eq!(
                    map_reply(op, status, vec![]),
                    Err(want),
                    "op {op} status {status}"
                );
            }
        }
    }

    #[test]
    fn map_reply_refuses_a_status_that_makes_no_sense_for_the_operation() {
        for (op, status) in [
            (OP_PUBLIC_KEY, 2),
            (OP_PUBLIC_KEY, 3),
            (OP_CREATE_KEY, 1),
            (OP_CREATE_KEY, 3),
            (OP_SIGN, 2),
        ] {
            assert_eq!(
                map_reply(op, status, vec![]),
                Err(KeyError::AgentBadReply),
                "op {op} status {status}"
            );
        }
    }

    #[test]
    fn map_reply_refuses_unknown_statuses_and_operations() {
        for op in [OP_PUBLIC_KEY, OP_CREATE_KEY, OP_SIGN] {
            for status in [5, 99, 105, -1, 999, i32::MAX] {
                assert_eq!(
                    map_reply(op, status, vec![]),
                    Err(KeyError::AgentBadReply),
                    "op {op} status {status}"
                );
            }
        }
        for op in [0, 4, u32::MAX] {
            for (status, out) in [(0, point()), (0, vec![5; 64]), (1, vec![]), (100, vec![])] {
                assert_eq!(
                    map_reply(op, status, out),
                    Err(KeyError::AgentBadReply),
                    "op {op} status {status}"
                );
            }
        }
    }

    #[test]
    fn map_reply_refuses_an_ok_payload_of_the_wrong_length() {
        for op in [OP_PUBLIC_KEY, OP_CREATE_KEY] {
            for len in [0, 1, 33, 64, 66, 128] {
                assert_eq!(
                    map_reply(op, 0, vec![4; len]),
                    Err(KeyError::AgentBadReply),
                    "op {op} len {len}"
                );
            }
        }
        for len in [0, 1, 63, 65, 70, 72, 128] {
            assert_eq!(
                map_reply(OP_SIGN, 0, vec![5; len]),
                Err(KeyError::AgentBadReply),
                "len {len}"
            );
        }
    }

    #[cfg(not(feature = "test-agent"))]
    #[test]
    fn the_shipped_build_pins_dev_papers_please_pp_agent_and_its_mach_service() {
        assert_eq!(
            SERVICE.to_str(),
            Ok("U8Q784665S.dev.papers-please.pp-agent.xpc")
        );
        assert_eq!(
            AGENT_REQUIREMENT.to_str(),
            Ok(
                "anchor apple generic and identifier \"dev.papers-please.pp-agent\" and certificate leaf[subject.OU] = \"U8Q784665S\" and ! entitlement[\"com.apple.security.get-task-allow\"] exists and ! entitlement[\"com.apple.security.cs.allow-dyld-environment-variables\"] exists and ! entitlement[\"com.apple.security.cs.disable-library-validation\"] exists"
            )
        );
    }

    #[cfg(feature = "test-agent")]
    #[test]
    fn the_test_agent_build_pins_the_test_identity() {
        assert_eq!(
            SERVICE.to_str(),
            Ok("U8Q784665S.dev.papers-please.pp-agent.test.xpc")
        );
        assert_eq!(
            AGENT_REQUIREMENT.to_str(),
            Ok(
                "anchor apple generic and identifier \"dev.papers-please.pp-agent.test\" and certificate leaf[subject.OU] = \"U8Q784665S\" and ! entitlement[\"com.apple.security.get-task-allow\"] exists and ! entitlement[\"com.apple.security.cs.allow-dyld-environment-variables\"] exists and ! entitlement[\"com.apple.security.cs.disable-library-validation\"] exists"
            )
        );
    }

    /// The requirement compiles with `csreq -r- -t` (§2.2). A `test-agent` build checks both
    /// forms; a build without the feature (the `cargo test -p pp-cli --lib` gate, D29) holds no
    /// test name and checks the shipped one.
    #[cfg(target_os = "macos")]
    #[test]
    fn both_requirement_constants_compile_with_csreq() {
        use std::io::Write as _;
        let this = AGENT_REQUIREMENT.to_str().expect("ASCII");
        #[allow(unused_mut)]
        let mut forms = vec![this.to_owned()];
        #[cfg(feature = "test-agent")]
        forms.push(this.replace("pp-agent.test\"", "pp-agent\""));
        assert!(
            forms
                .iter()
                .all(|f| f.contains("identifier \"dev.papers-please.pp-agent"))
        );
        for req in &forms {
            let mut child = std::process::Command::new("/usr/bin/csreq")
                .args(["-r-", "-t"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("csreq runs");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(req.as_bytes())
                .expect("write");
            let out = child.wait_with_output().expect("csreq ends");
            assert!(
                out.status.success(),
                "{req}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        // The check can fail: a form the language refuses (§5).
        let mut child = std::process::Command::new("/usr/bin/csreq")
            .args(["-r-", "-t"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("csreq runs");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(b"anchor apple generic and not entitlement[\"x\"] exists")
            .expect("write");
        assert!(!child.wait().expect("csreq ends").success());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn enclave_transport_is_unsupported_agent() {
        let t = enclave_transport();
        assert_eq!(t.public_key(), Err(KeyError::AgentUnsupported));
        assert_eq!(t.create_key(), Err(KeyError::AgentUnsupported));
        assert_eq!(t.sign(b"x"), Err(KeyError::AgentUnsupported));
    }

    #[cfg(target_os = "macos")]
    mod xpc {
        use super::*;
        use std::ffi::CStr;
        use std::sync::Mutex;

        type Seen = (u32, String, String, Vec<u8>, u32);
        static SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
        static ANSWER: Mutex<Option<(i32, Vec<u8>)>> = Mutex::new(None);
        /// The fake keeps global state: one test at a time.
        static ONE: Mutex<()> = Mutex::new(());

        fn fake(
            op: u32,
            service: &CStr,
            requirement: &CStr,
            input: &[u8],
            timeout_ms: u32,
        ) -> (i32, Vec<u8>) {
            SEEN.lock().expect("seen").push((
                op,
                service.to_string_lossy().into_owned(),
                requirement.to_string_lossy().into_owned(),
                input.to_vec(),
                timeout_ms,
            ));
            ANSWER
                .lock()
                .expect("answer")
                .clone()
                .unwrap_or((100, vec![]))
        }

        fn answer(status: i32, out: Vec<u8>) {
            *ANSWER.lock().expect("answer") = Some((status, out));
            SEEN.lock().expect("seen").clear();
        }

        fn seen() -> Vec<Seen> {
            SEEN.lock().expect("seen").clone()
        }

        #[test]
        fn xpc_agent_sends_each_operation_to_the_pinned_service_and_requirement() {
            let _one = ONE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let agent = XpcAgent { call: fake };
            let svc = SERVICE.to_string_lossy().into_owned();
            let req = AGENT_REQUIREMENT.to_string_lossy().into_owned();

            answer(0, point());
            assert_eq!(agent.public_key(), Ok(point()));
            assert_eq!(seen(), vec![(1, svc.clone(), req.clone(), vec![], 10_000)]);

            answer(0, point());
            assert_eq!(agent.create_key(), Ok(point()));
            assert_eq!(seen(), vec![(2, svc.clone(), req.clone(), vec![], 10_000)]);

            answer(0, vec![5; 64]);
            assert_eq!(agent.sign(b"the base"), Ok(vec![5; 64]));
            assert_eq!(seen(), vec![(3, svc, req, b"the base".to_vec(), 10_000)]);
        }

        #[test]
        fn xpc_agent_refuses_a_base_over_4096_bytes_without_calling_the_shim() {
            let _one = ONE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let agent = XpcAgent { call: fake };
            answer(0, vec![5; 64]);
            // A refusal of pp's own (review CR 5), not a malformed answer from the agent.
            assert_eq!(agent.sign(&[b'a'; 4097]), Err(KeyError::InvalidRequest));
            assert_eq!(seen(), Vec::<Seen>::new());
            assert_eq!(agent.sign(&[b'a'; 4096]), Ok(vec![5; 64]));
            assert_eq!(seen().len(), 1);
        }

        #[test]
        fn xpc_agent_maps_replies_in_the_context_of_the_operation() {
            let _one = ONE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let agent = XpcAgent { call: fake };
            answer(2, vec![]);
            assert_eq!(agent.sign(b"b"), Err(KeyError::AgentBadReply));
            assert_eq!(agent.public_key(), Err(KeyError::AgentBadReply));
            assert_eq!(agent.create_key(), Err(KeyError::AgentKeyExists));
            answer(0, vec![5; 64]);
            assert_eq!(agent.public_key(), Err(KeyError::AgentBadReply));
            answer(100, vec![]);
            assert_eq!(agent.public_key(), Err(KeyError::AgentUnavailable));
        }

        /// Only in `test-agent` builds: a build without the feature would ask the real agent's
        /// service (which refuses this unsigned binary anyway, K1).
        #[cfg(feature = "test-agent")]
        #[test]
        fn enclave_transport_is_the_xpc_agent_through_the_shim() {
            // An unreachable service (the test build's `.test` name is not registered, and an
            // installed agent refuses this unsigned binary) answers AgentUnavailable.
            let t = enclave_transport();
            assert_eq!(t.public_key(), Err(KeyError::AgentUnavailable));
        }
    }
}

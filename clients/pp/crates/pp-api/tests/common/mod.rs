// SPDX-License-Identifier: BUSL-1.1
//! Shared helpers for the pp-api tests: vectors, test keys, a settable clock and a scripted RNG.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use pp_core::binding::CoreBinding;
use pp_core::wire::WireBinding;
use pp_sign::{Clock, DeviceKey, Rng, RngError, SoftwareKey};
use serde_json::Value;

pub fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(name);
    let text = std::fs::read_to_string(&path).expect("vector file is readable");
    serde_json::from_str(&text).expect("vector file is JSON")
}

pub fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("string member {key}"))
}

/// The test key `id` ("test-key-1" …) from `signature.json`.
pub fn test_key(id: &str) -> Arc<SoftwareKey> {
    let v = load("signature.json");
    let k = v["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .find(|k| k["id"] == id)
        .unwrap_or_else(|| panic!("key {id}"));
    let der = base64::engine::general_purpose::STANDARD
        .decode(str_of(k, "pkcs8"))
        .expect("pkcs8 base64");
    Arc::new(SoftwareKey::from_pkcs8_der(&der).expect("vector key"))
}

pub fn public_key(key: &dyn DeviceKey) -> [u8; 65] {
    key.public_key()
}

/// A clock tests can move.
#[derive(Debug, Default)]
pub struct TestClock(AtomicU64);

impl TestClock {
    pub fn at(t: u64) -> Arc<TestClock> {
        Arc::new(TestClock(AtomicU64::new(t)))
    }
    pub fn set(&self, t: u64) {
        self.0.store(t, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_unix(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Hands out queued byte strings, then OS randomness.
#[derive(Debug, Default)]
pub struct QueueRng(Mutex<VecDeque<Vec<u8>>>);

impl QueueRng {
    pub fn new(items: Vec<Vec<u8>>) -> Arc<QueueRng> {
        Arc::new(QueueRng(Mutex::new(items.into())))
    }
    /// Always the same bytes (to provoke replays).
    pub fn push(&self, b: Vec<u8>) {
        self.0.lock().expect("lock").push_back(b);
    }
}

impl Rng for QueueRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        match self.0.lock().expect("lock").pop_front() {
            Some(b) => {
                assert_eq!(b.len(), buf.len(), "queued RNG bytes have the asked length");
                buf.copy_from_slice(&b);
                Ok(())
            }
            None => pp_sign::OsRng.fill(buf),
        }
    }
}

/// The 16 nonce bytes of a base64url nonce.
pub fn nonce_bytes(nonce: &str) -> Vec<u8> {
    pp_core::wire::decode_b64url(nonce).expect("canonical nonce")
}

/// The `nonce` parameter of a `Signature-Input` value.
pub fn nonce_of(signature_input: &str) -> String {
    let start = signature_input.find("nonce=\"").expect("nonce") + 7;
    signature_input[start..start + 22].to_owned()
}

/// The main scenario binding of `wire/approvals.json`.
pub fn vector_binding() -> CoreBinding {
    let v = load("wire/approvals.json");
    let wb: WireBinding =
        serde_json::from_value(v["request"]["body"]["binding"].clone()).expect("binding");
    wb.into_core().expect("valid binding")
}

/// The vector binding rebound to `device_id` and `recipient_key`.
pub fn binding_for(device_id: &str, recipient_key: &[u8; 65]) -> CoreBinding {
    let mut input = vector_binding().to_input();
    input.device_id = device_id.to_owned();
    input.recipient_key = recipient_key.to_vec();
    CoreBinding::new(input).expect("valid binding")
}

pub const NOW: u64 = 1_795_510_800;

// SPDX-License-Identifier: BUSL-1.1
//! Shared helpers for the pp-sign integration tests: vector loading, hex, and deterministic fakes.

#![allow(dead_code)]

use std::cell::RefCell;
use std::path::PathBuf;

use pp_sign::{Clock, Rng, RngError};
use serde_json::Value;

pub fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(name);
    let text = std::fs::read_to_string(&path).expect("vector file is readable");
    serde_json::from_str(&text).expect("vector file is JSON")
}

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "even hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("string member {key}"))
}

pub struct FixedClock(pub u64);
impl Clock for FixedClock {
    fn now_unix(&self) -> u64 {
        self.0
    }
}

/// Hands out the queued byte strings in order; each `fill` must match the next one's length.
pub struct QueueRng(pub RefCell<Vec<Vec<u8>>>);
impl QueueRng {
    pub fn new(items: Vec<Vec<u8>>) -> Self {
        QueueRng(RefCell::new(items.into_iter().rev().collect()))
    }
}
impl Rng for QueueRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let next = self.0.borrow_mut().pop().ok_or(RngError)?;
        if next.len() != buf.len() {
            return Err(RngError);
        }
        buf.copy_from_slice(&next);
        Ok(())
    }
}

pub struct FailingRng;
impl Rng for FailingRng {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), RngError> {
        Err(RngError)
    }
}

/// The vector's test keys, by id: (pkcs8 DER, public key, device id).
pub fn vector_keys(v: &Value) -> Vec<(String, Vec<u8>, [u8; 65], String)> {
    use base64::Engine as _;
    v["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .map(|k| {
            let der = base64::engine::general_purpose::STANDARD
                .decode(str_of(k, "pkcs8"))
                .expect("pkcs8 base64");
            let pk: [u8; 65] = hex(str_of(k, "publicKey")).try_into().expect("65 bytes");
            (
                str_of(k, "id").to_string(),
                der,
                pk,
                str_of(k, "deviceId").to_string(),
            )
        })
        .collect()
}

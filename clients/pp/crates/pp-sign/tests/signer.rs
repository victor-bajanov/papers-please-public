// SPDX-License-Identifier: BUSL-1.1
//! Signer properties: low-S, RFC 6979 determinism, and what the signer refuses.

mod common;

use common::{FailingRng, FixedClock, QueueRng, load, vector_keys};
use p256::ecdsa::Signature;
use pp_sign::{DeviceKey, KeyError, OsRng, SoftwareKey, sign_request};

fn keys() -> Vec<SoftwareKey> {
    let v = load("signature.json");
    vector_keys(&v)
        .into_iter()
        .map(|k| SoftwareKey::from_pkcs8_der(&k.1).expect("vector key"))
        .collect()
}

#[test]
fn signatures_are_low_s() {
    let mut high_before_normalising = 0;
    for key in keys() {
        for i in 0u32..64 {
            let msg = format!("message {i}");
            let sig = key.sign(msg.as_bytes()).expect("sign");
            let parsed = Signature::from_slice(&sig).expect("valid r||s");
            assert_eq!(parsed.normalize_s(), parsed, "s is low for message {i}");
            // Count how often plain RFC 6979 gives high S, to show normalisation is exercised.
            let raw: Signature = p256::ecdsa::signature::Signer::sign(
                &p256::ecdsa::SigningKey::from_slice(&key_scalar(&key)).expect("scalar"),
                msg.as_bytes(),
            );
            if raw.normalize_s() != raw {
                high_before_normalising += 1;
            }
        }
    }
    assert!(
        high_before_normalising > 0,
        "the sample includes signatures that needed normalising"
    );
}

/// The private scalar of a vector key, from its PKCS#8 (test only).
fn key_scalar(key: &SoftwareKey) -> Vec<u8> {
    let v = load("signature.json");
    let found = vector_keys(&v)
        .into_iter()
        .find(|k| k.3 == key.device_id())
        .expect("vector key");
    let d = v["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .find(|k| k["id"].as_str() == Some(found.0.as_str()))
        .expect("key")["d"]
        .as_str()
        .expect("d")
        .to_string();
    common::hex(&d)
}

#[test]
fn the_same_key_and_message_sign_identically_rfc_6979() {
    for key in keys() {
        let a = key.sign(b"same message").expect("sign");
        let b = key.sign(b"same message").expect("sign");
        assert_eq!(a, b);
        let c = key.sign(b"other message").expect("sign");
        assert_ne!(a, c);
    }
}

#[test]
fn sign_request_with_fixed_clock_and_nonce_is_deterministic() {
    let key = &keys()[0];
    let sign = || {
        sign_request(
            key,
            &FixedClock(1_795_510_800),
            &QueueRng::new(vec![vec![7u8; 16]]),
            "POST",
            "approve-test.invalid",
            "/device/v1/hello",
            b"{}",
        )
        .expect("sign")
    };
    assert_eq!(sign(), sign());
}

#[test]
fn the_signer_refuses_a_method_other_than_post() {
    let key = &keys()[0];
    for m in ["GET", "post", "PUT", ""] {
        assert_eq!(
            sign_request(
                key,
                &FixedClock(1),
                &OsRng,
                m,
                "approve-test.invalid",
                "/device/v1/hello",
                b"{}"
            ),
            Err(KeyError::InvalidRequest),
            "{m}"
        );
    }
}

#[test]
fn the_signer_refuses_a_path_other_than_the_seven_targets() {
    let key = &keys()[0];
    for p in [
        "/device/v1//approvals",
        "/device/v1/%61pprovals",
        "/device/v1/approvals/",
        "/device/v1/approvals?x=1",
        "",
        "/",
    ] {
        assert_eq!(
            sign_request(
                key,
                &FixedClock(1),
                &OsRng,
                "POST",
                "approve-test.invalid",
                p,
                b"{}"
            ),
            Err(KeyError::InvalidRequest),
            "{p}"
        );
    }
}

#[test]
fn the_signer_refuses_a_non_canonical_authority() {
    let key = &keys()[0];
    for a in [
        "",
        "Approve-Test.invalid",
        "approve-test.invalid:443",
        "approve test.invalid",
        "approve-test.invalid/x",
        "user@approve-test.invalid",
        "approve-test.invalid\n",
    ] {
        assert_eq!(
            sign_request(
                key,
                &FixedClock(1),
                &OsRng,
                "POST",
                a,
                "/device/v1/hello",
                b"{}"
            ),
            Err(KeyError::InvalidRequest),
            "{a:?}"
        );
    }
    assert!(
        sign_request(
            key,
            &FixedClock(1),
            &OsRng,
            "POST",
            "127.0.0.1:8787",
            "/device/v1/hello",
            b"{}"
        )
        .is_ok()
    );
}

#[test]
fn an_rng_failure_is_an_error_not_a_panic() {
    let key = &keys()[0];
    assert_eq!(
        sign_request(
            key,
            &FixedClock(1),
            &FailingRng,
            "POST",
            "approve-test.invalid",
            "/device/v1/hello",
            b"{}"
        ),
        Err(KeyError::Rng)
    );
}

#[test]
fn every_signature_input_has_a_fresh_22_character_nonce() {
    let key = &keys()[0];
    let mut seen = std::collections::HashSet::new();
    for _ in 0..32 {
        let s = sign_request(
            key,
            &FixedClock(1_795_510_800),
            &OsRng,
            "POST",
            "approve-test.invalid",
            "/device/v1/hello",
            b"{}",
        )
        .expect("sign");
        let nonce = s
            .signature_input
            .split("nonce=\"")
            .nth(1)
            .and_then(|x| x.split('"').next())
            .expect("nonce")
            .to_string();
        assert_eq!(nonce.len(), 22);
        assert!(seen.insert(nonce));
    }
}

// ---- Round 1 (C6 review) ----

/// A `DeviceKey` that breaks the trait contract in a configurable way.
struct EvilKey {
    inner: SoftwareKey,
    id: Option<String>,
    sig: Option<[u8; 64]>,
    high_s: bool,
}

impl DeviceKey for EvilKey {
    fn public_key(&self) -> [u8; 65] {
        self.inner.public_key()
    }
    fn device_id(&self) -> String {
        self.id.clone().unwrap_or_else(|| self.inner.device_id())
    }
    fn assurance(&self) -> pp_sign::Assurance {
        pp_sign::Assurance::Software
    }
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], KeyError> {
        if let Some(s) = self.sig {
            return Ok(s);
        }
        let low = self.inner.sign(message)?;
        if !self.high_s {
            return Ok(low);
        }
        let sig = Signature::from_slice(&low).expect("sig");
        let (r, s) = sig.split_scalars();
        let high = Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).expect("high");
        let mut out = [0u8; 64];
        out.copy_from_slice(&high.to_bytes());
        Ok(out)
    }
}

fn sign_with(key: &dyn DeviceKey) -> Result<pp_sign::SignedHeaders, KeyError> {
    sign_request(
        key,
        &FixedClock(1_795_510_800),
        &OsRng,
        "POST",
        "approve-test.invalid",
        "/device/v1/hello",
        b"{}",
    )
}

#[test]
fn the_signer_refuses_a_key_whose_device_id_does_not_match_its_public_key() {
    let evil = EvilKey {
        inner: keys().remove(0),
        id: Some("x\";alg=\"none".to_string()),
        sig: None,
        high_s: false,
    };
    assert_eq!(sign_with(&evil), Err(KeyError::Sign));
    let other = keys().remove(1).device_id();
    let evil = EvilKey {
        inner: keys().remove(0),
        id: Some(other),
        sig: None,
        high_s: false,
    };
    assert_eq!(sign_with(&evil), Err(KeyError::Sign));
}

#[test]
fn the_signer_refuses_a_malformed_out_of_range_or_high_s_signature_from_the_key() {
    for bad in [[0xffu8; 64], [0u8; 64]] {
        let evil = EvilKey {
            inner: keys().remove(0),
            id: None,
            sig: Some(bad),
            high_s: false,
        };
        assert_eq!(sign_with(&evil), Err(KeyError::Sign));
    }
    let evil = EvilKey {
        inner: keys().remove(0),
        id: None,
        sig: None,
        high_s: true,
    };
    assert_eq!(sign_with(&evil), Err(KeyError::Sign));
    // The same wrapper with no fault signs fine.
    let honest = EvilKey {
        inner: keys().remove(0),
        id: None,
        sig: None,
        high_s: false,
    };
    assert!(sign_with(&honest).is_ok());
}

#[test]
fn the_signer_refuses_loose_authorities() {
    let key = &keys()[0];
    for a in [
        "...",
        "-",
        "a..b",
        "h.invalid.",
        ".h.invalid",
        "-a.invalid",
        "a-.invalid",
        "[:::::]",
        "[1.2.3.4]",
        "[::0001]",
        "[::FFFF]",
        "[]",
        "h.invalid:80",
        "h.invalid:0",
        "h.invalid:65536",
        "h.invalid:",
        "h.invalid:+1",
        &format!("{}.invalid", "a".repeat(64)),
        &format!("{}a", "a.".repeat(127)),
    ] {
        assert_eq!(
            sign_request(
                key,
                &FixedClock(1),
                &OsRng,
                "POST",
                a,
                "/device/v1/hello",
                b"{}"
            ),
            Err(KeyError::InvalidRequest),
            "{a:?}"
        );
    }
    for a in [
        "approve-test.invalid",
        "127.0.0.1:8787",
        "[::1]:8787",
        "[::1]",
        "a.b-c.invalid:65535",
        "xn--bcher-kva.invalid",
    ] {
        assert!(
            sign_request(
                key,
                &FixedClock(1),
                &OsRng,
                "POST",
                a,
                "/device/v1/hello",
                b"{}"
            )
            .is_ok(),
            "{a:?}"
        );
    }
}

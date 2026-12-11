// SPDX-License-Identifier: BUSL-1.1
//! PROTOCOL.md §11.5 (card G1, plan E5): the server key id and the verifier of the server's
//! `release` signature. Unlike request signatures (§9), both S forms are accepted, because
//! WebCrypto does not normalise S and a response signature is never used as an identifier.

mod common;

use common::{hex, load, str_of};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use pp_sign::{KeyError, fingerprint, server_key_id, verify_server_signature};

fn key(seed: u8) -> (SigningKey, [u8; 65]) {
    let sk = SigningKey::from_slice(&[seed; 32]).expect("scalar");
    let point = sk.verifying_key().to_sec1_point(false);
    let public: [u8; 65] = point.as_bytes().try_into().expect("65 bytes");
    (sk, public)
}

fn sign(sk: &SigningKey, message: &[u8]) -> [u8; 64] {
    let sig: Signature = sk.sign(message);
    sig.to_bytes().into()
}

/// `n − s` for a 32-byte big-endian `s` (the other S form of the same signature).
fn negate_s(sig: &[u8; 64]) -> [u8; 64] {
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    let mut out = *sig;
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(N[i]) - i16::from(sig[32 + i]) - borrow;
        borrow = i16::from(d < 0);
        out[32 + i] = u8::try_from(d.rem_euclid(256)).expect("byte");
    }
    out
}

#[test]
fn a_signature_by_the_pinned_key_verifies_and_anything_else_does_not() {
    let (sk, public) = key(7);
    let (other_sk, other_public) = key(9);
    let message = b"papers-please release message";
    let sig = sign(&sk, message);
    assert!(verify_server_signature(&public, message, &sig));
    assert!(!verify_server_signature(&other_public, message, &sig));
    assert!(!verify_server_signature(
        &public,
        message,
        &sign(&other_sk, message)
    ));
    assert!(!verify_server_signature(
        &public,
        b"papers-please release messagE",
        &sig
    ));
    let mut flipped = sig;
    flipped[10] ^= 1;
    assert!(!verify_server_signature(&public, message, &flipped));
}

#[test]
fn both_s_forms_verify_for_the_server_signature() {
    let (sk, public) = key(7);
    for i in 0..16u8 {
        let message = [i; 9];
        let sig = sign(&sk, &message);
        let other = negate_s(&sig);
        assert_ne!(sig, other);
        assert!(verify_server_signature(&public, &message, &sig), "{i}");
        assert!(verify_server_signature(&public, &message, &other), "{i}");
    }
}

#[test]
fn out_of_range_or_wrongly_sized_signatures_are_refused_without_panicking() {
    let (sk, public) = key(7);
    let message = b"m";
    let sig = sign(&sk, message);
    let n = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    let mut cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        sig[..63].to_vec(),
        [&sig[..], &[0u8]].concat(),
        [&[0u8; 32][..], &sig[32..]].concat(),
        [&sig[..32], &[0u8; 32][..]].concat(),
        [&n[..], &sig[32..]].concat(),
        [&sig[..32], &n[..]].concat(),
        vec![0xff; 64],
    ];
    cases.push(public.to_vec());
    for c in cases {
        assert!(!verify_server_signature(&public, message, &c), "{c:?}");
    }
    // A public key that is not a point never verifies.
    let mut bad = public;
    bad[64] ^= 1;
    assert!(!verify_server_signature(&bad, message, &sig));
}

#[test]
fn the_server_key_id_is_pps_and_the_base64url_sha256_of_the_point() {
    let (_, public) = key(7);
    let id = server_key_id(&public).expect("id");
    assert!(id.starts_with("pps_"), "{id}");
    assert_eq!(id.len(), 47);
    assert_eq!(&id[4..], &pp_sign::device_id(&public).expect("id")[4..]);
    assert_eq!(
        server_key_id(&public[..64]),
        Err(KeyError::InvalidPublicKey)
    );
    assert!(fingerprint(&public).is_ok());
}

#[test]
fn release_signature_vectors_verify_with_the_pinned_test_server_key() {
    let v = load("release-signature.json");
    let server = &v["serverKey"];
    let public: [u8; 65] = hex(str_of(server, "publicKey"))
        .try_into()
        .expect("65 bytes");
    assert_eq!(
        server_key_id(&public).expect("id"),
        str_of(server, "serverKeyId")
    );
    assert_eq!(
        fingerprint(&public).expect("fp"),
        str_of(server, "fingerprint")
    );
    let cases = v["signatures"].as_array().expect("signatures");
    assert!(cases.len() >= 10);
    for c in cases {
        let name = str_of(c, "name");
        let key: [u8; 65] = hex(str_of(c, "publicKey")).try_into().expect("65 bytes");
        let message = hex(str_of(c, "messageHex"));
        let sig = hex(str_of(c, "signatureHex"));
        let want = c["valid"].as_bool().expect("valid");
        assert_eq!(
            verify_server_signature(&key, &message, &sig),
            want,
            "{name}"
        );
    }
}

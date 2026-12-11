// SPDX-License-Identifier: BUSL-1.1
//! PROTOCOL.md §5: device id and fingerprint, against `testdata/device-id.json`.

mod common;

use common::{hex, load, str_of};
use pp_sign::{KeyError, device_id, fingerprint, validate_public_key};

#[test]
fn device_id_vectors_reproduce_id_and_fingerprint() {
    let v = load("device-id.json");
    let cases = v["cases"].as_array().expect("cases");
    let mut valid = 0;
    let mut refused = 0;
    for case in cases {
        let name = str_of(case, "name");
        let pk = hex(str_of(case, "publicKey"));
        if case["refused"].as_bool() == Some(true) {
            assert_eq!(
                validate_public_key(&pk),
                Err(KeyError::InvalidPublicKey),
                "{name}"
            );
            assert_eq!(device_id(&pk), Err(KeyError::InvalidPublicKey), "{name}");
            assert_eq!(fingerprint(&pk), Err(KeyError::InvalidPublicKey), "{name}");
            refused += 1;
        } else {
            assert_eq!(validate_public_key(&pk).map(|p| p.to_vec()), Ok(pk.clone()));
            let id = device_id(&pk).expect(name);
            assert_eq!(id, str_of(case, "deviceId"), "{name}");
            assert_eq!(id.len(), 47, "{name}");
            assert_eq!(
                fingerprint(&pk).expect(name),
                str_of(case, "fingerprint"),
                "{name}"
            );
            valid += 1;
        }
    }
    assert_eq!(valid + refused, cases.len(), "every case consumed");
    assert_eq!((valid, refused), (4, 6), "PROTOCOL.md §5 counts");
}

#[test]
fn an_empty_or_overlong_public_key_is_refused() {
    assert_eq!(device_id(&[]), Err(KeyError::InvalidPublicKey));
    assert_eq!(device_id(&[4u8; 66]), Err(KeyError::InvalidPublicKey));
    assert_eq!(device_id(&[4u8; 1]), Err(KeyError::InvalidPublicKey));
}

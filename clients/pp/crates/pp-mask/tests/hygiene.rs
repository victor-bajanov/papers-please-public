// SPDX-License-Identifier: BUSL-1.1
//! Secret hygiene: refusal of short values, redacted Debug, zeroized storage.

use pp_mask::{MaskError, Masker, test_hooks};

const TOKEN: &[u8] = b"ghp_R3alLyS3cretT0kenValue0123456789";

#[test]
fn masker_refuses_a_7_byte_value() {
    let err = Masker::new(&[TOKEN, b"1234567"]).unwrap_err();
    assert_eq!(err, MaskError::TooShort { index: 1 });
    assert!(!err.to_string().contains("1234567"));
    assert!(Masker::new(&[b"12345678"]).is_ok());
}

#[test]
fn masker_refuses_an_empty_value() {
    assert_eq!(
        Masker::new(&[b""]).unwrap_err(),
        MaskError::TooShort { index: 0 }
    );
}

#[test]
fn debug_of_masker_and_mask_stream_never_contains_a_value() {
    let m = Masker::new(&[TOKEN]).unwrap();
    let mut s = m.stream();
    let mut out = Vec::new();
    s.push(b"ghp_R3alLyS3cr", &mut out); // a held partial prefix
    let hex: String = TOKEN.iter().map(|b| format!("{b:02x}")).collect();
    for text in [
        format!("{m:?}"),
        format!("{m:#?}"),
        format!("{s:?}"),
        format!("{s:#?}"),
    ] {
        assert!(text.contains("<redacted>"), "{text}");
        assert!(!text.contains("ghp_"), "{text}");
        assert!(!text.contains("R3al"), "{text}");
        assert!(!text.contains(&hex[..8]), "{text}");
        assert!(!text.contains("103"), "{text}"); // 'g' as a decimal byte
    }
}

#[test]
fn dropping_a_masker_zeroizes_pattern_storage() {
    let mut m = Masker::new(&[TOKEN, b"another-secret-value"]).unwrap();
    let before = test_hooks::storage(&m);
    assert!(before.bytes > 0);
    assert!(before.nonzero > 0, "storage holds pattern-derived bytes");
    // The same routine that `Drop` runs.
    test_hooks::wipe(&mut m);
    let after = test_hooks::storage(&m);
    assert_eq!(
        after.nonzero, 0,
        "every byte of pattern storage is zero after the wipe"
    );
}

#[test]
fn finishing_a_stream_zeroizes_its_held_bytes() {
    let m = Masker::new(&[TOKEN]).unwrap();
    let mut s = m.stream();
    let mut out = Vec::new();
    s.push(b"ghp_R3alLyS3cr", &mut out);
    assert!(test_hooks::held_nonzero(&s) > 0);
    test_hooks::wipe_stream(&mut s);
    assert_eq!(test_hooks::held_nonzero(&s), 0);
}

#[test]
fn mask_error_display_is_a_fixed_string() {
    assert_eq!(
        MaskError::TooShort { index: 3 }.to_string(),
        "released value 3 is shorter than 8 bytes and cannot be masked"
    );
    assert_eq!(
        MaskError::TooLarge.to_string(),
        "released values are too large to mask"
    );
}

#[test]
fn a_set_just_over_the_pattern_budget_is_refused_and_one_just_under_is_accepted() {
    use pp_mask::MAX_PATTERN_BYTES;
    let make = |i: usize| -> Vec<u8> {
        let mut v = format!("value-{i:04}-").into_bytes();
        v.resize(32 * 1024, b'A' + (i % 26) as u8);
        v
    };
    let mut values: Vec<Vec<u8>> = Vec::new();
    loop {
        values.push(make(values.len()));
        let refs: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
        if test_hooks::pattern_bytes(&refs) > MAX_PATTERN_BYTES {
            break;
        }
    }
    let refs: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
    assert_eq!(Masker::new(&refs).unwrap_err(), MaskError::TooLarge);
    assert!(Masker::new(&refs[..refs.len() - 1]).is_ok());
}

#[test]
fn a_huge_value_is_refused_before_its_forms_are_built() {
    let huge = vec![b'x'; 64 << 20];
    let t = std::time::Instant::now();
    assert_eq!(
        Masker::new(&[huge.as_slice()]).unwrap_err(),
        MaskError::TooLarge
    );
    assert!(t.elapsed().as_secs_f64() < 1.0, "took {:?}", t.elapsed());
}

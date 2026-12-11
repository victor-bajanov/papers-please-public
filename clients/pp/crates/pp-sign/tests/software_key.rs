// SPDX-License-Identifier: BUSL-1.1
//! The software key file (plan Q18, §13.2): created 0600 with O_EXCL, never overwritten, refused when group or
//! other may access it or when it belongs to someone else, and never printed.

mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use common::{FailingRng, load, vector_keys};
use pp_sign::{Assurance, DeviceKey, KeyError, OsRng, SoftwareKey, device_id};

fn my_uid(dir: &tempfile::TempDir) -> u32 {
    fs::metadata(dir.path()).expect("tempdir").uid()
}

#[test]
fn software_key_file_is_created_0600_and_refused_at_0640_and_0604() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = my_uid(&dir);
    let path = dir.path().join("device-key.p256");
    let created = SoftwareKey::create(&path, &OsRng).expect("create");
    let meta = fs::metadata(&path).expect("metadata");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert!(meta.is_file());

    let loaded = SoftwareKey::load(&path, uid).expect("load at 0600");
    assert_eq!(loaded.public_key(), created.public_key());
    assert_eq!(loaded.device_id(), created.device_id());
    assert_eq!(
        loaded.device_id(),
        device_id(&created.public_key()).expect("id")
    );
    assert_eq!(loaded.assurance(), Assurance::Software);

    for mode in [
        0o640, 0o604, 0o644, 0o660, 0o606, 0o610, 0o601, 0o700, 0o400,
    ] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
        let got = SoftwareKey::load(&path, uid);
        if mode & 0o077 != 0 {
            assert_eq!(got.err(), Some(KeyError::InsecurePermissions), "{mode:o}");
        } else {
            assert!(got.is_ok(), "{mode:o} has no group or other access");
        }
    }
}

#[test]
fn a_key_file_owned_by_another_user_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = my_uid(&dir);
    let path = dir.path().join("device-key.p256");
    SoftwareKey::create(&path, &OsRng).expect("create");
    assert_eq!(
        SoftwareKey::load(&path, uid.wrapping_add(1)).err(),
        Some(KeyError::WrongOwner)
    );
}

#[test]
fn an_existing_key_file_is_never_overwritten() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("device-key.p256");
    SoftwareKey::create(&path, &OsRng).expect("create");
    let before = fs::read(&path).expect("read");
    assert_eq!(
        SoftwareKey::create(&path, &OsRng).err(),
        Some(KeyError::KeyFileExists)
    );
    assert_eq!(fs::read(&path).expect("read"), before);

    // Also a file that is not a key, and a dangling symlink in its place.
    let other = dir.path().join("other");
    fs::write(&other, b"not a key").expect("write");
    assert_eq!(
        SoftwareKey::create(&other, &OsRng).err(),
        Some(KeyError::KeyFileExists)
    );
    assert_eq!(fs::read(&other).expect("read"), b"not a key");
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(dir.path().join("target-does-not-exist"), &link).expect("symlink");
    assert_eq!(
        SoftwareKey::create(&link, &OsRng).err(),
        Some(KeyError::KeyFileExists)
    );
    assert!(!dir.path().join("target-does-not-exist").exists());
}

#[test]
fn an_rng_failure_while_creating_leaves_no_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("device-key.p256");
    assert_eq!(
        SoftwareKey::create(&path, &FailingRng).err(),
        Some(KeyError::Rng)
    );
    assert!(!path.exists());
}

#[test]
fn a_symlink_to_a_key_file_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = my_uid(&dir);
    let real = dir.path().join("real");
    SoftwareKey::create(&real, &OsRng).expect("create");
    let link = dir.path().join("device-key.p256");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    assert_eq!(
        SoftwareKey::load(&link, uid).err(),
        Some(KeyError::NotARegularFile)
    );
}

#[test]
fn a_directory_or_missing_file_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = my_uid(&dir);
    assert_eq!(
        SoftwareKey::load(dir.path(), uid).err(),
        Some(KeyError::NotARegularFile)
    );
    assert!(matches!(
        SoftwareKey::load(&dir.path().join("missing"), uid).err(),
        Some(KeyError::Io(std::io::ErrorKind::NotFound))
    ));
}

#[test]
fn a_malformed_key_file_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = my_uid(&dir);
    let v = load("signature.json");
    let good = v["keys"][0]["pkcs8"].as_str().expect("pkcs8").to_string();
    let bad: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"\n".to_vec(),
        b"not base64!\n".to_vec(),
        format!("{good}\n\n").into_bytes(),
        format!(" {good}\n").into_bytes(),
        format!("{}\n", &good[..good.len() - 4]).into_bytes(),
        b"AAAA\n".to_vec(),
        vec![b'A'; 1 << 20],
    ];
    for (i, content) in bad.iter().enumerate() {
        let path = dir.path().join(format!("k{i}"));
        fs::write(&path, content).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(
            SoftwareKey::load(&path, uid).err(),
            Some(KeyError::MalformedKeyFile),
            "case {i}"
        );
    }
    // The vector's PKCS#8, with and without the trailing newline, loads.
    for content in [format!("{good}\n"), good.clone()] {
        let path = dir.path().join("ok");
        let _ = fs::remove_file(&path);
        fs::write(&path, content).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        let key = SoftwareKey::load(&path, uid).expect("vector key loads");
        assert_eq!(
            key.device_id(),
            v["keys"][0]["deviceId"].as_str().expect("id")
        );
    }
}

#[test]
fn debug_of_software_key_prints_no_key_material() {
    let v = load("signature.json");
    for (i, k) in vector_keys(&v).into_iter().enumerate() {
        let key = SoftwareKey::from_pkcs8_der(&k.1).expect("key");
        let dbg = format!("{key:?}");
        let alt = format!("{key:#?}");
        let d = v["keys"][i]["d"].as_str().expect("d");
        let pkcs8 = v["keys"][i]["pkcs8"].as_str().expect("pkcs8");
        for out in [&dbg, &alt] {
            assert!(out.contains("<redacted>"), "{out}");
            assert!(!out.to_lowercase().contains(d), "{out}");
            assert!(!out.contains(&pkcs8[pkcs8.len() - 40..]), "{out}");
            assert!(!out.contains('['), "no byte-array dump: {out}");
        }
        assert!(dbg.contains(&k.3), "shows the public device id");
    }
}

#[test]
fn a_freshly_created_key_signs_verifiably() {
    use p256::ecdsa::signature::Verifier as _;
    let dir = tempfile::tempdir().expect("tempdir");
    let key = SoftwareKey::create(&dir.path().join("k"), &OsRng).expect("create");
    let sig = key.sign(b"hello").expect("sign");
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public_key()).expect("vk");
    let sig = p256::ecdsa::Signature::from_slice(&sig).expect("sig");
    assert!(vk.verify(b"hello", &sig).is_ok());
}

#[test]
fn the_private_scalar_is_zeroized_on_drop() {
    // SoftwareKey holds the scalar only in p256's SigningKey, which zeroizes it on drop.
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<p256::ecdsa::SigningKey>();
    assert_zeroize_on_drop::<SoftwareKey>();
}

#[test]
fn assurance_wire_strings() {
    assert_eq!(Assurance::EnclaveAppBound.as_str(), "enclave-app-bound");
    assert_eq!(Assurance::Tpm.as_str(), "tpm");
    assert_eq!(Assurance::Software.as_str(), "software");
}

// ---- Round 1 (C6 review) ----

#[test]
fn a_fifo_at_the_key_path_is_refused_without_blocking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = my_uid(&dir);
    let fifo = dir.path().join("device-key.p256");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(status.success());
    let (tx, rx) = std::sync::mpsc::channel();
    let path = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(SoftwareKey::load(&path, uid).err());
    });
    let got = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("load returned instead of blocking on the FIFO");
    assert_eq!(got, Some(KeyError::NotARegularFile));
}

#[test]
fn a_key_file_at_the_size_limit_is_refused_without_panicking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = my_uid(&dir);
    for content in [
        "A".repeat(1024),
        format!("{}\n", "A".repeat(1023)),
        format!("{}\n", "A".repeat(1024)),
        format!("{}==\n", "A".repeat(1018)),
    ] {
        let path = dir.path().join("k");
        let _ = fs::remove_file(&path);
        fs::write(&path, &content).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(
            SoftwareKey::load(&path, uid).err(),
            Some(KeyError::MalformedKeyFile),
            "{}",
            content.len()
        );
    }
}

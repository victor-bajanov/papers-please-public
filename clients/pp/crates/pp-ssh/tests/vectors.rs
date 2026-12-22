// SPDX-License-Identifier: BUSL-1.1
//! Reproduces `testdata/sign-request.json` (PROTOCOL.md §6.4, plan SB10) and the key, data and
//! fingerprint parts of `testdata/ssh-agent.json`, and pins the armoured SSHSIG layout against
//! OpenSSH's own `ed25519.sig` vector (copied unchanged into the contract's test vectors).

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pp_core::b64::decode_b64url;
use pp_ssh::binds::Bind;
use pp_ssh::keys::{self, KeyType, PublicKey};
use pp_ssh::request::{Detail, Repo, SIGN_REQUEST_DOMAIN, SignRequest};
use pp_ssh::sshsig::{self, HashAlg};
use serde_json::Value;

fn vectors(name: &str) -> Value {
    let path = format!("{}/../../testdata/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let v: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(v["spdx"], "Apache-2.0", "{name} carries its licence");
    v
}

/// A file of OpenSSH's sshsig test data, as copied into the contract's test vectors.
fn openssh(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../../../packages/contract/test/vectors/openssh/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn b64u(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not a string: {v}"));
    decode_b64url(s).unwrap_or_else(|| panic!("not canonical base64url: {s}"))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn str_of(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

fn binds_of(v: &Value) -> Vec<Bind> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|b| Bind {
            host_key: b64u(&b["hostKey"]),
            session_id: b64u(&b["sessionId"]),
            signature: b64u(&b["signature"]),
            forwarding: b["forwarding"].as_bool().unwrap(),
        })
        .collect()
}

fn sign_request(s: &Value) -> SignRequest {
    let detail = match s["purpose"].as_str().unwrap() {
        "login" => Detail::Login {
            binds: binds_of(&s["login"]["binds"]),
        },
        // hash-only (SB28a): no message
        "sshsig" if s["sshsig"].get("message").is_none() => Detail::SshsigHash {
            binds: s["sshsig"].get("binds").map(binds_of).unwrap_or_default(),
        },
        "sshsig" => Detail::Sshsig {
            message: b64u(&s["sshsig"]["message"]),
            repo: s["sshsig"].get("repo").map(|r| Repo {
                root: str_of(&r["root"]),
                origin: r.get("origin").map(str_of),
            }),
        },
        other => panic!("unknown purpose {other}"),
    };
    SignRequest {
        entry_ref: str_of(&s["entryRef"]),
        entry_version: s.get("entryVersion").map(str_of),
        public_key: b64u(&s["publicKey"]),
        algorithm: str_of(&s["algorithm"]),
        data: b64u(&s["data"]),
        detail,
    }
}

#[test]
fn the_digests_of_sign_request_json_reproduce() {
    let v = vectors("sign-request.json");
    let device_id = v["deviceId"].as_str().unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let req = sign_request(&case["sign"]);
        assert_eq!(req.purpose(), case["sign"]["purpose"], "case {name}");
        let bytes = req.canonical_bytes(device_id).unwrap();
        assert_eq!(
            hex(&bytes),
            case["canonicalHex"].as_str().unwrap(),
            "case {name}"
        );
        assert_eq!(
            req.digest_hex(device_id).unwrap(),
            case["requestDigest"].as_str().unwrap(),
            "case {name}"
        );
    }
}

#[test]
fn the_canonical_bytes_start_with_the_domain_and_the_device_id() {
    let v = vectors("sign-request.json");
    let device_id = v["deviceId"].as_str().unwrap();
    let req = sign_request(&v["cases"][0]["sign"]);
    let bytes = req.canonical_bytes(device_id).unwrap();
    let mut prefix = Vec::new();
    prefix.extend_from_slice(&(SIGN_REQUEST_DOMAIN.len() as u32).to_be_bytes());
    prefix.extend_from_slice(SIGN_REQUEST_DOMAIN.as_bytes());
    prefix.extend_from_slice(&(device_id.len() as u32).to_be_bytes());
    prefix.extend_from_slice(device_id.as_bytes());
    assert!(bytes.starts_with(&prefix));
    // Another device gives another digest: a grant is for these bytes from this device only.
    let other = "ppd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert_ne!(
        req.digest_hex(device_id).unwrap(),
        req.digest_hex(other).unwrap()
    );
}

#[test]
fn a_device_id_outside_its_grammar_is_refused() {
    let v = vectors("sign-request.json");
    let req = sign_request(&v["cases"][0]["sign"]);
    for bad in [
        "",
        "ppd_",
        "ppx_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w",
    ] {
        assert!(req.canonical_bytes(bad).is_err(), "{bad:?}");
        assert!(req.digest_hex(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_derived_fingerprints_of_sign_request_json_reproduce() {
    let v = vectors("sign-request.json");
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let req = sign_request(&case["sign"]);
        let expect = &case["expect"];
        assert_eq!(
            keys::fingerprint(&req.public_key),
            expect["keyFingerprint"].as_str().unwrap(),
            "case {name}"
        );
        if let Detail::SshsigHash { binds } = &req.detail {
            // every bind is a forwarding hop; the hash is the blob's, in full
            let hop_fps: Vec<String> = binds
                .iter()
                .map(|b| keys::fingerprint(&b.host_key))
                .collect();
            let want: Vec<String> = expect["hops"]
                .as_array()
                .unwrap()
                .iter()
                .map(str_of)
                .collect();
            assert_eq!(hop_fps, want, "case {name}");
            assert_eq!(expect["forwarded"], !binds.is_empty(), "case {name}");
            let parsed = sshsig::parse_signed_data(&req.data).unwrap();
            assert_eq!(
                hex(&parsed.hash),
                expect["hash"].as_str().unwrap(),
                "case {name}"
            );
            assert_eq!(
                parsed.namespace,
                expect["namespace"].as_str().unwrap(),
                "case {name}"
            );
        }
        if let Detail::Login { binds } = &req.detail {
            let (last, hops) = binds.split_last().unwrap();
            assert_eq!(
                keys::fingerprint(&last.host_key),
                expect["destination"].as_str().unwrap(),
                "case {name}"
            );
            let hop_fps: Vec<String> = hops
                .iter()
                .map(|b| keys::fingerprint(&b.host_key))
                .collect();
            let want: Vec<String> = expect["hops"]
                .as_array()
                .unwrap()
                .iter()
                .map(str_of)
                .collect();
            assert_eq!(hop_fps, want, "case {name}");
        }
    }
}

#[test]
fn sshsig_signed_data_is_rebuilt_from_namespace_hash_and_message() {
    let v = vectors("sign-request.json");
    let mut seen = 0;
    for case in v["cases"].as_array().unwrap() {
        if case["sign"]["purpose"] != "sshsig" {
            continue;
        }
        let name = case["name"].as_str().unwrap();
        let req = sign_request(&case["sign"]);
        let Detail::Sshsig { message, .. } = &req.detail else {
            continue;
        };
        let ns = case["expect"]["namespace"].as_str().unwrap();
        let alg = match case["expect"]["hashAlgorithm"].as_str().unwrap() {
            "sha256" => HashAlg::Sha256,
            "sha512" => HashAlg::Sha512,
            other => panic!("hash {other}"),
        };
        assert_eq!(
            sshsig::signed_data(ns, alg, message).unwrap(),
            req.data,
            "case {name}"
        );
        assert!(sshsig::is_signed_data(&req.data), "case {name}");
        let parsed = sshsig::parse_signed_data(&req.data).unwrap();
        assert_eq!(parsed.namespace, ns);
        assert_eq!(parsed.hash_alg, alg);
        seen += 1;
    }
    assert_eq!(seen, 2);
}

#[test]
fn every_ssh_agent_json_key_parses_and_fingerprints() {
    let v = vectors("ssh-agent.json");
    for k in v["keys"].as_array().unwrap() {
        let name = k["name"].as_str().unwrap();
        let blob = b64u(&k["publicKey"]);
        assert_eq!(
            keys::fingerprint(&blob),
            k["fingerprint"].as_str().unwrap(),
            "{name}"
        );
        let Some(line) = k.get("pubLine") else {
            continue;
        };
        let key = PublicKey::parse_line(line.as_str().unwrap())
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(key.blob, blob, "{name}");
        assert_eq!(key.fingerprint(), k["fingerprint"].as_str().unwrap());
        assert_eq!(PublicKey::parse_blob(&blob).unwrap().key_type, key.key_type);
    }
    let user = PublicKey::parse_line(v["keys"][0]["pubLine"].as_str().unwrap()).unwrap();
    assert_eq!(user.key_type, KeyType::Ed25519);
    assert_eq!(user.key_type.name(), "ssh-ed25519");
    assert_eq!(user.comment.as_deref(), Some("ssh-key"));
    let hybrid = PublicKey::parse_line(v["keys"][1]["pubLine"].as_str().unwrap()).unwrap();
    assert_eq!(hybrid.key_type, KeyType::MlDsa44Ed25519);
    assert_eq!(hybrid.key_type.name(), "ssh-mldsa44-ed25519");
}

#[test]
fn the_data_of_ssh_agent_json_is_told_apart() {
    let v = vectors("ssh-agent.json");
    let mut sshsig_seen = 0;
    for d in v["data"].as_array().unwrap() {
        let name = d["name"].as_str().unwrap();
        let bytes = unhex(d["hex"].as_str().unwrap());
        let is_sig = d["fields"].get("namespace").is_some();
        assert_eq!(sshsig::is_signed_data(&bytes), is_sig, "{name}");
        if is_sig {
            let p = sshsig::parse_signed_data(&bytes).unwrap();
            assert_eq!(p.namespace, d["fields"]["namespace"].as_str().unwrap());
            assert_eq!(
                p.hash_alg.name(),
                d["fields"]["hashAlgorithm"].as_str().unwrap()
            );
            assert_eq!(hex(&p.hash), d["fields"]["hash"].as_str().unwrap());
            sshsig_seen += 1;
        }
    }
    assert_eq!(sshsig_seen, 1);
}

/// The parts of an armoured SSHSIG, read by hand (test-only reader).
fn unarmour(text: &str) -> (Vec<u8>, String, String, Vec<u8>) {
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    let blob = STANDARD.decode(body).unwrap();
    assert_eq!(&blob[..6], b"SSHSIG");
    assert_eq!(&blob[6..10], &[0, 0, 0, 1]);
    let mut at = 10;
    let mut next = || {
        let n = u32::from_be_bytes(blob[at..at + 4].try_into().unwrap()) as usize;
        let s = blob[at + 4..at + 4 + n].to_vec();
        at += 4 + n;
        s
    };
    let public = next();
    let ns = String::from_utf8(next()).unwrap();
    assert!(next().is_empty(), "reserved");
    let alg = String::from_utf8(next()).unwrap();
    let sig = next();
    assert_eq!(at, blob.len());
    (public, ns, alg, sig)
}

#[test]
fn armour_matches_ssh_keygens_layout_for_opensshs_ed25519_sig_vector() {
    let want = String::from_utf8(openssh("ed25519.sig")).unwrap();
    let (public, ns, alg, sig) = unarmour(&want);
    assert_eq!(ns.as_bytes(), openssh("namespace"));
    assert_eq!(alg, "sha512");
    // The public key in the signature is the vector's own public key.
    let pub_line = String::from_utf8(openssh("ed25519.pub")).unwrap();
    assert_eq!(PublicKey::parse_line(&pub_line).unwrap().blob, public);
    let got = sshsig::armour(&public, &ns, HashAlg::Sha512, &sig).unwrap();
    assert_eq!(got, want);
    for line in got.lines() {
        assert!(line.len() <= 70, "{line}");
    }
}

#[test]
fn armour_and_signed_data_refuse_a_bad_namespace() {
    for bad in ["", "has space", "tab\there", "é", &"n".repeat(65)] {
        assert!(
            sshsig::signed_data(bad, HashAlg::Sha512, b"m").is_err(),
            "{bad:?}"
        );
        assert!(
            sshsig::armour(b"k", bad, HashAlg::Sha512, b"s").is_err(),
            "{bad:?}"
        );
    }
    assert!(sshsig::signed_data(&"n".repeat(64), HashAlg::Sha512, b"m").is_ok());
}

#[test]
fn a_signed_data_blob_with_any_fault_is_not_signed_data() {
    let good = sshsig::signed_data("git", HashAlg::Sha512, b"tree x\n").unwrap();
    assert!(sshsig::is_signed_data(&good));
    // Trailing byte, truncation, wrong preamble.
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(!sshsig::is_signed_data(&trailing));
    assert!(!sshsig::is_signed_data(&good[..good.len() - 1]));
    let mut pre = good.clone();
    pre[0] = b's';
    assert!(!sshsig::is_signed_data(&pre));
    // A hash of the wrong length for its algorithm.
    let mut b = b"SSHSIG".to_vec();
    for f in [&b"git"[..], b"", b"sha256"] {
        b.extend_from_slice(&(f.len() as u32).to_be_bytes());
        b.extend_from_slice(f);
    }
    b.extend_from_slice(&64u32.to_be_bytes());
    b.extend_from_slice(&[0u8; 64]);
    assert!(!sshsig::is_signed_data(&b));
    // A non-empty reserved field; another hash name.
    let mut r = b"SSHSIG".to_vec();
    for f in [&b"git"[..], b"x", b"sha512"] {
        r.extend_from_slice(&(f.len() as u32).to_be_bytes());
        r.extend_from_slice(f);
    }
    r.extend_from_slice(&64u32.to_be_bytes());
    r.extend_from_slice(&[0u8; 64]);
    assert!(!sshsig::is_signed_data(&r));
    assert!(!sshsig::is_signed_data(b""));
}

#[test]
fn a_public_key_line_with_any_fault_is_refused() {
    let v = vectors("ssh-agent.json");
    let line = v["keys"][0]["pubLine"].as_str().unwrap();
    let b64 = line.split(' ').nth(1).unwrap();
    // Without comment, and with surrounding whitespace and a newline: accepted.
    let bare = PublicKey::parse_line(&format!("ssh-ed25519 {b64}")).unwrap();
    assert_eq!(bare.comment, None);
    assert!(PublicKey::parse_line(&format!("  ssh-ed25519 {b64} c d\n")).is_ok());
    let bad = [
        String::new(),
        "ssh-ed25519".to_owned(),
        // The type on the line is not the blob's.
        format!("ssh-mldsa44-ed25519 {b64}"),
        // Truncated base64, the base64url alphabet.
        format!("ssh-ed25519 {}", &b64[..b64.len() - 4]),
        format!("ssh-ed25519 {}", b64.replace('+', "-")),
        // A type pp does not know (D7).
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC= c".to_owned(),
        // A control character in the comment.
        format!("ssh-ed25519 {b64} a\u{7}b"),
        format!("ssh-ed25519 {b64} {}", "c".repeat(9000)),
    ];
    for l in bad {
        assert!(PublicKey::parse_line(&l).is_err(), "{l:?}");
    }
    // A blob with a trailing byte or a short key.
    let mut blob = b64u(&v["keys"][0]["publicKey"]);
    blob.push(0);
    assert!(PublicKey::parse_blob(&blob).is_err());
    blob.truncate(blob.len() - 2);
    assert!(PublicKey::parse_blob(&blob).is_err());
}

#[test]
fn a_hash_only_request_never_shares_its_bytes_with_a_message_bearing_one() {
    let v = vectors("sign-request.json");
    let device_id = v["deviceId"].as_str().unwrap();
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "sshsig hash-only, direct")
        .unwrap();
    let req = sign_request(&case["sign"]);
    assert_eq!(req.purpose(), "sshsig");
    let bytes = req.canonical_bytes(device_id).unwrap();
    // tail: LP("") ‖ U8(2) ‖ U32(0)
    assert_eq!(&bytes[bytes.len() - 9..], &[0, 0, 0, 0, 2, 0, 0, 0, 0]);
    let mut empty = req.clone();
    empty.detail = Detail::Sshsig {
        message: Vec::new(),
        repo: None,
    };
    assert_ne!(empty.canonical_bytes(device_id).unwrap(), bytes);
    assert_ne!(
        empty.digest_hex(device_id).unwrap(),
        req.digest_hex(device_id).unwrap()
    );
    // Debug shows counts, never the bytes of a bind
    let fwd = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "sshsig hash-only, forwarded through two hops")
        .unwrap();
    let f = sign_request(&fwd["sign"]);
    let shown = format!("{f:?}");
    assert!(shown.contains("SshsigHash"), "{shown}");
    let Detail::SshsigHash { binds } = &f.detail else {
        panic!("not hash-only")
    };
    assert_eq!(binds.len(), 2);
    assert!(!shown.contains(&hex(&binds[0].signature)), "{shown}");
}

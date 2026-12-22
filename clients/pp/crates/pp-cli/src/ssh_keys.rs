// SPDX-License-Identifier: BUSL-1.1
//! `ssh-keys.json`: the SSH keys `pp ssh-agent` offers and `pp ssh-sign` signs with (plan SB27).
//!
//! ```text
//! { "keys": [ { "entry": "<ref>", "version"?: "<v>", "publicKey": "<.pub line>" } ] }
//! ```
//!
//! The file lives in the config directory (0700, owned by the user, checked first) and must be a
//! regular file owned by the user with no group or other permission bits (0600), at most 64 KiB,
//! with at most 16 keys. The agent answers identities without asking the server, so this is the
//! one list of keys pp knows; `config.json` changes only by enrolling.
//!
//! A `.pub` line whose type pp does not know (anything but `ssh-ed25519` and
//! `ssh-mldsa44-ed25519`) is skipped, so a newer file still works with an older pp (D7); a line of
//! a known type that does not parse refuses the file. The comment is the `.pub` comment, or the
//! entry ref. Errors name the rule, never a line of the file.

use std::path::Path;

use serde::Deserialize;

use pp_core::binding::is_version;
use pp_core::envfile::is_ref;
use pp_ssh::keys::{KeyType, PublicKey};

use crate::config;
use crate::exit::{Failure, REFUSED};

pub const SSH_KEYS_FILE: &str = "ssh-keys.json";
/// At most this many keys (plan SB27).
pub const MAX_KEYS: usize = 16;
/// The file is at most this many bytes.
const MAX_FILE: u64 = 65_536;

/// One key pp can ask the vault to sign with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKey {
    /// The vault entry holding the private key.
    pub entry: String,
    pub version: Option<String>,
    pub key: PublicKey,
    /// The `.pub` comment, else the entry ref: what `ssh-add -l` shows.
    pub comment: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    keys: Vec<RawKey>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawKey {
    entry: String,
    /// Absent is no version; an explicit `null` is refused, as the wire readers do.
    #[serde(default, deserialize_with = "present_string")]
    version: Option<String>,
    public_key: String,
}

fn present_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

fn bad(what: &str) -> Failure {
    Failure::new(REFUSED, format!("{SSH_KEYS_FILE}: {what}"))
}

/// Parses `ssh-keys.json` text: the keys pp knows, in file order.
pub fn parse(bytes: &[u8]) -> Result<Vec<SshKey>, Failure> {
    let raw: RawFile = serde_json::from_slice(bytes).map_err(|_| bad("not valid"))?;
    if raw.keys.len() > MAX_KEYS {
        return Err(bad("more than 16 keys"));
    }
    let mut out: Vec<SshKey> = Vec::new();
    for k in raw.keys {
        if !is_ref(&k.entry) {
            return Err(bad("an entry is not a vault ref"));
        }
        if k.version.as_deref().is_some_and(|v| !is_version(v)) {
            return Err(bad("a version is malformed"));
        }
        let type_name = k
            .public_key
            .trim_start_matches([' ', '\t'])
            .split([' ', '\t'])
            .next()
            .unwrap_or_default();
        if KeyType::from_name(type_name).is_none() {
            // A type this pp does not know (D7).
            continue;
        }
        let key = PublicKey::parse_line(&k.public_key)
            .map_err(|_| bad("a publicKey is not a valid .pub line"))?;
        if out.iter().any(|o| o.key.blob == key.blob) {
            return Err(bad("a public key is listed twice"));
        }
        let comment = key.comment.clone().unwrap_or_else(|| k.entry.clone());
        out.push(SshKey {
            entry: k.entry,
            version: k.version,
            key,
            comment,
        });
    }
    Ok(out)
}

/// Loads `<dir>/ssh-keys.json` (the directory was checked first). A missing file is refused: the
/// agent would have nothing to offer.
pub fn load(dir: &Path, euid: u32) -> Result<Vec<SshKey>, Failure> {
    let bytes = config::read_owned(
        &dir.join(SSH_KEYS_FILE),
        euid,
        MAX_FILE,
        0o077,
        SSH_KEYS_FILE,
    )?
    .ok_or_else(|| bad("missing; list the SSH keys pp may sign with in the config directory"))?;
    parse(&bytes)
}

/// The key whose blob is `blob`.
pub fn find<'a>(keys: &'a [SshKey], blob: &[u8]) -> Option<&'a SshKey> {
    keys.iter().find(|k| k.key.blob == blob)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// The test keys of `testdata/ssh-agent.json` (public halves; never use).
    const ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBycdjSFEjiwhkxR6FRi89SxrJK+8buUerzeepu6LuL/ ssh-key";

    fn hybrid_line() -> String {
        let v: serde_json::Value = serde_json::from_slice(
            &fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../testdata/ssh-agent.json"
            ))
            .unwrap(),
        )
        .unwrap();
        v["keys"][1]["pubLine"].as_str().unwrap().to_owned()
    }

    fn file(keys: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({ "keys": keys })).unwrap()
    }

    #[test]
    fn known_types_are_kept_in_order_and_unknown_types_are_skipped() {
        let hybrid = hybrid_line();
        let without_comment = hybrid.split(' ').take(2).collect::<Vec<_>>().join(" ");
        let keys = parse(&file(serde_json::json!([
            { "entry": "ssh-key", "publicKey": ED25519 },
            { "entry": "rsa-key", "publicKey": "ssh-rsa AAAAB3NzaC1yc2E= old" },
            { "entry": "pq-key", "version": "v2", "publicKey": without_comment },
        ])))
        .unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].entry, "ssh-key");
        assert_eq!(keys[0].comment, "ssh-key");
        assert_eq!(keys[0].key.key_type, KeyType::Ed25519);
        assert_eq!(keys[1].entry, "pq-key");
        assert_eq!(keys[1].version.as_deref(), Some("v2"));
        // No comment in the line: the entry ref.
        assert_eq!(keys[1].comment, "pq-key");
        assert_eq!(keys[1].key.key_type, KeyType::MlDsa44Ed25519);
        assert!(find(&keys, &keys[1].key.blob).is_some());
        assert!(find(&keys, b"nope").is_none());
    }

    #[test]
    fn bad_files_are_refused_with_65_and_never_echo_a_line() {
        let marker = "ghp_MARKER";
        let seventeen: Vec<serde_json::Value> = (0..17)
            .map(|i| serde_json::json!({ "entry": format!("k{i}"), "publicKey": "ssh-rsa AAAA" }))
            .collect();
        for bytes in [
            b"not json".to_vec(),
            br#"{"keys":[],"extra":1}"#.to_vec(),
            file(serde_json::json!([{ "entry": "k", "publicKey": ED25519, "x": 1 }])),
            file(serde_json::json!([{ "entry": "", "publicKey": ED25519 }])),
            file(serde_json::json!([{ "entry": "k", "version": "v 1", "publicKey": ED25519 }])),
            file(serde_json::json!([{ "entry": "k", "version": null, "publicKey": ED25519 }])),
            file(
                serde_json::json!([{ "entry": "k", "publicKey": format!("ssh-ed25519 {marker}") }]),
            ),
            file(serde_json::json!([
                { "entry": "a", "publicKey": ED25519 },
                { "entry": "b", "publicKey": ED25519 },
            ])),
            file(serde_json::Value::Array(seventeen)),
        ] {
            let f = parse(&bytes).unwrap_err();
            assert_eq!(f.code, 65, "{}", f.reason);
            assert!(f.reason.starts_with("ssh-keys.json: "), "{}", f.reason);
            assert!(!f.reason.contains(marker), "{}", f.reason);
        }
    }

    #[test]
    fn the_file_must_be_the_users_own_0600_regular_file() {
        let t = tempfile::tempdir().unwrap();
        let euid = crate::sys::geteuid();
        assert_eq!(load(t.path(), euid).unwrap_err().code, 65);
        let p = t.path().join(SSH_KEYS_FILE);
        fs::write(
            &p,
            file(serde_json::json!([{ "entry": "ssh-key", "publicKey": ED25519 }])),
        )
        .unwrap();
        for mode in [0o644, 0o640, 0o604, 0o660] {
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(load(t.path(), euid).unwrap_err().code, 65, "{mode:o}");
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load(t.path(), euid).unwrap().len(), 1);
        assert_eq!(load(t.path(), euid + 1).unwrap_err().code, 65);
        // Over 64 KiB.
        let mut big = file(serde_json::json!([{ "entry": "ssh-key", "publicKey": ED25519 }]));
        big.extend(std::iter::repeat_n(b' ', 65_536));
        fs::write(&p, big).unwrap();
        assert_eq!(load(t.path(), euid).unwrap_err().code, 65);
        // A symbolic link is not a regular file.
        fs::remove_file(&p).unwrap();
        let real = t.path().join("real.json");
        fs::write(&real, b"{\"keys\":[]}").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&real, &p).unwrap();
        assert_eq!(load(t.path(), euid).unwrap_err().code, 65);
    }
}

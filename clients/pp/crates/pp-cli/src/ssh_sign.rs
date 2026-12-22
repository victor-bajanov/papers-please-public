// SPDX-License-Identifier: BUSL-1.1
//! `pp ssh-sign`: git's `gpg.ssh.program` (plan SB29, D15).
//!
//! `-Y sign -n <namespace> -f <key file> [-U] <file>` signs `<file>` into `<file>.sig`, armoured
//! as `ssh-keygen -Y sign` writes it (70 columns, hash `sha512`), with a signature from the vault
//! after an approval. The key file holds the `.pub` line of a key in `ssh-keys.json` (git writes
//! `user.signingKey` there); `-U` is accepted and changes nothing.
//!
//! For namespace `git`, pp reports the repository it runs in (D15): the top level and
//! `remote.origin.url`, read with pp-context's hardened git runner, with userinfo, query and
//! fragment removed from a URL-form origin (SB29a). Before any request it checks the object it
//! signs against that repository: a commit's parents must exist and be commits, a tag's object
//! must exist (of the type the tag names); otherwise it refuses. A git message that is neither a
//! commit nor a tag is sent as it is (the server grants it once, never by a standing approval).
//!
//! `-Y verify`, `-Y find-principals` and `-Y check-novalidate` replace pp with the first of
//! [`KEYGEN_PATHS`] that is an executable file, with the same arguments; `PATH` is never
//! searched. Git is pointed at pp through a one-line wrapper script (`exec pp ssh-sign "$@"`).

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use pp_api::HttpDeviceApi;
use pp_context::git::{ObjectType, object_types, repo_identity};
use pp_sign::{OsRng, SystemClock};
use pp_ssh::keys::PublicKey;
use pp_ssh::request::{Detail, Repo, SignRequest};
use pp_ssh::sshsig::{self, HashAlg};

use crate::args::SshSignArgs;
use crate::config;
use crate::exit::{Failure, INTERNAL, NOT_ENROLLED, REFUSED, USAGE, interrupted};
use crate::run::{Outcome, load_key};
use crate::signals::Signals;
use crate::ssh_agent::{MESSAGE_MAX, Signer, request_signature};
use crate::ssh_keys;
use crate::sys;

/// Where `ssh-keygen` is looked for, in order (plan SB29); never `PATH`.
pub const KEYGEN_PATHS: [&str; 3] = [
    "/usr/bin/ssh-keygen",
    "/usr/local/bin/ssh-keygen",
    "/opt/homebrew/bin/ssh-keygen",
];
/// The hash `ssh-keygen -Y sign` uses by default.
pub const HASH: HashAlg = HashAlg::Sha512;
/// The longest key file read (a hybrid key's `.pub` line is about 1.8 KiB).
const MAX_KEY_FILE: u64 = 8192;
/// The time git may take to report the repository and look up the objects.
const GIT_BUDGET: Duration = Duration::from_secs(10);
/// Most parents a commit may have in a sign request (plan SB9).
const MAX_PARENTS: usize = 16;

fn refused(reason: impl Into<String>) -> Failure {
    Failure::new(REFUSED, reason)
}

// ---------------------------------------------------------------------------------------------
// The verify modes
// ---------------------------------------------------------------------------------------------

/// `ssh-keygen` with `args`: the first of `candidates` that is a regular executable file.
fn keygen_command(candidates: &[PathBuf], args: &[OsString]) -> Result<Command, Failure> {
    let found = candidates.iter().find(|p| {
        fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    });
    let path = found.ok_or_else(|| {
        Failure::new(
            127,
            "ssh-keygen not found in /usr/bin, /usr/local/bin or /opt/homebrew/bin",
        )
    })?;
    let mut c = Command::new(path);
    c.args(args);
    Ok(c)
}

/// Replaces pp with `ssh-keygen <args>`; returns only on failure.
fn passthrough(args: &[OsString]) -> Result<Outcome, Failure> {
    use std::os::unix::process::CommandExt as _;
    let candidates: Vec<PathBuf> = KEYGEN_PATHS.iter().map(PathBuf::from).collect();
    let err = keygen_command(&candidates, args)?.exec();
    let _ = err;
    Err(Failure::new(INTERNAL, "ssh-keygen could not be started"))
}

// ---------------------------------------------------------------------------------------------
// The git object
// ---------------------------------------------------------------------------------------------

/// What the message to sign is, as far as the repository check needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitObject {
    /// A commit and its parents (in order).
    Commit { parents: Vec<String> },
    /// A tag, the object it names and that object's stated type.
    Tag { object: String, kind: String },
    /// Neither: signed as it is, without a repository check.
    Neither,
}

/// A full object id: 40 or 64 lower-case hex digits.
fn is_hash(h: &[u8]) -> bool {
    (h.len() == 40 || h.len() == 64)
        && h.iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn header<'a>(line: Option<&&'a [u8]>, name: &[u8]) -> Option<&'a [u8]> {
    line?.strip_prefix(name)?.strip_prefix(b" ")
}

/// Classifies `message` as `packages/contract/src/ssh/git-object.ts` does: a message that starts
/// like a commit (`tree `) or a tag (`object `) must be one, else it is refused here (fail
/// closed: the repository check could otherwise be skipped by a malformed object).
pub fn git_object(message: &[u8]) -> Result<GitObject, Failure> {
    let looks_commit = message.starts_with(b"tree ");
    let looks_tag = message.starts_with(b"object ");
    if !looks_commit && !looks_tag {
        return Ok(GitObject::Neither);
    }
    let malformed = || {
        refused(if looks_commit {
            "the commit to sign is malformed"
        } else {
            "the tag to sign is malformed"
        })
    };
    let end = message
        .windows(2)
        .position(|w| w == b"\n\n")
        .ok_or_else(malformed)?;
    let headers: Vec<&[u8]> = message[..end].split(|b| *b == b'\n').collect();
    if looks_commit {
        let tree = header(headers.first(), b"tree").ok_or_else(malformed)?;
        if !is_hash(tree) {
            return Err(malformed());
        }
        let mut parents = Vec::new();
        let mut i = 1;
        while let Some(p) = header(headers.get(i), b"parent") {
            if parents.len() == MAX_PARENTS || !is_hash(p) || p.len() != tree.len() {
                return Err(malformed());
            }
            parents.push(String::from_utf8_lossy(p).into_owned());
            i += 1;
        }
        if header(headers.get(i), b"author").is_none()
            || header(headers.get(i + 1), b"committer").is_none()
        {
            return Err(malformed());
        }
        Ok(GitObject::Commit { parents })
    } else {
        let object = header(headers.first(), b"object").ok_or_else(malformed)?;
        let kind = header(headers.get(1), b"type").ok_or_else(malformed)?;
        let name = header(headers.get(2), b"tag").ok_or_else(malformed)?;
        if !is_hash(object)
            || kind.is_empty()
            || !kind.iter().all(u8::is_ascii_lowercase)
            || name.is_empty()
        {
            return Err(malformed());
        }
        Ok(GitObject::Tag {
            object: String::from_utf8_lossy(object).into_owned(),
            kind: String::from_utf8_lossy(kind).into_owned(),
        })
    }
}

fn type_name(t: ObjectType) -> &'static str {
    match t {
        ObjectType::Commit => "commit",
        ObjectType::Tree => "tree",
        ObjectType::Blob => "blob",
        ObjectType::Tag => "tag",
    }
}

/// Checks `obj` against the repository at `root` (SB29, SB29a; P5 review N4).
fn check_in_repo(root: &Path, obj: &GitObject) -> Result<(), Failure> {
    let unreadable =
        |e: pp_context::Reason| refused(format!("the repository cannot be read ({e})"));
    match obj {
        GitObject::Neither => Ok(()),
        GitObject::Commit { parents } => {
            let ids: Vec<&str> = parents.iter().map(String::as_str).collect();
            let types = object_types(root, &ids, GIT_BUDGET).map_err(unreadable)?;
            if types.iter().all(|t| *t == Some(ObjectType::Commit)) {
                Ok(())
            } else {
                Err(refused(
                    "a parent of the commit to sign is not a commit in this repository; nothing was requested",
                ))
            }
        }
        GitObject::Tag { object, kind } => {
            let types = object_types(root, &[object.as_str()], GIT_BUDGET).map_err(unreadable)?;
            match types.first() {
                Some(Some(t)) if type_name(*t) == kind => Ok(()),
                Some(Some(_)) => Err(refused(
                    "the object the tag names has another type in this repository; nothing was requested",
                )),
                _ => Err(refused(
                    "the object the tag names is not in this repository; nothing was requested",
                )),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------------------------

/// Reads at most `max` bytes of the regular file at `path` (more is refused as `what`).
fn read_capped(path: &Path, max: u64, what: &str) -> Result<Vec<u8>, Failure> {
    let file = fs::File::open(path).map_err(|_| refused(format!("the {what} cannot be read")))?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(refused(format!("the {what} is not a regular file")));
    }
    let mut buf = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| refused(format!("the {what} cannot be read")))?;
    if buf.len() as u64 > max {
        return Err(refused(format!("the {what} is too large")));
    }
    Ok(buf)
}

/// The public key in a key file: its first non-empty line, a `.pub` line of a type pp knows.
pub fn key_from_file(bytes: &[u8]) -> Result<PublicKey, Failure> {
    let bad = || {
        refused(
            "the key file does not hold a public key pp can sign with (ssh-ed25519 or ssh-mldsa44-ed25519)",
        )
    };
    let text = std::str::from_utf8(bytes).map_err(|_| bad())?;
    let line = text
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(bad)?;
    PublicKey::parse_line(line).map_err(|_| bad())
}

/// Writes `text` to `path`, replacing a regular file there but never following a link.
fn write_sig(path: &Path, text: &str) -> Result<(), Failure> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| refused("the signature file cannot be written"))?;
    f.write_all(text.as_bytes())
        .and_then(|()| f.flush())
        .map_err(|_| refused("the signature file cannot be written"))
}

fn sign(namespace: &str, key_file: &Path, file: &Path) -> Result<Outcome, Failure> {
    let euid = sys::geteuid();
    let dir = config::config_dir(|n| std::env::var_os(n))?;
    if !config::check_dir(&dir, euid)? {
        return Err(Failure::new(
            NOT_ENROLLED,
            "this device is not enrolled (no config directory); run pp enrol",
        ));
    }
    let cfg = config::load(&dir, euid)?;
    let keys = ssh_keys::load(&dir, euid)?;
    let wanted = key_from_file(&read_capped(key_file, MAX_KEY_FILE, "key file")?)?;
    let key = ssh_keys::find(&keys, &wanted.blob)
        .ok_or_else(|| refused("the key is not listed in ssh-keys.json"))?;
    let message = read_capped(file, MESSAGE_MAX as u64, "file to sign (at most 1 MiB)")?;
    let data = sshsig::signed_data(namespace, HASH, &message).map_err(|_| {
        Failure::new(
            USAGE,
            "-n must be 1 to 64 printable ASCII characters without space",
        )
    })?;

    let (repo, what) = if namespace == "git" {
        let cwd =
            std::env::current_dir().map_err(|_| refused("the current directory cannot be read"))?;
        let id = repo_identity(&cwd, GIT_BUDGET)
            .map_err(|e| refused(format!("the repository cannot be read ({e})")))?;
        let obj = git_object(&message)?;
        check_in_repo(Path::new(&id.root), &obj)?;
        let what = match obj {
            GitObject::Commit { .. } => "a git commit",
            GitObject::Tag { .. } => "a git tag",
            GitObject::Neither => "git data",
        };
        (
            Some(Repo {
                root: id.root,
                origin: id.origin,
            }),
            format!("sign {what} with {}", key.key.fingerprint()),
        )
    } else {
        (
            None,
            format!("sign {namespace} data with {}", key.key.fingerprint()),
        )
    };

    let device_key = load_key(cfg.key, &dir, euid)?;
    if device_key.device_id() != cfg.device_id {
        return Err(refused(
            "config.json deviceId does not match the device key",
        ));
    }
    let api = Arc::new(HttpDeviceApi::new(
        cfg.server.clone(),
        device_key,
        Arc::new(SystemClock),
        Arc::new(OsRng),
    ));
    let signer = Signer::new(api, cfg.device_id.clone());
    let req = SignRequest {
        entry_ref: key.entry.clone(),
        entry_version: key.version.clone(),
        public_key: key.key.blob.clone(),
        algorithm: key.key.key_type.name().to_owned(),
        data,
        detail: Detail::Sshsig { message, repo },
    };
    let signals = Signals::register();
    let blob = request_signature(&signer, &req, &what, &signals, &mut || {})?;
    let text = sshsig::armour(&key.key.blob, namespace, HASH, &blob)
        .map_err(|_| Failure::new(INTERNAL, "the signature cannot be armoured"))?;
    let mut sig_path = file.as_os_str().to_owned();
    sig_path.push(".sig");
    deliver(&signals, || write_sig(Path::new(&sig_path), &text))
}

/// Writes the signature with `write`, unless a signal arrived while it was being fetched (the
/// `sign` call itself does not watch them): then pp stops as interrupted and writes nothing.
fn deliver(
    signals: &Signals,
    write: impl FnOnce() -> Result<(), Failure>,
) -> Result<Outcome, Failure> {
    if let Some(sig) = signals.take_any() {
        return Err(interrupted(sig, "while signing; no signature was written"));
    }
    write()?;
    Ok(Outcome::Exit(0))
}

/// `pp ssh-sign`.
pub fn ssh_sign(a: SshSignArgs) -> Result<Outcome, Failure> {
    match a {
        SshSignArgs::Passthrough(args) => passthrough(&args),
        SshSignArgs::Sign {
            namespace,
            key_file,
            file,
        } => sign(&namespace, &key_file, &file),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    const P: &str = "0123456789abcdef0123456789abcdef01234567";

    fn commit(parents: &[&str]) -> Vec<u8> {
        let mut s = format!("tree {T}\n");
        for p in parents {
            s.push_str(&format!("parent {p}\n"));
        }
        s.push_str("author A <a@invalid> 1 +0000\ncommitter A <a@invalid> 1 +0000\n\nsubject\n");
        s.into_bytes()
    }

    #[test]
    fn commits_tags_and_other_messages_are_told_apart() {
        assert_eq!(
            git_object(&commit(&[])),
            Ok(GitObject::Commit { parents: vec![] })
        );
        assert_eq!(
            git_object(&commit(&[P, T])),
            Ok(GitObject::Commit {
                parents: vec![P.into(), T.into()]
            })
        );
        let tag = format!("object {P}\ntype commit\ntag v1\ntagger A <a@invalid> 1 +0000\n\nv1\n");
        assert_eq!(
            git_object(tag.as_bytes()),
            Ok(GitObject::Tag {
                object: P.into(),
                kind: "commit".into()
            })
        );
        assert_eq!(
            git_object(b"certificate version 0.1\n"),
            Ok(GitObject::Neither)
        );
        assert_eq!(git_object(b""), Ok(GitObject::Neither));
    }

    #[test]
    fn something_that_starts_like_a_commit_or_tag_but_is_not_one_is_refused() {
        let seventeen: Vec<&str> = std::iter::repeat_n(P, 17).collect();
        for m in [
            commit(&seventeen),
            commit(&["0123"]),
            commit(&["0123456789ABCDEF0123456789ABCDEF01234567"]),
            format!("tree {T}\nparent {P}\n\n").into_bytes(),
            format!("tree {T}\nauthor A\ncommitter A").into_bytes(),
            format!("tree {T}x\nauthor A\ncommitter A\n\n").into_bytes(),
            format!("object {P}\ntag v1\n\n").into_bytes(),
            format!("object {P}\ntype Commit\ntag v1\n\n").into_bytes(),
            format!("object {P}\ntype commit\ntag \n\n").into_bytes(),
        ] {
            assert_eq!(
                git_object(&m).map_err(|f| f.code),
                Err(65),
                "{}",
                String::from_utf8_lossy(&m)
            );
        }
        assert_eq!(git_object(&commit(&seventeen[..16])).map(|_| ()), Ok(()));
    }

    #[test]
    fn a_key_file_holds_a_pub_line_of_a_known_type() {
        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBycdjSFEjiwhkxR6FRi89SxrJK+8buUerzeepu6LuL/ ssh-key\n";
        assert!(key_from_file(line.as_bytes()).is_ok());
        assert!(key_from_file(format!("\n{line}").as_bytes()).is_ok());
        for bad in [
            &b""[..],
            b"-----BEGIN OPENSSH PRIVATE KEY-----\n",
            b"ssh-rsa AAAAB3NzaC1yc2E= x\n",
            b"\xff\xfe",
        ] {
            assert_eq!(key_from_file(bad).map_err(|f| f.code), Err(65));
        }
    }

    /// SB29: the verify modes run the first executable of the fixed list with the same
    /// arguments, never `PATH`. A stub in a temporary directory stands in for `ssh-keygen` (the
    /// candidate list is the test-only override; `exec` is replaced by a spawn here).
    #[test]
    fn verify_modes_run_the_first_executable_candidate_with_the_same_arguments() {
        let t = tempfile::tempdir().unwrap();
        let missing = t.path().join("missing/ssh-keygen");
        let not_exec = t.path().join("plain");
        fs::write(&not_exec, "#!/bin/sh\necho wrong\n").unwrap();
        fs::set_permissions(&not_exec, fs::Permissions::from_mode(0o644)).unwrap();
        let stub = t.path().join("stub-keygen");
        fs::write(
            &stub,
            "#!/bin/sh\nfor a in \"$@\"; do printf '[%s]' \"$a\"; done\n",
        )
        .unwrap();
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
        let later = t.path().join("later");
        fs::write(&later, "#!/bin/sh\necho later\n").unwrap();
        fs::set_permissions(&later, fs::Permissions::from_mode(0o755)).unwrap();
        let args: Vec<OsString> = ["-Y", "verify", "-n", "git", "-I", "a b", "-s", "x.sig"]
            .iter()
            .map(OsString::from)
            .collect();
        let mut c = keygen_command(&[missing.clone(), not_exec, stub, later], &args).unwrap();
        let out = c.env_clear().output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "[-Y][verify][-n][git][-I][a b][-s][x.sig]"
        );
        assert_eq!(
            keygen_command(&[missing], &args)
                .map(|_| ())
                .map_err(|f| f.code),
            Err(127)
        );
        // The shipped list is fixed and absolute.
        assert!(KEYGEN_PATHS.iter().all(|p| p.starts_with('/')));
    }

    #[test]
    fn the_sig_file_never_follows_a_link() {
        let t = tempfile::tempdir().unwrap();
        let target = t.path().join("target");
        fs::write(&target, "keep").unwrap();
        let link = t.path().join("buf.sig");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(write_sig(&link, "x").map_err(|f| f.code), Err(65));
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        let plain = t.path().join("other.sig");
        fs::write(&plain, "old old old").unwrap();
        write_sig(&plain, "new").unwrap();
        assert_eq!(fs::read_to_string(&plain).unwrap(), "new");
    }

    /// Review F2: a signal that arrived while the signature was being fetched stops pp before the
    /// `.sig` is written.
    #[test]
    fn a_signal_pending_after_signing_writes_no_sig_file() {
        let signals = Signals::unregistered();
        signals.raise_flag(crate::signals::SIGINT);
        let mut wrote = false;
        let r = deliver(&signals, || {
            wrote = true;
            Ok(())
        });
        assert_eq!(r.map_err(|f| f.code), Err(130));
        assert!(!wrote);
        let r = deliver(&signals, || {
            wrote = true;
            Ok(())
        });
        assert_eq!(r, Ok(Outcome::Exit(0)));
        assert!(wrote);
    }
}

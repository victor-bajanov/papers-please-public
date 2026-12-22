// SPDX-License-Identifier: BUSL-1.1
//! The requester's recipes of plan SB28a: the hash a requester computes from its own data before
//! asking is the hash the owner's phone shows for a hash-only SSHSIG.
//!
//! - A git commit: make it unsigned, take `git cat-file commit HEAD | sha512sum`, then
//!   `git commit --amend --no-edit -S` with `GIT_COMMITTER_DATE` set to that commit's committer
//!   date. The payload git hands its `gpg.ssh.program` must be byte for byte the object whose
//!   hash was shown.
//! - A tag likewise: `git tag -a` unsigned, `git cat-file tag <name> | sha512sum`, then
//!   `git tag -f -s <name>` with the same message and `GIT_COMMITTER_DATE` set to the tagger date.
//! - A file: `sha512sum <file>` before `ssh-keygen -Y sign -n file <file>`. `ssh-keygen` sends the
//!   agent the SSHSIG signed data over the file's SHA-512 in namespace `file`; the test sends that
//!   blob to a real `pp ssh-agent` and checks the hash `pp ssh-agent pending` prints too.
//!
//! `gpg.ssh.program` is a stub that copies the payload file git hands it (its last argument) and
//! writes a placeholder signature, so no OpenSSH is needed. The phone's hash is the one inside the
//! SSHSIG signed data over that payload (`ssh-keygen -Y sign` hashes the file it is given with
//! SHA-512), rebuilt here with `pp_ssh::sshsig`.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use pp_api::fake::ApprovalScript;
use pp_ssh::agent;
use pp_ssh::sshsig::{self, HashAlg};

/// The user test key of `testdata/ssh-agent.json` (public half only).
fn signing_key_line() -> String {
    let p = format!(
        "{}/../../testdata/ssh-agent.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value = serde_json::from_slice(&fs::read(p).unwrap()).unwrap();
    v["keys"][0]["pubLine"].as_str().unwrap().to_owned()
}

struct Repo {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    home: PathBuf,
    record: PathBuf,
}

impl Repo {
    fn new() -> Repo {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let dir = root.join("repo");
        let home = root.join("home");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&home).unwrap();
        let record = root.join("payload");
        // The stub: copy the payload (the last argument) and write a placeholder `.sig`.
        let stub = root.join("ssh-sign-stub");
        fs::write(
            &stub,
            format!(
                "#!/bin/sh\nfor last; do :; done\ncp \"$last\" '{}'\nprintf '%s\\n' '-----BEGIN SSH SIGNATURE-----' 'U1NIU0lHc3R1Yg==' '-----END SSH SIGNATURE-----' > \"$last.sig\"\n",
                record.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
        let key = root.join("signing.pub");
        fs::write(&key, signing_key_line() + "\n").unwrap();
        let r = Repo {
            _tmp: tmp,
            dir,
            home,
            record,
        };
        r.git(&["init", "-q"], &[]);
        for (k, v) in [
            ("user.name", "Ada Example"),
            ("user.email", "ada@example.invalid"),
            ("gpg.format", "ssh"),
            ("gpg.ssh.program", stub.to_str().unwrap()),
            ("user.signingKey", key.to_str().unwrap()),
            ("commit.gpgSign", "false"),
            ("tag.gpgSign", "false"),
        ] {
            r.git(&["config", k, v], &[]);
        }
        r
    }

    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let o = Command::new("/usr/bin/git")
            .args(args)
            .current_dir(&self.dir)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        o
    }

    fn git(&self, args: &[&str], env: &[(&str, &str)]) -> String {
        String::from_utf8(self.run(args, env).stdout).unwrap()
    }

    /// `<what> | sha512sum` as the recipe says (through `sh`), else SHA-512 of the same bytes.
    fn recipe_hash(&self, what: &str) -> String {
        if Path::new("/usr/bin/sha512sum").exists() || Path::new("/bin/sha512sum").exists() {
            let o = Command::new("/bin/sh")
                .args(["-c", &format!("{what} | sha512sum")])
                .current_dir(&self.dir)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &self.home)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(o.status.success());
            let text = String::from_utf8(o.stdout).unwrap();
            text.split_whitespace().next().unwrap().to_owned()
        } else {
            let args: Vec<&str> = what.split_whitespace().skip(1).collect();
            hex(&HashAlg::Sha512.digest(&self.run(&args, &[]).stdout))
        }
    }

    /// The hash the phone shows: the one inside the SSHSIG signed data over the recorded payload.
    fn phone_hash(&self) -> String {
        let payload = fs::read(&self.record).unwrap();
        let data = sshsig::signed_data("git", HashAlg::Sha512, &payload).unwrap();
        hex(&sshsig::parse_signed_data(&data).unwrap().hash)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn the_commit_recipe_gives_the_hash_the_phone_shows() {
    let r = Repo::new();
    fs::write(r.dir.join("a.txt"), "one\n").unwrap();
    r.git(&["add", "a.txt"], &[]);
    r.git(&["commit", "-q", "-m", "first"], &[]);
    fs::write(r.dir.join("a.txt"), "two\n").unwrap();
    r.git(&["add", "a.txt"], &[]);
    // The commit, unsigned.
    r.git(
        &["commit", "-q", "-m", "Fix the parser\n\nWith a body."],
        &[],
    );
    let unsigned = r.git(&["cat-file", "commit", "HEAD"], &[]);
    assert!(!unsigned.contains("gpgsig"));
    let shown = r.recipe_hash("git cat-file commit HEAD");
    // Sign it, keeping the committer date.
    let date = r.git(&["log", "-1", "--format=%cd", "--date=raw"], &[]);
    let date = date.trim();
    r.git(
        &["commit", "-q", "--amend", "--no-edit", "-S"],
        &[("GIT_COMMITTER_DATE", date)],
    );
    let signed = r.git(&["cat-file", "commit", "HEAD"], &[]);
    assert!(
        signed.contains("gpgsig -----BEGIN SSH SIGNATURE-----"),
        "{signed}"
    );
    // The payload is byte for byte the unsigned object, so the hashes are equal.
    assert_eq!(fs::read(&r.record).unwrap(), unsigned.as_bytes());
    assert_eq!(r.phone_hash(), shown);

    // Another committer date gives another payload: the recipe's reason to keep it.
    r.git(
        &["commit", "-q", "--amend", "--no-edit", "-S"],
        &[("GIT_COMMITTER_DATE", "2000000000 +0000")],
    );
    assert_ne!(r.phone_hash(), shown);
}

#[test]
fn the_tag_recipe_gives_the_hash_the_phone_shows() {
    let r = Repo::new();
    fs::write(r.dir.join("a.txt"), "one\n").unwrap();
    r.git(&["add", "a.txt"], &[]);
    r.git(&["commit", "-q", "-m", "first"], &[]);
    // The annotated tag, unsigned.
    r.git(&["tag", "-a", "v1.2.3", "-m", "Release 1.2.3"], &[]);
    let unsigned = r.git(&["cat-file", "tag", "v1.2.3"], &[]);
    assert!(!unsigned.contains("BEGIN SSH SIGNATURE"));
    let shown = r.recipe_hash("git cat-file tag v1.2.3");
    // The tagger date, raw, from the unsigned tag.
    let tagger = unsigned
        .lines()
        .find_map(|l| l.strip_prefix("tagger "))
        .unwrap();
    let mut parts: Vec<&str> = tagger.rsplitn(3, ' ').collect();
    parts.reverse();
    let date = format!("{} {}", parts[1], parts[2]);
    // Sign it again with the same message and the tagger date.
    r.git(
        &["tag", "-f", "-s", "v1.2.3", "-m", "Release 1.2.3"],
        &[("GIT_COMMITTER_DATE", &date)],
    );
    let signed = r.git(&["cat-file", "tag", "v1.2.3"], &[]);
    assert!(signed.contains("-----BEGIN SSH SIGNATURE-----"), "{signed}");
    assert_eq!(fs::read(&r.record).unwrap(), unsigned.as_bytes());
    assert_eq!(r.phone_hash(), shown);
}

/// SB28a's file recipe: `sha512sum <file>` (through `sh`) is the SHA-512 inside the SSHSIG signed
/// data `ssh-keygen -Y sign -n file <file>` hands the agent, and the hash `pp ssh-agent pending`
/// prints for that request (P14 review L1).
#[test]
fn the_file_recipe_gives_the_hash_the_phone_shows_and_pending_prints() {
    let w = common::World::new();
    let file = w.work.join("release notes.txt");
    let mut bytes = b"papers-please release notes\n".to_vec();
    bytes.extend_from_slice(&[0, 0xff, b'\r', b'\n']);
    fs::write(&file, &bytes).unwrap();
    // The recipe, as a person or an agent runs it.
    let tool = if Path::new("/usr/bin/sha512sum").exists() || Path::new("/bin/sha512sum").exists() {
        "sha512sum"
    } else {
        "shasum -a 512"
    };
    let o = Command::new("/bin/sh")
        .args(["-c", &format!("{tool} \"$1\""), "sh"])
        .arg(&file)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let shown = String::from_utf8(o.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    // What ssh-keygen sends the agent, and the hash the phone shows from it.
    let data = sshsig::signed_data("file", HashAlg::Sha512, &bytes).unwrap();
    let parsed = sshsig::parse_signed_data(&data).unwrap();
    assert_eq!(parsed.namespace, "file");
    assert_eq!(hex(&parsed.hash), shown);

    // The same blob on a real agent: `pending` prints that hash, and --check finds it.
    fs::write(
        w.config.join("ssh-keys.json"),
        serde_json::to_vec(&serde_json::json!({
            "keys": [{ "entry": "ssh-key", "publicKey": signing_key_line() }]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(
        w.config.join("ssh-keys.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    w.fake.push_script(ApprovalScript::never());
    let mut child = w
        .pp(&["ssh-agent"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let sock = w.config.join("ssh/agent.sock");
    let key_blob = pp_ssh::keys::PublicKey::parse_line(&signing_key_line())
        .unwrap()
        .blob;
    let mut s = UnixStream::connect(&sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    agent::write_sign_request(&mut s, &key_blob, &data, 0).unwrap();
    let sock_flag = format!("--socket={}", sock.display());
    w.wait_until("the request is listed", || {
        common::code(&w.run(&["ssh-agent", "pending", &sock_flag, "--check", &shown])) == 0
    });
    let o = w.run(&[
        "ssh-agent",
        "pending",
        &sock_flag,
        "--check",
        &shown,
        "--namespace",
        "file",
    ]);
    assert_eq!(common::code(&o), 0, "{}", common::stderr(&o));
    let out = common::stdout(&o);
    assert!(out.contains(&format!("hash      {shown}\n")), "{out}");
    assert!(out.contains("namespace file, sha512"), "{out}");
    let listed = common::stdout(&w.run(&["ssh-agent", "pending", &sock_flag]));
    assert!(listed.contains(&shown), "{listed}");
    drop(s);
    let _ = child.kill();
    let _ = child.wait();
}

/// P15: the tag recipe as documented for people and agents, with the tagger date taken by
/// `git for-each-ref --format='%(taggerdate:raw)'` (no parsing of the tag text), gives the same
/// payload and the hash the phone shows.
#[test]
fn the_tag_recipe_with_for_each_ref_taggerdate_raw_gives_the_hash_the_phone_shows() {
    let r = Repo::new();
    fs::write(r.dir.join("a.txt"), "one\n").unwrap();
    r.git(&["add", "a.txt"], &[]);
    r.git(&["commit", "-q", "-m", "first"], &[]);
    // A tagger date that differs from now, so a dropped date would show.
    r.git(
        &["tag", "-a", "v2.0.0", "-m", "Release 2.0.0\n\nNotes."],
        &[("GIT_COMMITTER_DATE", "1700000000 +1030")],
    );
    let unsigned = r.git(&["cat-file", "tag", "v2.0.0"], &[]);
    let shown = r.recipe_hash("git cat-file tag v2.0.0");
    // The recipe's own command for the date, run through `sh` as documented.
    let o = Command::new("/bin/sh")
        .args([
            "-c",
            "git for-each-ref --format='%(taggerdate:raw)' refs/tags/v2.0.0",
        ])
        .current_dir(&r.dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &r.home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let date = String::from_utf8(o.stdout).unwrap();
    let date = date.trim();
    assert_eq!(date, "1700000000 +1030");
    r.git(
        &["tag", "-f", "-s", "v2.0.0", "-m", "Release 2.0.0\n\nNotes."],
        &[("GIT_COMMITTER_DATE", date)],
    );
    assert!(
        r.git(&["cat-file", "tag", "v2.0.0"], &[])
            .contains("-----BEGIN SSH SIGNATURE-----")
    );
    assert_eq!(fs::read(&r.record).unwrap(), unsigned.as_bytes());
    assert_eq!(r.phone_hash(), shown);
}

/// The contract's `messageDigest` (`packages/contract/src/ssh/sign-request.ts`: lower-case hex
/// SHA-256 of the message bytes), which the display shows as "message SHA-256". Pinned to the
/// contract by the vectors in [`message_digest_is_the_contracts`].
fn message_digest(message: &[u8]) -> String {
    hex(&HashAlg::Sha256.digest(message))
}

#[test]
fn message_digest_is_the_contracts() {
    let p = format!(
        "{}/../../testdata/sign-request.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value = serde_json::from_slice(&fs::read(p).unwrap()).unwrap();
    let mut ran = 0;
    for c in v["cases"].as_array().unwrap() {
        let Some(want) = c["expect"]["messageDigest"].as_str() else {
            continue;
        };
        let message =
            pp_core::wire::decode_b64url(c["sign"]["sshsig"]["message"].as_str().unwrap()).unwrap();
        assert_eq!(message_digest(&message), want, "{}", c["name"]);
        ran += 1;
    }
    assert_eq!(ran, 2);
}

/// P15: for message-bearing git signing through `pp ssh-sign`, `git cat-file commit HEAD |
/// sha256sum` on the unsigned commit is the "message SHA-256" the approval shows: git hands
/// `pp ssh-sign` that object byte for byte (committer date kept), `pp` sends it as the message,
/// and the contract's display shows its SHA-256.
#[test]
fn the_commit_recipe_for_pp_ssh_sign_gives_the_message_sha256_the_display_shows() {
    let w = common::World::new();
    let keys = w.config.join("ssh-keys.json");
    fs::write(
        &keys,
        serde_json::to_vec(&serde_json::json!({
            "keys": [{ "entry": "ssh-key", "publicKey": signing_key_line() }]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o600)).unwrap();
    // git's signing program: the one-line wrapper the docs give, with this world's config.
    let wrapper = w.root.path().join("pp-ssh-sign");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nPP_CONFIG_DIR='{}' exec '{}' ssh-sign \"$@\"\n",
            w.config.display(),
            env!("CARGO_BIN_EXE_pp")
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
    let pubkey = w.root.path().join("signing.pub");
    fs::write(&pubkey, signing_key_line() + "\n").unwrap();
    let home = w.root.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let git = |args: &[&str], env: &[(&str, &str)]| -> String {
        let o = Command::new("/usr/bin/git")
            .args(args)
            .current_dir(&w.work)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    };
    git(&["init", "-q"], &[]);
    for (k, v) in [
        ("user.name", "Ada Example"),
        ("user.email", "ada@example.invalid"),
        ("gpg.format", "ssh"),
        ("gpg.ssh.program", wrapper.to_str().unwrap()),
        ("user.signingKey", pubkey.to_str().unwrap()),
        ("commit.gpgSign", "false"),
    ] {
        git(&["config", k, v], &[]);
    }
    fs::write(w.work.join("a.txt"), "one\n").unwrap();
    git(&["add", "a.txt"], &[]);
    git(&["commit", "-q", "-m", "first"], &[]);
    fs::write(w.work.join("a.txt"), "two\n").unwrap();
    git(&["add", "a.txt"], &[]);
    // A committer date in the past, so a re-sign that dropped it would change the object.
    git(
        &["commit", "-q", "-m", "Fix the parser"],
        &[("GIT_COMMITTER_DATE", "1700000000 -0700")],
    );
    let unsigned = git(&["cat-file", "commit", "HEAD"], &[]);
    // The recipe, through `sh`.
    let o = Command::new("/bin/sh")
        .args([
            "-c",
            &format!("git cat-file commit HEAD | {}", common::SHA256),
        ])
        .current_dir(&w.work)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let shown = String::from_utf8(o.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    // Sign through pp, keeping the committer date.
    let date = git(&["log", "-1", "--format=%cd", "--date=raw"], &[]);
    git(
        &["commit", "-q", "--amend", "--no-edit", "-S"],
        &[("GIT_COMMITTER_DATE", date.trim())],
    );
    assert!(
        git(&["cat-file", "commit", "HEAD"], &[]).contains("gpgsig -----BEGIN SSH SIGNATURE-----")
    );
    // What pp sent, and the digest the display shows for it.
    let sent: Vec<pp_api::wire::CreateSignApprovalRequest> = w
        .fake
        .calls()
        .iter()
        .filter(|c| c.endpoint == Some(pp_api::wire::Endpoint::SignApproval) && c.status == 200)
        .map(|c| serde_json::from_slice(&c.body).unwrap())
        .collect();
    assert_eq!(sent.len(), 1);
    let s = sent[0].sign.sshsig.as_ref().unwrap();
    let message = pp_core::wire::decode_b64url(s.message.as_deref().unwrap()).unwrap();
    assert_eq!(message, unsigned.as_bytes());
    assert_eq!(message_digest(&message), shown);
}

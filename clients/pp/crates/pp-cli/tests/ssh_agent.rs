// SPDX-License-Identifier: BUSL-1.1
//! `pp ssh-agent` end to end: the real binary on a Unix socket in a temporary config directory,
//! against `FakeServer` on 127.0.0.1 (plan P8, SB24, SB27, SB28; D4, D5, D7). The agent messages
//! are OpenSSH's, built with `pp_ssh::agent` from `testdata/ssh-agent.json` and
//! `testdata/sign-request.json`.

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use common::*;
use pp_api::fake::{ApprovalScript, CreateScript, fake_signature, sign_request_digest};
use pp_api::wire::{CreateRefusal, CreateSignApprovalRequest, Endpoint, WireSign};
use pp_core::wire::decode_b64url;
use pp_ssh::agent::{self, PendingAnswer, Reply};
use pp_ssh::binds::Bind;
use pp_ssh::sshsig::{self, HashAlg};

fn testdata(name: &str) -> serde_json::Value {
    let p = format!("{}/../../testdata/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}

/// The `sign` of `sign-request.json` case `i` (0 direct login, 1 forwarded through two hops,
/// 2 hybrid key, 4 SSHSIG without repo, 5 hash-only SSHSIG on an unbound connection, 6 hash-only
/// SSHSIG forwarded through two hops).
fn case(i: usize) -> WireSign {
    serde_json::from_value(testdata("sign-request.json")["cases"][i]["sign"].clone()).unwrap()
}

fn key_line(i: usize) -> String {
    testdata("ssh-agent.json")["keys"][i]["pubLine"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn b(s: &str) -> Vec<u8> {
    decode_b64url(s).unwrap()
}

fn binds_of(sign: &WireSign) -> Vec<Bind> {
    sign.login
        .as_ref()
        .map(|l| &l.binds)
        .or_else(|| sign.sshsig.as_ref().and_then(|s| s.binds.as_ref()))
        .unwrap()
        .iter()
        .map(|x| Bind {
            host_key: b(&x.host_key),
            session_id: b(&x.session_id),
            signature: b(&x.signature),
            forwarding: x.forwarding,
        })
        .collect()
}

fn write_keys(w: &World, keys: serde_json::Value) {
    let p = w.config.join("ssh-keys.json");
    fs::write(
        &p,
        serde_json::to_vec(&serde_json::json!({ "keys": keys })).unwrap(),
    )
    .unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
}

/// The user test key as `ssh-key` and the hybrid key as `pq-key`, plus an RSA line pp skips.
fn default_keys(w: &World) {
    write_keys(
        w,
        serde_json::json!([
            { "entry": "ssh-key", "publicKey": key_line(0) },
            { "entry": "rsa-key", "publicKey": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7 old-rsa" },
            { "entry": "pq-key", "publicKey": key_line(1) },
        ]),
    );
}

struct Agent {
    child: Option<Child>,
    sock: PathBuf,
}

impl Agent {
    /// Starts `pp ssh-agent` (with `--socket=<sock>` when given) and waits for its line.
    fn start(w: &World, sock: Option<&Path>) -> (Agent, String) {
        let mut args = vec!["ssh-agent".to_owned()];
        if let Some(s) = sock {
            args.push(format!("--socket={}", s.display()));
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut child = w
            .pp(&refs)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let sock = sock.map_or_else(|| w.config.join("ssh/agent.sock"), Path::to_path_buf);
        (
            Agent {
                child: Some(child),
                sock,
            },
            line,
        )
    }

    fn connect(&self) -> UnixStream {
        let s = UnixStream::connect(&self.sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    /// SIGINT, then the exit status and everything the agent wrote on stderr.
    fn stop(mut self) -> (i32, String) {
        kill("INT", self.pid());
        let o = self.child.take().unwrap().wait_with_output().unwrap();
        (o.status.code().unwrap_or(-1), stderr(&o))
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn sock_path(w: &World) -> PathBuf {
    w.root.path().join("s").join("agent.sock")
}

fn roundtrip(s: &mut UnixStream, send: impl FnOnce(&mut UnixStream)) -> Reply {
    send(s);
    agent::read_reply(s).unwrap()
}

fn bind(s: &mut UnixStream, x: &Bind) -> Reply {
    roundtrip(s, |s| agent::write_session_bind(s, x).unwrap())
}

fn sign(s: &mut UnixStream, key: &[u8], data: &[u8]) -> Reply {
    roundtrip(s, |s| agent::write_sign_request(s, key, data, 0).unwrap())
}

/// The `sign` member of every `approvals/sign` the fake received.
fn sent(w: &World) -> Vec<CreateSignApprovalRequest> {
    w.fake
        .calls()
        .iter()
        .filter(|c| c.endpoint == Some(Endpoint::SignApproval))
        .map(|c| serde_json::from_slice(&c.body).unwrap())
        .collect()
}

#[test]
fn the_socket_is_0600_in_a_0700_directory_and_sigint_removes_it() {
    let w = World::new();
    default_keys(&w);
    // The default path: <config>/ssh/agent.sock, its directory created 0700.
    let (a, line) = Agent::start(&w, None);
    let want = w.config.join("ssh/agent.sock");
    assert_eq!(
        line,
        format!("SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;\n", want.display())
    );
    let m = fs::symlink_metadata(&want).unwrap();
    assert!(m.file_type().is_socket());
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
    let d = fs::metadata(w.config.join("ssh")).unwrap();
    assert_eq!(d.permissions().mode() & 0o777, 0o700);
    let (code, err) = a.stop();
    assert_eq!(code, 0, "{err}");
    assert!(fs::symlink_metadata(&want).is_err(), "the socket remains");

    // --socket: the same rules; SIGTERM removes it too.
    let sock = sock_path(&w);
    let (a, line) = Agent::start(&w, Some(&sock));
    assert!(line.starts_with(&format!("SSH_AUTH_SOCK={};", sock.display())));
    assert_eq!(
        fs::metadata(sock.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    kill("TERM", a.pid());
    let mut a = a;
    let st = a.child.take().unwrap().wait().unwrap();
    assert_eq!(st.code(), Some(0));
    assert!(fs::symlink_metadata(&sock).is_err());
}

const STALE_SOCKET_AT: &str = "PP_TEST_STALE_SOCKET_AT";

/// Not a test of its own: `stale_socket` runs this binary again with only this test and
/// `STALE_SOCKET_AT` set, and here the listener is bound and dropped. Without the variable it
/// does nothing.
#[test]
fn stale_socket_maker() {
    if let Some(p) = std::env::var_os(STALE_SOCKET_AT) {
        drop(std::os::unix::net::UnixListener::bind(p).unwrap());
    }
}

/// A socket file nothing listens on: bound, then the listener dropped (the file stays). It is
/// made in a child process. macOS has no `SOCK_CLOEXEC`, so a `pp` that another test thread
/// spawned between `socket` and the close-on-exec flag would inherit a listener made here, and
/// the "stale" socket would go on answering.
fn stale_socket(path: &Path) {
    let dir = path.parent().unwrap();
    fs::create_dir_all(dir).unwrap();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    let st = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "stale_socket_maker", "--test-threads=1", "--quiet"])
        .env(STALE_SOCKET_AT, path)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "the stale socket maker failed");
    assert!(fs::symlink_metadata(path).unwrap().file_type().is_socket());
    assert!(
        UnixStream::connect(path).is_err(),
        "the stale socket still answers"
    );
}

#[test]
fn a_stale_socket_left_by_a_killed_agent_is_replaced_and_said_so() {
    let w = World::new();
    default_keys(&w);
    // The default path, as a launchd restart after a SIGKILL finds it.
    let want = w.config.join("ssh/agent.sock");
    stale_socket(&want);
    let before = fs::symlink_metadata(&want).unwrap().ino();
    let (a, line) = Agent::start(&w, None);
    assert_eq!(
        line,
        format!("SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;\n", want.display())
    );
    let m = fs::symlink_metadata(&want).unwrap();
    assert!(m.file_type().is_socket());
    assert_ne!(m.ino(), before, "the stale socket was not replaced");
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
    // It answers: the new agent is listening on it.
    let mut s = a.connect();
    let r = roundtrip(&mut s, |s| agent::write_request_identities(s).unwrap());
    assert!(matches!(r, Reply::IdentitiesAnswer(_)), "{r:?}");
    drop(s);
    let (code, err) = a.stop();
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("removed a stale socket"), "{err}");
}

#[test]
fn a_live_agents_socket_is_refused_and_left_alone() {
    let w = World::new();
    default_keys(&w);
    let sock = sock_path(&w);
    let (first, _) = Agent::start(&w, Some(&sock));
    let ino = fs::symlink_metadata(&sock).unwrap().ino();
    let o = w.run(&["ssh-agent", &format!("--socket={}", sock.display())]);
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert!(stdout(&o).is_empty());
    assert!(
        stderr(&o).contains("another agent is running"),
        "{}",
        stderr(&o)
    );
    // The first agent's socket is untouched and still answers.
    assert_eq!(fs::symlink_metadata(&sock).unwrap().ino(), ino);
    let mut s = first.connect();
    let r = roundtrip(&mut s, |s| agent::write_request_identities(s).unwrap());
    assert!(matches!(r, Reply::IdentitiesAnswer(_)), "{r:?}");
    drop(s);
    let (code, err) = first.stop();
    assert_eq!(code, 0, "{err}");
}

#[test]
fn a_stopped_agent_with_a_full_queue_is_refused_and_left_alone() {
    // sec review M1: on macOS a full accept queue answers ECONNREFUSED, as no listener does.
    let w = World::new();
    default_keys(&w);
    let sock = sock_path(&w);
    let (first, _) = Agent::start(&w, Some(&sock));
    let ino = fs::symlink_metadata(&sock).unwrap().ino();
    kill("STOP", first.pid());
    let mut held = Vec::new();
    for _ in 0..4096 {
        match UnixStream::connect(&sock) {
            Ok(s) => held.push(s),
            Err(_) => break,
        }
    }
    // A child with a deadline: a second agent that wrongly takes over never exits.
    let mut second = w
        .pp(&["ssh-agent", &format!("--socket={}", sock.display())])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(st) = second.try_wait().unwrap() {
            break Some(st);
        }
        if Instant::now() > deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let took_over = status.is_none();
    let _ = second.kill();
    let o = second.wait_with_output().unwrap();
    kill("CONT", first.pid());
    drop(held);
    assert!(
        !took_over,
        "the second agent took over the socket: {}",
        stderr(&o)
    );
    assert_eq!(o.status.code(), Some(65), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("another agent is running"),
        "{}",
        stderr(&o)
    );
    assert_eq!(fs::symlink_metadata(&sock).unwrap().ino(), ino);
    let (code, err) = first.stop();
    assert_eq!(code, 0, "{err}");
}

#[test]
fn two_agents_started_together_on_a_stale_socket_leave_exactly_one() {
    // sec review L1: the loser must never remove the winner's socket.
    let w = World::new();
    default_keys(&w);
    let sock = sock_path(&w);
    stale_socket(&sock);
    let arg = format!("--socket={}", sock.display());
    let spawn = || {
        w.pp(&["ssh-agent", &arg])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let mut kids = [spawn(), spawn()];
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut exited: Vec<(usize, i32)> = Vec::new();
    while exited.is_empty() && Instant::now() < deadline {
        for (i, k) in kids.iter_mut().enumerate() {
            if let Some(st) = k.try_wait().unwrap() {
                exited.push((i, st.code().unwrap_or(-1)));
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Give a second exit, if one is coming, time to happen.
    std::thread::sleep(Duration::from_millis(500));
    let running: Vec<usize> = (0..2)
        .filter(|&i| kids[i].try_wait().unwrap().is_none())
        .collect();
    for k in &mut kids {
        let _ = k.kill();
        let _ = k.wait();
    }
    assert_eq!(exited.len(), 1, "exited: {exited:?}");
    assert_eq!(exited[0].1, 65, "exited: {exited:?}");
    assert_eq!(running.len(), 1, "running: {running:?}");
}

#[test]
fn the_agent_holds_a_0600_lock_file_beside_its_socket_and_a_symlink_there_is_refused() {
    let w = World::new();
    default_keys(&w);
    let sock = sock_path(&w);
    let lock = PathBuf::from(format!("{}.lock", sock.display()));
    let (a, _) = Agent::start(&w, Some(&sock));
    let m = fs::symlink_metadata(&lock).unwrap();
    assert!(m.file_type().is_file());
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
    let (c, err) = a.stop();
    assert_eq!(c, 0, "{err}");
    // A symlink at the lock path is never followed.
    fs::remove_file(&lock).unwrap();
    let target = w.root.path().join("elsewhere");
    fs::write(&target, "").unwrap();
    std::os::unix::fs::symlink(&target, &lock).unwrap();
    let o = w.run(&["ssh-agent", &format!("--socket={}", sock.display())]);
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert!(
        fs::symlink_metadata(&lock)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(fs::symlink_metadata(&sock).is_err(), "it bound anyway");
}

#[test]
fn an_agent_whose_lock_file_is_removed_stops_as_for_its_socket() {
    // sec re-review R1: without its lock a live agent's socket could be read as stale.
    let w = World::new();
    default_keys(&w);
    let sock = sock_path(&w);
    let lock = PathBuf::from(format!("{}.lock", sock.display()));
    let (a, _) = Agent::start(&w, Some(&sock));
    fs::remove_file(&lock).unwrap();
    let mut a = a;
    let mut child = a.child.take().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break Some(st);
        }
        if Instant::now() > deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = child.kill();
    let o = child.wait_with_output().unwrap();
    assert!(status.is_some(), "the agent kept running without its lock");
    assert_eq!(o.status.code(), Some(69), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("lock file was removed or replaced"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn an_agent_killed_with_sigkill_restarts_on_its_leftover_socket_and_lock() {
    // The goal (launchd KeepAlive): SIGKILL skips the cleanup; the next start must bind.
    let w = World::new();
    default_keys(&w);
    let want = w.config.join("ssh/agent.sock");
    let (a, _) = Agent::start(&w, None);
    kill("KILL", a.pid());
    let mut a = a;
    let _ = a.child.take().unwrap().wait();
    assert!(
        fs::symlink_metadata(&want).unwrap().file_type().is_socket(),
        "no leftover socket"
    );
    assert!(
        fs::symlink_metadata(format!("{}.lock", want.display())).is_ok(),
        "no leftover lock"
    );
    let (b, line) = Agent::start(&w, None);
    assert_eq!(
        line,
        format!("SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;\n", want.display())
    );
    let mut s = b.connect();
    let r = roundtrip(&mut s, |s| agent::write_request_identities(s).unwrap());
    assert!(matches!(r, Reply::IdentitiesAnswer(_)), "{r:?}");
    drop(s);
    let (c, err) = b.stop();
    assert_eq!(c, 0, "{err}");
    assert!(err.contains("removed a stale socket"), "{err}");
}

#[test]
fn a_symlink_at_the_socket_path_is_refused_even_to_a_stale_socket_and_not_removed() {
    let w = World::new();
    default_keys(&w);
    let target = w.root.path().join("t").join("real.sock");
    stale_socket(&target);
    let sock = sock_path(&w);
    fs::create_dir(sock.parent().unwrap()).unwrap();
    fs::set_permissions(sock.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&target, &sock).unwrap();
    let o = w.run(&["ssh-agent", &format!("--socket={}", sock.display())]);
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert!(stderr(&o).contains("already exists"), "{}", stderr(&o));
    assert!(
        fs::symlink_metadata(&sock)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(
        fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_socket()
    );
}

#[test]
fn an_existing_socket_path_or_a_bad_path_is_refused_before_listening() {
    let w = World::new();
    default_keys(&w);
    let sock = sock_path(&w);
    fs::create_dir(sock.parent().unwrap()).unwrap();
    fs::set_permissions(sock.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(&sock, "").unwrap();
    let o = w.run(&["ssh-agent", &format!("--socket={}", sock.display())]);
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert!(stdout(&o).is_empty());
    assert!(stderr(&o).contains("already exists"), "{}", stderr(&o));
    // A directory that is not 0700.
    let open = w.root.path().join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
    let o = w.run(&["ssh-agent", &format!("--socket={}/a.sock", open.display())]);
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    // Over 100 bytes, relative, or with a character a shell would interpret.
    let long = format!("--socket=/tmp/{}", "a".repeat(100));
    let quote = format!("--socket={}/a'b.sock", w.root.path().display());
    for arg in [long.as_str(), "--socket=rel.sock", quote.as_str()] {
        let o = w.run(&["ssh-agent", arg]);
        assert_eq!(code(&o), 65, "{arg}: {}", stderr(&o));
        assert!(stdout(&o).is_empty());
    }
    // The socket's directory may be created, but not its missing ancestors (review F5).
    let deep = w.root.path().join("missing");
    let o = w.run(&[
        "ssh-agent",
        &format!("--socket={}/dir/a.sock", deep.display()),
    ]);
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert!(
        fs::symlink_metadata(&deep).is_err(),
        "an ancestor was created"
    );
    // No ssh-keys.json.
    fs::remove_file(w.config.join("ssh-keys.json")).unwrap();
    let o = w.run(&[
        "ssh-agent",
        &format!("--socket={}/b.sock", sock.parent().unwrap().display()),
    ]);
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn request_identities_lists_only_the_known_key_types_of_ssh_keys_json() {
    let w = World::new();
    default_keys(&w);
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let mut s = a.connect();
    let r = roundtrip(&mut s, |s| agent::write_request_identities(s).unwrap());
    let v = testdata("ssh-agent.json");
    assert_eq!(
        r,
        Reply::IdentitiesAnswer(vec![
            (
                b(v["keys"][0]["publicKey"].as_str().unwrap()),
                "ssh-key".to_owned()
            ),
            (
                b(v["keys"][1]["publicKey"].as_str().unwrap()),
                "MLDSA44-ED25519 test key".to_owned()
            ),
        ])
    );
    drop(a);
    assert_eq!(w.total_calls(), 0);

    // The bytes are OpenSSH's own vector when the comments are (the ref when a line has none).
    let w = World::new();
    let hybrid: String = key_line(1).split(' ').take(2).collect::<Vec<_>>().join(" ");
    write_keys(
        &w,
        serde_json::json!([
            { "entry": "ssh-key", "publicKey": key_line(0) },
            { "entry": "hybrid-key", "publicKey": hybrid },
        ]),
    );
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let mut s = a.connect();
    agent::write_request_identities(&mut s).unwrap();
    let mut len = [0u8; 4];
    s.read_exact(&mut len).unwrap();
    let mut body = vec![0u8; usize::try_from(u32::from_be_bytes(len)).unwrap()];
    s.read_exact(&mut body).unwrap();
    let hex: String = len
        .iter()
        .chain(&body)
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hex, v["messages"][1]["hex"].as_str().unwrap());
}

#[test]
fn a_login_without_a_bind_is_failure_and_no_request_is_sent() {
    let w = World::new();
    default_keys(&w);
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let mut s = a.connect();
    let c = case(0);
    assert_eq!(sign(&mut s, &b(&c.public_key), &b(&c.data)), Reply::Failure);
    // The last bind forwarding: nothing authenticates through it.
    let mut hop = binds_of(&c)[0].clone();
    hop.forwarding = true;
    let mut s = a.connect();
    assert_eq!(bind(&mut s, &hop), Reply::Success);
    assert_eq!(sign(&mut s, &b(&c.public_key), &b(&c.data)), Reply::Failure);
    let (_, err) = a.stop();
    assert_eq!(w.total_calls(), 0);
    assert!(err.contains("without session-bind"), "{err}");
    assert!(!err.contains("git"), "the user name leaked: {err}");
}

#[test]
fn a_login_sign_sends_the_binds_in_order_and_returns_the_fakes_signature() {
    for i in [0usize, 2] {
        let w = World::new();
        default_keys(&w);
        let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
        let mut c = case(i);
        let mut s = a.connect();
        for x in binds_of(&c) {
            assert_eq!(bind(&mut s, &x), Reply::Success);
        }
        let data = b(&c.data);
        let r = sign(&mut s, &b(&c.public_key), &data);
        assert_eq!(
            r,
            Reply::SignResponse(fake_signature(&c.algorithm, &data)),
            "case {i}"
        );
        let got = sent(&w);
        assert_eq!(got.len(), 1);
        if i == 2 {
            // The hybrid key is `pq-key` in this ssh-keys.json.
            c.entry_ref = "pq-key".into();
        }
        assert_eq!(got[0].sign, c, "case {i}");
        assert_eq!(
            Some(got[0].request_digest.clone()),
            sign_request_digest(&c, &w.device_id)
        );
        assert_eq!(w.calls(Endpoint::Sign), 1);
        let (_, err) = a.stop();
        assert!(err.contains("Waiting for approval "), "{err}");
        assert!(err.contains("SSH login with SHA256:"), "{err}");
    }
}

#[test]
fn a_forwarded_chain_is_sent_exactly_as_received() {
    let w = World::new();
    write_keys(
        &w,
        serde_json::json!([{ "entry": "ssh-key", "version": "v2", "publicKey": key_line(0) }]),
    );
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let c = case(1);
    let binds = binds_of(&c);
    assert_eq!(binds.len(), 3);
    let mut s = a.connect();
    for x in &binds {
        assert_eq!(bind(&mut s, x), Reply::Success);
    }
    // An identical repeat of a hop is a no-op: the list sent keeps each session id once (the
    // server refuses duplicates).
    assert_eq!(bind(&mut s, &binds[0]), Reply::Success);
    let data = b(&c.data);
    assert!(matches!(
        sign(&mut s, &b(&c.public_key), &data),
        Reply::SignResponse(_)
    ));
    let got = sent(&w);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].sign, c);
    let (_, err) = a.stop();
    assert!(err.contains("forwarded through 2 hops"), "{err}");
}

#[test]
fn add_remove_lock_and_unknown_extensions_are_failure() {
    let w = World::new();
    default_keys(&w);
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let mut s = a.connect();
    // ADD_IDENTITY (17), REMOVE_IDENTITY (18), REMOVE_ALL (19), LOCK (22), UNLOCK (23),
    // ADD_ID_CONSTRAINED (25), and an extension other than session-bind (27).
    let mut other_ext = Vec::new();
    other_ext.extend_from_slice(&(18u32).to_be_bytes());
    other_ext.extend_from_slice(b"query@openssh.com\0");
    let frames: Vec<(u8, Vec<u8>)> = vec![
        (17, vec![0, 0, 0, 3, b'a', b'b', b'c']),
        (18, vec![0, 0, 0, 0]),
        (19, vec![]),
        (22, vec![0, 0, 0, 1, b'p']),
        (23, vec![0, 0, 0, 1, b'p']),
        (25, vec![]),
        (27, other_ext),
        (99, vec![]),
    ];
    for (t, body) in frames {
        let mut f = (u32::try_from(body.len() + 1).unwrap())
            .to_be_bytes()
            .to_vec();
        f.push(t);
        f.extend(body);
        s.write_all(&f).unwrap();
        assert_eq!(
            agent::read_reply(&mut s).unwrap(),
            Reply::Failure,
            "type {t}"
        );
    }
    // The connection is still in step.
    assert!(matches!(
        roundtrip(&mut s, |s| agent::write_request_identities(s).unwrap()),
        Reply::IdentitiesAnswer(_)
    ));
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn a_message_over_262_144_bytes_closes_the_connection_and_the_agent_carries_on() {
    let w = World::new();
    default_keys(&w);
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let mut s = a.connect();
    // 262 145 announced; nothing else sent. The agent closes without reading more.
    s.write_all(&262_145u32.to_be_bytes()).unwrap();
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    let mut s = a.connect();
    assert!(matches!(
        roundtrip(&mut s, |s| agent::write_request_identities(s).unwrap()),
        Reply::IdentitiesAnswer(_)
    ));
}

#[test]
fn the_17th_connection_is_refused_and_a_freed_slot_is_reused() {
    let w = World::new();
    default_keys(&w);
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let mut open: Vec<UnixStream> = Vec::new();
    for _ in 0..16 {
        let mut s = a.connect();
        // Each one answered: its thread holds a slot.
        assert!(matches!(
            roundtrip(&mut s, |s| agent::write_request_identities(s).unwrap()),
            Reply::IdentitiesAnswer(_)
        ));
        open.push(s);
    }
    let mut extra = a.connect();
    let mut rest = Vec::new();
    // Closed by the agent at once (a write may race the close; the read is what counts).
    let _ = agent::write_request_identities(&mut extra);
    let _ = extra.read_to_end(&mut rest);
    assert!(rest.is_empty());
    drop(open.pop());
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let mut s = a.connect();
        let _ = agent::write_request_identities(&mut s);
        if let Ok(Reply::IdentitiesAnswer(_)) = agent::read_reply(&mut s) {
            break;
        }
        assert!(Instant::now() < end, "the freed slot was never reused");
        std::thread::sleep(Duration::from_millis(50));
    }
    let (_, err) = a.stop();
    assert!(err.contains("16 connections are open"), "{err}");
}

#[test]
fn a_bad_bind_fails_the_connection_and_even_an_sshsig_sign_then_sends_nothing() {
    let w = World::new();
    default_keys(&w);
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let c = case(0);
    let good = &binds_of(&c)[0];
    // A session-bind whose forwarding byte is 2: does not parse (P5 review F3).
    let mut s = a.connect();
    let mut raw = Vec::new();
    agent::write_session_bind(&mut raw, good).unwrap();
    *raw.last_mut().unwrap() = 2;
    s.write_all(&raw).unwrap();
    assert_eq!(agent::read_reply(&mut s).unwrap(), Reply::Failure);
    // An SSHSIG sign request (ssh-agent.json) on the failed connection.
    let v = testdata("ssh-agent.json");
    let sshsig = v["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"].as_str().unwrap().contains("SSHSIG"))
        .unwrap();
    let hex = sshsig["hex"].as_str().unwrap();
    let frame: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    s.write_all(&frame).unwrap();
    assert_eq!(agent::read_reply(&mut s).unwrap(), Reply::Failure);
    // A good bind and a login after it: still refused on this connection.
    assert_eq!(bind(&mut s, good), Reply::Failure);
    assert_eq!(sign(&mut s, &b(&c.public_key), &b(&c.data)), Reply::Failure);
    let (_, err) = a.stop();
    assert_eq!(w.total_calls(), 0);
    assert!(err.contains("malformed session-bind"), "{err}");
    assert!(err.contains("after a refused session-bind"), "{err}");
}

/// Final code review, item 6: a bind with an empty host signature is refused locally (the
/// session-bind refused path), never sent to the server to be refused there.
#[test]
fn a_bind_with_an_empty_signature_is_refused_locally_and_nothing_is_sent() {
    let w = World::new();
    default_keys(&w);
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let c = case(0);
    let mut empty = binds_of(&c)[0].clone();
    empty.signature.clear();
    let mut s = a.connect();
    assert_eq!(bind(&mut s, &empty), Reply::Failure);
    assert_eq!(sign(&mut s, &b(&c.public_key), &b(&c.data)), Reply::Failure);
    let (_, err) = a.stop();
    assert_eq!(w.total_calls(), 0);
    assert!(err.contains("malformed session-bind"), "{err}");
    assert!(err.contains("after a refused session-bind"), "{err}");
}

const WARNING: &str = "pp: do not use this line to identify your own request; compare the hash you computed from your own data with the phone";

/// The full hash an SSHSIG signed-data blob carries, in lower-case hex.
fn hash_of(data: &[u8]) -> String {
    let parsed = pp_ssh::sshsig::parse_signed_data(data).unwrap();
    parsed.hash.iter().map(|x| format!("{x:02x}")).collect()
}

/// SB28a: an SSHSIG on the socket goes out hash-only (no message, no repo), with the
/// connection's forwarding binds; one stderr line with the namespace and the full hash, then the
/// fixed warning line.
#[test]
fn an_sshsig_on_the_socket_goes_out_hash_only_with_its_binds_and_the_warning_line() {
    for i in [5usize, 6] {
        let w = World::new();
        default_keys(&w);
        let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
        let c = case(i);
        assert!(c.sshsig.as_ref().unwrap().message.is_none());
        let mut s = a.connect();
        if i == 6 {
            for x in binds_of(&c) {
                assert!(x.forwarding);
                assert_eq!(bind(&mut s, &x), Reply::Success);
            }
        }
        let data = b(&c.data);
        assert_eq!(
            sign(&mut s, &b(&c.public_key), &data),
            Reply::SignResponse(fake_signature(&c.algorithm, &data)),
            "case {i}"
        );
        let got = sent(&w);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].sign, c, "case {i}");
        assert_eq!(
            Some(got[0].request_digest.clone()),
            sign_request_digest(&c, &w.device_id)
        );
        let (_, err) = a.stop();
        let hash = hash_of(&data);
        let ns = if i == 5 { "file" } else { "git" };
        let lines: Vec<&str> = err.lines().collect();
        let at = lines
            .iter()
            .position(|l| l.contains(&hash))
            .unwrap_or_else(|| panic!("{err}"));
        assert!(lines[at].contains(&format!("namespace {ns}")), "{err}");
        assert!(lines[at].contains("sha512"), "{err}");
        assert_eq!(lines[at + 1], WARNING, "{err}");
        assert_eq!(
            lines.iter().filter(|l| l.contains(&hash)).count(),
            1,
            "{err}"
        );
        if i == 6 {
            assert!(err.contains("forwarded through 2 hops"), "{err}");
        }
        assert!(err.contains("Waiting for approval "), "{err}");
    }
}

/// An SSHSIG on a login's connection (a non-forwarding bind) is refused locally; nothing is sent.
#[test]
fn an_sshsig_on_a_login_connection_sends_nothing() {
    let w = World::new();
    default_keys(&w);
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let mut s = a.connect();
    assert_eq!(bind(&mut s, &binds_of(&case(0))[0]), Reply::Success);
    let c = case(5);
    assert_eq!(sign(&mut s, &b(&c.public_key), &b(&c.data)), Reply::Failure);
    let (_, err) = a.stop();
    assert_eq!(w.total_calls(), 0);
    assert!(err.contains("login connection"), "{err}");
}

/// `pp ssh-agent pending [--socket] [--check <hash>]` (SB28b).
fn pending(w: &World, sock: &Path, extra: &[&str]) -> std::process::Output {
    let flag = format!("--socket={}", sock.display());
    let mut args = vec!["ssh-agent", "pending", flag.as_str()];
    args.extend_from_slice(extra);
    w.run(&args)
}

/// SB28b: `pp ssh-agent pending` prints the warning and the instructions first, then every
/// hash-only request the agent is waiting on; `--check` exits 0 when the hash is pending and 1
/// when not. Nothing of the data or a signature is printed.
#[test]
fn pp_ssh_agent_pending_lists_the_waiting_hash_only_requests_and_check_tells_them_apart() {
    let w = World::new();
    default_keys(&w);
    w.fake.push_script(ApprovalScript::never());
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let sock = a.sock.clone();
    // nothing pending yet
    let o = pending(&w, &sock, &[]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let empty = stdout(&o);
    assert!(
        empty.contains("no hash-only SSHSIG request is waiting"),
        "{empty}"
    );
    let c = case(6);
    let data = b(&c.data);
    let hash = hash_of(&data);
    let o = pending(&w, &sock, &["--check", &hash]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));

    // a forwarded hash-only request that waits for ever (the fake never decides)
    let mut s = a.connect();
    for x in binds_of(&c) {
        assert_eq!(bind(&mut s, &x), Reply::Success);
    }
    agent::write_sign_request(&mut s, &b(&c.public_key), &data, 0).unwrap();
    wait_listed(&w, &a, 1);

    let o = pending(&w, &sock, &[]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    let warn = out.find("do not use").unwrap_or_else(|| panic!("{out}"));
    let how = out
        .find("compute the hash")
        .unwrap_or_else(|| panic!("{out}"));
    let at = out.find(&hash).unwrap_or_else(|| panic!("{out}"));
    assert!(
        warn < at && how < at,
        "warning and instructions first: {out}"
    );
    assert!(out.contains("look for this hash in your approval"), "{out}");
    assert!(out.contains("and this namespace"), "{out}");
    let entry = &out[out[..at]
        .rfind(
            "

",
        )
        .unwrap_or(0)..];
    assert!(entry.contains("namespace git"), "{out}");
    assert!(entry.contains("sha512"), "{out}");
    let v = testdata("ssh-agent.json");
    let fp = v["keys"][0]["fingerprint"].as_str().unwrap();
    assert!(entry.contains(fp), "{out}");
    let hops = testdata("sign-request.json")["cases"][6]["expect"]["hops"].clone();
    for h in hops.as_array().unwrap() {
        assert!(entry.contains(h.as_str().unwrap()), "{out}");
    }
    assert!(entry.contains("forwarded through 2 hops"), "{out}");
    for secret in [
        c.data.as_str(),
        &binds_of(&c)[0]
            .signature
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>(),
    ] {
        assert!(!out.contains(secret), "{out}");
    }

    // --check: exactly this hash (any case) is pending; another is not
    assert_eq!(code(&pending(&w, &sock, &["--check", &hash])), 0);
    assert_eq!(
        code(&pending(&w, &sock, &["--check", &hash.to_uppercase()])),
        0
    );
    let mut other = hash.clone();
    other.replace_range(..1, if other.starts_with('0') { "1" } else { "0" });
    let o = pending(&w, &sock, &["--check", &other]);
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains("do not use"), "{}", stderr(&o));
    // a check that is not a hash is a usage error
    assert_eq!(code(&pending(&w, &sock, &["--check", "xyz"])), 64);
    drop(s);
    let _ = a.stop();
}

/// The pending answer an agent gives this connection.
fn query(s: &mut UnixStream) -> PendingAnswer {
    match roundtrip(s, |s| agent::write_pending_query(s).unwrap()) {
        Reply::Pending(p) => p,
        other => panic!("{other:?}"),
    }
}

/// Waits until the agent lists `n` requests in all (an unbound connection sees every one).
fn wait_listed(w: &World, a: &Agent, n: usize) {
    w.wait_until(&format!("{n} listed"), || {
        let p = query(&mut a.connect());
        p.entries.len() + p.others as usize == n
    });
}

const NO_BIND: &str = "no session bind (local, or forwarded by a client that does not bind)";

/// P14 review M1: `--check <hash> [--namespace <ns>]` exits 0 only for exactly one match and
/// prints what it matched (namespace, algorithm, key, hops) and how many others wait; the same
/// hash under another namespace is 1 with `--namespace`; a hash listed more than once is 2.
#[test]
fn check_needs_exactly_one_match_and_prints_what_it_matched() {
    let w = World::new();
    default_keys(&w);
    for _ in 0..3 {
        w.fake.push_script(ApprovalScript::never());
    }
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let sock = a.sock.clone();
    let key = b(&case(5).public_key);
    let fp = testdata("ssh-agent.json")["keys"][0]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    let msg = b"the same bytes, signed in two namespaces\n";
    let git = sshsig::signed_data("git", HashAlg::Sha512, msg).unwrap();
    let file = sshsig::signed_data("file", HashAlg::Sha512, msg).unwrap();
    let hash = hash_of(&git);
    assert_eq!(hash, hash_of(&file));

    let mut s1 = a.connect();
    agent::write_sign_request(&mut s1, &key, &git, 0).unwrap();
    wait_listed(&w, &a, 1);
    let o = pending(&w, &sock, &["--check", &hash, "--namespace", "git"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("namespace git, sha512"), "{out}");
    assert!(out.contains(&hash), "{out}");
    assert!(out.contains(&fp), "{out}");
    assert!(out.contains(NO_BIND), "{out}");
    assert!(
        out.contains("0 other request(s) waiting that do not match"),
        "{out}"
    );
    assert_eq!(code(&pending(&w, &sock, &["--check", &hash])), 0);
    // the hash under a namespace nobody asked for
    let o = pending(&w, &sock, &["--check", &hash, "--namespace", "file"]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));

    // another process asks for the same hash under another namespace
    let mut s2 = a.connect();
    agent::write_sign_request(&mut s2, &key, &file, 0).unwrap();
    wait_listed(&w, &a, 2);
    let o = pending(&w, &sock, &["--check", &hash]);
    assert_eq!(code(&o), 2, "{}", stderr(&o));
    assert!(stderr(&o).contains("more than once"), "{}", stderr(&o));
    assert!(stdout(&o).is_empty(), "{}", stdout(&o));
    let o = pending(&w, &sock, &["--check", &hash, "--namespace", "git"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("namespace git"), "{out}");
    assert!(!out.contains("namespace file"), "{out}");
    assert!(
        out.contains("1 other request(s) waiting that do not match"),
        "{out}"
    );
    assert!(
        stderr(&o).contains("do not ask them to approve"),
        "{}",
        stderr(&o)
    );

    // and the same hash in the same namespace again
    let mut s3 = a.connect();
    agent::write_sign_request(&mut s3, &key, &git, 0).unwrap();
    wait_listed(&w, &a, 3);
    let o = pending(&w, &sock, &["--check", &hash, "--namespace", "git"]);
    assert_eq!(code(&o), 2, "{}", stderr(&o));

    // --namespace needs --check and a namespace's grammar
    for extra in [
        &["--namespace", "git"][..],
        &["--check", &hash, "--namespace", "a b"],
        &["--check", &hash, "--namespace", ""],
        &["--check", &hash, "--namespace", "git", "--namespace", "git"],
    ] {
        assert_eq!(code(&pending(&w, &sock, extra)), 64, "{extra:?}");
    }
    drop((s1, s2, s3));
    let _ = a.stop();
}

/// `pp ssh-agent pending --help` prints the usage and the exit codes, without asking any agent.
#[test]
fn pending_help_names_the_exit_codes() {
    let w = World::new();
    let o = w.run(&["ssh-agent", "pending", "--help"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    for want in [
        "--check <hash>",
        "--namespace <ns>",
        "0  exactly one",
        "1  ",
        "2  ",
        "64 ",
        "65 ",
        "69 ",
    ] {
        assert!(out.contains(want), "{want}: {out}");
    }
}

/// P15: with no `--socket`, no `$SSH_AUTH_SOCK` and no config directory, pending works out no
/// socket and exits 65, and `--help` lists that code.
#[test]
fn pending_with_no_socket_to_work_out_exits_65_as_its_help_says() {
    let w = World::new();
    let o = w
        .pp(&["ssh-agent", "pending"])
        .env_remove("PP_CONFIG_DIR")
        .env_remove("HOME")
        .output()
        .unwrap();
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    let help = stdout(&w.run(&["ssh-agent", "pending", "--help"]));
    let line = help
        .lines()
        .find(|l| l.trim_start().starts_with("65 "))
        .unwrap_or_else(|| panic!("no 65 line: {help}"));
    assert!(line.contains("socket"), "{line}");
}

/// P14 review M2: a connection with binds sees only the requests whose binds are its own (the
/// same forwarding path) and a count of the rest, without their hashes or hops; an unbound
/// connection sees every request.
#[test]
fn a_bound_connection_sees_only_its_own_paths_requests_and_a_count_of_the_rest() {
    let w = World::new();
    default_keys(&w);
    w.fake.push_script(ApprovalScript::never());
    w.fake.push_script(ApprovalScript::never());
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let local = case(5);
    let fwd = case(6);
    let mut s1 = a.connect();
    agent::write_sign_request(&mut s1, &b(&local.public_key), &b(&local.data), 0).unwrap();
    let mut s2 = a.connect();
    for x in binds_of(&fwd) {
        assert_eq!(bind(&mut s2, &x), Reply::Success);
    }
    agent::write_sign_request(&mut s2, &b(&fwd.public_key), &b(&fwd.data), 0).unwrap();
    wait_listed(&w, &a, 2);
    let local_hash = hash_of(&b(&local.data));
    let fwd_hash = hash_of(&b(&fwd.data));
    let hex = |h: &[u8]| h.iter().map(|x| format!("{x:02x}")).collect::<String>();

    // unbound: both, nothing hidden
    let all = query(&mut a.connect());
    assert_eq!(all.others, 0);
    let mut seen: Vec<String> = all.entries.iter().map(|e| hex(&e.hash)).collect();
    seen.sort();
    let mut want = vec![local_hash.clone(), fwd_hash.clone()];
    want.sort();
    assert_eq!(seen, want);

    // the forwarded request's own path: only it, and one other
    let mut q = a.connect();
    for x in binds_of(&fwd) {
        assert_eq!(bind(&mut q, &x), Reply::Success);
    }
    let mut raw = Vec::new();
    agent::write_pending_query(&mut raw).unwrap();
    q.write_all(&raw).unwrap();
    let mut frame = [0u8; 4];
    q.read_exact(&mut frame).unwrap();
    let mut rest = vec![0u8; u32::from_be_bytes(frame) as usize];
    q.read_exact(&mut rest).unwrap();
    let mut whole = frame.to_vec();
    whole.extend_from_slice(&rest);
    let p = match agent::read_reply(&mut whole.as_slice()).unwrap() {
        Reply::Pending(p) => p,
        other => panic!("{other:?}"),
    };
    assert_eq!(p.others, 1);
    assert_eq!(p.entries.len(), 1);
    assert_eq!(hex(&p.entries[0].hash), fwd_hash);
    let hops: Vec<String> = testdata("sign-request.json")["cases"][6]["expect"]["hops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(p.entries[0].hops, hops);
    // nothing of the local request in the bytes this connection got
    let local_bytes = b(&local.data);
    let local_raw = &local_bytes[local_bytes.len() - 64..];
    assert!(!contains(&whole, local_raw));

    // another forwarding path (its first hop only): nothing listed, both counted
    let mut q = a.connect();
    assert_eq!(bind(&mut q, &binds_of(&fwd)[0]), Reply::Success);
    let p = query(&mut q);
    assert!(p.entries.is_empty(), "{p:?}");
    assert_eq!(p.others, 2);
    // a login's connection (a non-forwarding bind): likewise
    let mut q = a.connect();
    assert_eq!(bind(&mut q, &binds_of(&case(0))[0]), Reply::Success);
    let p = query(&mut q);
    assert!(p.entries.is_empty(), "{p:?}");
    assert_eq!(p.others, 2);
    drop((s1, s2));
    let _ = a.stop();
}

/// P14 review L2: a request is listed only once `approvals/sign` answered pending; one the server
/// refuses never appears, even while the server has not answered.
#[test]
fn a_request_the_server_refuses_is_never_listed() {
    let w = World::new();
    default_keys(&w);
    w.fake.hold_sign_create(Duration::from_millis(1500));
    w.fake
        .push_script(ApprovalScript::refuse_create(CreateScript::Refused(
            CreateRefusal::Policy,
        )));
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let c = case(5);
    let data = b(&c.data);
    let hash = hash_of(&data);
    let mut s = a.connect();
    agent::write_sign_request(&mut s, &b(&c.public_key), &data, 0).unwrap();
    w.wait_until("the approval is asked for", || {
        w.calls(Endpoint::SignApproval) == 1
    });
    // the server holds its answer: not listed yet
    let p = query(&mut a.connect());
    assert_eq!((p.entries.len(), p.others), (0, 0), "{p:?}");
    assert_eq!(code(&pending(&w, &a.sock, &["--check", &hash])), 1);
    // refused: never listed
    assert_eq!(agent::read_reply(&mut s).unwrap(), Reply::Failure);
    let p = query(&mut a.connect());
    assert_eq!((p.entries.len(), p.others), (0, 0), "{p:?}");
    let (_, err) = a.stop();
    assert!(err.contains("by policy"), "{err}");
}

/// P14 review L4: the pending query is refused on a connection that failed, as a sign is.
#[test]
fn the_pending_query_is_refused_on_a_failed_connection() {
    let w = World::new();
    default_keys(&w);
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let good = &binds_of(&case(0))[0];
    let mut s = a.connect();
    let mut raw = Vec::new();
    agent::write_session_bind(&mut raw, good).unwrap();
    *raw.last_mut().unwrap() = 2;
    s.write_all(&raw).unwrap();
    assert_eq!(agent::read_reply(&mut s).unwrap(), Reply::Failure);
    assert_eq!(
        roundtrip(&mut s, |s| agent::write_pending_query(s).unwrap()),
        Reply::Failure
    );
    // a refused (well-formed) bind fails the connection too: a bind after a non-forwarding one
    let mut s = a.connect();
    assert_eq!(bind(&mut s, good), Reply::Success);
    assert_eq!(bind(&mut s, &binds_of(&case(1))[0]), Reply::Failure);
    assert_eq!(
        roundtrip(&mut s, |s| agent::write_pending_query(s).unwrap()),
        Reply::Failure
    );
    // a fresh connection is answered
    let p = query(&mut a.connect());
    assert!(p.entries.is_empty());
    drop(a);
}

/// P14 review L4: an entry leaves the list when its request is answered, declined, or its
/// requester hangs up (the approval is then cancelled).
#[test]
fn an_entry_leaves_the_list_when_answered_declined_or_the_requester_hangs_up() {
    let w = World::new();
    default_keys(&w);
    w.fake.push_script(ApprovalScript::approve().after(3));
    w.fake.push_script(ApprovalScript::deny().after(3));
    w.fake.push_script(ApprovalScript::never());
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let c = case(5);
    let key = b(&c.public_key);
    let data = b(&c.data);
    // answered (approved and signed), then declined
    for want in [
        Reply::SignResponse(fake_signature(&c.algorithm, &data)),
        Reply::Failure,
    ] {
        let mut s = a.connect();
        agent::write_sign_request(&mut s, &key, &data, 0).unwrap();
        wait_listed(&w, &a, 1);
        assert_eq!(agent::read_reply(&mut s).unwrap(), want);
        let p = query(&mut a.connect());
        assert_eq!((p.entries.len(), p.others), (0, 0), "{p:?}");
    }
    // the requester hangs up while waiting
    let mut s = a.connect();
    agent::write_sign_request(&mut s, &key, &data, 0).unwrap();
    wait_listed(&w, &a, 1);
    drop(s);
    wait_listed(&w, &a, 0);
    w.wait_until("the approval is cancelled", || {
        w.calls(Endpoint::ApprovalsCancel) == 1
    });
    let (_, err) = a.stop();
    assert!(err.contains("hung up"), "{err}");
}

/// P14 re-check R2: a requester that hangs up after approval, while `sign` is backing off (a 429,
/// or the vault answering `unavailable`), gets its approved, unspent approval cancelled.
#[test]
fn a_hang_up_during_the_sign_back_off_cancels_the_approved_approval() {
    for rate_limited in [true, false] {
        let w = World::new();
        default_keys(&w);
        if rate_limited {
            w.fake.push_script(ApprovalScript::approve());
            w.fake.respond_once(
                Endpoint::Sign,
                429,
                r#"{"error":"rate_limited","retryAfterSeconds":30}"#,
            );
        } else {
            w.fake.push_script(
                ApprovalScript::approve()
                    .refuse_sign(pp_api::wire::SignRefusal::Unavailable, Some(30)),
            );
        }
        let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
        let c = case(5);
        let mut s = a.connect();
        agent::write_sign_request(&mut s, &b(&c.public_key), &b(&c.data), 0).unwrap();
        w.wait_until("the vault is asked to sign", || {
            w.calls(Endpoint::Sign) == 1
        });
        drop(s);
        w.wait_until("the approval is cancelled", || {
            w.calls(Endpoint::ApprovalsCancel) == 1
        });
        assert_eq!(w.calls(Endpoint::Sign), 1, "rate limited {rate_limited}");
        let (_, err) = a.stop();
        assert!(err.contains("hung up"), "{err}");
    }
}

/// Final code review, item 2: once the grant is spent, the vault answers a key or signing failure
/// as `no_grant`. That is final: `sign` is asked once, never again after a back-off, and the
/// line tells the owner to approve the request again.
#[test]
fn a_no_grant_from_sign_is_final_and_says_to_approve_again() {
    let w = World::new();
    default_keys(&w);
    w.fake.push_script(
        ApprovalScript::approve().refuse_sign(pp_api::wire::SignRefusal::NoGrant, None),
    );
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let c = case(0);
    let mut s = a.connect();
    assert_eq!(bind(&mut s, &binds_of(&c)[0]), Reply::Success);
    assert_eq!(sign(&mut s, &b(&c.public_key), &b(&c.data)), Reply::Failure);
    assert_eq!(w.calls(Endpoint::Sign), 1);
    let (_, err) = a.stop();
    assert!(
        err.contains("the signature was refused (no grant): the approval is spent or was never granted; approve the request again"),
        "{err}"
    );
}

/// SB28b: only a pp agent answers the query; any other agent (FAILURE) or no agent is 69, and
/// the socket defaults to SSH_AUTH_SOCK.
#[test]
fn pending_against_another_agent_or_none_is_unavailable_and_ssh_auth_sock_is_the_default() {
    let w = World::new();
    let other = w.root.path().join("other.sock");
    let listener = std::os::unix::net::UnixListener::bind(&other).unwrap();
    let t = std::thread::spawn(move || {
        let (mut c, _) = listener.accept().unwrap();
        let _ = agent::read_message(&mut c);
        agent::write_failure(&mut c).unwrap();
    });
    let o = w
        .pp(&["ssh-agent", "pending"])
        .env("SSH_AUTH_SOCK", &other)
        .output()
        .unwrap();
    t.join().unwrap();
    assert_eq!(code(&o), 69, "{}", stderr(&o));
    assert!(stderr(&o).contains("not a pp ssh-agent"), "{}", stderr(&o));
    let o = pending(
        &w,
        &w.root.path().join("none.sock"),
        &["--check", &"a".repeat(128)],
    );
    assert_eq!(code(&o), 69, "{}", stderr(&o));
}

#[test]
fn an_oversize_login_or_an_unknown_key_sends_nothing() {
    let w = World::new();
    default_keys(&w);
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let c = case(0);
    let mut s = a.connect();
    assert_eq!(bind(&mut s, &binds_of(&c)[0]), Reply::Success);
    assert_eq!(
        sign(&mut s, &b(&c.public_key), &vec![0x41; 65_537]),
        Reply::Failure
    );
    assert_eq!(sign(&mut s, &[7u8; 51], &b(&c.data)), Reply::Failure);
    assert_eq!(sign(&mut s, &vec![7u8; 2049], &b(&c.data)), Reply::Failure);
    drop(a);
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn a_decline_and_a_server_that_cannot_sign_answer_failure_with_one_line() {
    let w = World::new();
    default_keys(&w);
    w.fake.push_script(ApprovalScript::deny());
    let (a, _) = Agent::start(&w, Some(&sock_path(&w)));
    let c = case(0);
    let mut s = a.connect();
    assert_eq!(bind(&mut s, &binds_of(&c)[0]), Reply::Success);
    assert_eq!(sign(&mut s, &b(&c.public_key), &b(&c.data)), Reply::Failure);
    assert_eq!(w.calls(Endpoint::Sign), 0);
    w.fake.set_signing(false);
    assert_eq!(sign(&mut s, &b(&c.public_key), &b(&c.data)), Reply::Failure);
    let (_, err) = a.stop();
    assert!(err.contains("was declined"), "{err}");
    assert!(
        err.contains("pp: ssh-agent: the server does not support signing"),
        "{err}"
    );
}

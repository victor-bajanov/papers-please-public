// SPDX-License-Identifier: BUSL-1.1
//! Shared harness for the binary tests: a temporary world with a config directory (0700), an
//! enrolled software key, `config.json` pointing at a `FakeServer` on `127.0.0.1`, a `.pp.env`, and
//! helpers to run the real `pp` binary (`CARGO_BIN_EXE_pp`) with a scrubbed environment.

#![allow(dead_code)]

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use pp_api::fake::{FakeDeviceApi, FakeServer};
use pp_api::wire::Endpoint;
use pp_sign::{DeviceKey, OsRng, SoftwareKey};
use tempfile::TempDir;

/// The released value used by most tests. Has `/`, `+` and `=` so that its encoded forms differ.
pub const SECRET: &str = "s3cr3t-T0ken/val+ue=xyz";
pub const REF: &str = "test-ref";
pub const FIELD: &str = "token";
pub const DEVICE_NAME: &str = "test-box";
/// The stated intent every test run passes (plan card R3: `--intent` is required).
pub const INTENT: &str = "Run a command for the pp test suite";
/// [`INTENT`] as the flag.
pub const INTENT_ARG: &str = "--intent=Run a command for the pp test suite";

/// `true` by absolute path, for a child that must exist and do nothing. macOS has no
/// `/bin/true`; pp would refuse it with 127 before the check a test is about.
#[cfg(target_os = "macos")]
pub const TRUE: &str = "/usr/bin/true";
#[cfg(not(target_os = "macos"))]
pub const TRUE: &str = "/bin/true";

/// A shell pipeline stage printing the SHA-256 of its stdin as `<hex>  -`. macOS has no
/// `sha256sum`; its `shasum -a 256` prints the same format.
#[cfg(target_os = "macos")]
pub const SHA256: &str = "/usr/bin/shasum -a 256";
#[cfg(not(target_os = "macos"))]
pub const SHA256: &str = "/usr/bin/sha256sum";

pub struct World {
    pub root: TempDir,
    pub config: PathBuf,
    pub work: PathBuf,
    pub fake: FakeDeviceApi,
    pub server: FakeServer,
    pub url: String,
    pub device_id: String,
    pub public_key: [u8; 65],
}

pub fn mkdir_0700(p: &Path) {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(p)
        .expect("create dir");
    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).expect("chmod");
}

impl World {
    /// An enrolled device, the vault entry `TOKEN` → [`SECRET`], and `work/.pp.env`.
    pub fn new() -> World {
        let w = World::unenrolled();
        w.fake.enrol_device(&w.public_key);
        w
    }

    /// Like [`World::new`] but the fake does not know the key.
    pub fn unenrolled() -> World {
        let root = tempfile::tempdir().expect("tempdir");
        // Physical path, as getcwd reports it.
        let rootp = fs::canonicalize(root.path()).expect("canonical");
        let config = rootp.join("config");
        let work = rootp.join("work");
        mkdir_0700(&config);
        fs::create_dir(&work).expect("work");
        let key = SoftwareKey::create(&config.join("device-key.p256"), &OsRng).expect("key");
        let fake = FakeDeviceApi::new();
        let (_, server) = FakeServer::start(fake.clone()).expect("fake server");
        let url = server.url();
        let w = World {
            root,
            config,
            work,
            fake,
            server,
            url,
            device_id: key.device_id(),
            public_key: key.public_key(),
        };
        w.write_config(&serde_json::json!({
            "server": w.url,
            "deviceId": w.device_id,
            "name": DEVICE_NAME,
            "assurance": "software",
            "key": "software",
            "serverKey": w.fake.server_key().base64url(),
            "serverKeyId": w.fake.server_key().id(),
            "providers": ["git"],
            "budgetMs": 2000
        }));
        w.fake.vault_entry(REF, FIELD, SECRET.as_bytes());
        w.env_file(&format!("TOKEN=vault://{REF}/{FIELD}\n"));
        w
    }

    pub fn write_config(&self, v: &serde_json::Value) {
        let p = self.config.join("config.json");
        fs::write(&p, serde_json::to_vec_pretty(v).expect("json")).expect("config");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    pub fn env_file(&self, text: &str) {
        fs::write(self.work.join(".pp.env"), text).expect("env file");
    }

    /// `pp <args>` with a scrubbed environment, cwd = work.
    pub fn pp(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_pp"));
        c.env_clear()
            .env("PP_CONFIG_DIR", &self.config)
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.root.path())
            .current_dir(&self.work)
            .args(args)
            .stdin(Stdio::null());
        c
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.pp(args).output().expect("run pp")
    }

    /// `pp run --env-file=.pp.env --intent=<INTENT> [extra…] -- /bin/sh -c <script>`.
    pub fn run_sh(&self, extra: &[&str], script: &str) -> Output {
        let mut args = vec!["run", "--env-file=.pp.env", INTENT_ARG];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--", "/bin/sh", "-c", script]);
        self.run(&args)
    }

    /// `pp <args>` as [`World::pp`] would run it, but with stdin, stdout and stderr on the
    /// slave side of a new pseudo-terminal, made by `script(1)`. Returns what the terminal
    /// showed (the master side) and `script`'s exit status, which is pp's.
    pub fn run_in_pty(&self, args: &[&str]) -> Output {
        let pp = env!("CARGO_BIN_EXE_pp");
        let mut c = Command::new("/usr/bin/script");
        #[cfg(target_os = "macos")]
        c.args(["-q", "/dev/null", pp]).args(args);
        #[cfg(not(target_os = "macos"))]
        {
            // util-linux: one command string for `sh -c`; every argument single-quoted.
            let quote = |a: &str| format!("'{}'", a.replace('\'', "'\\''"));
            let line: Vec<String> = std::iter::once(pp)
                .chain(args.iter().copied())
                .map(quote)
                .collect();
            c.args(["-q", "-e", "-c", &line.join(" "), "/dev/null"]);
        }
        c.env_clear()
            .env("PP_CONFIG_DIR", &self.config)
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.root.path())
            .current_dir(&self.work)
            .stdin(Stdio::null())
            .output()
            .expect("run script")
    }

    pub fn spawn_sh(&self, extra: &[&str], script: &str) -> Child {
        let mut args = vec!["run", "--env-file=.pp.env", INTENT_ARG];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--", "/bin/sh", "-c", script]);
        self.pp(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pp")
    }

    pub fn marker(&self) -> PathBuf {
        self.work.join("started")
    }

    /// Rewrites `config.json` with `server` and `providers`/`budgetMs` replaced.
    pub fn config_with(&self, server: &str, providers: serde_json::Value, budget_ms: u64) {
        self.write_config(&serde_json::json!({
            "server": server,
            "deviceId": self.device_id,
            "name": DEVICE_NAME,
            "assurance": "software",
            "key": "software",
            "serverKey": self.fake.server_key().base64url(),
            "serverKeyId": self.fake.server_key().id(),
            "providers": providers,
            "budgetMs": budget_ms
        }));
    }

    pub fn total_calls(&self) -> usize {
        self.fake.calls().len()
    }

    pub fn calls(&self, e: Endpoint) -> usize {
        self.fake.call_count(e)
    }

    /// Waits until `f` holds (10 s at most).
    pub fn wait_until(&self, what: &str, f: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !f() {
            assert!(Instant::now() < end, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

pub fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

pub fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// pp's own stderr lines (every one is prefixed `pp: `).
pub fn pp_lines(o: &Output) -> Vec<String> {
    stderr(o)
        .lines()
        .filter(|l| l.starts_with("pp: "))
        .map(str::to_owned)
        .collect()
}

/// The lines that are not the waiting line: a failure prints exactly one.
pub fn failure_lines(o: &Output) -> Vec<String> {
    pp_lines(o)
        .into_iter()
        .filter(|l| !l.starts_with("pp: Waiting for approval "))
        .collect()
}

pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Neither stream contains the secret.
pub fn assert_no_secret(o: &Output) {
    assert!(!contains(&o.stdout, SECRET.as_bytes()), "secret on stdout");
    assert!(!contains(&o.stderr, SECRET.as_bytes()), "secret on stderr");
}

/// Exit code 0..=255, or panics when killed by a signal.
pub fn code(o: &Output) -> i32 {
    o.status
        .code()
        .unwrap_or_else(|| panic!("no exit code: {:?}; stderr {}", o.status, stderr(o)))
}

pub fn kill(sig: &str, pid: u32) {
    let st = Command::new("/bin/kill")
        .args([&format!("-{sig}"), &pid.to_string()])
        .status()
        .expect("/bin/kill");
    assert!(st.success(), "kill -{sig} {pid}");
}

/// Standard base64 (with padding) or base64url (no padding).
pub fn b64(data: &[u8], url: bool) -> String {
    let alpha: &[u8] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(alpha[((n >> (18 - 6 * i)) & 63) as usize]));
            } else if !url {
                out.push('=');
            }
        }
    }
    out
}

pub fn hex(data: &[u8], upper: bool) -> String {
    data.iter()
        .map(|b| {
            if upper {
                format!("{b:02X}")
            } else {
                format!("{b:02x}")
            }
        })
        .collect()
}

pub fn url_encode(data: &[u8], upper: bool) -> String {
    data.iter()
        .map(|&b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else if upper {
                format!("%{b:02X}")
            } else {
                format!("%{b:02x}")
            }
        })
        .collect()
}

/// Every file under `dir`, recursively (symlinks not followed).
pub fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            match fs::symlink_metadata(&p) {
                Ok(m) if m.is_dir() => stack.push(p),
                Ok(m) if m.is_file() => out.push(p),
                _ => {}
            }
        }
    }
    out
}

/// A git repository with one committed file, in `dir`.
pub fn git_repo(dir: &Path) {
    let git = |args: &[&str]| {
        let st = Command::new("/usr/bin/git")
            .args(["-c", "user.name=t", "-c", "user.email=t@invalid"])
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?}");
    };
    git(&["init", "-q"]);
    fs::write(dir.join("tracked.txt"), "one\n").expect("write");
    git(&["add", "tracked.txt"]);
    git(&["commit", "-q", "-m", "c1"]);
}

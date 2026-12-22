// SPDX-License-Identifier: BUSL-1.1
//! The config directory and `config.json` (plan Q19).
//!
//! The directory is `$PP_CONFIG_DIR`, else `$XDG_CONFIG_HOME/pp`, else `$HOME/.config/pp`. It
//! must be an absolute path, a directory of mode 0700 owned by the effective user (C6 L5): the
//! device key file lives in it, and only its owner may be able to swap entries in it. pp refuses
//! anything else before it reads the key or `config.json`.
//!
//! `config.json` = `{ server, deviceId, name, assurance, key, serverKey, serverKeyId, providers?,
//! budgetMs? }`, written 0600 by `pp enrol`. `serverKey`/`serverKeyId` pin the approval server's
//! release-signing key (card G1, PROTOCOL.md §11.5); they change only by enrolling again. `providers` is a list of names (`["git", "script"]`, the default) or an object
//! (`{ "git": { "path": "/usr/bin/git" } }`, PROTOCOL.md §10.2). The `script` provider (§10.3) is
//! always on: a list that does not name it gets it appended; naming it only sets its position.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use pp_api::{ServerKey, ServerUrl};
use pp_context::git;
use pp_context::script::{self, ScriptProvider};
use pp_context::{ContextProvider, DEFAULT_BUDGET, GitProvider};
use pp_core::device::is_device_id;
use pp_core::display::DeviceLabel;

use crate::args::KeyKind;
use crate::exit::{Failure, INTERNAL, NOT_ENROLLED, REFUSED};

pub const CONFIG_FILE: &str = "config.json";
pub const KEY_FILE: &str = "device-key.p256";
/// `config.json` is small; anything larger is refused.
const MAX_CONFIG: u64 = 65_536;
/// `budgetMs` bounds.
const BUDGET_MAX_MS: u64 = 60_000;

/// Where the config directory is, from the environment (no filesystem access).
pub fn config_dir(var: impl Fn(&str) -> Option<OsString>) -> Result<PathBuf, Failure> {
    let nonempty = |n: &str| var(n).filter(|v| !v.is_empty());
    let dir = if let Some(d) = nonempty("PP_CONFIG_DIR") {
        PathBuf::from(d)
    } else if let Some(x) = nonempty("XDG_CONFIG_HOME") {
        PathBuf::from(x).join("pp")
    } else if let Some(h) = nonempty("HOME") {
        PathBuf::from(h).join(".config").join("pp")
    } else {
        return Err(Failure::new(
            REFUSED,
            "no config directory: set PP_CONFIG_DIR or HOME",
        ));
    };
    // Rebuilt from its components: a trailing `/` (or `/.`) would make `symlink_metadata`
    // follow a final symbolic link and defeat the check in `check_dir` (C10 #6).
    let dir: PathBuf = dir.components().collect();
    if !dir.is_absolute() {
        return Err(Failure::new(
            REFUSED,
            "the config directory must be an absolute path",
        ));
    }
    Ok(dir)
}

/// Refuses a config directory that is a symbolic link (review C9 L2), not a directory, or not
/// of mode 0700 owned by `euid` (C6 L5). `Ok(false)` when it does not exist.
pub fn check_dir(dir: &Path, euid: u32) -> Result<bool, Failure> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => {
            return Err(Failure::new(REFUSED, "the config directory cannot be read"));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(Failure::new(
            REFUSED,
            "the config directory is a symbolic link; point PP_CONFIG_DIR at the real directory",
        ));
    }
    if !meta.is_dir() {
        return Err(Failure::new(
            REFUSED,
            "the config directory is not a directory",
        ));
    }
    if meta.uid() != euid {
        return Err(Failure::new(
            REFUSED,
            "the config directory is not owned by the current user",
        ));
    }
    if meta.mode() & 0o777 != 0o700 {
        return Err(Failure::new(
            REFUSED,
            "the config directory must have mode 0700 (chmod 700 it)",
        ));
    }
    Ok(true)
}

/// Creates the config directory with mode 0700 if it is missing (its parents with the default
/// mode), then checks it.
pub fn ensure_dir(dir: &Path, euid: u32) -> Result<(), Failure> {
    if !check_dir(dir, euid)? {
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent).map_err(|_| {
                Failure::new(REFUSED, "the config directory's parent cannot be created")
            })?;
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|_| Failure::new(REFUSED, "the config directory cannot be created"))?;
        check_dir(dir, euid)?;
    }
    Ok(())
}

/// A configured context provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderSpec {
    Git {
        path: Option<PathBuf>,
    },
    /// The script provider (PROTOCOL.md §10.3): always on, no options.
    Script,
}

impl ProviderSpec {
    pub fn build(&self) -> Arc<dyn ContextProvider> {
        match self {
            ProviderSpec::Git { path: None } => Arc::new(GitProvider::new()),
            ProviderSpec::Git { path: Some(p) } => Arc::new(GitProvider::with_path(p.clone())),
            ProviderSpec::Script => Arc::new(ScriptProvider::new()),
        }
    }
}

/// A loaded, validated `config.json`.
#[derive(Debug, Clone)]
pub struct Config {
    pub server: ServerUrl,
    pub device_id: String,
    pub label: DeviceLabel,
    pub key: KeyKind,
    /// The server's release-signing key, pinned at enrolment.
    pub server_key: ServerKey,
    pub providers: Vec<ProviderSpec>,
    pub budget: Duration,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Raw {
    server: String,
    device_id: String,
    name: String,
    assurance: String,
    key: String,
    server_key: String,
    server_key_id: String,
    providers: Option<serde_json::Value>,
    budget_ms: Option<u64>,
}

fn bad(what: &str) -> Failure {
    Failure::new(REFUSED, format!("config.json: {what}"))
}

fn provider(name: &str, opts: Option<&serde_json::Value>) -> Result<ProviderSpec, Failure> {
    if name == script::NAME {
        return match opts {
            None => Ok(ProviderSpec::Script),
            Some(serde_json::Value::Object(m)) if m.is_empty() => Ok(ProviderSpec::Script),
            Some(serde_json::Value::Object(_)) => {
                Err(bad("unknown option for the script provider"))
            }
            Some(_) => Err(bad("providers.script must be an object")),
        };
    }
    if name != git::NAME {
        return Err(bad("unknown context provider"));
    }
    let path = match opts {
        None => None,
        Some(serde_json::Value::Object(m)) => {
            if m.keys().any(|k| k != "path") {
                return Err(bad("unknown option for the git provider"));
            }
            match m.get("path") {
                None => None,
                Some(serde_json::Value::String(p)) if p.starts_with('/') => Some(PathBuf::from(p)),
                Some(_) => return Err(bad("providers.git.path must be an absolute path")),
            }
        }
        Some(_) => return Err(bad("providers.git must be an object")),
    };
    Ok(ProviderSpec::Git { path })
}

fn providers(v: Option<&serde_json::Value>) -> Result<Vec<ProviderSpec>, Failure> {
    let mut out = Vec::new();
    match v {
        None => out.push(ProviderSpec::Git { path: None }),
        Some(serde_json::Value::Array(list)) => {
            for item in list {
                let name = item
                    .as_str()
                    .ok_or_else(|| bad("providers must be names"))?;
                out.push(provider(name, None)?);
            }
        }
        Some(serde_json::Value::Object(m)) => {
            for (name, opts) in m {
                out.push(provider(name, Some(opts))?);
            }
        }
        Some(_) => return Err(bad("providers must be a list or an object")),
    }
    let named = |want: fn(&ProviderSpec) -> bool| out.iter().filter(|p| want(p)).count();
    if named(|p| matches!(p, ProviderSpec::Git { .. })) > 1
        || named(|p| *p == ProviderSpec::Script) > 1
    {
        return Err(bad("a context provider is named twice"));
    }
    // The script provider is always on (PROTOCOL.md §10.3): naming it only sets its position.
    if !out.contains(&ProviderSpec::Script) {
        out.push(ProviderSpec::Script);
    }
    Ok(out)
}

/// Parses `config.json` text.
pub fn parse(bytes: &[u8]) -> Result<Config, Failure> {
    let raw: Raw = serde_json::from_slice(bytes).map_err(|_| bad("not valid"))?;
    let server =
        ServerUrl::parse(&raw.server).ok_or_else(|| bad("server is not an https:// origin"))?;
    if !is_device_id(&raw.device_id) {
        return Err(bad("deviceId is malformed"));
    }
    let label = DeviceLabel::new(&raw.name, &raw.assurance).map_err(|e| bad(&e.to_string()))?;
    let key = KeyKind::parse(&raw.key).ok_or_else(|| bad("key must be software or enclave"))?;
    let consistent = raw.assurance == key.assurance().as_str();
    if !consistent {
        return Err(bad("assurance does not match the key kind"));
    }
    let server_key = ServerKey::parse(&raw.server_key, &raw.server_key_id).ok_or_else(|| {
        bad("serverKey is not a P-256 point or serverKeyId does not match it; enrol again")
    })?;
    let budget = match raw.budget_ms {
        None => DEFAULT_BUDGET,
        Some(ms) if (1..=BUDGET_MAX_MS).contains(&ms) => Duration::from_millis(ms),
        Some(_) => return Err(bad("budgetMs must be 1 to 60000")),
    };
    Ok(Config {
        server,
        device_id: raw.device_id,
        label,
        key,
        server_key,
        providers: providers(raw.providers.as_ref())?,
        budget,
    })
}

/// Reads the file at `path`: `Ok(None)` when it does not exist. It must be a regular file (not a
/// symbolic link) owned by `euid`, with none of the `mode_mask` permission bits, at most `max`
/// bytes, checked on the opened file, which must be the inode the path named (review C9 L2).
/// Errors are `<name>: <rule>` (65).
pub(crate) fn read_owned(
    path: &Path,
    euid: u32,
    max: u64,
    mode_mask: u32,
    name: &str,
) -> Result<Option<Vec<u8>>, Failure> {
    let bad = |what: &str| Failure::new(REFUSED, format!("{name}: {what}"));
    let link_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(bad("cannot be read")),
    };
    // A FIFO or a link never reaches open().
    if !link_meta.file_type().is_file() {
        return Err(bad("is not a regular file"));
    }
    let file = fs::File::open(path).map_err(|_| bad("cannot be read"))?;
    let meta = file.metadata().map_err(|_| bad("cannot be read"))?;
    if meta.dev() != link_meta.dev() || meta.ino() != link_meta.ino() || !meta.is_file() {
        return Err(bad("changed while it was opened"));
    }
    if meta.uid() != euid {
        return Err(bad("is not owned by the current user"));
    }
    if meta.mode() & mode_mask != 0 {
        return Err(bad(if mode_mask & 0o044 == 0 {
            "is writable by group or others (chmod 600 it)"
        } else {
            "must have mode 0600 (chmod 600 it)"
        }));
    }
    let mut buf = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| bad("cannot be read"))?;
    if buf.len() as u64 > max {
        return Err(bad("is too large"));
    }
    Ok(Some(buf))
}

/// Loads `<dir>/config.json`. A missing file means this device is not enrolled (66). The file
/// must be a regular file (not a symbolic link) owned by `euid` and not writable by group or
/// others ([`read_owned`]).
pub fn load(dir: &Path, euid: u32) -> Result<Config, Failure> {
    let buf = read_owned(&dir.join(CONFIG_FILE), euid, MAX_CONFIG, 0o022, CONFIG_FILE)?
        .ok_or_else(|| {
            Failure::new(
                NOT_ENROLLED,
                "this device is not enrolled (no config.json); run pp enrol",
            )
        })?;
    parse(&buf)
}

/// Writes a new `<dir>/config.json` with mode 0600; refuses to replace one.
pub fn write_new(
    dir: &Path,
    server: &ServerUrl,
    device_id: &str,
    name: &str,
    key: KeyKind,
    server_key: &ServerKey,
) -> Result<(), Failure> {
    let v = serde_json::json!({
        "server": server.origin(),
        "deviceId": device_id,
        "name": name,
        "assurance": key.assurance().as_str(),
        "key": key.as_str(),
        "serverKey": server_key.base64url(),
        "serverKeyId": server_key.id(),
        "providers": [git::NAME, script::NAME],
        "budgetMs": u64::try_from(DEFAULT_BUDGET.as_millis()).unwrap_or(2000),
    });
    let mut text = serde_json::to_vec_pretty(&v)
        .map_err(|_| Failure::new(INTERNAL, "cannot encode config.json"))?;
    text.push(b'\n');
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(CONFIG_FILE))
        .map_err(|_| Failure::new(REFUSED, "config.json cannot be created"))?;
    f.write_all(&text)
        .and_then(|()| f.sync_all())
        .map_err(|_| Failure::new(REFUSED, "config.json cannot be written"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const ID: &str = "ppd_LXEWQrcmsEQBYnyp-6wy9chTD7GQPMTbAiWHF5IaSIE";
    /// The test server key of `testdata/release-signature.json`.
    const SERVER_KEY: &str =
        "BLNJ84hBEzCujD1EcxWDuaYFKxNxQwHbFxOS3itx-C9hGqIcM-HDuu5Fg1vzHmHQ2Pa2uXdId9T1_g7gtg_zSLY";
    const SERVER_KEY_ID: &str = "pps_PxDiCqUOOjoNgfsTI7ypO6QhPDWUk5Pt2EiOhWUUOmY";

    fn server_key() -> ServerKey {
        ServerKey::parse(SERVER_KEY, SERVER_KEY_ID).unwrap()
    }

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |n| {
            pairs
                .iter()
                .find(|(k, _)| *k == n)
                .map(|(_, v)| OsString::from(v))
        }
    }

    #[test]
    fn config_dir_follows_pp_config_dir_then_xdg_then_home() {
        assert_eq!(
            config_dir(env(&[("PP_CONFIG_DIR", "/a"), ("HOME", "/h")])).unwrap(),
            PathBuf::from("/a")
        );
        assert_eq!(
            config_dir(env(&[("XDG_CONFIG_HOME", "/x"), ("HOME", "/h")])).unwrap(),
            PathBuf::from("/x/pp")
        );
        assert_eq!(
            config_dir(env(&[("HOME", "/h")])).unwrap(),
            PathBuf::from("/h/.config/pp")
        );
        assert_eq!(
            config_dir(env(&[("PP_CONFIG_DIR", "/a/b//./")])).unwrap(),
            PathBuf::from("/a/b")
        );
        assert_eq!(config_dir(env(&[])).unwrap_err().code, 65);
        assert_eq!(
            config_dir(env(&[("PP_CONFIG_DIR", "rel")]))
                .unwrap_err()
                .code,
            65
        );
    }

    #[test]
    fn check_dir_requires_0700_and_the_owner() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("c");
        assert!(!check_dir(&d, crate::sys::geteuid()).unwrap());
        ensure_dir(&d, crate::sys::geteuid()).unwrap();
        assert!(check_dir(&d, crate::sys::geteuid()).unwrap());
        assert_eq!(
            check_dir(&d, crate::sys::geteuid() + 1).unwrap_err().code,
            65
        );
        for mode in [0o755, 0o750, 0o701, 0o500] {
            fs::set_permissions(&d, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                check_dir(&d, crate::sys::geteuid()).unwrap_err().code,
                65,
                "{mode:o}"
            );
        }
        let link = t.path().join("link");
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&d, &link).unwrap();
        assert_eq!(
            check_dir(&link, crate::sys::geteuid()).unwrap_err().code,
            65
        );
        let f = t.path().join("file");
        fs::write(&f, "").unwrap();
        assert_eq!(check_dir(&f, crate::sys::geteuid()).unwrap_err().code, 65);
    }

    fn cfg(extra: &str) -> String {
        format!(
            r#"{{"server":"https://approve-test.invalid","deviceId":"{ID}","name":"box","assurance":"software","key":"software","serverKey":"{SERVER_KEY}","serverKeyId":"{SERVER_KEY_ID}"{extra}}}"#
        )
    }

    #[test]
    fn parse_accepts_the_documented_shapes() {
        let git = ProviderSpec::Git { path: None };
        let c = parse(cfg("").as_bytes()).unwrap();
        assert_eq!(c.providers, vec![git.clone(), ProviderSpec::Script]);
        assert_eq!(c.budget, DEFAULT_BUDGET);
        let c = parse(cfg(r#","providers":["git"],"budgetMs":500"#).as_bytes()).unwrap();
        assert_eq!(c.budget, Duration::from_millis(500));
        // The script provider is always on: not naming it appends it.
        assert_eq!(c.providers, vec![git.clone(), ProviderSpec::Script]);
        let c = parse(cfg(r#","providers":["script","git"]"#).as_bytes()).unwrap();
        assert_eq!(c.providers, vec![ProviderSpec::Script, git.clone()]);
        let c = parse(cfg(r#","providers":{"script":{},"git":{}}"#).as_bytes()).unwrap();
        // An object is read in name order.
        assert_eq!(c.providers, vec![git.clone(), ProviderSpec::Script]);
        let c = parse(cfg(r#","providers":{"git":{"path":"/usr/bin/git"}}"#).as_bytes()).unwrap();
        assert_eq!(
            c.providers,
            vec![
                ProviderSpec::Git {
                    path: Some(PathBuf::from("/usr/bin/git"))
                },
                ProviderSpec::Script
            ]
        );
        assert_eq!(
            parse(cfg(r#","providers":[]"#).as_bytes())
                .unwrap()
                .providers,
            vec![ProviderSpec::Script]
        );
    }

    #[test]
    fn parse_refuses_bad_configs_with_65() {
        for extra in [
            r#","providers":["svn"]"#,
            r#","providers":{"git":{"path":"git"}}"#,
            r#","providers":["git","git"]"#,
            r#","providers":["script","script"]"#,
            r#","providers":{"script":{"path":"/x"}}"#,
            r#","providers":{"script":true}"#,
            r#","budgetMs":0"#,
            r#","budgetMs":60001"#,
            r#","unknown":1"#,
        ] {
            assert_eq!(
                parse(cfg(extra).as_bytes()).unwrap_err().code,
                65,
                "{extra}"
            );
        }
        let swaps = [
            (
                "https://approve-test.invalid",
                "http://approve-test.invalid",
            ),
            (ID, "ppd_short"),
            ("\"box\"", "\"box with X\""),
            ("\"key\":\"software\"", "\"key\":\"enclave\""),
            // Card G1: the pinned server key must be a point and its id its own.
            (
                SERVER_KEY_ID,
                "pps_LXEWQrcmsEQBYnyp-6wy9chTD7GQPMTbAiWHF5IaSIE",
            ),
            (SERVER_KEY, &SERVER_KEY[1..]),
            (",\"serverKey\":", ",\"serverKeyX\":"),
            (",\"serverKeyId\":", ",\"serverKeyIdX\":"),
        ];
        for (from, to) in swaps {
            assert_eq!(
                parse(cfg("").replace(from, to).as_bytes())
                    .unwrap_err()
                    .code,
                65,
                "{to}"
            );
        }
    }

    #[test]
    fn write_new_writes_0600_and_never_replaces() {
        let t = tempfile::tempdir().unwrap();
        let s = ServerUrl::parse("https://approve-test.invalid").unwrap();
        write_new(t.path(), &s, ID, "box", KeyKind::Software, &server_key()).unwrap();
        let m = fs::metadata(t.path().join(CONFIG_FILE)).unwrap();
        assert_eq!(m.mode() & 0o777, 0o600);
        let c = load(t.path(), crate::sys::geteuid()).unwrap();
        assert_eq!(c.device_id, ID);
        assert_eq!(c.label.name(), "box");
        assert_eq!(c.server_key, server_key());
        assert_eq!(
            c.providers,
            vec![ProviderSpec::Git { path: None }, ProviderSpec::Script]
        );
        let text = fs::read_to_string(t.path().join(CONFIG_FILE)).unwrap();
        assert!(
            text.contains("\"script\""),
            "pp enrol names the script provider: {text}"
        );
        assert!(write_new(t.path(), &s, ID, "box", KeyKind::Software, &server_key()).is_err());
        assert_eq!(
            load(&t.path().join("none"), crate::sys::geteuid())
                .unwrap_err()
                .code,
            66
        );
        assert_eq!(
            load(t.path(), crate::sys::geteuid() + 1).unwrap_err().code,
            65
        );
        fs::set_permissions(
            t.path().join(CONFIG_FILE),
            fs::Permissions::from_mode(0o620),
        )
        .unwrap();
        assert_eq!(load(t.path(), crate::sys::geteuid()).unwrap_err().code, 65);
    }

    /// S9 alt-5: `write_new` takes the assurance from the key kind, so the two always agree and
    /// `load` accepts what it wrote.
    #[test]
    fn write_new_then_load_round_trips_each_key_kind_with_its_assurance() {
        let s = ServerUrl::parse("https://approve-test.invalid").unwrap();
        for kind in [KeyKind::Software, KeyKind::Enclave] {
            let t = tempfile::tempdir().unwrap();
            write_new(t.path(), &s, ID, "box", kind, &server_key()).unwrap();
            let c = load(t.path(), crate::sys::geteuid()).unwrap();
            assert_eq!(c.key, kind);
            assert_eq!(c.label.assurance().as_str(), kind.assurance().as_str());
        }
    }
}

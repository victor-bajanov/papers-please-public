// SPDX-License-Identifier: BUSL-1.1
//! The pure rules of the child's environment (PROTOCOL.md §14.1): the allow-list, the
//! `--pass-env` verdicts and the child's fixed `PATH`. Vectors: `child-env.json`.
//!
//! The binding needs the allow-list (§6.1 refuses an allow-listed `passEnv` name), so the rules
//! live here, together with [`child_env_base`], the pure builder of the child's environment
//! before the released values. pp-cli (card C9) must build the child's environment with
//! `child_env_base` and then append the released variables, and nothing else.

use crate::envfile::is_name;
use std::ffi::{OsStr, OsString};
use std::fmt;

/// Copied from pp's environment when set (with every `LC_*` and, apart, the fixed `PATH`).
pub const ALLOW_LIST: [&str; 8] = [
    "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "TZ", "TMPDIR",
];

/// The fixed system `PATH` on Linux and every Unix other than macOS.
pub const SYSTEM_PATH_UNIX: [&str; 6] = [
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];
/// The fixed system `PATH` on macOS.
pub const SYSTEM_PATH_MACOS: [&str; 8] = [
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

const CODE_LOADING_EXACT: [&str; 20] = [
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "NODE_OPTIONS",
    "NODE_PATH",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "CLASSPATH",
];
const REDIRECTING_EXACT: [&str; 18] = [
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "XDG_CONFIG_HOME",
    "TERMINFO",
];
const REFUSED_PREFIXES: [&str; 11] = [
    "LD_",
    "DYLD_",
    "MALLOC_",
    "NPM_CONFIG_",
    "npm_config_",
    "PYTHON",
    "LUA_INIT",
    "LUA_PATH",
    "LUA_CPATH",
    "GIT_",
    "PP_",
];

/// `^LC_[A-Z]+$`.
fn is_lc(name: &str) -> bool {
    name.strip_prefix("LC_")
        .is_some_and(|r| !r.is_empty() && r.bytes().all(|c| c.is_ascii_uppercase()))
}

/// Step 1 of PROTOCOL.md §14.1: copied from pp's environment when set (`ALLOW_LIST` and every
/// `LC_*`). Never `PATH`: the child's `PATH` is [`child_path`], not pp's.
pub fn is_inherited(name: &str) -> bool {
    ALLOW_LIST.contains(&name) || is_lc(name)
}

/// The `passEnv` rule only (PROTOCOL.md §6.1): an inherited name or `PATH`, which pp always
/// sets itself, so neither can be named in `passEnv`. Do not use it to choose what to copy
/// into the child: that is [`child_env_base`].
pub fn is_reserved_pass_env_name(name: &str) -> bool {
    name == "PATH" || is_inherited(name)
}

/// A name that can change what the command loads or where it connects (best effort).
pub fn is_code_loading(name: &str) -> bool {
    CODE_LOADING_EXACT.contains(&name)
        || REDIRECTING_EXACT.contains(&name)
        || REFUSED_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// What `--pass-env=NAME` gets before pp looks at whether the name is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassEnvVerdict {
    Ok,
    /// Usage error (64): bad grammar, allow-listed or `PATH`, or mapped in `.pp.env`.
    Usage,
    /// Refused locally (65): can load code or redirect traffic.
    Refused,
}

impl PassEnvVerdict {
    /// 64, 65, or `None` for `Ok`.
    pub fn exit_code(self) -> Option<u8> {
        match self {
            PassEnvVerdict::Ok => None,
            PassEnvVerdict::Usage => Some(64),
            PassEnvVerdict::Refused => Some(65),
        }
    }
}

/// The verdict for one `--pass-env` name, given the names mapped in `.pp.env`. Repeats and the
/// 16-name limit are the caller's (both usage errors).
pub fn pass_env_verdict(name: &str, mapped: &[&str]) -> PassEnvVerdict {
    if !is_name(name) || is_reserved_pass_env_name(name) || mapped.contains(&name) {
        PassEnvVerdict::Usage
    } else if is_code_loading(name) {
        PassEnvVerdict::Refused
    } else {
        PassEnvVerdict::Ok
    }
}

/// Which fixed system `PATH` applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsFamily {
    MacOs,
    Linux,
    OtherUnix,
}

impl OsFamily {
    /// The family pp was built for.
    pub fn current() -> OsFamily {
        if cfg!(target_os = "macos") {
            OsFamily::MacOs
        } else if cfg!(target_os = "linux") {
            OsFamily::Linux
        } else {
            OsFamily::OtherUnix
        }
    }
}

/// The child's `PATH`: the bound program's directory (the text before its last `/`, `/` if that
/// is empty; left out if it contains `:`), then the fixed system list.
pub fn child_path(program: &str, os: OsFamily) -> String {
    let dir = match program.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &program[..i],
    };
    let list: &[&str] = match os {
        OsFamily::MacOs => &SYSTEM_PATH_MACOS,
        OsFamily::Linux | OsFamily::OtherUnix => &SYSTEM_PATH_UNIX,
    };
    let mut parts: Vec<&str> = Vec::with_capacity(list.len() + 1);
    if !dir.contains(':') {
        parts.push(dir);
    }
    parts.extend_from_slice(list);
    parts.join(":")
}

/// Why the base environment could not be built. Names only, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChildEnvError {
    /// A `passEnv` name that pp's environment does not set (exit 65).
    NotSet(String),
    /// A `passEnv` name that [`pass_env_verdict`] does not accept (the binding already refuses
    /// it; a defence in depth so that `PATH` or a code-loading name can never be copied).
    NotPassable(String),
}

impl ChildEnvError {
    /// 65: refused locally (PROTOCOL.md §14.3).
    pub fn exit_code(&self) -> u8 {
        65
    }
}

impl fmt::Display for ChildEnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChildEnvError::NotSet(n) => write!(f, "variable {n} is not set"),
            ChildEnvError::NotPassable(n) => write!(f, "variable {n} cannot be passed"),
        }
    }
}

impl std::error::Error for ChildEnvError {}

/// The child's environment before the released values (PROTOCOL.md §14.1), built from nothing:
///
/// 1. the inherited names ([`is_inherited`]) that `parent` sets, `ALLOW_LIST` order first, then
///    `LC_*` in byte order;
/// 2. `PATH` = [`child_path`]`(program, os)`, whatever `parent`'s `PATH` is;
/// 3. each `pass_env` name with its value from `parent`, in the order given.
///
/// Everything else in `parent` (`LD_PRELOAD`, `NODE_OPTIONS`, `PP_*`, …) is dropped. When a
/// name appears twice in `parent`, the first occurrence wins. The caller (pp-cli) then appends
/// the released variables, which override any of these (step 4), and adds nothing else.
pub fn child_env_base(
    parent: impl IntoIterator<Item = (OsString, OsString)>,
    program: &str,
    pass_env: &[String],
    os: OsFamily,
) -> Result<Vec<(OsString, OsString)>, ChildEnvError> {
    let mut seen: Vec<(OsString, OsString)> = Vec::new();
    for (k, v) in parent {
        if !seen.iter().any(|(x, _)| *x == k) {
            seen.push((k, v));
        }
    }
    let lookup = |name: &str| -> Option<&OsString> {
        seen.iter()
            .find(|(k, _)| k.as_os_str() == OsStr::new(name))
            .map(|(_, v)| v)
    };
    let mut out: Vec<(OsString, OsString)> = Vec::new();
    for name in ALLOW_LIST {
        if let Some(v) = lookup(name) {
            out.push((name.into(), v.clone()));
        }
    }
    let mut lc: Vec<(&str, &OsString)> = seen
        .iter()
        .filter_map(|(k, v)| k.to_str().filter(|k| is_lc(k)).map(|k| (k, v)))
        .collect();
    lc.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    out.extend(lc.into_iter().map(|(k, v)| (k.into(), v.clone())));
    out.push(("PATH".into(), child_path(program, os).into()));
    for name in pass_env {
        if pass_env_verdict(name, &[]) != PassEnvVerdict::Ok {
            return Err(ChildEnvError::NotPassable(name.clone()));
        }
        let v = lookup(name).ok_or_else(|| ChildEnvError::NotSet(name.clone()))?;
        out.push((name.into(), v.clone()));
    }
    Ok(out)
}

// SPDX-License-Identifier: BUSL-1.1
//! The hand-written argument parser (plan Q21 as amended, Q20):
//!
//! ```text
//! pp run --env-file=<path> --intent=<text> [--pass-env=NAME]… [--timeout=<s>] [--dry-run] [--no-masking]
//!        -- <command> [args…]
//! pp enrol --server=<https URL> --name=<device name> [--key=software|enclave] [--timeout=<s>]
//!          [--server-key=<fingerprint>]
//! pp ssh-agent [--socket=<path>]
//! pp ssh-agent pending [--socket=<path>] [--check <hash> [--namespace <ns>]] | --help
//! pp ssh-sign -Y sign -n <namespace> -f <key file> [-U] <file>
//! pp ssh-sign -Y verify|find-principals|check-novalidate <args…>
//! pp --version
//! ```
//!
//! `pp ssh-sign` takes exactly the calls git makes to its `gpg.ssh.program` (plan SB29): `-n`,
//! `-f` and `-U` in any order before the file, each once; the three verify modes are handed to
//! `ssh-keygen` with their arguments unchanged.
//!
//! A flag that takes a value accepts `--flag=value` or `--flag value`. `--` is required before
//! the command; unknown and repeated flags are refused. Every refusal is a usage error (64) whose
//! message names the flag, never its value. The one exception is `--intent` (plan card R3): once
//! every usage check has passed, a missing or blank intent, or one pp's local subset refuses
//! (plan SR-D1, SR-D30; [`pp_core::intent::local_intent`]), is refused with 65 and a fixed
//! reason, before anything is read or asked.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use pp_api::ServerUrl;
use pp_core::binding::MAX_PASS_ENV;
use pp_core::childenv::{PassEnvVerdict, pass_env_verdict};
use pp_core::display::is_device_name;
use pp_core::envfile::is_name;
use pp_core::intent::{self, local_intent};

use crate::exit::{Failure, REFUSED, USAGE};

/// `--timeout` bounds (PROTOCOL.md §14.1).
pub const TIMEOUT_MIN: u64 = 1;
pub const TIMEOUT_MAX: u64 = 3600;

#[derive(Debug)]
pub enum Cmd {
    Run(RunArgs),
    Enrol(EnrolArgs),
    SshAgent(SshAgentArgs),
    SshAgentPending(SshAgentPendingArgs),
    /// `pp ssh-agent pending --help`: the usage and exit codes, no agent asked.
    SshAgentPendingHelp,
    SshSign(SshSignArgs),
    Version,
}

/// `pp ssh-agent` (plan SB28).
#[derive(Debug, PartialEq, Eq)]
pub struct SshAgentArgs {
    /// `--socket`; default `<config dir>/ssh/agent.sock`.
    pub socket: Option<PathBuf>,
}

/// `pp ssh-agent pending` (plan SB28b).
#[derive(Debug, PartialEq, Eq)]
pub struct SshAgentPendingArgs {
    /// `--socket`; default `$SSH_AUTH_SOCK`, else `<config dir>/ssh/agent.sock`.
    pub socket: Option<PathBuf>,
    /// `--check <hash>`: lower-case hex of a SHA-256 or SHA-512 hash (any case accepted).
    pub check: Option<String>,
    /// `--namespace <ns>` (with `--check` only): the namespace must also be exactly this.
    pub namespace: Option<String>,
}

/// `pp ssh-sign` (plan SB29).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshSignArgs {
    /// `-Y sign -n <namespace> -f <key file> [-U] <file>`: sign `<file>` into `<file>.sig`.
    Sign {
        namespace: String,
        key_file: PathBuf,
        file: PathBuf,
    },
    /// `-Y verify`, `-Y find-principals` or `-Y check-novalidate`: every argument, for `ssh-keygen`.
    Passthrough(Vec<OsString>),
}

/// The `ssh-keygen -Y` modes `pp ssh-sign` hands to `ssh-keygen` (D15).
pub const PASSTHROUGH_MODES: [&str; 3] = ["verify", "find-principals", "check-novalidate"];

#[derive(Debug, PartialEq, Eq)]
pub struct RunArgs {
    pub env_file: PathBuf,
    /// Grammar-checked, unique, not allow-listed and not `PATH`; at most 16. Not yet checked
    /// against the mapped names or the code-loading list (that needs the `.pp.env`).
    pub pass_env: Vec<String>,
    pub timeout: Option<u64>,
    pub dry_run: bool,
    /// `--no-masking` (PROTOCOL.md §14.1): bound as `masking: "off"`; the child's output is not
    /// masked.
    pub no_masking: bool,
    /// `--intent` (plan SR-D1): trimmed and checked by the local subset; never empty.
    pub intent: String,
    /// The command, `argv[0]` first, exactly as given.
    pub command: Vec<OsString>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Software,
    Enclave,
}

impl KeyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyKind::Software => "software",
            KeyKind::Enclave => "enclave",
        }
    }

    pub fn parse(s: &str) -> Option<KeyKind> {
        match s {
            "software" => Some(KeyKind::Software),
            "enclave" => Some(KeyKind::Enclave),
            _ => None,
        }
    }

    /// The assurance a key of this kind is enrolled with and written to `config.json` with.
    pub fn assurance(self) -> pp_sign::Assurance {
        match self {
            KeyKind::Software => pp_sign::Assurance::Software,
            KeyKind::Enclave => pp_sign::Assurance::EnclaveAppBound,
        }
    }

    /// `enclave` on macOS, `software` elsewhere (plan Q20).
    pub fn platform_default() -> KeyKind {
        if cfg!(target_os = "macos") {
            KeyKind::Enclave
        } else {
            KeyKind::Software
        }
    }
}

#[derive(Debug)]
pub struct EnrolArgs {
    pub server: ServerUrl,
    pub name: String,
    pub key: KeyKind,
    pub timeout: Option<u64>,
    /// `--server-key`: the expected fingerprint of the server's release-signing key (PROTOCOL.md
    /// §13.3, review R2-4), upper case.
    pub server_key: Option<String>,
}

/// The §5 fingerprint format, `XXXX-XXXX-XXXX-XXXX-XXXX` of hex digits in either case; returned in
/// upper case, as pp prints it.
fn fingerprint_arg(v: &str) -> Option<String> {
    let groups: Vec<&str> = v.split('-').collect();
    let ok = groups.len() == 5
        && groups
            .iter()
            .all(|g| g.len() == 4 && g.bytes().all(|b| b.is_ascii_hexdigit()));
    ok.then(|| v.to_ascii_uppercase())
}

fn usage(msg: impl Into<String>) -> Failure {
    Failure::new(
        USAGE,
        format!(
            "{}; usage: pp run --env-file=<path> --intent=<text> [--pass-env=NAME]... [--timeout=<s>] [--no-masking] [--dry-run] -- <command> [args...] | pp enrol --server=<url> --name=<name> [--key=software|enclave] [--timeout=<s>] [--server-key=<fingerprint>] | pp ssh-agent [--socket=<path>] | pp ssh-agent pending [--socket=<path>] [--check <hash> [--namespace <ns>]] | pp ssh-agent pending --help | pp ssh-sign -Y sign -n <namespace> -f <key file> [-U] <file> | pp --version",
            msg.into()
        ),
    )
}

/// A cursor over the arguments of one subcommand.
struct Flags<'a> {
    args: &'a [OsString],
    i: usize,
}

enum Item<'a> {
    Flag(&'a str, Option<&'a OsStr>),
    DoubleDash,
    Positional,
}

impl<'a> Flags<'a> {
    fn next(&mut self) -> Option<Item<'a>> {
        let a = self.args.get(self.i)?;
        self.i += 1;
        let b = a.as_bytes();
        if b == b"--" {
            return Some(Item::DoubleDash);
        }
        if !b.starts_with(b"--") {
            return Some(Item::Positional);
        }
        let (name, value) = match b.iter().position(|&c| c == b'=') {
            Some(eq) => (&b[..eq], Some(OsStr::from_bytes(&b[eq + 1..]))),
            None => (b, None),
        };
        // A flag name that is not UTF-8 is unknown anyway.
        let name = std::str::from_utf8(name).unwrap_or("--?");
        Some(Item::Flag(name, value))
    }

    /// The value of a flag: after `=`, or the next argument.
    fn value(&mut self, flag: &str, inline: Option<&'a OsStr>) -> Result<&'a OsStr, Failure> {
        if let Some(v) = inline {
            return Ok(v);
        }
        let v = self
            .args
            .get(self.i)
            .filter(|v| v.as_bytes() != b"--")
            .ok_or_else(|| usage(format!("{flag} needs a value")))?;
        self.i += 1;
        Ok(v)
    }
}

fn utf8<'a>(flag: &str, v: &'a OsStr) -> Result<&'a str, Failure> {
    v.to_str()
        .ok_or_else(|| usage(format!("the value of {flag} is not valid UTF-8")))
}

fn once<T>(slot: &mut Option<T>, flag: &str, v: T) -> Result<(), Failure> {
    if slot.is_some() {
        return Err(usage(format!("{flag} given twice")));
    }
    *slot = Some(v);
    Ok(())
}

fn no_value(flag: &str, inline: Option<&OsStr>) -> Result<(), Failure> {
    match inline {
        Some(_) => Err(usage(format!("{flag} takes no value"))),
        None => Ok(()),
    }
}

/// `--intent` missing, empty or blank (65).
pub const INTENT_REQUIRED: &str =
    "--intent is required: say in one sentence what this run does and why";

/// The intent to bind, or the 65 refusal: [`INTENT_REQUIRED`], or `--intent cannot be used:` and
/// a fixed reason. Never quotes the value.
fn intent_arg(v: Option<&OsStr>) -> Result<String, Failure> {
    let Some(v) = v else {
        return Err(Failure::new(REFUSED, INTENT_REQUIRED));
    };
    let cannot = |why: &str| Failure::new(REFUSED, format!("--intent cannot be used: {why}"));
    let s = v.to_str().ok_or_else(|| cannot("not valid UTF-8"))?;
    match local_intent(s) {
        Ok(t) => Ok(t.to_owned()),
        Err(intent::EMPTY) => Err(Failure::new(REFUSED, INTENT_REQUIRED)),
        Err(why) => Err(cannot(why)),
    }
}

fn timeout(flag: &str, v: &OsStr) -> Result<u64, Failure> {
    let s = utf8(flag, v)?;
    let ok = !s.is_empty() && s.len() <= 4 && s.bytes().all(|c| c.is_ascii_digit());
    match s.parse::<u64>() {
        Ok(n) if ok && (TIMEOUT_MIN..=TIMEOUT_MAX).contains(&n) => Ok(n),
        _ => Err(usage(format!(
            "{flag} must be a whole number of seconds from {TIMEOUT_MIN} to {TIMEOUT_MAX}"
        ))),
    }
}

/// Parses the arguments after the program name.
pub fn parse(args: &[OsString]) -> Result<Cmd, Failure> {
    let Some(first) = args.first() else {
        return Err(usage("no command given"));
    };
    match first.as_bytes() {
        b"run" => parse_run(&args[1..]).map(Cmd::Run),
        b"enrol" => parse_enrol(&args[1..]).map(Cmd::Enrol),
        b"ssh-agent" if args.get(1).is_some_and(|a| a.as_bytes() == b"pending") => {
            parse_ssh_agent_pending(&args[2..])
        }
        b"ssh-agent" => parse_ssh_agent(&args[1..]).map(Cmd::SshAgent),
        b"ssh-sign" => parse_ssh_sign(&args[1..]).map(Cmd::SshSign),
        b"--version" if args.len() == 1 => Ok(Cmd::Version),
        _ => Err(usage("unknown command")),
    }
}

fn parse_run(args: &[OsString]) -> Result<RunArgs, Failure> {
    let mut f = Flags { args, i: 0 };
    let mut env_file: Option<PathBuf> = None;
    let mut pass_env: Vec<String> = Vec::new();
    let mut timeout_s: Option<u64> = None;
    let mut dry_run: Option<bool> = None;
    let mut no_masking: Option<bool> = None;
    let mut intent_v: Option<&OsStr> = None;
    loop {
        match f.next() {
            None => return Err(usage("`--` and a command are required")),
            Some(Item::DoubleDash) => break,
            Some(Item::Positional) => {
                return Err(usage("`--` is required before the command"));
            }
            Some(Item::Flag(name, inline)) => match name {
                "--env-file" => {
                    let v = f.value(name, inline)?;
                    if v.is_empty() {
                        return Err(usage("--env-file needs a path"));
                    }
                    once(&mut env_file, name, PathBuf::from(v))?;
                }
                "--pass-env" => {
                    let v = utf8(name, f.value(name, inline)?)?;
                    if !is_name(v) {
                        return Err(usage(
                            "--pass-env takes a variable name ([A-Za-z_][A-Za-z0-9_]*)",
                        ));
                    }
                    if pass_env.iter().any(|n| n == v) {
                        return Err(usage(format!("--pass-env={v} given twice")));
                    }
                    if pass_env_verdict(v, &[]) == PassEnvVerdict::Usage {
                        return Err(usage(format!(
                            "{v} is always set by pp and cannot be given to --pass-env"
                        )));
                    }
                    pass_env.push(v.to_owned());
                    if pass_env.len() > MAX_PASS_ENV {
                        return Err(usage(format!(
                            "--pass-env may be given at most {MAX_PASS_ENV} times"
                        )));
                    }
                }
                "--timeout" => {
                    let v = f.value(name, inline)?;
                    once(&mut timeout_s, name, timeout(name, v)?)?;
                }
                "--dry-run" => {
                    no_value(name, inline)?;
                    once(&mut dry_run, name, true)?;
                }
                "--no-masking" => {
                    no_value(name, inline)?;
                    once(&mut no_masking, name, true)?;
                }
                "--intent" => {
                    let v = f.value(name, inline)?;
                    // In the separate form a flag-looking word is never the intent, so a
                    // forgotten value cannot swallow `--dry-run` (sec-R3 MINOR-1). Text that
                    // starts with `--` uses `--intent=--…`.
                    if inline.is_none() && v.as_bytes().starts_with(b"--") {
                        return Err(usage(
                            "--intent needs a value (use --intent=<text> for text starting with --)",
                        ));
                    }
                    once(&mut intent_v, name, v)?;
                }
                _ => return Err(usage("unknown flag for pp run")),
            },
        }
    }
    let command: Vec<OsString> = args[f.i..].to_vec();
    if command.is_empty() || command[0].is_empty() {
        return Err(usage("no command after `--`"));
    }
    let env_file = env_file.ok_or_else(|| usage("--env-file is required"))?;
    // After every usage check: 65, not 64 (plan card R3).
    let intent = intent_arg(intent_v)?;
    pass_env.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(RunArgs {
        env_file,
        pass_env,
        timeout: timeout_s,
        dry_run: dry_run.unwrap_or(false),
        no_masking: no_masking.unwrap_or(false),
        intent,
        command,
    })
}

fn parse_enrol(args: &[OsString]) -> Result<EnrolArgs, Failure> {
    let mut f = Flags { args, i: 0 };
    let mut server: Option<ServerUrl> = None;
    let mut name: Option<String> = None;
    let mut key: Option<KeyKind> = None;
    let mut timeout_s: Option<u64> = None;
    let mut server_key: Option<String> = None;
    while let Some(item) = f.next() {
        let Item::Flag(flag, inline) = item else {
            return Err(usage("pp enrol takes flags only"));
        };
        match flag {
            "--server" => {
                let v = utf8(flag, f.value(flag, inline)?)?;
                let s = ServerUrl::parse(v).ok_or_else(|| {
                    usage(
                        "--server must be an https:// origin with no path (https://<host>[:port])",
                    )
                })?;
                once(&mut server, flag, s)?;
            }
            "--name" => {
                let v = utf8(flag, f.value(flag, inline)?)?;
                if !is_device_name(v) {
                    return Err(usage(
                        "--name must be 1 to 64 characters of letters, digits, '.', '_', '-' and single spaces, without the word 'with'",
                    ));
                }
                once(&mut name, flag, v.to_owned())?;
            }
            "--key" => {
                let v = utf8(flag, f.value(flag, inline)?)?;
                let k =
                    KeyKind::parse(v).ok_or_else(|| usage("--key must be software or enclave"))?;
                once(&mut key, flag, k)?;
            }
            "--timeout" => {
                let v = f.value(flag, inline)?;
                once(&mut timeout_s, flag, timeout(flag, v)?)?;
            }
            "--server-key" => {
                let v = utf8(flag, f.value(flag, inline)?)?;
                let fp = fingerprint_arg(v).ok_or_else(|| {
                    usage("--server-key must be a fingerprint, XXXX-XXXX-XXXX-XXXX-XXXX (hex)")
                })?;
                once(&mut server_key, flag, fp)?;
            }
            _ => return Err(usage("unknown flag for pp enrol")),
        }
    }
    Ok(EnrolArgs {
        server: server.ok_or_else(|| usage("--server is required"))?,
        name: name.ok_or_else(|| usage("--name is required"))?,
        key: key.unwrap_or_else(KeyKind::platform_default),
        timeout: timeout_s,
        server_key,
    })
}

fn parse_ssh_agent(args: &[OsString]) -> Result<SshAgentArgs, Failure> {
    let mut f = Flags { args, i: 0 };
    let mut socket: Option<PathBuf> = None;
    while let Some(item) = f.next() {
        let Item::Flag(flag, inline) = item else {
            return Err(usage("pp ssh-agent takes flags only"));
        };
        match flag {
            "--socket" => {
                let v = f.value(flag, inline)?;
                if v.is_empty() {
                    return Err(usage("--socket needs a path"));
                }
                once(&mut socket, flag, PathBuf::from(v))?;
            }
            _ => return Err(usage("unknown flag for pp ssh-agent")),
        }
    }
    Ok(SshAgentArgs { socket })
}

/// `pp ssh-agent pending [--socket=<path>] [--check <hash> [--namespace <ns>]]`, or `--help`
/// alone (plan SB28b).
fn parse_ssh_agent_pending(args: &[OsString]) -> Result<Cmd, Failure> {
    if args.len() == 1 && args[0].as_bytes() == b"--help" {
        return Ok(Cmd::SshAgentPendingHelp);
    }
    let mut f = Flags { args, i: 0 };
    let mut socket: Option<PathBuf> = None;
    let mut check: Option<String> = None;
    let mut namespace: Option<String> = None;
    while let Some(item) = f.next() {
        let Item::Flag(flag, inline) = item else {
            return Err(usage("pp ssh-agent pending takes flags only"));
        };
        match flag {
            "--socket" => {
                let v = f.value(flag, inline)?;
                if v.is_empty() {
                    return Err(usage("--socket needs a path"));
                }
                once(&mut socket, flag, PathBuf::from(v))?;
            }
            "--check" => {
                let v = f.value(flag, inline)?;
                let h = v.to_str().unwrap_or_default().to_ascii_lowercase();
                if !matches!(h.len(), 64 | 128) || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(usage(
                        "--check needs the hash as 64 or 128 hex digits (SHA-256 or SHA-512)",
                    ));
                }
                once(&mut check, flag, h)?;
            }
            "--namespace" => {
                let v = f.value(flag, inline)?;
                let ns = v.to_str().unwrap_or_default();
                // An SSHSIG namespace (PROTOCOL.md §6.4): 1 to 64 printable ASCII, no space.
                if ns.is_empty()
                    || ns.len() > pp_ssh::sshsig::MAX_NAMESPACE
                    || !ns.bytes().all(|b| (0x21..=0x7e).contains(&b))
                {
                    return Err(usage(
                        "--namespace needs 1 to 64 printable ASCII characters without space",
                    ));
                }
                once(&mut namespace, flag, ns.to_owned())?;
            }
            _ => return Err(usage("unknown flag for pp ssh-agent pending")),
        }
    }
    if namespace.is_some() && check.is_none() {
        return Err(usage("--namespace narrows --check and needs it"));
    }
    Ok(Cmd::SshAgentPending(SshAgentPendingArgs {
        socket,
        check,
        namespace,
    }))
}

/// `pp ssh-sign`: git's `-Y sign` call, or a verify mode handed on (plan SB29).
fn parse_ssh_sign(args: &[OsString]) -> Result<SshSignArgs, Failure> {
    let bad = || {
        usage(
            "pp ssh-sign takes git's ssh-keygen calls only (-Y sign -n <namespace> -f <key file> [-U] <file>)",
        )
    };
    if args.first().map(|a| a.as_bytes()) != Some(b"-Y") {
        return Err(bad());
    }
    let mode = args.get(1).ok_or_else(bad)?;
    if PASSTHROUGH_MODES
        .iter()
        .any(|m| m.as_bytes() == mode.as_bytes())
    {
        return Ok(SshSignArgs::Passthrough(args.to_vec()));
    }
    if mode.as_bytes() != b"sign" {
        return Err(bad());
    }
    let mut namespace: Option<String> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut agent_key: Option<bool> = None;
    let mut i = 2;
    // Every argument but the last is a flag or a flag's value; the last is the file.
    while i + 1 < args.len() {
        let value = || args.get(i + 1).filter(|_| i + 2 < args.len());
        match args[i].as_bytes() {
            b"-n" => {
                let v = utf8("-n", value().ok_or_else(bad)?)?;
                if v.is_empty() || v.len() > 64 || !v.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(usage(
                        "-n must be 1 to 64 printable ASCII characters without space",
                    ));
                }
                once(&mut namespace, "-n", v.to_owned())?;
                i += 2;
            }
            b"-f" => {
                let v = value().ok_or_else(bad)?;
                if v.is_empty() {
                    return Err(usage("-f needs a path"));
                }
                once(&mut key_file, "-f", PathBuf::from(v))?;
                i += 2;
            }
            b"-U" => {
                once(&mut agent_key, "-U", true)?;
                i += 1;
            }
            _ => return Err(bad()),
        }
    }
    let file = args
        .get(i)
        .filter(|_| i + 1 == args.len())
        .ok_or_else(bad)?;
    if file.is_empty() || file.as_bytes() == b"-" || file.as_bytes().starts_with(b"-") {
        return Err(usage("pp ssh-sign signs a named file, not standard input"));
    }
    Ok(SshSignArgs::Sign {
        namespace: namespace.ok_or_else(|| usage("-n is required"))?,
        key_file: key_file.ok_or_else(|| usage("-f is required"))?,
        file: PathBuf::from(file),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    fn run(v: &[&str]) -> RunArgs {
        match parse(&os(v)).unwrap() {
            Cmd::Run(r) => r,
            other => panic!("{other:?}"),
        }
    }

    fn code(v: &[&str]) -> u8 {
        parse(&os(v)).unwrap_err().code
    }

    #[test]
    fn run_accepts_both_value_forms_and_keeps_the_command_verbatim() {
        let r = run(&[
            "run",
            "--env-file",
            "a.env",
            "--intent",
            "Deploy the site",
            "--pass-env=ZED",
            "--pass-env",
            "ALPHA",
            "--timeout=30",
            "--dry-run",
            "--",
            "git",
            "--",
            "--env-file=x",
        ]);
        assert_eq!(r.env_file, PathBuf::from("a.env"));
        assert_eq!(r.pass_env, vec!["ALPHA", "ZED"]);
        assert_eq!(r.timeout, Some(30));
        assert!(r.dry_run);
        assert_eq!(r.command, os(&["git", "--", "--env-file=x"]));
        assert_eq!(r.intent, "Deploy the site");
    }

    #[test]
    fn run_usage_errors_are_64() {
        for v in [
            &["run"][..],
            &["run", "--env-file=a"],
            &["run", "--env-file=a", "--intent=x", "--"],
            &["run", "--env-file=a", "--intent=x", "x"],
            &["run", "--", "x"],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--env-file=b",
                "--",
                "x",
            ],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--dry-run=1",
                "--",
                "x",
            ],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--timeout=0",
                "--",
                "x",
            ],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--timeout=3601",
                "--",
                "x",
            ],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--timeout=+5",
                "--",
                "x",
            ],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--timeout=00010",
                "--",
                "x",
            ],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--pass-env=HOME",
                "--",
                "x",
            ],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--pass-env=LC_ALL",
                "--",
                "x",
            ],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--pass-env=PATH",
                "--",
                "x",
            ],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--pass-env=A",
                "--pass-env=A",
                "--",
                "x",
            ],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--pass-env=a-b",
                "--",
                "x",
            ],
            &["run", "--env-file=a", "--intent=x", "--frob", "--", "x"],
            &["run", "--env-file", "--", "x"],
            &["--version", "x"],
            &["help"],
        ] {
            assert_eq!(code(v), 64, "{v:?}");
        }
        assert_eq!(
            run(&[
                "run",
                "--env-file=a",
                "--intent=x",
                "--timeout=3600",
                "--",
                "x"
            ])
            .timeout,
            Some(3600)
        );
        assert_eq!(
            run(&[
                "run",
                "--env-file=a",
                "--intent=x",
                "--timeout=1",
                "--",
                "x"
            ])
            .timeout,
            Some(1)
        );
    }

    #[test]
    fn no_masking_sets_the_flag_and_is_false_when_absent() {
        assert!(
            run(&[
                "run",
                "--env-file=a",
                "--intent=x",
                "--no-masking",
                "--",
                "x"
            ])
            .no_masking
        );
        assert!(!run(&["run", "--env-file=a", "--intent=x", "--", "x"]).no_masking);
        let r = run(&[
            "run",
            "--env-file=a",
            "--intent=x",
            "--no-masking",
            "--dry-run",
            "--",
            "--no-masking",
        ]);
        assert!(r.no_masking && r.dry_run);
        assert_eq!(r.command, os(&["--no-masking"]));
    }

    #[test]
    fn no_masking_with_a_value_or_given_twice_is_64() {
        for v in [
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--no-masking=x",
                "--",
                "x",
            ][..],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--no-masking=",
                "--",
                "x",
            ],
            &[
                "run",
                "--env-file=a",
                "--intent=x",
                "--no-masking",
                "--no-masking",
                "--",
                "x",
            ],
        ] {
            assert_eq!(code(v), 64, "{v:?}");
        }
    }

    #[test]
    fn usage_lists_no_masking() {
        let f = parse(&os(&["run"])).unwrap_err();
        assert!(
            f.reason
                .contains("pp run --env-file=<path> --intent=<text> [--pass-env=NAME]... [--timeout=<s>] [--no-masking] [--dry-run] -- <command>"),
            "{}",
            f.reason
        );
    }

    #[test]
    fn more_than_16_pass_env_names_is_a_usage_error() {
        let names: Vec<String> = (0..17).map(|i| format!("--pass-env=V{i}")).collect();
        let mut v = vec!["run", "--env-file=a", "--intent=x"];
        v.extend(names.iter().map(String::as_str));
        v.extend(["--", "x"]);
        assert_eq!(code(&v), 64);
        v.remove(3);
        assert_eq!(run(&v).pass_env.len(), 16);
    }

    #[test]
    fn a_code_loading_pass_env_name_is_left_for_the_65_check() {
        // 65 needs the mapping check order of PROTOCOL.md §14.1; the parser lets it through.
        assert_eq!(
            run(&[
                "run",
                "--env-file=a",
                "--intent=x",
                "--pass-env=NODE_OPTIONS",
                "--",
                "x"
            ])
            .pass_env,
            vec!["NODE_OPTIONS"]
        );
    }

    #[test]
    fn enrol_parses_and_refuses_bad_servers_names_and_keys() {
        match parse(&os(&[
            "enrol",
            "--server=https://Approve-Test.invalid/",
            "--name=build box",
            "--key=software",
        ]))
        .unwrap()
        {
            Cmd::Enrol(e) => {
                assert_eq!(e.server.origin(), "https://approve-test.invalid");
                assert_eq!(e.name, "build box");
                assert_eq!(e.key, KeyKind::Software);
                assert_eq!(e.server_key, None);
            }
            other => panic!("{other:?}"),
        }
        for v in [
            &["enrol", "--name=x"][..],
            &["enrol", "--server=https://a.invalid"],
            &["enrol", "--server=https://a.invalid/path", "--name=x"],
            &["enrol", "--server=http://a.invalid", "--name=x"],
            &["enrol", "--server=https://a.invalid", "--name=x with y"],
            &[
                "enrol",
                "--server=https://a.invalid",
                "--name=x",
                "--key=tpm",
            ],
            &["enrol", "--server=https://a.invalid", "--name=x", "extra"],
            &[
                "enrol",
                "--server=https://a.invalid",
                "--name=x",
                "--server-key=EFAA-8143-65E5-7924-3A8",
            ],
            &[
                "enrol",
                "--server=https://a.invalid",
                "--name=x",
                "--server-key=EFAA-8143-65E5-7924-3A85",
                "--server-key=EFAA-8143-65E5-7924-3A85",
            ],
        ] {
            assert_eq!(code(v), 64, "{v:?}");
        }
    }

    #[test]
    fn usage_messages_never_echo_a_flag_value() {
        let f = parse(&os(&[
            "run",
            "--env-file=a",
            "--intent=x",
            "--timeout=ghp_secret",
            "--",
            "x",
        ]))
        .unwrap_err();
        assert!(!f.reason.contains("ghp_secret"));
        let f = parse(&os(&[
            "enrol",
            "--server=https://a.invalid",
            "--name=ghp_x with y",
        ]))
        .unwrap_err();
        assert!(!f.reason.contains("ghp_x"));
        let f = parse(&os(&[
            "run",
            "--env-file=a",
            "--intent=x",
            "--no-masking=ghp_secret",
            "--",
            "x",
        ]))
        .unwrap_err();
        assert!(!f.reason.contains("ghp_secret"));
    }

    // --- `--intent` (plan card R3, SR-D1, SR-D30) ---

    const REQUIRED: &str = "--intent is required: say in one sentence what this run does and why";

    fn failure(v: &[OsString]) -> Failure {
        parse(v).unwrap_err()
    }

    #[test]
    fn intent_accepts_both_value_forms_and_is_trimmed() {
        let a = run(&["run", "--env-file=a", "--intent=Deploy the site", "--", "x"]);
        assert_eq!(a.intent, "Deploy the site");
        let b = run(&[
            "run",
            "--intent",
            "Deploy the site",
            "--env-file=a",
            "--",
            "x",
        ]);
        assert_eq!(b.intent, "Deploy the site");
        let c = run(&[
            "run",
            "--env-file=a",
            "--intent=\u{3000} Deploy the site\t\n",
            "--",
            "x",
        ]);
        assert_eq!(c.intent, "Deploy the site");
        // Non-ASCII text the local subset leaves to the server is kept as given.
        let d = run(&[
            "run",
            "--env-file=a",
            "--intent=Déployer le site 🚀",
            "--",
            "x",
        ]);
        assert_eq!(d.intent, "Déployer le site 🚀");
    }

    #[test]
    fn a_missing_or_blank_intent_is_65_with_the_fixed_message() {
        for v in [
            &["run", "--env-file=a", "--", "x"][..],
            &["run", "--env-file=a", "--intent=", "--", "x"],
            &["run", "--env-file=a", "--intent", "   ", "--", "x"],
            &["run", "--env-file=a", "--intent=\t\u{3000}\n", "--", "x"],
            &["run", "--env-file=a", "--dry-run", "--", "x"],
        ] {
            let f = failure(&os(v));
            assert_eq!(f.code, 65, "{v:?}");
            assert_eq!(f.reason, REQUIRED, "{v:?}");
        }
    }

    #[test]
    fn an_intent_the_local_subset_refuses_is_65_with_a_fixed_reason_and_never_echoed() {
        let long = format!("--intent={}", "ghp_".repeat(126));
        for (v, why) in [
            ("--intent=ghp_a\nb", "not clean text"),
            ("--intent=ghp_a\u{202E}b", "not clean text"),
            ("--intent=ghp_a  b", "not clean text"),
            ("--intent=ghp_a\u{7F}b", "not clean text"),
            ("--intent=ghp_a\u{E000}b", "private-use character"),
            ("--intent=ghp_a\u{10FFFD}b", "private-use character"),
            (long.as_str(), "over 500 UTF-16 units"),
        ] {
            let f = failure(&os(&["run", "--env-file=a", v, "--", "x"]));
            assert_eq!(f.code, 65, "{v:?}");
            assert_eq!(f.reason, format!("--intent cannot be used: {why}"), "{v:?}");
            assert!(!f.reason.contains("ghp_"), "{v:?}");
        }
        // 500 UTF-16 units is the limit: 250 astral characters are 500 units.
        let at = format!("--intent={}", "😀".repeat(250));
        assert_eq!(
            run(&["run", "--env-file=a", &at, "--", "x"])
                .intent
                .chars()
                .count(),
            250
        );
        let over = format!("--intent={}a", "😀".repeat(250));
        assert_eq!(
            failure(&os(&["run", "--env-file=a", &over, "--", "x"])).code,
            65
        );
    }

    #[test]
    fn an_intent_that_is_not_utf8_is_65_and_not_echoed() {
        let mut v = os(&["run", "--env-file=a"]);
        v.push(OsString::from_vec(b"--intent=ghp_\xff".to_vec()));
        v.extend(os(&["--", "x"]));
        let f = failure(&v);
        assert_eq!(f.code, 65);
        assert_eq!(f.reason, "--intent cannot be used: not valid UTF-8");
    }

    #[test]
    fn intent_twice_or_without_a_value_is_64() {
        for v in [
            &["run", "--env-file=a", "--intent=a", "--intent=a", "--", "x"][..],
            &[
                "run",
                "--env-file=a",
                "--intent=a",
                "--intent",
                "b",
                "--",
                "x",
            ],
            &["run", "--env-file=a", "--intent", "--", "x"],
        ] {
            assert_eq!(code(v), 64, "{v:?}");
        }
        // Usage errors come first: no --env-file and no --intent is 64, not 65.
        assert_eq!(code(&["run", "--", "x"]), 64);
        assert_eq!(code(&["run", "--intent=ghp_x", "--frob", "--", "x"]), 64);
        let f = failure(&os(&[
            "run",
            "--env-file=a",
            "--intent=ghp_x",
            "--intent=ghp_x",
            "--",
            "x",
        ]));
        assert!(!f.reason.contains("ghp_"), "{}", f.reason);
    }

    /// sec-R3 MINOR-1: in the separate form a word starting with `--` is never taken as the
    /// intent, so `--intent --dry-run` cannot turn a dry run into a live request.
    #[test]
    fn a_separate_intent_value_starting_with_two_dashes_is_64() {
        for next in [
            "--dry-run",
            "--no-masking",
            "--timeout=5",
            "--intent=y",
            "--ghp_x",
        ] {
            let v = ["run", "--env-file=a", "--intent", next, "--", "x"];
            let f = failure(&os(&v));
            assert_eq!(f.code, 64, "{v:?}");
            assert!(
                f.reason.starts_with("--intent needs a value"),
                "{}",
                f.reason
            );
            assert!(!f.reason.contains("ghp_"), "{}", f.reason);
        }
        // Text that really starts with dashes uses the `=` form; one dash is fine either way.
        assert_eq!(
            run(&[
                "run",
                "--env-file=a",
                "--intent=--fast mode test",
                "--",
                "x"
            ])
            .intent,
            "--fast mode test"
        );
        assert_eq!(
            run(&["run", "--env-file=a", "--intent", "-n dry check", "--", "x"]).intent,
            "-n dry check"
        );
    }

    /// S9 alt-5: the assurance a key kind is enrolled and configured with.
    #[test]
    fn a_key_kind_names_its_assurance() {
        assert_eq!(KeyKind::Software.assurance().as_str(), "software");
        assert_eq!(KeyKind::Enclave.assurance().as_str(), "enclave-app-bound");
    }

    fn sign_args(v: &[&str]) -> Result<SshSignArgs, u8> {
        let mut all = vec!["ssh-sign"];
        all.extend_from_slice(v);
        match parse(&os(&all)) {
            Ok(Cmd::SshSign(a)) => Ok(a),
            Ok(other) => panic!("{other:?}"),
            Err(f) => Err(f.code),
        }
    }

    #[test]
    fn ssh_agent_takes_an_optional_socket_path() {
        match parse(&os(&["ssh-agent"])).unwrap() {
            Cmd::SshAgent(a) => assert_eq!(a.socket, None),
            other => panic!("{other:?}"),
        }
        match parse(&os(&["ssh-agent", "--socket=/tmp/s/a.sock"])).unwrap() {
            Cmd::SshAgent(a) => assert_eq!(a.socket, Some(PathBuf::from("/tmp/s/a.sock"))),
            other => panic!("{other:?}"),
        }
        for v in [
            &["ssh-agent", "--socket"][..],
            &["ssh-agent", "--socket="],
            &["ssh-agent", "--socket=/a", "--socket=/b"],
            &["ssh-agent", "-D"],
            &["ssh-agent", "x"],
        ] {
            assert_eq!(code(v), 64, "{v:?}");
        }
    }

    #[test]
    fn ssh_agent_pending_takes_an_optional_socket_and_a_hash_to_check() {
        match parse(&os(&["ssh-agent", "pending"])).unwrap() {
            Cmd::SshAgentPending(a) => assert_eq!(
                a,
                SshAgentPendingArgs {
                    socket: None,
                    check: None,
                    namespace: None,
                }
            ),
            other => panic!("{other:?}"),
        }
        let h = "Ab".repeat(64);
        match parse(&os(&[
            "ssh-agent",
            "pending",
            "--check",
            &h,
            "--socket=/s/a.sock",
        ]))
        .unwrap()
        {
            Cmd::SshAgentPending(a) => assert_eq!(
                a,
                SshAgentPendingArgs {
                    socket: Some(PathBuf::from("/s/a.sock")),
                    check: Some(h.to_lowercase()),
                    namespace: None,
                }
            ),
            other => panic!("{other:?}"),
        }
        let h32 = "0".repeat(64);
        match parse(&os(&["ssh-agent", "pending", &format!("--check={h32}")])).unwrap() {
            Cmd::SshAgentPending(a) => assert_eq!(a.check.as_deref(), Some(h32.as_str())),
            other => panic!("{other:?}"),
        }
        match parse(&os(&[
            "ssh-agent",
            "pending",
            "--namespace",
            "file",
            &format!("--check={h32}"),
        ]))
        .unwrap()
        {
            Cmd::SshAgentPending(a) => {
                assert_eq!(a.namespace.as_deref(), Some("file"));
                assert_eq!(a.check.as_deref(), Some(h32.as_str()));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            parse(&os(&["ssh-agent", "pending", "--help"])).unwrap(),
            Cmd::SshAgentPendingHelp
        ));
        let ns65 = "n".repeat(65);
        let short = "0".repeat(63);
        let bad = "g".repeat(128);
        let mid = "0".repeat(96);
        for v in [
            &["ssh-agent", "pending", "--check"][..],
            &["ssh-agent", "pending", "--check", short.as_str()],
            &["ssh-agent", "pending", "--check", bad.as_str()],
            &["ssh-agent", "pending", "--check", mid.as_str()],
            &[
                "ssh-agent",
                "pending",
                "--check",
                h32.as_str(),
                "--check",
                h32.as_str(),
            ],
            &["ssh-agent", "pending", "x"],
            &["ssh-agent", "pending", "--socket="],
            // --namespace narrows --check only, and has a namespace's grammar (1..64 printable
            // ASCII, no space)
            &["ssh-agent", "pending", "--namespace", "git"],
            &[
                "ssh-agent",
                "pending",
                "--check",
                h32.as_str(),
                "--namespace=",
            ],
            &[
                "ssh-agent",
                "pending",
                "--check",
                h32.as_str(),
                "--namespace",
                "a b",
            ],
            &[
                "ssh-agent",
                "pending",
                "--check",
                h32.as_str(),
                "--namespace",
                ns65.as_str(),
            ],
            &[
                "ssh-agent",
                "pending",
                "--check",
                h32.as_str(),
                "--namespace=git",
                "--namespace=git",
            ],
            &["ssh-agent", "pending", "--help", "--check", h32.as_str()],
            &["ssh-agent", "--socket=/a", "pending"],
        ] {
            assert_eq!(code(v), 64, "{v:?}");
        }
    }

    #[test]
    fn ssh_sign_accepts_gits_sign_calls_in_any_flag_order() {
        let want = SshSignArgs::Sign {
            namespace: "git".into(),
            key_file: PathBuf::from("/tmp/key.pub"),
            file: PathBuf::from("/tmp/buf"),
        };
        for v in [
            &["-Y", "sign", "-n", "git", "-f", "/tmp/key.pub", "/tmp/buf"][..],
            &[
                "-Y",
                "sign",
                "-n",
                "git",
                "-f",
                "/tmp/key.pub",
                "-U",
                "/tmp/buf",
            ],
            &[
                "-Y",
                "sign",
                "-U",
                "-f",
                "/tmp/key.pub",
                "-n",
                "git",
                "/tmp/buf",
            ],
            &["-Y", "sign", "-f", "/tmp/key.pub", "-n", "git", "/tmp/buf"],
        ] {
            assert_eq!(sign_args(v), Ok(want.clone()), "{v:?}");
        }
    }

    #[test]
    fn ssh_sign_passes_the_three_verify_modes_through_unchanged() {
        for v in [
            &[
                "-Y", "verify", "-n", "git", "-f", "allowed", "-I", "me", "-s", "x.sig",
            ][..],
            &["-Y", "find-principals", "-f", "allowed", "-s", "x.sig"],
            &["-Y", "check-novalidate", "-n", "git", "-s", "x.sig"],
        ] {
            assert_eq!(sign_args(v), Ok(SshSignArgs::Passthrough(os(v))), "{v:?}");
        }
    }

    #[test]
    fn ssh_sign_refuses_anything_else_with_64() {
        for v in [
            &[][..],
            &["-Y"],
            &["-Y", "frob", "x"],
            &["-Y", "sign"],
            &["-Y", "sign", "-n", "git", "/tmp/buf"],
            &["-Y", "sign", "-f", "k", "/tmp/buf"],
            &["-Y", "sign", "-n", "git", "-f", "k"],
            &["-Y", "sign", "-n", "git", "-f", "k", "-x", "/tmp/buf"],
            &[
                "-Y", "sign", "-n", "git", "-n", "git", "-f", "k", "/tmp/buf",
            ],
            &["-Y", "sign", "-n", "git", "-f", "k", "-U", "-U", "/tmp/buf"],
            &["-Y", "sign", "-n", "git", "-f", "k", "/tmp/buf", "extra"],
            &["-Y", "sign", "-n", "git", "-f", "k", "-"],
            &["-Y", "sign", "-n", "git", "-f", "", "/tmp/buf"],
            &["-Y", "sign", "-n", "", "-f", "k", "/tmp/buf"],
            &["-Y", "sign", "-n", "a b", "-f", "k", "/tmp/buf"],
            &["-Y", "sign", "-n", "git", "-f"],
            &["sign", "-n", "git", "-f", "k", "/tmp/buf"],
            &["-Ysign", "-n", "git", "-f", "k", "/tmp/buf"],
        ] {
            assert_eq!(sign_args(v), Err(64), "{v:?}");
        }
    }
}

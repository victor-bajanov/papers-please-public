// SPDX-License-Identifier: BUSL-1.1
//! The hand-written argument parser (plan Q21 as amended, Q20):
//!
//! ```text
//! pp run --env-file=<path> [--pass-env=NAME]… [--timeout=<s>] [--dry-run] -- <command> [args…]
//! pp enrol --server=<https URL> --name=<device name> [--key=software|enclave] [--timeout=<s>]
//!          [--server-key=<fingerprint>]
//! pp --version
//! ```
//!
//! A flag that takes a value accepts `--flag=value` or `--flag value`. `--` is required before
//! the command; unknown and repeated flags are refused. Every refusal is a usage error (64) whose
//! message names the flag, never its value.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use pp_api::ServerUrl;
use pp_core::binding::MAX_PASS_ENV;
use pp_core::childenv::{PassEnvVerdict, pass_env_verdict};
use pp_core::display::is_device_name;
use pp_core::envfile::is_name;

use crate::exit::{Failure, USAGE};

/// `--timeout` bounds (PROTOCOL.md §14.1).
pub const TIMEOUT_MIN: u64 = 1;
pub const TIMEOUT_MAX: u64 = 3600;

#[derive(Debug)]
pub enum Cmd {
    Run(RunArgs),
    Enrol(EnrolArgs),
    Version,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RunArgs {
    pub env_file: PathBuf,
    /// Grammar-checked, unique, not allow-listed and not `PATH`; at most 16. Not yet checked
    /// against the mapped names or the code-loading list (that needs the `.pp.env`).
    pub pass_env: Vec<String>,
    pub timeout: Option<u64>,
    pub dry_run: bool,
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
            "{}; usage: pp run --env-file=<path> [--pass-env=NAME]... [--timeout=<s>] [--dry-run] -- <command> [args...] | pp enrol --server=<url> --name=<name> [--key=software|enclave] [--timeout=<s>] [--server-key=<fingerprint>] | pp --version",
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
                _ => return Err(usage("unknown flag for pp run")),
            },
        }
    }
    let command: Vec<OsString> = args[f.i..].to_vec();
    if command.is_empty() || command[0].is_empty() {
        return Err(usage("no command after `--`"));
    }
    let env_file = env_file.ok_or_else(|| usage("--env-file is required"))?;
    pass_env.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(RunArgs {
        env_file,
        pass_env,
        timeout: timeout_s,
        dry_run: dry_run.unwrap_or(false),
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

#[cfg(test)]
mod tests {
    use super::*;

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
    }

    #[test]
    fn run_usage_errors_are_64() {
        for v in [
            &["run"][..],
            &["run", "--env-file=a"],
            &["run", "--env-file=a", "--"],
            &["run", "--env-file=a", "x"],
            &["run", "--", "x"],
            &["run", "--env-file=a", "--env-file=b", "--", "x"],
            &["run", "--env-file=a", "--dry-run=1", "--", "x"],
            &["run", "--env-file=a", "--timeout=0", "--", "x"],
            &["run", "--env-file=a", "--timeout=3601", "--", "x"],
            &["run", "--env-file=a", "--timeout=+5", "--", "x"],
            &["run", "--env-file=a", "--timeout=00010", "--", "x"],
            &["run", "--env-file=a", "--pass-env=HOME", "--", "x"],
            &["run", "--env-file=a", "--pass-env=LC_ALL", "--", "x"],
            &["run", "--env-file=a", "--pass-env=PATH", "--", "x"],
            &[
                "run",
                "--env-file=a",
                "--pass-env=A",
                "--pass-env=A",
                "--",
                "x",
            ],
            &["run", "--env-file=a", "--pass-env=a-b", "--", "x"],
            &["run", "--env-file=a", "--frob", "--", "x"],
            &["run", "--env-file", "--", "x"],
            &["--version", "x"],
            &["help"],
        ] {
            assert_eq!(code(v), 64, "{v:?}");
        }
        assert_eq!(
            run(&["run", "--env-file=a", "--timeout=3600", "--", "x"]).timeout,
            Some(3600)
        );
        assert_eq!(
            run(&["run", "--env-file=a", "--timeout=1", "--", "x"]).timeout,
            Some(1)
        );
    }

    #[test]
    fn more_than_16_pass_env_names_is_a_usage_error() {
        let names: Vec<String> = (0..17).map(|i| format!("--pass-env=V{i}")).collect();
        let mut v = vec!["run", "--env-file=a"];
        v.extend(names.iter().map(String::as_str));
        v.extend(["--", "x"]);
        assert_eq!(code(&v), 64);
        v.remove(2);
        assert_eq!(run(&v).pass_env.len(), 16);
    }

    #[test]
    fn a_code_loading_pass_env_name_is_left_for_the_65_check() {
        // 65 needs the mapping check order of PROTOCOL.md §14.1; the parser lets it through.
        assert_eq!(
            run(&["run", "--env-file=a", "--pass-env=NODE_OPTIONS", "--", "x"]).pass_env,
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
    }

    /// S9 alt-5: the assurance a key kind is enrolled and configured with.
    #[test]
    fn a_key_kind_names_its_assurance() {
        assert_eq!(KeyKind::Software.assurance().as_str(), "software");
        assert_eq!(KeyKind::Enclave.assurance().as_str(), "enclave-app-bound");
    }
}

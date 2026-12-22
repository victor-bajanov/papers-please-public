// SPDX-License-Identifier: BUSL-1.1
//! Context providers (design §5.13, plan Q10), the git provider (plan Q11 as amended in §13 and
//! §13.1, PROTOCOL.md §10.2) and the script provider (PROTOCOL.md §10.3), which binds the contents
//! of the program and of the files its arguments name.
//!
//! A provider describes the state of `cwd` (for git: the commit, whether the tree is dirty, how many
//! untracked files) as facts shown on the approval page, plus a 32-byte `digestInput` bound into
//! `requestDigest`. A provider can never block a run or fail it: [`run_providers`] turns a panic, an
//! overrun of the budget or a malformed result into [`Collected::Unavailable`]. Just before the child
//! starts, [`recheck`] collects again and reports [`Recheck::Changed`] unless every provider that was
//! collected at request time gives a byte-identical result.

#![forbid(unsafe_code)]

pub mod digest;
mod fsx;
pub mod git;
pub mod imports;
pub mod lang;
pub mod remote;
mod runner;
pub mod script;
mod shell_dirs;

use std::ffi::OsString;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub use git::GitProvider;
use pp_core::binding;

/// The default collection budget (plan Q10).
pub const DEFAULT_BUDGET: Duration = Duration::from_secs(2);

/// The guarantee: [`run_providers`] and [`recheck`] return within the budget plus this.
pub const GRACE: Duration = Duration::from_millis(250);

/// How long past the budget they actually wait for a provider's thread; the rest of [`GRACE`] is
/// slack for thread wake-up and scheduling.
const WAIT_GRACE: Duration = Duration::from_millis(200);

/// What a provider is asked about: the bound `cwd`, `program` and `argv` (PROTOCOL.md §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The physical working directory.
    pub cwd: PathBuf,
    /// The resolved program (PROTOCOL.md §6.3); empty when only `cwd` is known.
    pub program: PathBuf,
    /// The command line exactly as given, `argv[0]` unresolved.
    pub argv: Vec<OsString>,
    /// The names, never the values, that the child's environment gets beside the fixed ones:
    /// what `--pass-env` passes and what `.pp.env` maps.
    pub env_names: Vec<String>,
}

impl Request {
    pub fn new(cwd: impl Into<PathBuf>, program: impl Into<PathBuf>, argv: Vec<OsString>) -> Self {
        Request {
            cwd: cwd.into(),
            program: program.into(),
            argv,
            env_names: Vec::new(),
        }
    }

    /// With the names the child's environment gets.
    pub fn with_env_names(mut self, names: Vec<String>) -> Self {
        self.env_names = names;
        self
    }

    /// A request that knows only `cwd` (no program, no arguments).
    pub fn at(cwd: &Path) -> Self {
        Request::new(cwd, PathBuf::new(), Vec::new())
    }
}

/// A context provider (plan Q10). Both methods run on a provider thread, never on the caller's.
pub trait ContextProvider: Send + Sync {
    /// The provider name, `^[a-z][a-z0-9-]{0,31}$` and not a reserved fact name (PROTOCOL.md §10.1).
    fn name(&self) -> &'static str;
    /// Whether the provider applies to the request. Uses `stat` only: never walks down, never
    /// reads file contents, never spawns a process.
    fn detect(&self, req: &Request) -> bool;
    /// Collects facts and `digestInput`, giving up after `budget`. Never blocks past `budget` by
    /// design; [`run_providers`] enforces it anyway.
    fn collect(&self, req: &Request, budget: Duration) -> Collected;
}

/// The result of one provider (PROTOCOL.md §10.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Collected {
    /// Facts in display order, each label starting with `<name> `, and the 32-byte `digestInput`.
    Facts {
        facts: Vec<(String, String)>,
        digest_input: [u8; 32],
    },
    /// The provider could not say anything; shown as `<name>: unavailable: <reason>`.
    Unavailable { reason: Reason },
}

/// Why a provider is unavailable. Rendered to fixed, clean ASCII strings (PROTOCOL.md §10.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// `timed out after <secs> s`; `secs` is the budget rounded up to whole seconds.
    TimedOut { secs: u64 },
    /// `git failed`.
    GitFailed,
    /// `git not found`.
    GitNotFound,
    /// `program cannot be read`: the script provider cannot bind the program by content
    /// (PROTOCOL.md §10.3); `pp run` refuses before asking.
    ProgramUnreadable,
    /// `program over 256 MiB`: likewise, the program is over the per-file content limit.
    ProgramTooLarge,
    /// `provider failed`: the provider panicked or returned facts that break PROTOCOL.md §10.1.
    ProviderFailed,
}

impl Reason {
    /// The timeout reason for `budget`, in whole seconds rounded up.
    pub fn timed_out(budget: Duration) -> Self {
        let secs = budget.as_secs() + u64::from(budget.subsec_nanos() > 0);
        Reason::TimedOut { secs }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reason::TimedOut { secs } => write!(f, "timed out after {secs} s"),
            Reason::GitFailed => f.write_str("git failed"),
            Reason::GitNotFound => f.write_str("git not found"),
            Reason::ProgramUnreadable => f.write_str("program cannot be read"),
            Reason::ProgramTooLarge => f.write_str("program over 256 MiB"),
            Reason::ProviderFailed => f.write_str("provider failed"),
        }
    }
}

/// One detected provider and its result, in configured order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderResult {
    pub name: &'static str,
    pub collected: Collected,
}

/// The outcome of [`recheck`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recheck {
    /// Every provider collected at request time gave a byte-identical result.
    Unchanged,
    /// Something differs, a provider is now unavailable or missing, or the re-check overran.
    Changed,
}

/// `^[a-z][a-z0-9-]{0,31}$` and not reserved (PROTOCOL.md §10.1): pp-core's own rules, so a name
/// this gate accepts is one `CoreBinding::new` accepts.
pub fn valid_provider_name(name: &str) -> bool {
    binding::is_provider_name(name) && !binding::RESERVED_PROVIDER_NAMES.contains(&name)
}

/// Whether `text` may be sent as an unavailable provider's reason (PROTOCOL.md §10.1): pp-core's
/// own length limit and clean-ASCII rule.
fn reason_fits(text: &str) -> bool {
    text.len() <= binding::MAX_REASON && binding::is_clean_ascii(text)
}

/// Checks a provider's result against PROTOCOL.md §10.1; a violation makes it unavailable.
fn validated(name: &str, collected: Collected) -> Collected {
    let ok = match &collected {
        Collected::Facts { facts, .. } => {
            let prefix = format!("{name} ");
            facts.iter().enumerate().all(|(i, (label, value))| {
                label.starts_with(&prefix)
                    && label.len() <= binding::MAX_FACT_LABEL
                    && binding::is_clean_ascii(label)
                    && value.len() <= binding::MAX_FACT_VALUE
                    && binding::is_clean_ascii(value)
                    && facts[..i].iter().all(|(l, _)| l != label)
            })
        }
        Collected::Unavailable { reason } => reason_fits(&reason.to_string()),
    };
    if ok {
        collected
    } else {
        Collected::Unavailable {
            reason: Reason::ProviderFailed,
        }
    }
}

/// Starts the provider on its own thread, under `catch_unwind`: `detect` first when `detect` is
/// true (so a slow `lstat` on a hung mount cannot block the caller), then `collect`. The thread
/// sends `None` when the provider is not detected.
fn start(
    provider: &Arc<dyn ContextProvider>,
    req: &Arc<Request>,
    budget: Duration,
    detect: bool,
) -> mpsc::Receiver<Option<Collected>> {
    let (tx, rx) = mpsc::sync_channel(1);
    let provider = Arc::clone(provider);
    let req = Arc::clone(req);
    let spawned = std::thread::Builder::new()
        .name("pp-context".to_owned())
        .spawn(move || {
            let name = provider.name();
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                if detect && !provider.detect(&req) {
                    None
                } else {
                    Some(provider.collect(&req, budget))
                }
            }))
            .unwrap_or(Some(Collected::Unavailable {
                reason: Reason::ProviderFailed,
            }));
            let _ = tx.send(outcome.map(|c| validated(name, c)));
        });
    // If the thread cannot be spawned, `tx` was dropped with the closure: the receiver reports
    // a disconnect, which `finish` turns into `ProviderFailed`.
    drop(spawned);
    rx
}

/// Waits for a started provider until `deadline`. `None`: not detected.
fn finish(
    rx: &mpsc::Receiver<Option<Collected>>,
    deadline: Instant,
    budget: Duration,
) -> Option<Collected> {
    let wait = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(wait) {
        Ok(c) => c,
        Err(mpsc::RecvTimeoutError::Timeout) => Some(Collected::Unavailable {
            reason: Reason::timed_out(budget),
        }),
        Err(mpsc::RecvTimeoutError::Disconnected) => Some(Collected::Unavailable {
            reason: Reason::ProviderFailed,
        }),
    }
}

/// Runs every provider, each on its own thread, in parallel: `detect`, then `collect` when
/// detected. Returns the detected ones in the order of `providers`. Never fails and never takes
/// longer than `budget` plus [`GRACE`]: a panic, an overrun or a malformed result becomes
/// `Unavailable`. A provider whose `detect` overruns is reported as timed out (pp cannot tell
/// whether it applies, so it says so).
///
/// A provider with an invalid or duplicate name (a programming error) is skipped.
pub fn run_providers(
    req: &Request,
    providers: &[Arc<dyn ContextProvider>],
    budget: Duration,
) -> Vec<ProviderResult> {
    let req = Arc::new(req.clone());
    let deadline = Instant::now() + budget + WAIT_GRACE;
    let mut seen: Vec<&'static str> = Vec::new();
    let mut started = Vec::new();
    for provider in providers {
        let name = provider.name();
        if !valid_provider_name(name) || seen.contains(&name) {
            continue;
        }
        seen.push(name);
        started.push((name, start(provider, &req, budget, true)));
    }
    started
        .into_iter()
        .filter_map(|(name, rx)| {
            finish(&rx, deadline, budget).map(|collected| ProviderResult { name, collected })
        })
        .collect()
}

/// The re-check just before the child starts (plan Q10, Q15).
///
/// Collects again every provider that was collected (`Facts`) at request time, in parallel, with
/// the same budget, and returns [`Recheck::Unchanged`] only if every result is byte-identical to
/// the one in `previous`. A provider that was unavailable at request time is not re-checked
/// (design §5.13: "without a provider there is no such check"). A provider missing from
/// `providers`, now unavailable, or overrunning makes the result `Changed`. Never takes longer
/// than `budget` plus [`GRACE`].
pub fn recheck(
    req: &Request,
    providers: &[Arc<dyn ContextProvider>],
    budget: Duration,
    previous: &[ProviderResult],
) -> Recheck {
    let req = Arc::new(req.clone());
    let deadline = Instant::now() + budget + WAIT_GRACE;
    let mut pending = Vec::new();
    for prev in previous {
        if matches!(prev.collected, Collected::Unavailable { .. }) {
            continue;
        }
        let Some(provider) = providers.iter().find(|p| p.name() == prev.name) else {
            return Recheck::Changed;
        };
        pending.push((&prev.collected, start(provider, &req, budget, false)));
    }
    for (before, rx) in pending {
        if finish(&rx, deadline, budget).as_ref() != Some(before) {
            return Recheck::Changed;
        }
    }
    Recheck::Unchanged
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use pp_core::binding::{
        BindingInput, ContextEntry, ContextOutcome, CoreBinding, Mapping, RESERVED_PROVIDER_NAMES,
    };

    /// The uncompressed P-256 generator: a valid recipient key.
    fn generator() -> Vec<u8> {
        let hex = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// `CoreBinding::new`'s verdict on one `git` context entry.
    fn core_accepts(outcome: ContextOutcome) -> bool {
        CoreBinding::new(BindingInput {
            device_id: "ppd_LXEWQrcmsEQBYnyp-6wy9chTD7GQPMTbAiWHF5IaSIE".into(),
            recipient_key: generator(),
            cwd: "/w".into(),
            program: "/bin/true".into(),
            argv: vec!["true".into()],
            env: vec![Mapping {
                name: "T".into(),
                reference: "r".into(),
                field: "f".into(),
                version: None,
            }],
            pass_env: vec![],
            context: vec![ContextEntry {
                name: "git".into(),
                outcome,
            }],
            no_masking: false,
        })
        .is_ok()
    }

    /// `validated`'s verdict on facts of provider `git`, asserted to equal pp-core's.
    fn gate_accepts(facts: Vec<(String, String)>) -> bool {
        let digest_input = [7u8; 32];
        let ours = validated(
            "git",
            Collected::Facts {
                facts: facts.clone(),
                digest_input,
            },
        ) != Collected::Unavailable {
            reason: Reason::ProviderFailed,
        };
        let core = core_accepts(ContextOutcome::Collected {
            digest_input: digest_input.to_vec(),
            facts,
        });
        assert_eq!(ours, core, "pp-context and pp-core disagree");
        ours
    }

    fn fact(label: &str, value: &str) -> Vec<(String, String)> {
        vec![(label.to_owned(), value.to_owned())]
    }

    /// Characterisation (S9 reuse-1, C9a-1): run on the code before the change, unchanged after.
    #[test]
    fn the_fact_gate_matches_core_binding_at_every_boundary() {
        let label40 = format!("git {}", "l".repeat(36));
        let label41 = format!("git {}", "l".repeat(37));
        assert_eq!(label40.len(), 40);
        assert!(gate_accepts(fact(&label40, "v")));
        assert!(!gate_accepts(fact(&label41, "v")));
        assert!(gate_accepts(fact("git x", &"v".repeat(200))));
        assert!(!gate_accepts(fact("git x", &"v".repeat(201))));
        assert!(gate_accepts(fact("git x", "a b c")));
        assert!(gate_accepts(fact("git a b", "v")));

        let bad_text = [
            " v", "v ", "a  b", "\u{7f}", "a\u{7f}", "", " ", "a\tb", "\t", "a\0b", "\u{e9}",
            "a\u{e9}", "\n",
        ];
        for bad in bad_text {
            assert!(!gate_accepts(fact("git x", bad)), "value {bad:?}");
            assert!(
                !gate_accepts(fact(&format!("git {bad}"), "v")),
                "label {bad:?}"
            );
            // Appended to a valid label: every case but the empty one and the one that is a
            // valid second word (" v") still breaks it.
            if !bad.is_empty() && bad != " v" {
                assert!(
                    !gate_accepts(fact(&format!("git x{bad}"), "v")),
                    "label {bad:?}"
                );
            }
        }
        // The prefix and the duplicate-label check.
        assert!(!gate_accepts(fact("script x", "v")));
        assert!(!gate_accepts(fact("git", "v")));
        assert!(!gate_accepts(fact("gitx y", "v")));
        assert!(!gate_accepts(vec![
            ("git a".into(), "1".into()),
            ("git a".into(), "2".into())
        ]));
        assert!(gate_accepts(vec![
            ("git a".into(), "1".into()),
            ("git b".into(), "1".into())
        ]));
        assert!(gate_accepts(vec![]));
    }

    /// Every reason pp-context can produce passes both gates. A reason's text is fixed, so the
    /// 187/188 boundary and the character classes are not reachable through `validated`; pp-core
    /// pins them on its side (the same `is_clean_ascii` and `MAX_REASON` after the change).
    /// The reason after `r` in the walk below (the shortest and longest timeout, then the other
    /// variants in declaration order). Exhaustive: a new variant fails to compile here until it
    /// is chained in, so the gate test then sees it.
    fn next_reason(r: Reason) -> Option<Reason> {
        match r {
            Reason::TimedOut { secs: 0 } => Some(Reason::TimedOut { secs: u64::MAX }),
            Reason::TimedOut { .. } => Some(Reason::GitFailed),
            Reason::GitFailed => Some(Reason::GitNotFound),
            Reason::GitNotFound => Some(Reason::ProgramUnreadable),
            Reason::ProgramUnreadable => Some(Reason::ProgramTooLarge),
            Reason::ProgramTooLarge => Some(Reason::ProviderFailed),
            Reason::ProviderFailed => None,
        }
    }

    /// S8S9 nit 1: the reason arm of the §10.1 gate, tested on text no `Reason` produces today,
    /// each verdict equal to `CoreBinding::new`'s.
    #[test]
    fn reason_fits_agrees_with_the_core_binding() {
        let unavailable = |t: &str| ContextOutcome::Unavailable { reason: t.into() };
        for (want, text) in [
            (true, "r".repeat(187)),
            (false, "r".repeat(188)),
            (true, "git failed".to_owned()),
            (false, "git\tfailed".to_owned()),
            (false, "git\0failed".to_owned()),
            (false, "gité".to_owned()),
            (false, "git\u{7f}".to_owned()),
            (false, " ".to_owned()),
            (false, String::new()),
            (false, "git  failed".to_owned()),
        ] {
            assert_eq!(reason_fits(&text), want, "{text:?}");
            assert_eq!(core_accepts(unavailable(&text)), want, "{text:?}");
        }
    }

    #[test]
    fn every_reason_passes_both_gates() {
        let reasons: Vec<Reason> =
            std::iter::successors(Some(Reason::TimedOut { secs: 0 }), |r| next_reason(*r))
                .collect();
        assert_eq!(reasons.len(), 7);
        for reason in reasons {
            assert!(reason_fits(&reason.to_string()), "{reason:?}");
            let ours = validated("git", Collected::Unavailable { reason });
            assert_eq!(ours, Collected::Unavailable { reason });
            assert!(core_accepts(ContextOutcome::Unavailable {
                reason: reason.to_string()
            }));
        }
        assert_eq!(pp_core::binding::MAX_REASON, 187);
        assert!(core_accepts(ContextOutcome::Unavailable {
            reason: "r".repeat(187)
        }));
        assert!(!core_accepts(ContextOutcome::Unavailable {
            reason: "r".repeat(188)
        }));
    }

    #[test]
    fn provider_names_follow_the_grammar_and_skip_reserved_names() {
        for reserved in RESERVED_PROVIDER_NAMES {
            assert!(!valid_provider_name(reserved), "{reserved}");
        }
        let n32 = format!("a{}", "b".repeat(31));
        let n33 = format!("a{}", "b".repeat(32));
        assert!(valid_provider_name(&n32));
        assert!(!valid_provider_name(&n33));
        assert!(!valid_provider_name("1git"));
        assert!(!valid_provider_name("Git"));
        assert!(!valid_provider_name("gIt"));
        assert!(!valid_provider_name(""));
        assert!(!valid_provider_name("-git"));
        assert!(!valid_provider_name("g_t"));
        assert!(valid_provider_name("git"));
        assert!(valid_provider_name("script"));
        assert!(valid_provider_name("a-1"));
    }
}

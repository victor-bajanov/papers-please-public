// SPDX-License-Identifier: BUSL-1.1
//! `run_providers` and `recheck` with fake providers (plan Q10): budgets, panics, the re-check.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use pp_context::{
    Collected, ContextProvider, GRACE, ProviderResult, Reason, Recheck, Request, recheck,
    run_providers,
};

struct Fixed {
    name: &'static str,
    detect: bool,
}

impl ContextProvider for Fixed {
    fn name(&self) -> &'static str {
        self.name
    }
    fn detect(&self, _req: &Request) -> bool {
        self.detect
    }
    fn collect(&self, _req: &Request, _budget: Duration) -> Collected {
        Collected::Facts {
            facts: vec![(format!("{} kind", self.name), "fixed".to_owned())],
            digest_input: [7; 32],
        }
    }
}

struct Sleeper;

impl ContextProvider for Sleeper {
    fn name(&self) -> &'static str {
        "sleeper"
    }
    fn detect(&self, _req: &Request) -> bool {
        true
    }
    fn collect(&self, _req: &Request, _budget: Duration) -> Collected {
        std::thread::sleep(Duration::from_secs(5));
        Collected::Facts {
            facts: vec![],
            digest_input: [0; 32],
        }
    }
}

struct Panicker;

impl ContextProvider for Panicker {
    fn name(&self) -> &'static str {
        "panicker"
    }
    fn detect(&self, _req: &Request) -> bool {
        true
    }
    fn collect(&self, _req: &Request, _budget: Duration) -> Collected {
        panic!("provider bug");
    }
}

/// Returns a different digest after `bump()`; can be made unavailable.
struct Mutable {
    state: AtomicU8,
}

impl Mutable {
    fn bump(&self) {
        self.state.fetch_add(1, Ordering::SeqCst);
    }
}

impl ContextProvider for Mutable {
    fn name(&self) -> &'static str {
        "mutable"
    }
    fn detect(&self, _req: &Request) -> bool {
        true
    }
    fn collect(&self, _req: &Request, _budget: Duration) -> Collected {
        match self.state.load(Ordering::SeqCst) {
            255 => Collected::Unavailable {
                reason: Reason::GitFailed,
            },
            n => Collected::Facts {
                facts: vec![("mutable n".to_owned(), "x".to_owned())],
                digest_input: [n; 32],
            },
        }
    }
}

/// A provider that breaks the fact rules of PROTOCOL.md §10.1.
struct Forger;

impl ContextProvider for Forger {
    fn name(&self) -> &'static str {
        "forger"
    }
    fn detect(&self, _req: &Request) -> bool {
        true
    }
    fn collect(&self, _req: &Request, _budget: Duration) -> Collected {
        Collected::Facts {
            facts: vec![("directory".to_owned(), "/safe".to_owned())],
            digest_input: [1; 32],
        }
    }
}

fn cwd() -> &'static Path {
    Path::new("/")
}

#[test]
fn a_provider_that_is_not_detected_is_absent_and_a_detected_one_is_collected() {
    let providers: Vec<Arc<dyn ContextProvider>> = vec![
        Arc::new(Fixed {
            name: "one",
            detect: false,
        }),
        Arc::new(Fixed {
            name: "two",
            detect: true,
        }),
    ];
    let out = run_providers(&Request::at(cwd()), &providers, Duration::from_secs(2));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].name, "two");
    assert!(matches!(out[0].collected, Collected::Facts { .. }));
}

#[test]
fn a_provider_that_exceeds_its_budget_returns_unavailable_timed_out_within_budget_plus_grace() {
    let providers: Vec<Arc<dyn ContextProvider>> = vec![Arc::new(Sleeper)];
    let budget = Duration::from_millis(300);
    let start = Instant::now();
    let out = run_providers(&Request::at(cwd()), &providers, budget);
    let elapsed = start.elapsed();
    assert!(
        elapsed <= budget + GRACE,
        "took {elapsed:?}, more than budget + 250 ms"
    );
    assert_eq!(
        out[0].collected,
        Collected::Unavailable {
            reason: Reason::TimedOut { secs: 1 }
        }
    );
}

#[test]
fn the_default_budget_renders_as_timed_out_after_2_s() {
    assert_eq!(pp_context::DEFAULT_BUDGET, Duration::from_secs(2));
    assert_eq!(
        Reason::timed_out(pp_context::DEFAULT_BUDGET).to_string(),
        "timed out after 2 s"
    );
    assert_eq!(Reason::GitFailed.to_string(), "git failed");
    assert_eq!(Reason::GitNotFound.to_string(), "git not found");
    assert_eq!(Reason::ProviderFailed.to_string(), "provider failed");
}

#[test]
fn a_panicking_provider_returns_unavailable_and_the_run_goes_on() {
    let providers: Vec<Arc<dyn ContextProvider>> = vec![
        Arc::new(Panicker),
        Arc::new(Fixed {
            name: "after",
            detect: true,
        }),
    ];
    let out = run_providers(&Request::at(cwd()), &providers, Duration::from_secs(2));
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].name, "panicker");
    assert_eq!(
        out[0].collected,
        Collected::Unavailable {
            reason: Reason::ProviderFailed
        }
    );
    assert!(matches!(out[1].collected, Collected::Facts { .. }));
}

#[test]
fn a_provider_whose_facts_break_the_label_rules_is_unavailable() {
    let providers: Vec<Arc<dyn ContextProvider>> = vec![Arc::new(Forger)];
    let out = run_providers(&Request::at(cwd()), &providers, Duration::from_secs(2));
    assert_eq!(
        out[0].collected,
        Collected::Unavailable {
            reason: Reason::ProviderFailed
        }
    );
}

#[test]
fn recheck_reports_changed_after_a_change_and_unchanged_otherwise() {
    let m = Arc::new(Mutable {
        state: AtomicU8::new(0),
    });
    let providers: Vec<Arc<dyn ContextProvider>> = vec![m.clone()];
    let budget = Duration::from_secs(2);
    let before = run_providers(&Request::at(cwd()), &providers, budget);
    assert_eq!(
        recheck(&Request::at(cwd()), &providers, budget, &before),
        Recheck::Unchanged
    );
    m.bump();
    assert_eq!(
        recheck(&Request::at(cwd()), &providers, budget, &before),
        Recheck::Changed
    );
}

#[test]
fn recheck_reports_changed_when_a_collected_provider_becomes_unavailable_or_is_missing() {
    let m = Arc::new(Mutable {
        state: AtomicU8::new(0),
    });
    let providers: Vec<Arc<dyn ContextProvider>> = vec![m.clone()];
    let budget = Duration::from_secs(2);
    let before = run_providers(&Request::at(cwd()), &providers, budget);
    assert_eq!(
        recheck(&Request::at(cwd()), &[], budget, &before),
        Recheck::Changed
    );
    m.state.store(255, Ordering::SeqCst);
    assert_eq!(
        recheck(&Request::at(cwd()), &providers, budget, &before),
        Recheck::Changed
    );
}

#[test]
fn a_provider_unavailable_at_request_time_is_skipped_by_recheck() {
    let m = Arc::new(Mutable {
        state: AtomicU8::new(255),
    });
    let providers: Vec<Arc<dyn ContextProvider>> = vec![m.clone(), Arc::new(Panicker)];
    let budget = Duration::from_secs(2);
    let before = run_providers(&Request::at(cwd()), &providers, budget);
    assert!(
        before
            .iter()
            .all(|r| matches!(r.collected, Collected::Unavailable { .. }))
    );
    m.state.store(3, Ordering::SeqCst);
    assert_eq!(
        recheck(&Request::at(cwd()), &providers, budget, &before),
        Recheck::Unchanged
    );
}

#[test]
fn recheck_of_a_slow_provider_is_changed_not_a_hang() {
    let before = vec![ProviderResult {
        name: "sleeper",
        collected: Collected::Facts {
            facts: vec![],
            digest_input: [0; 32],
        },
    }];
    let providers: Vec<Arc<dyn ContextProvider>> = vec![Arc::new(Sleeper)];
    let budget = Duration::from_millis(100);
    let start = Instant::now();
    assert_eq!(
        recheck(&Request::at(cwd()), &providers, budget, &before),
        Recheck::Changed
    );
    assert!(start.elapsed() <= budget + GRACE);
}

struct SlowDetect;

impl ContextProvider for SlowDetect {
    fn name(&self) -> &'static str {
        "slow-detect"
    }
    fn detect(&self, _req: &Request) -> bool {
        std::thread::sleep(Duration::from_secs(5));
        true
    }
    fn collect(&self, _req: &Request, _budget: Duration) -> Collected {
        Collected::Unavailable {
            reason: Reason::GitFailed,
        }
    }
}

#[test]
fn a_detect_that_hangs_cannot_block_the_caller_and_reports_timed_out() {
    let providers: Vec<Arc<dyn ContextProvider>> = vec![Arc::new(SlowDetect)];
    let budget = Duration::from_millis(100);
    let start = Instant::now();
    let out = run_providers(&Request::at(cwd()), &providers, budget);
    assert!(start.elapsed() <= budget + GRACE);
    assert_eq!(
        out,
        vec![ProviderResult {
            name: "slow-detect",
            collected: Collected::Unavailable {
                reason: Reason::TimedOut { secs: 1 }
            }
        }]
    );
}

/// Reports what it was asked about: the program and the number of arguments.
struct Echo;

impl ContextProvider for Echo {
    fn name(&self) -> &'static str {
        "echo"
    }
    fn detect(&self, req: &Request) -> bool {
        !req.program.as_os_str().is_empty()
    }
    fn collect(&self, req: &Request, _budget: Duration) -> Collected {
        Collected::Facts {
            facts: vec![
                ("echo program".to_owned(), req.program.display().to_string()),
                ("echo argc".to_owned(), req.argv.len().to_string()),
                ("echo cwd".to_owned(), req.cwd.display().to_string()),
            ],
            digest_input: [3; 32],
        }
    }
}

#[test]
fn providers_see_the_bound_cwd_program_and_argv_in_collect_and_recheck() {
    let providers: Vec<Arc<dyn ContextProvider>> = vec![Arc::new(Echo)];
    let req = Request::new(
        "/tmp",
        "/bin/sh",
        vec!["sh".into(), "-c".into(), "true".into()],
    );
    let out = run_providers(&req, &providers, Duration::from_secs(2));
    assert_eq!(out.len(), 1);
    let Collected::Facts { facts, .. } = &out[0].collected else {
        panic!("not collected: {out:?}");
    };
    assert_eq!(
        facts,
        &vec![
            ("echo program".to_owned(), "/bin/sh".to_owned()),
            ("echo argc".to_owned(), "3".to_owned()),
            ("echo cwd".to_owned(), "/tmp".to_owned()),
        ]
    );
    assert_eq!(
        recheck(&req, &providers, Duration::from_secs(2), &out),
        Recheck::Unchanged
    );
    let other = Request::new("/tmp", "/bin/sh", vec!["sh".into()]);
    assert_eq!(
        recheck(&other, &providers, Duration::from_secs(2), &out),
        Recheck::Changed
    );
    // A request with no program (only a cwd) is not detected by this provider.
    assert!(run_providers(&Request::at(cwd()), &providers, Duration::from_secs(2)).is_empty());
}

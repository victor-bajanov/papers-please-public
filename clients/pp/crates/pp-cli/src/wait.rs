// SPDX-License-Identifier: BUSL-1.1
//! Waiting for the owner's decision (plan Q15 as amended, PROTOCOL.md §14.1).
//!
//! The long poll runs on a worker thread; the calling thread watches the deadline and the
//! signal flags every 20 ms, so SIGINT/SIGTERM and the deadline take effect at once even while a
//! poll is held for 25 s. On either, the caller sends `approvals/cancel`.
//!
//! Network failures and 5xx (`Unavailable`) and 429 back off 1, 2, 4, 8, then 15 s, or the
//! server's `retryAfterSeconds` (capped at 60 by pp-api); a failed poll is "still pending"
//! (design §4.4). TLS failures, protocol errors and every other error end the wait at once. A
//! `pending` answer is re-polled no sooner than 1 s after the previous poll started (a server that
//! answers at once cannot make pp spin), or after `retryAfterSeconds` when given.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use pp_api::{ApiError, ApprovalId, ApprovalState, DeviceApi};

use crate::signals::Signals;

/// The back-off schedule for transient failures.
pub const BACKOFF: [u64; 5] = [1, 2, 4, 8, 15];
/// The longest long poll (PROTOCOL.md §13.6).
pub const WAIT_MS: u64 = 25_000;
/// The default deadline cap (PROTOCOL.md §14.1).
pub const DEFAULT_CAP: u64 = 900;
/// The most a `retryAfterSeconds` delays pp (PROTOCOL.md §14.1).
pub const RETRY_AFTER_CAP: u64 = 60;
/// The least time between the starts of two polls.
const MIN_POLL_GAP: Duration = Duration::from_secs(1);
/// How often the waiting threads look at their stop flag, the deadline and the signals.
pub(crate) const TICK: Duration = Duration::from_millis(20);

pub type Api = Arc<dyn DeviceApi + Send + Sync>;

/// How waiting ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Waited {
    /// A final state from `approvals/get` (`approved` included).
    Decided(ApprovalState),
    /// The deadline passed first.
    TimedOut,
    /// A watched signal arrived first.
    Interrupted(i32),
    /// A non-retryable error, or a retryable one still failing at the deadline.
    Failed(ApiError),
}

/// The deadline: `--timeout` if given, else `min(expiresAt, now + 900 s)`.
pub fn deadline(start: Instant, now_unix: u64, expires_at: u64, timeout: Option<u64>) -> Instant {
    let secs = match timeout {
        Some(t) => t,
        None => expires_at.saturating_sub(now_unix).min(DEFAULT_CAP),
    };
    start + Duration::from_secs(secs)
}

/// The delay before retry `attempt` (0-based) of a transient failure.
/// A server's `retryAfterSeconds` is used up to 60 s (pp-api caps it too; this is the second
/// line).
pub fn backoff(attempt: usize, retry_after: Option<u64>) -> Duration {
    let fallback = BACKOFF[attempt.min(BACKOFF.len() - 1)];
    Duration::from_secs(retry_after.map_or(fallback, |s| s.min(RETRY_AFTER_CAP)))
}

/// Sleeps until `until`, waking early when `stop` is set. `false` if stopped.
fn sleep_until(until: Instant, stop: &AtomicBool) -> bool {
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let now = Instant::now();
        if now >= until {
            return true;
        }
        std::thread::sleep((until - now).min(TICK));
    }
}

fn poll_loop(api: &Api, id: &ApprovalId, deadline: Instant, stop: &AtomicBool) -> Waited {
    let mut attempt = 0usize;
    let mut last_err: Option<ApiError> = None;
    loop {
        if stop.load(Ordering::SeqCst) {
            return Waited::TimedOut;
        }
        let started = Instant::now();
        let remaining = deadline.saturating_duration_since(started);
        if remaining.is_zero() {
            return last_err.map_or(Waited::TimedOut, Waited::Failed);
        }
        let wait_ms = u32::try_from(remaining.as_millis().min(u128::from(WAIT_MS)))
            .unwrap_or(pp_api::wire::WAIT_MS_MAX);
        let next = match api.get_approval(id, wait_ms) {
            Ok(st) if st.state.is_final() => return Waited::Decided(st.state),
            Ok(st) => {
                attempt = 0;
                last_err = None;
                let gap = st.retry_after.map_or(MIN_POLL_GAP, |s| {
                    Duration::from_secs(s.min(RETRY_AFTER_CAP)).max(MIN_POLL_GAP)
                });
                started + gap
            }
            Err(
                e @ (ApiError::Unavailable { retry_after } | ApiError::RateLimited { retry_after }),
            ) => {
                let d = backoff(attempt, retry_after);
                attempt += 1;
                last_err = Some(e);
                Instant::now() + d
            }
            Err(e) => return Waited::Failed(e),
        };
        if !sleep_until(next.min(deadline), stop) {
            return Waited::TimedOut;
        }
    }
}

/// Long-polls approval `id` until a final state, the deadline or a watched signal.
pub fn wait(api: &Api, id: &ApprovalId, deadline: Instant, signals: &Signals) -> Waited {
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    {
        let api = Arc::clone(api);
        let id = id.clone();
        let stop = Arc::clone(&stop);
        let spawned = std::thread::Builder::new()
            .name("pp-wait".to_owned())
            .spawn(move || {
                let _ = tx.send(poll_loop(&api, &id, deadline, &stop));
            });
        if spawned.is_err() {
            return Waited::Failed(ApiError::Unavailable { retry_after: None });
        }
    }
    let outcome = loop {
        if let Some(sig) = signals.take_any() {
            break Waited::Interrupted(sig);
        }
        match rx.recv_timeout(TICK) {
            Ok(w) => break w,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if Instant::now() >= deadline {
                    // A held poll sized to the time left answers right at the deadline: a
                    // decision in this grace window is kept (an approval is never turned into a
                    // timeout and cancelled, C10 #2), and a worker backing off from failures
                    // reports them here (5xx past the deadline is 69, not 68).
                    break match rx.recv_timeout(Duration::from_millis(250)) {
                        Ok(w @ (Waited::Decided(_) | Waited::Failed(_))) => w,
                        _ => Waited::TimedOut,
                    };
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break Waited::Failed(ApiError::Unavailable { retry_after: None });
            }
        }
    };
    // The worker may still be inside a held poll; it stops at its next check and its answer is
    // dropped. pp does not wait for it.
    stop.store(true, Ordering::SeqCst);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use pp_api::fake::{ApprovalScript, FakeDeviceApi};
    use pp_api::wire::Endpoint;
    use pp_api::{CreateApprovalRequest, CreateOutcome};
    use pp_core::binding::{BindingInput, CoreBinding, Mapping};
    use pp_sign::{DeviceKey, OsRng, SoftwareKey, SystemClock};

    fn setup(script: ApprovalScript) -> (FakeDeviceApi, Api, ApprovalId) {
        let fake = FakeDeviceApi::new();
        let key = Arc::new(SoftwareKey::generate(&OsRng).unwrap());
        fake.enrol_device(&key.public_key());
        fake.push_script(script);
        let rk = pp_hpke::RecipientKey::generate().unwrap();
        let b = CoreBinding::new(BindingInput {
            device_id: key.device_id(),
            recipient_key: rk.public_key().to_vec(),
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
            context: vec![],
            no_masking: false,
        })
        .unwrap();
        let api: Api = Arc::new(fake.client(key, Arc::new(SystemClock), Arc::new(OsRng)));
        let id = match api
            .create_approval(&CreateApprovalRequest::new(&b).unwrap())
            .unwrap()
        {
            CreateOutcome::Pending { approval_id, .. } => approval_id,
            other => panic!("{other:?}"),
        };
        (fake, api, id)
    }

    /// A server whose every poll answers `approved` at a fixed instant.
    struct LateDecision {
        at: Instant,
    }

    impl DeviceApi for LateDecision {
        fn hello(&self) -> Result<pp_api::Hello, ApiError> {
            Err(ApiError::Unavailable { retry_after: None })
        }
        fn enrol(&self, _: &pp_api::EnrolRequest) -> Result<pp_api::EnrolOutcome, ApiError> {
            Err(ApiError::Unavailable { retry_after: None })
        }
        fn enrol_status(&self) -> Result<pp_api::EnrolStatus, ApiError> {
            Err(ApiError::Unavailable { retry_after: None })
        }
        fn create_approval(&self, _: &CreateApprovalRequest) -> Result<CreateOutcome, ApiError> {
            Err(ApiError::Unavailable { retry_after: None })
        }
        fn get_approval(&self, _: &ApprovalId, _: u32) -> Result<pp_api::ApprovalStatus, ApiError> {
            std::thread::sleep(self.at.saturating_duration_since(Instant::now()));
            Ok(pp_api::ApprovalStatus {
                state: ApprovalState::Approved,
                expires_at: None,
                retry_after: None,
            })
        }
        fn cancel_approval(&self, _: &ApprovalId) -> Result<ApprovalState, ApiError> {
            Err(ApiError::Unavailable { retry_after: None })
        }
        fn release(&self, _: &pp_api::ReleaseRequest) -> Result<pp_api::ReleaseOutcome, ApiError> {
            Err(ApiError::Unavailable { retry_after: None })
        }
    }

    #[test]
    fn c10_2_an_approval_answered_just_after_the_deadline_is_kept_not_cancelled() {
        let deadline = Instant::now() + Duration::from_millis(300);
        let api: Api = Arc::new(LateDecision {
            at: deadline + Duration::from_millis(30),
        });
        let id = ApprovalId::parse("AAAAAAAAAAAAAAAAAAAAAA").unwrap();
        let w = wait(&api, &id, deadline, &Signals::unregistered());
        assert_eq!(w, Waited::Decided(ApprovalState::Approved));
    }

    #[test]
    fn the_default_deadline_is_min_of_expires_at_and_900_s_and_timeout_replaces_it() {
        let t = Instant::now();
        assert_eq!(deadline(t, 1000, 1300, None), t + Duration::from_secs(300));
        assert_eq!(deadline(t, 1000, 9000, None), t + Duration::from_secs(900));
        assert_eq!(deadline(t, 1000, 900, None), t);
        assert_eq!(deadline(t, 1000, 9000, Some(5)), t + Duration::from_secs(5));
        assert_eq!(
            deadline(t, 1000, 1001, Some(3600)),
            t + Duration::from_secs(3600)
        );
    }

    #[test]
    fn backoff_is_1_2_4_8_then_15_unless_the_server_says() {
        let s: Vec<u64> = (0..7).map(|a| backoff(a, None).as_secs()).collect();
        assert_eq!(s, vec![1, 2, 4, 8, 15, 15, 15]);
        assert_eq!(backoff(3, Some(60)).as_secs(), 60);
        assert_eq!(backoff(0, Some(86_400)).as_secs(), 60);
    }

    #[test]
    fn approval_after_two_polls_is_decided_approved() {
        let (fake, api, id) = setup(ApprovalScript::approve().after(2));
        let w = wait(
            &api,
            &id,
            Instant::now() + Duration::from_secs(20),
            &Signals::unregistered(),
        );
        assert_eq!(w, Waited::Decided(ApprovalState::Approved));
        assert_eq!(fake.call_count(Endpoint::ApprovalsGet), 3);
    }

    #[test]
    fn the_deadline_ends_a_held_poll_at_once() {
        let (_fake, api, id) = setup(ApprovalScript::never().hold(Duration::from_secs(20)));
        let t = Instant::now();
        let w = wait(
            &api,
            &id,
            t + Duration::from_millis(300),
            &Signals::unregistered(),
        );
        assert_eq!(w, Waited::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_signal_interrupts_a_held_poll() {
        let (_fake, api, id) = setup(ApprovalScript::never().hold(Duration::from_secs(20)));
        let s = Signals::unregistered();
        let s2 = s.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            s2.raise_flag(crate::signals::SIGINT);
        });
        let t = Instant::now();
        let w = wait(&api, &id, t + Duration::from_secs(20), &s);
        assert_eq!(w, Waited::Interrupted(crate::signals::SIGINT));
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_server_answering_pending_at_once_is_polled_at_most_once_a_second() {
        let (fake, api, id) = setup(ApprovalScript::never());
        let w = wait(
            &api,
            &id,
            Instant::now() + Duration::from_millis(2500),
            &Signals::unregistered(),
        );
        assert_eq!(w, Waited::TimedOut);
        assert!(fake.call_count(Endpoint::ApprovalsGet) <= 3);
    }

    #[test]
    fn a_5xx_is_retried_and_a_protocol_error_is_not() {
        let (fake, api, id) = setup(ApprovalScript::approve());
        fake.respond_once(Endpoint::ApprovalsGet, 503, "{}");
        let w = wait(
            &api,
            &id,
            Instant::now() + Duration::from_secs(10),
            &Signals::unregistered(),
        );
        assert_eq!(w, Waited::Decided(ApprovalState::Approved));
        assert_eq!(fake.call_count(Endpoint::ApprovalsGet), 2);

        let (fake, api, id) = setup(ApprovalScript::approve());
        fake.respond_once(Endpoint::ApprovalsGet, 200, r#"{"status":"weird"}"#);
        let w = wait(
            &api,
            &id,
            Instant::now() + Duration::from_secs(10),
            &Signals::unregistered(),
        );
        assert!(
            matches!(w, Waited::Failed(ApiError::Unexpected(_))),
            "{w:?}"
        );
        assert_eq!(fake.call_count(Endpoint::ApprovalsGet), 1);
    }

    #[test]
    fn a_5xx_until_the_deadline_is_reported_as_unavailable() {
        let (fake, api, id) = setup(ApprovalScript::approve());
        for _ in 0..5 {
            fake.respond_once(Endpoint::ApprovalsGet, 503, "{}");
        }
        let w = wait(
            &api,
            &id,
            Instant::now() + Duration::from_millis(1500),
            &Signals::unregistered(),
        );
        assert!(
            matches!(w, Waited::Failed(ApiError::Unavailable { .. })),
            "{w:?}"
        );
    }

    /// A server that records the `waitMs` of every poll and answers `approved` at once.
    #[derive(Default)]
    struct Recorder {
        wait_ms: std::sync::Mutex<Vec<u32>>,
    }

    impl DeviceApi for Recorder {
        fn hello(&self) -> Result<pp_api::Hello, ApiError> {
            Err(ApiError::Unavailable { retry_after: None })
        }
        fn enrol(&self, _: &pp_api::EnrolRequest) -> Result<pp_api::EnrolOutcome, ApiError> {
            Err(ApiError::Unavailable { retry_after: None })
        }
        fn enrol_status(&self) -> Result<pp_api::EnrolStatus, ApiError> {
            Err(ApiError::Unavailable { retry_after: None })
        }
        fn create_approval(&self, _: &CreateApprovalRequest) -> Result<CreateOutcome, ApiError> {
            Err(ApiError::Unavailable { retry_after: None })
        }
        fn get_approval(
            &self,
            _: &ApprovalId,
            wait_ms: u32,
        ) -> Result<pp_api::ApprovalStatus, ApiError> {
            self.wait_ms.lock().unwrap().push(wait_ms);
            Ok(pp_api::ApprovalStatus {
                state: ApprovalState::Approved,
                expires_at: None,
                retry_after: None,
            })
        }
        fn cancel_approval(&self, _: &ApprovalId) -> Result<ApprovalState, ApiError> {
            Err(ApiError::Unavailable { retry_after: None })
        }
        fn release(&self, _: &pp_api::ReleaseRequest) -> Result<pp_api::ReleaseOutcome, ApiError> {
            Err(ApiError::Unavailable { retry_after: None })
        }
    }

    /// The `waitMs` values the server got for one wait with `left` until the deadline.
    fn polled_with(left: Duration) -> Vec<u32> {
        let rec = Arc::new(Recorder::default());
        let api: Api = rec.clone();
        let id = ApprovalId::parse("AAAAAAAAAAAAAAAAAAAAAA").unwrap();
        let _ = wait(&api, &id, Instant::now() + left, &Signals::unregistered());
        rec.wait_ms.lock().unwrap().clone()
    }

    /// S9 simp-5 and C9c-2: `waitMs` is the time left, at most 25 000 (the protocol cap).
    #[test]
    fn the_long_poll_asks_for_the_time_left_capped_at_25_s() {
        assert_eq!(polled_with(Duration::from_secs(60)), vec![25_000]);
        let w = polled_with(Duration::from_secs(3));
        assert_eq!(w.len(), 1);
        assert!((2_000..=3_000).contains(&w[0]), "{w:?}");
        // Under 1 ms left: a poll, if one is still made, asks for 0.
        let w = polled_with(Duration::from_micros(900));
        assert!(w.is_empty() || w == [0], "{w:?}");
    }
}

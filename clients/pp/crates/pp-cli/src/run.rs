// SPDX-License-Identifier: BUSL-1.1
//! `pp run` (design §5.13 steps 1–5; plan Q15 as amended; PROTOCOL.md §14.1).
//!
//! parse `.pp.env` → `--pass-env` verdicts → resolve the program → the child's base environment
//! → config (0700 directory) → device key → providers → recipient key → binding and Display →
//! (`--dry-run` stops here) → `approvals` → waiting line with the local action → wait → `release`
//! → `open_release` → masker → provider re-check → spawn → exit as the child did.
//!
//! Every failure before the child starts returns a [`Failure`]; whatever secret already exists
//! (released values, the recipient key) is dropped, and so zeroized, on the way out.

use std::ffi::OsString;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use pp_api::{
    ApiError, ApprovalId, ApprovalState, CreateApprovalRequest, CreateOutcome, HttpDeviceApi,
    ReleaseOutcome, ReleaseRefusal, ReleaseRequest,
};
use pp_context::{
    Collected, ContextProvider, ProviderResult, Recheck, Request, recheck, run_providers,
};
use pp_core::binding::{BindingInput, ContextEntry, ContextOutcome, CoreBinding, Mapping, utf8};
use pp_core::childenv::{OsFamily, PassEnvVerdict, child_env_base, pass_env_verdict};
use pp_core::display::{build_display, display_digest_hex};
use pp_core::envfile::{self, MAX_FILE_BYTES};
use pp_core::program;
use pp_core::refs::approval_ref;
use pp_hpke::{MappingEntry, RecipientKey, ReleaseBinding, ReleasedValue};
use pp_mask::{MaskError, Masker};
use pp_sign::{AgentTransport, Clock, DeviceKey, EnclaveKey, OsRng, SoftwareKey, SystemClock};
use zeroize::Zeroizing;

use crate::agent;
use crate::args::{KeyKind, RunArgs};
use crate::child::{self, Ended, Spec};
use crate::config::{self, KEY_FILE};
use crate::exit::{
    CONTEXT_CHANGED, DECLINED, EXPIRED, Failure, INTERNAL, NOT_ENROLLED, REFUSED, UNAVAILABLE,
    USAGE, api_failure, create_refusal, display_failure, interrupted, key_failure, release_error,
    release_not_found, release_refusal,
};
use crate::out;
use crate::signals::Signals;
use crate::sys;
use crate::wait::{self, Api, Waited, backoff};

/// How pp ends when it gets this far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Exit(u8),
    /// The child died of this signal: re-raise it.
    Signal(i32),
}

/// How long `release` is retried after an approval (unavailable, 5xx, network).
const RELEASE_RETRY: Duration = Duration::from_secs(60);

fn refused(reason: impl Into<String>) -> Failure {
    Failure::new(REFUSED, reason)
}

fn read_env_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let file = std::fs::File::open(path).map_err(|_| refused("the .pp.env file cannot be read"))?;
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_FILE_BYTES + 2));
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| refused("the .pp.env file cannot be read"))?;
    Ok(buf)
}

/// Loads the configured device key (the directory was checked first).
pub fn load_key(kind: KeyKind, dir: &Path, euid: u32) -> Result<Arc<dyn DeviceKey>, Failure> {
    load_key_with(kind, dir, euid, agent::enclave_transport)
}

/// [`load_key`] with the agent transport given (tests pass fakes). The Enclave key is pp-agent's
/// existing key (`EnclaveKey::open(…)`); an agent without one is 66, "run pp enrol" (§2.5).
fn load_key_with(
    kind: KeyKind,
    dir: &Path,
    euid: u32,
    transport: impl FnOnce() -> Box<dyn AgentTransport>,
) -> Result<Arc<dyn DeviceKey>, Failure> {
    match kind {
        KeyKind::Software => SoftwareKey::load(&dir.join(KEY_FILE), euid)
            .map(|k| Arc::new(k) as Arc<dyn DeviceKey>)
            .map_err(|e| key_failure(&e)),
        KeyKind::Enclave => EnclaveKey::open(transport())
            .map(|k| Arc::new(k) as Arc<dyn DeviceKey>)
            .map_err(|e| key_failure(&e)),
    }
}

/// The script provider must be collected (PROTOCOL.md §10.3): an unavailable provider is never
/// re-checked, so its files could change unseen after approval, and a missing one binds nothing.
/// Either refuses before asking (65).
fn script_gate(collected: &[ProviderResult]) -> Result<(), Failure> {
    let why = match collected
        .iter()
        .find(|r| r.name == pp_context::script::NAME)
    {
        Some(ProviderResult {
            collected: Collected::Facts { .. },
            ..
        }) => return Ok(()),
        Some(ProviderResult {
            collected: Collected::Unavailable { reason },
            ..
        }) => reason.to_string(),
        None => "no script provider".to_owned(),
    };
    Err(refused(format!(
        "the files the command names could not be bound ({why}); nothing was requested"
    )))
}

/// Whether `a` and `b` name the same directory: the same device and inode, whatever the paths.
/// pp reads relative and `/proc/self/cwd` paths through its own working directory (`.`), while the
/// child is started in the bound `cwd` path; a directory swapped in at that path would make them
/// differ (PROTOCOL.md §14.1). An error is "not the same".
fn same_directory(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

fn context_entry(r: &ProviderResult) -> ContextEntry {
    ContextEntry {
        name: r.name.to_owned(),
        outcome: match &r.collected {
            Collected::Facts {
                facts,
                digest_input,
            } => ContextOutcome::Collected {
                digest_input: digest_input.to_vec(),
                facts: facts.clone(),
            },
            Collected::Unavailable { reason } => ContextOutcome::Unavailable {
                reason: reason.to_string(),
            },
        },
    }
}

/// Best-effort `approvals/cancel` (3 s cap inside pp-api); its result does not matter.
fn cancel(api: &Api, id: &ApprovalId) {
    let _ = api.cancel_approval(id);
}

/// Sleeps `d`, unless a watched signal arrives (returned).
fn sleep_or_signal(d: Duration, signals: &Signals) -> Option<i32> {
    let end = Instant::now() + d;
    while Instant::now() < end {
        if let Some(s) = signals.take_any() {
            return Some(s);
        }
        std::thread::sleep(wait::TICK);
    }
    None
}

/// Starts one blocking `DeviceApi` call on a worker thread; its answer arrives on the receiver.
fn spawn_call<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<mpsc::Receiver<T>> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("pp-call".to_owned())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .ok()?;
    Some(rx)
}

/// Waits for a [`spawn_call`] answer while watching the signal flags, so Ctrl-C acts within a
/// tick even when the server stalls (review C9 L1). `Err(Some(sig))`: interrupted (the answer is
/// left on `rx`). `Err(None)`: the worker died.
fn await_call<T>(rx: &mpsc::Receiver<T>, signals: &Signals) -> Result<T, Option<i32>> {
    loop {
        if let Some(sig) = signals.take_any() {
            return Err(Some(sig));
        }
        match rx.recv_timeout(wait::TICK) {
            Ok(v) => return Ok(v),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(None),
        }
    }
}

/// Runs one blocking `DeviceApi` call on a worker thread and waits for it while watching the
/// signal flags. `Err(Some(sig))`: interrupted (the call's answer is dropped). `Err(None)`: the
/// worker could not run or died.
fn interruptible<T: Send + 'static>(
    signals: &Signals,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Option<i32>> {
    await_call(&spawn_call(f).ok_or(None)?, signals)
}

fn call_failed(stopped: Option<i32>, what: &str) -> Failure {
    match stopped {
        Some(sig) => interrupted(sig, what),
        None => Failure::new(INTERNAL, "internal error: a request thread failed"),
    }
}

/// How long an interrupted `approvals` call may still take to return its id for cancelling;
/// short enough that Ctrl-C still ends pp within about a second against a stalled server (C9 L1).
const CREATE_CANCEL_GRACE: Duration = Duration::from_millis(750);

/// `approvals`, interruptible. On a signal, waits up to [`CREATE_CANCEL_GRACE`] for the call to
/// return and cancels the approval it created, so no orphan request reaches the owner (C10 #3).
fn ask(
    api: &Api,
    request: &CreateApprovalRequest,
    signals: &Signals,
) -> Result<CreateOutcome, Failure> {
    let rx = {
        let (api, request) = (Arc::clone(api), request.clone());
        spawn_call(move || api.create_approval(&request)).ok_or_else(|| call_failed(None, ""))?
    };
    match await_call(&rx, signals) {
        Ok(r) => r.map_err(|e| api_failure(&e)),
        Err(Some(sig)) => {
            if let Ok(Ok(CreateOutcome::Pending { approval_id, .. })) =
                rx.recv_timeout(CREATE_CANCEL_GRACE)
            {
                cancel(api, &approval_id);
            }
            Err(interrupted(sig, "while asking for approval"))
        }
        Err(None) => Err(call_failed(None, "")),
    }
}

/// `release`, retrying `unavailable`, 5xx, 429 and network failures for up to a minute.
/// Returns the values and the `serverSignature` as received; `open_release` checks both.
fn release(
    api: &Api,
    req: &ReleaseRequest,
    signals: &Signals,
    binding: &CoreBinding,
    aref: &str,
) -> Result<(Vec<ReleasedValue>, Option<String>), Failure> {
    let end = Instant::now() + RELEASE_RETRY;
    let mut attempt = 0usize;
    let mut lost_answer = false;
    loop {
        let call = {
            let (api, req) = (Arc::clone(api), req.clone());
            interruptible(signals, move || api.release(&req))
                .map_err(|s| call_failed(s, "before the command started"))?
        };
        let (retry_after, failure) = match call {
            Ok(ReleaseOutcome::Released {
                values,
                server_signature,
            }) => return Ok((values, server_signature)),
            Ok(ReleaseOutcome::Refused {
                code: ReleaseRefusal::Unavailable,
                retry_after,
            }) => (
                retry_after,
                release_refusal(ReleaseRefusal::Unavailable, false),
            ),
            Ok(ReleaseOutcome::Refused {
                code: ReleaseRefusal::NotFound,
                ..
            }) => return Err(release_not_found(binding, aref)),
            Ok(ReleaseOutcome::Refused { code, .. }) => {
                return Err(release_refusal(code, lost_answer));
            }
            Err(
                e @ (ApiError::Unavailable { retry_after } | ApiError::RateLimited { retry_after }),
            ) => {
                // The server may have redeemed the grant and the answer been lost.
                lost_answer = true;
                (retry_after, api_failure(&e))
            }
            Err(e) => return Err(api_failure(&e)),
        };
        let d = backoff(attempt, retry_after);
        attempt += 1;
        if Instant::now() + d > end {
            return Err(failure);
        }
        if let Some(sig) = sleep_or_signal(d, signals) {
            return Err(interrupted(sig, "before the command started"));
        }
    }
}

/// `pp run`.
pub fn run(a: RunArgs) -> Result<Outcome, Failure> {
    // 1. `.pp.env` (errors never echo a value or a line).
    let bytes = read_env_file(&a.env_file)?;
    let env: Vec<Mapping> = envfile::parse(&bytes)
        .map_err(|e| refused(e.to_string()))?
        .into_iter()
        .map(|e| e.mapping)
        .collect();
    drop(bytes);

    // 2. `--pass-env` against the mapping and the code-loading list (PROTOCOL.md §14.1).
    let mapped: Vec<&str> = env.iter().map(|m| m.name.as_str()).collect();
    for n in &a.pass_env {
        match pass_env_verdict(n, &mapped) {
            PassEnvVerdict::Ok => {}
            PassEnvVerdict::Usage => {
                return Err(Failure::new(
                    USAGE,
                    format!("{n} is mapped in .pp.env and cannot also be given to --pass-env"),
                ));
            }
            PassEnvVerdict::Refused => {
                return Err(refused(format!(
                    "{n} can change what the command loads or where it connects, and cannot be passed"
                )));
            }
        }
    }

    // 3. cwd and argv as UTF-8; the program resolved as execvp would, before any request.
    let cwd_path: PathBuf =
        std::env::current_dir().map_err(|_| refused("the current directory cannot be read"))?;
    let cwd = utf8(cwd_path.as_os_str(), "cwd").map_err(|e| refused(e.to_string()))?;
    let argv: Vec<String> = a
        .command
        .iter()
        .enumerate()
        .map(|(i, s)| utf8(s, &format!("argv[{i}]")).map_err(|e| refused(e.to_string())))
        .collect::<Result<_, _>>()?;
    let path_var = std::env::var_os("PATH");
    let program_path = program::resolve(
        &a.command[0],
        &cwd_path,
        path_var.as_deref(),
        &sys::AccessProbe,
    )
    .map_err(|e| Failure::new(e.exit_code(), e.to_string()))?;
    let program = utf8(program_path.as_os_str(), "program").map_err(|e| refused(e.to_string()))?;

    // 4. The child's environment before the released values, taken once, now.
    let base_env: Vec<(OsString, OsString)> = child_env_base(
        std::env::vars_os(),
        &program,
        &a.pass_env,
        OsFamily::current(),
    )
    .map_err(|e| Failure::new(e.exit_code(), e.to_string()))?;

    // 5. Config: the directory is checked before anything in it is read.
    let euid = sys::geteuid();
    let dir = config::config_dir(|n| std::env::var_os(n))?;
    if !config::check_dir(&dir, euid)? {
        return Err(Failure::new(
            NOT_ENROLLED,
            "this device is not enrolled (no config directory); run pp enrol",
        ));
    }
    let cfg = config::load(&dir, euid)?;

    // 6. The device key (not for --dry-run: no key use).
    let key = if a.dry_run {
        None
    } else {
        let key = load_key(cfg.key, &dir, euid)?;
        if key.device_id() != cfg.device_id {
            return Err(refused(
                "config.json deviceId does not match the device key",
            ));
        }
        Some(key)
    };

    // 7. Context providers (never fail; at most budget + grace).
    let providers: Vec<Arc<dyn ContextProvider>> = cfg
        .providers
        .iter()
        .map(config::ProviderSpec::build)
        .collect();
    let provider_req = Request::new(cwd_path.clone(), program_path.clone(), a.command.clone());
    let collected = run_providers(&provider_req, &providers, cfg.budget);
    if !same_directory(&cwd_path, Path::new(".")) {
        return Err(refused(
            "the working directory changed while pp was starting; nothing was requested",
        ));
    }
    script_gate(&collected)?;

    // 8. This run's recipient key, in memory only.
    let rk = RecipientKey::generate()
        .map_err(|_| Failure::new(INTERNAL, "could not create this run's encryption key"))?;

    // 9. Binding, Display, digests.
    let binding = CoreBinding::new(BindingInput {
        device_id: cfg.device_id.clone(),
        recipient_key: rk.public_key().to_vec(),
        cwd,
        program,
        argv,
        env,
        pass_env: a.pass_env.clone(),
        context: collected.iter().map(context_entry).collect(),
    })
    .map_err(|e| refused(e.to_string()))?;
    let (display, action) = build_display(&binding, &cfg.label).map_err(display_failure)?;
    let display_digest = display_digest_hex(&display, &action).map_err(display_failure)?;
    let request = CreateApprovalRequest::new(&binding).map_err(|e| api_failure(&e))?;

    if a.dry_run {
        let json = serde_json::to_string_pretty(&display)
            .map_err(|_| Failure::new(INTERNAL, "the Display cannot be encoded"))?;
        out::stdout_text(&format!(
            "action: {action}\ndisplay: {json}\nrequestDigest: {}\ndisplayDigest: {display_digest}\n",
            request.request_digest
        ));
        return Ok(Outcome::Exit(0));
    }
    let Some(key) = key else {
        return Err(Failure::new(INTERNAL, "no device key"));
    };

    // 10. Ask.
    let clock = Arc::new(SystemClock);
    let api: Api = Arc::new(HttpDeviceApi::new(
        cfg.server.clone(),
        key,
        clock.clone(),
        Arc::new(OsRng),
    ));
    let signals = Signals::register();
    let start = Instant::now();
    let (id, expires_at) = match ask(&api, &request, &signals)? {
        CreateOutcome::Pending {
            approval_id,
            expires_at,
        } => (approval_id, expires_at),
        CreateOutcome::NotEnrolled => {
            return Err(Failure::new(
                NOT_ENROLLED,
                "the owner has no passkey on the approval server; enrol one first",
            ));
        }
        CreateOutcome::CoolingDown { retry_after } => {
            return Err(Failure::new(
                UNAVAILABLE,
                format!("the approval server is cooling down; try again in {retry_after} s"),
            ));
        }
        CreateOutcome::RateLimited { retry_after } => {
            return Err(Failure::new(
                UNAVAILABLE,
                format!("the approval server is rate limiting; try again in {retry_after} s"),
            ));
        }
        CreateOutcome::SessionLocked { retry_after } => {
            return Err(Failure::new(
                UNAVAILABLE,
                format!("the approval session is locked; try again in {retry_after} s"),
            ));
        }
        CreateOutcome::Refused(r) => return Err(create_refusal(r)),
    };
    let aref = approval_ref(id.as_str());
    // The locally built action, never the server's (PROTOCOL.md §14.1).
    out::line(&format!("Waiting for approval {aref}: {action}"));

    // 11. Wait.
    let deadline = wait::deadline(start, clock.now_unix(), expires_at, a.timeout);
    match wait::wait(&api, &id, deadline, &signals) {
        Waited::Decided(ApprovalState::Approved) => {}
        Waited::Decided(ApprovalState::Denied) => {
            return Err(Failure::new(
                DECLINED,
                format!("approval {aref} was declined"),
            ));
        }
        Waited::Decided(ApprovalState::Cancelled) => {
            return Err(Failure::new(
                DECLINED,
                format!("approval {aref} was cancelled"),
            ));
        }
        Waited::Decided(ApprovalState::Expired) => {
            return Err(Failure::new(EXPIRED, format!("approval {aref} expired")));
        }
        Waited::Decided(ApprovalState::Failed) => {
            return Err(Failure::new(
                UNAVAILABLE,
                format!("approval {aref} failed on the approval server"),
            ));
        }
        Waited::Decided(ApprovalState::NotFound | ApprovalState::Pending) => {
            return Err(Failure::new(
                INTERNAL,
                format!("the approval server no longer knows approval {aref}"),
            ));
        }
        Waited::TimedOut => {
            cancel(&api, &id);
            return Err(Failure::new(
                EXPIRED,
                format!("timed out waiting for approval {aref}; it was cancelled"),
            ));
        }
        Waited::Interrupted(sig) => {
            cancel(&api, &id);
            return Err(interrupted(
                sig,
                &format!("while waiting for approval {aref}; it was cancelled"),
            ));
        }
        Waited::Failed(e) => {
            // Leave nothing on the owner's phone that no process is waiting for (C10 #3). A
            // network failure would only make the cancel wait out its own timeout.
            if !matches!(
                e,
                ApiError::Unavailable { .. } | ApiError::RateLimited { .. }
            ) {
                cancel(&api, &id);
            }
            return Err(api_failure(&e));
        }
    }

    // 12. Release and open, bound to our own approval id and request digest (never echoes).
    let req = ReleaseRequest::new(&id, &request.request_digest, binding.recipient_key());
    let (sealed, server_signature) = release(&api, &req, &signals, &binding, &aref)?;
    let rb = ReleaseBinding {
        device_id: binding.device_id(),
        approval_id: id.as_str(),
        request_digest: &request.request_digest,
    };
    let mapping: Vec<MappingEntry<'_>> = binding
        .env()
        .iter()
        .map(|m| MappingEntry {
            name: &m.name,
            reference: &m.reference,
            version: m.version.as_deref(),
            field: &m.field,
        })
        .collect();
    // The server key pinned at enrolment must have signed exactly these values for this `info`,
    // checked before any value is opened (card G1, PROTOCOL.md §11.4 check 4).
    let released = rk
        .open_release(
            &rb,
            &mapping,
            &sealed,
            server_signature.as_deref(),
            &cfg.server_key,
        )
        .map_err(release_error)?;
    drop(sealed);
    if released.len() != binding.env().len() {
        return Err(Failure::new(
            INTERNAL,
            "the release does not cover every variable",
        ));
    }

    // 13. The masker (refuses values it cannot mask).
    let masker = {
        let views: Vec<&[u8]> = released.iter().map(|(_, v)| v.expose()).collect();
        Masker::new(&views).map_err(|e| match e {
            MaskError::TooShort { .. } => Failure::new(
                UNAVAILABLE,
                "a released value is shorter than 8 bytes and cannot be masked",
            ),
            MaskError::TooLarge => {
                Failure::new(UNAVAILABLE, "the released values are too large to mask")
            }
        })?
    };

    // 14. A signal that arrived since the approval stops here, before anything starts.
    if let Some(sig) = signals.take_any() {
        return Err(interrupted(sig, "before the command started"));
    }

    // 15. The context re-check, immediately before spawning: the working directory first (the
    // child is started in the `cwd` path, pp read through `.`), then every provider.
    if !same_directory(&cwd_path, Path::new(".")) {
        return Err(Failure::new(
            CONTEXT_CHANGED,
            format!(
                "the working directory changed after approval {aref} was requested; the command was not started"
            ),
        ));
    }
    if recheck(&provider_req, &providers, cfg.budget, &collected) == Recheck::Changed {
        return Err(Failure::new(
            CONTEXT_CHANGED,
            format!(
                "the repository or the files the command names changed after approval {aref} was requested; the command was not started"
            ),
        ));
    }
    // The re-check can take up to its budget: a signal during it stops here (review C9 M1).
    // `child::run` checks once more immediately before `spawn`.
    if let Some(sig) = signals.take_any() {
        return Err(interrupted(sig, "before the command started"));
    }

    // 16. Spawn, pump, wait.
    let ended = child::run(
        &Spec {
            program: binding.program(),
            argv: binding.argv(),
            cwd: binding.cwd(),
            base_env: &base_env,
            released: &released,
        },
        &masker,
        &signals,
    )?;

    // 17. Purge: masker patterns, values, then the recipient key (all zeroize on drop).
    drop(masker);
    drop(released);
    drop(rk);
    Ok(match ended {
        Ended::Code(c) => Outcome::Exit(c),
        Ended::Signal(s) => Outcome::Signal(s),
        Ended::Interrupted(sig) => {
            return Err(interrupted(
                sig,
                "after the command exited, while its output was still open",
            ));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pp_api::fake::{ApprovalScript, FakeDeviceApi};
    use pp_api::wire::Endpoint;
    use pp_api::{ApprovalStatus, DeviceApi, EnrolOutcome, EnrolRequest, EnrolStatus, Hello};
    use pp_core::binding::{BindingInput, CoreBinding, Mapping};
    use pp_sign::KeyError;
    use pp_sign::{DeviceKey, OsRng, SoftwareKey, SystemClock};

    /// The fake's real client, with `approvals` answering only after a delay.
    struct SlowCreate(HttpDeviceApi, Duration);

    impl DeviceApi for SlowCreate {
        fn hello(&self) -> Result<Hello, ApiError> {
            self.0.hello()
        }
        fn enrol(&self, r: &EnrolRequest) -> Result<EnrolOutcome, ApiError> {
            self.0.enrol(r)
        }
        fn enrol_status(&self) -> Result<EnrolStatus, ApiError> {
            self.0.enrol_status()
        }
        fn create_approval(&self, r: &CreateApprovalRequest) -> Result<CreateOutcome, ApiError> {
            std::thread::sleep(self.1);
            self.0.create_approval(r)
        }
        fn get_approval(&self, id: &ApprovalId, ms: u32) -> Result<ApprovalStatus, ApiError> {
            self.0.get_approval(id, ms)
        }
        fn cancel_approval(&self, id: &ApprovalId) -> Result<ApprovalState, ApiError> {
            self.0.cancel_approval(id)
        }
        fn release(&self, r: &ReleaseRequest) -> Result<ReleaseOutcome, ApiError> {
            self.0.release(r)
        }
    }

    #[test]
    fn c10_3_an_interrupted_create_is_cancelled_once_its_id_arrives() {
        let fake = FakeDeviceApi::new();
        let key = Arc::new(SoftwareKey::generate(&OsRng).unwrap());
        fake.enrol_device(&key.public_key());
        fake.push_script(ApprovalScript::never());
        let rk = RecipientKey::generate().unwrap();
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
        })
        .unwrap();
        let client = fake.client(key, Arc::new(SystemClock), Arc::new(OsRng));
        let api: Api = Arc::new(SlowCreate(client, Duration::from_millis(400)));
        let signals = Signals::unregistered();
        let s2 = signals.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            s2.raise_flag(crate::signals::SIGINT);
        });
        let r = ask(&api, &CreateApprovalRequest::new(&b).unwrap(), &signals);
        assert_eq!(r.unwrap_err().code, 130);
        assert_eq!(fake.call_count(Endpoint::Approvals), 1);
        assert_eq!(fake.call_count(Endpoint::ApprovalsCancel), 1);
    }

    fn script_entry(collected: Collected) -> ProviderResult {
        ProviderResult {
            name: "script",
            collected,
        }
    }

    #[test]
    fn the_script_gate_refuses_a_missing_or_unavailable_entry_with_65() {
        let ok = script_entry(Collected::Facts {
            facts: vec![(
                "script files".to_owned(),
                "1 file, program 000000000000".to_owned(),
            )],
            digest_input: [0; 32],
        });
        assert!(script_gate(std::slice::from_ref(&ok)).is_ok());
        let missing = script_gate(&[]).unwrap_err();
        assert_eq!(missing.code, 65);
        assert!(
            missing.reason.contains("no script provider"),
            "{}",
            missing.reason
        );
        let other = ProviderResult {
            name: "git",
            collected: ok.collected.clone(),
        };
        assert_eq!(script_gate(&[other]).unwrap_err().code, 65);
        let unavailable = script_gate(&[script_entry(Collected::Unavailable {
            reason: pp_context::Reason::ProgramUnreadable,
        })])
        .unwrap_err();
        assert_eq!(unavailable.code, 65);
        assert_eq!(
            unavailable.reason,
            "the files the command names could not be bound (program cannot be read); nothing was requested"
        );
    }

    /// A pp-agent that holds `key` (or none) and records its calls.
    struct OneKeyAgent(
        Option<Arc<SoftwareKey>>,
        Arc<std::sync::Mutex<Vec<&'static str>>>,
    );

    impl AgentTransport for OneKeyAgent {
        fn public_key(&self) -> Result<Vec<u8>, KeyError> {
            self.1.lock().expect("calls").push("public_key");
            self.0
                .as_ref()
                .map(|k| k.public_key().to_vec())
                .ok_or(KeyError::AgentNoKey)
        }
        fn create_key(&self) -> Result<Vec<u8>, KeyError> {
            self.1.lock().expect("calls").push("create_key");
            Err(KeyError::AgentKeyExists)
        }
        fn sign(&self, base: &[u8]) -> Result<Vec<u8>, KeyError> {
            self.1.lock().expect("calls").push("sign");
            let k = self.0.as_ref().ok_or(KeyError::AgentNoKey)?;
            k.sign(base).map(|s| s.to_vec())
        }
    }

    #[test]
    fn load_key_for_key_enclave_opens_the_agent_key_and_agent_no_key_is_66_with_run_pp_enrol() {
        let dir = tempfile::tempdir().unwrap();
        let key = Arc::new(SoftwareKey::generate(&OsRng).unwrap());
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (k2, c2) = (key.clone(), calls.clone());
        let loaded = load_key_with(KeyKind::Enclave, dir.path(), 0, move || {
            Box::new(OneKeyAgent(Some(k2), c2))
        })
        .unwrap();
        assert_eq!(loaded.device_id(), key.device_id());
        assert_eq!(loaded.public_key(), key.public_key());
        assert_eq!(loaded.assurance(), pp_sign::Assurance::EnclaveAppBound);
        // Opened, never created.
        assert_eq!(*calls.lock().unwrap(), ["public_key"]);

        let c3 = calls.clone();
        let none = load_key_with(KeyKind::Enclave, dir.path(), 0, move || {
            Box::new(OneKeyAgent(None, c3))
        })
        .err()
        .unwrap();
        assert_eq!(none.code, 66);
        assert_eq!(none.reason, "pp-agent holds no device key; run pp enrol");
        assert!(!calls.lock().unwrap().contains(&"create_key"));
    }

    #[test]
    fn load_key_for_key_software_never_asks_the_agent() {
        let dir = tempfile::tempdir().unwrap();
        let f = load_key_with(KeyKind::Software, dir.path(), 0, || {
            panic!("the agent was asked for a software key")
        })
        .err()
        .unwrap();
        assert_eq!(f.code, 66);
    }

    #[test]
    fn same_directory_compares_device_and_inode_not_the_path() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        let b = t.path().join("b");
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        std::os::unix::fs::symlink(&a, t.path().join("link")).unwrap();
        assert!(same_directory(&a, &a));
        assert!(same_directory(&a, &t.path().join("link")));
        assert!(same_directory(&a, &a.join("..").join("a")));
        assert!(!same_directory(&a, &b));
        assert!(!same_directory(&a, &t.path().join("missing")));
        // The swap the check exists for: the directory renamed away, another put at its path.
        std::fs::rename(&a, t.path().join("a.old")).unwrap();
        std::fs::create_dir(&a).unwrap();
        assert!(!same_directory(&a, &t.path().join("a.old")));
    }
}

// SPDX-License-Identifier: BUSL-1.1
//! `pp run` (design §5.13 steps 1–5; plan Q15 as amended; PROTOCOL.md §14.1).
//!
//! parse `.pp.env` → `--pass-env` verdicts → resolve the program → the child's base environment
//! → config (0700 directory) → device key → providers (the script provider is version 2, one
//! instance) → the review material for the bound `script` entry → recipient key → binding with
//! the intent, and Display → (`--dry-run` stops here) → `hello`, contract ≥ 3 → `approvals` with
//! the `review` member → waiting line with the local action → wait → `release` → `open_release` →
//! masker (none with `--no-masking`) → provider re-check (version 2 again) → spawn → exit as the
//! child did.
//!
//! `--intent` (plan card R3): parsed and checked by the local subset in [`crate::args`]; bound
//! with [`CoreBinding::with_intent`] on the one binding built here, which is never rebuilt (R1
//! MINOR-2). No failure quotes the intent, a path or file content.
//!
//! Every failure before the child starts returns a [`Failure`]; whatever secret already exists
//! (released values, the recipient key) is dropped, and so zeroized, on the way out.

use std::ffi::OsString;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use pp_api::wire::{
    FileBound, INTENT_CONTRACT, RemoteKind as WireRemoteKind, ReviewKind, ReviewRole,
    UnresolvedWhy, WireRemote, WireReview, WireReviewFile, WireUnresolved,
};
use pp_api::{
    ApiError, ApprovalId, ApprovalState, CreateApprovalRequest, CreateOutcome, HttpDeviceApi,
    ReleaseOutcome, ReleaseRefusal, ReleaseRequest,
};
use pp_context::imports::Why;
use pp_context::remote::RemoteKind;
use pp_context::script::{
    Binding as FileBinding, Kind, ReviewMaterial, Role, ScriptProviderV2, V2Error,
};
use pp_context::{
    Collected, ContextProvider, ProviderResult, Reason, Recheck, Request, recheck, run_providers,
};
use pp_core::binding::{BindingInput, ContextEntry, ContextOutcome, CoreBinding, Mapping, utf8};
use pp_core::childenv::{OsFamily, PassEnvVerdict, child_env_base, pass_env_verdict};
use pp_core::display::{build_display, display_digest_hex};
use pp_core::envfile::{self, MAX_FILE_BYTES};
use pp_core::program;
use pp_core::quote::q;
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

/// A create refusal's wait as people read it: seconds up to a minute, then whole minutes rounded
/// up, so retrying when it says still lands after the window frees (#56).
fn wait_text(seconds: u64) -> String {
    if seconds <= 60 {
        format!("{seconds} s")
    } else {
        format!("{} min", seconds.div_ceil(60))
    }
}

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

/// What pp says when the server is older than revision 3 (plan SR-D4).
const NO_INTENT_SERVER: &str =
    "the approval server does not support --intent; deploy the approvals Worker first";

/// `hello` first, for every run (plan SR-D4; it replaces the `--no-masking`-only gate, whose
/// contract 2 is implied): the server must speak contract 3 or later, so an intent and a
/// `review` member never reach a server that would drop or refuse them. A failed `hello` is its
/// own failure (71 for a range or feature mismatch); a server below 3 is 69 and `approvals` is
/// never called.
fn intent_gate(api: &Api, signals: &Signals) -> Result<(), Failure> {
    let hello = {
        let api = Arc::clone(api);
        interruptible(signals, move || api.hello())
            .map_err(|s| call_failed(s, "while asking for approval"))?
            .map_err(|e| api_failure(&e))?
    };
    if hello.contract < INTENT_CONTRACT {
        return Err(Failure::new(UNAVAILABLE, NO_INTENT_SERVER));
    }
    Ok(())
}

/// The context providers of `config.json`, with the script provider as version 2: `v2` itself,
/// the one instance used for collection, for the re-check and for [`review_member`] (R2a).
fn providers_for(
    specs: &[config::ProviderSpec],
    v2: &Arc<ScriptProviderV2>,
) -> Vec<Arc<dyn ContextProvider>> {
    specs
        .iter()
        .map(|spec| match spec {
            config::ProviderSpec::Script => Arc::clone(v2) as Arc<dyn ContextProvider>,
            other => other.build(),
        })
        .collect()
}

/// The script gate for `--intent` (plan R2a-D1): a version 2 set over a review list cap, or one
/// the server would refuse, makes the provider unavailable (`provider failed`), and `--intent`
/// cannot be used with that command. The fixed text of the version 2 refusal is learned by
/// collecting once more, only on that path; anything else is [`script_gate`]'s refusal.
fn script_gate_v2(
    collected: &[ProviderResult],
    v2: &ScriptProviderV2,
    req: &Request,
    budget: Duration,
) -> Result<(), Failure> {
    let failed = collected.iter().any(|r| {
        r.name == pp_context::script::NAME
            && matches!(
                r.collected,
                Collected::Unavailable {
                    reason: Reason::ProviderFailed
                }
            )
    });
    if failed {
        let (v2, req) = (v2.clone(), req.clone());
        if let Some(e) = v2_refusal(budget + RECOLLECT_GRACE, move || {
            v2.snapshot(&req, budget).map(|_| ())
        }) {
            return Err(refused(format!(
                "--intent cannot be used with this command: {e}; nothing was requested"
            )));
        }
    }
    script_gate(collected)
}

/// How long past its budget the second collection is waited for (as `run_providers` waits).
const RECOLLECT_GRACE: Duration = Duration::from_millis(200);

/// Runs `collect` on its own thread and waits at most `wait` (sec-R3 MINOR-2: contained like
/// `run_providers`). Only `TooMany` and `Invalid` come back; a panic, an overrun, success or any
/// other reason is `None`, and the caller falls back to [`script_gate`]. Its result is never
/// bound or sent.
fn v2_refusal(
    wait: Duration,
    collect: impl FnOnce() -> Result<(), V2Error> + Send + 'static,
) -> Option<V2Error> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("pp-recollect".to_owned())
        .spawn(move || {
            let _ = tx.send(collect());
        })
        .ok()?;
    match rx.recv_timeout(wait) {
        Ok(Err(e @ (V2Error::TooMany(_) | V2Error::Invalid(_)))) => Some(e),
        _ => None,
    }
}

/// The `approvals` body must fit its cap (sec-R3 MINOR-3): checked before the dry-run branch,
/// so a dry run refuses what the real run would, with the serialisation the client sends.
fn body_fits(request: &CreateApprovalRequest) -> Result<(), Failure> {
    let len = serde_json::to_vec(request)
        .map_err(|_| Failure::new(INTERNAL, "the request cannot be encoded"))?
        .len();
    if len > pp_api::wire::APPROVALS_REQUEST_MAX {
        return Err(refused(
            "--intent cannot be used with this command: the review is too large; nothing was requested",
        ));
    }
    Ok(())
}

/// The material could not be matched to the bound `script` entry (plan card R3: refuse).
const REVIEW_UNAVAILABLE: &str =
    "the files the command names could not be prepared for review; nothing was requested";

/// The `review` member for the bound `script` entry: the material of exactly the collection
/// whose `digestInput` the binding carries ([`ScriptProviderV2::material`]), checked once more
/// against that digest, as the wire member. Anything else refuses (65) with fixed text.
fn review_member(
    v2: &ScriptProviderV2,
    collected: &[ProviderResult],
) -> Result<WireReview, Failure> {
    let unavailable = || refused(REVIEW_UNAVAILABLE);
    let digest = collected
        .iter()
        .find_map(|r| match &r.collected {
            Collected::Facts { digest_input, .. } if r.name == pp_context::script::NAME => {
                Some(*digest_input)
            }
            _ => None,
        })
        .ok_or_else(unavailable)?;
    let material = v2.material(&digest).ok_or_else(unavailable)?;
    if material.script().digest_input().ok() != Some(digest) {
        return Err(unavailable());
    }
    Ok(wire_review(&material))
}

/// [`ReviewMaterial`] (raw bytes) as pp-api's wire member (plan SR-D7), record for record and in
/// the same order.
fn wire_review(m: &ReviewMaterial) -> WireReview {
    WireReview {
        files: m
            .files
            .iter()
            .map(|r| {
                let f = &r.file;
                let role = match f.role {
                    Role::Program => ReviewRole::Program,
                    Role::Argument => ReviewRole::Argument,
                    Role::Import => ReviewRole::Import,
                };
                let kind = match f.kind {
                    Kind::Binary => ReviewKind::Binary,
                    Kind::Text => ReviewKind::Text,
                };
                let bound = match f.binding {
                    FileBinding::Content(sha256) => FileBound::Content {
                        sha256,
                        content: r.content.clone(),
                    },
                    FileBinding::OverLimit => FileBound::Over,
                    FileBinding::Unreadable => FileBound::Unreadable,
                };
                WireReviewFile::new(&f.path, &f.real, role, f.size, f.executable, kind, bound)
            })
            .collect(),
        inline: m.inline.clone(),
        unresolved: m
            .unresolved
            .iter()
            .map(|u| {
                let why = match u.why {
                    Why::Dynamic => UnresolvedWhy::Dynamic,
                    Why::Outside => UnresolvedWhy::Outside,
                    Why::Depth => UnresolvedWhy::Depth,
                    Why::Count => UnresolvedWhy::Count,
                    Why::Size => UnresolvedWhy::Size,
                    Why::Unreadable => UnresolvedWhy::Unreadable,
                };
                WireUnresolved::new(&u.path, why)
            })
            .collect(),
        remote: m
            .remote
            .iter()
            .map(|e| {
                let kind = match e.kind {
                    RemoteKind::PipeShell => WireRemoteKind::PipeShell,
                    RemoteKind::DownloadExec => WireRemoteKind::DownloadExec,
                    RemoteKind::Pip => WireRemoteKind::Pip,
                    RemoteKind::Npm => WireRemoteKind::Npm,
                    RemoteKind::GitClone => WireRemoteKind::GitClone,
                    RemoteKind::Docker => WireRemoteKind::Docker,
                    RemoteKind::GoRun => WireRemoteKind::GoRun,
                    RemoteKind::EvalSubst => WireRemoteKind::EvalSubst,
                    RemoteKind::Base64Shell => WireRemoteKind::Base64Shell,
                };
                WireRemote::new(&e.file, e.line, kind, &e.target)
            })
            .collect(),
    }
}

/// The dry-run `masking:` word, from what was bound and digested (review N1).
fn masking_word(binding: &CoreBinding) -> &'static str {
    if binding.no_masking() { "off" } else { "on" }
}

/// The masker over the released values (refusing values it cannot mask), or none when the
/// binding is unmasked. Decided by the bound binding, never the CLI flag (review N1).
fn masker_for(binding: &CoreBinding, values: &[&[u8]]) -> Result<Option<Masker>, Failure> {
    if binding.no_masking() {
        return Ok(None);
    }
    let masker = Masker::new(values).map_err(|e| match e {
        MaskError::TooShort { .. } => Failure::new(
            UNAVAILABLE,
            "a released value is shorter than 8 bytes and cannot be masked",
        ),
        MaskError::TooLarge => {
            Failure::new(UNAVAILABLE, "the released values are too large to mask")
        }
    })?;
    Ok(Some(masker))
}

/// The child's output: pumped through the masker, or inherited when there is none.
fn output_mode(masker: Option<&Masker>) -> child::Output<'_> {
    match masker {
        Some(m) => child::Output::Masked(m),
        None => child::Output::Inherit,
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

    // 7. Context providers (never fail; at most budget + grace). The script provider is
    // version 2, one instance for collection, the review material and the re-check.
    let script_v2 = Arc::new(ScriptProviderV2::new());
    let providers = providers_for(&cfg.providers, &script_v2);
    let env_names = a.pass_env.iter().cloned().chain(env.iter().map(|m| m.name.clone()));
    let provider_req = Request::new(cwd_path.clone(), program_path.clone(), a.command.clone())
        .with_env_names(env_names.collect());
    let collected = run_providers(&provider_req, &providers, cfg.budget);
    if !same_directory(&cwd_path, Path::new(".")) {
        return Err(refused(
            "the working directory changed while pp was starting; nothing was requested",
        ));
    }
    script_gate_v2(&collected, &script_v2, &provider_req, cfg.budget)?;
    let review = review_member(&script_v2, &collected)?;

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
        no_masking: a.no_masking,
    })
    .and_then(|b| b.with_intent(a.intent.clone()))
    .map_err(|e| refused(e.to_string()))?;
    let (display, action) = build_display(&binding, &cfg.label).map_err(display_failure)?;
    let display_digest = display_digest_hex(&display, &action).map_err(display_failure)?;
    let request =
        CreateApprovalRequest::with_review(&binding, review).map_err(|e| api_failure(&e))?;
    body_fits(&request)?;

    if a.dry_run {
        let json = serde_json::to_string_pretty(&display)
            .map_err(|_| Failure::new(INTERNAL, "the Display cannot be encoded"))?;
        let masking = masking_word(&binding);
        let intent = q(binding.intent().unwrap_or_default());
        out::stdout_text(&format!(
            "action: {action}\nmasking: {masking}\nintent: {intent}\ndisplay: {json}\nrequestDigest: {}\ndisplayDigest: {display_digest}\n",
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
    intent_gate(&api, &signals)?;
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
                format!(
                    "the approval server is cooling down; try again in {}",
                    wait_text(retry_after)
                ),
            ));
        }
        CreateOutcome::RateLimited { retry_after } => {
            return Err(Failure::new(
                UNAVAILABLE,
                format!(
                    "the approval server is rate limiting; try again in {}",
                    wait_text(retry_after)
                ),
            ));
        }
        CreateOutcome::SessionLocked { retry_after } => {
            return Err(Failure::new(
                UNAVAILABLE,
                format!(
                    "the approval session is locked; try again in {}",
                    wait_text(retry_after)
                ),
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

    // 13. The masker (refuses values it cannot mask); none with `--no-masking`.
    let views: Vec<&[u8]> = released.iter().map(|(_, v)| v.expose()).collect();
    let masker = masker_for(&binding, &views)?;
    drop(views);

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

    // 16. Spawn, pump (or leave the output to the child), wait.
    let output = output_mode(masker.as_ref());
    let ended = child::run(
        &Spec {
            program: binding.program(),
            argv: binding.argv(),
            cwd: binding.cwd(),
            base_env: &base_env,
            released: &released,
        },
        output,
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

    #[test]
    fn a_wait_over_a_minute_is_whole_minutes_rounded_up() {
        assert_eq!(wait_text(1), "1 s");
        assert_eq!(wait_text(60), "60 s");
        assert_eq!(wait_text(61), "2 min");
        assert_eq!(wait_text(155), "3 min");
        assert_eq!(wait_text(600), "10 min");
        assert_eq!(wait_text(86_400), "1440 min");
    }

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
            no_masking: false,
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

    fn binding_with(no_masking: bool) -> CoreBinding {
        CoreBinding::new(BindingInput {
            device_id: SoftwareKey::generate(&OsRng).unwrap().device_id(),
            recipient_key: RecipientKey::generate().unwrap().public_key().to_vec(),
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
            no_masking,
        })
        .unwrap()
    }

    /// Review N1: the masker, the output mode and the dry-run line follow the bound (and digested)
    /// binding, never the CLI flag.
    #[test]
    fn n1_the_masker_is_absent_and_the_output_inherited_exactly_when_the_binding_is_unmasked() {
        let value: &[u8] = b"a-secret-value";
        for no_masking in [false, true] {
            let b = binding_with(no_masking);
            assert_eq!(b.no_masking(), no_masking);
            let masker = masker_for(&b, &[value]).unwrap();
            assert_eq!(masker.is_none(), no_masking);
            let inherited = matches!(output_mode(masker.as_ref()), child::Output::Inherit);
            assert_eq!(inherited, no_masking);
            assert_eq!(masking_word(&b), if no_masking { "off" } else { "on" });
        }
        // Masked, a value the masker cannot hold still refuses (unchanged behaviour); unmasked,
        // no masker is built at all.
        let short: &[u8] = b"short";
        let e = masker_for(&binding_with(false), &[short]).unwrap_err();
        assert_eq!(e.code, UNAVAILABLE);
        assert!(masker_for(&binding_with(true), &[short]).unwrap().is_none());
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

    // --- `--intent` (plan card R3) ---

    fn sh_request(dir: &Path) -> Request {
        std::fs::write(dir.join("job.sh"), ". ./lib.sh\necho job\n").unwrap();
        std::fs::write(dir.join("lib.sh"), "echo lib\n").unwrap();
        Request::new(
            dir.to_path_buf(),
            "/bin/sh",
            vec![OsString::from("sh"), OsString::from("job.sh")],
        )
    }

    #[test]
    fn the_review_member_is_the_material_of_the_bound_collection_or_pp_refuses_with_65() {
        let t = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(t.path()).unwrap();
        let req = sh_request(&dir);
        let v2 = Arc::new(ScriptProviderV2::new());

        // Nothing collected yet: no material for any digest.
        let facts = |d: [u8; 32]| {
            script_entry(Collected::Facts {
                facts: vec![],
                digest_input: d,
            })
        };
        let e = review_member(&v2, &[facts([7; 32])]).unwrap_err();
        assert_eq!((e.code, e.reason.as_str()), (65, REVIEW_UNAVAILABLE));

        // Collected through the provider list, as `run` does.
        let providers = providers_for(&[config::ProviderSpec::Script], &v2);
        assert_eq!(providers.len(), 1);
        let collected = run_providers(&req, &providers, Duration::from_secs(5));
        let ok = review_member(&v2, &collected).unwrap();
        let roles: Vec<ReviewRole> = ok.files.iter().map(|f| f.role).collect();
        assert_eq!(
            roles,
            [
                ReviewRole::Program,
                ReviewRole::Argument,
                ReviewRole::Import
            ]
        );
        let digest = match &collected[0].collected {
            Collected::Facts { digest_input, .. } => *digest_input,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            Some(ok),
            v2.material(&digest).map(|m| wire_review(&m)),
            "the member is exactly the bound collection's material"
        );

        // Another digest, a missing entry, an unavailable entry: refused.
        for c in [
            vec![facts([9; 32])],
            vec![],
            vec![script_entry(Collected::Unavailable {
                reason: Reason::ProviderFailed,
            })],
        ] {
            let e = review_member(&v2, &c).unwrap_err();
            assert_eq!((e.code, e.reason.as_str()), (65, REVIEW_UNAVAILABLE));
        }
    }

    #[test]
    fn the_providers_use_the_one_version_2_script_provider() {
        let v2 = Arc::new(ScriptProviderV2::new());
        let p = providers_for(
            &[
                config::ProviderSpec::Git { path: None },
                config::ProviderSpec::Script,
            ],
            &v2,
        );
        let names: Vec<&str> = p.iter().map(|p| p.name()).collect();
        assert_eq!(names, ["git", "script"]);
        // The very instance: its collection is what `review_member` reads.
        let t = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(t.path()).unwrap();
        let req = sh_request(&dir);
        let digest = match p[1].collect(&req, Duration::from_secs(5)) {
            Collected::Facts { digest_input, .. } => digest_input,
            other => panic!("{other:?}"),
        };
        assert!(v2.material(&digest).is_some());
    }

    #[test]
    fn a_set_over_a_review_list_cap_names_the_cap_and_never_a_path() {
        let t = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(t.path()).unwrap();
        let job: String = (0..65)
            .map(|i| format!(". \"$GHP_SECRET{i}/x\"\n"))
            .collect();
        std::fs::write(dir.join("job.sh"), job).unwrap();
        let req = Request::new(
            dir.clone(),
            "/bin/sh",
            vec![OsString::from("sh"), OsString::from("job.sh")],
        );
        let v2 = Arc::new(ScriptProviderV2::new());
        let collected = run_providers(
            &req,
            &providers_for(&[config::ProviderSpec::Script], &v2),
            Duration::from_secs(5),
        );
        let e = script_gate_v2(&collected, &v2, &req, Duration::from_secs(5)).unwrap_err();
        assert_eq!(e.code, 65);
        assert_eq!(
            e.reason,
            "--intent cannot be used with this command: more than 64 unresolved imports; nothing was requested"
        );
        // Any other unavailable reason keeps the script gate's text.
        let other = [script_entry(Collected::Unavailable {
            reason: Reason::ProgramUnreadable,
        })];
        let e = script_gate_v2(&other, &v2, &req, Duration::from_secs(5)).unwrap_err();
        assert_eq!(
            e.reason,
            "the files the command names could not be bound (program cannot be read); nothing was requested"
        );
        // A collected entry passes.
        let ok = sh_request(&dir);
        let collected = run_providers(
            &ok,
            &providers_for(&[config::ProviderSpec::Script], &v2),
            Duration::from_secs(5),
        );
        assert!(script_gate_v2(&collected, &v2, &ok, Duration::from_secs(5)).is_ok());
    }

    #[test]
    fn wire_review_maps_every_role_kind_binding_reason_and_remote_kind() {
        use pp_context::imports::Unresolved;
        use pp_context::script::{RemoteEntry, ReviewFile, ScriptFileV2};
        let file = |path: &[u8], role, kind, binding, content: Option<&[u8]>| ReviewFile {
            file: ScriptFileV2 {
                path: path.to_vec(),
                real: [b"/real".as_slice(), path].concat(),
                role,
                size: 5,
                executable: role == Role::Program,
                kind,
                binding,
            },
            content: content.map(<[u8]>::to_vec),
        };
        let m = ReviewMaterial {
            files: vec![
                file(
                    b"/p",
                    Role::Program,
                    Kind::Binary,
                    FileBinding::Content([1; 32]),
                    None,
                ),
                file(
                    b"/a",
                    Role::Argument,
                    Kind::Text,
                    FileBinding::Content([2; 32]),
                    Some(b"echo\n"),
                ),
                file(
                    b"/b",
                    Role::Argument,
                    Kind::Binary,
                    FileBinding::OverLimit,
                    None,
                ),
                file(
                    b"/c",
                    Role::Import,
                    Kind::Binary,
                    FileBinding::Unreadable,
                    None,
                ),
                file(
                    b"/d",
                    Role::Import,
                    Kind::Text,
                    FileBinding::Content([3; 32]),
                    None,
                ),
            ],
            inline: vec![2, 5],
            unresolved: [
                Why::Dynamic,
                Why::Outside,
                Why::Depth,
                Why::Count,
                Why::Size,
                Why::Unreadable,
            ]
            .into_iter()
            .map(|why| Unresolved {
                path: b"u\xff".to_vec(),
                why,
            })
            .collect(),
            remote: [
                RemoteKind::PipeShell,
                RemoteKind::DownloadExec,
                RemoteKind::Pip,
                RemoteKind::Npm,
                RemoteKind::GitClone,
                RemoteKind::Docker,
                RemoteKind::GoRun,
                RemoteKind::EvalSubst,
                RemoteKind::Base64Shell,
            ]
            .into_iter()
            .enumerate()
            .map(|(i, kind)| RemoteEntry {
                file: b"/a".to_vec(),
                line: u32::try_from(i).unwrap() + 1,
                kind,
                target: "https://example.invalid/x".to_owned(),
            })
            .collect(),
        };
        let w = wire_review(&m);
        let rec = |path: &[u8], role, kind, x, bound| {
            WireReviewFile::new(
                path,
                &[b"/real".as_slice(), path].concat(),
                role,
                5,
                x,
                kind,
                bound,
            )
        };
        assert_eq!(
            w.files,
            [
                rec(
                    b"/p",
                    ReviewRole::Program,
                    ReviewKind::Binary,
                    true,
                    FileBound::Content {
                        sha256: [1; 32],
                        content: None
                    }
                ),
                rec(
                    b"/a",
                    ReviewRole::Argument,
                    ReviewKind::Text,
                    false,
                    FileBound::Content {
                        sha256: [2; 32],
                        content: Some(b"echo\n".to_vec())
                    }
                ),
                rec(
                    b"/b",
                    ReviewRole::Argument,
                    ReviewKind::Binary,
                    false,
                    FileBound::Over
                ),
                rec(
                    b"/c",
                    ReviewRole::Import,
                    ReviewKind::Binary,
                    false,
                    FileBound::Unreadable
                ),
                rec(
                    b"/d",
                    ReviewRole::Import,
                    ReviewKind::Text,
                    false,
                    FileBound::Content {
                        sha256: [3; 32],
                        content: None
                    }
                ),
            ]
        );
        assert_eq!(w.inline, [2, 5]);
        let whys: Vec<&str> = w.unresolved.iter().map(|u| u.why.as_str()).collect();
        let want: Vec<&str> = m.unresolved.iter().map(|u| u.why.as_str()).collect();
        assert_eq!(whys, want);
        assert!(
            w.unresolved
                .iter()
                .all(|u| *u == WireUnresolved::new(b"u\xff", u.why))
        );
        let kinds: Vec<&str> = w.remote.iter().map(|r| r.kind.as_str()).collect();
        let want: Vec<&str> = m.remote.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(kinds, want);
        assert_eq!(
            w.remote[3],
            WireRemote::new(b"/a", 4, WireRemoteKind::Npm, "https://example.invalid/x")
        );
        assert!(w.within_caps() && w.content_ok());
    }

    #[test]
    fn the_binding_carries_the_intent_and_the_request_is_revision_3() {
        let b = binding_with(false)
            .with_intent("Run the test".to_owned())
            .unwrap();
        assert_eq!(b.intent(), Some("Run the test"));
        // A binding with an intent is never sent as revision 1/2.
        assert!(CreateApprovalRequest::new(&b).is_err());
    }

    /// sec-R3 MINOR-2: the second collection on the cap path is contained: a panic or an
    /// overrun gives no refusal text (the caller falls back to the script gate), only `TooMany`
    /// and `Invalid` give one.
    #[test]
    fn the_cap_recollection_is_contained_and_only_names_caps_and_invalid_sets() {
        use pp_context::script::V2List;
        let wait = Duration::from_millis(300);
        assert_eq!(
            v2_refusal(wait, || Err(V2Error::TooMany(V2List::Remote))),
            Some(V2Error::TooMany(V2List::Remote))
        );
        assert_eq!(
            v2_refusal(wait, || Err(V2Error::Invalid("remote line 0"))),
            Some(V2Error::Invalid("remote line 0"))
        );
        assert_eq!(
            v2_refusal(wait, || Err(V2Error::Reason(Reason::ProviderFailed))),
            None
        );
        assert_eq!(v2_refusal(wait, || panic!("provider bug")), None);
        let started = Instant::now();
        assert_eq!(
            v2_refusal(wait, || {
                std::thread::sleep(Duration::from_secs(3));
                Err(V2Error::TooMany(V2List::Remote))
            }),
            None
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// sec-R3 MINOR-3: an `approvals` body over its cap is refused (65) before the dry-run
    /// branch, so a dry run refuses what the real run would.
    #[test]
    fn an_approvals_body_over_its_cap_is_refused_with_65() {
        let b = binding_with(false)
            .with_intent("Run the test".to_owned())
            .unwrap();
        let file = |i: usize| {
            let path = format!("/{i:04}{}", "p".repeat(4000)).into_bytes();
            WireReviewFile::new(
                &path,
                &path,
                if i == 0 {
                    ReviewRole::Program
                } else {
                    ReviewRole::Import
                },
                1,
                false,
                ReviewKind::Binary,
                FileBound::Unreadable,
            )
        };
        let review = |n: usize| WireReview {
            files: (0..n).map(file).collect(),
            inline: vec![],
            unresolved: vec![],
            remote: vec![],
        };
        let small = CreateApprovalRequest::with_review(&b, review(2)).unwrap();
        assert!(body_fits(&small).is_ok());
        let big = CreateApprovalRequest::with_review(&b, review(288)).unwrap();
        assert!(serde_json::to_vec(&big).unwrap().len() > pp_api::wire::APPROVALS_REQUEST_MAX);
        let e = body_fits(&big).unwrap_err();
        assert_eq!(e.code, 65);
        assert_eq!(
            e.reason,
            "--intent cannot be used with this command: the review is too large; nothing was requested"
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

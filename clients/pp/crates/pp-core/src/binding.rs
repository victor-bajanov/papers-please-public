// SPDX-License-Identifier: BUSL-1.1
//! The core binding (PROTOCOL.md §6.1, plan Q6 as amended by §13): what the owner approves and
//! what `requestDigest` covers.
//!
//! A [`CoreBinding`] exists only once every §6.1 rule holds, so the digest, the Display and the
//! wire form never see a refused binding. Refusals are [`BindingError`]s whose text names the
//! part and the rule, never a value. The checks run in the order of the reference generator
//! (`testdata/gen/lib/pp.mjs`, `checkBinding`), so a binding with one fault gives the vector's
//! `reasonForHumans`.

use crate::childenv::is_reserved_pass_env_name;
use crate::device::is_device_id;
use crate::envfile::{MAX_VARIABLES, is_decoded_field, is_name, is_ref, is_reserved_mapping_name};
use crate::point::is_valid_p256_point;
use std::ffi::OsStr;
use std::fmt;

/// Most names in `passEnv` (PROTOCOL.md §3).
pub const MAX_PASS_ENV: usize = 16;
/// Provider names that could imitate a core fact label (PROTOCOL.md §10.1).
pub const RESERVED_PROVIDER_NAMES: [&str; 5] =
    ["directory", "program", "device", "passed", "context"];
/// Longest provider fact label (the contract's `factLabel`).
pub const MAX_FACT_LABEL: usize = 40;
/// Longest fact value (the contract's `factValue`).
pub const MAX_FACT_VALUE: usize = 200;
/// Longest unavailable reason: `unavailable: <reason>` fits a fact value.
pub const MAX_REASON: usize = MAX_FACT_VALUE - "unavailable: ".len();

/// One variable: `NAME ← vault://<ref>/<field>`, plus the `version` slot reserved for 4b.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub name: String,
    /// The vault entry reference (`ref` on the wire).
    pub reference: String,
    /// The decoded field.
    pub field: String,
    /// Always `None` in phase 4a.
    pub version: Option<String>,
}

/// One context provider's entry, as `pp-context` hands it over (PROTOCOL.md §10.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextEntry {
    pub name: String,
    pub outcome: ContextOutcome,
}

/// Collected facts and digest, or the reason the provider was unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextOutcome {
    Collected {
        /// Exactly 32 bytes once in a [`CoreBinding`].
        digest_input: Vec<u8>,
        facts: Vec<(String, String)>,
    },
    Unavailable {
        reason: String,
    },
}

/// The parts of a binding before validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingInput {
    pub device_id: String,
    /// The 65-byte SEC1 point of this run's HPKE recipient key.
    pub recipient_key: Vec<u8>,
    /// Physical absolute path (`getcwd`).
    pub cwd: String,
    /// Absolute path that will be exec'd (PROTOCOL.md §6.3).
    pub program: String,
    /// Exactly as given; `argv[0]` unresolved.
    pub argv: Vec<String>,
    /// In file order; the digest and the Display sort by name.
    pub env: Vec<Mapping>,
    /// Sorted by byte order, unique.
    pub pass_env: Vec<String>,
    /// Providers whose `detect()` was true, in configured order.
    pub context: Vec<ContextEntry>,
    /// `pp run --no-masking`: the child's output is not masked (PROTOCOL.md §6.1, revision 2).
    /// On the wire, `"masking": "off"` when true; absent when false.
    pub no_masking: bool,
}

/// A validated binding (PROTOCOL.md §6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreBinding {
    device_id: String,
    recipient_key: [u8; 65],
    cwd: String,
    program: String,
    argv: Vec<String>,
    env: Vec<Mapping>,
    pass_env: Vec<String>,
    context: Vec<ContextEntry>,
    /// Revision 3: the stated intent, checked by [`crate::intent::intent_problem`]. Set with
    /// [`CoreBinding::with_intent`]; `None` for a revision 1/2 binding.
    intent: Option<String>,
    no_masking: bool,
}

/// Why a binding was refused: the part (`argv[1]`, `env`, …) and the rule. Never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingError {
    part: String,
    problem: &'static str,
}

impl BindingError {
    pub(crate) fn new(part: impl Into<String>, problem: &'static str) -> Self {
        Self {
            part: part.into(),
            problem,
        }
    }

    /// The refused part: `deviceId`, `recipientKey`, `cwd`, `program`, `argv`, `argv[<i>]`,
    /// `env`, `passEnv`, `context` or `intent`.
    pub fn part(&self) -> &str {
        &self.part
    }

    /// The rule it broke, as fixed text.
    pub fn problem(&self) -> &'static str {
        self.problem
    }
}

impl fmt::Display for BindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.part, self.problem)
    }
}

impl std::error::Error for BindingError {}

/// Converts an OS string (argv, cwd, program) to UTF-8, refusing anything else (exit 65).
pub fn utf8(s: &OsStr, part: &str) -> Result<String, BindingError> {
    s.to_str()
        .map(str::to_owned)
        .ok_or_else(|| BindingError::new(part, "not valid UTF-8"))
}

fn text(s: &str, part: impl Fn() -> String) -> Result<(), BindingError> {
    if s.contains('\0') {
        return Err(BindingError::new(part(), "contains NUL"));
    }
    Ok(())
}

/// Provider names: `^[a-z][a-z0-9-]{0,31}$` (also pp-context's §10.1 gate, `valid_provider_name`).
pub fn is_provider_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// "Clean ASCII" of PROTOCOL.md §10.1: `^[\x21-\x7e]+( [\x21-\x7e]+)*$`.
pub fn is_clean_ascii(s: &str) -> bool {
    !s.is_empty()
        && s.split(' ')
            .all(|w| !w.is_empty() && w.bytes().all(|c| (0x21..=0x7e).contains(&c)))
}

/// `^[A-Za-z0-9._-]{1,64}$`.
pub fn is_version(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn check_context(context: &[ContextEntry]) -> Result<(), BindingError> {
    let bad = |problem| Err(BindingError::new("context", problem));
    let mut names: Vec<&str> = Vec::new();
    for c in context {
        if !is_provider_name(&c.name) {
            return bad("bad provider name");
        }
        if RESERVED_PROVIDER_NAMES.contains(&c.name.as_str()) {
            return bad("reserved provider name");
        }
        if names.contains(&c.name.as_str()) {
            return bad("duplicate provider");
        }
        names.push(&c.name);
        match &c.outcome {
            ContextOutcome::Collected {
                digest_input,
                facts,
            } => {
                if digest_input.len() != 32 {
                    return bad("digestInput is not 32 bytes");
                }
                let prefix = format!("{} ", c.name);
                let mut labels: Vec<&str> = Vec::new();
                for (label, value) in facts {
                    if !is_clean_ascii(label)
                        || !label.starts_with(&prefix)
                        || label.len() > MAX_FACT_LABEL
                    {
                        return bad("bad fact label");
                    }
                    if labels.contains(&label.as_str()) {
                        return bad("duplicate fact label");
                    }
                    labels.push(label);
                    if !is_clean_ascii(value) || value.len() > MAX_FACT_VALUE {
                        return bad("bad fact value");
                    }
                }
            }
            ContextOutcome::Unavailable { reason } => {
                if !is_clean_ascii(reason) || reason.len() > MAX_REASON {
                    return bad("bad reason");
                }
            }
        }
    }
    Ok(())
}

impl CoreBinding {
    /// Validates `input` against PROTOCOL.md §6.1.
    pub fn new(input: BindingInput) -> Result<CoreBinding, BindingError> {
        let BindingInput {
            device_id,
            recipient_key,
            cwd,
            program,
            argv,
            env,
            pass_env,
            context,
            no_masking,
        } = input;
        if !is_device_id(&device_id) {
            return Err(BindingError::new("deviceId", "malformed"));
        }
        let recipient_key: [u8; 65] = recipient_key
            .as_slice()
            .try_into()
            .ok()
            .filter(|k: &[u8; 65]| is_valid_p256_point(k))
            .ok_or_else(|| BindingError::new("recipientKey", "not an uncompressed P-256 point"))?;
        text(&cwd, || "cwd".into())?;
        if !cwd.starts_with('/') {
            return Err(BindingError::new("cwd", "not absolute"));
        }
        text(&program, || "program".into())?;
        if !program.starts_with('/') {
            return Err(BindingError::new("program", "not absolute"));
        }
        if argv.is_empty() {
            return Err(BindingError::new("argv", "empty"));
        }
        for (i, a) in argv.iter().enumerate() {
            text(a, || format!("argv[{i}]"))?;
        }
        if env.is_empty() || env.len() > MAX_VARIABLES {
            return Err(BindingError::new("env", "count"));
        }
        for (i, m) in env.iter().enumerate() {
            let bad = |problem| Err(BindingError::new("env", problem));
            if !is_name(&m.name) {
                return bad("bad name");
            }
            if env[..i].iter().any(|x| x.name == m.name) {
                return bad("duplicate name");
            }
            if is_reserved_mapping_name(&m.name) {
                return bad("reserved name");
            }
            if !is_ref(&m.reference) {
                return bad("bad ref");
            }
            if !is_decoded_field(&m.field) {
                return bad("bad field");
            }
            if m.version.as_deref().is_some_and(|v| !is_version(v)) {
                return bad("bad version");
            }
        }
        if pass_env.len() > MAX_PASS_ENV {
            return Err(BindingError::new("passEnv", "missing or over 16"));
        }
        for (i, n) in pass_env.iter().enumerate() {
            let bad = |problem| Err(BindingError::new("passEnv", problem));
            if !is_name(n) {
                return bad("bad name");
            }
            if i > 0 && pass_env[i - 1].as_bytes() >= n.as_bytes() {
                return bad("not sorted or duplicate");
            }
            if is_reserved_pass_env_name(n) {
                return bad("allow-listed name");
            }
            if env.iter().any(|m| &m.name == n) {
                return bad("mapped name");
            }
        }
        check_context(&context)?;
        Ok(CoreBinding {
            device_id,
            recipient_key,
            cwd,
            program,
            argv,
            env,
            pass_env,
            context,
            intent: None,
            no_masking,
        })
    }

    /// The same binding with the stated intent (revision 3, PROTOCOL.md §6.1). The intent is
    /// checked after every other part, as the reference `checkBinding` does, with pp's subset of
    /// the server's rule ([`crate::intent::intent_problem`]); it is not trimmed. It is bound into
    /// `requestDigest` after the providers and before the masking trailer, and is not part of the
    /// Display (plan SR-D2).
    pub fn with_intent(self, intent: String) -> Result<CoreBinding, BindingError> {
        if let Some(problem) = crate::intent::intent_problem(&intent) {
            return Err(BindingError::new("intent", problem));
        }
        Ok(CoreBinding {
            intent: Some(intent),
            ..self
        })
    }

    /// A variant of this binding from `input` (usually [`CoreBinding::to_input`] changed),
    /// validated, with this binding's intent re-applied. Use this, not `CoreBinding::new`, to
    /// rebuild a revision 3 binding: `new` gives a revision 1/2 binding without the intent.
    pub fn rebuild(&self, input: BindingInput) -> Result<CoreBinding, BindingError> {
        let b = CoreBinding::new(input)?;
        match &self.intent {
            Some(intent) => b.with_intent(intent.clone()),
            None => Ok(b),
        }
    }

    /// The parts again, for building a variant (tests, and the fake's tamper cases).
    ///
    /// **Drops the intent**: [`BindingInput`] has no intent, so `CoreBinding::new(b.to_input())`
    /// is a revision 1/2 binding with another `requestDigest`. Rebuild a variant with
    /// [`CoreBinding::rebuild`], which re-applies it.
    pub fn to_input(&self) -> BindingInput {
        BindingInput {
            device_id: self.device_id.clone(),
            recipient_key: self.recipient_key.to_vec(),
            cwd: self.cwd.clone(),
            program: self.program.clone(),
            argv: self.argv.clone(),
            env: self.env.clone(),
            pass_env: self.pass_env.clone(),
            context: self.context.clone(),
            no_masking: self.no_masking,
        }
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn recipient_key(&self) -> &[u8; 65] {
        &self.recipient_key
    }
    pub fn cwd(&self) -> &str {
        &self.cwd
    }
    pub fn program(&self) -> &str {
        &self.program
    }
    pub fn argv(&self) -> &[String] {
        &self.argv
    }
    /// In the order given (file order).
    pub fn env(&self) -> &[Mapping] {
        &self.env
    }
    /// Sorted by name, byte order: the order of the digest and the Display.
    pub fn env_sorted(&self) -> Vec<&Mapping> {
        let mut v: Vec<&Mapping> = self.env.iter().collect();
        v.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        v
    }
    pub fn pass_env(&self) -> &[String] {
        &self.pass_env
    }
    pub fn context(&self) -> &[ContextEntry] {
        &self.context
    }
    /// The stated intent of a revision 3 binding.
    pub fn intent(&self) -> Option<&str> {
        self.intent.as_deref()
    }
    /// Whether the run is unmasked (`--no-masking`): bound into `requestDigest` and shown in the
    /// headline (PROTOCOL.md §6.2, §8.2).
    pub fn no_masking(&self) -> bool {
        self.no_masking
    }
}

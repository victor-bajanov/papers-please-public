// SPDX-License-Identifier: BUSL-1.1
//! The `binding` member of the `approvals` request (PROTOCOL.md §6.1, §13.5; plan Q14), as serde
//! structs. Member order and spelling match `testdata/wire/approvals.json` byte for byte.
//!
//! Parsing is strict: unknown and duplicate members are refused, `passEnv` must be present, a
//! present `version` must be a string, a present `masking` must be exactly `"off"` (`null`
//! included, anything else is refused on read), a present `intent` must be a string that passes
//! the binding's intent check (revision 3; `null` is refused as "not a string"), and base64url
//! must be canonical (PROTOCOL.md §1). Member order: `intent` after `context`, `masking` last.

pub use crate::b64::{decode_b64url, encode_b64url};
use crate::binding::{
    BindingError, BindingInput, ContextEntry, ContextOutcome, CoreBinding, Mapping,
};
use serde::{Deserialize, Deserializer, Serialize};

/// The wire binding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireBinding {
    pub device_id: String,
    pub recipient_key: String,
    pub cwd: String,
    pub program: String,
    pub argv: Vec<String>,
    pub env: Vec<WireMapping>,
    /// `None` only when the member was missing, which is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass_env: Option<Vec<String>>,
    pub context: Vec<WireContext>,
    /// Revision 3: the stated intent, after `context` and before `masking`. `None` when absent;
    /// a present non-string (`null` included) is kept to be refused by [`WireBinding::into_core`]
    /// after every other part, in the reference order.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub intent: Option<serde_json::Value>,
    /// `Some` only for an unmasked run (`--no-masking`, PROTOCOL.md §6.1 revision 2): serialised
    /// last, and only then. Absent means masked; a present value other than `"off"`, `null`
    /// included, is refused while parsing.
    #[serde(
        default,
        deserialize_with = "masking_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub masking: Option<WireMasking>,
}

/// The one spelling of the `masking` member: `"off"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum WireMasking {
    #[serde(rename = "off")]
    Off,
}

/// The refusal text of a present `masking` that is not `"off"` (the vectors' `reasonForHumans`).
const MASKING_REFUSED: &str = "masking: present but not \"off\"";

impl<'de> Deserialize<'de> for WireMasking {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match serde_json::Value::deserialize(d) {
            Ok(serde_json::Value::String(s)) if s == "off" => Ok(WireMasking::Off),
            _ => Err(serde::de::Error::custom(MASKING_REFUSED)),
        }
    }
}

/// Called only when the member is present, so `null` reaches [`WireMasking`] and is refused
/// rather than read as absent.
fn masking_present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<WireMasking>, D::Error> {
    WireMasking::deserialize(d).map(Some)
}

/// `{ name, ref, field, version? }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireMapping {
    pub name: String,
    #[serde(rename = "ref")]
    pub reference: String,
    pub field: String,
    /// `None` when absent; `Some(null)`, `Some(1)` and so on are kept to be refused.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub version: Option<serde_json::Value>,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
}

/// `{ name, status: "collected", digestInput, facts }` or `{ name, status: "unavailable", reason }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireContext {
    pub name: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_input: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<Vec<(String, String)>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl WireBinding {
    /// The wire form of a validated binding.
    pub fn from_core(b: &CoreBinding) -> WireBinding {
        WireBinding {
            device_id: b.device_id().to_owned(),
            recipient_key: encode_b64url(b.recipient_key()),
            cwd: b.cwd().to_owned(),
            program: b.program().to_owned(),
            argv: b.argv().to_vec(),
            env: b
                .env()
                .iter()
                .map(|m| WireMapping {
                    name: m.name.clone(),
                    reference: m.reference.clone(),
                    field: m.field.clone(),
                    version: m.version.clone().map(serde_json::Value::String),
                })
                .collect(),
            pass_env: Some(b.pass_env().to_vec()),
            context: b
                .context()
                .iter()
                .map(|c| match &c.outcome {
                    ContextOutcome::Collected {
                        digest_input,
                        facts,
                    } => WireContext {
                        name: c.name.clone(),
                        status: "collected".into(),
                        digest_input: Some(encode_b64url(digest_input)),
                        facts: Some(facts.clone()),
                        reason: None,
                    },
                    ContextOutcome::Unavailable { reason } => WireContext {
                        name: c.name.clone(),
                        status: "unavailable".into(),
                        digest_input: None,
                        facts: None,
                        reason: Some(reason.clone()),
                    },
                })
                .collect(),
            intent: b.intent().map(|i| serde_json::Value::String(i.to_owned())),
            masking: b.no_masking().then_some(WireMasking::Off),
        }
    }

    /// Validates the wire form into a [`CoreBinding`] (PROTOCOL.md §6.1).
    pub fn into_core(self) -> Result<CoreBinding, BindingError> {
        let recipient_key = decode_b64url(&self.recipient_key).unwrap_or_default();
        let mut env = Vec::with_capacity(self.env.len());
        for m in self.env {
            let version = match m.version {
                None => None,
                Some(serde_json::Value::String(s)) => Some(s),
                Some(_) => return Err(BindingError::new("env", "bad version")),
            };
            env.push(Mapping {
                name: m.name,
                reference: m.reference,
                field: m.field,
                version,
            });
        }
        let pass_env = self
            .pass_env
            .ok_or_else(|| BindingError::new("passEnv", "missing or over 16"))?;
        let mut context = Vec::with_capacity(self.context.len());
        for c in self.context {
            let outcome = match (c.status.as_str(), c.digest_input, c.facts, c.reason) {
                ("collected", Some(d), Some(facts), None) => ContextOutcome::Collected {
                    digest_input: decode_b64url(&d).ok_or_else(|| {
                        BindingError::new("context", "digestInput is not base64url")
                    })?,
                    facts,
                },
                ("unavailable", None, None, Some(reason)) => ContextOutcome::Unavailable { reason },
                _ => return Err(BindingError::new("context", "bad status")),
            };
            context.push(ContextEntry {
                name: c.name,
                outcome,
            });
        }
        let core = CoreBinding::new(BindingInput {
            device_id: self.device_id,
            recipient_key,
            cwd: self.cwd,
            program: self.program,
            argv: self.argv,
            env,
            pass_env,
            context,
            no_masking: self.masking == Some(WireMasking::Off),
        })?;
        match self.intent {
            None => Ok(core),
            Some(serde_json::Value::String(intent)) => core.with_intent(intent),
            Some(_) => Err(BindingError::new("intent", "not a string")),
        }
    }
}

// SPDX-License-Identifier: BUSL-1.1
//! The action sentence and the Display (PROTOCOL.md §8, plan Q9 as amended by §13), and the
//! contract's canonical Display encoding and `displayDigest`
//! (`packages/contract/src/display.ts`, reproduced byte for byte). Vectors: `display.json`.

use crate::binding::{ContextOutcome, CoreBinding, Mapping};
pub use crate::device::{Assurance, MAX_DEVICE_NAME, is_device_name};
use crate::envfile::encode_field;
use crate::lp::Writer;
use crate::quote::q;
use serde::ser::{SerializeMap, SerializeStruct};
use serde::{Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;

/// Domain of `displayDigest` (the contract's `DISPLAY_DOMAIN`).
pub const DISPLAY_DOMAIN: &str = "papers-please-display-v1";
/// The headline suffix of an unmasked request (PROTOCOL.md §8.2, revision 2). The worst-case
/// headline grows from 126 to 145 units, within [`MAX_HEADLINE`].
pub const UNMASKED_HEADLINE_SUFFIX: &str = ", output not masked";

/// Limits of the contract's `LIMITS`, in UTF-16 code units.
pub const MAX_ACTION: usize = 160;
pub const MAX_HEADLINE: usize = 200;
pub const MAX_ITEM: usize = 200;
pub const MAX_REQUEST_LINE: usize = 340;
pub const MAX_FACTS: usize = 8;
pub const MAX_FACT_VALUE: usize = crate::binding::MAX_FACT_VALUE;
/// Longest `q(argv[0])` and `q(dir)` in the action (PROTOCOL.md §8.1).
const PART_MAX: usize = 24;

/// Length in UTF-16 code units, as the contract counts.
pub fn utf16_units(s: &str) -> usize {
    s.encode_utf16().count()
}

/// A fact value: the contract allows strings, finite numbers and booleans.
#[derive(Debug, Clone, PartialEq)]
pub enum FactValue {
    Str(String),
    Num(f64),
    Bool(bool),
}

impl fmt::Display for FactValue {
    /// `String(value)` in JavaScript (a non-finite number prints as `NaN`/`Infinity`, and is
    /// refused by the encoder).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FactValue::Str(s) => f.write_str(s),
            FactValue::Bool(b) => write!(f, "{b}"),
            FactValue::Num(n) => match js_number(*n) {
                Some(s) => f.write_str(&s),
                None if n.is_nan() => f.write_str("NaN"),
                None if *n > 0.0 => f.write_str("Infinity"),
                None => f.write_str("-Infinity"),
            },
        }
    }
}

impl Serialize for FactValue {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            FactValue::Str(v) => s.serialize_str(v),
            FactValue::Bool(v) => s.serialize_bool(*v),
            // As `JSON.stringify`: a safe integer has no fraction.
            FactValue::Num(v) if v.fract() == 0.0 && v.abs() < 9_007_199_254_740_992.0 =>
            {
                #[allow(clippy::cast_possible_truncation)]
                s.serialize_i64(*v as i64)
            }
            FactValue::Num(v) => s.serialize_f64(*v),
        }
    }
}

/// JavaScript's `String(n)` for a finite number (ECMA-262 Number::toString), or `None` for a
/// non-finite one. Rust's `{}` and `{:e}` print the same shortest round-trip digits; only the
/// choice of notation and the exponent sign differ.
pub fn js_number(n: f64) -> Option<String> {
    if !n.is_finite() {
        return None;
    }
    if n == 0.0 {
        return Some("0".to_owned()); // also -0
    }
    let a = n.abs();
    if (1e-6..1e21).contains(&a) {
        return Some(format!("{n}"));
    }
    let e = format!("{n:e}");
    Some(match e.split_once('e') {
        Some((m, exp)) if !exp.starts_with('-') => format!("{m}e+{exp}"),
        _ => e,
    })
}

/// The contract's `Display` (design §4.2). `facts` keeps insertion order.
#[derive(Debug, Clone, PartialEq)]
pub struct Display {
    pub headline: String,
    /// Absent and empty encode identically (`U32(0)`); serialised when non-empty.
    pub items: Vec<String>,
    pub request_line: Option<String>,
    pub query: Option<String>,
    pub facts: Vec<(String, FactValue)>,
    pub attachments: Option<String>,
    pub opaque_body: Option<String>,
}

/// An "array index" key, which `Object.entries` lists first, in ascending numeric order:
/// the canonical decimal spelling of an integer in 0..=2^32−2.
fn array_index(label: &str) -> Option<u32> {
    let n: u32 = label.parse().ok()?;
    (n != u32::MAX && n.to_string() == label).then_some(n)
}

impl Display {
    /// The facts in `Object.entries` order: array-index labels first, ascending, then the others
    /// in insertion order. A duplicate label (impossible in a JavaScript object) is `None`.
    pub fn facts_in_entry_order(&self) -> Option<Vec<&(String, FactValue)>> {
        for (i, (l, _)) in self.facts.iter().enumerate() {
            if self.facts[..i].iter().any(|(x, _)| x == l) {
                return None;
            }
        }
        let mut indexed: Vec<(u32, &(String, FactValue))> = self
            .facts
            .iter()
            .filter_map(|f| array_index(&f.0).map(|n| (n, f)))
            .collect();
        indexed.sort_by_key(|(n, _)| *n);
        let mut out: Vec<&(String, FactValue)> = indexed.into_iter().map(|(_, f)| f).collect();
        out.extend(self.facts.iter().filter(|f| array_index(&f.0).is_none()));
        Some(out)
    }
}

struct FactsMap<'a>(Vec<&'a (String, FactValue)>);

impl Serialize for FactsMap<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(self.0.len()))?;
        for (l, v) in &self.0 {
            m.serialize_entry(l, v)?;
        }
        m.end()
    }
}

impl Serialize for Display {
    /// The contract's JSON shape (camelCase; absent members omitted), facts in entry order.
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let facts = self
            .facts_in_entry_order()
            .ok_or_else(|| serde::ser::Error::custom("duplicate fact label"))?;
        let mut st = s.serialize_struct("Display", 7)?;
        st.serialize_field("headline", &self.headline)?;
        if self.items.is_empty() {
            st.skip_field("items")?;
        } else {
            st.serialize_field("items", &self.items)?;
        }
        for (k, v) in [("requestLine", &self.request_line), ("query", &self.query)] {
            match v {
                Some(v) => st.serialize_field(k, v)?,
                None => st.skip_field(k)?,
            }
        }
        st.serialize_field("facts", &FactsMap(facts))?;
        for (k, v) in [
            ("attachments", &self.attachments),
            ("opaqueBody", &self.opaque_body),
        ] {
            match v {
                Some(v) => st.serialize_field(k, v)?,
                None => st.skip_field(k)?,
            }
        }
        st.end()
    }
}

/// The device's name and assurance, as the server's device row (or pp's `config.json`) holds
/// them. Validated, because the name is shown unquoted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLabel {
    name: String,
    assurance: Assurance,
}

impl DeviceLabel {
    /// Refuses `bad_device_name` first, then `bad_assurance` (PROTOCOL.md §8.4).
    pub fn new(name: &str, assurance: &str) -> Result<DeviceLabel, DisplayError> {
        if !is_device_name(name) {
            return Err(DisplayError::BadDeviceName);
        }
        let assurance = Assurance::parse(assurance).ok_or(DisplayError::BadAssurance)?;
        Ok(DeviceLabel {
            name: name.to_owned(),
            assurance,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn assurance(&self) -> Assurance {
        self.assurance
    }
}

/// Refusals of PROTOCOL.md §8.4, plus the encoder's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayError {
    RequestLineTooLong,
    ItemTooLong,
    FactTooLong,
    TooManyFacts,
    HeadlineTooLong,
    BadDeviceName,
    BadAssurance,
    /// The contract's `invalid_request`: a duplicate fact label, a non-finite number, or a length
    /// that has no `U32` encoding.
    InvalidDisplay,
    /// An action over 160 units: cannot happen with valid inputs (PROTOCOL.md §8.1 worst case);
    /// an internal error, never a reason to truncate.
    ActionTooLong,
}

impl DisplayError {
    /// The code of PROTOCOL.md §8.4 (`invalid_request` and `internal` for the last two).
    pub fn code(self) -> &'static str {
        match self {
            Self::RequestLineTooLong => "request_line_too_long",
            Self::ItemTooLong => "item_too_long",
            Self::FactTooLong => "fact_too_long",
            Self::TooManyFacts => "too_many_facts",
            Self::HeadlineTooLong => "headline_too_long",
            Self::BadDeviceName => "bad_device_name",
            Self::BadAssurance => "bad_assurance",
            Self::InvalidDisplay => "invalid_request",
            Self::ActionTooLong => "internal",
        }
    }
}

impl fmt::Display for DisplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RequestLineTooLong => {
                "command too long to show on the approval page (340 characters)"
            }
            Self::ItemTooLong => {
                "a variable mapping is too long to show on the approval page (200 characters)"
            }
            Self::FactTooLong => {
                "a detail (directory, program or passed variables) is too long to show on the approval page (200 characters)"
            }
            Self::TooManyFacts => "too many details to show on the approval page (8)",
            Self::HeadlineTooLong => "headline too long to show on the approval page (200 characters)",
            Self::BadDeviceName => {
                "the device name must be 1 to 64 characters of letters, digits, '.', '_', '-' and single spaces, without the word 'with'"
            }
            Self::BadAssurance => "the assurance level is not enclave-app-bound, tpm or software",
            Self::InvalidDisplay => "the Display cannot be encoded",
            Self::ActionTooLong => "internal error: the action sentence is over 160 characters",
        })
    }
}

impl std::error::Error for DisplayError {}

/// The last path component of `cwd` (the caller handles the root, `/`, itself).
fn last_component(cwd: &str) -> &str {
    cwd.rsplit('/').next().unwrap_or(cwd)
}

/// `^[A-Za-z0-9][A-Za-z0-9._:-]{0,14}$`.
fn is_subcommand(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=15).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

fn action(b: &CoreBinding, device: &DeviceLabel, names: &[&str]) -> Result<String, DisplayError> {
    let argv = b.argv();
    let argv0 = &argv[0];
    let q0 = q(argv0);
    let cmd0 = if utf16_units(&q0) <= PART_MAX {
        Some(q0)
    } else {
        argv0
            .rsplit_once('/')
            .map(|(_, base)| base)
            .filter(|base| !base.is_empty())
            .map(|base| format!("…/{}", q(base)))
            .filter(|c| utf16_units(c) <= PART_MAX)
    };
    let cmd = match cmd0 {
        None => "a command".to_owned(),
        Some(c) => match argv.get(1).filter(|a| is_subcommand(a)) {
            Some(sub) => format!("`{c} {sub}`"),
            None => format!("`{c}`"),
        },
    };
    let dir = if b.cwd() == "/" {
        "`/`".to_owned()
    } else {
        let qd = q(last_component(b.cwd()));
        if utf16_units(&qd) <= PART_MAX {
            format!("`{qd}`")
        } else {
            "a directory".to_owned()
        }
    };
    let head = format!("Run {cmd} in {dir} on {} with ", device.name());
    let mut action = format!("{head}{}", names.join(", "));
    if utf16_units(&action) > MAX_ACTION {
        action = match names.len() {
            1 => format!("{head}1 secret"),
            n => format!("{head}{n} secrets"),
        };
    }
    if utf16_units(&action) > MAX_ACTION {
        return Err(DisplayError::ActionTooLong);
    }
    Ok(action)
}

/// A mapping's reference as a Display item spells it (§8.2): `vault://<ref>/<field%>[ @<version>]`,
/// the field percent-encoded as in the env file. The one spelling: pp's not_found refusal reuses it.
pub fn vault_url(m: &Mapping) -> String {
    let mut s = format!("vault://{}/{}", m.reference, encode_field(&m.field));
    if let Some(v) = &m.version {
        s.push_str(" @");
        s.push_str(v);
    }
    s
}

/// Builds `(display, action)` from a binding and the device label (PROTOCOL.md §8).
pub fn build_display(
    b: &CoreBinding,
    device: &DeviceLabel,
) -> Result<(Display, String), DisplayError> {
    let env = b.env_sorted();
    let n = env.len();
    let names: Vec<&str> = env.iter().map(|m| m.name.as_str()).collect();
    let action = action(b, device, &names)?;

    let headline = format!(
        "Run a command with {n} vault {} on {}, {} key{}",
        if n == 1 { "secret" } else { "secrets" },
        device.name(),
        device.assurance().as_str(),
        if b.no_masking() {
            UNMASKED_HEADLINE_SUFFIX
        } else {
            ""
        }
    );
    if utf16_units(&headline) > MAX_HEADLINE {
        return Err(DisplayError::HeadlineTooLong);
    }

    let request_line = b.argv().iter().map(|a| q(a)).collect::<Vec<_>>().join(" ");
    if utf16_units(&request_line) > MAX_REQUEST_LINE {
        return Err(DisplayError::RequestLineTooLong);
    }

    let items: Vec<String> = env
        .iter()
        .map(|m| format!("{} ← {}", m.name, vault_url(m)))
        .collect();
    if items.iter().any(|i| utf16_units(i) > MAX_ITEM) {
        return Err(DisplayError::ItemTooLong);
    }

    let passed = if b.pass_env().is_empty() {
        "(none)".to_owned()
    } else {
        b.pass_env().join(", ")
    };
    let mut facts: Vec<(String, String)> = vec![
        ("directory".into(), q(b.cwd())),
        ("program".into(), q(b.program())),
        (
            "device".into(),
            format!("{} ({})", device.name(), device.assurance().as_str()),
        ),
        ("passed variables".into(), passed),
    ];
    if b.context().is_empty() {
        facts.push(("context".into(), "No repository context".into()));
    }
    for c in b.context() {
        match &c.outcome {
            ContextOutcome::Collected { facts: f, .. } => facts.extend(f.iter().cloned()),
            ContextOutcome::Unavailable { reason } => {
                facts.push((c.name.clone(), format!("unavailable: {reason}")));
            }
        }
    }
    if facts.len() > MAX_FACTS {
        return Err(DisplayError::TooManyFacts);
    }
    if facts.iter().any(|(_, v)| utf16_units(v) > MAX_FACT_VALUE) {
        return Err(DisplayError::FactTooLong);
    }

    let display = Display {
        headline,
        items,
        request_line: Some(request_line),
        query: None,
        facts: facts
            .into_iter()
            .map(|(l, v)| (l, FactValue::Str(v)))
            .collect(),
        attachments: None,
        opaque_body: None,
    };
    Ok((display, action))
}

/// The contract's `canonicalDisplayBytes(display, action)`.
pub fn canonical_display_bytes(d: &Display, action: &str) -> Result<Vec<u8>, DisplayError> {
    let facts = d
        .facts_in_entry_order()
        .ok_or(DisplayError::InvalidDisplay)?;
    let mut w = Writer::new();
    w.lp(DISPLAY_DOMAIN).lp(action).lp(&d.headline);
    w.count(d.items.len());
    for item in &d.items {
        w.lp(item);
    }
    w.opt(d.request_line.as_deref().map(str::as_bytes))
        .opt(d.query.as_deref().map(str::as_bytes));
    w.count(facts.len());
    for (label, value) in facts {
        w.lp(label);
        match value {
            FactValue::Str(s) => w.byte(b's').lp(s),
            FactValue::Num(n) => {
                let s = js_number(*n).ok_or(DisplayError::InvalidDisplay)?;
                w.byte(b'n').lp(s)
            }
            FactValue::Bool(v) => w.byte(b'b').lp(if *v { "true" } else { "false" }),
        };
    }
    w.opt(d.attachments.as_deref().map(str::as_bytes))
        .opt(d.opaque_body.as_deref().map(str::as_bytes));
    w.finish().map_err(|_| DisplayError::InvalidDisplay)
}

/// `displayDigest`: SHA-256 of the canonical bytes (hex it with [`crate::hex::encode`]).
pub fn display_digest(d: &Display, action: &str) -> Result<[u8; 32], DisplayError> {
    Ok(Sha256::digest(canonical_display_bytes(d, action)?).into())
}

/// `displayDigest` as on the wire: lower-case hex.
pub fn display_digest_hex(d: &Display, action: &str) -> Result<String, DisplayError> {
    Ok(crate::hex::encode(&display_digest(d, action)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_units_counts_as_the_contract_does() {
        assert_eq!(utf16_units(""), 0);
        assert_eq!(utf16_units("a\u{e9}\u{1F600}"), 4);
    }
}

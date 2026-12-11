// SPDX-License-Identifier: BUSL-1.1
//! HPKE `info` and `aad` (PROTOCOL.md §11.2, plan Q13), on top of `pp_core::lp`.

use pp_core::lp::{LengthOverflow, Writer};

const RELEASE_DOMAIN: &str = "papers-please-pp-release-v1";
const VALUE_DOMAIN: &str = "papers-please-pp-value-v1";

/// What `info` binds: this device, this approval and this exact request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseBinding<'a> {
    pub device_id: &'a str,
    pub approval_id: &'a str,
    /// The 64-character hex `requestDigest`.
    pub request_digest: &'a str,
}

/// One mapping entry as `aad` binds it: the variable and its entry (`field` decoded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappingEntry<'a> {
    pub name: &'a str,
    pub reference: &'a str,
    pub version: Option<&'a str>,
    pub field: &'a str,
}

/// `info = LP("papers-please-pp-release-v1") ‖ LP(deviceId) ‖ LP(approvalId) ‖ LP(requestDigest)`.
pub fn release_info(
    device_id: &str,
    approval_id: &str,
    request_digest: &str,
) -> Result<Vec<u8>, LengthOverflow> {
    let mut w = Writer::new();
    w.lp(RELEASE_DOMAIN)
        .lp(device_id)
        .lp(approval_id)
        .lp(request_digest);
    w.finish()
}

/// `aad = LP("papers-please-pp-value-v1") ‖ LP(name) ‖ LP(ref) ‖ OPT(version) ‖ LP(field)`.
pub fn value_aad(
    name: &str,
    reference: &str,
    version: Option<&str>,
    field: &str,
) -> Result<Vec<u8>, LengthOverflow> {
    let mut w = Writer::new();
    w.lp(VALUE_DOMAIN)
        .lp(name)
        .lp(reference)
        .opt(version.map(str::as_bytes))
        .lp(field);
    w.finish()
}

impl ReleaseBinding<'_> {
    pub(crate) fn info(&self) -> Result<Vec<u8>, LengthOverflow> {
        release_info(self.device_id, self.approval_id, self.request_digest)
    }
}

impl MappingEntry<'_> {
    pub(crate) fn aad(&self) -> Result<Vec<u8>, LengthOverflow> {
        value_aad(self.name, self.reference, self.version, self.field)
    }
}

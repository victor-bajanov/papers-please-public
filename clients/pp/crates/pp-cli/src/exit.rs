// SPDX-License-Identifier: BUSL-1.1
//! Exit codes (plan Q22, PROTOCOL.md §14.3) and the one place errors become codes.

use std::fmt;

use pp_api::{ApiError, CreateRefusal, ReleaseRefusal, SignCreateRefusal, SignRefusal};
use pp_core::binding::CoreBinding;
use pp_core::display::{DisplayError, vault_url};
use pp_hpke::ReleaseError;
use pp_sign::KeyError;

pub const USAGE: u8 = 64;
pub const REFUSED: u8 = 65;
pub const NOT_ENROLLED: u8 = 66;
pub const DECLINED: u8 = 67;
pub const EXPIRED: u8 = 68;
pub const UNAVAILABLE: u8 = 69;
pub const CONTEXT_CHANGED: u8 = 70;
pub const INTERNAL: u8 = 71;

/// Why pp stopped before (or instead of) running the child: an exit code and a one-line reason
/// (fixed text plus names, references and ids; never a value or server text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub code: u8,
    pub reason: String,
}

impl Failure {
    pub fn new(code: u8, reason: impl Into<String>) -> Failure {
        Failure {
            code,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

/// The exit code for a `DeviceApi` error (plan Q22; C8's routing notes).
pub fn exit_code_for(e: &ApiError) -> u8 {
    match e {
        ApiError::Unavailable { .. } | ApiError::RateLimited { .. } => UNAVAILABLE,
        ApiError::UnknownDevice | ApiError::Revoked => NOT_ENROLLED,
        ApiError::Stale
        | ApiError::InvalidSignature
        | ApiError::Tls
        | ApiError::Rejected { .. }
        | ApiError::Unexpected(_)
        | ApiError::Local(_) => INTERNAL,
    }
}

/// A `DeviceApi` error as a failure; its `Display` is fixed text (pp-api never carries server
/// text in an error).
pub fn api_failure(e: &ApiError) -> Failure {
    Failure::new(exit_code_for(e), e.to_string())
}

/// A device key error (plan 2026-11-27 §2.5): no agent key is 66; a key that cannot be reached, used
/// or asked for is 71; a bad file, mode, owner or point is 65. Exhaustive: a new variant must be mapped.
pub fn key_error(e: &KeyError) -> Failure {
    let code = match e {
        KeyError::AgentNoKey => NOT_ENROLLED,
        KeyError::Rng
        | KeyError::Sign
        | KeyError::InvalidRequest
        | KeyError::AgentUnsupported
        | KeyError::AgentUnavailable
        | KeyError::AgentTimeout
        | KeyError::AgentKeyExists
        | KeyError::AgentRefused
        | KeyError::AgentFailed
        | KeyError::AgentBadReply => INTERNAL,
        KeyError::InvalidPublicKey
        | KeyError::KeyFileExists
        | KeyError::InsecurePermissions
        | KeyError::WrongOwner
        | KeyError::NotARegularFile
        | KeyError::MalformedKeyFile
        | KeyError::Io(_) => REFUSED,
    };
    Failure::new(code, e.to_string())
}

/// A device key error while loading the configured key: a missing software key file means the
/// device was never enrolled here (66, "run pp enrol"); anything else is [`key_error`].
pub(crate) fn key_failure(e: &KeyError) -> Failure {
    match e {
        KeyError::Io(std::io::ErrorKind::NotFound) => {
            Failure::new(NOT_ENROLLED, "the device key file is missing; run pp enrol")
        }
        _ => key_error(e),
    }
}

/// A Display that cannot be built: pp's own fault (71) for an action over its limit or an invalid
/// encoding, else the request does not fit the approval page (65).
pub(crate) fn display_failure(e: DisplayError) -> Failure {
    let code = match e {
        DisplayError::ActionTooLong | DisplayError::InvalidDisplay => INTERNAL,
        _ => REFUSED,
    };
    Failure::new(code, e.to_string())
}

/// Interrupted by signal `sig`: exit 128 + `sig`, or 130 when that is not an exit code.
pub(crate) fn interrupted(sig: i32, what: &str) -> Failure {
    let code = u8::try_from(128 + sig).unwrap_or(130);
    Failure::new(code, format!("interrupted {what}"))
}

/// `refused` on `approvals`: `policy` is the server's decision (69); `invalid_request` is 65,
/// because every `pp run` request carries an intent and the server refuses one that pp's local
/// subset let through that way (plan SR-D1; the message is fixed, never quotes the intent, and
/// names the other cause, a review member the server recomputes differently);
/// `digest_mismatch` means the two sides disagree about the protocol (71).
pub fn create_refusal(r: CreateRefusal) -> Failure {
    match r {
        CreateRefusal::Policy => Failure::new(
            UNAVAILABLE,
            "the approval server refused this request by policy",
        ),
        CreateRefusal::InvalidRequest => Failure::new(
            REFUSED,
            "the approval server refused the request as invalid; if --intent is one plain sentence, this is a pp or server fault",
        ),
        CreateRefusal::DigestMismatch => Failure::new(
            INTERNAL,
            "the approval server computed a different request digest",
        ),
    }
}

/// `{ ok: false, code }` on `release`: always 69. `retried` notes that an earlier attempt may
/// have redeemed the grant (a lost response). `not_found` has its own constructor,
/// [`release_not_found`], which names the request; this one gives it only a generic text.
pub fn release_refusal(r: ReleaseRefusal, retried: bool) -> Failure {
    let reason = match r {
        ReleaseRefusal::NoGrant if retried => {
            "the release was refused (no grant); an earlier attempt whose answer was lost may have used it, so ask again"
        }
        ReleaseRefusal::NoGrant => "the release was refused (no grant)",
        ReleaseRefusal::NotFound => "the release was refused (not found)",
        ReleaseRefusal::EntryInactive => "the release was refused (a vault entry is inactive)",
        ReleaseRefusal::TooShort => {
            "the release was refused (a vault value is shorter than 8 bytes)"
        }
        ReleaseRefusal::Unavailable => "the vault is unavailable",
        ReleaseRefusal::Policy => "the release was refused by policy",
    };
    Failure::new(UNAVAILABLE, reason)
}

/// `{ ok: false, code: "not_found" }` on `release`: 69. Names every mapping of `b` as the
/// approval page lists them (§8.2: sorted by name, [`vault_url`]), with the variable name in
/// parentheses, and the approvalRef `aref`: the vault does not say which entry failed, and the
/// same code answers an approval the server no longer knows. Binding data only, never a value.
pub fn release_not_found(b: &CoreBinding, aref: &str) -> Failure {
    let env = b.env_sorted();
    let items = env
        .iter()
        .map(|m| format!("{} ({})", vault_url(m), m.name))
        .collect::<Vec<_>>()
        .join(", ");
    let (which, refs) = if env.len() == 1 {
        ("", "reference")
    } else {
        ("at least one of ", "references")
    };
    Failure::new(
        UNAVAILABLE,
        format!(
            "the release was refused (not found): the vault found no entry, or no releasable field, for {which}{items}; it releases only concealed fields, by field name (normally the label), so check the {refs}; or the approval server no longer knows approval {aref}"
        ),
    )
}

/// PROTOCOL.md §11.4: checks 1–5 are protocol errors (71), the server signature (check 4,
/// card G1) included; 6–8 are a bad value (69).
pub fn release_error(e: ReleaseError) -> Failure {
    let code = match e {
        ReleaseError::DuplicateName
        | ReleaseError::NameSetMismatch
        | ReleaseError::OpenFailed
        | ReleaseError::BadServerSignature => INTERNAL,
        ReleaseError::TooShort | ReleaseError::TooLong | ReleaseError::ContainsNul => UNAVAILABLE,
    };
    Failure::new(code, e.to_string())
}

/// A `DeviceApi` error on a sign target: a 404 means the server cannot sign.
pub fn sign_api_failure(e: &ApiError) -> Failure {
    match e {
        ApiError::Rejected { status: 404 } => {
            Failure::new(INTERNAL, "the server does not support signing")
        }
        e => api_failure(e),
    }
}

/// `refused` on `approvals/sign` (PROTOCOL.md §13.10).
pub fn sign_create_refusal(r: SignCreateRefusal) -> Failure {
    match r {
        SignCreateRefusal::Policy => Failure::new(
            UNAVAILABLE,
            "the approval server refused this signature by policy",
        ),
        SignCreateRefusal::AlgorithmNotAllowed => Failure::new(
            UNAVAILABLE,
            "the approval server does not allow this key's algorithm",
        ),
        SignCreateRefusal::BadData => Failure::new(
            INTERNAL,
            "the approval server refused the data to sign as invalid",
        ),
        SignCreateRefusal::InvalidRequest => Failure::new(
            INTERNAL,
            "the approval server refused the request as invalid",
        ),
        SignCreateRefusal::DigestMismatch => Failure::new(
            INTERNAL,
            "the approval server computed a different request digest",
        ),
    }
}

/// `{ ok: false, code }` on `sign` (PROTOCOL.md §13.11): always 69.
pub fn sign_refusal(code: SignRefusal) -> Failure {
    let reason = match code {
        // final: the vault also answers it for a failure after the grant was spent (PROTOCOL.md §13.11)
        SignRefusal::NoGrant => {
            "the signature was refused (no grant): the approval is spent or was never granted; approve the request again"
        }
        SignRefusal::NotFound => {
            "the signature was refused (not found): the vault has no such entry, or the approval server no longer knows the approval"
        }
        SignRefusal::EntryInactive => "the signature was refused (the vault entry is inactive)",
        SignRefusal::TooShort | SignRefusal::BadData => {
            "the signature was refused (the vault found the request invalid)"
        }
        SignRefusal::Unavailable => "the vault is unavailable",
        SignRefusal::Policy => "the signature was refused by policy",
        SignRefusal::AlgorithmNotAllowed => {
            "the signature was refused (the key's algorithm is not allowed)"
        }
        SignRefusal::KeyMismatch => {
            "the signature was refused (the vault entry holds another key than ssh-keys.json lists)"
        }
        SignRefusal::NotSigningKey => {
            "the signature was refused (the vault entry holds no SSH signing key)"
        }
    };
    Failure::new(UNAVAILABLE, reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pp_api::{LocalError, Unexpected};
    use pp_core::binding::{BindingInput, CoreBinding, Mapping};

    fn m(name: &str, reference: &str, field: &str) -> Mapping {
        Mapping {
            name: name.to_owned(),
            reference: reference.to_owned(),
            field: field.to_owned(),
            version: None,
        }
    }

    #[test]
    fn api_errors_map_to_the_q22_codes() {
        let cases = [
            (ApiError::Unavailable { retry_after: None }, 69),
            (
                ApiError::RateLimited {
                    retry_after: Some(5),
                },
                69,
            ),
            (ApiError::UnknownDevice, 66),
            (ApiError::Revoked, 66),
            (ApiError::Stale, 71),
            (ApiError::InvalidSignature, 71),
            (ApiError::Tls, 71),
            (ApiError::Rejected { status: 400 }, 71),
            (ApiError::Unexpected(Unexpected::BadUserCode), 71),
            (ApiError::Local(LocalError::Transport), 71),
            (
                ApiError::Local(LocalError::Sign(pp_sign::KeyError::AgentUnavailable)),
                71,
            ),
        ];
        for (e, code) in cases {
            assert_eq!(exit_code_for(&e), code, "{e:?}");
        }
    }

    #[test]
    fn key_error_maps_every_key_error_variant_to_the_plans_exit_code() {
        use std::io::ErrorKind;
        let cases = [
            (KeyError::AgentUnsupported, 71),
            (KeyError::AgentUnavailable, 71),
            (KeyError::AgentTimeout, 71),
            (KeyError::AgentNoKey, 66),
            (KeyError::AgentKeyExists, 71),
            (KeyError::AgentRefused, 71),
            (KeyError::AgentFailed, 71),
            (KeyError::AgentBadReply, 71),
            (KeyError::Rng, 71),
            (KeyError::Sign, 71),
            (KeyError::InvalidRequest, 71),
            (KeyError::InvalidPublicKey, 65),
            (KeyError::KeyFileExists, 65),
            (KeyError::InsecurePermissions, 65),
            (KeyError::WrongOwner, 65),
            (KeyError::NotARegularFile, 65),
            (KeyError::MalformedKeyFile, 65),
            (KeyError::Io(ErrorKind::NotFound), 65),
            (KeyError::Io(ErrorKind::PermissionDenied), 65),
        ];
        for (e, code) in cases {
            let f = key_error(&e);
            assert_eq!(f.code, code, "{e:?}");
            assert_eq!(f.reason, e.to_string(), "{e:?}");
        }
    }

    #[test]
    fn release_errors_split_between_protocol_and_bad_value() {
        assert_eq!(release_error(ReleaseError::OpenFailed).code, 71);
        assert_eq!(release_error(ReleaseError::NameSetMismatch).code, 71);
        assert_eq!(release_error(ReleaseError::DuplicateName).code, 71);
        assert_eq!(release_error(ReleaseError::BadServerSignature).code, 71);
        assert_eq!(release_error(ReleaseError::TooShort).code, 69);
        assert_eq!(release_error(ReleaseError::TooLong).code, 69);
        assert_eq!(release_error(ReleaseError::ContainsNul).code, 69);
        for r in ReleaseRefusal::ALL {
            assert_eq!(release_refusal(r, false).code, 69);
        }
        assert_eq!(create_refusal(CreateRefusal::Policy).code, 69);
        assert_eq!(create_refusal(CreateRefusal::DigestMismatch).code, 71);
        // Every `pp run` request carries an intent (plan card R3); the server refuses an intent
        // pp's local subset let through as `invalid_request`, which is 65 (plan SR-D1).
        let f = create_refusal(CreateRefusal::InvalidRequest);
        assert_eq!(f.code, 65);
        assert_eq!(
            f.reason,
            "the approval server refused the request as invalid; if --intent is one plain sentence, this is a pp or server fault"
        );
    }

    /// S9 alt-4: 128 + the signal, or 130 when that is no exit code (`128 + sig` past 255).
    #[test]
    fn interrupted_is_128_plus_the_signal_with_a_130_fallback() {
        assert_eq!(interrupted(2, "x"), Failure::new(130, "interrupted x"));
        assert_eq!(interrupted(15, "y"), Failure::new(143, "interrupted y"));
        assert_eq!(interrupted(127, "z").code, 255);
        assert_eq!(interrupted(128, "z").code, 130);
        assert_eq!(interrupted(200, "z"), Failure::new(130, "interrupted z"));
    }

    /// Backlog: the 8-value limit counts bytes, not characters.
    #[test]
    fn too_short_says_bytes() {
        assert_eq!(
            release_refusal(ReleaseRefusal::TooShort, false).reason,
            "the release was refused (a vault value is shorter than 8 bytes)"
        );
    }

    /// The other arms keep their fixed texts; `retried` only changes `no_grant`.
    #[test]
    fn no_grant_keeps_its_two_texts() {
        assert_eq!(
            release_refusal(ReleaseRefusal::NoGrant, false).reason,
            "the release was refused (no grant)"
        );
        assert_eq!(
            release_refusal(ReleaseRefusal::NoGrant, true).reason,
            "the release was refused (no grant); an earlier attempt whose answer was lost may have used it, so ask again"
        );
    }

    /// A binding with `env`; the rest is fixed and valid.
    fn binding(env: Vec<Mapping>) -> CoreBinding {
        use pp_sign::{DeviceKey, OsRng, SoftwareKey};
        let key = SoftwareKey::generate(&OsRng).unwrap();
        CoreBinding::new(BindingInput {
            device_id: key.device_id(),
            recipient_key: pp_hpke::RecipientKey::generate()
                .unwrap()
                .public_key()
                .to_vec(),
            cwd: "/w".into(),
            program: "/bin/true".into(),
            argv: vec!["true".into()],
            env,
            pass_env: vec![],
            context: vec![],
            no_masking: false,
        })
        .unwrap()
    }

    #[test]
    fn not_found_names_the_one_requested_reference_and_the_approval() {
        let b = binding(vec![m("TOKEN", "0exampleitemid0000000000aa", "credential")]);
        let f = release_not_found(&b, "0123456789ab");
        assert_eq!(f.code, 69);
        assert_eq!(
            f.reason,
            "the release was refused (not found): the vault found no entry, or no releasable field, for vault://0exampleitemid0000000000aa/credential (TOKEN); it releases only concealed fields, by field name (normally the label), so check the reference; or the approval server no longer knows approval 0123456789ab"
        );
    }

    #[test]
    fn not_found_names_every_requested_reference_in_canonical_spelling() {
        // Given unsorted: the line lists them sorted by name, byte order.
        let b = binding(vec![
            m("TOKEN", "0exampleitemid0000000000aa", "credential"),
            m("API_KEY", "cf-prod", "api key"),
        ]);
        assert_eq!(
            release_not_found(&b, "0123456789ab").reason,
            "the release was refused (not found): the vault found no entry, or no releasable field, for at least one of vault://cf-prod/api%20key (API_KEY), vault://0exampleitemid0000000000aa/credential (TOKEN); it releases only concealed fields, by field name (normally the label), so check the references; or the approval server no longer knows approval 0123456789ab"
        );
    }

    #[test]
    fn not_found_shows_a_version_when_the_mapping_has_one() {
        let mut v = m("TOKEN", "r", "f");
        v.version = Some("7".to_owned());
        assert!(
            release_not_found(&binding(vec![v]), "0123456789ab")
                .reason
                .contains(" for vault://r/f @7 (TOKEN); ")
        );
    }

    /// The refusal lists exactly the approval page's items (§8.2), in its order, each as
    /// `<vault_url> (<name>)` instead of `<name> ← <vault_url>`.
    #[test]
    fn not_found_lists_the_display_items_of_the_same_binding() {
        use pp_core::display::{DeviceLabel, build_display};
        let mut v = m("B_KEY", "cf-prod", "api key");
        v.version = Some("3".to_owned());
        let b = binding(vec![
            m("C", "r", "pass word"),
            v,
            m("A_TOKEN", "s", "token"),
        ]);
        let (display, _) =
            build_display(&b, &DeviceLabel::new("box", "software").unwrap()).unwrap();
        let refusal_items: Vec<String> = display
            .items
            .iter()
            .map(|i| {
                let (name, url) = i.split_once(" ← ").unwrap();
                format!("{url} ({name})")
            })
            .collect();
        let reason = release_not_found(&b, "0123456789ab").reason;
        let listed = reason
            .split_once(" for at least one of ")
            .unwrap()
            .1
            .split_once("; it releases")
            .unwrap()
            .0;
        assert_eq!(listed, refusal_items.join(", "));
    }

    /// The sign targets (PROTOCOL.md §13.10, §13.11): a 404 is "cannot sign" (71), policy and
    /// algorithm refusals are 69, protocol disagreements 71, every `sign` refusal 69.
    #[test]
    fn sign_refusals_and_a_404_map_to_their_codes() {
        let f = sign_api_failure(&ApiError::Rejected { status: 404 });
        assert_eq!(
            (f.code, f.reason.as_str()),
            (71, "the server does not support signing")
        );
        assert_eq!(
            sign_api_failure(&ApiError::Rejected { status: 400 }).code,
            71
        );
        assert_eq!(
            sign_api_failure(&ApiError::RateLimited { retry_after: None }).code,
            69
        );
        for r in SignCreateRefusal::ALL {
            let want = match r {
                SignCreateRefusal::Policy | SignCreateRefusal::AlgorithmNotAllowed => 69,
                _ => 71,
            };
            assert_eq!(sign_create_refusal(r).code, want, "{r:?}");
        }
        for r in SignRefusal::ALL {
            assert_eq!(sign_refusal(r).code, 69, "{r:?}");
        }
    }
}

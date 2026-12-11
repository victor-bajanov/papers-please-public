// SPDX-License-Identifier: BUSL-1.1
//! What identifies a device and how strongly it holds its key (PROTOCOL.md §5, design §5.13): the
//! [`Assurance`] levels, the device name rule ([`MAX_DEVICE_NAME`], [`is_device_name`]), and the
//! `deviceId` pattern `^ppd_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$` ([`is_device_id`]).
//!
//! The deviceId's last character class is the canonical final character of an unpadded base64url
//! encoding of 32 bytes. Deriving the id from a key is pp-sign's job (card C6); the binding only
//! checks the form.

/// How strongly the device key is held (design §5.13). Self-reported at enrolment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assurance {
    /// A Secure Enclave key bound to the signed app (phase 4b).
    EnclaveAppBound,
    /// A TPM-held key (later).
    Tpm,
    /// A key in a file or the OS keystore.
    Software,
}

impl Assurance {
    /// Every level, each once.
    pub const ALL: [Assurance; 3] = [
        Assurance::EnclaveAppBound,
        Assurance::Tpm,
        Assurance::Software,
    ];

    /// The wire string: `enclave-app-bound`, `tpm` or `software`.
    pub fn as_str(self) -> &'static str {
        match self {
            Assurance::EnclaveAppBound => "enclave-app-bound",
            Assurance::Tpm => "tpm",
            Assurance::Software => "software",
        }
    }

    /// The level whose wire string is exactly `s`.
    pub fn parse(s: &str) -> Option<Assurance> {
        Self::ALL.into_iter().find(|a| a.as_str() == s)
    }
}

/// Longest device name (PROTOCOL.md §5).
pub const MAX_DEVICE_NAME: usize = 64;

/// `^[A-Za-z0-9._-]+( [A-Za-z0-9._-]+)*$`, at most 64, and no word equal to `with` in any case
/// (PROTOCOL.md §5).
pub fn is_device_name(s: &str) -> bool {
    s.len() <= MAX_DEVICE_NAME
        && !s.is_empty()
        && s.split(' ').all(|w| {
            !w.is_empty()
                && w.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
                && !w.eq_ignore_ascii_case("with")
        })
}

fn is_b64url_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

/// True when `s` has the form of a deviceId.
pub fn is_device_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("ppd_") else {
        return false;
    };
    let b = rest.as_bytes();
    b.len() == 43
        && b[..42].iter().all(|&c| is_b64url_char(c))
        && b"AEIMQUYcgkosw048".contains(&b[42])
}

#[cfg(test)]
mod tests {
    use super::Assurance;

    fn wire(a: Assurance) -> &'static str {
        // Exhaustive: a new variant fails to compile here until its wire string is pinned.
        match a {
            Assurance::EnclaveAppBound => "enclave-app-bound",
            Assurance::Tpm => "tpm",
            Assurance::Software => "software",
        }
    }

    /// The variant after `a`, in declaration order. Exhaustive: a new variant fails to compile
    /// here until it is chained in, and the chain is then checked against `ALL`.
    fn after(a: Assurance) -> Option<Assurance> {
        match a {
            Assurance::EnclaveAppBound => Some(Assurance::Tpm),
            Assurance::Tpm => Some(Assurance::Software),
            Assurance::Software => None,
        }
    }

    #[test]
    fn all_is_every_variant_in_declaration_order() {
        let chain: Vec<Assurance> =
            std::iter::successors(Some(Assurance::EnclaveAppBound), |a| after(*a)).collect();
        assert_eq!(chain, Assurance::ALL, "a variant is missing from ALL");
    }

    #[test]
    fn each_variant_has_its_wire_string() {
        for a in Assurance::ALL {
            assert_eq!(a.as_str(), wire(a));
        }
    }

    #[test]
    fn all_lists_each_variant_once() {
        assert_eq!(
            Assurance::ALL,
            [
                Assurance::EnclaveAppBound,
                Assurance::Tpm,
                Assurance::Software
            ]
        );
        for (i, a) in Assurance::ALL.iter().enumerate() {
            assert!(!Assurance::ALL[i + 1..].contains(a), "{a:?} listed twice");
        }
    }

    #[test]
    fn parse_round_trips_every_variant() {
        for a in Assurance::ALL {
            assert_eq!(Assurance::parse(a.as_str()), Some(a));
        }
    }

    #[test]
    fn parse_accepts_only_the_exact_wire_strings() {
        for s in [
            "Software",
            "",
            "tpm ",
            "enclave_app_bound",
            "ENCLAVE-APP-BOUND",
            " software",
            "software\n",
        ] {
            assert_eq!(Assurance::parse(s), None, "{s:?}");
        }
    }

    #[test]
    fn device_label_refuses_an_unknown_assurance_with_todays_text() {
        let err = crate::display::DeviceLabel::new("x", "hsm").unwrap_err();
        assert_eq!(err, crate::display::DisplayError::BadAssurance);
        assert_eq!(err.code(), "bad_assurance");
        assert_eq!(
            err.to_string(),
            "the assurance level is not enclave-app-bound, tpm or software"
        );
    }
}

// SPDX-License-Identifier: BUSL-1.1
//! pp-sign's `Assurance` is pp-core's: one type, so the level a key states at enrolment and the level the
//! approver is shown cannot drift apart.

fn same(a: pp_sign::Assurance) -> pp_core::display::Assurance {
    a
}

#[test]
fn pp_sign_and_pp_core_share_one_assurance_type() {
    for (a, wire) in [
        (pp_sign::Assurance::EnclaveAppBound, "enclave-app-bound"),
        (pp_sign::Assurance::Tpm, "tpm"),
        (pp_sign::Assurance::Software, "software"),
    ] {
        assert_eq!(same(a).as_str(), wire);
        assert_eq!(pp_core::display::Assurance::parse(wire), Some(same(a)));
    }
}

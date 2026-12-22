// SPDX-License-Identifier: BUSL-1.1
//! `binds::Connection`: pp's own record of the `session-bind@openssh.com` messages on one agent
//! connection (plan SB11, SB28; OpenSSH `ssh-agent.c` `process_ext_session_bind` and
//! `identity_permitted`). The list it hands to a sign request never carries a duplicate session id,
//! which the server refuses outright.

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]

use pp_ssh::binds::{Bind, BindOutcome, BindRefusal, Connection, MAX_BINDS, SignRefusal};

fn bind(n: u8, forwarding: bool) -> Bind {
    Bind {
        host_key: vec![n; 51],
        session_id: vec![n; 32],
        signature: vec![n; 83],
        forwarding,
    }
}

#[test]
fn a_direct_login_has_one_non_forwarding_bind() {
    let mut c = Connection::new();
    assert_eq!(c.login_binds(), Err(SignRefusal::NoBind));
    assert_eq!(c.bind(bind(1, false)), Ok(BindOutcome::Recorded));
    assert_eq!(c.login_binds().unwrap(), &[bind(1, false)]);
}

#[test]
fn a_forwarded_login_has_forwarding_hops_then_one_non_forwarding_bind() {
    let mut c = Connection::new();
    c.bind(bind(1, true)).unwrap();
    // Signing on a forwarding hop is refused (the last bind must not be forwarding).
    assert_eq!(c.login_binds(), Err(SignRefusal::LastForwarding));
    c.bind(bind(2, true)).unwrap();
    c.bind(bind(3, false)).unwrap();
    assert_eq!(
        c.login_binds().unwrap(),
        &[bind(1, true), bind(2, true), bind(3, false)]
    );
}

#[test]
fn a_second_bind_after_a_non_forwarding_one_is_refused_and_fails_the_connection() {
    let mut c = Connection::new();
    c.bind(bind(1, false)).unwrap();
    assert_eq!(c.bind(bind(2, true)), Err(BindRefusal::AfterNonForwarding));
    assert!(c.is_failed());
    assert_eq!(c.login_binds(), Err(SignRefusal::AfterFailure));
}

#[test]
fn an_identical_repeated_bind_is_a_no_op() {
    let mut c = Connection::new();
    c.bind(bind(1, true)).unwrap();
    assert_eq!(c.bind(bind(1, true)), Ok(BindOutcome::AlreadyRecorded));
    c.bind(bind(2, false)).unwrap();
    assert_eq!(c.login_binds().unwrap(), &[bind(1, true), bind(2, false)]);
    assert!(!c.is_failed());
}

#[test]
fn an_identical_repeat_of_a_non_forwarding_bind_is_refused_as_openssh_does() {
    // OpenSSH checks "previous bind was for authentication" before it looks for the session id.
    let mut c = Connection::new();
    c.bind(bind(1, false)).unwrap();
    assert_eq!(c.bind(bind(1, false)), Err(BindRefusal::AfterNonForwarding));
    assert_eq!(c.login_binds(), Err(SignRefusal::AfterFailure));
}

#[test]
fn a_repeated_session_id_with_anything_different_is_refused() {
    let variants: [fn(&mut Bind); 3] = [
        |b| b.host_key[0] ^= 1,
        |b| b.signature[0] ^= 1,
        |b| b.forwarding = !b.forwarding,
    ];
    for change in variants {
        let mut c = Connection::new();
        c.bind(bind(1, true)).unwrap();
        let mut other = bind(1, true);
        change(&mut other);
        assert_eq!(c.bind(other), Err(BindRefusal::SessionIdConflict));
        assert!(c.is_failed());
        assert_eq!(c.login_binds(), Err(SignRefusal::AfterFailure));
        assert_eq!(c.binds(), &[bind(1, true)], "nothing was recorded twice");
    }
}

#[test]
fn a_ninth_bind_is_refused() {
    assert_eq!(MAX_BINDS, 8);
    let mut c = Connection::new();
    for n in 0..8 {
        c.bind(bind(n, true)).unwrap();
    }
    assert_eq!(c.bind(bind(8, false)), Err(BindRefusal::TooMany));
    assert!(c.is_failed());
    assert_eq!(c.binds().len(), 8);
    // Eight binds, the last not forwarding, are fine.
    let mut c = Connection::new();
    for n in 0..7 {
        c.bind(bind(n, true)).unwrap();
    }
    c.bind(bind(7, false)).unwrap();
    assert_eq!(c.login_binds().unwrap().len(), 8);
}

#[test]
fn any_bind_after_a_failure_is_refused_and_signs_after_a_failed_bind_are_refused() {
    let mut c = Connection::new();
    c.bind(bind(1, true)).unwrap();
    c.fail();
    assert!(c.is_failed());
    assert_eq!(c.bind(bind(2, false)), Err(BindRefusal::AfterFailure));
    assert_eq!(c.bind(bind(1, true)), Err(BindRefusal::AfterFailure));
    assert_eq!(c.login_binds(), Err(SignRefusal::AfterFailure));
    // A failure before any bind fails the connection too.
    let mut c = Connection::new();
    c.fail();
    assert_eq!(c.bind(bind(1, false)), Err(BindRefusal::AfterFailure));
    assert_eq!(c.login_binds(), Err(SignRefusal::AfterFailure));
}

#[test]
fn a_bind_outside_the_caps_is_malformed_and_fails_the_connection() {
    let faults: [fn(&mut Bind); 6] = [
        // an empty host signature (the contract's readBinds needs at least one byte)
        |b| b.signature.clear(),
        |b| b.session_id.clear(),
        |b| b.session_id = vec![1; 129],
        |b| b.host_key = vec![1; 4097],
        |b| b.signature = vec![1; 4097],
        |b| b.host_key.clear(),
    ];
    for fault in faults {
        let mut c = Connection::new();
        let mut b = bind(1, false);
        fault(&mut b);
        assert_eq!(c.bind(b), Err(BindRefusal::Malformed));
        assert_eq!(c.login_binds(), Err(SignRefusal::AfterFailure));
    }
}

#[test]
fn may_sign_is_refused_once_the_connection_failed() {
    // An SSHSIG sign needs no bind, but not on a failed connection (SB28).
    let mut c = Connection::new();
    assert_eq!(c.may_sign(), Ok(()));
    c.bind(bind(1, true)).unwrap();
    assert_eq!(c.may_sign(), Ok(()));
    c.fail();
    assert_eq!(c.may_sign(), Err(SignRefusal::AfterFailure));
    let mut c = Connection::new();
    c.bind(bind(1, false)).unwrap();
    let _ = c.bind(bind(2, false));
    assert_eq!(c.may_sign(), Err(SignRefusal::AfterFailure));
}

/// SB28a: a hash-only SSHSIG carries the connection's binds when every one is a forwarding hop
/// (`ssh` binds each channel it forwards that way); none on an unbound connection.
#[test]
fn an_sshsig_carries_the_forwarding_binds_and_is_refused_on_a_login_connection() {
    let mut c = Connection::new();
    assert_eq!(c.sshsig_binds().unwrap(), &[] as &[Bind]);
    c.bind(bind(1, true)).unwrap();
    c.bind(bind(2, true)).unwrap();
    assert_eq!(c.sshsig_binds().unwrap(), &[bind(1, true), bind(2, true)]);
    c.bind(bind(3, false)).unwrap();
    assert_eq!(c.sshsig_binds(), Err(SignRefusal::NotForwarding));
    let mut failed = Connection::new();
    failed.fail();
    assert_eq!(failed.sshsig_binds(), Err(SignRefusal::AfterFailure));
}

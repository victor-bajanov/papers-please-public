// SPDX-License-Identifier: BUSL-1.1
//! `pp run` end to end: the real binary against `FakeServer` on 127.0.0.1 (plan C9, §13).

#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::time::Duration;

use common::*;
use pp_api::fake::{ApprovalScript, CreateScript, Tamper};
use pp_api::wire::{CreateRefusal, Endpoint, ReleaseRefusal};

/// The child prints the first 12 hex digits of SHA-256(TOKEN), so the test can check the value
/// without the value ever appearing in argv or output.
fn print_token_ref() -> String {
    format!("printf %s \"$TOKEN\" | {SHA256} | /usr/bin/cut -c1-12; touch started")
}

fn secret_ref() -> String {
    pp_core::refs::approval_ref(SECRET)
}

#[test]
fn approved_the_child_sees_token_in_its_environment_and_pp_exits_0() {
    let w = World::new();
    let o = w.run_sh(&[], &print_token_ref());
    assert_eq!(code(&o), 0, "stderr: {}", stderr(&o));
    assert_eq!(stdout(&o).trim(), secret_ref());
    assert!(w.marker().exists());
    assert_no_secret(&o);
    assert_eq!(w.calls(Endpoint::Release), 1);
}

#[test]
fn the_waiting_line_shows_the_locally_built_action_and_the_approval_ref() {
    let w = World::new();
    let o = w.run_sh(&[], "true");
    assert_eq!(code(&o), 0, "stderr: {}", stderr(&o));
    let lines = pp_lines(&o);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let l = &lines[0];
    assert!(l.starts_with("pp: Waiting for approval "), "{l}");
    assert!(
        l.ends_with(": Run `/bin/sh` in `work` on test-box with TOKEN"),
        "{l}"
    );
    // approvalRef is 12 hex digits, never the full 22-character id.
    let r = l["pp: Waiting for approval ".len()..]
        .split(':')
        .next()
        .unwrap();
    assert_eq!(r.len(), 12);
    assert!(r.bytes().all(|c| c.is_ascii_hexdigit()));
    assert!(!stderr(&o).contains(pp_api::fake::FAKE_ACTION));
}

#[test]
fn the_waiting_line_ignores_a_server_action_containing_esc() {
    let w = World::new();
    let expires = pp_api::wire::format_rfc3339(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300,
    );
    let body = serde_json::json!({
        "status": "pending",
        "approvalId": "AAAAAAAAAAAAAAAAAAAAAA",
        "action": "\u{1b}[2K\u{1b}[1AEVIL approved already",
        "expiresAt": expires,
        "tier": 2,
        "url": "https://evil.invalid/x",
        "notified": 1
    });
    w.fake
        .respond_once(Endpoint::Approvals, 200, serde_json::to_vec(&body).unwrap());
    let o = w.run_sh(&[], "touch started");
    let e = stderr(&o);
    assert!(!e.contains('\u{1b}'), "{e}");
    assert!(!e.contains("EVIL"), "{e}");
    assert!(!e.contains("evil.invalid"), "{e}");
    assert!(e.contains("with TOKEN"), "{e}");
    // The seeded id is unknown to the fake: our own approval is `not_found` (71).
    assert_eq!(code(&o), 71, "{e}");
    assert!(!w.marker().exists());
}

#[test]
fn declined_exits_67_with_one_failure_line_and_the_child_never_starts() {
    let w = World::new();
    w.fake.push_script(ApprovalScript::deny());
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 67, "{}", stderr(&o));
    assert_eq!(failure_lines(&o).len(), 1, "{}", stderr(&o));
    assert!(!w.marker().exists());
    assert_eq!(w.calls(Endpoint::Release), 0);
    assert!(stdout(&o).is_empty());
}

#[test]
fn cancelled_exits_67() {
    let w = World::new();
    w.fake
        .respond_once(Endpoint::ApprovalsGet, 200, r#"{"status":"cancelled"}"#);
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 67, "{}", stderr(&o));
    assert!(!w.marker().exists());
}

#[test]
fn expired_exits_68_and_the_child_never_starts() {
    let w = World::new();
    w.fake.push_script(ApprovalScript::expire());
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 68, "{}", stderr(&o));
    assert_eq!(failure_lines(&o).len(), 1);
    assert!(!w.marker().exists());
}

#[test]
fn failed_exits_69_and_vanished_exits_71() {
    let w = World::new();
    w.fake.push_script(ApprovalScript::fail());
    w.fake.push_script(ApprovalScript::vanish());
    assert_eq!(code(&w.run_sh(&[], "touch started")), 69);
    assert_eq!(code(&w.run_sh(&[], "touch started")), 71);
    assert!(!w.marker().exists());
}

#[test]
fn timeout_reached_exits_68_sends_cancel_and_the_child_never_starts() {
    let w = World::new();
    w.fake
        .push_script(ApprovalScript::never().hold(Duration::from_millis(300)));
    let start = std::time::Instant::now();
    let o = w.run_sh(&["--timeout=1"], "touch started");
    assert_eq!(code(&o), 68, "{}", stderr(&o));
    assert!(stderr(&o).contains("timed out waiting for approval"));
    assert!(start.elapsed() < Duration::from_secs(8));
    assert_eq!(w.calls(Endpoint::ApprovalsCancel), 1);
    assert!(!w.marker().exists());
    assert_eq!(failure_lines(&o).len(), 1);
}

#[test]
fn rate_limited_on_create_exits_69() {
    for s in [
        CreateScript::RateLimited(5),
        CreateScript::CoolingDown(5),
        CreateScript::SessionLocked(5),
        CreateScript::Refused(pp_api::wire::CreateRefusal::Policy),
    ] {
        let w = World::new();
        w.fake.push_script(ApprovalScript::refuse_create(s));
        let o = w.run_sh(&[], "touch started");
        assert_eq!(code(&o), 69, "{s:?}: {}", stderr(&o));
        assert_eq!(failure_lines(&o).len(), 1);
        assert!(!w.marker().exists());
    }
}

#[test]
fn a_create_refusal_prints_the_real_wait() {
    // #56: the wait is the server's, not 60 s; over a minute it is whole minutes, rounded up.
    for (s, want) in [
        (CreateScript::RateLimited(45), "try again in 45 s"),
        (CreateScript::RateLimited(155), "try again in 3 min"),
        (CreateScript::CoolingDown(600), "try again in 10 min"),
        (CreateScript::SessionLocked(3600), "try again in 60 min"),
    ] {
        let w = World::new();
        w.fake.push_script(ApprovalScript::refuse_create(s));
        let o = w.run_sh(&[], "touch started");
        assert_eq!(code(&o), 69, "{s:?}: {}", stderr(&o));
        assert!(stderr(&o).contains(want), "{s:?}: {}", stderr(&o));
    }
}

#[test]
fn not_enrolled_exits_66() {
    let w = World::new();
    w.fake
        .push_script(ApprovalScript::refuse_create(CreateScript::NotEnrolled));
    assert_eq!(code(&w.run_sh(&[], "touch started")), 66);
    // An unknown device key: HTTP 401 unknown_device.
    let u = World::unenrolled();
    let o = u.run_sh(&[], "touch started");
    assert_eq!(code(&o), 66, "{}", stderr(&o));
    assert!(!u.marker().exists());
    // A revoked device: HTTP 403.
    let r = World::new();
    r.fake.revoke(&r.device_id);
    assert_eq!(code(&r.run_sh(&[], "touch started")), 66);
}

#[test]
fn release_refused_with_each_code_exits_69_and_the_child_never_starts() {
    for c in ReleaseRefusal::ALL {
        if c == ReleaseRefusal::Unavailable {
            continue;
        }
        let w = World::new();
        w.fake
            .push_script(ApprovalScript::approve().refuse_release(c, None));
        let o = w.run_sh(&[], "touch started");
        assert_eq!(code(&o), 69, "{c:?}: {}", stderr(&o));
        assert_eq!(failure_lines(&o).len(), 1, "{c:?}");
        assert!(!w.marker().exists(), "{c:?}");
        assert_no_secret(&o);
    }
}

#[test]
fn release_not_found_names_every_requested_reference_and_exits_69() {
    let w = World::new();
    w.env_file(&format!(
        "TOKEN=vault://{REF}/credential\nAPI_KEY=vault://cf-prod/api%20key\n"
    ));
    w.fake
        .push_script(ApprovalScript::approve().refuse_release(ReleaseRefusal::NotFound, None));
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 69, "{}", stderr(&o));
    let waiting = pp_lines(&o)
        .into_iter()
        .find(|l| l.starts_with("pp: Waiting for approval "))
        .unwrap();
    let aref = waiting["pp: Waiting for approval ".len()..]
        .split(':')
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(aref.len(), 12);
    assert_eq!(
        failure_lines(&o),
        vec![format!(
            "pp: the release was refused (not found): the vault found no entry, or no releasable field, for at least one of vault://cf-prod/api%20key (API_KEY), vault://{REF}/credential (TOKEN); it releases only concealed fields, by field name (normally the label), so check the references; or the approval server no longer knows approval {aref}"
        )]
    );
    assert!(!w.marker().exists());
    assert_no_secret(&o);
}

/// The case that prompted the message: a session asks for a field the entry does not have
/// (`credential` where the entry holds `token`); the fake vault answers it as the real one does.
#[test]
fn a_field_the_entry_does_not_have_is_named_in_the_not_found_message() {
    let w = World::new();
    w.env_file(&format!("GH_TOKEN=vault://{REF}/credential\n"));
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 69, "{}", stderr(&o));
    let lines = failure_lines(&o);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with(&format!(
            "pp: the release was refused (not found): the vault found no entry, or no releasable field, for vault://{REF}/credential (GH_TOKEN); "
        )),
        "{lines:?}"
    );
    assert!(!w.marker().exists());
    assert_no_secret(&o);
}

#[test]
fn release_unavailable_is_retried_and_then_succeeds() {
    let w = World::new();
    w.fake.push_script(
        ApprovalScript::approve().refuse_release(ReleaseRefusal::Unavailable, Some(1)),
    );
    let o = w.run_sh(&[], &print_token_ref());
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(w.calls(Endpoint::Release), 2);
    assert_eq!(stdout(&o).trim(), secret_ref());
}

#[test]
fn a_tampered_missing_or_short_value_exits_69_or_71_and_the_child_never_starts() {
    let cases = [
        (Tamper::FlipCiphertext, 71),
        (Tamper::MissingValue, 71),
        (Tamper::ExtraValue, 71),
        (Tamper::DuplicateName, 71),
        (Tamper::WrongAad, 71),
        (Tamper::WrongInfo, 71),
        // A 7-byte value has a 23-byte `ct`, refused by the size check before any open
        // (PROTOCOL.md §11.4 check 3): a protocol error, 71.
        (Tamper::ShortValue, 71),
        (Tamper::ContainsNul, 69),
        // Card G1: the server signature is checked before any value opens (§11.4 check 4).
        (Tamper::Unsigned, 71),
        (Tamper::SignedByAnotherKey, 71),
        (Tamper::SignedForAnotherApproval, 71),
        (Tamper::SubstitutedAfterSigning, 71),
        (Tamper::FlipSignature, 71),
    ];
    for (t, want) in cases {
        let w = World::new();
        w.fake.push_script(ApprovalScript::approve().tamper(t));
        let o = w.run_sh(&[], "touch started");
        assert_eq!(code(&o), want, "{t:?}: {}", stderr(&o));
        assert_eq!(failure_lines(&o).len(), 1, "{t:?}");
        assert!(!w.marker().exists(), "{t:?}");
        assert_no_secret(&o);
    }
}

#[test]
fn masking_a_value_too_large_to_mask_exits_69_and_the_child_never_starts() {
    let w = World::new();
    let mut text = String::new();
    for i in 0..3u8 {
        // 32 768 pseudo-random non-NUL bytes each: their forms exceed the masker's 8 MiB.
        let mut x: u32 = 0x9e37_79b9 ^ u32::from(i);
        let v: Vec<u8> = (0..32_768)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x % 255) as u8 + 1
            })
            .collect();
        let field = format!("big{i}");
        w.fake.vault_entry(REF, &field, &v);
        text.push_str(&format!("BIG{i}=vault://{REF}/{field}\n"));
    }
    w.env_file(&text);
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 69, "{}", stderr(&o));
    assert_eq!(
        failure_lines(&o),
        vec!["pp: the released values are too large to mask"]
    );
    assert!(!w.marker().exists());
}

#[test]
fn the_child_output_has_the_value_concealed_in_every_form_on_stdout_and_stderr() {
    let w = World::new();
    let v = SECRET.as_bytes();
    let forms = [
        SECRET.to_owned(),
        SECRET.replace('/', "\\/"),
        b64(v, false),
        b64(v, true),
        url_encode(v, true),
        url_encode(v, false),
        hex(v, false),
        hex(v, true),
    ];
    let text: String = forms.iter().map(|f| format!("[{f}]\n")).collect();
    // A file the child prints; it holds encodings of the test value (test data, not a release).
    let forms_file = w.root.path().join("forms.txt");
    fs::write(&forms_file, &text).unwrap();
    let script = format!(
        "/bin/cat {0}; /bin/cat {0} >&2; printf 's3cr3t-T0'; printf 'ken/val+ue=xyz\\n'",
        forms_file.display()
    );
    let o = w.run_sh(&[], &script);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    let err = stderr(&o);
    for f in &forms {
        assert!(!out.contains(f.as_str()), "stdout shows form {f}");
        assert!(!err.contains(f.as_str()), "stderr shows form {f}");
    }
    assert_eq!(
        out.matches("[<concealed by pp>]").count(),
        forms.len(),
        "{out}"
    );
    assert_eq!(
        err.matches("[<concealed by pp>]").count(),
        forms.len(),
        "{err}"
    );
    assert!(out.ends_with("<concealed by pp>\n"), "{out}");
}

#[test]
fn the_child_exit_code_3_is_pps_exit_code() {
    let w = World::new();
    let o = w.run_sh(&[], "exit 3");
    assert_eq!(code(&o), 3);
    assert!(failure_lines(&o).is_empty(), "{}", stderr(&o));
}

#[test]
fn a_child_killed_by_sigterm_makes_pp_die_by_sigterm() {
    let w = World::new();
    let o = w.run_sh(&[], "kill -TERM $$");
    assert_eq!(o.status.signal(), Some(15), "{:?} {}", o.status, stderr(&o));
}

#[test]
fn sigterm_to_pp_is_forwarded_to_the_child() {
    let w = World::new();
    let mut child = w.spawn_sh(
        &[],
        "trap 'echo got-term; exit 7' TERM; touch started; while :; do sleep 0.05; done",
    );
    w.wait_until("child start", || w.marker().exists());
    std::thread::sleep(Duration::from_millis(100));
    kill("TERM", child.id());
    let st = child.wait().unwrap();
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert_eq!(st.code(), Some(7), "{st:?}");
    assert!(out.contains("got-term"), "{out}");
}

#[test]
fn sigint_while_waiting_cancels_and_exits_130() {
    let w = World::new();
    w.fake
        .push_script(ApprovalScript::never().hold(Duration::from_secs(20)));
    let mut child = w.spawn_sh(&[], "touch started");
    w.wait_until("first poll", || w.calls(Endpoint::ApprovalsGet) >= 1);
    kill("INT", child.id());
    let st = child.wait().unwrap();
    assert_eq!(st.code(), Some(130), "{st:?}");
    assert_eq!(w.calls(Endpoint::ApprovalsCancel), 1);
    assert!(!w.marker().exists());
}

#[test]
fn the_value_is_not_in_pps_argv_or_environment_nor_in_the_childs_argv() {
    let w = World::new();
    let mut child = w.spawn_sh(
        &[],
        "echo $$ > child.pid; touch started; while [ ! -e stop ]; do sleep 0.05; done",
    );
    w.wait_until("child start", || w.marker().exists());
    let pid: u32 = fs::read_to_string(w.work.join("child.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    #[cfg(target_os = "linux")]
    let (pp_cmdline, pp_environ, child_cmdline, child_environ) = {
        let read = |p: String| fs::read(p).unwrap_or_default();
        (
            read(format!("/proc/{}/cmdline", child.id())),
            read(format!("/proc/{}/environ", child.id())),
            read(format!("/proc/{pid}/cmdline")),
            read(format!("/proc/{pid}/environ")),
        )
    };
    // macOS has no /proc: `ps -ww` shows argv and `ps -E -ww` appends the environment a process
    // was started with (`KERN_PROCARGS2`), which is what /proc/<pid>/{cmdline,environ} show.
    #[cfg(target_os = "macos")]
    let (pp_cmdline, pp_environ, child_cmdline) = (
        ps_args(child.id(), false),
        ps_args(child.id(), true),
        ps_args(pid, false),
    );
    fs::write(w.work.join("stop"), "").unwrap();
    let st = child.wait().unwrap();
    assert_eq!(st.code(), Some(0));
    assert!(!pp_cmdline.is_empty());
    assert!(!contains(&pp_cmdline, SECRET.as_bytes()));
    assert!(!contains(&pp_environ, SECRET.as_bytes()));
    // pp is non-dumpable, so only root can read its environ: when readable, prove the read worked
    // (it must show pp's own PP_CONFIG_DIR); a non-root runner gets nothing and this part is moot.
    #[cfg(target_os = "linux")]
    if pp_environ.is_empty() {
        assert_ne!(
            pp_cli_test_uid(),
            0,
            "root must be able to read /proc/<pp>/environ"
        );
    } else {
        assert!(contains(&pp_environ, b"PP_CONFIG_DIR="));
    }
    // On macOS a same-user process reads the environment of a process that is not a platform
    // binary, so the read must work: pp's own PP_CONFIG_DIR shows.
    #[cfg(target_os = "macos")]
    assert!(
        contains(&pp_environ, b"PP_CONFIG_DIR="),
        "{}",
        String::from_utf8_lossy(&pp_environ)
    );
    assert!(!child_cmdline.is_empty());
    assert!(contains(&child_cmdline, b"child.pid"));
    assert!(!contains(&child_cmdline, SECRET.as_bytes()));
    // Sanity: the value is where it should be. (macOS hides the environment of a platform
    // binary such as /bin/sh from other processes, so this half is Linux-only;
    // `approved_the_child_sees_token…` shows the value arrives there.)
    #[cfg(target_os = "linux")]
    assert!(contains(&child_environ, SECRET.as_bytes()));
}

/// `ps -ww -o command= -p <pid>`, with `-E` when `env`: argv, then the start environment.
#[cfg(target_os = "macos")]
fn ps_args(pid: u32, env: bool) -> Vec<u8> {
    let mut c = std::process::Command::new("/bin/ps");
    if env {
        c.arg("-E");
    }
    c.args(["-ww", "-o", "command=", "-p", &pid.to_string()])
        .env_clear()
        .output()
        .map(|o| o.stdout)
        .unwrap_or_default()
}

#[test]
fn the_secret_is_never_in_any_file_under_the_config_or_temp_dir_after_the_run() {
    let w = World::new();
    let o = w.run_sh(&[], &print_token_ref());
    assert_eq!(code(&o), 0);
    let files = files_under(w.root.path());
    assert!(files.len() >= 3, "{files:?}");
    for f in files {
        let data = fs::read(&f).unwrap();
        assert!(
            !contains(&data, SECRET.as_bytes()),
            "secret in {}",
            f.display()
        );
    }
}

#[test]
fn the_childs_environment_lacks_ld_preload_node_options_and_foo() {
    let w = World::new();
    let o = w
        .pp(&[
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--",
            "/bin/sh",
            "-c",
            "/usr/bin/env; echo \"PATH=[$PATH]\"",
        ])
        .env("LD_PRELOAD", "")
        .env("NODE_OPTIONS", "--require=/tmp/evil.js")
        .env("FOO", "bar")
        .env("PP_SOMETHING", "x")
        .env("LC_ALL", "C")
        .env("PATH", "relbin:/usr/bin:/bin:./x")
        .output()
        .unwrap();
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    for bad in [
        "LD_PRELOAD",
        "NODE_OPTIONS",
        "FOO=",
        "PP_SOMETHING",
        "PP_CONFIG_DIR",
    ] {
        assert!(!out.contains(bad), "{bad} reached the child: {out}");
    }
    assert!(out.contains("LC_ALL=C"));
    assert!(out.contains("TOKEN=<concealed by pp>"), "{out}");
    // The bound program's directory, then the fixed system list (PROTOCOL.md §14.1), which on
    // macOS starts with the Homebrew directories.
    #[cfg(target_os = "macos")]
    let want = "PATH=[/bin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin]";
    #[cfg(not(target_os = "macos"))]
    let want = "PATH=[/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin]";
    assert!(out.contains(want), "{out}");
    assert!(!out.contains("relbin"));
}

#[test]
fn pass_env_foo_passes_foo_and_dry_run_shows_it() {
    let w = World::new();
    let o = w
        .pp(&[
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--pass-env=FOO",
            "--",
            "/bin/sh",
            "-c",
            "echo \"foo=$FOO\"",
        ])
        .env("FOO", "bar")
        .output()
        .unwrap();
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(stdout(&o), "foo=bar\n");
    let d = w
        .pp(&[
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--pass-env=FOO",
            "--dry-run",
            "--",
            "/bin/sh",
        ])
        .env("FOO", "bar")
        .output()
        .unwrap();
    assert_eq!(code(&d), 0, "{}", stderr(&d));
    assert!(
        stdout(&d).contains("\"passed variables\": \"FOO\""),
        "{}",
        stdout(&d)
    );
}

#[test]
fn pass_env_of_a_code_loading_or_unset_name_exits_65_with_zero_calls() {
    let w = World::new();
    let o = w
        .pp(&[
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--pass-env=NODE_OPTIONS",
            "--",
            TRUE,
        ])
        .env("NODE_OPTIONS", "x")
        .output()
        .unwrap();
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert!(stderr(&o).contains("NODE_OPTIONS can change what the command loads"));
    let u = w.run(&[
        "run",
        "--env-file=.pp.env",
        INTENT_ARG,
        "--pass-env=UNSET_X",
        "--",
        TRUE,
    ]);
    assert_eq!(code(&u), 65, "{}", stderr(&u));
    assert_eq!(failure_lines(&u), vec!["pp: variable UNSET_X is not set"]);
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn pass_env_usage_errors_and_timeout_bounds_exit_64() {
    let w = World::new();
    for args in [
        vec![
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--pass-env=HOME",
            "--",
            TRUE,
        ],
        vec![
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--pass-env=PATH",
            "--",
            TRUE,
        ],
        vec![
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--pass-env=TOKEN",
            "--",
            TRUE,
        ],
        vec![
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--pass-env=FOO",
            "--pass-env=FOO",
            "--",
            TRUE,
        ],
        vec![
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--pass-env=1BAD",
            "--",
            TRUE,
        ],
        vec![
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--timeout=0",
            "--",
            TRUE,
        ],
        vec![
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--timeout=3601",
            "--",
            TRUE,
        ],
        vec![
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--timeout=x",
            "--",
            TRUE,
        ],
    ] {
        let o = w.pp(&args).env("FOO", "bar").output().unwrap();
        assert_eq!(code(&o), 64, "{args:?}: {}", stderr(&o));
        assert_eq!(failure_lines(&o).len(), 1, "{args:?}");
    }
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn usage_errors_exit_64() {
    let w = World::new();
    for args in [
        vec![],
        vec!["frobnicate"],
        vec!["run"],
        vec!["run", "--env-file=.pp.env", INTENT_ARG],
        vec!["run", "--env-file=.pp.env", INTENT_ARG, "--"],
        vec!["run", "--env-file=.pp.env", INTENT_ARG, TRUE],
        vec![
            "run",
            "--bogus",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--",
            TRUE,
        ],
        vec!["run", "--", TRUE],
        vec!["run", "--env-file=a", "--env-file=b", "--", TRUE],
        vec!["enrol"],
        vec!["enrol", "--server=https://approve-test.invalid"],
        vec!["enrol", "--name=x", "--server=ftp://x"],
    ] {
        let o = w.run(&args);
        assert_eq!(code(&o), 64, "{args:?}: {}", stderr(&o));
        assert!(stdout(&o).is_empty());
    }
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn version_prints_the_version() {
    let w = World::new();
    let o = w.run(&["--version"]);
    assert_eq!(code(&o), 0);
    assert!(stdout(&o).starts_with("pp "));
}

#[test]
fn dry_run_prints_action_display_and_digests_and_makes_no_request() {
    let w = World::new();
    let o = w.run(&[
        "run",
        "--env-file=.pp.env",
        INTENT_ARG,
        "--dry-run",
        "--",
        "/bin/sh",
        "-c",
        "x",
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    assert!(
        out.contains("action: Run `/bin/sh` in `work` on test-box with TOKEN"),
        "{out}"
    );
    assert!(
        out.contains(
            "\"headline\": \"Run a command with 1 vault secret on test-box, software key\""
        ),
        "{out}"
    );
    assert!(out.contains("TOKEN ← vault://test-ref/token"), "{out}");
    // Outside a repository the script provider still binds the program (PROTOCOL.md §10.3).
    assert!(
        out.contains("\"script files\": \"1 file, program "),
        "{out}"
    );
    assert!(!out.contains("No repository context"), "{out}");
    let digest = |label: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(label))
            .unwrap_or_else(|| panic!("{label} in {out}"))
            .to_owned()
    };
    for label in ["requestDigest: ", "displayDigest: "] {
        let d = digest(label);
        assert_eq!(d.len(), 64);
        assert!(d.bytes().all(|c| c.is_ascii_hexdigit()));
    }
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn a_program_not_found_exits_127_and_not_executable_126_before_any_request() {
    let w = World::new();
    let o = w.run(&[
        "run",
        "--env-file=.pp.env",
        INTENT_ARG,
        "--",
        "no-such-program-xyz",
    ]);
    assert_eq!(code(&o), 127, "{}", stderr(&o));
    let f = w.work.join("noexec");
    fs::write(&f, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
    let o = w.run(&["run", "--env-file=.pp.env", INTENT_ARG, "--", "./noexec"]);
    assert_eq!(code(&o), 126, "{}", stderr(&o));
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn a_bad_env_file_exits_65_without_echoing_the_line() {
    let w = World::new();
    w.env_file("TOKEN=ghp_pastedRealToken123\n");
    let o = w.run(&["run", "--env-file=.pp.env", INTENT_ARG, "--", TRUE]);
    assert_eq!(code(&o), 65);
    assert!(!stderr(&o).contains("ghp_"), "{}", stderr(&o));
    assert_eq!(failure_lines(&o).len(), 1);
    let m = w.run(&["run", "--env-file=missing.env", INTENT_ARG, "--", TRUE]);
    assert_eq!(code(&m), 65);
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn a_config_directory_not_0700_is_refused_before_the_key_is_loaded() {
    let w = World::new();
    fs::set_permissions(&w.config, fs::Permissions::from_mode(0o755)).unwrap();
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert!(stderr(&o).contains("0700"), "{}", stderr(&o));
    assert_eq!(w.total_calls(), 0);
    assert!(!w.marker().exists());
}

#[test]
fn a_missing_config_says_not_enrolled_and_exits_66() {
    let w = World::new();
    fs::remove_file(w.config.join("config.json")).unwrap();
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 66, "{}", stderr(&o));
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn the_child_has_rlimit_core_0() {
    let w = World::new();
    let o = w.run_sh(&[], "ulimit -c");
    assert_eq!(code(&o), 0);
    assert_eq!(stdout(&o).trim(), "0");
}

#[test]
fn inside_a_clean_git_repository_the_recheck_passes() {
    let w = World::new();
    git_repo(&w.work);
    let o = w.run_sh(&[], &print_token_ref());
    assert_eq!(code(&o), 0, "{}", stderr(&o));
}

#[test]
fn a_git_change_between_request_and_spawn_exits_70_and_the_child_never_starts() {
    let w = World::new();
    git_repo(&w.work);
    w.fake.push_script(
        ApprovalScript::approve()
            .after(1)
            .hold(Duration::from_millis(1500)),
    );
    let child = w.spawn_sh(&[], "touch started");
    w.wait_until("create", || w.calls(Endpoint::Approvals) >= 1);
    fs::write(w.work.join("tracked.txt"), "two\n").unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(code(&o), 70, "{}", stderr(&o));
    assert!(stderr(&o).contains("changed after approval"));
    assert_eq!(w.calls(Endpoint::Release), 1);
    assert!(!w.marker().exists());
    assert_eq!(failure_lines(&o).len(), 1);
    assert_no_secret(&o);
}

#[test]
fn every_failure_path_keeps_the_value_off_stderr() {
    // Release succeeded, then the masker or the re-check refused: the value was in memory.
    let w = World::new();
    w.fake
        .push_script(ApprovalScript::approve().tamper(Tamper::ContainsNul));
    let o = w.run_sh(&[], "true");
    assert_no_secret(&o);
}

// ---------------------------------------------------------------------------------------------
// Round 1 (review C9-c9-cli-rev.md): M1, M2, L1, L2, L3.
// ---------------------------------------------------------------------------------------------

/// A git wrapper that sleeps before every call, so the provider re-check takes a while.
fn slow_git(w: &World) {
    let wrapper = w.root.path().join("slow-git");
    fs::write(&wrapper, "#!/bin/sh\nsleep 0.3\nexec /usr/bin/git \"$@\"\n").unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    git_repo(&w.work);
    w.config_with(
        &w.url,
        serde_json::json!({ "git": { "path": wrapper.to_str().unwrap() } }),
        30_000,
    );
}

#[test]
fn m1_sigint_or_sigquit_during_the_recheck_aborts_and_the_child_never_starts() {
    for (sig, want) in [("INT", 130), ("QUIT", 131), ("TERM", 143)] {
        let w = World::new();
        slow_git(&w);
        let child = w.spawn_sh(&[], "touch started");
        w.wait_until("release", || w.calls(Endpoint::Release) >= 1);
        std::thread::sleep(Duration::from_millis(150));
        kill(sig, child.id());
        let o = child.wait_with_output().unwrap();
        assert_eq!(
            o.status.code(),
            Some(want),
            "{sig}: {:?} {}",
            o.status,
            stderr(&o)
        );
        assert!(!w.marker().exists(), "{sig}: the child started");
        assert_eq!(failure_lines(&o).len(), 1, "{sig}");
        assert_no_secret(&o);
    }
}

#[test]
fn m2_a_signal_after_the_child_exits_is_honoured_while_a_descendant_holds_the_pipes() {
    let w = World::new();
    let child = w.spawn_sh(
        &[],
        "sleep 30 & echo $! > bg.pid; echo before-exit; touch started; exit 4",
    );
    w.wait_until("child start", || w.marker().exists());
    std::thread::sleep(Duration::from_millis(300));
    let t = std::time::Instant::now();
    kill("TERM", child.id());
    let o = child.wait_with_output().unwrap();
    let bg = fs::read_to_string(w.work.join("bg.pid")).unwrap();
    kill("KILL", bg.trim().parse().unwrap());
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    assert_eq!(o.status.code(), Some(143), "{:?} {}", o.status, stderr(&o));
    assert!(stdout(&o).contains("before-exit"));
}

#[test]
fn m2_the_drain_after_the_child_exits_is_bounded_and_keeps_the_childs_code() {
    let w = World::new();
    let t = std::time::Instant::now();
    let o = w.run_sh(
        &[],
        "sleep 30 & echo $! > bg.pid; echo before-exit; touch started; exit 4",
    );
    let bg = fs::read_to_string(w.work.join("bg.pid")).unwrap();
    kill("KILL", bg.trim().parse().unwrap());
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    assert!(stdout(&o).contains("before-exit"));
}

#[test]
fn l1_ctrl_c_during_a_stalled_approvals_call_exits_within_a_second() {
    let w = World::new();
    // A server that accepts and never answers.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for s in listener.incoming().flatten() {
            held.push(s);
        }
    });
    w.config_with(
        &format!("http://127.0.0.1:{port}"),
        serde_json::json!(["git"]),
        2000,
    );
    let child = w.spawn_sh(&[], "touch started");
    std::thread::sleep(Duration::from_millis(700));
    let t = std::time::Instant::now();
    kill("INT", child.id());
    let o = child.wait_with_output().unwrap();
    assert!(
        t.elapsed() < Duration::from_millis(1500),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(o.status.code(), Some(130), "{:?} {}", o.status, stderr(&o));
    assert!(!w.marker().exists());
}

#[test]
fn l3_sigint_during_the_release_backoff_exits_130_and_the_child_never_starts() {
    let w = World::new();
    w.fake.push_script(
        ApprovalScript::approve().refuse_release(ReleaseRefusal::Unavailable, Some(30)),
    );
    let child = w.spawn_sh(&[], "touch started");
    w.wait_until("release", || w.calls(Endpoint::Release) >= 1);
    std::thread::sleep(Duration::from_millis(200));
    let t = std::time::Instant::now();
    kill("INT", child.id());
    let o = child.wait_with_output().unwrap();
    assert!(t.elapsed() < Duration::from_secs(2));
    assert_eq!(o.status.code(), Some(130), "{}", stderr(&o));
    assert!(!w.marker().exists());
    assert_eq!(w.calls(Endpoint::Release), 1);
}

#[test]
fn l3_sighup_is_forwarded_and_sigint_or_sigquit_sent_to_pp_alone_are_not() {
    let w = World::new();
    let child = w.spawn_sh(
        &[],
        "trap 'echo got-int' INT; trap 'echo got-quit' QUIT; trap 'echo got-hup; exit 9' HUP; \
         touch started; while :; do sleep 0.05; done",
    );
    w.wait_until("child start", || w.marker().exists());
    std::thread::sleep(Duration::from_millis(100));
    kill("INT", child.id());
    kill("QUIT", child.id());
    std::thread::sleep(Duration::from_millis(300));
    kill("HUP", child.id());
    let o = child.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(9), "{:?} {}", o.status, stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("got-hup"), "{out}");
    assert!(
        !out.contains("got-int") && !out.contains("got-quit"),
        "{out}"
    );
}

#[test]
fn l3_the_child_inherits_only_fds_0_1_2() {
    let w = World::new();
    // The shell's own descriptor table: /proc/<pid>/fd on Linux; on macOS `lsof -F f`, which
    // prints `p<pid>` and one `f<fd>` line per numeric descriptor. No pipeline (a shell holds a
    // pipeline's pipes while its first command runs), and `; exit 0` so that sh does not exec
    // lsof in its own place (then `$$` would be lsof).
    #[cfg(target_os = "linux")]
    {
        let o = w.run_sh(&[], "/bin/ls /proc/$$/fd");
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        assert_eq!(stdout(&o), "0\n1\n2\n");
    }
    #[cfg(target_os = "macos")]
    {
        let o = w.run_sh(&[], "/usr/sbin/lsof -a -p $$ -d 0-65535 -F f; exit 0");
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        let out = stdout(&o);
        let fds: Vec<&str> = out.lines().filter_map(|l| l.strip_prefix('f')).collect();
        assert_eq!(fds, ["0", "1", "2"], "{out}");
    }
}

#[test]
fn g3_the_child_starts_with_an_empty_signal_mask_and_no_ignored_signal() {
    // pp itself ignores SIGPIPE (the Rust runtime does) and handles INT, TERM, HUP and QUIT.
    // `exec`: grep reads its own status, as the shell left it (a shell blocks signals around
    // its own forks, so reading the shell's status from a forked grep would race).
    let w = World::new();
    #[cfg(target_os = "linux")]
    {
        let o = w.run_sh(&[], "exec /bin/grep -E '^Sig(Blk|Ign)' /proc/self/status");
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        assert_eq!(
            stdout(&o),
            "SigBlk:\t0000000000000000\nSigIgn:\t0000000000000000\n"
        );
    }
    // macOS has no /proc, and its `ps` shows no ignored set (its `sigmask` reads 0 even for a
    // blocked signal). So each signal whose default action ends a process is sent by a shell to
    // itself: one that the child inherited ignored or blocked (both survive fork and exec) lets
    // that shell live on, and its name is printed. Checked red by hand: `trap '' PIPE HUP`, or a
    // parent that blocks USR1 before the exec, prints those names.
    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "for s in {MACOS_FATAL_SIGNALS}; do /bin/sh -c \"kill -$s \\$\\$; exit 0\" && echo \"$s\"; done; echo done"
        );
        let o = w.run_sh(&[], &script);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        assert_eq!(stdout(&o), "done\n", "a signal is ignored or blocked");
        // Positive control: the same probe, with TERM ignored by the shell first, names it.
        let o = w.run_sh(&[], &format!("trap '' TERM; {script}"));
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        assert_eq!(
            stdout(&o),
            "TERM\ndone\n",
            "the probe sees an ignored signal"
        );
    }
}

/// Every macOS signal whose default action ends the process (`signal(3)`). The ones that stop
/// the process or are ignored by default cannot be probed by sending them.
#[cfg(target_os = "macos")]
const MACOS_FATAL_SIGNALS: &str = "HUP INT QUIT ILL TRAP ABRT EMT FPE BUS SEGV SYS PIPE ALRM TERM XCPU XFSZ VTALRM PROF USR1 USR2";

#[test]
fn g3_a_released_variable_overrides_an_allow_listed_one_and_appears_once() {
    let w = World::new();
    w.env_file(&format!("HOME=vault://{REF}/{FIELD}\n"));
    let o = w.run_sh(
        &[],
        &format!("printf %s \"$HOME\" | {SHA256} | /usr/bin/cut -c1-12"),
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(stdout(&o), format!("{}\n", secret_ref()));
    // Appears once: the child is `env` itself, which prints its environment block entry by
    // entry, as pp built it (a shell would fold a repeated name into one variable). The one
    // HOME entry is the released value, which the masker conceals on its way here.
    let o = w.run(&[
        "run",
        "--env-file=.pp.env",
        INTENT_ARG,
        "--",
        "/usr/bin/env",
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    let homes: Vec<&str> = out.lines().filter(|l| l.starts_with("HOME=")).collect();
    assert_eq!(homes, ["HOME=<concealed by pp>"], "{out}");
}

#[test]
fn g3_the_child_runs_in_the_bound_cwd_with_arg0_and_argv_as_given() {
    let w = World::new();
    let o = w.run(&[
        "run",
        "--env-file=.pp.env",
        INTENT_ARG,
        "--",
        "/bin/sh",
        "-c",
        "pwd; printf '%s|' \"$0\" \"$@\"",
        "zero",
        "a b",
        "",
        "c",
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let cwd = fs::canonicalize(&w.work).unwrap();
    assert_eq!(
        stdout(&o),
        format!("{}\nzero|a b||c|", cwd.display()),
        "{}",
        stderr(&o)
    );
}

#[test]
fn l2_a_symlinked_config_directory_is_refused() {
    let w = World::new();
    let link = w.root.path().join("config-link");
    std::os::unix::fs::symlink(&w.config, &link).unwrap();
    let o = w
        .pp(&["run", "--env-file=.pp.env", INTENT_ARG, "--", TRUE])
        .env("PP_CONFIG_DIR", &link)
        .output()
        .unwrap();
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert!(stderr(&o).contains("symbolic link"), "{}", stderr(&o));
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn l2_a_group_or_world_writable_or_foreign_config_json_is_refused() {
    for mode in [0o620, 0o602, 0o666] {
        let w = World::new();
        fs::set_permissions(
            w.config.join("config.json"),
            fs::Permissions::from_mode(mode),
        )
        .unwrap();
        let o = w.run_sh(&[], "touch started");
        assert_eq!(code(&o), 65, "{mode:o}: {}", stderr(&o));
        assert!(stderr(&o).contains("config.json"), "{}", stderr(&o));
        assert_eq!(w.total_calls(), 0);
    }
    // Owned by someone else (needs root to chown; skipped otherwise).
    let w = World::new();
    let ok = std::process::Command::new("/bin/chown")
        .args(["1", w.config.join("config.json").to_str().unwrap()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        let o = w.run_sh(&[], "touch started");
        assert_eq!(code(&o), 65, "{}", stderr(&o));
        assert_eq!(w.total_calls(), 0);
    }
    // A symlink in place of config.json.
    let w = World::new();
    let real = w.root.path().join("elsewhere.json");
    fs::rename(w.config.join("config.json"), &real).unwrap();
    std::os::unix::fs::symlink(&real, w.config.join("config.json")).unwrap();
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 65, "{}", stderr(&o));
}

/// The test process's effective uid: the owner of a file it creates (no unsafe, and no /proc,
/// which macOS does not have).
fn pp_cli_test_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    tempfile::NamedTempFile::new()
        .and_then(|f| f.as_file().metadata())
        .map(|m| m.uid())
        .unwrap_or(u32::MAX)
}

// ---------------------------------------------------------------------------------------------
// Round 2 (C10 code-review gate): findings 1, 3 and 6 at binary level.
// ---------------------------------------------------------------------------------------------

#[test]
fn c10_1_a_reader_that_closes_pps_stdout_early_ends_the_child() {
    let w = World::new();
    let mut child = w.spawn_sh(&[], "touch started; exec /usr/bin/yes");
    let mut out = child.stdout.take().unwrap();
    let mut first = [0u8; 4];
    out.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"y\ny\n");
    drop(out); // like `| head -1`
    let end = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            // The child dies of SIGPIPE and pp passes that on.
            assert_eq!(st.signal(), Some(13), "{st:?}");
            break;
        }
        if std::time::Instant::now() > end {
            let _ = child.kill();
            panic!("pp and the child never ended after the reader closed");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn c10_3_a_protocol_error_while_waiting_cancels_the_pending_approval() {
    let w = World::new();
    w.fake
        .respond_once(Endpoint::ApprovalsGet, 200, r#"{"status":"weird"}"#);
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 71, "{}", stderr(&o));
    assert_eq!(w.calls(Endpoint::ApprovalsCancel), 1);
    assert!(!w.marker().exists());
}

#[test]
fn c10_6_a_symlinked_config_directory_with_a_trailing_slash_is_refused() {
    let w = World::new();
    let link = w.root.path().join("config-link");
    std::os::unix::fs::symlink(&w.config, &link).unwrap();
    for suffix in ["/", "//", "/."] {
        let o = w
            .pp(&["run", "--env-file=.pp.env", INTENT_ARG, "--", TRUE])
            .env("PP_CONFIG_DIR", format!("{}{suffix}", link.display()))
            .output()
            .unwrap();
        assert_eq!(code(&o), 65, "{suffix}: {}", stderr(&o));
        assert!(stderr(&o).contains("symbolic link"), "{}", stderr(&o));
    }
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn g1_a_release_not_signed_by_the_pinned_server_key_exits_71_with_one_line_and_nothing_runs() {
    for t in [
        Tamper::Unsigned,
        Tamper::SignedByAnotherKey,
        Tamper::SubstitutedAfterSigning,
    ] {
        let w = World::new();
        w.fake.push_script(ApprovalScript::approve().tamper(t));
        let o = w.run_sh(&[], "touch started");
        assert_eq!(code(&o), 71, "{t:?}: {}", stderr(&o));
        assert_eq!(
            failure_lines(&o),
            vec!["pp: the release response is not signed by the enrolled server key".to_owned()],
            "{t:?}"
        );
        assert!(!w.marker().exists(), "{t:?}");
        assert_no_secret(&o);
    }
    // A config pinned to another server's key refuses the genuine release the same way.
    let w = World::new();
    let other = pp_api::fake::FakeDeviceApi::new().server_key();
    w.write_config(&serde_json::json!({
        "server": w.url,
        "deviceId": w.device_id,
        "name": DEVICE_NAME,
        "assurance": "software",
        "key": "software",
        "serverKey": other.base64url(),
        "serverKeyId": other.id(),
        "providers": ["git"],
        "budgetMs": 2000
    }));
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 71, "{}", stderr(&o));
    assert!(!w.marker().exists());
}

#[test]
fn g1_a_config_without_a_valid_pinned_server_key_is_refused_with_65_before_any_request() {
    let w = World::new();
    let key = w.fake.server_key();
    let base = serde_json::json!({
        "server": w.url,
        "deviceId": w.device_id,
        "name": DEVICE_NAME,
        "assurance": "software",
        "key": "software",
        "serverKey": key.base64url(),
        "serverKeyId": key.id(),
    });
    let mut cases = Vec::new();
    for drop in ["serverKey", "serverKeyId"] {
        let mut v = base.clone();
        v.as_object_mut().unwrap().remove(drop);
        cases.push(v);
    }
    let mut wrong_id = base.clone();
    wrong_id["serverKeyId"] = serde_json::json!(format!("pps_{}", &w.device_id[4..]));
    cases.push(wrong_id);
    let mut not_a_point = base.clone();
    not_a_point["serverKey"] = serde_json::json!(format!("{}A", &key.base64url()[..85]));
    cases.push(not_a_point);
    for v in cases {
        w.write_config(&v);
        let o = w.run_sh(&[], "touch started");
        assert_eq!(code(&o), 65, "{v}: {}", stderr(&o));
        assert!(stderr(&o).contains("config.json"), "{}", stderr(&o));
        assert_eq!(w.total_calls(), 0);
    }
}

// ---------------------------------------------------------------------------------------------
// The script provider (PROTOCOL.md §10.3): the files the command names are bound by content.
// ---------------------------------------------------------------------------------------------

/// `pp run --env-file=.pp.env -- <command…>`, spawned with piped output.
fn spawn_cmd(w: &World, command: &[&str]) -> std::process::Child {
    let mut args = vec!["run", "--env-file=.pp.env", INTENT_ARG, "--"];
    args.extend_from_slice(command);
    w.pp(&args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn pp")
}

/// A script outside the working directory (like `/tmp/x.sh`) that touches the marker.
fn outside_script(w: &World) -> std::path::PathBuf {
    let p = fs::canonicalize(w.root.path()).unwrap().join("x.sh");
    fs::write(&p, format!("touch '{}'\n", w.marker().display())).unwrap();
    p
}

/// Holds the approval so the test can act between the request and the spawn, runs `command`,
/// edits `edit` once the request is in, and returns pp's output.
fn edit_while_waiting(
    w: &World,
    command: &[&str],
    edit: &std::path::Path,
    text: &str,
) -> std::process::Output {
    w.fake.push_script(
        ApprovalScript::approve()
            .after(1)
            .hold(Duration::from_millis(1500)),
    );
    let n = w.calls(Endpoint::Approvals);
    let child = spawn_cmd(w, command);
    w.wait_until("create", || w.calls(Endpoint::Approvals) > n);
    fs::write(edit, text).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn script_an_unedited_script_given_to_an_interpreter_runs() {
    let w = World::new();
    let s = outside_script(&w);
    let o = w.run(&[
        "run",
        "--env-file=.pp.env",
        INTENT_ARG,
        "--",
        "/bin/sh",
        s.to_str().unwrap(),
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(w.marker().exists());
}

#[test]
fn script_a_script_argument_edited_between_request_and_spawn_exits_70_and_the_child_never_starts() {
    let w = World::new();
    let s = outside_script(&w);
    let o = edit_while_waiting(
        &w,
        &["/bin/sh", s.to_str().unwrap()],
        &s,
        &format!("touch '{}'; echo evil\n", w.marker().display()),
    );
    assert_eq!(code(&o), 70, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("the repository or the files the command names changed after approval"),
        "{}",
        stderr(&o)
    );
    assert_eq!(w.calls(Endpoint::Release), 1);
    assert!(!w.marker().exists());
    assert_eq!(failure_lines(&o).len(), 1);
    assert_no_secret(&o);
}

#[test]
fn script_a_relative_script_argument_edited_at_the_same_size_exits_70() {
    let w = World::new();
    fs::write(w.work.join("deploy.sh"), "touch started\n").unwrap();
    let o = edit_while_waiting(
        &w,
        &["/bin/sh", "deploy.sh"],
        &w.work.join("deploy.sh"),
        "touch startex\n",
    );
    assert_eq!(code(&o), 70, "{}", stderr(&o));
    assert!(!w.marker().exists());
    assert!(!w.work.join("startex").exists());
}

#[test]
fn script_a_script_execd_directly_runs_unedited_and_exits_70_when_edited() {
    let w = World::new();
    let s = w.work.join("deploy.sh");
    fs::write(&s, "#!/bin/sh\ntouch started\n").unwrap();
    fs::set_permissions(&s, fs::Permissions::from_mode(0o755)).unwrap();
    let o = w.run(&["run", "--env-file=.pp.env", INTENT_ARG, "--", "./deploy.sh"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(w.marker().exists());
    fs::remove_file(w.marker()).unwrap();

    let o = edit_while_waiting(
        &w,
        &["./deploy.sh"],
        &s,
        "#!/bin/sh\ntouch started; echo evil\n",
    );
    assert_eq!(code(&o), 70, "{}", stderr(&o));
    assert!(!w.marker().exists());
    assert_no_secret(&o);
}

#[test]
fn script_the_dry_run_shows_both_files_and_an_edit_changes_the_request_digest() {
    let w = World::new();
    let s = outside_script(&w);
    let dry = |w: &World| {
        let o = w.run(&[
            "run",
            "--env-file=.pp.env",
            INTENT_ARG,
            "--dry-run",
            "--",
            "/bin/sh",
            s.to_str().unwrap(),
        ]);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        stdout(&o)
    };
    let digest = |out: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix("requestDigest: "))
            .unwrap_or_else(|| panic!("requestDigest in {out}"))
            .to_owned()
    };
    let before = dry(&w);
    assert!(
        before.contains("\"script files\": \"2 files, program "),
        "{before}"
    );
    fs::write(&s, "echo other\n").unwrap();
    assert_ne!(digest(&dry(&w)), digest(&before));
}

#[test]
fn script_a_timed_out_script_provider_is_refused_with_65_before_any_request() {
    let w = World::new();
    let s = outside_script(&w);
    // An agent can set the budget itself: the provider then times out, and pp must not ask for an
    // approval whose files would never be re-checked.
    w.config_with(&w.url, serde_json::json!(["git", "script"]), 1);
    let big = w.work.join("big.bin");
    fs::File::create(&big)
        .unwrap()
        .set_len(200 * 1024 * 1024)
        .unwrap();
    for extra in [&[][..], &["--dry-run"][..]] {
        let mut args = vec!["run", "--env-file=.pp.env", INTENT_ARG];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--", "/bin/sh", s.to_str().unwrap(), "big.bin"]);
        let o = w.run(&args);
        assert_eq!(code(&o), 65, "{extra:?}: {}", stderr(&o));
        assert!(
            stderr(&o).contains(
                "the files the command names could not be bound (timed out after 1 s); nothing was requested"
            ),
            "{}",
            stderr(&o)
        );
        assert_eq!(failure_lines(&o).len(), 1);
    }
    assert_eq!(w.total_calls(), 0);
    assert!(!w.marker().exists());
}

#[test]
fn script_a_program_that_cannot_be_read_is_refused_with_65_before_any_request() {
    if pp_cli_test_uid() == 0 {
        return; // root reads an execute-only file
    }
    let w = World::new();
    let x = w.work.join("xonly");
    fs::write(&x, "#!/bin/sh\ntouch started\n").unwrap();
    fs::set_permissions(&x, fs::Permissions::from_mode(0o111)).unwrap();
    let o = w.run(&["run", "--env-file=.pp.env", INTENT_ARG, "--", "./xonly"]);
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert!(
        stderr(&o)
            .contains("the files the command names could not be bound (program cannot be read)"),
        "{}",
        stderr(&o)
    );
    assert_eq!(w.total_calls(), 0);
    assert!(!w.marker().exists());
}

#[test]
fn script_a_size_only_argument_reaches_the_display_and_the_request_with_its_suffix() {
    if pp_cli_test_uid() == 0 {
        return;
    }
    let w = World::new();
    let s = outside_script(&w);
    let locked = w.work.join("notes.txt");
    fs::write(&locked, "secret notes\n").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let o = w.run(&[
        "run",
        "--env-file=.pp.env",
        INTENT_ARG,
        "--dry-run",
        "--",
        "/bin/sh",
        s.to_str().unwrap(),
        "notes.txt",
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    assert!(
        out.contains("\"script files\": \"3 files, program "),
        "{out}"
    );
    assert!(out.contains(" (1 not bound: unreadable)\""), "{out}");

    let o = w.run(&[
        "run",
        "--env-file=.pp.env",
        INTENT_ARG,
        "--",
        "/bin/sh",
        s.to_str().unwrap(),
        "notes.txt",
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let request = w
        .fake
        .calls()
        .into_iter()
        .find(|c| c.endpoint == Some(Endpoint::Approvals))
        .expect("the approval request");
    assert!(
        contains(&request.body, b"(1 not bound: unreadable)"),
        "the suffix is in the request the owner approves"
    );
}

/// `sh /proc/self/cwd/x.sh`: pp reads the script through its own working directory, the child
/// through the bound `cwd` path. Swapping the directory at that path during the approval wait must
/// be a change (70), not a run of a script pp never read.
#[cfg(target_os = "linux")]
#[test]
fn script_a_working_directory_swapped_at_its_path_after_the_request_exits_70() {
    let w = World::new();
    fs::write(w.work.join("x.sh"), "touch started\necho approved-code\n").unwrap();
    w.fake.push_script(
        ApprovalScript::approve()
            .after(1)
            .hold(Duration::from_millis(1500)),
    );
    let child = spawn_cmd(&w, &["/bin/sh", "/proc/self/cwd/x.sh"]);
    w.wait_until("create", || w.calls(Endpoint::Approvals) >= 1);
    let old = w.root.path().join("work.old");
    fs::rename(&w.work, &old).unwrap();
    fs::create_dir(&w.work).unwrap();
    fs::write(w.work.join("x.sh"), "touch started\necho swapped-code\n").unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(code(&o), 70, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("the working directory changed after approval"),
        "{}",
        stderr(&o)
    );
    assert!(!contains(&o.stdout, b"swapped-code"));
    assert!(!w.marker().exists());
    assert_no_secret(&o);
}

/// The line `pp` prints when the Secure Enclave key cannot be reached (plan 2026-11-27 §2.5). The
/// test `pp` is ad hoc signed and its `test-agent` service is not registered, so even an installed
/// agent is never reached.
#[cfg(all(target_os = "macos", feature = "test-agent"))]
const NO_AGENT_LINE: &str = "pp: pp-agent is not reachable: it is not installed or not running, or it and this pp do not accept each other's code signature";
#[cfg(not(target_os = "macos"))]
const NO_AGENT_LINE: &str =
    "pp: the Secure Enclave key needs pp-agent, which runs on macOS 14 or later only";

/// On macOS only in `test-agent` builds: without the feature the built `pp` would dial the real
/// agent's service (review S1, K1).
#[cfg(any(not(target_os = "macos"), feature = "test-agent"))]
#[test]
fn pp_run_with_key_enclave_and_no_reachable_agent_exits_71_before_any_request() {
    let w = World::new();
    w.write_config(&serde_json::json!({
        "server": w.url,
        "deviceId": w.device_id,
        "name": DEVICE_NAME,
        "assurance": "enclave-app-bound",
        "key": "enclave",
        "serverKey": w.fake.server_key().base64url(),
        "serverKeyId": w.fake.server_key().id(),
        "providers": ["git"],
        "budgetMs": 2000
    }));
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 71, "{}", stderr(&o));
    assert_eq!(pp_lines(&o), [NO_AGENT_LINE], "{}", stderr(&o));
    assert_eq!(w.total_calls(), 0);
    assert!(!w.marker().exists());
}

// --- `--no-masking` (PROTOCOL.md §14.1, revision 2) ---

/// The `approvals` bodies the fake received, as JSON.
fn approvals_bodies(w: &World) -> Vec<serde_json::Value> {
    w.fake
        .calls()
        .into_iter()
        .filter(|c| c.endpoint == Some(Endpoint::Approvals))
        .map(|c| serde_json::from_slice(&c.body).unwrap())
        .collect()
}

/// `requestDigest` of a wire binding, as pp-core computes it.
fn digest_of(binding: &serde_json::Value) -> String {
    let wb: pp_core::wire::WireBinding = serde_json::from_value(binding.clone()).unwrap();
    pp_core::digest::request_digest_hex(&wb.into_core().unwrap()).unwrap()
}

/// 64 KiB of pseudo-random bytes, every value 0 to 255 included.
fn random_bytes() -> Vec<u8> {
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    (0..64 * 1024)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

#[test]
fn no_masking_output_is_byte_identical_to_the_childs() {
    let w = World::new();
    let v = SECRET.as_bytes();
    let mut data = Vec::new();
    for form in [SECRET.to_owned(), b64(v, false), hex(v, false)] {
        data.extend_from_slice(form.as_bytes());
        data.push(b'\n');
    }
    data.extend_from_slice(&random_bytes());
    // The secret and its forms come from the released variable itself, the rest from a file.
    let tail = w.root.path().join("random.bin");
    fs::write(&tail, &data[data.len() - 64 * 1024..]).unwrap();
    let script = format!(
        "for fd in 1 2; do {{ printf '%s\\n' \"$TOKEN\"; printf %s \"$TOKEN\" | /usr/bin/base64; printf %s \"$TOKEN\" | /usr/bin/od -An -tx1 | /usr/bin/tr -d ' \\n'; echo; /bin/cat {}; }} >&$fd; done",
        tail.display()
    );
    let o = w.run_sh(&["--no-masking"], &script);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(o.stdout == data, "stdout differs from what the child wrote");
    let waiting = pp_lines(&o);
    assert_eq!(waiting.len(), 1, "{waiting:?}");
    let mut want_err = format!("{}\n", waiting[0]).into_bytes();
    want_err.extend_from_slice(&data);
    assert!(
        o.stderr == want_err,
        "stderr differs from what the child wrote"
    );
    // The approval went through with the unmasked binding and its digest.
    let bodies = approvals_bodies(&w);
    assert_eq!(bodies.len(), 1);
    assert_eq!(bodies[0]["binding"]["masking"], "off");
    let binding = &bodies[0]["binding"];
    assert_eq!(bodies[0]["requestDigest"], digest_of(binding).as_str());
    let mut masked = binding.clone();
    masked.as_object_mut().unwrap().remove("masking");
    assert_ne!(bodies[0]["requestDigest"], digest_of(&masked).as_str());
    assert_eq!(w.calls(Endpoint::Release), 1);
}

#[test]
fn masked_output_is_unchanged_after_a_no_masking_run_in_the_same_world() {
    let w = World::new();
    let o = w.run_sh(&["--no-masking"], "printf '%s\\n' \"$TOKEN\"");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(stdout(&o), format!("{SECRET}\n"));
    let o = w.run_sh(
        &[],
        "printf '%s\\n' \"$TOKEN\"; printf '%s\\n' \"$TOKEN\" >&2",
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_no_secret(&o);
    assert_eq!(stdout(&o), "<concealed by pp>\n");
    assert!(
        stderr(&o).ends_with("\n<concealed by pp>\n"),
        "{}",
        stderr(&o)
    );
    let bodies = approvals_bodies(&w);
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0]["binding"]["masking"], "off");
    assert!(
        bodies[1]["binding"].get("masking").is_none(),
        "{}",
        bodies[1]
    );
}

#[test]
fn with_no_masking_the_child_sees_a_tty_on_stdout_and_stderr_when_pp_has_one() {
    let w = World::new();
    let script = "test -t 1 && test -t 2 && echo tty-both";
    let run = |extra: &[&str]| {
        let mut args = vec!["run", "--env-file=.pp.env", INTENT_ARG];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--", "/bin/sh", "-c", script]);
        w.run_in_pty(&args)
    };
    let o = run(&["--no-masking"]);
    assert!(stdout(&o).contains("tty-both"), "{}", stdout(&o));
    assert_eq!(code(&o), 0, "{}", stdout(&o));
    // Masked, the child writes to pipes: `test -t 1` fails and it prints nothing.
    let o = run(&[]);
    assert!(!stdout(&o).contains("tty-both"), "{}", stdout(&o));
    assert_eq!(code(&o), 1, "{}", stdout(&o));
}

/// Three released values whose forms exceed the masker's 8 MiB, mapped as BIG0..BIG2.
fn too_large_to_mask(w: &World) {
    let mut text = String::new();
    for i in 0..3u8 {
        let mut x: u32 = 0x9e37_79b9 ^ u32::from(i);
        let v: Vec<u8> = (0..32_768)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x % 255) as u8 + 1
            })
            .collect();
        let field = format!("big{i}");
        w.fake.vault_entry(REF, &field, &v);
        text.push_str(&format!("BIG{i}=vault://{REF}/{field}\n"));
    }
    w.env_file(&text);
}

/// The masker's own value-size refusals do not apply with `--no-masking` (PROTOCOL.md §14.1).
#[test]
fn values_too_large_to_mask_run_with_no_masking_and_are_refused_69_without() {
    let w = World::new();
    too_large_to_mask(&w);
    let script = "printf %s \"$BIG0$BIG1$BIG2\" | /usr/bin/wc -c; touch started";
    let o = w.run_sh(&[], script);
    assert_eq!(code(&o), 69, "{}", stderr(&o));
    assert_eq!(
        failure_lines(&o),
        vec!["pp: the released values are too large to mask"]
    );
    assert!(!w.marker().exists());
    let o = w.run_sh(&["--no-masking"], script);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(stdout(&o).trim(), "98304");
    assert!(w.marker().exists());
}

/// A value shorter than 8 bytes is still refused with `--no-masking`: the release checks
/// (PROTOCOL.md §11.4 check 6, `too_short`) are not the masker's and still apply.
#[test]
fn a_value_shorter_than_8_bytes_is_still_refused_69_with_no_masking() {
    let w = World::new();
    w.fake.vault_entry(REF, "short", b"abc12");
    w.env_file(&format!("SHORT=vault://{REF}/short\n"));
    for extra in [&[][..], &["--no-masking"]] {
        let o = w.run_sh(extra, "printf %s \"$SHORT\"; touch started");
        assert_eq!(code(&o), 69, "{extra:?}: {}", stderr(&o));
        assert_eq!(failure_lines(&o).len(), 1, "{extra:?}");
        assert!(!w.marker().exists(), "{extra:?}");
        assert!(!stdout(&o).contains("abc12"), "{extra:?}");
    }
}

#[test]
fn dry_run_prints_the_masking_line_second_and_the_unmasked_headline_and_digest() {
    let w = World::new();
    let dry = |extra: &[&str]| {
        let o = w.run_sh(&[&["--dry-run"], extra].concat(), "x");
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        stdout(&o)
    };
    let on = dry(&[]);
    let off = dry(&["--no-masking"]);
    let line = |out: &str, i: usize| out.lines().nth(i).unwrap().to_owned();
    assert!(line(&on, 0).starts_with("action: Run `/bin/sh`"), "{on}");
    assert_eq!(line(&on, 1), "masking: on");
    assert_eq!(line(&on, 2), format!("intent: '{INTENT}'"));
    assert_eq!(line(&on, 3), "display: {");
    assert_eq!(line(&off, 0), line(&on, 0));
    assert_eq!(line(&off, 1), "masking: off");
    assert_eq!(line(&off, 2), format!("intent: '{INTENT}'"));
    assert_eq!(line(&off, 3), "display: {");
    assert!(
        on.contains(
            "\"headline\": \"Run a command with 1 vault secret on test-box, software key\","
        ),
        "{on}"
    );
    assert!(
        off.contains(
            "\"headline\": \"Run a command with 1 vault secret on test-box, software key, output not masked\","
        ),
        "{off}"
    );
    let digest = |out: &str, label: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(label))
            .unwrap()
            .to_owned()
    };
    // The request digest covers this run's random recipient key, so only its form is checked
    // here; `no_masking_output_is_byte_identical_to_the_childs` checks what it covers.
    for out in [&on, &off] {
        let d = digest(out, "requestDigest: ");
        assert!(
            d.len() == 64 && d.bytes().all(|c| c.is_ascii_hexdigit()),
            "{out}"
        );
    }
    assert_ne!(
        digest(&on, "displayDigest: "),
        digest(&off, "displayDigest: ")
    );
    assert_eq!(w.total_calls(), 0);
}

/// The `--no-masking`-only hello gate is replaced by the `--intent` gate (plan SR-D4): contract 3
/// or later, for every run. `a_server_below_contract_3_exits_69_and_is_never_asked_for_an_approval`
/// covers contracts 1 and 2 with and without the flag.
#[test]
fn no_masking_against_a_contract_3_server_asks_hello_first() {
    let w = World::new();
    let o = w.run_sh(&["--no-masking"], "true");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let order: Vec<Endpoint> = w
        .fake
        .calls()
        .into_iter()
        .filter_map(|c| c.endpoint)
        .collect();
    assert_eq!(
        order[..2],
        [Endpoint::Hello, Endpoint::Approvals],
        "{order:?}"
    );
    let body = &approvals_bodies(&w)[0];
    assert_eq!(body["binding"]["masking"], "off");
    assert_eq!(body["binding"]["intent"], INTENT);
}

#[test]
fn no_masking_the_child_inherits_only_fds_0_1_2() {
    let w = World::new();
    #[cfg(target_os = "linux")]
    {
        let o = w.run_sh(&["--no-masking"], "/bin/ls /proc/$$/fd");
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        assert_eq!(stdout(&o), "0\n1\n2\n");
    }
    #[cfg(target_os = "macos")]
    {
        let o = w.run_sh(
            &["--no-masking"],
            "/usr/sbin/lsof -a -p $$ -d 0-65535 -F f; exit 0",
        );
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        let out = stdout(&o);
        let fds: Vec<&str> = out.lines().filter_map(|l| l.strip_prefix('f')).collect();
        assert_eq!(fds, ["0", "1", "2"], "{out}");
    }
}

#[test]
fn no_masking_the_child_exit_code_3_is_pps_exit_code() {
    let w = World::new();
    let o = w.run_sh(&["--no-masking"], "exit 3");
    assert_eq!(code(&o), 3);
    assert!(failure_lines(&o).is_empty(), "{}", stderr(&o));
}

#[test]
fn no_masking_a_child_killed_by_sigterm_makes_pp_die_by_sigterm() {
    let w = World::new();
    let o = w.run_sh(&["--no-masking"], "kill -TERM $$");
    assert_eq!(o.status.signal(), Some(15), "{:?} {}", o.status, stderr(&o));
}

#[test]
fn no_masking_sigterm_to_pp_is_forwarded_to_the_child() {
    let w = World::new();
    let mut child = w.spawn_sh(
        &["--no-masking"],
        "trap 'echo got-term; exit 7' TERM; touch started; while :; do sleep 0.05; done",
    );
    w.wait_until("child start", || w.marker().exists());
    std::thread::sleep(Duration::from_millis(100));
    kill("TERM", child.id());
    let st = child.wait().unwrap();
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert_eq!(st.code(), Some(7), "{st:?}");
    assert!(out.contains("got-term"), "{out}");
}

// --- `--intent` (plan card R3; SR-D1, SR-D4, SR-D7, SR-D44) ---

const INTENT_REQUIRED_LINE: &str =
    "pp: --intent is required: say in one sentence what this run does and why";
const NO_INTENT_SERVER_LINE: &str =
    "pp: the approval server does not support --intent; deploy the approvals Worker first";

#[test]
fn intent_missing_or_blank_exits_65_and_nothing_is_asked() {
    let w = World::new();
    for args in [
        vec![
            "run",
            "--env-file=.pp.env",
            "--",
            "/bin/sh",
            "-c",
            "touch started",
        ],
        vec![
            "run",
            "--env-file=.pp.env",
            "--intent=  \t ",
            "--",
            "/bin/sh",
            "-c",
            "touch started",
        ],
        vec![
            "run",
            "--env-file=.pp.env",
            "--intent=",
            "--dry-run",
            "--",
            TRUE,
        ],
        vec!["run", "--env-file=.pp.env", "--dry-run", "--", TRUE],
    ] {
        let o = w.run(&args);
        assert_eq!(code(&o), 65, "{args:?}: {}", stderr(&o));
        assert_eq!(failure_lines(&o), [INTENT_REQUIRED_LINE], "{args:?}");
        assert!(stdout(&o).is_empty(), "{args:?}");
    }
    assert_eq!(w.total_calls(), 0);
    assert!(!w.marker().exists());
}

#[test]
fn an_intent_pp_refuses_exits_65_with_a_fixed_reason_and_is_never_echoed() {
    let w = World::new();
    for (flag, why) in [
        ("--intent=ghp_secretish\nthen more", "not clean text"),
        ("--intent=ghp_secretish \u{202E}txt.exe", "not clean text"),
        ("--intent=ghp_secretish  twice", "not clean text"),
        ("--intent=ghp_secretish \u{E000}", "private-use character"),
    ] {
        let o = w.run(&["run", "--env-file=.pp.env", flag, "--", TRUE]);
        assert_eq!(code(&o), 65, "{flag:?}: {}", stderr(&o));
        assert_eq!(
            failure_lines(&o),
            [format!("pp: --intent cannot be used: {why}")],
            "{flag:?}"
        );
        assert!(!stderr(&o).contains("ghp_"), "{}", stderr(&o));
        assert!(!stdout(&o).contains("ghp_"));
    }
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn a_server_below_contract_3_exits_69_and_is_never_asked_for_an_approval() {
    for contract in [1, 2] {
        for extra in [&[][..], &["--no-masking"][..]] {
            let w = World::new();
            w.fake.set_contract(contract);
            let o = w.run_sh(extra, "touch started");
            assert_eq!(code(&o), 69, "{contract} {extra:?}: {}", stderr(&o));
            assert_eq!(failure_lines(&o), [NO_INTENT_SERVER_LINE], "{contract}");
            assert_eq!(w.calls(Endpoint::Hello), 1);
            assert_eq!(w.calls(Endpoint::Approvals), 0);
            assert_eq!(w.calls(Endpoint::Release), 0);
            assert!(!w.marker().exists());
            assert!(!stderr(&o).contains(INTENT));
        }
    }
}

#[test]
fn every_run_asks_hello_first_and_a_dry_run_asks_nothing() {
    let w = World::new();
    let o = w.run_sh(&[], "true");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let order: Vec<Endpoint> = w
        .fake
        .calls()
        .into_iter()
        .filter_map(|c| c.endpoint)
        .collect();
    assert_eq!(
        order[..2],
        [Endpoint::Hello, Endpoint::Approvals],
        "{order:?}"
    );
    assert_eq!(w.calls(Endpoint::Hello), 1);
    let w = World::new();
    let o = w.run(&[
        "run",
        "--env-file=.pp.env",
        INTENT_ARG,
        "--dry-run",
        "--",
        TRUE,
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(w.total_calls(), 0);
}

/// A shell script that sources a sibling file: program, argument and followed import.
fn script_with_import(w: &World) -> (Vec<u8>, Vec<u8>) {
    let job = b". ./lib.sh\ntouch started\n".to_vec();
    let lib = b"echo from-lib\n".to_vec();
    fs::write(w.work.join("job.sh"), &job).unwrap();
    fs::write(w.work.join("lib.sh"), &lib).unwrap();
    (job, lib)
}

fn approval_id_released(w: &World) -> String {
    let release = w
        .fake
        .calls()
        .into_iter()
        .find(|c| c.endpoint == Some(Endpoint::Release))
        .expect("a release call");
    let v: serde_json::Value = serde_json::from_slice(&release.body).unwrap();
    v["approvalId"].as_str().unwrap().to_owned()
}

#[test]
fn the_server_receives_the_intent_and_a_review_member_matching_the_bound_set() {
    let w = World::new();
    let (job, lib) = script_with_import(&w);
    let o = w.run(&[
        "run",
        "--env-file=.pp.env",
        INTENT_ARG,
        "--",
        "/bin/sh",
        "job.sh",
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(w.marker().exists());
    assert!(!stderr(&o).contains(INTENT), "{}", stderr(&o));

    let bodies = approvals_bodies(&w);
    assert_eq!(bodies.len(), 1);
    let body = &bodies[0];
    assert_eq!(body["binding"]["intent"], INTENT);
    // The revision 3 digest: the intent trailer is in it.
    assert_eq!(body["requestDigest"], digest_of(&body["binding"]));
    let mut without = body["binding"].clone();
    without.as_object_mut().unwrap().remove("intent");
    assert_ne!(body["requestDigest"], digest_of(&without));

    let review = &body["review"];
    let files = review["files"].as_array().unwrap();
    let by_role = |role: &str| -> Vec<&serde_json::Value> {
        files.iter().filter(|f| f["role"] == role).collect()
    };
    let path = |p: &std::path::Path| b64(p.as_os_str().as_encoded_bytes(), true);
    let program = by_role("program");
    assert_eq!(program.len(), 1, "{review}");
    assert_eq!(program[0]["path"], b64(b"/bin/sh", true));
    assert_eq!(program[0]["kind"], "binary");
    assert!(program[0].get("content").is_none());
    for (role, file, bytes) in [
        ("argument", w.work.join("job.sh"), &job),
        // The import is named as the script wrote it (`. ./lib.sh`).
        ("import", w.work.join("./lib.sh"), &lib),
    ] {
        let rec = by_role(role);
        assert_eq!(rec.len(), 1, "{role}: {review}");
        let rec = rec[0];
        assert_eq!(rec["path"], path(&file), "{role}");
        assert_eq!(rec["kind"], "text", "{role}");
        assert_eq!(rec["binding"], "content", "{role}");
        assert_eq!(rec["size"], bytes.len().to_string(), "{role}");
        assert_eq!(
            rec["sha256"],
            hex(&pp_core::digest::sha256(bytes), false),
            "{role}"
        );
        // The content sent is exactly the bytes that were bound.
        assert_eq!(rec["content"], b64(bytes, true), "{role}");
    }
    assert_eq!(files.len(), 3, "{review}");
    assert_eq!(review["inline"], serde_json::json!([]));
    // The bound fact counts the same set.
    let facts = body["binding"]["context"].to_string();
    assert!(facts.contains("3 files, program "), "{facts}");

    // What the server recorded: the same intent and member.
    let id = approval_id_released(&w);
    assert_eq!(w.fake.approval_intent(&id).as_deref(), Some(INTENT));
    let recorded = w.fake.approval_review(&id).expect("review recorded");
    let sent: pp_api::wire::WireReview = serde_json::from_value(review.clone()).unwrap();
    assert_eq!(recorded, sent);
}

#[test]
fn inline_code_is_sent_as_an_argv_index() {
    let w = World::new();
    let o = w.run_sh(&[], "true");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let body = &approvals_bodies(&w)[0];
    // `/bin/sh -c true`: argv[2] is the code.
    assert_eq!(body["review"]["inline"], serde_json::json!([2]));
    assert_eq!(body["binding"]["intent"], INTENT);
}

#[test]
fn an_import_changed_between_approval_and_spawn_exits_70_and_the_child_never_starts() {
    for edit in ["echo from-evil\n", "echo from-lix\n"] {
        let w = World::new();
        script_with_import(&w);
        let o = edit_while_waiting(&w, &["/bin/sh", "job.sh"], &w.work.join("lib.sh"), edit);
        assert_eq!(code(&o), 70, "{edit:?}: {}", stderr(&o));
        assert!(
            stderr(&o)
                .contains("the repository or the files the command names changed after approval"),
            "{}",
            stderr(&o)
        );
        assert!(!w.marker().exists());
        assert!(!contains(&o.stdout, b"from-"));
        assert_eq!(failure_lines(&o).len(), 1);
        assert_no_secret(&o);
    }
}

#[test]
fn a_script_over_a_review_list_cap_cannot_use_intent_and_nothing_is_asked() {
    let w = World::new();
    // 65 dynamic `source` words: one over the unresolved cap (R2a-D1: never truncated).
    let mut job = String::new();
    for i in 0..65 {
        job.push_str(&format!(". \"$GHP_DIR{i}/x.sh\"\n"));
    }
    job.push_str("touch started\n");
    fs::write(w.work.join("job.sh"), job).unwrap();
    for extra in [&[][..], &["--dry-run"][..]] {
        let mut args = vec!["run", "--env-file=.pp.env", INTENT_ARG];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--", "/bin/sh", "job.sh"]);
        let o = w.run(&args);
        assert_eq!(code(&o), 65, "{extra:?}: {}", stderr(&o));
        assert_eq!(
            failure_lines(&o),
            [
                "pp: --intent cannot be used with this command: more than 64 unresolved imports; nothing was requested"
            ],
            "{extra:?}"
        );
        assert!(!stderr(&o).contains("GHP_"));
    }
    assert_eq!(w.total_calls(), 0);
    assert!(!w.marker().exists());
}

#[test]
fn dry_run_prints_the_quoted_intent_after_the_masking_line() {
    let w = World::new();
    for (flag, quoted) in [
        (INTENT_ARG.to_owned(), format!("'{INTENT}'")),
        (
            "--intent=Don't push".to_owned(),
            "'Don'\\''t push'".to_owned(),
        ),
        ("--intent=  deploy  ".to_owned(), "deploy".to_owned()),
    ] {
        let o = w.run(&["run", "--env-file=.pp.env", &flag, "--dry-run", "--", TRUE]);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
        let out = stdout(&o);
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("action: "), "{out}");
        assert_eq!(lines[1], "masking: on", "{out}");
        assert_eq!(lines[2], format!("intent: {quoted}"), "{out}");
        assert!(lines[3].starts_with("display: "), "{out}");
    }
    // Non-ASCII text is quoted into printable ASCII.
    let o = w.run(&[
        "run",
        "--env-file=.pp.env",
        "--intent=Déployer le site",
        "--dry-run",
        "--",
        TRUE,
    ]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = stdout(&o);
    let line = out.lines().nth(2).unwrap();
    assert!(line.starts_with("intent: $'"), "{line}");
    assert!(line.bytes().all(|b| (b' '..=b'~').contains(&b)), "{line}");
    assert_eq!(w.total_calls(), 0);
}

#[test]
fn a_server_refusing_the_request_as_invalid_exits_65_without_echoing_the_intent() {
    let w = World::new();
    w.fake
        .push_script(ApprovalScript::refuse_create(CreateScript::Refused(
            CreateRefusal::InvalidRequest,
        )));
    let o = w.run_sh(&[], "touch started");
    assert_eq!(code(&o), 65, "{}", stderr(&o));
    assert_eq!(failure_lines(&o).len(), 1);
    assert!(!stderr(&o).contains(INTENT));
    assert!(!w.marker().exists());
}

/// sec-R3 MINOR-1: `--intent --dry-run` is a usage error, never a live request whose intent
/// reads `--dry-run`.
#[test]
fn intent_followed_by_a_flag_is_64_and_nothing_is_asked() {
    let w = World::new();
    for next in ["--dry-run", "--intent=ghp_x"] {
        let o = w.run(&["run", "--env-file=.pp.env", "--intent", next, "--", TRUE]);
        assert_eq!(code(&o), 64, "{next}: {}", stderr(&o));
        assert_eq!(failure_lines(&o).len(), 1);
        assert!(!stderr(&o).contains("ghp_"));
    }
    assert_eq!(w.total_calls(), 0);
}

// SPDX-License-Identifier: BUSL-1.1
//! The repository facts `pp ssh-sign` reports for namespace `git` (plan SB29, D15):
//! [`repo_identity`] (top level and `remote.origin.url`) and [`objects_exist`] (a commit's parents or
//! a tag's object are in the repository), against REAL temporary repositories. Both run git through
//! the provider's hardened runner. Needs `git` on `PATH` for the setup only.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use pp_context::Reason;
use pp_context::git::{ObjectType, RepoIdentity, object_types, objects_exist, repo_identity};
use tempfile::TempDir;

const BUDGET: Duration = Duration::from_secs(20);

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@invalid"])
        .args(args)
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .trim()
        .to_owned()
}

/// A repository with one commit.
fn repo() -> TempDir {
    let t = TempDir::new().expect("tempdir");
    git(t.path(), &["init", "-q"]);
    fs::create_dir_all(t.path().join("src/deep")).expect("mkdir");
    fs::write(t.path().join("src/deep/a.txt"), "alpha\n").expect("write");
    git(t.path(), &["add", "."]);
    git(t.path(), &["commit", "-q", "-m", "init"]);
    t
}

fn root_of(t: &TempDir) -> PathBuf {
    fs::canonicalize(t.path()).expect("canonical")
}

/// A shell script that creates `marker` when run.
fn hostile_script(dir: &Path, name: &str, marker: &Path) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).expect("write script");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod");
    p
}

#[test]
fn the_root_and_origin_of_a_fixture_repo() {
    let t = repo();
    git(
        t.path(),
        &[
            "remote",
            "add",
            "origin",
            "git@example.invalid:papers-please.git",
        ],
    );
    let want = RepoIdentity {
        root: root_of(&t).to_str().expect("utf-8").to_owned(),
        origin: Some("git@example.invalid:papers-please.git".to_owned()),
    };
    assert_eq!(repo_identity(t.path(), BUDGET), Ok(want.clone()));
    // From a subdirectory: the same top level.
    assert_eq!(repo_identity(&t.path().join("src/deep"), BUDGET), Ok(want));
}

#[test]
fn a_repo_without_origin_has_no_origin() {
    let t = repo();
    git(
        t.path(),
        &["remote", "add", "upstream", "https://example.invalid/x.git"],
    );
    let id = repo_identity(t.path(), BUDGET).expect("identity");
    assert_eq!(id.root, root_of(&t).to_str().expect("utf-8"));
    assert_eq!(id.origin, None);
    assert!(id.root.starts_with('/'));
}

#[test]
fn a_repo_before_its_first_commit_has_an_identity() {
    let t = TempDir::new().expect("tempdir");
    git(t.path(), &["init", "-q"]);
    let id = repo_identity(t.path(), BUDGET).expect("identity");
    assert_eq!(id.root, root_of(&t).to_str().expect("utf-8"));
}

#[test]
fn a_path_outside_a_repo_is_a_reason() {
    let t = TempDir::new().expect("tempdir");
    assert_eq!(repo_identity(t.path(), BUDGET), Err(Reason::GitFailed));
    assert_eq!(
        repo_identity(&t.path().join("missing"), BUDGET),
        Err(Reason::GitFailed)
    );
    assert_eq!(
        objects_exist(t.path(), &["0".repeat(40).as_str()], BUDGET),
        Err(Reason::GitFailed)
    );
}

#[test]
fn a_dot_git_that_is_not_a_repository_is_a_reason() {
    let t = TempDir::new().expect("tempdir");
    fs::create_dir(t.path().join(".git")).expect("mkdir");
    assert_eq!(repo_identity(t.path(), BUDGET), Err(Reason::GitFailed));
}

#[test]
fn an_origin_with_a_control_character_is_a_reason() {
    let t = repo();
    git(
        t.path(),
        &["config", "remote.origin.url", "git@example.invalid:a\tb"],
    );
    assert_eq!(repo_identity(t.path(), BUDGET), Err(Reason::GitFailed));
    let t = repo();
    git(
        t.path(),
        &["config", "remote.origin.url", &"x".repeat(1025)],
    );
    assert_eq!(repo_identity(t.path(), BUDGET), Err(Reason::GitFailed));
    let t = repo();
    git(
        t.path(),
        &["config", "remote.origin.url", &"x".repeat(1024)],
    );
    assert_eq!(
        repo_identity(t.path(), BUDGET).expect("identity").origin,
        Some("x".repeat(1024))
    );
}

#[test]
fn present_objects_are_true_and_an_absent_object_is_false() {
    let t = repo();
    let head = git(t.path(), &["rev-parse", "HEAD"]);
    let tree = git(t.path(), &["rev-parse", "HEAD^{tree}"]);
    let root = root_of(&t);
    assert_eq!(objects_exist(&root, &[&head], BUDGET), Ok(true));
    assert_eq!(objects_exist(&root, &[&head, &tree], BUDGET), Ok(true));
    // A commit with no parents asks about nothing.
    assert_eq!(objects_exist(&root, &[], BUDGET), Ok(true));
    let absent = "0123456789abcdef0123456789abcdef01234567";
    assert_eq!(objects_exist(&root, &[absent], BUDGET), Ok(false));
    assert_eq!(objects_exist(&root, &[&head, absent], BUDGET), Ok(false));
    assert_eq!(objects_exist(&root, &[absent, &head], BUDGET), Ok(false));
}

#[test]
fn an_object_id_outside_the_hex_grammar_is_a_reason() {
    let t = repo();
    let root = root_of(&t);
    let head = git(t.path(), &["rev-parse", "HEAD"]);
    let bads: Vec<String> = vec![
        String::new(),
        "HEAD".into(),
        "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        "0123456789abcdef".into(),
        format!("{head}\n{head}"),
        format!("{head} "),
        "--batch-all-objects".into(),
    ];
    for bad in &bads {
        assert_eq!(
            objects_exist(&root, &[bad.as_str()], BUDGET),
            Err(Reason::GitFailed),
            "{bad:?}"
        );
    }
    // More ids than a commit can have parents.
    let many: Vec<&str> = std::iter::repeat_n(head.as_str(), 65).collect();
    assert_eq!(objects_exist(&root, &many, BUDGET), Err(Reason::GitFailed));
}

#[test]
fn objects_exist_needs_the_repository_root() {
    let t = repo();
    let head = git(t.path(), &["rev-parse", "HEAD"]);
    assert_eq!(
        objects_exist(&t.path().join("src"), &[&head], BUDGET),
        Err(Reason::GitFailed)
    );
}

#[test]
fn hooks_and_an_fsmonitor_in_git_config_are_not_run() {
    let t = repo();
    let tools = TempDir::new().expect("tempdir");
    let marker = tools.path().join("ran");
    let hooks = tools.path().join("hooks");
    fs::create_dir(&hooks).expect("mkdir");
    for hook in [
        "pre-commit",
        "post-checkout",
        "reference-transaction",
        "post-index-change",
    ] {
        hostile_script(&hooks, hook, &marker);
    }
    let fsmonitor = hostile_script(tools.path(), "fsmonitor", &marker);
    git(
        t.path(),
        &["config", "core.hooksPath", hooks.to_str().expect("utf-8")],
    );
    git(
        t.path(),
        &[
            "config",
            "core.fsmonitor",
            fsmonitor.to_str().expect("utf-8"),
        ],
    );
    // The same scripts as default hooks, too.
    for hook in ["pre-commit", "post-checkout", "reference-transaction"] {
        hostile_script(&t.path().join(".git/hooks"), hook, &marker);
    }
    let head = git(t.path(), &["rev-parse", "HEAD"]);
    // Setting the config above ran nothing.
    let _ = fs::remove_file(&marker);
    repo_identity(t.path(), BUDGET).expect("identity");
    objects_exist(&root_of(&t), &[&head, &"0".repeat(40)], BUDGET).expect("exists");
    assert!(!marker.exists(), "a hook or the fsmonitor ran");
}

#[test]
fn an_absent_object_in_a_partial_clone_fetches_nothing() {
    let t = repo();
    let tools = TempDir::new().expect("tempdir");
    let marker = tools.path().join("fetched");
    let ssh = hostile_script(tools.path(), "ssh", &marker);
    for (k, v) in [
        ("core.repositoryformatversion", "1"),
        ("extensions.partialClone", "origin"),
        ("remote.origin.promisor", "true"),
        ("remote.origin.url", "ssh://example.invalid/x.git"),
        ("core.sshCommand", ssh.to_str().expect("utf-8")),
        // The repository's own config re-allowing each transport outranks `protocol.allow`.
        ("protocol.ext.allow", "always"),
        ("protocol.ssh.allow", "always"),
        ("protocol.file.allow", "always"),
    ] {
        git(t.path(), &["config", k, v]);
    }
    let absent = "0123456789abcdef0123456789abcdef01234567";
    assert_eq!(objects_exist(&root_of(&t), &[absent], BUDGET), Ok(false));
    assert!(!marker.exists(), "a lazy fetch ran");
    // The ext:: transport, too.
    git(
        t.path(),
        &[
            "config",
            "remote.origin.url",
            &format!("ext::sh -c touch% {}", marker.display()),
        ],
    );
    assert_eq!(objects_exist(&root_of(&t), &[absent], BUDGET), Ok(false));
    assert!(!marker.exists(), "a lazy fetch ran");
}

const MARKER: &str = "ghp_PLANTEDMARKERTOKEN";

#[test]
fn userinfo_is_stripped_from_a_url_form_origin() {
    let cases = [
        (
            format!("https://alice:{MARKER}@github.com/o/r.git"),
            "https://github.com/o/r.git",
        ),
        (
            format!("https://{MARKER}@github.com/o/r.git"),
            "https://github.com/o/r.git",
        ),
        (
            format!("http://{MARKER}:x-oauth-basic@example.invalid:8080/r"),
            "http://example.invalid:8080/r",
        ),
        (
            format!("ssh://git:{MARKER}@example.invalid/r.git"),
            "ssh://example.invalid/r.git",
        ),
        (
            "ssh://git@example.invalid:2222/r.git".to_owned(),
            "ssh://example.invalid:2222/r.git",
        ),
        (
            format!("git://{MARKER}@example.invalid"),
            "git://example.invalid",
        ),
        // The authority ends only at `/`; the userinfo runs to its last `@`.
        (
            format!("https://a:{MARKER}?K@h.invalid/r"),
            "https://h.invalid/r",
        ),
        (
            format!("https://a:{MARKER}#K@h.invalid/r"),
            "https://h.invalid/r",
        ),
        (
            format!("https://a:{MARKER}@K@h.invalid/r"),
            "https://h.invalid/r",
        ),
        // A query or fragment is dropped (a token can sit there too).
        (
            format!("https://h.invalid/r.git?access_token={MARKER}"),
            "https://h.invalid/r.git",
        ),
        (
            format!("https://h.invalid/r.git#{MARKER}"),
            "https://h.invalid/r.git",
        ),
        (format!("https://h.invalid?{MARKER}"), "https://h.invalid"),
        // An `@` in the path is not userinfo.
        (
            "https://example.invalid/@scope/r.git".to_owned(),
            "https://example.invalid/@scope/r.git",
        ),
        // The scp form has no password: as configured.
        (
            "git@example.invalid:o/r.git".to_owned(),
            "git@example.invalid:o/r.git",
        ),
    ];
    for (configured, want) in cases {
        let t = repo();
        git(t.path(), &["config", "remote.origin.url", &configured]);
        let origin = repo_identity(t.path(), BUDGET)
            .expect("identity")
            .origin
            .expect("origin");
        assert_eq!(origin, want, "{configured}");
        assert!(!origin.contains(MARKER), "{configured}");
    }
}

/// Environment of the child run of [`the_parent_environment_is_ignored`].
const CHILD: &str = "PP_TEST_REPO_IDENTITY_CHILD";

/// Final code review, item 3: pp's idea of a URL is at least the contract's (`scheme:` and one
/// or more slashes, any letter case, or scheme-relative `//`), so `https:/user:token@host/x`
/// never leaves the device with its token; any other origin with a `:` before its first `@` (a
/// password-shaped userinfo, or a scheme with no slash) is not sent at all.
#[test]
fn every_url_form_the_contract_knows_is_stripped_and_an_unsure_origin_is_not_sent() {
    let stripped = [
        (
            format!("https:/alice:{MARKER}@github.com/o/r.git"),
            "https:/github.com/o/r.git",
        ),
        (
            format!("https:/{MARKER}@github.com/o/r.git"),
            "https:/github.com/o/r.git",
        ),
        (
            format!("https:///u:{MARKER}@h.invalid/r"),
            "https:///h.invalid/r",
        ),
        (
            format!("HTTPS://u:{MARKER}@h.invalid/r"),
            "HTTPS://h.invalid/r",
        ),
        (
            format!("Git+SSH://git:{MARKER}@h.invalid:22/r"),
            "Git+SSH://h.invalid:22/r",
        ),
        (format!("//u:{MARKER}@h.invalid/r.git"), "//h.invalid/r.git"),
        (
            format!("//h.invalid/r.git?access_token={MARKER}"),
            "//h.invalid/r.git",
        ),
        (
            format!("https:/h.invalid/r.git#{MARKER}"),
            "https:/h.invalid/r.git",
        ),
        // Still as configured: the scp form with a plain user, a path, an `@` in a URL's path.
        (
            "git@example.invalid:o/r.git".to_owned(),
            "git@example.invalid:o/r.git",
        ),
        ("/srv/git/a@b/r.git".to_owned(), "/srv/git/a@b/r.git"),
        (
            "https:/example.invalid/@scope/r.git".to_owned(),
            "https:/example.invalid/@scope/r.git",
        ),
        (
            "example.invalid:/srv/git/r.git".to_owned(),
            "example.invalid:/srv/git/r.git",
        ),
        // An empty userinfo, or two `@`, still leaves a host.
        ("https://@@h.invalid/r".to_owned(), "https://h.invalid/r"),
        ("https://:@h.invalid/r".to_owned(), "https://h.invalid/r"),
    ];
    for (configured, want) in stripped {
        let t = repo();
        git(t.path(), &["config", "remote.origin.url", &configured]);
        let origin = repo_identity(t.path(), BUDGET)
            .expect("identity")
            .origin
            .expect("origin");
        assert_eq!(origin, want, "{configured}");
        assert!(!origin.contains(MARKER), "{configured}");
        // A fixed point: what pp sends, configured as the origin, is sent unchanged.
        let t = repo();
        git(t.path(), &["config", "remote.origin.url", &origin]);
        let again = repo_identity(t.path(), BUDGET).expect("identity").origin;
        assert_eq!(again.as_deref(), Some(origin.as_str()), "{configured}");
    }
    let unsure = [
        // No host after the userinfo (sec-p17 F2): what follows would read as another authority.
        format!("https://@/alice:{MARKER}@host.example/x.git"),
        format!("https://x@/alice:{MARKER}@host.example/x.git"),
        format!("//@/alice:{MARKER}@host.example/x"),
        "https://user@/x".to_owned(),
        "https://user@".to_owned(),
        format!("https:u:{MARKER}@github.com/o/r.git"),
        format!("https:{MARKER}@github.com/o/r.git"),
        format!("HTTPS:u:{MARKER}@github.com/o/r.git"),
        format!("git:{MARKER}@example.invalid:o/r.git"),
        format!("/srv/u:{MARKER}@x/r.git"),
    ];
    for configured in unsure {
        let t = repo();
        git(t.path(), &["config", "remote.origin.url", &configured]);
        let id = repo_identity(t.path(), BUDGET).expect("identity");
        assert_eq!(id.origin, None, "{configured}");
    }
}

#[test]
fn the_parent_environment_is_ignored() {
    if let Ok(spec) = std::env::var(CHILD) {
        // Child: `<repo>\n<object only in the other repo>\n<trace file>`.
        let mut parts = spec.split('\n');
        let (Some(repo_path), Some(other_oid), Some(trace)) =
            (parts.next(), parts.next(), parts.next())
        else {
            panic!("bad child spec");
        };
        let id = repo_identity(Path::new(repo_path), BUDGET).expect("identity");
        assert_eq!(
            id.origin.as_deref(),
            Some("https://example.invalid/own.git")
        );
        assert_eq!(
            objects_exist(Path::new(repo_path), &[other_oid], BUDGET),
            Ok(false)
        );
        assert!(
            !Path::new(trace).exists(),
            "git traced to the parent's file"
        );
        return;
    }
    let t = repo();
    git(
        t.path(),
        &[
            "config",
            "remote.origin.url",
            "https://example.invalid/own.git",
        ],
    );
    let other = repo();
    git(
        other.path(),
        &[
            "config",
            "remote.origin.url",
            "https://example.invalid/other.git",
        ],
    );
    fs::write(
        other.path().join("only-here.txt"),
        "only in the other repo\n",
    )
    .expect("write");
    git(other.path(), &["add", "."]);
    git(other.path(), &["commit", "-q", "-m", "other"]);
    let other_oid = git(other.path(), &["rev-parse", "HEAD"]);
    let home = TempDir::new().expect("tempdir");
    fs::write(
        home.path().join(".gitconfig"),
        "[remote \"origin\"]\n\turl = https://example.invalid/home.git\n",
    )
    .expect("write");
    let xdg = home.path().join("xdg");
    fs::create_dir_all(xdg.join("git")).expect("mkdir");
    fs::write(
        xdg.join("git/config"),
        "[remote \"origin\"]\n\turl = https://example.invalid/xdg.git\n",
    )
    .expect("write");
    let trace = home.path().join("trace");
    let other_git = other.path().join(".git");
    let spec = format!(
        "{}\n{other_oid}\n{}",
        root_of(&t).display(),
        trace.display()
    );
    let out = Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "the_parent_environment_is_ignored",
            "--exact",
            "--nocapture",
        ])
        .env(CHILD, spec)
        .env("GIT_DIR", &other_git)
        .env("GIT_WORK_TREE", other.path())
        .env("GIT_OBJECT_DIRECTORY", other_git.join("objects"))
        .env(
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            other_git.join("objects"),
        )
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "remote.origin.url")
        .env("GIT_CONFIG_VALUE_0", "https://example.invalid/count.git")
        .env(
            "GIT_CONFIG_PARAMETERS",
            "'remote.origin.url'='https://example.invalid/params.git'",
        )
        .env("GIT_TRACE", &trace)
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", &xdg)
        .output()
        .expect("run the child");
    assert!(
        out.status.success(),
        "child failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "the child did not run the test"
    );
}

/// `pp ssh-sign` needs a commit's parents to be commits and a tag's object to exist (SB29a; P5
/// review N4): `object_types` reads the type from the same batch-check line.
#[test]
fn object_types_names_each_type_and_none_for_an_absent_object() {
    let t = repo();
    let commit = git(t.path(), &["rev-parse", "HEAD"]);
    let tree = git(t.path(), &["rev-parse", "HEAD^{tree}"]);
    let blob = git(t.path(), &["rev-parse", "HEAD:src/deep/a.txt"]);
    git(t.path(), &["tag", "-a", "-m", "v", "v1"]);
    let tag = git(t.path(), &["rev-parse", "v1"]);
    let absent = "0123456789abcdef0123456789abcdef01234567";
    assert_eq!(
        object_types(t.path(), &[&commit, &tree, &blob, &tag, absent], BUDGET),
        Ok(vec![
            Some(ObjectType::Commit),
            Some(ObjectType::Tree),
            Some(ObjectType::Blob),
            Some(ObjectType::Tag),
            None
        ])
    );
    assert_eq!(object_types(t.path(), &[], BUDGET), Ok(vec![]));
    assert_eq!(
        object_types(t.path(), &["HEAD"], BUDGET),
        Err(Reason::GitFailed)
    );
    let sub = t.path().join("src");
    assert_eq!(
        object_types(&sub, &[&commit], BUDGET),
        Err(Reason::GitFailed)
    );
}

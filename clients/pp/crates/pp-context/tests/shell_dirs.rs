// SPDX-License-Identifier: BUSL-1.1
//! `cd` in a script is resolved, not only listed: a path after it is followed in the directory
//! the shell is in. A script the strict reader does not wholly understand keeps the old, noisier
//! listing. And glob-only `case` patterns are not commands.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use pp_context::Request;
use pp_context::imports::{
    Candidate, Entry, FollowResult, RealFs, Root, Why, follow_with, import_candidates,
};
use pp_context::lang::Language;
use pp_context::script::ScriptProviderV2;
use tempfile::TempDir;

fn put(p: &Path, text: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, text).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
}

fn bytes(p: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    p.as_os_str().as_bytes().to_vec()
}

/// `cwd` with `x.sh` in it, in `a`, in `b`, in `a/b` and in `s`; each says where it runs.
fn tree() -> (TempDir, PathBuf) {
    let t = TempDir::new().unwrap();
    let d = t.path().canonicalize().unwrap().join("w");
    for dir in [".", "a", "b", "a/b", "s"] {
        put(&d.join(dir).join("x.sh"), "echo \"RAN $(pwd -P)\"\n");
    }
    (t, d)
}

fn run_as(d: &Path, script: &str, text: &str, entry: Entry) -> FollowResult {
    let p = d.join(script);
    put(&p, text);
    let root = Root {
        path: bytes(&p),
        real: bytes(&p.canonicalize().unwrap()),
        bytes: text.as_bytes().to_vec(),
        hint: Some(Language::Shell),
    };
    follow_with(d, p.parent().unwrap(), &[root], &[], &RealFs, entry)
}

fn run(d: &Path, script: &str, text: &str, known: bool) -> FollowResult {
    run_as(
        d,
        script,
        text,
        if known { Entry::Shell } else { Entry::Unknown },
    )
}

fn files(d: &Path, r: &FollowResult) -> Vec<String> {
    let mut v: Vec<String> = r
        .imports
        .iter()
        .map(|i| {
            let p = PathBuf::from(String::from_utf8(i.real.clone()).unwrap());
            p.strip_prefix(d).unwrap().display().to_string()
        })
        .collect();
    v.sort();
    v
}

fn listed(r: &FollowResult) -> Vec<String> {
    r.unresolved
        .iter()
        .map(|u| format!("{} {}", u.why.as_str(), String::from_utf8_lossy(&u.path)))
        .collect()
}

#[test]
fn a_plain_cd_is_followed_and_nothing_is_listed() {
    for text in [
        "cd a\n./x.sh\n",
        "cd a && ./x.sh\n",
        "#!/bin/sh\nset -eu\ncd ./a || exit 1\nbash x.sh\n",
        "cd -- 'a'; . ./x.sh\n",
        "(cd a && ./x.sh)\n",
        "OUT=\"$(cd a && ./x.sh)\"\necho \"$OUT\"\n",
        "if true; then\n  (cd a && ./x.sh)\nfi\n",
        "cd a\nif [ -f ./x.sh ] && [ -n \"$1\" ]; then\n  ./x.sh \\\n    --flag\nfi 2>&1\n",
        "N=1\nexport N\ncd b\ncd ..\ncd a\nfor i in 1 2; do ./x.sh \"$i\"; done > out.log\n",
        "cd a\nprintf '%s\\n' \"${N}\"\n./x.sh | grep RAN || true\n",
    ] {
        let (_t, d) = tree();
        let r = run(&d, "main.sh", text, true);
        assert_eq!(listed(&r), Vec::<String>::new(), "{text}");
        assert!(files(&d, &r).contains(&"a/x.sh".to_owned()), "{text}");
    }
}

#[test]
fn an_absolute_cd_and_a_cd_back_are_followed() {
    let (_t, d) = tree();
    let text = format!("cd {}/a/b\n./x.sh\ncd ../..\n./x.sh\n", d.display());
    let r = run(&d, "main.sh", &text, true);
    assert_eq!(listed(&r), Vec::<String>::new());
    assert!(files(&d, &r).contains(&"a/b/x.sh".to_owned()));
    assert!(files(&d, &r).contains(&"x.sh".to_owned()));
}

#[test]
fn the_scripts_own_directory_is_followed() {
    for cd in [
        "cd \"$(dirname \"$0\")\"",
        "cd -- \"$(dirname -- \"$0\")\"",
        "cd \"$(dirname \"$0\")/../s\"",
    ] {
        let (_t, d) = tree();
        let r = run(&d, "s/main.sh", &format!("{cd}\n./x.sh\n"), true);
        assert_eq!(listed(&r), Vec::<String>::new(), "{cd}");
        assert!(files(&d, &r).contains(&"s/x.sh".to_owned()), "{cd}");
    }
}

/// Only bash sets `BASH_SOURCE`: in zsh the same words stay in the current directory.
#[test]
fn bash_source_counts_only_when_bash_runs_the_script() {
    let (_t, d) = tree();
    let text = "cd \"$(dirname \"${BASH_SOURCE[0]}\")\"\n./x.sh\n";
    let r = run_as(&d, "s/main.sh", text, Entry::Bash);
    assert_eq!(listed(&r), Vec::<String>::new());
    assert!(files(&d, &r).contains(&"s/x.sh".to_owned()));
    let r = run_as(&d, "s/main.sh", text, Entry::Shell);
    assert!(!r.unresolved.is_empty());
}

/// A file missing in the directory the shell is in is listed there, whatever `cwd` holds.
#[test]
fn a_decoy_in_cwd_does_not_hide_a_missing_file() {
    let (_t, d) = tree();
    put(&d.join("gen.sh"), "true\n");
    let r = run(&d, "main.sh", "cd a\n./gen.sh\n", true);
    assert_eq!(
        listed(&r),
        vec![format!("unreadable {}", d.join("a/./gen.sh").display())]
    );
}

/// What runs in the directory is read there: the child's own relative paths and runner files.
#[test]
fn children_and_runner_files_resolve_in_the_new_directory() {
    let (_t, d) = tree();
    put(&d.join("a/child.sh"), "cd b\n./x.sh\n");
    put(&d.join("a/Makefile"), "all:\n\t./made.sh\n");
    put(&d.join("a/made.sh"), "true\n");
    let r = run(&d, "main.sh", "cd a\n./child.sh\nmake all\n", true);
    assert_eq!(listed(&r), Vec::<String>::new());
    for f in ["a/child.sh", "a/b/x.sh", "a/Makefile", "a/made.sh"] {
        assert!(
            files(&d, &r).contains(&f.to_owned()),
            "{f}: {:?}",
            files(&d, &r)
        );
    }
    let r = run(&d, "main.sh", "cd b\nmake all\n", true);
    assert_eq!(
        listed(&r),
        vec![format!("unreadable {}", d.join("b/Makefile").display())]
    );
}

/// The same file run from two directories is read in both.
#[test]
fn a_child_run_from_two_directories_is_read_in_each() {
    let (_t, d) = tree();
    put(&d.join("child.sh"), "./only.sh\n");
    put(&d.join("a/only.sh"), "true\n");
    let r = run(
        &d,
        "main.sh",
        "(cd a && ../child.sh)\n(cd b && ../child.sh)\n",
        true,
    );
    assert!(files(&d, &r).contains(&"a/only.sh".to_owned()));
    assert_eq!(
        listed(&r),
        vec![format!("unreadable {}", d.join("b/./only.sh").display())]
    );
}

#[test]
fn a_directory_outside_the_roots_or_missing_is_listed() {
    let (t, d) = tree();
    let out = t.path().canonicalize().unwrap().join("out");
    put(&out.join("x.sh"), "true\n");
    let r = run(&d, "main.sh", &format!("cd {}\nls\n", out.display()), true);
    assert_eq!(listed(&r), vec![format!("outside {}", out.display())]);
    let r = run(&d, "main.sh", "cd nowhere\nls\n", true);
    assert_eq!(listed(&r), vec!["dynamic cd nowhere".to_owned()]);
}

/// Everything here can move the shell somewhere the reader cannot prove: something is listed.
#[test]
fn what_is_not_wholly_understood_is_still_listed() {
    let (_t, d) = tree();
    symlink(d.join("a/b"), d.join("link")).unwrap();
    for text in [
        "cd \"$D\"\n./x.sh\n",
        "cd ~\n./x.sh\n",
        "cd\n./x.sh\n",
        "cd -\n./x.sh\n",
        "cd a b\n./x.sh\n",
        "cd -P a\n./x.sh\n",
        "cd a*\n./x.sh\n",
        "pushd a\n./x.sh\n",
        "if true; then cd a; fi\n./x.sh\n",
        "false && cd a\n./x.sh\n",
        "true || cd a\n./x.sh\n",
        "cd a || cd b\n./x.sh\n",
        "! cd a\n./x.sh\n",
        "cd a &\n./x.sh\n",
        "cd a | cat\n./x.sh\n",
        "true | cd a\n./x.sh\n",
        "for i in 1 2; do cd a; done\n./x.sh\n",
        "f() { cd a; }\nf\n./x.sh\n",
        "f() { ./x.sh; }\ncd a\nf\n",
        "cd() { builtin cd b; }\ncd a\n./x.sh\n",
        "alias cd='cd b;:'\ncd a\n./x.sh\n",
        "CDPATH=b\ncd a\n./x.sh\n",
        "export \"CDP\"ATH=b\ncd a\n./x.sh\n",
        "n=CDP; export \"${n}ATH=b\"\ncd a\n./x.sh\n",
        "read -r \"$n\" < f\ncd a\n./x.sh\n",
        "cat <<E\ncd a\nE\n./x.sh\n",
        "echo $'\\x27'; cd a\n./x.sh\n",
        "eval 'cd b'\ncd a\n./x.sh\n",
        "trap 'cd b' DEBUG\ncd a\n./x.sh\n",
        "c\\d b\ncd a\n./x.sh\n",
        "command cd b\ncd a\n./x.sh\n",
        "set -P\ncd link/..\n./x.sh\n",
        "cd link/..\n./x.sh\n",
        "case a in a) cd a;; esac\n./x.sh\n",
        "PATH=b:$PATH\ncd \"$(dirname \"$0\")\"\n./x.sh\n",
        "cd a\ncd \"$(dirname \"$0\")\"\n./x.sh\n",
        "cd a > /nonexistent/f\n./x.sh\n",
        "cd a `echo`\n./x.sh\n",
        "(( 1 << 2 ))\ncd a\n./x.sh\n",
        "cd a\r\n./x.sh\n",
        "cd 'a\n./x.sh\n",
        "(cd a\n./x.sh\n",
        "BASH_CMDS[dirname]=b/y\ncd \"$(dirname \"$0\")\"\n./x.sh\n",
        "hash -p b/y dirname\ncd \"$(dirname \"$0\")\"\n./x.sh\n",
    ] {
        let r = run(&d, "main.sh", text, true);
        assert!(!r.unresolved.is_empty(), "nothing listed for:\n{text}");
    }
}

/// A sourced file can move the script that sources it, or redefine what `cd` does.
#[test]
fn a_sourced_file_that_can_move_the_shell_is_listed() {
    for lib in [
        "cd b\n",
        "c\\d b\n",
        "cd() { :; }\n",
        "CDPATH=b\n",
        "alias cd=true\n",
        "f() { ./x.sh; }\n",
    ] {
        let (_t, d) = tree();
        put(&d.join("lib.sh"), lib);
        let r = run(&d, "main.sh", ". ./lib.sh\ncd a\n./x.sh\n", true);
        assert!(!r.unresolved.is_empty(), "{lib}");
    }
    let (_t, d) = tree();
    put(&d.join("lib.sh"), "NAME=\"$1\"\necho \"$NAME\"\n");
    let r = run(&d, "main.sh", ". ./lib.sh\ncd a\n./x.sh\n", true);
    assert_eq!(listed(&r), Vec::<String>::new());
}

/// A parent that may have exported `CDPATH` (or a function named `cd`) taints its children.
#[test]
fn a_childs_cd_is_listed_when_its_parent_is_not_understood() {
    for parent in [
        "export CDPATH=/tmp\n./child.sh\n",
        "export \"$X\"\n./child.sh\n",
        "cd() { :; }\nexport -f cd\n./child.sh\n",
    ] {
        let (_t, d) = tree();
        put(&d.join("child.sh"), "cd a\n./x.sh\n");
        let r = run(&d, "main.sh", parent, true);
        assert!(!r.unresolved.is_empty(), "{parent}");
    }
}

/// zsh reads `~/.zshenv` for every script, so a zsh child's `cd` is listed.
#[test]
fn a_zsh_childs_cd_is_listed() {
    for (parent, child) in [
        ("./child.sh\n", "#!/bin/zsh\ncd a\n./x.sh\n"),
        ("zsh child.sh\n", "cd a\n./x.sh\n"),
        ("./child.sh\n", "#!/bin/bash -P\ncd a\n./x.sh\n"),
    ] {
        let (_t, d) = tree();
        put(&d.join("child.sh"), child);
        let r = run(&d, "main.sh", parent, true);
        assert!(!r.unresolved.is_empty(), "{parent}{child}");
    }
    let (_t, d) = tree();
    put(&d.join("child.sh"), "#!/bin/bash -e\ncd a\n./x.sh\n");
    let r = run(&d, "main.sh", "./child.sh\n", true);
    assert_eq!(listed(&r), Vec::<String>::new());
}

/// An unknown entry (an unusual command line, or a passed name that moves `cd`): the old listing.
#[test]
fn without_a_known_start_every_cd_is_listed() {
    let (_t, d) = tree();
    let r = run(&d, "main.sh", "cd a\n./x.sh\n", false);
    assert_eq!(
        listed(&r),
        vec!["dynamic ./x.sh".to_owned(), "dynamic cd a".to_owned()]
    );
}

/// The oracle: run each script in a real shell. If nothing was listed, every file that ran was
/// sent to the review.
fn oracle(shell: &str, entry: Entry) {
    let pieces = [
        "cd a",
        "cd b",
        "cd ..",
        "cd a/b",
        "(cd a && ./x.sh)",
        "./x.sh",
        "cd a && ./x.sh",
        "cd a || exit 1",
        "f() { ./x.sh; }",
        "f",
        "if true; then cd a; fi",
        "V=\"$(cd a; ./x.sh)\"; echo \"$V\"",
        "true && (cd a; ./x.sh)",
        "cd \"$(dirname \"$0\")\"",
        "for i in 1 2; do ./x.sh; done",
        "{ cd b; }",
        "false || cd b",
        "cd a # b",
        "cd a >/dev/null",
        "set -e",
        "[ -d b ] && cd b",
        "[[ -d a ]] && ./x.sh",
        "cd nope",
        "exec 2>&-",
        "cd a >&2",
        "if false; then\nx=\"1\" fi",
        "x=\"1\" if true\nfi",
        "false &\\\n& cd a",
        "p=C; export \"${p}DPATH=b\"",
        "sh -c 'c\"\"d b; ./x.sh'",
        "IFS=a",
        "cd a &>/dev/null",
        "p=C; printf 'a%n' \"${p}DPATH\"",
        "cd a &",
        "</dev/null cd a",
        "X=1 cd a",
        "set -- a b",
        "v='CDPATH=b'; PS4+='$((v))'; set -x",
        "x='-v q[CDPATH=1]'; [ $x ]",
        "set -- -v 'q[CDPATH=1]'; test \"$@\"",
        "sh lib.sh",
        ". ./lib.sh",
        "cd h=~",
        "PATH=./b:$PATH",
        "X=1 . ./lib.sh",
        "x=\"a $(echo a # '\n)\"\n# ' )\" ; cd b",
        "UID=5; cd a",
        "GROUPS=5; cd a",
        "v=CDPATH=b; OPTIND=v",
        "v=CDPATH=b; for OPTIND in v; do true; done",
        "xargs ./x.sh </dev/null",
    ];
    let (_t, d) = tree();
    // `~` after `=`: a decoy, and where bash goes with this HOME.
    put(&d.join("h=~/x.sh"), "true\n");
    put(&d.join("h=/home/x.sh"), "echo \"RAN $(pwd -P)\"\n");
    put(&d.join("lib.sh"), "CDPATH=b\n");
    put(&d.join("b/a/x.sh"), "echo \"RAN $(pwd -P)\"\n");
    let mut clean = 0;
    for p in &pieces {
        for q in &pieces {
            let text = format!("{p}\n{q}\n./x.sh\n");
            let r = run_as(&d, "main.sh", &text, entry);
            if !r.unresolved.is_empty() {
                continue;
            }
            clean += 1;
            let out = Command::new(shell)
                .arg("main.sh")
                .current_dir(&d)
                .env_remove("CDPATH")
                .env("HOME", "/home")
                .output()
                .unwrap();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let Some(dir) = line.strip_prefix("RAN ") else {
                    continue;
                };
                let ran = PathBuf::from(dir).join("x.sh");
                let name = ran.strip_prefix(&d).unwrap().display().to_string();
                assert!(files(&d, &r).contains(&name), "{shell} ran {name}:\n{text}");
            }
        }
    }
    assert!(clean > 60, "the oracle checked only {clean} runs");
}

#[test]
fn what_bash_runs_was_followed_or_something_was_listed() {
    oracle("bash", Entry::Bash);
}

#[test]
fn what_sh_runs_was_followed_or_something_was_listed() {
    oracle("sh", Entry::Shell);
}

#[test]
fn what_dash_runs_was_followed_or_something_was_listed() {
    if Command::new("dash").arg("-c").arg(":").status().is_ok() {
        oracle("dash", Entry::Shell);
    }
}

fn dynamics(text: &str) -> Vec<String> {
    import_candidates(Language::Shell, text.as_bytes())
        .into_iter()
        .filter_map(|c| match c {
            Candidate::Unresolved {
                text,
                why: Why::Dynamic,
            } => Some(String::from_utf8(text).unwrap()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_one_line_case_header_and_test_brackets_are_not_commands() {
    let text = "case \"$x\" in *a* | \"b \"*) echo 1 ;; esac\n(case \"$x\" in *b* | ' '* | *' ') exit 1 ;; esac)\n[ -n \"$x\" ]\n";
    assert_eq!(dynamics(text), Vec::<String>::new());
}

#[test]
fn a_computed_path_or_command_is_listed_wherever_it_stands() {
    for (text, want) in [
        ("./ev*l\n", "./ev*l"),
        ("(\n./ev*l)\n", "./ev*l"),
        ("case $x in\n  \"$x\"*) ;;\nesac\n", "\"$x\"*"),
        ("$X)\n", "$X"),
        ("b*h x.sh)\n", "b*h"),
        ("b*h\n", "b*h"),
        ("case $x in a) b*h ;; esac\n", "b*h"),
        ("case $x in a | \"$x\"*) ;; esac\n", "\"$x\"*"),
        ("(b*h)\n", "b*h"),
    ] {
        assert!(dynamics(text).contains(&want.to_owned()), "{text}");
    }
}

/// Through the script provider: which command lines, and which passed names, start a script in a
/// way that lets its `cd`s be resolved.
#[test]
fn the_command_line_and_the_passed_names_decide_whether_a_cd_is_resolved() {
    let ask = |script: &str, argv: &[&str], names: &[&str]| -> usize {
        let (_t, d) = tree();
        put(&d.join("main.sh"), script);
        let program = match argv[0] {
            "./main.sh" => d.join("main.sh"),
            "env" => PathBuf::from("/usr/bin/env"),
            "zsh" => PathBuf::from("/bin/zsh"),
            "sh" => PathBuf::from("/bin/sh"),
            _ => PathBuf::from("/bin/bash"),
        };
        let req = Request::new(&d, program, argv.iter().map(Into::into).collect())
            .with_env_names(names.iter().map(|n| (*n).to_owned()).collect());
        ScriptProviderV2::new()
            .snapshot(&req, Duration::from_secs(10))
            .unwrap()
            .material
            .unresolved
            .len()
    };
    let cd = "cd a\n./x.sh\n";
    let own = "#!/usr/bin/env bash\ncd \"$(dirname \"${BASH_SOURCE[0]}\")\"\n./x.sh\n";
    assert_eq!(ask(cd, &["bash", "main.sh"], &["GH_TOKEN"]), 0);
    assert_eq!(ask(cd, &["bash", "-eu", "./main.sh", "arg"], &[]), 0);
    assert_eq!(ask(cd, &["sh", "main.sh"], &[]), 0);
    assert_eq!(ask(own, &["./main.sh"], &[]), 0);
    assert_eq!(ask(own, &["bash", "main.sh"], &[]), 0);
    for (script, argv, names) in [
        (cd, &["bash", "main.sh"][..], &["CDPATH"][..]),
        (cd, &["bash", "main.sh"], &["PWD"]),
        (cd, &["bash", "-O", "cdable_vars", "main.sh"], &[]),
        (cd, &["bash", "-P", "main.sh"], &[]),
        (cd, &["env", "CDPATH=b", "bash", "main.sh"], &[]),
        (cd, &["env", "bash", "main.sh"], &[]),
        (cd, &["bash", "main.sh", "x.sh"], &[]),
        (own, &["sh", "main.sh"], &[]),
        ("#!/bin/bash -P\ncd a\n./x.sh\n", &["./main.sh"], &[]),
        ("#!/bin/zsh\ncd a\n./x.sh\n", &["./main.sh"], &[]),
    ] {
        assert!(ask(script, argv, names) > 0, "{argv:?} {names:?}");
    }
}

/// The bypasses of the first security review (2026-12-22): each ran a file that was not in the
/// review, with nothing listed.
#[test]
fn the_first_reviews_bypasses_are_listed() {
    let own = "cd \"$(dirname \"$0\")\"\n./x.sh\n";
    let child = "cd a\n./x.sh\n";
    // main.sh, then the other files.
    type Files = Vec<(&'static str, &'static str)>;
    let cases: Vec<(&str, &str, Files)> = vec![
        (
            "C2",
            ". ./setup.inc\ncd a\n./x.sh\n",
            vec![("setup.inc", "n=C\nexport \"${n}DPATH=b\"\n")],
        ),
        (
            "C2 exec",
            ". ./setup.inc\ncd a\n./x.sh\n",
            vec![("setup.inc", "exec 2>&-\n")],
        ),
        (
            "C2 IFS",
            ". ./setup.inc\ncd a\n./x.sh\n",
            vec![("setup.inc", "IFS=a\n")],
        ),
        (
            "C2 function",
            ". ./setup.inc\ncd a\n./x.sh\n",
            vec![("setup.inc", "f() { :; }\n")],
        ),
        (
            "C3 -i",
            "p=C\ndeclare -i n\nn=\"${p}DPATH=1\"\ncd a\n./x.sh\n",
            vec![],
        ),
        (
            "C3 [[",
            "p=C\n[[ \"${p}DPATH=1\" -eq 1 ]]\ncd a\n./x.sh\n",
            vec![],
        ),
        (
            "C3 [[ -v",
            "p=C\n[[ -v \"a[${p}DPATH=1]\" ]]\ncd a\n./x.sh\n",
            vec![],
        ),
        (
            "C3 [ op",
            "p=C\no=-v\n[ \"$o\" \"a[${p}DPATH=1]\" ]\ncd a\n./x.sh\n",
            vec![],
        ),
        (
            "C3 ${:}",
            "p=C\nv=\"${p}DPATH=1\"\ns=abc\n: \"${s:v}\"\ncd a\n./x.sh\n",
            vec![],
        ),
        (
            "C3 -n",
            "p=C\ndeclare -n r=\"${p}DPATH\"\nr=/tmp\ncd a\n./x.sh\n",
            vec![],
        ),
        (
            "C3 %n",
            "p=C\nprintf 'a%n' \"${p}DPATH\"\ncd a\n./x.sh\n",
            vec![],
        ),
        (
            "C3 subscript",
            "p=C\nq[\"${p}DPATH=1\"]=2\ncd a\n./x.sh\n",
            vec![],
        ),
        (
            "C4",
            "if false; then\nx=\"1\" fi\ncd a\nx=\"1\" if true\nfi\ncd b\n./x.sh\n",
            vec![],
        ),
        (
            "C4 redirection",
            "if false; then\n</dev/null fi\ncd a\n</dev/null if true\nfi\ncd b\n./x.sh\n",
            vec![],
        ),
        (
            "C4 split",
            "i\\\nf false; t\\\nhen :; cd a; f\\\ni\ncd b\n./x.sh\n",
            vec![],
        ),
        ("C5", "false &\\\n& cd a\ncd b\n./x.sh\n", vec![]),
        ("C6", "exec 2>&-\ncd a >&2\ncd b\n./x.sh\n", vec![]),
        (
            "C6 range",
            "cd a 99999999999>/dev/null\ncd b\n./x.sh\n",
            vec![],
        ),
        ("background", "cd a && true &\ncd b\n./x.sh\n", vec![]),
        ("C7", "cd .\nsh -c 'c\"\"d b; ./x.sh'\n", vec![]),
        (
            "C7 xargs",
            "cd .\necho b | xargs sh -c 'c\"\"d b; ./x.sh'\n",
            vec![],
        ),
        (
            "C8",
            "cd .\nBASH_ENV=./rc bash ./child.sh\n",
            vec![("child.sh", child), ("rc", "CDPATH=b\n")],
        ),
        (
            "C8 PATH",
            "cd .\nPATH=./b:$PATH ./child.sh\n",
            vec![("child.sh", own)],
        ),
        (
            "C8 PATH set",
            "cd .\nPATH=./b:$PATH\n./child.sh\n",
            vec![("child.sh", own)],
        ),
        (
            "C8 export",
            "cd .\nexport ENV=./rc\n./child.sh\n",
            vec![("child.sh", child)],
        ),
        ("C9", "IFS=s\ncd $(dirname \"$0\")\ncd b\n./x.sh\n", vec![]),
        ("M1", "cd a &>/dev/null\ncd b\n./x.sh\n", vec![]),
        ("M1 |&", "true |& cat\ncd a\n./x.sh\n", vec![]),
        (
            "M3",
            "BASH_ARGV0=/tmp/x\ncd \"$(dirname \"$0\")\"\n./x.sh\n",
            vec![],
        ),
        ("m1", "f() {\n( { :; } )\n./x.sh\n}\ncd a\nf\n", vec![]),
        (
            "m3",
            "cd .\nenv -C b sh ./child.sh\n",
            vec![("child.sh", "./x.sh\n")],
        ),
    ];
    let mut silent = Vec::new();
    for (name, main, others) in cases {
        let (_t, d) = tree();
        for (p, text) in others {
            put(&d.join(p), text);
        }
        if run(&d, "main.sh", main, true).unresolved.is_empty() {
            silent.push(name);
        }
    }
    assert_eq!(silent, Vec::<&str>::new());
}

/// M2: in a multibyte locale the byte before a `\` can take it into a character.
#[test]
fn a_script_that_is_not_ascii_has_its_cd_listed() {
    let (_t, d) = tree();
    let p = d.join("main.sh");
    let text = b": \x95\\\"; cd a; : \x95\\\"\ncd b\n./x.sh\n".to_vec();
    fs::write(&p, &text).unwrap();
    let root = Root {
        path: bytes(&p),
        real: bytes(&p),
        bytes: text,
        hint: Some(Language::Shell),
    };
    let r = follow_with(&d, &d, &[root], &[], &RealFs, Entry::Bash);
    assert!(!r.unresolved.is_empty());
}

/// C10: `$0` is the name a script was run by, so a second name is a second reading.
#[test]
fn a_child_run_by_two_names_is_read_for_each() {
    let (_t, d) = tree();
    put(&d.join("child.sh"), "cd \"$(dirname \"$0\")\"\n./only.sh\n");
    put(&d.join("only.sh"), "true\n");
    put(&d.join("a/only.sh"), "true\n");
    symlink("../child.sh", d.join("a/child.sh")).unwrap();
    let r = run(&d, "main.sh", "./child.sh\n./a/child.sh\n", true);
    assert!(
        files(&d, &r).contains(&"a/only.sh".to_owned()),
        "{:?}",
        files(&d, &r)
    );
}

/// C1: only `case word in pattern)` in one piece tells a pattern; a later arm looks like the end
/// of a subshell, whose last command can be a glob or a brace expansion.
#[test]
fn a_command_that_ends_a_subshell_is_not_taken_for_a_pattern() {
    for text in [
        "(case x in a) ;; b) ;; esac; {bash,evil.sh})\n",
        "(case x in a) ;; b) ;; esac; b*)\n",
        "(case x in\na) ;;\nb) ;;\nesac\n*)\n",
        "(case x in a) ;; b) ;; esac; true | {bash,evil.sh})\n",
        "x=$(case x in a) ;; b) ;; esac; {.,evil2})\n",
        "(foo \\\n#;;\n*)\n",
    ] {
        assert!(!dynamics(text).is_empty(), "{text}");
    }
}

/// The bypasses of the second security review (2026-12-22), and variants.
#[test]
fn the_second_reviews_bypasses_are_listed() {
    type Files = Vec<(&'static str, &'static str)>;
    let lib = || vec![("lib.sh", "CDPATH=b\n")];
    let cases: Vec<(&str, &str, Files)> = vec![
        (
            "F1",
            "p=C\nv=\"${p}DPATH=1\"\nPS4+='$((v))'\nset -x\ncd a\n./x.sh\n",
            vec![],
        ),
        ("F1 argv0", "BASH_ARGV0+=zz\ncd a\n./x.sh\n", vec![]),
        ("F1 IFS", "IFS+=a\ncd a\n./x.sh\n", vec![]),
        ("F1 export", "export PS4+=a\ncd a\n./x.sh\n", vec![]),
        ("F1 odd", "'a=b' c\ncd a\n./x.sh\n", vec![]),
        ("F2", "sh lib.sh\n. ./lib.sh\ncd a\n./x.sh\n", lib()),
        ("F2 name", "./lib.sh\n. ././lib.sh\ncd a\n./x.sh\n", lib()),
        (
            "F2 across",
            "./b.sh\n./a.sh\n",
            vec![
                ("lib.sh", "CDPATH=b\n"),
                ("b.sh", ". ./lib.sh\n"),
                ("a.sh", ". ./lib.sh\ncd a\n./x.sh\n"),
            ],
        ),
        ("F4", "cd h=~\n./x.sh\n", vec![("h=~/x.sh", "true\n")]),
        (
            "F4 colon",
            "cd h=a:~\n./x.sh\n",
            vec![("h=a:~/x.sh", "true\n")],
        ),
        (
            "F5 word",
            "p=C\nx=\"-v a[${p}DPATH=1]\"\n[ $x ]\ncd a\n./x.sh\n",
            vec![],
        ),
        (
            "F5 args",
            "p=C\nset -- -v \"a[${p}DPATH=1]\"\ntest \"$@\"\ncd a\n./x.sh\n",
            vec![],
        ),
        (
            "F5 args2",
            "p=C\nset -- -v \"a[${p}DPATH=1]\"\n[ \"${@}\" ]\ncd a\n./x.sh\n",
            vec![],
        ),
        (
            "F5 operand",
            "p=C\nx=\"a -o -v a[${p}DPATH=1]\"\n[ -n $x ]\ncd a\n./x.sh\n",
            vec![],
        ),
        ("F5 output", "[ $(cat f) ]\ncd a\n./x.sh\n", vec![]),
        ("F5 glob", "[ q* ]\ncd a\n./x.sh\n", vec![]),
        ("export splits", "export X=$y\ncd a\n./x.sh\n", vec![]),
        ("env behind", "cd a\nnice env -C ../b ./x.sh\n", vec![]),
    ];
    let mut silent = Vec::new();
    for (name, main, others) in cases {
        let (_t, d) = tree();
        for (p, text) in others {
            put(&d.join(p), text);
        }
        if run(&d, "main.sh", main, true).unresolved.is_empty() {
            silent.push(name);
        }
    }
    assert_eq!(silent, Vec::<&str>::new());
}

/// F2, one level down: a file read first for a script that stays put is checked again for one
/// that moves, and so is what it sources.
#[test]
fn a_file_sourced_through_another_is_checked_for_each_script() {
    let (_t, d) = tree();
    put(&d.join("deep.sh"), "CDPATH=b\n");
    put(&d.join("lib.sh"), &format!(". {}/deep.sh\n", d.display()));
    put(&d.join("b.sh"), ". ./lib.sh\n");
    put(&d.join("a.sh"), ". ./lib.sh\ncd a\n./x.sh\n");
    let r = run(&d, "main.sh", "./b.sh\n./a.sh\n", true);
    assert!(!r.unresolved.is_empty());
}

/// F3: pp puts the program's directory first on the child's `PATH`, so for `./x.sh` a file there
/// takes the place of `dirname` or the shell.
#[test]
fn a_program_beside_the_script_that_shadows_the_shells_own_unsettles_it() {
    for name in ["dirname", "bash", "sh", "dash"] {
        for script in ["main.sh", "s/main.sh"] {
            let (_t, d) = tree();
            let p = d.join(script).parent().unwrap().join(name);
            symlink("/usr/bin/true", p).unwrap();
            let r = run(&d, script, "cd \"$(dirname \"$0\")\"\n./x.sh\n", true);
            assert!(!r.unresolved.is_empty(), "{name} {script}");
        }
    }
}

/// F6: only a system shell is known to be one.
#[test]
fn a_shell_from_elsewhere_is_not_known() {
    let (_t, d) = tree();
    put(&d.join("tools/sh"), "cd b; exec /bin/sh \"$@\"\n");
    let text = format!("#!{}/tools/sh\ncd a\n./x.sh\n", d.display());
    put(&d.join("child.sh"), &text);
    assert!(
        !run(&d, "main.sh", "./child.sh\n", true)
            .unresolved
            .is_empty()
    );
    for (line, clean) in [
        ("#!/bin/bash\n", true),
        ("#!/usr/bin/env bash\n", true),
        ("#!/bin/sh -e\n", true),
        ("#!/tmp/bash\n", false),
        ("#!/bin/../tmp/bash\n", false),
        ("#!/tmp/env bash\n", false),
    ] {
        put(&d.join("child.sh"), &format!("{line}cd a\n./x.sh\n"));
        let r = run(&d, "main.sh", "./child.sh\n", true);
        assert_eq!(r.unresolved.is_empty(), clean, "{line} {:?}", listed(&r));
    }
}

/// F7: `[[` is a keyword of bash only; dash looks for a program of that name.
#[test]
fn double_brackets_are_listed_unless_bash_runs_them() {
    let entry = "dynamic [[".to_owned();
    for text in ["[[ -n x ]]\n", "cd a\n[[ -n x ]]\n"] {
        let (_t, d) = tree();
        for shell in [Entry::Shell, Entry::Unknown] {
            assert!(listed(&run_as(&d, "main.sh", text, shell)).contains(&entry));
        }
        assert_eq!(
            listed(&run_as(&d, "main.sh", text, Entry::Bash)),
            Vec::<String>::new()
        );
    }
    // Text for another shell, in a script bash runs.
    let (_t, d) = tree();
    for text in ["dash <<E\n[[ -n x ]]\nE\n", "dash -c '[[ -n x ]]'\n"] {
        assert!(listed(&run_as(&d, "main.sh", text, Entry::Bash)).contains(&entry));
    }
}

/// The bypasses of the third security review (2026-12-22), and variants.
#[test]
fn the_third_reviews_bypasses_are_listed() {
    type Files = Vec<(&'static str, &'static str)>;
    let lib = || vec![("lib.sh", "CDPATH=b\n")];
    let mut cases: Vec<(String, Files)> = vec![
        ("X=1 . ./lib.sh\ncd a\n./x.sh\n".into(), lib()),
        ("X=1 Y=2 source ./lib.sh\ncd a\n./x.sh\n".into(), lib()),
        (
            "cd .\nx=\"a $(echo a # '\n)\"\n# ' )\" ; cd b\n./x.sh\n".into(),
            vec![],
        ),
        ("cd .\nx=$(echo a # (\n)\n./x.sh\n".into(), vec![]),
        ("cd a\nnice [ x ]\n./x.sh\n".into(), vec![]),
        ("cd a\nnice [[ x ]]\n./x.sh\n".into(), vec![]),
    ];
    for name in [
        "UID",
        "EUID",
        "PPID",
        "GROUPS",
        "FUNCNAME",
        "OPTIND",
        "HISTCMD",
        "RANDOM",
        "SRANDOM",
        "SECONDS",
        "LINENO",
        "PIPESTATUS",
        "SHLVL",
        "PS1",
        "HISTSIZE",
        "HISTFILE",
        "COMP_WORDS",
        "READLINE_LINE",
        "PROMPT_COMMAND",
        "TIMEFORMAT",
        "auto_resume",
        "histchars",
        "MAPFILE",
        "SOMETHINGNEW",
    ] {
        for set in [
            "NAME=v; cd a",
            "export NAME=v; cd a",
            "for NAME in v; do true; done; cd a",
        ] {
            cases.push((format!("{}\n./x.sh\n", set.replace("NAME", name)), vec![]));
        }
    }
    let mut silent = Vec::new();
    for (main, others) in cases {
        let (_t, d) = tree();
        for (p, text) in others {
            put(&d.join(p), text);
        }
        if run_as(&d, "main.sh", &main, Entry::Bash)
            .unresolved
            .is_empty()
        {
            silent.push(main);
        }
    }
    assert_eq!(silent, Vec::<String>::new());
}

/// Names scripts really use stay readable.
#[test]
fn ordinary_variable_names_do_not_stop_the_reader() {
    for name in ["x", "root", "ROOT", "OUT_DIR", "V", "myVar", "VERSION"] {
        let (_t, d) = tree();
        let r = run(&d, "main.sh", &format!("{name}=1\ncd a\n./x.sh\n"), true);
        assert_eq!(listed(&r), Vec::<String>::new(), "{name}");
    }
}

/// A file run again from another directory, by a program pp does not know to run its arguments.
#[test]
fn a_second_run_through_an_unknown_program_is_read_again() {
    for first in ["./f.sh", "caffeinate ./f.sh", "somerunner ./f.sh"] {
        for second in ["caffeinate ../f.sh", "somerunner ../f.sh"] {
            let (_t, d) = tree();
            put(&d.join("f.sh"), "#!/bin/sh\n./x.sh\n");
            let r = run(&d, "main.sh", &format!("{first}\ncd b\n{second}\n"), true);
            let sent = files(&d, &r);
            assert!(
                sent.contains(&"b/x.sh".to_owned()) || !r.unresolved.is_empty(),
                "{first} {second} {sent:?}"
            );
        }
    }
}

/// After a redirection `case` is an ordinary word, so what follows `|` is a command.
#[test]
fn a_case_after_a_redirection_is_not_one() {
    for text in [
        "( >/dev/null case x in a | sourc* )\n",
        "( 2>/dev/null case x in a | ev*l )\n",
        "( &>/dev/null case x in a | ev*l )\n",
        "( case >/dev/null x in a | ev*l )\n",
    ] {
        assert!(!dynamics(text).is_empty(), "{text}");
    }
}

/// `nice [` runs a program called `[`.
#[test]
fn a_bracket_run_by_another_program_is_listed() {
    for text in [
        "nice [ x ]\n",
        "env [ x ]\n",
        "exec [ x ]\n",
        "timeout 5 [ x ]\n",
    ] {
        assert!(!dynamics(text).is_empty(), "{text}");
    }
    assert_eq!(
        dynamics("if [ x ]; then ! [ y ]; fi\n"),
        Vec::<String>::new()
    );
    let (_t, d) = tree();
    let r = run_as(&d, "main.sh", "nice [[ x ]]\n", Entry::Bash);
    assert!(!r.unresolved.is_empty());
}

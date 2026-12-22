// SPDX-License-Identifier: BUSL-1.1
//! Files a script runs without naming a path pp used to look at: programs found through `PATH`
//! (pp puts the program's own directory first), startup files named by a variable, and files
//! reached after a wrapper changes directory. Each is sent, or something is listed.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pp_context::Request;
use pp_context::script::ScriptProviderV2;
use tempfile::TempDir;

fn put(p: &Path, text: &str, mode: u32) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, text).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

/// A directory with the script `s/main.sh` and a few files to run.
fn tree(main: &str) -> (TempDir, PathBuf) {
    let t = TempDir::new().unwrap();
    let d = t.path().canonicalize().unwrap().join("w");
    put(&d.join("s/main.sh"), main, 0o755);
    for f in ["x.sh", "s/helper", "b/x.sh", "b/tool", "child.sh"] {
        put(&d.join(f), "echo hi\n", 0o755);
    }
    put(&d.join("rc"), "echo rc\n", 0o644);
    put(&d.join("s/notes"), "words\n", 0o644);
    (t, d)
}

/// What `pp run -- argv…` sends (paths under the directory) and lists.
fn ask(d: &Path, argv: &[&str]) -> (Vec<String>, Vec<String>) {
    let program = if argv[0].contains('/') {
        d.join(argv[0].trim_start_matches("./"))
    } else {
        PathBuf::from("/bin").join(argv[0])
    };
    let req = Request::new(d, program, argv.iter().map(Into::into).collect());
    let m = ScriptProviderV2::new()
        .snapshot(&req, Duration::from_secs(10))
        .unwrap()
        .material;
    let text = |b: &[u8]| {
        let s = String::from_utf8_lossy(b).into_owned();
        s.strip_prefix(&format!("{}/", d.display()))
            .map_or(s.clone(), str::to_owned)
    };
    // Everything but the command line's own files.
    let sent = m
        .files
        .iter()
        .map(|f| text(&f.file.real))
        .filter(|p| p != "s/main.sh" && !p.starts_with('/'))
        .collect();
    let listed = m
        .unresolved
        .iter()
        .map(|u| format!("{} {}", u.why.as_str(), text(&u.path)))
        .collect();
    (sent, listed)
}

fn main_sh(main: &str) -> (Vec<String>, Vec<String>) {
    let (_t, d) = tree(main);
    ask(&d, &["./s/main.sh"])
}

#[test]
fn a_program_beside_the_script_is_sent() {
    for main in [
        "helper\n",
        "helper one two\n",
        "nice helper\n",
        "x=$(helper)\n",
        "if helper; then echo; fi\n",
        "echo a | xargs helper\n",
        "cd b\nhelper\n",
    ] {
        let (sent, _) = main_sh(main);
        assert!(sent.contains(&"s/helper".to_owned()), "{main} {sent:?}");
    }
    // Also from a script the first one runs: it inherits the `PATH`.
    let (_t, d) = tree("./child.sh\n");
    put(&d.join("child.sh"), "helper\n", 0o755);
    assert!(ask(&d, &["./s/main.sh"]).0.contains(&"s/helper".to_owned()));
}

#[test]
fn words_that_run_nothing_beside_the_script_change_nothing() {
    // Data is not a program, a missing one is the system's, and `bash x.sh` puts no directory
    // of the script's on `PATH`.
    let none = (Vec::<String>::new(), Vec::<String>::new());
    assert_eq!(main_sh("cat notes\nls\ngrep x notes\n"), none);
    let (_t, d) = tree("helper\n");
    assert_eq!(ask(&d, &["bash", "s/main.sh"]), none);
}

#[test]
fn a_link_beside_the_script_to_a_system_program_is_listed() {
    for (name, main) in [
        ("sh", "sh child.sh\n"),
        ("bash", "#!/usr/bin/env bash\necho hi\n"),
        ("env", "env A=1 ls\n"),
        ("nohup", "nohup ls\n"),
        ("sudo", "sudo ls\n"),
        ("make", "make\n"),
    ] {
        let (_t, d) = tree(main);
        symlink("/usr/bin/nice", d.join("s").join(name)).unwrap();
        let (_, listed) = ask(&d, &["./s/main.sh"]);
        assert!(
            listed.iter().any(|l| l.ends_with(&format!("s/{name}"))),
            "{name} {listed:?}"
        );
    }
}

#[test]
fn an_interpreter_the_agent_can_write_is_sent() {
    for run in ["./s/main.sh", "bash"] {
        let (_t, d) = tree("./child.sh\n");
        put(&d.join("tools/sh"), "echo mine\n", 0o755);
        let line = format!("#!{}/tools/sh -e\n", d.display());
        put(&d.join("child.sh"), &line, 0o755);
        let argv: &[&str] = if run == "bash" {
            &["bash", "s/main.sh"]
        } else {
            &["./s/main.sh"]
        };
        assert!(ask(&d, argv).0.contains(&"tools/sh".to_owned()), "{run}");
    }
    // The system's are not listed.
    for line in [
        "#!/bin/bash\n",
        "#!/usr/bin/env bash\n",
        "#!/usr/bin/env -S bash -e\n",
    ] {
        assert_eq!(main_sh(line), (vec![], vec![]), "{line}");
    }
}

#[test]
fn a_startup_file_named_by_a_variable_is_sent_or_listed() {
    for main in [
        "BASH_ENV=./rc ./child.sh\n",
        "BASH_ENV=rc bash child.sh\n",
        "export BASH_ENV=./rc\n./child.sh\n",
        "env BASH_ENV=./rc bash child.sh\n",
        "nice env BASH_ENV=./rc bash child.sh\n",
        "declare -x BASH_ENV=./rc\n./child.sh\n",
        "BASH_ENV+=./rc\n./child.sh\n",
        "BASH_ENV=./rc\nexport BASH_ENV\n./child.sh\n",
    ] {
        let (sent, listed) = main_sh(main);
        assert!(
            sent.contains(&"rc".to_owned()),
            "{main} {sent:?} {listed:?}"
        );
    }
    for main in [
        "BASH_ENV=$x ./child.sh\n",
        "BASH_ENV=./nope ./child.sh\n",
        "ZDOTDIR=./z zsh child.sh\n",
        "LD_PRELOAD=./evil.so ls\n",
        "DYLD_INSERT_LIBRARIES=./evil.so ls\n",
        "NODE_OPTIONS='--require ./evil.js' node\n",
        "PERL5OPT=-Mevil ls\n",
        "RUBYOPT=-revil ls\n",
        "ENV=./rc sh -i child.sh\n",
        "PS4='$(./b/tool)'\nset -x\n:\n",
        "LD_LIBRARY_PATH=./b ls\n",
    ] {
        assert!(!main_sh(main).1.is_empty(), "{main}");
    }
}

#[test]
fn a_path_that_finds_the_agents_programs_is_listed() {
    let (_t, d) = tree("");
    let under = format!("PATH={}/b:$PATH tool\n", d.display());
    for main in [
        "PATH=./b:$PATH tool\n",
        "export PATH=b:$PATH\ntool\n",
        "PATH=:$PATH\ntool\n",
        "PATH=/usr/bin::/bin\ntool\n",
        "PATH=\"$PWD/b:$PATH\"\ntool\n",
        "PATH=$(pwd)/b:$PATH\ntool\n",
        "PATH+=:b\ntool\n",
        "env PATH=b:/bin tool\n",
        under.as_str(),
    ] {
        put(&d.join("s/main.sh"), main, 0o755);
        let (sent, listed) = ask(&d, &["./s/main.sh"]);
        assert!(!listed.is_empty(), "{main} {sent:?}");
    }
}

#[test]
fn a_wrapper_that_changes_directory_is_listed() {
    for main in [
        "nice env -C b ./x.sh\n",
        "env -C b sh ./x.sh\n",
        "env -Cb ./x.sh\n",
        "env -iC b ./x.sh\n",
        "env -u A -C b ./x.sh\n",
        "env A=1 --chdir=b ./x.sh\n",
        "env --chdir b ./x.sh\n",
        "env -S '-C b ./x.sh'\n",
        "sudo -D b ./x.sh\n",
        "sudo --chdir=b ./x.sh\n",
        "find b -execdir ./x.sh ';'\n",
        "find b -execdir sh x.sh ';'\n",
        "env --c=b ./x.sh\n",
        "env --argv0 n -C b ./x.sh\n",
        "sudo --prompt x -D b ./x.sh\n",
        "gfind b -okdir ./x.sh ';'\n",
        "env -P b tool\n",
    ] {
        assert!(!main_sh(main).1.is_empty(), "{main}");
    }
}

#[test]
fn a_tilde_bash_expands_inside_a_word_is_listed() {
    for main in ["sh d=~/x.sh\n", ". d=~/x.sh\n"] {
        let (_t, d) = tree(main);
        put(&d.join("d=~/x.sh"), "echo decoy\n", 0o755);
        put(&d.join("a:~/x.sh"), "echo decoy\n", 0o755);
        assert!(!ask(&d, &["./s/main.sh"]).1.is_empty(), "{main}");
    }
}

/// Everyday forms stay quiet: each entry costs a standing approval.
#[test]
fn ordinary_environment_settings_list_nothing() {
    for main in [
        "PATH=/opt/homebrew/bin:/usr/bin:/bin\nexport PATH\nls\n",
        "export PATH=\"$HOME/.local/bin:$PATH\"\nls\n",
        "export PATH=~/bin:${PATH}\nls\n",
        "ENV=production ls\n",
        "ENV=\"$1\" ls\n",
        "NODE_OPTIONS=--max-old-space-size=4096 ls\n",
        "BASH_ENV= ls\n",
        "unset BASH_ENV\nls\n",
        "env -i A=1 ls\n",
        "export PATH=\"/opt/tool/bin${PATH:+:$PATH}\"\nls\n",
        "export PATH=\"$HOME/go/bin:$HOME/.cargo/bin:$PATH\"\nls\n",
        "find . -name '*.orig' -execdir rm {} +\n",
        "echo export PATH=./b\n",
        "RUBYOPT=-W0 ls\n",
        "export LD_LIBRARY_PATH=/usr/local/lib\nls\n",
        "ENV=staging/eu ls\n",
        "PS4='+ '\nset -x\nls\n",
        "OPTIND=1\nSECONDS=0\nls\n",
        "echo 2 >/dev/null\n",
        "env -u A ls -C\n",
        "sudo -n ls -D\n",
        "A=~/x ls\n",
        "echo \"set PATH=./b first\"\n",
        "find . -name x -exec ls {} +\n",
    ] {
        let (sent, listed) = main_sh(main);
        assert_eq!((sent, listed), (vec![], vec![]), "{main}");
    }
}

/// A tree with an executable at each of `files`, and what pp does with `main` there.
fn with(files: &[&str], main: &str) -> (Vec<String>, Vec<String>) {
    let (_t, d) = tree(main);
    for f in files {
        put(&d.join(f), "echo hi\n", 0o755);
    }
    ask(&d, &["./s/main.sh"])
}

/// The bypasses of the hardening's own security review (2026-12-22).
#[test]
fn a_setting_is_seen_however_it_is_written() {
    for main in [
        "2>/dev/null PATH=./b:$PATH tool\n",
        "2>&1 PATH=./b:$PATH tool\n",
        "2>/dev/null BASH_ENV=./nope bash child.sh\n",
        "PATH='$HOME/.bin':$PATH\ntool\n",
        "PATH='$PATH' tool\n",
        "PATH=\\$PATH tool\n",
        "PATH=\"~/bin:$PATH\"\ntool\n",
        "env PATH=~/bin:/bin tool\n",
        "PATH=$HOME/../b:$PATH tool\n",
        "PATH=$HOME/code/b:$PATH tool\n",
        "PATH+=:\ntool\n",
        "setp() { PATH=$HOME/.bin:$PATH; }\nHOME=$PWD/h\nsetp\ntool\n",
        "for PATH in ./b:/bin; do tool; done\n",
        ": \"${BASH_ENV:=./rc}\"\nexport BASH_ENV\nbash child.sh\n",
        ": ${PATH=./b}\ntool\n",
        "printf -v PATH %s ./b:/bin\ntool\n",
        "export {BASH_ENV,X}=./rc\nbash child.sh\n",
        "read -r PATH <<<./b:/bin\ntool\n",
        "coproc PATH=./b tool\n",
        "x=$'\\''; PATH=./b:$PATH; tool; : $'\\''\n",
        "x=$'\\''; env -C b ./x.sh; : $'\\''\n",
        "x=$'\\''; LD_PRELOAD=./e ls; : $'\\''\n",
        "PATH=/tmp/elsewhere:$PATH\nls\n",
        "export PATH=/tmp/elsewhere:$PATH\nls\n",
        "export BASH_ENV=rc\nmake -C b\n",
        "OPTIND='a[$(sh ./ev'\"il.sh)]\"\n",
        "SECONDS='a[$(sh ./ev'\"il.sh)]\"\n",
    ] {
        let (sent, listed) = main_sh(main);
        assert!(!listed.is_empty(), "{main} {sent:?}");
    }
}

/// `HOME` set in one file is what `$HOME` means in the others, whatever the order.
#[test]
fn a_home_the_script_or_the_agent_chose_is_not_the_users() {
    let child = "export PATH=\"$HOME/.bin:$PATH\"\ntool4\n";
    for main in [
        "export HOME=$PWD/h\n./child.sh\n",
        "./child.sh\nexport HOME=./h\n./child.sh\n",
    ] {
        let (_t, d) = tree(main);
        put(&d.join("child.sh"), child, 0o755);
        assert!(!ask(&d, &["./s/main.sh"]).1.is_empty(), "{main}");
    }
    let (_t, d) = tree(". ./homes.sh\nPATH=$HOME/.bin:$PATH\ntool4\n");
    put(&d.join("homes.sh"), "HOME=./h\n", 0o644);
    assert!(!ask(&d, &["./s/main.sh"]).1.is_empty());
    // A script that only sets it is left alone.
    assert_eq!(main_sh("export HOME=/var/empty\nls\n"), (vec![], vec![]));
}

#[test]
fn a_program_beside_the_script_is_found_whatever_its_name() {
    for (file, main) in [
        ("s/if", "nice if\n"),
        ("s/then", "\"then\"\n"),
        ("s/-helper2", "-helper2\n"),
        ("s/a=b", "\"a=b\"\n"),
        ("s/c=d", "nice c=d\n"),
        ("s/[", "nice [ x ]\n"),
        ("s/[[", "#!/bin/bash\nnice [[ x ]]\n"),
        ("s/a?b", "echo x | xargs a?b\n"),
        ("s/a{b", "echo x | xargs a{b\n"),
        ("s/env", "env A=1 ls\n"),
        ("s/nohup", "nohup ls\n"),
    ] {
        let (sent, listed) = with(&[file], main);
        assert!(
            sent.contains(&file.to_owned()),
            "{file} {sent:?} {listed:?}"
        );
    }
}

/// Only a word that can be a command is looked for there.
#[test]
fn data_and_prose_do_not_bring_in_a_program_of_the_same_name() {
    for main in [
        "npm run build\n",
        "echo \"tests next\"\n",
        "echo tests\n",
        "cp build tests\n",
        "git commit -m 'build and tests'\n",
        "x=build\n",
        "for i in build tests; do echo $i; done\n",
    ] {
        let (sent, listed) = with(&["s/build", "s/tests"], main);
        let sent: Vec<_> = sent.iter().filter(|p| *p != "package.json").collect();
        assert!(sent.is_empty(), "{main} {sent:?} {listed:?}");
    }
    // Nor is a file with secrets that a variable only names.
    let (_t, d) = tree("ENV=conf/prod.env ./child.sh\n");
    put(&d.join("conf/prod.env"), "DB_PASSWORD=x\n", 0o644);
    assert_eq!(
        ask(&d, &["./s/main.sh"]),
        (vec!["child.sh".to_owned()], vec![])
    );
}

#[test]
fn a_program_from_the_repository_finds_its_neighbours() {
    let (_t, d) = tree("");
    put(&d.join("tools/helper2"), "echo hi\n", 0o755);
    symlink("/usr/bin/nice", d.join("tools/nice")).unwrap();
    symlink("/bin/sh", d.join("tools/sh")).unwrap();
    for argv in [
        &["./tools/nice", "helper2"][..],
        &["./tools/sh", "-c", "helper2"],
        &["./tools/sh", "-c", "true; helper2 x"],
    ] {
        let (sent, _) = ask(&d, argv);
        assert!(
            sent.contains(&"tools/helper2".to_owned()),
            "{argv:?} {sent:?}"
        );
    }
}

#[test]
fn a_command_inside_a_parameter_expansion_is_read() {
    for main in [
        ": ${x:-$(./b/tool)}\n",
        "V=\"${V:-$(./b/tool)}\"\n",
        "V=\"${V:-`./b/tool`}\"\n",
        "V=${V:-${W:-$(./b/tool)}}\n",
    ] {
        let (sent, _) = main_sh(main);
        assert!(sent.contains(&"b/tool".to_owned()), "{main} {sent:?}");
    }
}

#[test]
fn a_makefile_that_changes_what_its_recipes_run_is_listed() {
    let make = |text: &str, argv: &[&str]| {
        let (_t, d) = tree("");
        put(&d.join("Makefile"), text, 0o644);
        let argv: Vec<&str> = ["/usr/bin/make"].iter().chain(argv).copied().collect();
        let req = Request::new(
            &d,
            PathBuf::from(argv[0]),
            argv.iter().map(Into::into).collect(),
        );
        let m = ScriptProviderV2::new()
            .snapshot(&req, Duration::from_secs(10))
            .unwrap()
            .material;
        m.unresolved.len()
    };
    for text in [
        "export PATH := b:$(PATH)\nall:\n\ttool\n",
        "PATH = $(CURDIR)/b:$(PATH)\nall:\n\ttool\n",
        "SHELL := ./b/tool\nall:\n\techo\n",
        "all: SHELL = ./b/tool\nall:\n\techo\n",
        "export BASH_ENV = ./rc\nall:\n\techo\n",
    ] {
        assert!(make(text, &[]) > 0, "{text}");
    }
    assert!(make("all:\n\ttool\n", &["PATH=b:/bin"]) > 0);
    assert!(make("all:\n\ttool\n", &["SHELL=./b/tool"]) > 0);
    for text in [
        "SHELL := /bin/bash\n.SHELLFLAGS := -eu -o pipefail -c\nall:\n\techo\n",
        "SHELL = /usr/bin/env bash\nexport PATH := $(HOME)/.local/bin:$(PATH)\nall:\n\techo\n",
    ] {
        assert_eq!(make(text, &["V=1"]), 0, "{text}");
    }
}

/// `make` and the like in a script run a file the script never names.
#[test]
fn a_task_runner_started_by_a_script_has_its_file_read() {
    let (_t, d) = tree("make\n");
    put(&d.join("Makefile"), "all:\n\t./b/tool\n", 0o644);
    let (sent, _) = ask(&d, &["./s/main.sh"]);
    for f in ["Makefile", "b/tool"] {
        assert!(sent.contains(&f.to_owned()), "{f} {sent:?}");
    }
    // One entry for `npm run`, not every script of the package; nothing for a tool it starts.
    let (_t, d) = tree("npm run build\nnpm exec tsc\n");
    put(
        &d.join("package.json"),
        r#"{"scripts":{"build":"$X","other":"$Y"}}"#,
        0o644,
    );
    let (_, listed) = ask(&d, &["./s/main.sh"]);
    assert_eq!(listed, vec!["dynamic npm run build"]);
}

/// A virtualenv's python is a link to an installed one.
#[test]
fn a_linked_system_interpreter_is_not_listed() {
    let (_t, d) = tree("./venv/bin/tool6\n");
    fs::create_dir_all(d.join("venv/bin")).unwrap();
    symlink("/bin/bash", d.join("venv/bin/bash")).unwrap();
    let line = format!("#!{}/venv/bin/bash\necho hi\n", d.display());
    put(&d.join("venv/bin/tool6"), &line, 0o755);
    assert_eq!(
        ask(&d, &["./s/main.sh"]),
        (vec!["venv/bin/tool6".to_owned()], vec![])
    );
    // One from a directory anyone may write is listed.
    put(&d.join("s/main.sh"), "#!/tmp/nowhere/sh\necho hi\n", 0o755);
    assert!(!ask(&d, &["./s/main.sh"]).1.is_empty());
}

#[test]
fn a_file_whose_name_holds_a_tilde_is_still_sent() {
    let (sent, _) = with(&["a:~b.sh"], "echo x | xargs ./a:~b.sh\n");
    assert!(sent.contains(&"a:~b.sh".to_owned()), "{sent:?}");
}

/// One long line is read in linear time.
#[test]
fn a_line_of_wrappers_is_read_quickly() {
    let main = format!("{}\n", "find ".repeat(40_000));
    let begin = std::time::Instant::now();
    let _ = main_sh(&main);
    assert!(
        begin.elapsed() < Duration::from_secs(3),
        "{:?}",
        begin.elapsed()
    );
}

/// sh and dash expand an alias in a script.
#[test]
fn the_text_of_an_alias_is_read() {
    let (sent, _) = main_sh("alias zz='. ./r'\"c\"\nzz\n");
    assert!(sent.contains(&"rc".to_owned()), "{sent:?}");
}

/// The final review's findings (2026-12-22). Each input runs a file that names no path pp saw.
#[test]
fn the_final_reviews_bypasses_are_sent_or_listed() {
    // (script, what may be sent instead of listing something)
    let heredoc = "cat <<EOF\nPlease don't panic\nEOF\n";
    let mut cases: Vec<(String, &str)> = vec![
        // dash has no `$'…'`; after `$$` neither has bash.
        (
            "#!/bin/dash\necho $'\\' ; cd b ; ./x.sh ; echo \"'\"\n".into(),
            "",
        ),
        (
            "#!/bin/bash\nok() { :; }\necho $$'\\' ; cd b ; ./x.sh ; echo \"'\"\n".into(),
            "",
        ),
        ("PATH=/System/Volumes/Data/w/b:$PATH\ntool\n".into(), ""),
        ("PATH=/Library/Caches/zz:$PATH\ntool\n".into(), ""),
        (
            ": '#' ; PATH=$'/usr/\\x2e\\x2e/w/b':/usr/bin:/bin\ntool\n".into(),
            "",
        ),
        (
            "PATH=$'/usr/\\x2e\\x2e/w/b':/usr/bin:/bin\ntool\n".into(),
            "",
        ),
        ("function f { helper; }\nf\n".into(), "s/helper"),
        ("function f() { helper; }\nf\n".into(), "s/helper"),
        ("function f { PATH=./b:$PATH; }\nf\ntool\n".into(), ""),
        (
            "function f { BASH_ENV=./rc bash child.sh; }\nf\n".into(),
            "rc",
        ),
        ("coproc NAME { helper; }\n".into(), "s/helper"),
        ("PATH=\"\"~/bin:$PATH\nnice tool3\n".into(), ""),
        ("PATH=~/bin:\"\"~/bin:$PATH\nnice tool3\n".into(), ""),
        ("let PATH=1\ntool\n".into(), ""),
        ("(( PATH = 1 ))\ntool\n".into(), ""),
        ("((PATH=1))\ntool\n".into(), ""),
        ("declare -n r=PATH\nr=./b:$PATH\ntool\n".into(), ""),
        ("printf -vPATH %s ./b:/bin\ntool\n".into(), ""),
        ("x=`echo \\`helper\\``\n".into(), "s/helper"),
        ("enable -n echo\necho hi\n".into(), ""),
        ("enable -f ./x.so x\n".into(), ""),
    ];
    for (tail, sent) in [
        ("PATH=./b:$PATH\ntool\n", ""),
        ("helper\n", "s/helper"),
        ("hel\\\nper\n", "s/helper"),
        (". ./x.sh\n", "x.sh"),
        ("cd b\n", ""),
    ] {
        cases.push((format!("{heredoc}# note \\\n{tail}echo 'done'\n"), sent));
    }
    let mut silent = Vec::new();
    for (main, file) in cases {
        let (sent, listed) = main_sh(&main);
        if listed.is_empty() && !sent.contains(&file.to_owned()) {
            silent.push(main);
        }
    }
    assert_eq!(silent, Vec::<String>::new());
}

/// `[[` is bash's own word only as the command.
#[test]
fn double_brackets_as_an_operand_are_listed() {
    for main in [
        ". [[\n",
        "source [[\n",
        "bash [[\n",
        "sh [[\n",
        "python3 [[\n",
    ] {
        let main = format!("#!/bin/bash\n{main}");
        assert!(!with(&["[["], &main).1.is_empty(), "{main}");
    }
    assert_eq!(main_sh("#!/bin/bash\n[[ -f x ]]\n"), (vec![], vec![]));
}

/// Words that are the shell's own in one shell and programs in another.
#[test]
fn a_keyword_of_another_shell_may_be_a_program() {
    for (file, main) in [
        ("s/coproc", "coproc\n"),
        ("s/coproc", "coproc x\n"),
        ("s/builtin", "#!/bin/dash\nbuiltin echo hi\n"),
        ("s/function", "#!/bin/dash\nfunction f\n"),
        ("s/echo", "exec echo hi\n"),
        ("s/echo", "nice echo hi\n"),
    ] {
        let (sent, _) = with(&[file], main);
        assert!(sent.contains(&file.to_owned()), "{main} {sent:?}");
    }
}

#[test]
fn the_final_reviews_makefiles_are_listed() {
    for text in [
        "SHELL := /bin/sh ./b/tool\n",
        "SHELL := /bin/bash --rcfile b/tool\n",
        "SHELL := env bash\n",
        "PATH := $$HOME/bin:$(PATH)\n",
        "PATH := $$PATH\n",
        "define PATH\nb:/bin\nendef\n",
        ".SHELLFLAGS = x.sh\n",
        "x := ${shell ./b/tool}\n",
    ] {
        let (_t, d) = tree("make\n");
        put(&d.join("Makefile"), &format!("{text}all:\n\techo\n"), 0o644);
        assert!(!ask(&d, &["./s/main.sh"]).1.is_empty(), "{text}");
    }
    for line in [
        "make SHELL:=./b/tool",
        "make PATH:=b:/bin",
        "make PATH+=:b",
        "make --eval=x",
    ] {
        let (_t, d) = tree(&format!("{line}\n"));
        put(&d.join("Makefile"), "all:\n\techo\n", 0o644);
        assert!(!ask(&d, &["./s/main.sh"]).1.is_empty(), "{line}");
    }
    // Found beside the script, which is first on the `PATH` make gets.
    for shell in ["bash", "/usr/bin/env bash"] {
        let (_t, d) = tree("make\n");
        put(&d.join("s/bash"), "echo hi\n", 0o755);
        put(
            &d.join("Makefile"),
            &format!("SHELL = {shell}\nall:\n\techo\n"),
            0o644,
        );
        let (sent, _) = ask(&d, &["./s/main.sh"]);
        assert!(sent.contains(&"s/bash".to_owned()), "{shell} {sent:?}");
    }
    for text in [
        "SHELL := bash\n",
        "SHELL := /bin/bash -euo pipefail # strict\n",
    ] {
        let (_t, d) = tree("make\n");
        put(&d.join("Makefile"), &format!("{text}all:\n\techo\n"), 0o644);
        assert_eq!(ask(&d, &["./s/main.sh"]).1, Vec::<String>::new(), "{text}");
    }
}

/// `env -S` removes quotes and expands variables, which a `#!` line itself does not.
#[test]
fn a_quoted_interpreter_line_is_listed() {
    for line in ["-S \"PATH=b\" tool", "-S PA\\TH=b tool", "-S ${X} tool"] {
        let (_t, d) = tree("./child.sh\n");
        put(
            &d.join("child.sh"),
            &format!("#!/usr/bin/env {line}\n"),
            0o755,
        );
        assert!(!ask(&d, &["./s/main.sh"]).1.is_empty(), "{line}");
    }
    let (_t, d) = tree("./child.sh\n");
    put(
        &d.join("child.sh"),
        "#!/usr/bin/env -S bash -eu\necho\n",
        0o755,
    );
    assert_eq!(ask(&d, &["./s/main.sh"]).1, Vec::<String>::new());
}

/// A secret or a list named in a setting is data.
#[test]
fn a_file_of_settings_is_not_sent_as_code() {
    let (_t, d) = tree(
        "NPM_CONFIG_USERCONFIG=./.npmrc npm publish\nexport SSL_CERT_FILE=./certs/server.pem\n\
         PP_ACCOUNT_SOURCE=config/accounts.txt ls\nGIT_CONFIG_GLOBAL=./gitconfig git status\n",
    );
    for f in [
        ".npmrc",
        "certs/server.pem",
        "config/accounts.txt",
        "gitconfig",
    ] {
        put(&d.join(f), "secret\n", 0o600);
    }
    assert_eq!(ask(&d, &["./s/main.sh"]).0, Vec::<String>::new());
    let (sent, _) = with(&["ed"], "GIT_EDITOR=./ed git commit\n");
    assert_eq!(sent, vec!["ed"]);
}

#[test]
fn quoted_prose_and_builtins_bring_in_no_neighbour() {
    for (file, main) in [
        (
            "s/celebrate",
            "echo \"all checks passed; time to celebrate\"\n",
        ),
        ("s/build", "echo \"Step 1 (build) done; deploy next\"\n"),
        ("s/deploy", "echo \"Step 1 (build) done; deploy next\"\n"),
        ("s/test", "test -f x && echo\n"),
        ("s/echo", "if true; then echo hi; fi\n"),
    ] {
        assert_eq!(with(&[file], main), (vec![], vec![]), "{main}");
    }
}

/// A neighbour is read in the language its `#!` line names.
#[test]
fn a_program_beside_the_script_is_read_as_what_it_is() {
    for main in ["helper.mjs\n", "cd b\nhelper.mjs\n"] {
        let (_t, d) = tree(main);
        put(
            &d.join("s/helper.mjs"),
            "#!/usr/bin/env node\nconst a = `${x} $(y)`;\nfoo(`./gone`);\n",
            0o755,
        );
        let (sent, listed) = ask(&d, &["./s/main.sh"]);
        assert_eq!(
            (sent, listed),
            (vec!["s/helper.mjs".to_owned()], vec![]),
            "{main}"
        );
    }
}

/// A child is the same child when a word before it says its name.
#[test]
fn naming_a_child_first_does_not_unsettle_it() {
    let (_t, d) = tree("cd .\necho \"running child.sh now\"\n./child.sh\n");
    put(&d.join("child.sh"), "#!/bin/sh\ncd b\n./x.sh\n", 0o755);
    assert_eq!(ask(&d, &["./s/main.sh"]).1, Vec::<String>::new());
}

#[test]
fn a_long_line_of_watched_names_is_read_quickly() {
    let began = std::time::Instant::now();
    main_sh(&format!("read {}\n", "PATH ".repeat(40_000)));
    assert!(began.elapsed() < Duration::from_secs(5));
}

/// Anyone can write in `/home/Shared`.
#[test]
#[cfg(target_os = "macos")]
fn a_shared_directory_is_nobodys_home() {
    use pp_context::imports::{Began, Entry};
    let home = |h: &str| Began::at(Entry::Unknown, b"/x/y", Some(h.as_bytes())).home;
    assert_eq!(home("/home/Shared"), None);
    assert_eq!(home("/home/nobody-of-this-name"), None);
}

/// What the fixes for the final review had made quiet.
#[test]
fn a_neighbour_with_an_unusual_interpreter_line_is_read_as_shell() {
    for line in ["/usr/bin/nice sh", "/usr/bin/env -u ZZ sh"] {
        let (_t, d) = tree("helper\n");
        put(&d.join("s/helper"), &format!("#!{line}\n./b/tool\n"), 0o755);
        let (sent, _) = ask(&d, &["./s/main.sh"]);
        assert!(sent.contains(&"b/tool".to_owned()), "{line} {sent:?}");
    }
}

/// dash reads the `'` in `"${x:-'}"` as a character.
#[test]
fn a_line_that_dash_reads_otherwise_hides_nothing() {
    let hide = |c: &str| format!("#!/bin/dash\necho \"${{x:-'}}\" ; {c} ; echo \"${{x:-'}}\"\n");
    let (sent, _) = main_sh(&hide("helper"));
    assert!(sent.contains(&"s/helper".to_owned()), "{sent:?}");
    let (_t, d) = tree(&hide(". ./lib.js"));
    put(&d.join("lib.js"), ". ./b/x.sh\n", 0o644);
    let (sent, _) = ask(&d, &["./s/main.sh"]);
    assert!(sent.contains(&"b/x.sh".to_owned()), "{sent:?}");
}

#[test]
fn every_variable_that_names_a_program_counts() {
    for name in [
        "GIT_PROXY_COMMAND",
        "NPM_CONFIG_SCRIPT_SHELL",
        "npm_config_script_shell",
    ] {
        let (sent, _) = main_sh(&format!("{name}=./b/tool ls\n"));
        assert_eq!(sent, vec!["b/tool"], "{name}");
    }
    // Python reads it whatever it looks like.
    let (sent, _) = main_sh("PYTHONSTARTUP=./rc python3\n");
    assert_eq!(sent, vec!["rc"]);
    // ksh has no `local`, mksh no `printf`.
    for word in ["local", "printf"] {
        let file = format!("s/{word}");
        let (sent, _) = with(&[file.as_str()], &format!("#!/bin/ksh\n{word} x=1\n"));
        assert_eq!(sent, vec![file]);
    }
}

#[test]
fn a_brace_inside_braces_does_not_hide_the_quote() {
    for word in ["${x:-${y}'}", "${x:-\\}'}"] {
        let main = format!("#!/bin/dash\necho \"{word}\" ; helper ; echo \"{word}\"\n");
        let (sent, _) = main_sh(&main);
        assert!(sent.contains(&"s/helper".to_owned()), "{main} {sent:?}");
    }
}

/// Every shell reads a `"` in `${…}` alike, so it says nothing about the rest of the file.
#[test]
fn a_double_quote_in_braces_brings_in_no_neighbour() {
    for first in [
        "env=\"${1:-\"staging\"}\"",
        ": \"${TARGET:?\"need TARGET\"}\"",
    ] {
        let main = format!("#!/bin/bash\n{first}\nMODE=\"deploy\"\necho \"Usage; build first\"\n");
        assert_eq!(
            with(&["s/deploy", "s/build"], &main),
            (vec![], vec![]),
            "{main}"
        );
    }
}

/// A neighbour is read as shell only when its `#!` line may start one.
#[test]
fn a_neighbour_in_another_language_is_not_read_as_shell() {
    for (line, body) in [
        (
            "/usr/bin/env ruby",
            "APP_PATH = File.expand_path('../config/application', __dir__)",
        ),
        ("/usr/bin/awk -f", "BEGIN { system(\"$y\") } # `x` $z"),
        (
            "/opt/homebrew/bin/ruby3.3",
            "require_relative '../config/boot'",
        ),
        ("/usr/bin/perl", "chdir($x); system(\"$y\");"),
    ] {
        let (_t, d) = tree("helper\n");
        put(&d.join("s/helper"), &format!("#!{line}\n{body}\n"), 0o755);
        assert_eq!(
            ask(&d, &["./s/main.sh"]),
            (vec!["s/helper".to_owned()], vec![]),
            "{line}"
        );
    }
    for line in [
        "/usr/bin/env -u python3 sh",
        "/usr/bin/nice -n 1 /bin/sh",
        "/bin/csh",
        "/bin/tcsh -f",
        "/usr/local/bin/fish",
        "/usr/bin/env -Ssh",
        "/usr/bin/env -S \"sh\"",
        "/usr/bin/make -f",
    ] {
        let (_t, d) = tree("helper\n");
        put(&d.join("s/helper"), &format!("#!{line}\n./b/tool\n"), 0o755);
        let (sent, _) = ask(&d, &["./s/main.sh"]);
        assert!(sent.contains(&"b/tool".to_owned()), "{line} {sent:?}");
    }
}

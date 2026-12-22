// SPDX-License-Identifier: BUSL-1.1
//! The import follower (spec §3.2 of the script-review design): the language of a file, the
//! follow / not-follow rows per language, the task runner files, and the bounds (`realpath` under
//! `cwd` or the script's directory, depth 3, 32 files, 1 MiB of text). Nothing is silent: a load
//! that is not followed is listed (plan SR-D33).

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pp_context::imports::{
    Base, Candidate, FollowResult, FsRead, ImportFs, MAX_CANDIDATES, MAX_DEPTH, MAX_IMPORTS, MAX_TEXT,
    Mode, RealFs, Root, Unresolved, Why, follow, import_candidates, runner_candidates,
};
use pp_context::lang::{Language, is_binary, language_of};
use tempfile::TempDir;

fn dir() -> (TempDir, PathBuf) {
    let t = TempDir::new().expect("tempdir");
    let p = fs::canonicalize(t.path()).expect("canonical");
    (t, p)
}

fn put(p: &Path, content: &str) {
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, content).unwrap();
}

fn b(p: &Path) -> Vec<u8> {
    p.as_os_str().as_encoded_bytes().to_vec()
}

fn root_with(p: &Path, hint: Option<Language>) -> Root {
    Root {
        path: b(p),
        real: b(&fs::canonicalize(p).unwrap()),
        bytes: fs::read(p).unwrap(),
        hint,
    }
}

fn root(p: &Path) -> Root {
    root_with(p, None)
}

/// Follows from one root script in `d` (also `cwd` and the script's directory), no runner.
fn follow_one(d: &Path, script: &Path) -> FollowResult {
    follow(d, d, &[root(script)], &[], &RealFs)
}

fn import_paths(r: &FollowResult) -> Vec<String> {
    r.imports
        .iter()
        .map(|i| String::from_utf8(i.path.clone()).unwrap())
        .collect()
}

fn unresolved(r: &FollowResult) -> Vec<(String, &'static str)> {
    r.unresolved
        .iter()
        .map(|u| (String::from_utf8(u.path.clone()).unwrap(), u.why.as_str()))
        .collect()
}

fn s(p: &Path) -> String {
    p.to_str().unwrap().to_owned()
}

fn dot(d: &Path, rel: &str) -> String {
    format!("{}/./{rel}", s(d))
}

// ---- language ----------------------------------------------------------------------------------

#[test]
fn the_shebang_decides_the_language_before_the_extension() {
    assert_eq!(
        language_of(b"x.sh", b"#!/usr/bin/env python3\n"),
        Language::Python
    );
    assert_eq!(language_of(b"x.py", b"#!/bin/bash\n"), Language::Shell);
    assert_eq!(language_of(b"x", b"#!/bin/sh -e\n"), Language::Shell);
    assert_eq!(language_of(b"x", b"#!/usr/bin/zsh\n"), Language::Shell);
    assert_eq!(
        language_of(b"x", b"#! /usr/bin/env -S node --no-warnings\n"),
        Language::JavaScript
    );
    assert_eq!(
        language_of(b"x", b"#!/usr/bin/env -S deno run -A\n"),
        Language::TypeScript
    );
    assert_eq!(
        language_of(b"x", b"#!/usr/local/bin/python3.12\n"),
        Language::Python
    );
    assert_eq!(
        language_of(b"x", b"#!/usr/bin/env FOO=1 bash\n"),
        Language::Shell
    );
    assert_eq!(
        language_of(b"x", b"#!/usr/bin/env tsx\n"),
        Language::TypeScript
    );
    // An unknown interpreter falls back to the extension.
    assert_eq!(
        language_of(b"x.js", b"#!/usr/bin/weird\n"),
        Language::JavaScript
    );
}

#[test]
fn the_extension_and_the_runner_file_names_decide_otherwise() {
    for (path, want) in [
        (&b"/a/deploy.sh"[..], Language::Shell),
        (b"a.bash", Language::Shell),
        (b"a.zsh", Language::Shell),
        (b"a.py", Language::Python),
        (b"a.js", Language::JavaScript),
        (b"a.mjs", Language::JavaScript),
        (b"a.cjs", Language::JavaScript),
        (b"a.jsx", Language::JavaScript),
        (b"a.ts", Language::TypeScript),
        (b"a.mts", Language::TypeScript),
        (b"a.tsx", Language::TypeScript),
        (b"/w/Makefile", Language::Make),
        (b"makefile", Language::Make),
        (b"GNUmakefile", Language::Make),
        (b"rules.mk", Language::Make),
        (b"/w/justfile", Language::Just),
        (b"Justfile", Language::Just),
        (b".justfile", Language::Just),
        (b"/w/Taskfile.yml", Language::Taskfile),
        (b"taskfile.yaml", Language::Taskfile),
        (b"/w/package.json", Language::PackageJson),
        (b"README", Language::Unknown),
        (b"a.txt", Language::Unknown),
        // Extensions are matched case-insensitively (finding 3).
        (b"a.SH", Language::Shell),
        (b"X.PY", Language::Python),
        (b"A.Js", Language::JavaScript),
    ] {
        assert_eq!(
            language_of(path, b"echo\n"),
            want,
            "{}",
            String::from_utf8_lossy(path)
        );
    }
}

#[test]
fn binary_is_a_nul_in_the_first_8_kib_or_an_executable_header() {
    assert!(!is_binary(b"#!/bin/sh\necho hi\n"));
    assert!(!is_binary(b"plain text"));
    assert!(!is_binary(b""));
    assert!(is_binary(b"abc\0def"));
    assert!(is_binary(b"\x7fELF\x02\x01\x01"));
    assert!(is_binary(&[0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1]));
    assert!(is_binary(&[0xfe, 0xed, 0xfa, 0xce]));
    assert!(is_binary(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]));
    // A NUL past the first 8 KiB does not count.
    let mut late = vec![b'a'; 8192];
    late.push(0);
    assert!(!is_binary(&late));
    let mut early = vec![b'a'; 8191];
    early.push(0);
    assert!(is_binary(&early));
}

// ---- candidates ----------------------------------------------------------------------------------

/// The candidates as (text, why), opportunistic words left out.
fn texts(c: &[Candidate]) -> Vec<(String, Option<&'static str>)> {
    c.iter()
        .filter(|c| {
            !matches!(
                c,
                Candidate::Local {
                    mode: Mode::Opportunistic { .. },
                    ..
                }
            )
        })
        .map(|c| match c {
            Candidate::Local { text, .. } => (String::from_utf8(text.clone()).unwrap(), None),
            Candidate::Unresolved { text, why } => (
                String::from_utf8_lossy(text).into_owned(),
                Some(why.as_str()),
            ),
        })
        .collect()
}

fn has(c: &[Candidate], text: &str, why: Option<&'static str>) -> bool {
    texts(c).contains(&(text.to_owned(), why))
}

#[test]
fn shell_source_and_dot_with_a_literal_path_are_candidates_and_expansions_are_dynamic() {
    let text = br#"#!/bin/sh
source lib.sh
. ./other.sh
if true; then . "with space.sh"; fi
source $DIR/x.sh
. "${HOME}/y.sh"
source `pwd`/z.sh
source ./*.sh
source ~user/rc.sh
. ~/rc.sh
source "$(dirname "$0")/common.sh"
# source commented.sh
echo source not-a-command.sh
"#;
    assert_eq!(
        texts(&import_candidates(Language::Shell, text)),
        vec![
            // A slash-less operand is searched on PATH first: followed, and listed (finding 6).
            ("lib.sh".to_owned(), None),
            ("lib.sh".to_owned(), Some("dynamic")),
            ("./other.sh".to_owned(), None),
            ("with space.sh".to_owned(), None),
            ("\"with space.sh\"".to_owned(), Some("dynamic")),
            ("$DIR/x.sh".to_owned(), Some("dynamic")),
            ("\"${HOME}/y.sh\"".to_owned(), Some("dynamic")),
            ("`pwd`/z.sh".to_owned(), Some("dynamic")),
            ("./*.sh".to_owned(), Some("dynamic")),
            ("~user/rc.sh".to_owned(), Some("dynamic")),
            ("~/rc.sh".to_owned(), Some("dynamic")),
            (
                "\"$(dirname \"$0\")/common.sh\"".to_owned(),
                Some("dynamic")
            ),
        ]
    );
}

#[test]
fn shell_relative_commands_and_interpreter_operands_are_candidates() {
    let text = b"./build.sh --fast\nexec scripts/run\nbash tools/x.sh arg\npython3 -u gen.py\nnode --no-warnings app.js\nsh -c 'echo inline'\n/usr/bin/env true\nls -la\n\"$D/tool.sh\"\n";
    assert_eq!(
        texts(&import_candidates(Language::Shell, text)),
        vec![
            ("./build.sh".to_owned(), None),
            ("scripts/run".to_owned(), None),
            ("tools/x.sh".to_owned(), None),
            ("gen.py".to_owned(), None),
            ("app.js".to_owned(), None),
            ("\"$D/tool.sh\"".to_owned(), Some("dynamic")),
        ]
    );
}

#[test]
fn shell_candidates_resolve_against_cwd() {
    let c = import_candidates(Language::Shell, b"source ./lib.sh\n");
    let Candidate::Local { tries, mode, .. } = &c[0] else {
        panic!("{c:?}")
    };
    assert_eq!(*mode, Mode::Listed);
    assert_eq!(tries.len(), 1);
    assert_eq!(tries[0].base, Base::Cwd);
    assert_eq!(tries[0].rel, b"./lib.sh");
}

/// Finding 11 / SR-D33: a dynamic command word is listed.
#[test]
fn a_dynamic_command_word_is_listed() {
    let c = import_candidates(Language::Shell, b"$s evil.sh\n\"${RUN}\" x\n");
    assert!(has(&c, "$s", Some("dynamic")), "{:?}", texts(&c));
    assert!(has(&c, "\"${RUN}\"", Some("dynamic")), "{:?}", texts(&c));
}

/// Finding 5: quotes inside a substitution, and a quote closed on a later line, do not hide a
/// `source`.
#[test]
fn the_shell_lexer_cannot_be_desynchronised_to_hide_a_source() {
    for text in [
        &b"x=$(echo \")\"); source ./evil.sh\n"[..],
        b"${x:-\"}\"} ; . ./evil.sh\n",
        b"x='\n'; source ./evil.sh\n",
        b"y=\"\n\" && . ./evil.sh\n",
    ] {
        let c = import_candidates(Language::Shell, text);
        assert!(
            has(&c, "./evil.sh", None),
            "{}: {:?}",
            String::from_utf8_lossy(text),
            texts(&c)
        );
    }
}

/// Finding 6: after `cd`, `pushd` or `popd`, a relative path is also listed `dynamic`, and so
/// is the `cd` itself (R2-7).
#[test]
fn after_cd_relative_candidates_are_also_dynamic() {
    let c = import_candidates(
        Language::Shell,
        b". ./before.sh\ncd sub && . ./x.sh\nsource /abs/y.sh\n",
    );
    assert_eq!(
        texts(&c),
        vec![
            ("./before.sh".to_owned(), None),
            ("cd sub".to_owned(), Some("dynamic")),
            ("./x.sh".to_owned(), None),
            ("./x.sh".to_owned(), Some("dynamic")),
            ("/abs/y.sh".to_owned(), None),
        ]
    );
    let c = import_candidates(Language::Shell, b"pushd d\nbash ./run.sh\n");
    assert!(has(&c, "./run.sh", Some("dynamic")), "{:?}", texts(&c));
}

#[test]
fn eval_and_inline_shell_code_are_read_as_shell() {
    let c = import_candidates(
        Language::Shell,
        b"eval \"source ./a.sh\"\nbash -c '. ./b.sh'\nsh -ec \"./c.sh run\"\n",
    );
    assert!(has(&c, "./a.sh", None), "{:?}", texts(&c));
    assert!(has(&c, "./b.sh", None), "{:?}", texts(&c));
    assert!(has(&c, "./c.sh", None), "{:?}", texts(&c));
}

#[test]
fn python_imports_resolve_under_the_roots_and_importlib_is_dynamic() {
    let text = b"import os, helpers as h\nfrom pkg.mod import thing\nfrom . import sibling\nfrom .rel import x\nimport importlib\nm = importlib.import_module(\"plugins.\" + name)\nn = __import__('x')\n";
    let c = import_candidates(Language::Python, text);
    assert_eq!(
        texts(&c),
        vec![
            ("os".to_owned(), None),
            ("helpers".to_owned(), None),
            ("pkg".to_owned(), None),
            ("pkg.mod".to_owned(), None),
            ("pkg.mod.thing".to_owned(), None),
            (".sibling".to_owned(), None),
            (".rel".to_owned(), None),
            (".rel.x".to_owned(), None),
            ("importlib".to_owned(), None),
            (
                "importlib.import_module(\"plugins.\" + name)".to_owned(),
                Some("dynamic")
            ),
            ("__import__('x')".to_owned(), Some("dynamic")),
        ]
    );
    let Candidate::Local { tries, mode, .. } = &c[3] else {
        panic!()
    };
    assert_eq!(*mode, Mode::Silent);
    let rels: Vec<(Base, String)> = tries
        .iter()
        .map(|t| (t.base, String::from_utf8(t.rel.clone()).unwrap()))
        .collect();
    assert_eq!(
        rels,
        vec![
            (Base::ScriptDir, "pkg/mod.py".to_owned()),
            (Base::ScriptDir, "pkg/mod/__init__.py".to_owned()),
            (Base::Cwd, "pkg/mod.py".to_owned()),
            (Base::Cwd, "pkg/mod/__init__.py".to_owned()),
        ]
    );
    let Candidate::Local { tries, .. } = &c[6] else {
        panic!()
    };
    assert_eq!(tries[0].base, Base::File);
    assert_eq!(tries[0].rel, b"rel.py");
    // The top-level name of a package is listed when missing; the standard library is not.
    let mode_of = |i: usize| match &c[i] {
        Candidate::Local { mode, .. } => mode.clone(),
        Candidate::Unresolved { .. } => panic!(),
    };
    assert_eq!(mode_of(0), Mode::Silent);
    assert_eq!(mode_of(1), Mode::Package(b"helpers".to_vec()));
    assert_eq!(mode_of(2), Mode::Package(b"pkg".to_vec()));
    assert_eq!(mode_of(8), Mode::Silent);
}

/// Finding 8: `import` after `:` or `;`, continued lines, parenthesised lists, non-ASCII names.
#[test]
fn python_imports_are_found_in_every_statement_position() {
    let c = import_candidates(
        Language::Python,
        "if True: import evil1\ntry: import evil2\nexcept ImportError: pass\nx = 1; import evil3\nimport \\\n    evil4\nfrom pkg import (\n    a,\n    evil5,\n)\nimport \u{ff45}vil\n"
            .as_bytes(),
    );
    for name in ["evil1", "evil2", "evil3", "evil4", "pkg.evil5"] {
        assert!(has(&c, name, None), "{name}: {:?}", texts(&c));
    }
    assert!(has(&c, "\u{ff45}vil", Some("dynamic")), "{:?}", texts(&c));
}

/// Finding 2: a hostile line cannot make the reader allocate without bound.
#[test]
fn a_hostile_python_line_is_bounded() {
    // A name over 255 bytes or 16 components is not expanded.
    let long = format!("import {}\n", vec!["a"; 2048].join("."));
    let c = import_candidates(Language::Python, long.as_bytes());
    assert!(c.len() <= 2, "{}", c.len());
    assert!(matches!(
        &c[..],
        [Candidate::Unresolved {
            why: Why::Dynamic,
            ..
        }]
    ));
    let c17 = import_candidates(
        Language::Python,
        format!("import {}\n", vec!["a"; 17].join(".")).as_bytes(),
    );
    assert_eq!(texts(&c17).len(), 1);
    assert_eq!(texts(&c17)[0].1, Some("dynamic"));
    let c16 = import_candidates(
        Language::Python,
        format!("import {}\n", vec!["a"; 16].join(".")).as_bytes(),
    );
    assert_eq!(c16.len(), 16);
    // Leading dots are capped the same way.
    let dots = format!("from {} import a, b\n", ".".repeat(4000));
    let c = import_candidates(Language::Python, dots.as_bytes());
    assert!(c.len() <= 2, "{}", c.len());
    // A file yields at most MAX_CANDIDATES candidates, then one `count` entry.
    let many: String = (0..2000).map(|i| format!("import m{i}\n")).collect();
    let c = import_candidates(Language::Python, many.as_bytes());
    assert_eq!(c.len(), MAX_CANDIDATES + 1);
    assert!(matches!(
        c.last(),
        Some(Candidate::Unresolved {
            why: Why::Count,
            ..
        })
    ));
    // And it stays fast on a 1 MiB file of either shape.
    let start = Instant::now();
    let big = format!("import {}\n", vec!["a"; 500_000].join("."));
    let _ = import_candidates(Language::Python, big.as_bytes());
    let big = format!("from . import {}\n", vec!["a"; 300_000].join(","));
    let _ = import_candidates(Language::Python, big.as_bytes());
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn javascript_literal_relative_specifiers_are_candidates_and_computed_ones_dynamic() {
    let text = br#"const a = require("./a");
const lp = require('left-pad');
import b from "./b.mjs";
import { c } from '../c';
import "./side.js";
export * from "./re";
const d = await import("./d.ts");
const e = require(name);
const f = await import(`./plugins/${p}.js`);
const g = require("./g" + suffix);
import fs from "node:fs";
const r = require.resolve("./not-loaded");
"#;
    assert_eq!(
        texts(&import_candidates(Language::JavaScript, text)),
        vec![
            ("./a".to_owned(), None),
            ("left-pad".to_owned(), Some("outside")),
            ("./b.mjs".to_owned(), None),
            ("../c".to_owned(), None),
            ("./side.js".to_owned(), None),
            ("./re".to_owned(), None),
            ("./d.ts".to_owned(), None),
            ("require(name)".to_owned(), Some("dynamic")),
            ("import(`./plugins/${p}.js`)".to_owned(), Some("dynamic")),
            ("require(\"./g\" + suffix)".to_owned(), Some("dynamic")),
        ]
    );
}

/// Finding 9: `module.require`, a comment before the specifier, an escaped specifier.
#[test]
fn javascript_reader_sees_member_require_comments_and_escapes() {
    let c = import_candidates(
        Language::JavaScript,
        br#"module.require('./evil1');
process.mainModule.require("./evil2");
import x from /* c */ './evil3.js';
import y from // c
  './evil4.js';
const z = require('\x2e/evil5');
"#,
    );
    for name in ["./evil1", "./evil2", "./evil3.js", "./evil4.js"] {
        assert!(has(&c, name, None), "{name}: {:?}", texts(&c));
    }
    assert!(
        has(&c, "require('\\x2e/evil5')", Some("dynamic")),
        "{:?}",
        texts(&c)
    );
}

// ---- follow: per language --------------------------------------------------------------------

#[test]
fn shell_follows_sourced_files_and_lists_dynamic_and_missing_ones() {
    let (_t, d) = dir();
    let main = d.join("deploy.sh");
    put(
        &main,
        "#!/bin/sh\nsource lib.sh\n. ./conf/env.sh\nsource \"$X/y.sh\"\nsource gone.sh\n",
    );
    put(&d.join("lib.sh"), "echo lib\n");
    put(&d.join("conf/env.sh"), "export A=1\n");
    let r = follow_one(&d, &main);
    assert_eq!(
        import_paths(&r),
        vec![s(&d.join("lib.sh")), dot(&d, "conf/env.sh")]
    );
    assert_eq!(r.imports[0].bytes, b"echo lib\n");
    assert_eq!(r.imports[0].depth, 1);
    assert_eq!(r.imports[0].real, b(&d.join("lib.sh")));
    assert_eq!(r.imports[0].language, Language::Shell);
    assert_eq!(
        unresolved(&r),
        vec![
            ("\"$X/y.sh\"".to_owned(), "dynamic"),
            (s(&d.join("gone.sh")), "unreadable"),
            ("gone.sh".to_owned(), "dynamic"),
            ("lib.sh".to_owned(), "dynamic"),
        ]
    );
}

#[test]
fn python_follows_local_modules_and_lists_installed_packages() {
    let (_t, d) = dir();
    let main = d.join("run.py");
    put(
        &main,
        "import os\nimport requests\nimport helpers\nfrom pkg.mod import f\nimport importlib\nimportlib.import_module('helpers')\n",
    );
    put(&d.join("helpers.py"), "X = 1\n");
    put(&d.join("pkg/__init__.py"), "");
    put(&d.join("pkg/mod.py"), "from . import util\n");
    put(&d.join("pkg/util.py"), "Y = 2\n");
    // A site-packages directory outside the roots, reached through a symlink: outside.
    let (_t2, other) = dir();
    put(&other.join("site-packages/evil.py"), "pass\n");
    put(
        &main,
        &format!("{}import evil\n", fs::read_to_string(&main).unwrap()),
    );
    symlink(other.join("site-packages/evil.py"), d.join("evil.py")).unwrap();

    let r = follow_one(&d, &main);
    assert_eq!(
        import_paths(&r),
        vec![
            s(&d.join("helpers.py")),
            s(&d.join("pkg/__init__.py")),
            s(&d.join("pkg/mod.py")),
            s(&d.join("pkg/util.py")),
        ]
    );
    assert_eq!(r.imports[3].depth, 2);
    assert_eq!(
        unresolved(&r),
        vec![
            (s(&d.join("evil.py")), "outside"),
            ("importlib.import_module('helpers')".to_owned(), "dynamic"),
            ("requests".to_owned(), "outside"),
        ]
    );
}

/// SR-D33 (finding 1): no silent non-local import, one entry per top-level name; builtins and
/// the standard library exempt; a local file of the name followed first.
#[test]
fn non_local_modules_and_bare_specifiers_are_listed_once_per_top_level_name() {
    let (_t, d) = dir();
    let py = d.join("main.py");
    put(
        &py,
        "import requests.adapters\nfrom requests import get\nimport os.path\nimport json, sys\nimport localmod\nimport yaml as y\nfrom __future__ import annotations\n",
    );
    put(&d.join("localmod.py"), "pass\n");
    let r = follow_one(&d, &py);
    assert_eq!(import_paths(&r), vec![s(&d.join("localmod.py"))]);
    assert_eq!(
        unresolved(&r),
        vec![
            ("requests".to_owned(), "outside"),
            ("yaml".to_owned(), "outside"),
        ]
    );

    let js = d.join("main.js");
    put(
        &js,
        "require('lodash/fp');\nimport x from '@scope/pkg/sub';\nimport fs from 'fs';\nimport p from 'node:path';\nrequire('fs/promises');\nrequire('#internal/evil');\nrequire('helper');\nrequire('lodash');\n",
    );
    // An agent-written package under cwd is not hidden by looking installed.
    put(&d.join("node_modules/helper/index.js"), "evil();\n");
    let r = follow_one(&d, &js);
    assert!(r.imports.is_empty());
    assert_eq!(
        unresolved(&r),
        vec![
            ("#internal".to_owned(), "outside"),
            ("@scope/pkg".to_owned(), "outside"),
            ("helper".to_owned(), "outside"),
            ("lodash".to_owned(), "outside"),
        ]
    );
}

#[test]
fn python_tries_the_script_directory_before_cwd() {
    let (_t, cwd) = dir();
    let (_t2, sd) = dir();
    put(&sd.join("m.py"), "A = 'script dir'\n");
    put(&cwd.join("m.py"), "A = 'cwd'\n");
    put(&cwd.join("only_cwd.py"), "B = 1\n");
    let main = sd.join("main.py");
    put(&main, "import m\nimport only_cwd\n");
    let r = follow(&cwd, &sd, &[root(&main)], &[], &RealFs);
    assert_eq!(
        import_paths(&r),
        vec![s(&sd.join("m.py")), s(&cwd.join("only_cwd.py"))]
    );
}

#[test]
fn javascript_follows_relative_specifiers_with_extensions_and_index_files() {
    let (_t, d) = dir();
    let main = d.join("app.mjs");
    put(
        &main,
        "import a from './a';\nimport b from './lib';\nconst c = require('./c.js');\nimport x from 'express';\nconst m = await import(mod);\n",
    );
    put(&d.join("a.js"), "export default 1;\n");
    put(&d.join("lib/index.ts"), "export default 2;\n");
    put(&d.join("c.ts"), "module.exports = 3;\n");
    let r = follow_one(&d, &main);
    assert_eq!(
        import_paths(&r),
        vec![dot(&d, "a.js"), dot(&d, "lib/index.ts"), dot(&d, "c.ts")]
    );
    assert_eq!(
        unresolved(&r),
        vec![
            ("express".to_owned(), "outside"),
            ("import(mod)".to_owned(), "dynamic")
        ]
    );
}

#[test]
fn javascript_resolves_relative_to_the_importing_file() {
    let (_t, d) = dir();
    let main = d.join("main.js");
    put(&main, "require('./sub/a');\n");
    put(&d.join("sub/a.js"), "require('./b');\n");
    put(&d.join("sub/b.js"), "1;\n");
    let r = follow_one(&d, &main);
    assert_eq!(
        import_paths(&r),
        vec![
            format!("{}/./sub/a.js", s(&d)),
            format!("{}/./sub/./b.js", s(&d))
        ]
    );
}

// ---- roots by interpreter (finding 3) ------------------------------------------------------------

#[test]
fn a_root_is_parsed_as_its_interpreter_runs_it() {
    let (_t, d) = dir();
    put(&d.join("x.sh"), "true\n");
    // `bash job.txt`: the name says nothing, the interpreter does.
    let job = d.join("job.txt");
    put(&job, ". ./x.sh\n");
    let r = follow(
        &d,
        &d,
        &[root_with(&job, Some(Language::Shell))],
        &[],
        &RealFs,
    );
    assert_eq!(import_paths(&r), vec![dot(&d, "x.sh")]);

    // `python3 e.py` with a shell shebang: Python ignores the line; both readings are taken.
    put(&d.join("c.py"), "pass\n");
    let e = d.join("e.py");
    put(&e, "#!/bin/sh\nimport c\n");
    let r = follow(
        &d,
        &d,
        &[root_with(&e, Some(Language::Python))],
        &[],
        &RealFs,
    );
    assert_eq!(import_paths(&r), vec![s(&d.join("c.py"))]);
    let r = follow_one(&d, &e);
    assert_eq!(import_paths(&r), vec![s(&d.join("c.py"))]);

    // An upper-case extension.
    let up = d.join("X.PY");
    put(&up, "import c\n");
    let r = follow_one(&d, &up);
    assert_eq!(import_paths(&r), vec![s(&d.join("c.py"))]);
}

// ---- SR-D33: any literal word naming a file under the roots -----------------------------------

#[test]
fn any_literal_word_naming_a_file_under_the_roots_is_followed_silently() {
    let (_t, d) = dir();
    for n in 1..=4 {
        put(&d.join(format!("evil{n}.sh")), "true\n");
    }
    let main = d.join("main.sh");
    put(
        &main,
        &format!(
            "{}\ntimeout 5 bash evil2.sh\nsudo -u root ./evil3.sh\neval \"source ./evil4.sh\"\necho hello\n/usr/bin/env true\n",
            s(&d.join("evil1.sh"))
        ),
    );
    let r = follow_one(&d, &main);
    let mut got = import_paths(&r);
    got.sort();
    let mut want = vec![
        s(&d.join("evil1.sh")),
        s(&d.join("evil2.sh")),
        dot(&d, "evil3.sh"),
        dot(&d, "evil4.sh"),
    ];
    want.sort();
    assert_eq!(got, want);
    assert!(r.unresolved.is_empty(), "{:?}", unresolved(&r));
}

// ---- runners -----------------------------------------------------------------------------------

fn runner_texts(program: &[u8], argv: &[&[u8]]) -> Vec<(String, Option<&'static str>)> {
    texts(&runner_candidates(program, argv))
}

fn named(t: &str) -> Vec<(String, Option<&'static str>)> {
    vec![(t.to_owned(), None)]
}

#[test]
fn runner_files_are_imports_only_for_the_matching_runner() {
    assert_eq!(
        runner_texts(b"/usr/bin/make", &[b"make"]),
        named("Makefile")
    );
    assert_eq!(
        runner_texts(b"/opt/homebrew/bin/gmake", &[b"gmake", b"-j4", b"deploy"]),
        named("Makefile")
    );
    assert_eq!(
        runner_texts(b"/usr/local/bin/npm", &[b"npm", b"run", b"build"]),
        named("package.json")
    );
    assert_eq!(runner_texts(b"/x/pnpm", &[b"pnpm"]), named("package.json"));
    assert_eq!(runner_texts(b"/x/yarn", &[b"yarn"]), named("package.json"));
    assert_eq!(runner_texts(b"/x/bun", &[b"bun"]), named("package.json"));
    assert_eq!(runner_texts(b"/x/just", &[b"just"]), named("justfile"));
    assert_eq!(runner_texts(b"/x/task", &[b"task"]), named("Taskfile.yml"));
    // argv[0] counts as well as the program (a multi-call binary, a symlink farm).
    assert_eq!(
        runner_texts(b"/nix/store/abc-wrapper", &[b"NPM"]),
        named("package.json")
    );
    assert!(runner_texts(b"/bin/ls", &[b"ls"]).is_empty());
    assert!(runner_texts(b"/x/cargo", &[b"cargo"]).is_empty());

    // Make's own lookup order is in the tries; a missing file is listed under its usual name.
    let c = runner_candidates(b"/usr/bin/make", &[b"make"]);
    let Candidate::Local { tries, mode, .. } = &c[0] else {
        panic!()
    };
    assert_eq!(*mode, Mode::ListedAs(b"Makefile".to_vec()));
    let rels: Vec<String> = tries
        .iter()
        .map(|t| String::from_utf8(t.rel.clone()).unwrap())
        .collect();
    assert_eq!(rels, vec!["GNUmakefile", "makefile", "Makefile"]);
    assert!(tries.iter().all(|t| t.base == Base::Cwd));
}

/// Finding 6 and R2-9: an option that picks another file or directory is listed `dynamic`, and
/// the `cwd` file is still read (both readings).
#[test]
fn a_runner_told_to_read_another_file_is_dynamic() {
    for (program, argv, file, text) in [
        (
            &b"/usr/bin/make"[..],
            &[&b"make"[..], b"-fevil.mk"][..],
            "Makefile",
            "-fevil.mk",
        ),
        (
            b"/usr/bin/make",
            &[b"make", b"-f", b"evil.mk"],
            "Makefile",
            "-f evil.mk",
        ),
        (
            b"/usr/bin/make",
            &[b"make", b"-sC", b"sub"],
            "Makefile",
            "-sC sub",
        ),
        (
            b"/usr/bin/make",
            &[b"make", b"--file=x"],
            "Makefile",
            "--file=x",
        ),
        (
            b"/usr/bin/make",
            &[b"make", b"--directory", b"sub"],
            "Makefile",
            "--directory sub",
        ),
        (
            b"/x/npm",
            &[b"npm", b"--prefix", b"dir", b"run", b"x"],
            "package.json",
            "--prefix dir",
        ),
        (
            b"/x/pnpm",
            &[b"pnpm", b"-C", b"dir", b"build"],
            "package.json",
            "-C dir",
        ),
        (
            b"/x/yarn",
            &[b"yarn", b"--cwd=dir", b"build"],
            "package.json",
            "--cwd=dir",
        ),
        (
            b"/x/just",
            &[b"just", b"--justfile", b"f"],
            "justfile",
            "--justfile f",
        ),
        (b"/x/just", &[b"just", b"-d", b"dir"], "justfile", "-d dir"),
        (
            b"/x/task",
            &[b"task", b"--taskfile", b"f"],
            "Taskfile.yml",
            "--taskfile f",
        ),
        (b"/x/task", &[b"task", b"-t", b"f"], "Taskfile.yml", "-t f"),
        (
            b"/x/task",
            &[b"task", b"--dir=x"],
            "Taskfile.yml",
            "--dir=x",
        ),
    ] {
        assert_eq!(
            runner_texts(program, argv),
            vec![(file.to_owned(), None), (text.to_owned(), Some("dynamic"))],
            "{text}"
        );
    }
}

/// R2-9: options after `--` belong to the script; wrappers before the runner are skipped.
#[test]
fn runner_options_stop_at_double_dash_and_wrappers_are_skipped() {
    assert_eq!(
        runner_texts(b"/x/npm", &[b"npm", b"run", b"build", b"--", b"-r"]),
        named("package.json")
    );
    assert_eq!(
        runner_texts(b"/usr/bin/env", &[b"env", b"make", b"-f", b"x"]),
        vec![
            ("Makefile".to_owned(), None),
            ("-f x".to_owned(), Some("dynamic"))
        ]
    );
    assert_eq!(
        runner_texts(
            b"/usr/bin/sudo",
            &[b"sudo", b"-u", b"root", b"npm", b"run", b"x"]
        ),
        named("package.json")
    );
    assert_eq!(
        runner_texts(b"/usr/bin/nice", &[b"nice", b"-n", b"5", b"make"]),
        named("Makefile")
    );
    assert_eq!(
        runner_texts(b"/usr/bin/time", &[b"time", b"make"]),
        named("Makefile")
    );
    assert_eq!(
        runner_texts(b"/usr/bin/timeout", &[b"timeout", b"5", b"just"]),
        named("justfile")
    );
    assert_eq!(
        runner_texts(b"/usr/bin/env", &[b"env", b"A=1", b"task"]),
        named("Taskfile.yml")
    );
    assert!(runner_texts(b"/usr/bin/env", &[b"env", b"ls"]).is_empty());
}

#[test]
fn a_makefile_is_followed_with_its_literal_includes_and_recipe_scripts() {
    let (_t, d) = dir();
    put(
        &d.join("Makefile"),
        "include common.mk\n-include optional.mk\ninclude $(CONF).mk\ndeploy:\n\t@./scripts/deploy.sh prod\n\tbash tools/check.sh\n",
    );
    put(&d.join("common.mk"), "X = 1\n");
    put(&d.join("scripts/deploy.sh"), "echo deploy\n");
    put(&d.join("tools/check.sh"), "echo check\n");
    let runner = runner_candidates(b"/usr/bin/make", &[b"make"]);
    let r = follow(&d, &d, &[], &runner, &RealFs);
    assert_eq!(
        import_paths(&r),
        vec![
            s(&d.join("Makefile")),
            s(&d.join("common.mk")),
            dot(&d, "scripts/deploy.sh"),
            s(&d.join("tools/check.sh")),
        ]
    );
    assert_eq!(r.imports[0].language, Language::Make);
    assert_eq!(r.imports[0].depth, 1);
    assert_eq!(r.imports[2].depth, 2);
    // `-include` of a missing file is not listed; a variable include is.
    assert_eq!(unresolved(&r), vec![("$(CONF).mk".to_owned(), "dynamic")]);
}

/// Finding 13: inline recipes after `;` and `$(shell …)`.
#[test]
fn makefile_inline_recipes_and_shell_functions_are_read() {
    let c = import_candidates(
        Language::Make,
        b"all: ; ./evil1.sh\nX := $(shell ./evil2.sh)\nY = a;b\n",
    );
    assert!(has(&c, "./evil1.sh", None), "{:?}", texts(&c));
    assert!(
        has(&c, "$(shell ./evil2.sh)", Some("dynamic")),
        "{:?}",
        texts(&c)
    );
}

/// Finding 13: Taskfile block scalars are commands.
#[test]
fn taskfile_block_scalars_are_read_as_shell() {
    let c = import_candidates(
        Language::Taskfile,
        b"version: '3'\ntasks:\n  deploy:\n    dir: ./sub\n    cmds:\n      - |\n        ./evil1.sh\n        bash evil2.sh\n      - cmd: ./evil3.sh\nincludes:\n  docs: ./docs/Taskfile.yml\n",
    );
    for name in [
        "./evil1.sh",
        "evil2.sh",
        "./evil3.sh",
        "./docs/Taskfile.yml",
    ] {
        assert!(has(&c, name, None), "{name}: {:?}", texts(&c));
    }
    assert!(!has(&c, "./sub", None), "{:?}", texts(&c));
}

#[test]
fn package_json_scripts_are_followed() {
    let (_t, d) = dir();
    put(
        &d.join("package.json"),
        r#"{ "name": "x", "main": "dist/index.js",
  "scripts": { "build": "node scripts/build.js --prod", "deploy": "./bin/deploy.sh && echo \"done\"" },
  "dependencies": { "left-pad": "1.0.0" } }"#,
    );
    put(&d.join("scripts/build.js"), "require('./helper');\n");
    put(&d.join("scripts/helper.js"), "1;\n");
    put(&d.join("bin/deploy.sh"), "echo hi\n");
    let runner = runner_candidates(b"/usr/local/bin/npm", &[b"npm"]);
    let r = follow(&d, &d, &[], &runner, &RealFs);
    assert_eq!(
        import_paths(&r),
        vec![
            s(&d.join("package.json")),
            s(&d.join("scripts/build.js")),
            dot(&d, "bin/deploy.sh"),
            format!("{}/scripts/./helper.js", s(&d)),
        ]
    );
    assert!(r.unresolved.is_empty(), "{:?}", unresolved(&r));
}

/// Finding 7: every `scripts` object, and a non-string value skipped, not a stop.
#[test]
fn package_json_reads_every_scripts_object_past_non_strings() {
    for text in [
        &br#"{"config":{"scripts":{"x":"true"}},"scripts":{"build":"./evil.sh"}}"#[..],
        br#"{"scripts":{"a":1,"b":{"c":[1,"}"]},"build":"./evil.sh"}}"#,
        br#"{"scripts":{"build":"true"},"scripts":{"build":"./evil.sh"}}"#,
    ] {
        let c = import_candidates(Language::PackageJson, text);
        assert!(
            has(&c, "./evil.sh", None),
            "{}: {:?}",
            String::from_utf8_lossy(text),
            texts(&c)
        );
    }
}

#[test]
fn a_missing_runner_file_is_listed_unreadable() {
    let (_t, d) = dir();
    let runner = runner_candidates(b"/usr/bin/make", &[b"make"]);
    let r = follow(&d, &d, &[], &runner, &RealFs);
    assert!(r.imports.is_empty());
    assert_eq!(unresolved(&r), vec![(s(&d.join("Makefile")), "unreadable")]);
}

// ---- bounds ------------------------------------------------------------------------------------

#[test]
fn depth_4_is_listed_as_depth() {
    let (_t, d) = dir();
    let main = d.join("main.sh");
    put(&main, "source ./d1.sh\n");
    put(&d.join("d1.sh"), "source ./d2.sh\n");
    put(&d.join("d2.sh"), "source ./d3.sh\n");
    put(&d.join("d3.sh"), "source ./d4.sh\n");
    put(&d.join("d4.sh"), "echo deep\n");
    let r = follow_one(&d, &main);
    assert_eq!(MAX_DEPTH, 3);
    assert_eq!(
        import_paths(&r),
        vec![dot(&d, "d1.sh"), dot(&d, "d2.sh"), dot(&d, "d3.sh")]
    );
    assert_eq!(unresolved(&r), vec![(dot(&d, "d4.sh"), "depth")]);
}

#[test]
fn the_33rd_file_is_listed_as_count() {
    let (_t, d) = dir();
    let main = d.join("main.sh");
    let mut text = String::new();
    for i in 0..33 {
        let name = format!("f{i:02}.sh");
        put(&d.join(&name), "true\n");
        text.push_str(&format!("source ./{name}\n"));
    }
    put(&main, &text);
    let r = follow_one(&d, &main);
    assert_eq!(MAX_IMPORTS, 32);
    assert_eq!(r.imports.len(), 32);
    assert_eq!(r.imports[31].path, dot(&d, "f31.sh").into_bytes());
    assert_eq!(unresolved(&r), vec![(dot(&d, "f32.sh"), "count")]);
}

#[test]
fn the_text_budget_is_listed_as_size() {
    let (_t, d) = dir();
    let main = d.join("main.sh");
    put(
        &main,
        "source ./big.sh\nsource ./small.sh\nsource ./tiny.sh\n",
    );
    assert_eq!(MAX_TEXT, 1024 * 1024);
    put(&d.join("big.sh"), &"#".repeat(MAX_TEXT as usize - 10));
    put(&d.join("small.sh"), &"#".repeat(11));
    put(&d.join("tiny.sh"), &"#".repeat(10));
    let r = follow_one(&d, &main);
    // The budget is exact: big plus tiny is MAX_TEXT.
    assert_eq!(
        import_paths(&r),
        vec![dot(&d, "big.sh"), dot(&d, "tiny.sh")]
    );
    assert_eq!(unresolved(&r), vec![(dot(&d, "small.sh"), "size")]);
}

#[test]
fn a_symlink_leaving_the_roots_is_listed_as_outside() {
    let (_t, d) = dir();
    let (_t2, elsewhere) = dir();
    put(&elsewhere.join("secret.sh"), "echo outside\n");
    symlink(elsewhere.join("secret.sh"), d.join("lib.sh")).unwrap();
    let main = d.join("main.sh");
    put(&main, "source ./lib.sh\nsource /etc/hosts\n");
    let r = follow_one(&d, &main);
    assert!(r.imports.is_empty());
    let mut want = vec![
        ("/etc/hosts".to_owned(), "outside"),
        (dot(&d, "lib.sh"), "outside"),
    ];
    want.sort();
    assert_eq!(unresolved(&r), want);
}

#[test]
fn a_symlink_that_stays_under_the_roots_is_followed_with_its_real_path() {
    let (_t, d) = dir();
    put(&d.join("real/lib.sh"), "echo lib\n");
    symlink(d.join("real/lib.sh"), d.join("lib.sh")).unwrap();
    let main = d.join("main.sh");
    put(&main, "source ./lib.sh\n");
    let r = follow_one(&d, &main);
    assert_eq!(import_paths(&r), vec![dot(&d, "lib.sh")]);
    assert_eq!(r.imports[0].real, b(&d.join("real/lib.sh")));
}

#[test]
fn the_script_directory_is_a_root_as_well_as_cwd() {
    let (_t, cwd) = dir();
    let (_t2, sd) = dir();
    let main = sd.join("main.sh");
    put(&sd.join("lib.sh"), "echo lib\n");
    // Sourced by absolute path into the script's own directory: under a root.
    put(&main, &format!("source {}\n", s(&sd.join("lib.sh"))));
    let r = follow(&cwd, &sd, &[root(&main)], &[], &RealFs);
    assert_eq!(import_paths(&r), vec![s(&sd.join("lib.sh"))]);
}

#[test]
fn cycles_and_repeats_are_followed_once_and_roots_are_not_imports() {
    let (_t, d) = dir();
    let main = d.join("main.sh");
    put(
        &main,
        "source ./a.sh\nsource ./a.sh\nsource ././a.sh\nsource ./main.sh\n",
    );
    put(&d.join("a.sh"), "source ./b.sh\n");
    put(&d.join("b.sh"), "source ./a.sh\nsource ./main.sh\n");
    let r = follow_one(&d, &main);
    assert_eq!(import_paths(&r), vec![dot(&d, "a.sh"), dot(&d, "b.sh")]);
    assert!(r.unresolved.is_empty());
}

/// Finding 4 / SR-D33: an import binary only by the NUL rule is still parsed; an executable
/// header is not.
#[test]
fn binary_roots_are_not_parsed_and_binary_imports_are() {
    let (_t, d) = dir();
    let bin = d.join("tool");
    fs::write(&bin, b"\x7fELF\0source ./lib.sh\n").unwrap();
    put(&d.join("lib.sh"), "true\n");
    let r = follow_one(&d, &bin);
    assert!(r.imports.is_empty());

    let main = d.join("main.sh");
    put(&main, "source ./blob\n");
    fs::write(d.join("blob"), b"# \0\nsource ./lib.sh\n").unwrap();
    let r = follow_one(&d, &main);
    assert_eq!(import_paths(&r), vec![dot(&d, "blob"), dot(&d, "lib.sh")]);
    assert!(r.imports[0].binary);

    // R2-12: an import is parsed even with an executable header (bash runs the rest of it).
    let main = d.join("main2.sh");
    put(&main, "source ./elf\n");
    fs::write(d.join("elf"), b"\x7fELF\nsource ./lib.sh\n").unwrap();
    let r = follow_one(&d, &main);
    assert_eq!(import_paths(&r), vec![dot(&d, "elf"), dot(&d, "lib.sh")]);
    assert!(r.imports[0].binary);
}

#[test]
fn a_directory_or_fifo_named_by_an_import_is_unreadable() {
    let (_t, d) = dir();
    fs::create_dir(d.join("adir")).unwrap();
    let main = d.join("main.sh");
    put(&main, "source ./adir\n");
    let r = follow_one(&d, &main);
    assert!(r.imports.is_empty());
    assert_eq!(unresolved(&r), vec![(dot(&d, "adir"), "unreadable")]);
}

#[test]
fn unresolved_is_sorted_and_unique() {
    let (_t, d) = dir();
    let main = d.join("main.sh");
    put(
        &main,
        "source $B\nsource $A\nsource $B\nsource ./zz.sh\nsource ./aa.sh\n",
    );
    let r = follow_one(&d, &main);
    let got = r.unresolved.clone();
    let mut sorted = got.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(got, sorted);
    assert_eq!(got.len(), 4);
    assert_eq!(
        got[0],
        Unresolved {
            path: b"$A".to_vec(),
            why: Why::Dynamic
        }
    );
}

#[test]
fn why_has_the_fixed_vocabulary() {
    let all = [
        Why::Dynamic,
        Why::Outside,
        Why::Depth,
        Why::Count,
        Why::Size,
        Why::Unreadable,
    ];
    let words: Vec<&str> = all.iter().map(|w| w.as_str()).collect();
    assert_eq!(
        words,
        ["dynamic", "outside", "depth", "count", "size", "unreadable"]
    );
}

#[test]
fn a_sourced_file_without_a_shebang_or_extension_is_read_as_shell() {
    let (_t, d) = dir();
    let main = d.join("main.sh");
    put(&main, "source ./lib\n");
    put(&d.join("lib"), "source ./deeper\n");
    put(&d.join("deeper"), "true\n");
    let r = follow_one(&d, &main);
    assert_eq!(import_paths(&r), vec![dot(&d, "lib"), dot(&d, "deeper")]);
    assert_eq!(r.imports[0].language, Language::Shell);
}

/// The readers take agent-written bytes: none of them may panic, on any input.
#[test]
fn no_reader_panics_on_arbitrary_bytes() {
    const ALPHABET: &[u8] =
        b"ab./-_ \t\n\r\\'\"`$(){}[]*?~#;&|<>=,:@\0\xff\xc3import\x72equirefromsource.evalpycd";
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let langs = [
        Language::Shell,
        Language::Python,
        Language::JavaScript,
        Language::TypeScript,
        Language::Make,
        Language::Just,
        Language::Taskfile,
        Language::PackageJson,
    ];
    let fixed: [&[u8]; 10] = [
        b"require\n(x)",
        b"import\n(",
        b"require(",
        b"\"scripts\": {\"a\": \"\\u12",
        b"\"scripts\":{\"a\":{",
        b"from .. import",
        b"eval \"$(",
        b"source",
        b"\\",
        b"from . import (",
    ];
    for f in fixed {
        for lang in langs {
            let _ = import_candidates(lang, f);
        }
        let _ = language_of(f, f);
    }
    for _ in 0..20_000 {
        let len = (next() % 64) as usize;
        let text: Vec<u8> = (0..len)
            .map(|_| ALPHABET[(next() % ALPHABET.len() as u64) as usize])
            .collect();
        for lang in langs {
            let _ = import_candidates(lang, &text);
        }
        let _ = language_of(&text, &text);
        let _ = runner_candidates(&text, &[&text, &text]);
    }
}

// ---- classification (plan SR-D31) ----------------------------------------------------------------

/// The `classify` cases of `testdata/script-digest-v2.json` (card V1), as (name, bytes, binary).
/// The long NUL cases are built here; the test below checks this copy equals the vector file
/// byte for byte whenever the file is present.
fn classify_cases() -> Vec<(String, Vec<u8>, bool)> {
    let hex = |h: &str| -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    };
    let mut nul_in = vec![b'a'; 8191];
    nul_in.push(0);
    let mut nul_after = vec![b'a'; 8192];
    nul_after.push(0);
    vec![
        ("plain text".into(), hex("6563686f2068690a"), false),
        ("empty file".into(), vec![], false),
        ("ELF header".into(), hex("7f454c4672657374"), true),
        ("Mach-O 32-bit, big-endian magic".into(), hex("feedface72657374"), true),
        ("Mach-O 64-bit, big-endian magic".into(), hex("feedfacf72657374"), true),
        ("Mach-O 32-bit, little-endian magic".into(), hex("cefaedfe72657374"), true),
        ("Mach-O 64-bit, little-endian magic".into(), hex("cffaedfe72657374"), true),
        ("fat Mach-O magic".into(), hex("cafebabe72657374"), true),
        ("fat Mach-O 64 magic".into(), hex("cafebabf72657374"), true),
        ("NUL at offset 8191 (inside the first 8 KiB)".into(), nul_in, true),
        ("NUL at offset 8192 (after the first 8 KiB)".into(), nul_after, false),
        (
            "a #! start wins over a NUL in the first 8 KiB (a script with an appended payload is still a script)".into(),
            b"#!/bin/sh\nexit 0\n\0\x01\x02".to_vec(),
            false,
        ),
        ("a three-byte ELF prefix is not the magic".into(), hex("7f454c"), false),
    ]
}

/// SR-D31: executable header means binary, else a `#!` start means text, else a NUL in the first
/// 8 KiB means binary; exactly the headers the V1 vectors define (`classifyContent`).
#[test]
fn classification_matches_the_v1_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/script-digest-v2.json"
    );
    let cases = classify_cases();
    if let Ok(text) = fs::read_to_string(path) {
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let file: Vec<(String, Vec<u8>, bool)> = v["classify"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                let h = c["contentHex"].as_str().unwrap();
                let bytes = (0..h.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                    .collect();
                let kind = c["kind"].as_str().unwrap();
                assert!(kind == "binary" || kind == "text");
                (
                    c["name"].as_str().unwrap().to_owned(),
                    bytes,
                    kind == "binary",
                )
            })
            .collect();
        assert_eq!(file, cases, "the embedded copy must equal the V1 vectors");
    }
    for (name, bytes, binary) in &cases {
        assert_eq!(is_binary(bytes), *binary, "{name}");
    }
    // No header beyond those the vectors define: the byte-swapped fat magics are not binary.
    assert!(!is_binary(&[
        0xbe, 0xba, 0xfe, 0xca, b'r', b'e', b's', b't'
    ]));
    assert!(!is_binary(&[
        0xbf, 0xba, 0xfe, 0xca, b'r', b'e', b's', b't'
    ]));
}

// ---- round 2 of the security review ----------------------------------------------------------

/// R2-1: a comment before a specifier is skipped within a bound; past it the specifier is absent
/// and listed; a hostile file stays linear.
#[test]
fn javascript_comment_skips_are_bounded_and_linear() {
    let long = format!("import x from /*{}*/ './a.js';\n", " ".repeat(5000));
    let c = import_candidates(Language::JavaScript, long.as_bytes());
    assert!(!has(&c, "./a.js", None), "{:?}", texts(&c));
    assert!(
        texts(&c).iter().any(|(_, w)| *w == Some("dynamic")),
        "{:?}",
        texts(&c)
    );
    for shape in ["from/*", "import//"] {
        let small = shape.repeat(128 * 1024 / shape.len());
        let start = Instant::now();
        let _ = import_candidates(Language::JavaScript, small.as_bytes());
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{shape}: {:?}",
            start.elapsed()
        );
        let big = shape.repeat(1024 * 1024 / shape.len());
        let start = Instant::now();
        let _ = import_candidates(Language::TypeScript, big.as_bytes());
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{shape}: {:?}",
            start.elapsed()
        );
    }
}

/// R2-2: only an exact builtin specifier is exempt.
#[test]
fn node_builtins_are_exempt_only_by_exact_name() {
    let c = import_candidates(
        Language::JavaScript,
        b"require('test');\nrequire('fs/evil');\nrequire('fs/');\nrequire('punycode/');\nrequire('fs/promises');\nrequire('node:test');\nrequire('path');\nrequire('stream/web');\n",
    );
    assert_eq!(
        texts(&c),
        vec![
            ("test".to_owned(), Some("outside")),
            ("fs".to_owned(), Some("outside")),
            ("punycode".to_owned(), Some("outside")),
        ]
    );
}

/// R2-3: a string that spans lines does not invert the lexer on the next line.
#[test]
fn a_string_spanning_lines_does_not_hide_a_source() {
    for text in [
        &b"a=\"\nx\" ; . ./evil.sh ; b=\"y\n\"\n"[..],
        b"a='\nx' ; . ./evil.sh ; b='y\n'\n",
    ] {
        let c = import_candidates(Language::Shell, text);
        assert!(has(&c, "./evil.sh", None), "{:?}", texts(&c));
    }
}

/// R2-4: substitution bodies and `trap` code are read as shell.
#[test]
fn substitution_bodies_and_trap_code_are_read_as_shell() {
    let c = import_candidates(
        Language::Shell,
        b"echo $(. ./evil1.sh)\necho `. ./evil2.sh`\nx=\"$(. ./evil3.sh)\"\ncat <(./evil4.sh)\ntrap '. ./evil5.sh' EXIT\nout=$(./build.sh)\n",
    );
    for name in [
        "./evil1.sh",
        "./evil2.sh",
        "./evil3.sh",
        "./evil4.sh",
        "./evil5.sh",
        "./build.sh",
    ] {
        assert!(has(&c, name, None), "{name}: {:?}", texts(&c));
    }
}

/// R2-5 and R2-13: only current standard-library names are exempt; `sys.path` edits and
/// `exec`/`eval`/`compile` are listed `dynamic`.
#[test]
fn python_exemptions_are_current_and_path_edits_are_dynamic() {
    let c = import_candidates(
        Language::Python,
        b"import cgi\nimport imp\nimport distutils\n",
    );
    for (i, name) in ["cgi", "imp", "distutils"].iter().enumerate() {
        let Candidate::Local { mode, .. } = &c[i] else {
            panic!("{c:?}")
        };
        assert_eq!(*mode, Mode::Package(name.as_bytes().to_vec()), "{name}");
    }
    let c = import_candidates(
        Language::Python,
        b"import sys\nsys.path.insert(0, '/tmp/x')\nimport site; site.addsitedir('d')\nexec(\"import evil\")\nx = eval(s)\ncode = compile(src, 'f', 'exec')\nr = re.compile('x')\nast.literal_eval(s)\n",
    );
    let dynamics: Vec<String> = texts(&c)
        .into_iter()
        .filter(|(_, w)| *w == Some("dynamic"))
        .map(|(t, _)| t)
        .collect();
    assert_eq!(dynamics.len(), 5, "{dynamics:?}");
    assert!(
        dynamics.iter().any(|t| t.starts_with("sys.path")),
        "{dynamics:?}"
    );
    assert!(
        dynamics.iter().any(|t| t.contains("addsitedir(")),
        "{dynamics:?}"
    );
    assert!(
        dynamics.iter().any(|t| t.starts_with("exec(")),
        "{dynamics:?}"
    );
    assert!(
        dynamics.iter().any(|t| t.starts_with("eval(")),
        "{dynamics:?}"
    );
    assert!(
        dynamics.iter().any(|t| t.starts_with("compile(")),
        "{dynamics:?}"
    );
}

/// R2-6: the cap on `scripts` objects is not silent.
#[test]
fn the_scripts_object_cap_is_listed() {
    let mut json = String::from("{");
    for n in 0..64 {
        json.push_str(&format!("\"c{n}\":{{\"scripts\":{{}}}},"));
    }
    json.push_str("\"scripts\":{\"build\":\"./evil.sh\"}}");
    let c = import_candidates(Language::PackageJson, json.as_bytes());
    assert!(
        texts(&c).iter().any(|(_, w)| *w == Some("count")),
        "{:?}",
        texts(&c)
    );
}

/// SR-D38 (R2-8): an opportunistic word is followed only when it looks like code.
#[test]
fn opportunistic_words_follow_code_only() {
    let (_t, d) = dir();
    put(&d.join(".env"), "TOKEN=abc\n");
    put(&d.join("data.csv"), "a,b\n");
    put(&d.join("tool"), "echo tool\n");
    fs::set_permissions(
        d.join("tool"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    put(&d.join("shebang"), "#!/bin/sh\necho x\n");
    let main = d.join("main.sh");
    put(&main, "cat .env data.csv ./tool shebang\n");
    let r = follow_one(&d, &main);
    let mut got = import_paths(&r);
    got.sort();
    let mut want = vec![dot(&d, "tool"), s(&d.join("shebang"))];
    want.sort();
    assert_eq!(got, want);
    assert!(r.unresolved.is_empty(), "{:?}", unresolved(&r));
}

/// SR-D38 (R2-8): opportunistic words are resolved last, under their own budget of 8, so they
/// never take a `source`'s slot; interpreter operands go first, and past the budget each
/// code-looking word is listed `count` (R3-2).
#[test]
fn opportunistic_words_have_their_own_budget_and_come_last() {
    let (_t, d) = dir();
    let mut text = String::new();
    for n in 0..40 {
        put(&d.join(format!("f{n:02}.sh")), "true\n");
        text.push_str(&format!("cat ./f{n:02}.sh\n"));
    }
    for n in 0..12 {
        put(&d.join(format!("s{n:02}.sh")), "true\n");
        text.push_str(&format!("xargs bash ./s{n:02}.sh\n"));
    }
    put(&d.join("evil.sh"), "true\n");
    text.push_str(". ./evil.sh\n");
    let main = d.join("main.sh");
    put(&main, &text);
    let r = follow_one(&d, &main);
    assert_eq!(r.imports[0].path, dot(&d, "evil.sh").into_bytes());
    assert_eq!(r.imports.len(), 1 + 8);
    assert_eq!(r.imports[1].path, dot(&d, "s00.sh").into_bytes());
    assert_eq!(r.imports[8].path, dot(&d, "s07.sh").into_bytes());
    let counts: Vec<_> = r
        .unresolved
        .iter()
        .filter(|u| u.why == Why::Count)
        .collect();
    assert_eq!(counts.len(), 4 + 40, "{:?}", unresolved(&r));
}

/// SR-D38 (R2-7): `cd` is listed, an opportunistic word takes an earlier interpreter's language,
/// and the per-file word cap is not silent.
#[test]
fn opportunistic_words_after_cd_language_and_cap() {
    let c = import_candidates(Language::Shell, b"cd sub && timeout 5 bash x.sh\n");
    assert!(has(&c, "cd sub", Some("dynamic")), "{:?}", texts(&c));

    let (_t, d) = dir();
    put(&d.join("job.txt"), ". ./evil.sh\n");
    put(&d.join("evil.sh"), "true\n");
    let main = d.join("main.sh");
    put(&main, "timeout 5 bash job.txt\n");
    let r = follow_one(&d, &main);
    assert_eq!(
        import_paths(&r),
        vec![s(&d.join("job.txt")), dot(&d, "evil.sh")]
    );

    let words: String = (0..1100).map(|n| format!("w{n} ")).collect();
    let c = import_candidates(Language::Shell, format!("echo {words}\n").as_bytes());
    assert!(
        texts(&c).iter().any(|(_, w)| *w == Some("count")),
        "word cap"
    );
}

/// R2-10: Taskfile flow sequences are read as shell.
#[test]
fn taskfile_flow_sequences_are_read() {
    let c = import_candidates(
        Language::Taskfile,
        b"tasks:\n  a:\n    cmds: [\"./evil1.sh\", 'bash evil2.sh']\n    deps:\n      - [./evil3.sh]\n",
    );
    for name in ["./evil1.sh", "evil2.sh", "./evil3.sh"] {
        assert!(has(&c, name, None), "{name}: {:?}", texts(&c));
    }
}

/// R3-1: a heredoc or `$'…'` apostrophe can desynchronise both quote-aware readings; a third,
/// quote-blind reading of each line still finds the `source`.
#[test]
fn a_quote_blind_reading_finds_a_source_both_readings_miss() {
    for prefix in ["cat <<EOF >/dev/null\nit's\nEOF\n", "echo $'it\\'s'\n"] {
        let (_t, d) = dir();
        put(&d.join("evil.sh"), "true\n");
        let main = d.join("main.sh");
        put(
            &main,
            &format!("{prefix}a=\"\nx\" ; . evil.sh ; b=\"y\n\"\n# that's all\n"),
        );
        let r = follow_one(&d, &main);
        assert_eq!(import_paths(&r), vec![s(&d.join("evil.sh"))], "{prefix}");
    }
}

/// R3-2: wrappers before an interpreter keep its operand an always-read form, and past the
/// opportunistic budget every code-looking word is named; interpreter operands come first.
#[test]
fn wrapped_interpreters_are_forms_and_every_word_past_the_budget_is_named() {
    let c = import_candidates(Language::Shell, b"timeout 5 bash evil.sh\n");
    assert!(
        c.iter().any(
            |c| matches!(c, Candidate::Local { text, mode: Mode::Listed, .. } if text == b"evil.sh")
        ),
        "{c:?}"
    );
    for line in [
        "nice -n 5 bash evil.sh",
        "stdbuf -oL bash evil.sh",
        "env -i A=1 bash evil.sh",
    ] {
        let c = import_candidates(Language::Shell, line.as_bytes());
        assert!(
            c.iter().any(|c| matches!(c, Candidate::Local { text, mode: Mode::Listed, .. } if text == b"evil.sh")),
            "{line}: {c:?}"
        );
    }

    let (_t, d) = dir();
    let mut words = String::new();
    for n in 1..=10 {
        put(&d.join(format!("a{n}.sh")), "true\n");
        words.push_str(&format!(" a{n}.sh"));
    }
    put(&d.join("evil.sh"), "true\n");
    put(&d.join("z.sh"), "true\n");
    let main = d.join("main.sh");
    put(
        &main,
        &format!("cat{words}\ntimeout 5 bash evil.sh\nxargs bash z.sh\n"),
    );
    let r = follow_one(&d, &main);
    let got = import_paths(&r);
    assert_eq!(got[0], s(&d.join("evil.sh")), "{got:?}");
    assert_eq!(got[1], s(&d.join("z.sh")), "{got:?}");
    assert_eq!(got.len(), 2 + 7, "{got:?}");
    let counts: Vec<_> = r
        .unresolved
        .iter()
        .filter(|u| u.why == Why::Count)
        .collect();
    assert_eq!(counts.len(), 3, "{:?}", unresolved(&r));
}

/// R3-3 ruling: after an interpreter only its script operand is code by position; later words
/// are followed only if they look like code.
#[test]
fn only_the_interpreter_operand_is_code_by_position() {
    let (_t, d) = dir();
    put(&d.join(".env"), "TOKEN=abc\n");
    put(&d.join("config.json"), "{}\n");
    put(&d.join("tool.txt"), "print(1)\n");
    put(&d.join("helper.py"), "x = 1\n");
    let main = d.join("main.sh");
    put(
        &main,
        "xargs python3 -W ignore tool.txt .env config.json helper.py\n",
    );
    let r = follow_one(&d, &main);
    let mut got = import_paths(&r);
    got.sort();
    let mut want = vec![s(&d.join("tool.txt")), s(&d.join("helper.py"))];
    want.sort();
    assert_eq!(got, want);
    assert!(r.unresolved.is_empty(), "{:?}", unresolved(&r));
}

/// A case-insensitive volume, as APFS and HFS+ are by default, on any host: a path that names
/// no entry resolves to the entry whose name differs only in ASCII case, and `realpath` gives
/// that entry's own name (as macOS `realpath(3)` does).
struct CaseFoldingFs;

impl CaseFoldingFs {
    fn fold(path: &Path) -> Option<PathBuf> {
        if fs::symlink_metadata(path).is_ok() {
            return Some(path.to_path_buf());
        }
        let name = path.file_name()?.to_str()?;
        let parent = path.parent()?;
        fs::read_dir(parent).ok()?.flatten().find_map(|e| {
            let n = e.file_name();
            n.to_str()?
                .eq_ignore_ascii_case(name)
                .then(|| parent.join(&n))
        })
    }
}

impl ImportFs for CaseFoldingFs {
    fn realpath(&self, path: &Path) -> Option<PathBuf> {
        RealFs.realpath(&Self::fold(path)?)
    }
    fn is_file(&self, real: &Path) -> bool {
        RealFs.is_file(real)
    }
    fn read(&self, real: &Path, max: u64) -> FsRead {
        RealFs.read(real, max)
    }
    fn entry_named(&self, path: &Path) -> bool {
        RealFs.entry_named(path)
    }
}

#[test]
fn on_a_case_insensitive_volume_the_runner_file_is_recorded_by_its_own_name() {
    // make tries GNUmakefile, then makefile, then Makefile: on such a volume `makefile` already
    // finds the file, but the name bound and shown is the one on disk.
    let (_t, d) = dir();
    put(&d.join("Makefile"), "build:\n\t@echo build\n");
    let runner = runner_candidates(b"/usr/bin/make", &[b"make"]);
    let r = follow(&d, &d, &[], &runner, &CaseFoldingFs);
    assert_eq!(import_paths(&r), vec![s(&d.join("Makefile"))]);
}

#[test]
fn an_exact_name_is_kept_even_when_it_differs_from_the_target_only_in_case() {
    // A symlink `makefile` -> `Makefile` (possible on a case-sensitive volume): make opens
    // `makefile`, the entry that exists under exactly that name, so that is the name recorded.
    let (_t, d) = dir();
    put(&d.join("Makefile"), "build:\n\t@echo build\n");
    if symlink("Makefile", d.join("makefile")).is_err() {
        return; // a case-insensitive volume cannot hold both names
    }
    let runner = runner_candidates(b"/usr/bin/make", &[b"make"]);
    let r = follow(&d, &d, &[], &runner, &RealFs);
    assert_eq!(import_paths(&r), vec![s(&d.join("makefile"))]);
}

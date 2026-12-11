// SPDX-License-Identifier: BUSL-1.1
//! The child's base environment (PROTOCOL.md §14.1): the allow-list, the fixed `PATH` and the
//! passed names, built purely from pp's inherited environment (C4 review L1), and every
//! code-loading or traffic-redirecting name of the §14.1 list refused (C4 review L2).

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]

mod common;

use common::{cases, vectors};
use pp_core::childenv::{
    ChildEnvError, OsFamily, PassEnvVerdict, child_env_base, child_path, is_inherited,
    is_reserved_pass_env_name, pass_env_verdict,
};
use std::ffi::OsString;

fn pairs(v: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    v.iter().map(|(k, x)| ((*k).into(), (*x).into())).collect()
}

fn names(env: &[(OsString, OsString)]) -> Vec<String> {
    env.iter()
        .map(|(k, _)| k.to_str().unwrap().to_owned())
        .collect()
}

fn get<'a>(env: &'a [(OsString, OsString)], name: &str) -> Option<&'a OsString> {
    env.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

const PARENT: &[(&str, &str)] = &[
    ("PATH", "/tmp/agent-bin:./node_modules/.bin:/usr/bin"),
    ("LD_PRELOAD", "/tmp/evil.so"),
    ("NODE_OPTIONS", "--require /tmp/evil.js"),
    ("FOO", "bar"),
    ("PP_CONFIG_DIR", "/tmp/pp"),
    ("DYLD_INSERT_LIBRARIES", "/tmp/x.dylib"),
    ("HOME", "/home/v"),
    ("LC_ALL", "C.UTF-8"),
    ("LC_lower", "x"),
    ("TERM", "xterm"),
    ("AWS_REGION", "eu-west-1"),
    ("CI", "1"),
    ("TMPDIR", "/tmp"),
];

#[test]
fn the_child_path_is_the_program_dir_plus_the_fixed_list_whatever_pp_path_is() {
    let env = child_env_base(pairs(PARENT), "/opt/x/bin/tool", &[], OsFamily::Linux).unwrap();
    assert_eq!(
        get(&env, "PATH").unwrap(),
        "/opt/x/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    );
    assert_eq!(env.iter().filter(|(k, _)| k == "PATH").count(), 1);
    // Without any PATH in the parent, the child still gets the fixed one.
    let env = child_env_base(pairs(&[]), "/usr/bin/make", &[], OsFamily::MacOs).unwrap();
    assert_eq!(names(&env), ["PATH"]);
    assert_eq!(
        get(&env, "PATH").unwrap(),
        &*child_path("/usr/bin/make", OsFamily::MacOs)
    );
}

#[test]
fn ld_preload_node_options_foo_and_pp_names_are_dropped_and_allow_listed_and_passed_names_kept() {
    let pass = vec!["AWS_REGION".to_owned(), "CI".to_owned()];
    let env = child_env_base(pairs(PARENT), "/usr/bin/make", &pass, OsFamily::Linux).unwrap();
    assert_eq!(
        names(&env),
        [
            "HOME",
            "TERM",
            "TMPDIR",
            "LC_ALL",
            "PATH",
            "AWS_REGION",
            "CI"
        ],
        "allow-list (in list order, then LC_*), then PATH, then the passed names"
    );
    assert_eq!(get(&env, "HOME").unwrap(), "/home/v");
    assert_eq!(get(&env, "LC_ALL").unwrap(), "C.UTF-8");
    assert_eq!(get(&env, "AWS_REGION").unwrap(), "eu-west-1");
    for dropped in [
        "LD_PRELOAD",
        "NODE_OPTIONS",
        "FOO",
        "PP_CONFIG_DIR",
        "DYLD_INSERT_LIBRARIES",
        "LC_lower",
    ] {
        assert!(get(&env, dropped).is_none(), "{dropped}");
    }
}

#[test]
fn a_passed_name_must_be_set_and_passable() {
    let unset = vec!["NOT_SET_ANYWHERE".to_owned()];
    assert_eq!(
        child_env_base(pairs(PARENT), "/usr/bin/make", &unset, OsFamily::Linux),
        Err(ChildEnvError::NotSet("NOT_SET_ANYWHERE".into()))
    );
    for bad in [
        "PATH",
        "HOME",
        "LC_ALL",
        "LD_PRELOAD",
        "NODE_OPTIONS",
        "PP_CONFIG_DIR",
        "1BAD",
    ] {
        let e = child_env_base(
            pairs(PARENT),
            "/usr/bin/make",
            &[bad.to_owned()],
            OsFamily::Linux,
        )
        .unwrap_err();
        assert_eq!(e, ChildEnvError::NotPassable(bad.into()), "{bad}");
    }
    let e = ChildEnvError::NotSet("X".into());
    assert_eq!(e.to_string(), "variable X is not set");
    assert_eq!(e.exit_code(), 65);
}

#[test]
fn the_first_occurrence_of_a_repeated_parent_name_wins() {
    let env = child_env_base(
        pairs(&[("HOME", "/a"), ("HOME", "/b")]),
        "/bin/sh",
        &[],
        OsFamily::Linux,
    )
    .unwrap();
    assert_eq!(get(&env, "HOME").unwrap(), "/a");
    assert_eq!(names(&env), ["HOME", "PATH"]);
}

#[test]
fn every_child_env_vector_program_gives_its_path_through_the_builder() {
    let v = vectors("child-env.json");
    for case in cases(&v, "childPath") {
        let os = match case["os"].as_str().unwrap() {
            "macos" => OsFamily::MacOs,
            "linux" => OsFamily::Linux,
            _ => OsFamily::OtherUnix,
        };
        let env =
            child_env_base(pairs(PARENT), case["program"].as_str().unwrap(), &[], os).unwrap();
        assert_eq!(get(&env, "PATH").unwrap(), case["expect"].as_str().unwrap());
    }
    // Every "ok" vector name, when set, is passed through.
    for case in cases(&v, "passEnv") {
        if case["expect"] != "ok" {
            continue;
        }
        let name = case["name"].as_str().unwrap();
        let env = child_env_base(
            pairs(&[(name, "v")]),
            "/bin/sh",
            &[name.to_owned()],
            OsFamily::Linux,
        )
        .unwrap();
        assert_eq!(get(&env, name).unwrap(), "v", "{name}");
    }
}

#[test]
fn path_is_reserved_for_pass_env_but_never_inherited() {
    assert!(!is_inherited("PATH"));
    assert!(is_reserved_pass_env_name("PATH"));
    for n in [
        "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "TZ", "TMPDIR", "LC_ALL", "LC_CTYPE",
    ] {
        assert!(is_inherited(n), "{n}");
        assert!(is_reserved_pass_env_name(n), "{n}");
    }
    for n in ["LC_", "LC_all", "LC_ALL1", "FOO", "PATH_X"] {
        assert!(!is_inherited(n), "{n}");
    }
}

/// PROTOCOL.md §14.1, verbatim: exact names, then one probe per `*` prefix.
const REFUSED_EXACT: &[&str] = &[
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "NODE_OPTIONS",
    "NODE_PATH",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "CLASSPATH",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "XDG_CONFIG_HOME",
    "TERMINFO",
];
const REFUSED_PREFIX_PROBES: &[&str] = &[
    "LD_X",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_X",
    "DYLD_INSERT_LIBRARIES",
    "MALLOC_X",
    "MALLOC_CONF",
    "NPM_CONFIG_X",
    "npm_config_x",
    "PYTHONX",
    "PYTHONPATH",
    "PYTHON",
    "LUA_INIT",
    "LUA_INIT_5_4",
    "LUA_PATH",
    "LUA_PATH_X",
    "LUA_CPATH",
    "LUA_CPATH_X",
    "GIT_X",
    "GIT_SSH_COMMAND",
    "PP_X",
    "PP_CONFIG_DIR",
];

#[test]
fn every_code_loading_or_redirecting_name_of_section_14_1_is_refused() {
    for name in REFUSED_EXACT.iter().chain(REFUSED_PREFIX_PROBES) {
        assert_eq!(
            pass_env_verdict(name, &[]),
            PassEnvVerdict::Refused,
            "{name}"
        );
        assert_eq!(pass_env_verdict(name, &[]).exit_code(), Some(65), "{name}");
    }
    // Near misses stay passable.
    for name in [
        "LDFLAGS",
        "NODE_ENV",
        "GITHUB_TOKEN",
        "PPX",
        "ENVIRONMENT",
        "DYLDX",
        "MALLOCX",
        "PS1",
        "PAGERX",
        "LUA",
        "RUBY",
        "JAVA_HOME",
        "ENV_X",
        "npm_package_name",
        "https_proxy_x",
    ] {
        assert_eq!(pass_env_verdict(name, &[]), PassEnvVerdict::Ok, "{name}");
    }
}

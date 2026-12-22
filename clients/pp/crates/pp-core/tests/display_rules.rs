// SPDX-License-Identifier: BUSL-1.1
//! The action and Display rules of PROTOCOL.md §8 beyond the vectors (plan C4, §13).

// clippy.toml allows unwrap only inside #[test] functions; these helpers are test code too.
#![allow(clippy::unwrap_used)]

mod common;

use common::{Rng, cases, vectors};
use pp_core::binding::{BindingInput, ContextEntry, ContextOutcome, CoreBinding, Mapping};
use pp_core::display::{DeviceLabel, DisplayError, build_display, vault_url};
use pp_core::wire::WireBinding;

fn base() -> BindingInput {
    let v = vectors("request-digest.json");
    let c = &cases(&v, "cases")[0];
    let wire: WireBinding = serde_json::from_value(c["binding"].clone()).unwrap();
    wire.into_core().unwrap().to_input()
}

fn label() -> DeviceLabel {
    DeviceLabel::new("build-box", "software").unwrap()
}

fn action_for(argv: &[&str], cwd: &str) -> String {
    let mut x = base();
    x.argv = argv.iter().map(|s| (*s).to_owned()).collect();
    x.cwd = cwd.to_owned();
    let b = CoreBinding::new(x).unwrap();
    build_display(&b, &label()).unwrap().1
}

/// The backticks in an action that are not one of CMD's or DIR's delimiters.
fn stray_backticks(action: &str, device: &str) -> bool {
    // Remove "Run ", then CMD up to " in ", DIR up to " on <device> with ".
    let rest = action.strip_prefix("Run ").expect("starts with Run");
    let (cmd, rest) = rest.split_once(" in ").expect("has in");
    let marker = format!(" on {device} with ");
    let (dir, vars) = rest.split_once(&marker).expect("has on … with");
    let delimited = |s: &str| {
        s == "a command"
            || s == "a directory"
            || (s.len() >= 2
                && s.starts_with('`')
                && s.ends_with('`')
                && !s[1..s.len() - 1].contains('`'))
    };
    !(delimited(cmd) && delimited(dir) && !vars.contains('`'))
}

#[test]
fn a_backtick_in_argv0_or_the_cwd_component_is_escaped() {
    let a = action_for(&["./a`b"], "/x/papers-please");
    assert_eq!(
        a,
        "Run `$'./a\\u0060b'` in `papers-please` on build-box with CLOUDFLARE_API_TOKEN"
    );
    let a = action_for(&["ls"], "/x/d`x");
    assert_eq!(
        a,
        "Run `ls` in `$'d\\u0060x'` on build-box with CLOUDFLARE_API_TOKEN"
    );
    assert!(!stray_backticks(&a, "build-box"));
}

#[test]
fn a_long_basename_or_directory_gives_a_command_or_a_directory() {
    let a = action_for(&["/opt/tools/aaaaaaaaaaaaaaaaaaaaaaaaa", "deploy"], "/x/p");
    assert!(a.starts_with("Run a command in `p` "), "{a}");
    let a = action_for(&["aaaaaaaaaaaaaaaaaaaaaaaa"], "/x/p");
    assert!(
        a.starts_with("Run `aaaaaaaaaaaaaaaaaaaaaaaa` in"),
        "24 units fit: {a}"
    );
    let a = action_for(&["./tools/very/long/path/to/wrangler", "deploy"], "/x/p");
    assert!(a.starts_with("Run `…/wrangler deploy` in"), "{a}");
    let a = action_for(&["ls"], "/x/ddddddddddddddddddddddddd");
    assert!(a.starts_with("Run `ls` in a directory on"), "{a}");
    let a = action_for(&["ls"], "/");
    assert!(a.starts_with("Run `ls` in `/` on"), "{a}");
}

#[test]
fn argv_rendering_over_340_characters_is_refused_with_the_fixed_message() {
    let long = "x".repeat(336);
    let mut x = base();
    x.argv = vec!["echo".into(), long.clone()];
    let b = CoreBinding::new(x).unwrap();
    let e = build_display(&b, &label()).unwrap_err();
    assert_eq!(e, DisplayError::RequestLineTooLong);
    assert_eq!(e.code(), "request_line_too_long");
    assert_eq!(
        e.to_string(),
        "command too long to show on the approval page (340 characters)"
    );
    // 340 exactly is fine.
    let mut x = base();
    x.argv = vec!["echo".into(), "x".repeat(335)];
    assert!(build_display(&CoreBinding::new(x).unwrap(), &label()).is_ok());
}

#[test]
fn a_device_name_containing_the_word_with_is_refused() {
    for bad in [
        "MacBook with NPM_TOKEN",
        "x WITH y",
        "With",
        "a wIth",
        "",
        "a  b",
        " a",
        "a ",
        "a`b",
        "é",
    ] {
        let e = DeviceLabel::new(bad, "software").unwrap_err();
        assert_eq!(e, DisplayError::BadDeviceName, "{bad:?}");
    }
    let long = "a".repeat(65);
    assert_eq!(
        DeviceLabel::new(&long, "tpm").unwrap_err(),
        DisplayError::BadDeviceName
    );
    for good in [
        "Withers laptop",
        "without",
        "build box 2",
        "a.b_c-d",
        &*"a".repeat(64),
    ] {
        assert!(DeviceLabel::new(good, "tpm").is_ok(), "{good:?}");
    }
    assert_eq!(
        DeviceLabel::new("x", "hsm").unwrap_err(),
        DisplayError::BadAssurance
    );
    for a in ["enclave-app-bound", "tpm", "software"] {
        assert_eq!(DeviceLabel::new("x", a).unwrap().assurance().as_str(), a);
    }
}

fn random_device_name(rng: &mut Rng) -> String {
    const CH: &[u8] = b"abcXYZ09._-";
    let words = 1 + rng.below(8);
    let mut s = String::new();
    for i in 0..words {
        if i > 0 {
            s.push(' ');
        }
        for _ in 0..1 + rng.below(12) {
            s.push(CH[rng.below(CH.len() as u64) as usize] as char);
        }
    }
    s.truncate(64);
    s.trim_end().to_owned()
}

#[test]
fn the_action_never_exceeds_160_and_never_contains_a_backtick_other_than_its_delimiters() {
    let mut rng = Rng::new(0x00ac_710e);
    let mut checked = 0;
    for _ in 0..5_000 {
        let mut x = base();
        let argc = 1 + rng.below(3) as usize;
        x.argv = (0..argc).map(|_| rng.unicode_string(30)).collect();
        if rng.below(3) == 0 {
            x.argv[0] = format!("{}/{}", rng.unicode_string(10), rng.unicode_string(20));
        }
        if rng.below(2) == 0 && argc > 1 {
            x.argv[1] = "a".repeat(1 + rng.below(16) as usize);
        }
        x.cwd = format!("/{}/{}", rng.unicode_string(8), rng.unicode_string(30)).replace('\0', "x");
        x.argv = x.argv.into_iter().map(|a| a.replace('\0', "x")).collect();
        let n = 1 + rng.below(25) as usize;
        x.env = (0..n)
            .map(|i| Mapping {
                name: format!("{}{i}", "N".repeat(1 + rng.below(120) as usize)),
                reference: "r".into(),
                field: "f".into(),
                version: None,
            })
            .collect();
        let name = random_device_name(&mut rng);
        let Ok(dev) = DeviceLabel::new(&name, "software") else {
            continue;
        };
        let b = CoreBinding::new(x).unwrap();
        match build_display(&b, &dev) {
            Ok((display, action)) => {
                assert!(action.encode_utf16().count() <= 160, "{action}");
                assert!(!stray_backticks(&action, &name), "{action}");
                for s in std::iter::once(&display.headline).chain(display.request_line.iter()) {
                    assert!(s.bytes().all(|c| (0x20..=0x7e).contains(&c)) && !s.contains("  "));
                }
                checked += 1;
            }
            Err(
                DisplayError::RequestLineTooLong
                | DisplayError::FactTooLong
                | DisplayError::ItemTooLong,
            ) => {}
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert!(checked > 1000, "only {checked} actions built");
}

#[test]
fn an_unavailable_provider_and_passed_variables_are_shown_as_facts() {
    let mut x = base();
    x.pass_env = vec!["AWS_REGION".into(), "CI".into()];
    x.context = vec![ContextEntry {
        name: "git".into(),
        outcome: ContextOutcome::Unavailable {
            reason: "timed out after 2 s".into(),
        },
    }];
    let (d, _) = build_display(&CoreBinding::new(x).unwrap(), &label()).unwrap();
    let facts: Vec<(&str, String)> = d
        .facts
        .iter()
        .map(|(l, v)| (l.as_str(), format!("{v}")))
        .collect();
    assert_eq!(facts[3], ("passed variables", "AWS_REGION, CI".to_owned()));
    assert_eq!(
        facts[4],
        ("git", "unavailable: timed out after 2 s".to_owned())
    );
}

/// `vault_url` is the one spelling of a mapping's reference (§8.2): the Display item is
/// `<name> ← <vault_url>`, and pp's not_found refusal reuses it.
#[test]
fn vault_url_is_the_display_items_reference_spelling() {
    let m = |name: &str, reference: &str, field: &str, version: Option<&str>| Mapping {
        name: name.to_owned(),
        reference: reference.to_owned(),
        field: field.to_owned(),
        version: version.map(str::to_owned),
    };
    let token = m("TOKEN", "0exampleitemid0000000000aa", "credential", None);
    let key = m("API_KEY", "cf-prod", "api key", Some("7"));
    assert_eq!(
        vault_url(&token),
        "vault://0exampleitemid0000000000aa/credential"
    );
    assert_eq!(vault_url(&key), "vault://cf-prod/api%20key @7");

    let mut x = base();
    x.env = vec![token, key];
    let b = CoreBinding::new(x).unwrap();
    let (display, _) = build_display(&b, &label()).unwrap();
    let expected: Vec<String> = b
        .env_sorted()
        .into_iter()
        .map(|m| format!("{} ← {}", m.name, vault_url(m)))
        .collect();
    assert_eq!(display.items, expected);
}

/// An unmasked binding's headline gains `, output not masked` (PROTOCOL.md §8.2, NM3(a)); its
/// action and facts are those of the masked twin, and its Display differs only in the headline.
#[test]
fn an_unmasked_binding_has_the_headline_suffix_and_the_same_facts_and_action() {
    let masked = CoreBinding::new(base()).unwrap();
    let mut x = base();
    x.no_masking = true;
    let unmasked = CoreBinding::new(x).unwrap();
    let (dm, am) = build_display(&masked, &label()).unwrap();
    let (du, au) = build_display(&unmasked, &label()).unwrap();
    assert_eq!(au, am);
    assert_eq!(du.facts, dm.facts);
    assert_eq!(du.items, dm.items);
    assert_eq!(du.request_line, dm.request_line);
    assert_eq!(
        du.headline,
        format!(
            "{}{}",
            dm.headline,
            pp_core::display::UNMASKED_HEADLINE_SUFFIX
        )
    );
    assert_eq!(
        du.headline,
        "Run a command with 1 vault secret on build-box, software key, output not masked"
    );
    assert!(!dm.headline.contains("masked"));
    assert_ne!(
        pp_core::display::display_digest(&du, &au).unwrap(),
        pp_core::display::display_digest(&dm, &am).unwrap()
    );
}

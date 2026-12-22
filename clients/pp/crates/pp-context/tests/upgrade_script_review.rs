// SPDX-License-Identifier: BUSL-1.1
//! `scripts/upgrade/vault-prod.sh` must stay reviewable (issue #90): in pp mode it runs itself
//! under `pp run`, and pp refuses a run whose review has more than 64 unresolved imports. This
//! collects the review of the real script, in the real tree, as `pp run` does.
//!
//! What keeps it reviewable: a file that runs is named by its literal path where it runs, never
//! through a variable; a path that is only read or printed is assigned without quotes, which the
//! follower does not take for a file that runs; and no line of printed text starts with a path or
//! an expansion. The shared helper is sourced from the checkout's root, the directory `pp run`
//! starts in, because the follower reads literal paths against it.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pp_context::Request;
use pp_context::script::{MAX_UNRESOLVED, ScriptProviderV2};

/// Entries left free below pp's limit, so a small edit to the script does not stop a deploy.
const HEADROOM: usize = 8;

/// The files the script loads or runs in pp mode: the reviewer must get the text of each.
const LOADED: [&str; 5] = [
    "scripts/upgrade/vault-prod.sh",
    "scripts/upgrade/lib/common.sh",
    "scripts/upgrade/lib/pp-release-key.mjs",
    "scripts/upgrade/lib/wrangler-values.mjs",
    "infra/modules/approvals/access/check.sh",
];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../..")
        .canonicalize()
        .unwrap()
}

#[test]
fn vault_prod_is_reviewable_in_every_step() {
    let root = repo();
    let script = root.join(LOADED[0]);
    for step in [
        None,
        Some("access"),
        Some("release-key"),
        Some("session"),
        Some("token"),
        Some("approvals"),
        Some("vault"),
        Some("check"),
    ] {
        let mut argv = vec![script.clone().into_os_string()];
        argv.extend(step.map(|s| OsString::from(format!("--step={s}"))));
        argv.push("--pp-env-file=/nonexistent/prod.pp.env".into());
        let snapshot = ScriptProviderV2::new()
            .snapshot(&Request::new(&root, &script, argv), Duration::from_secs(30))
            .unwrap_or_else(|e| panic!("step {step:?}: pp refuses the script: {e}"));
        let material = snapshot.material;

        let unresolved: Vec<String> = material
            .unresolved
            .iter()
            .map(|u| format!("{} {}", u.why.as_str(), String::from_utf8_lossy(&u.path)))
            .collect();
        assert!(
            unresolved.len() + HEADROOM <= MAX_UNRESOLVED,
            "step {step:?}: {} unresolved imports, want at most {}:\n{}",
            unresolved.len(),
            MAX_UNRESOLVED - HEADROOM,
            unresolved.join("\n")
        );

        // The remote-code scanner reads comments and messages too: a runner named only in prose
        // puts a false warning on the approval page.
        let remote: Vec<String> = material.remote.iter().map(|r| format!("{r:?}")).collect();
        assert!(
            remote.is_empty(),
            "step {step:?}: remote-code warnings:\n{}",
            remote.join("\n")
        );

        // Comments about the review read as text addressed to the reviewer, which it reports.
        // What keeps the script reviewable is explained here instead.
        for file in material.files.iter().filter_map(|f| f.content.as_ref()) {
            let text = String::from_utf8_lossy(file).to_lowercase();
            for said in ["script review", "reviewable", "reviewer", "issue #90"] {
                assert!(
                    !text.contains(said),
                    "step {step:?}: a file under review says {said:?}"
                );
            }
        }

        let sent: Vec<PathBuf> = material
            .files
            .iter()
            .filter(|f| f.content.is_some())
            .map(|f| PathBuf::from(String::from_utf8(f.file.real.clone()).unwrap()))
            .collect();
        for file in LOADED {
            assert!(
                sent.contains(&root.join(file)),
                "step {step:?}: the reviewer does not get {file}"
            );
        }
        // Named in the script, never run by it: not part of the review (infra/.env is op mode's
        // env file and must not be sent anywhere).
        for file in &sent {
            let rel = file.strip_prefix(&root).unwrap();
            assert!(
                !rel.starts_with("docs") && !rel.ends_with(".env"),
                "step {step:?}: the review holds {}",
                rel.display()
            );
        }
    }
}

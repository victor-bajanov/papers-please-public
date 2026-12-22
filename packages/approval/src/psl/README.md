# src/psl/: the public-suffix list

The approvals Worker decides which hosts belong to one site (a registrable domain) from this list: every host of a
site release set must have `registrableDomain(host)` equal to the set's site (plan
`docs/plans/2026-12-13-provider-release-set.md` RS5–RS7; issue #70 D1). Nothing here is fetched at runtime. The vault
does not carry a copy (RS5): it checks only the suffix rule, and the set ref the approvals Worker verifies binds the
site and every host.

The files are copied from codemode-mcp `packages/providers/browser/src/psl/`, so both repos compute the same site for
every host. That copy is **Chromium's own list at Chrome tag 152.0.7977.64**, ICANN and PRIVATE sections, as Chromium
uses for cookie domains and same-site (so `a.github.io` and `b.github.io` are two sites).

| File | What |
|---|---|
| `rules.generated.ts` | codemode-mcp's generated rules; header comment replaced, everything from `export const PSL_CHROME_TAG` on byte-identical |
| `index.ts` | `publicSuffix(host)`, `registrableDomain(host)`; header comment replaced, code byte-identical |
| `../../test/psl/test_psl.txt` | The publicsuffix/list test vectors, upstream bytes, unedited |

## Pin

| | |
|---|---|
| Source | codemode-mcp `packages/providers/browser/src/psl/` at commit `173e02a41d9bc608a65093dd8aa5e61b1696a01d` (on `main`), copied 2026-12-13 |
| Chrome tag | `152.0.7977.64` (`PSL_CHROME_TAG` in `rules.generated.ts`) |
| List source | `https://chromium.googlesource.com/chromium/src/+/refs/tags/152.0.7977.64/net/base/registry_controlled_domains/effective_tld_names.dat`, sha256 `4155611645690529d1bbea0cfe653b0c45f63b028e0ba039de29a97edc3204ca` (pinned in codemode-mcp; the `.dat` file is not copied here) |
| Rules sha256 (pp) | `d6be004ef8e30ded92361e9afa778e52e6e9cda975a5ad76816d21412221e8f8` |
| Rules sha256 (codemode-mcp) | `1067cf84f66098cb5d2308eddcf328e4c8dec70c750a029d92725104463ff34a` |
| Rules body sha256 | `1ba1eaf537b83821b0bd86422aa36a5961781cc68fc93495e3c6f8d8e479c5bb` (from the `export const PSL_CHROME_TAG` line to the end; the same in both repos) |
| Tests source | `https://raw.githubusercontent.com/publicsuffix/list/8b4c3bc36e0f449abc4e7fb60cd3302535f6bdca/tests/test_psl.txt` |
| Tests sha256 | `8f50ad958916d6a8f79fba2363501475571acce752757f9126fe9d2f17dd920d` |
| Pin test | `test/psl/psl-pin.node.test.ts` |
| Vector tests | `test/psl/psl.node.test.ts` (Node); workerd smoke case `test/psl/psl.test.ts` |

## Licence

`rules.generated.ts` is derived from Chromium's `effective_tld_names.dat`, which is under the Mozilla Public License
2.0 (<https://mozilla.org/MPL/2.0/>); the derived file is under the same licence and its SPDX header says
`MPL-2.0` (the one exception in the SPDX scan, `test/static/scanners.ts`). `test_psl.txt` is dedicated to the public
domain (CC0). `index.ts` is BUSL-1.1, as is the rest of this package.

## Input contract

The functions take a normalised host (lower-case, A-labels) and do not normalise. One trailing dot is accepted and
kept on both results, as Chromium does. Both return `undefined` for IP literals and for hosts they do not handle; a
caller treats `undefined` from `registrableDomain` as "not a member of any site" and refuses.

## Re-vendor

No generator is copied here (a shared refresh script is backlog B3). When codemode-mcp re-vendors its list (it does
so whenever its Chrome pin moves):

1. Copy codemode's `rules.generated.ts` here, keeping this repo's header comment (the lines before
   `export const PSL_CHROME_TAG`), and copy `index.ts` below its header comment if it changed.
2. Update the Pin table and the constants in `test/psl/psl-pin.node.test.ts` (tag, the three rules sha256 values).
3. Run `pnpm --filter @papers-please/approval exec vitest run --config vitest.node.config.ts test/psl` and
   `pnpm --filter @papers-please/approval exec vitest run test/psl/psl.test.ts`. If a vector in `test_psl.txt` fails,
   explain it in the test; never drop it silently.

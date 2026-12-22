# @papers-please/contract

Types and constants shared by [Papers Please](https://github.com/victor-bajanov/papers-please-public) and its callers.

Papers Please gives agents on Cloudflare Workers out-of-band human approval and approval-gated secret release. A caller
asks for approval over a service binding, the approver reviews a plain description of the action on their phone and
approves with a passkey, and the caller then replays the exact request with a grant bound to it. This package is what a
caller compiles against. The Workers themselves live in the main repository.

```sh
npm install @papers-please/contract
```

It is ESM only, ships its own type definitions, and has no runtime dependencies. Encodings and digests use WebCrypto,
so they run in Workers, browsers and Node.js 20 or later.

## What is in it

| Area | Main exports | Design reference |
|---|---|---|
| Provider contract: asking for approval and redeeming grants | `ProviderApi`, `ApprovalRequest`, `Display`, `Target`, `Tier`, `RedeemGrantArgs`, `APPROVAL_CONTRACT` | design §4.2 |
| Display encoding and its digest | `canonicalDisplayBytes`, `DISPLAY_DOMAIN`, `groupedItem` / `parseGroupedItem` | design §4.8 |
| Field limits the approvals Worker enforces | `LIMITS` | design §4.2, §5.3 |
| Vault release contract: consumers reading secrets against a grant | `ConsumerApi`, `ReleaseArgs`, `ReleaseResult`, `Locator`, `VAULT_CONTRACT` | design §5.10 |
| Host rule for vault locators | `normaliseHost`, `locatorMatches` | design §5.10 |
| Adapter seams: vault provider, sign-in, decision channel | `VaultProvider`, `BrowserIdentity`, `DecisionChannel` | design §5.11, §3.7, §5.12 |
| Log correlation: the same 12-hex approval reference the approvals Worker logs | `approvalRef` | |
| `pp` device protocol: binding, digests, request signatures, release HPKE | `validateBinding`, `canonicalRequestBytes`, `signatureBase`, `DEVICE_CONTRACT` | `clients/pp/PROTOCOL.md` |
| `pp` signing (from 0.7.0): SSH key, userauth, SSHSIG and session-bind codecs, the sign request, its checks, digest and Display, the vault's sign verifier | `readSignRequest`, `checkSignRequest`, `signRequestDigestHex`, `buildSignDisplay`, `parsePublicKeyBlob`, `sshFingerprint`, `verifyBind`, `SSH_SIGN_ALGORITHMS`, `SIGN_LIMITS`, `GrantVerifierSignApi` (with `noteSignKeyLabel`), `VAULT_CONTRACT` 3 | `clients/pp/PROTOCOL.md` §6.4, §13.10, §13.11 |

The design is in [`docs/specs/2026-11-20-papers-please-design.md`](https://github.com/victor-bajanov/papers-please-public/blob/main/docs/specs/2026-11-20-papers-please-design.md),
and the `pp` wire protocol in [`clients/pp/PROTOCOL.md`](https://github.com/victor-bajanov/papers-please-public/blob/main/clients/pp/PROTOCOL.md).

## Site release sets

From 0.6.0, one approval on the provider API can release the sign-in entries of several hosts on one site (one
registrable domain). A caller sends `releases` only after `hello().features` lists `RELEASE_SET_FEATURE`.

| Export | What it is |
|---|---|
| `SiteReleaseApprovalRequest`, `SiteReleaseEntry` | Either a plain `ApprovalRequest` without `releases`, or a set: `releases: { host, ref, version? }[]` with target kind `"site"` and no `release` |
| `RELEASE_SET_FEATURE`, `SITE_TARGET_KIND`, `RELEASE_SET_LIMITS` | `"release-set"`, `"site"`, and 2 to 16 entries per set |
| `siteReleaseSetRefOf`, `SITE_RELEASE_SET_DOMAIN` | The set ref every party computes: SHA-256 over the domain label, the site and each entry's host, ref and version |
| `checkSiteReleaseSet`, `isHostUnderSite` | The set rules without hashing: entry count, normalised hosts in strict byte order, each host the site or a subdomain of it |
| `ConsumerApi.releaseSet`, `ReleaseSetArgs`, `ReleaseSetResult` | The vault's all-or-nothing release of a set, one answer per entry in request order |
| `GrantVerifierApi.verifySiteRelease`, `VerifySiteReleaseArgs` | The approvals Worker's check of a set release against its grant |
| `too_many_live_hosts` in `RELEASE_REFUSAL_CODES` | A release would exceed the tenant's cap on hosts a provider session holds live; it carries `retryAfterSeconds` |

Hosts in a set must already be sorted: a reordered set is refused, never re-sorted. A host that is itself a public
suffix (such as `github.io`) is a site of its own and cannot be in a set; use the single-host `release`. An entry with
no version leaves the `version` key out: an own `version: undefined` is refused, not read as absent.

The site set is not the `pp` device set: `releaseSetRefOf`, `ReleaseSetEntry` and `RELEASE_SET_DOMAIN` belong to the
device protocol (variables mapped to vault fields), while site sets use `siteReleaseSetRefOf`, `SiteReleaseEntry` and
`SITE_RELEASE_SET_DOMAIN`.

## Versions

Each contract has its own version constant: `APPROVAL_CONTRACT`, `VAULT_CONTRACT` and `DEVICE_CONTRACT`. A caller
states the version it was built against in `props.contract`. It calls `hello()` once, which reports the versions the
Worker serves and the oldest it still accepts, and refuses to go on outside that range. Within a contract version,
changes are additive only: anything new sits behind a `features` flag that `hello()` announces first. Pin the package
version you build against. Design §4.3 has the full rules.

Releases are built from the public repository by GitHub Actions and published with
[npm provenance](https://docs.npmjs.com/generating-provenance-statements), so each version links to the commit and
workflow run it came from. 0.5.0 was published by hand and has no provenance.

## Licence

Apache-2.0. The rest of Papers Please is BUSL-1.1; see the main repository.

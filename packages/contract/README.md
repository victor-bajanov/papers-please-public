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

## Asking for approval

A caller reaches the approvals Worker over a service binding to its `ProviderApi` entrypoint, with `BindingProps` as the
binding's `props`. This function deletes a project only when that exact deletion has been approved:

```ts
import {
  APPROVAL_CONTRACT,
  concat,
  displayDigestHex,
  hex,
  lp,
  sha256,
  type Caller,
  type Display,
  type ProviderApi,
  type RequestResult,
} from "@papers-please/contract";

type Outcome = { done: true } | { done: false; approval: RequestResult };

/** Deletes a project, but only under a grant for exactly this deletion. */
export async function deleteProject(
  approvals: ProviderApi,
  caller: Caller,
  projectId: string,
  send: () => Promise<void>,
): Promise<Outcome> {
  // Once per isolate is enough in a real caller.
  const { contract, minContract } = await approvals.hello();
  if (APPROVAL_CONTRACT < minContract || APPROVAL_CONTRACT > contract) {
    throw new Error("approval contract mismatch");
  }

  // What the approver sees. Your code writes it, not the model.
  const capability = "example:projects.delete";
  const target = { kind: "project", value: projectId };
  const action = `Delete the project ${projectId}`;
  const display: Display = { headline: "Delete a project", facts: { project: projectId } };

  // What will run. Put everything that decides it in here, length-prefixed.
  const parts = ["example-request-v1", capability, "DELETE", `/v1/projects/${projectId}`];
  const requestDigest = hex(await sha256(concat(...parts.map((p) => lp(p)))));
  const displayDigest = await displayDigestHex(display, action);

  // Redeem first: this succeeds only if this exact request was already approved.
  const grant = await approvals.redeemGrant({ caller, capability, target, requestDigest, displayDigest });
  if (!grant.ok) {
    const approval = await approvals.requestApproval({
      caller,
      capability,
      target,
      display,
      action,
      requestDigest,
      displayDigest,
      tier: 2,
      minTier: 2,
      grant: "once",
      channel: "push",
      idempotencyKey: requestDigest + displayDigest + caller.sessionRef,
    });
    return { done: false, approval };
  }

  const report = (outcome: "executed" | "failed") =>
    approvals.reportOutcome({ caller, grantId: grant.grantId, outcome }).catch(() => {});
  try {
    await send();
  } catch (error) {
    await report("failed");
    throw error;
  }
  await report("executed");
  return { done: true };
}
```

Call it again with the same arguments once the approval is decided. There is nothing to resume: the second call works
out both digests afresh, and the grant is redeemed only if they still match what was approved.

- **Waiting.** `requestApproval` answers `pending` with an `approvalId` and the approval page's `url`. Poll
  `getApproval({ caller, approvalId, waitMs })`, which waits up to 25 seconds, until the status is no longer `pending`.
  Its other statuses (`link_required`, `not_enrolled`, `cooling_down`, `rate_limited`, `session_locked`) mean no approval
  was created. Treat a status you do not know as a refusal.
- **Failing closed.** If a call throws, times out or answers out of range, do not run the action.
- **Who is asking.** `Caller.principal` is your stable id for the user, at most 256 characters. `Caller.sessionRef` is
  the first 16 hex characters of SHA-256 over `papers-please-approval-session` followed by your session id. (The
  package's `sessionRefOf` is a different value, for `pp` devices.)
- **Limits.** `LIMITS` has the length of every field. Text over a limit is refused, not cut.

## What is in it

The main exports of each area; the type definitions list the rest.

| Area | Main exports | Design reference |
|---|---|---|
| Provider contract: asking for approval and redeeming grants | `ProviderApi`, `ApprovalRequest`, `Display`, `Target`, `Tier`, `RedeemGrantArgs`, `APPROVAL_CONTRACT` | design §4.2 |
| Display encoding and its digest | `canonicalDisplayBytes`, `DISPLAY_DOMAIN`, `groupedItem` / `parseGroupedItem` | design §4.8 |
| Field limits the approvals Worker enforces | `LIMITS` | design §4.2, §5.3 |
| Vault release contract: consumers reading secrets against a grant | `ConsumerApi`, `ReleaseArgs`, `ReleaseResult`, `Locator`, `VAULT_CONTRACT` | design §5.10 |
| Host rule for vault locators | `normaliseHost`, `locatorMatches` | design §5.10 |
| Adapter seams: vault provider, sign-in, decision channel | `VaultProvider`, `BrowserIdentity`, `DecisionChannel` | design §5.11, §3.7, §5.12 |
| Log correlation: the same 12-hex approval reference the approvals Worker logs | `approvalRef` | |
| `pp` device protocol: ids, binding, digests, Display, request signatures | `deviceIdOf`, `validateBinding`, `isRefusedEnvName`, `canonicalRequestBytes`, `requestDigestHex`, `buildDeviceDisplay`, `signatureBase`, `verifyDeviceRequest`, `DEVICE_CONTRACT` | `clients/pp/PROTOCOL.md` §5 to §9, §13 |
| `pp` release: HPKE sealing and the server's signature | `sealBase`, `releaseInfo`, `signRelease`, `verifyReleaseSignature` | `clients/pp/PROTOCOL.md` §11 |
| `pp` signing (from 0.7.0): SSH key, userauth, SSHSIG and session-bind codecs, the sign request, its checks, digest and Display, the vault's sign verifier | `readSignRequest`, `checkSignRequest`, `signRequestDigestHex`, `buildSignDisplay`, `parsePublicKeyBlob`, `sshFingerprint`, `parseUserauthRequest`, `parseSshsigSignedData`, `parseGitObject`, `verifyBind`, `SSH_SIGN_ALGORITHMS`, `SIGN_LIMITS`, `GrantVerifierSignApi` (with `noteSignKeyLabel`), `VAULT_CONTRACT` 3 | `clients/pp/PROTOCOL.md` §6.4, §13.10, §13.11 |
| Stated intent (from 0.8.0): the sentence a `pp run` gives for itself | `checkIntent`, `intentProblem`, `intentOf`, `INTENT_MAX` | `clients/pp/PROTOCOL.md` §6.1; script review §2 |
| Script digest version 2 (from 0.8.0): the files a run loads, their kinds, and what could not be followed | `scriptDigestInputV2`, `classifyContent`, `languageOf`, `SCRIPT_V2_LIMITS` | `clients/pp/PROTOCOL.md` §10.3 |
| Script review (from 0.8.0): the review member of a `pp` request, and the review Worker's input and result | `validateReviewMember`, `checkReviewAgainstBinding`, `ReviewApiLike`, `ReviewInput`, `ReviewResult`, `validateReviewResult`, `REVIEW_LIMITS` | `clients/pp/PROTOCOL.md` §13.5; script review §3 to §5 |
| Byte helpers the encodings are built from | `lp`, `concat`, `sha256`, `hex`, `b64urlEncode`, `parseStrictJson`, `isP256Point`, `SshReader`, `q` (display quoting) | `clients/pp/PROTOCOL.md` §2, §7 |

The design is in [`docs/specs/2026-11-20-papers-please-design.md`](https://github.com/victor-bajanov/papers-please-public/blob/main/docs/specs/2026-11-20-papers-please-design.md),
the `pp` wire protocol in [`clients/pp/PROTOCOL.md`](https://github.com/victor-bajanov/papers-please-public/blob/main/clients/pp/PROTOCOL.md),
and script review in [`docs/specs/2026-12-19-script-review-and-intent-design.md`](https://github.com/victor-bajanov/papers-please-public/blob/main/docs/specs/2026-12-19-script-review-and-intent-design.md).

## Script review and intent

From 0.8.0, `DEVICE_CONTRACT` 3 adds a stated intent and the material for an independent review to each `pp run`. A
caller of `ProviderApi` needs none of it: `ApprovalRequest` is unchanged, and its existing `reason` is what a review of
a provider request compares with the Display.

- **Intent.** One line of 1 to 500 UTF-16 code units of clean text, bound into `requestDigest`. `checkIntent` answers
  yes or no, and `intentProblem` says which rule failed.
- **Review member.** The files, inline code, unresolved paths and remote fetches `pp` found. `validateReviewMember`
  checks the shape and the order; `checkReviewAgainstBinding` then checks the hashes and the script digest against the
  request.
- **Review result.** A `ReviewResult` is either `reviewed`, with a description, an accuracy (`matches`, `incomplete` or
  `contradicts`) and a danger flag, or `not-reviewed` with a fixed reason. It comes from a model, so run
  `validateReviewResult` on it wherever it arrives. A result never approves anything.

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

Each contract has its own version constant:

| Constant | Now | Between |
|---|---|---|
| `APPROVAL_CONTRACT` | 1 | A caller and the approvals Worker |
| `VAULT_CONTRACT` | 3 | A consumer and the vault Worker, and the vault and the approvals Worker |
| `DEVICE_CONTRACT` | 3 | `pp` and the approvals Worker, which still serves `MIN_DEVICE_CONTRACT` (1) |

A caller states the version it was built against in `props.contract`. It calls `hello()` once, which reports the versions the
Worker serves and the oldest it still accepts, and refuses to go on outside that range. Within a contract version,
changes are additive only: anything new sits behind a `features` flag that `hello()` announces first. Pin the package
version you build against. Design §4.3 has the full rules.

Releases are built from the public repository by GitHub Actions and published with
[npm provenance](https://docs.npmjs.com/generating-provenance-statements), so each version links to the commit and
workflow run it came from. 0.5.0 was published by hand and has no provenance.

## Licence

Apache-2.0. The rest of Papers Please is BUSL-1.1; see the main repository.

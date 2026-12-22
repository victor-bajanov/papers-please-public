# Papers Please — Design

**Name:** Papers Please (`papers-please`), a nod to the 2013 game.

**Date:** 2026-11-20
**Status:** Accepted, and built through phase 5 (status 2026-12-19). In
production for one tenant since 2026-11-27 (approvals) and
2026-12-03 (vault, `pp` releases only). Phase 5 (browser provider) is built
as a consumer in the Codemode scaffold and registered as a provider and vault
consumer in dev and production (papers-please #49, #50). Merged to `main`
since 2026-12-08: standing approvals (#58), site release sets (#71, #73),
SSH signing with `pp` (#78) and unmasked output (#79). Built since, not
deployed: script review and stated intent (`pp run --intent`, the review
Worker; its gate on standing approvals ships off). Per-phase status is
in §11.
**Scope:** out-of-band human approval and approval-gated secret release for
any Worker in the same Cloudflare account; the first caller is the Codemode
MCP scaffold
**Supersedes:** `docs/specs/2026-11-17-approval-module-design.md` in
`codemode-mcp` (moved here and amended: separate project, separate vault
Worker, enterprise adapters deferred). The scaffold's side of the
integration is `docs/specs/2026-11-20-papers-please-integration-design.md` in
`codemode-mcp`.
**Amended:** 2026-11-20, push-only delivery (D19: URL-mode elicitation
dropped), the phase-0 spike findings (§5.6, §5.8, §9.1, §10, §11), and the
planned `pp` command-line caller with a Secure Enclave device key (D20, §5.13);
2026-12-09, standing approvals (D21, §5.14; plan
`docs/plans/2026-12-08-standing-approvals.md`, cited as SA-Rn for its rulings);
2026-12-13, site release sets and the cap on live released hosts
(papers-please #70, §5.10 "Site release sets"; plan
`docs/plans/2026-12-13-provider-release-set.md`, cited as RSn for its
decisions; contract 0.6.0); 2026-12-14, standing approvals for site
release sets (papers-please #72, §5.14; plan
`docs/plans/2026-12-14-standing-release-sets.md`, cited as SRn for its
decisions; no contract change); 2026-12-16, SSH signing with `pp`
(papers-please #46, #78; §5.10 "SSH signing"; plan
`docs/plans/2026-11-29-pp-ssh-agent.md`; contract 0.7.0); 2026-12-17,
unmasked output with `pp run --no-masking` (papers-please #77, #79; §5.13,
§15; `DEVICE_CONTRACT` 2); 2026-12-19, script review and stated intent
(`docs/specs/2026-12-19-script-review-and-intent-design.md`, cited as
"review spec §n", decisions D22–D30; D2's stated exceptions, §2.2, §3.5,
§5.3, §5.9, §5.10, §5.13, §5.14, §7.2 threats 34–39, §7.3 R-R1 to R-R6;
`DEVICE_CONTRACT` 3, contract 0.8.0)
**Visual companion:** published separately as an artifact ("Papers Please
Design"). An older one ("Approval Module Design") predates the split and
shows the vault inside the consumer

Evidence tags used throughout:

- **[code]** read in the `codemode-mcp` repository at `f6d7624` (Papers Please
  had no code when this was written, so every **[code]** tag refers to the
  first caller).
- **[doc]** read in primary documentation (source named in §10).
- **[snippet]** seen only as a search-engine summary of a primary page; re-check before relying on it.
- **[unverified]** could not be confirmed; listed in §10 and never assumed in the design without a fallback.

---

## 0. Summary

The scaffold already has the *decision* half of human approval: every operation
is classified `allow` / `elicit` / `deny`, inspectors can raise a request to
`elicit`, and the scaffold (not the provider) composes a sanitised dialog from
resolved facts. What it lacks is a *delivery* channel that works where the
client cannot be asked. Today an `elicit` on Claude.ai is a deny
(`outcome: unsupported`) **[code: `elicit.ts`, SECURITY.md §7.9]** (true
when written; Claude.ai gained elicitation in November 2026, A1), and
Optical's surface review keeps destructive operations at `allow` for that
reason **[code: `providers/optical/src/surface-review.ts`]**.

The gap costs more than a few blocked operations. It rules out a whole class
of use: an agent acting with a credential the user keeps in a vault, released
for one purpose after the user has agreed, and never shown to the model.
Releasing a secret is only acceptable with a human decision behind it, and
elicitation support across MCP clients is patchy: some clients offer none,
some a yes/no form only, some only for locally configured servers (§6.3). A
provider that must work everywhere is left with "never release" or "release
without asking", so no provider on the scaffold releases stored secrets
today. Even where a form dialog exists it is a yes/no inside the client the
model is driving, with no second factor. Use cases Papers Please opens:

- **Signed-in browsing.** The agent uses a site in a remote browser as the
  user; the session cookie or header comes from the vault and is injected by
  the host for that site only (§5.10). This is the first consumer.
- **APIs with no OAuth.** A service that only issues API keys can be called
  with the key attached by the host to requests for that service's host,
  through the same gate and vault contract (§4.1, §5.11).
- **Unattended work.** A scheduled or long-running session reaches a step
  that needs a credential while the user is away from the client; the
  request goes to their phone.
- **High-value items.** Every release needs a passkey approval (tier 2 at
  least, §5.10). A credential marked `alwaysAsk` needs a fresh one for every
  release; lesser ones can be reused briefly for the same target and session
  (§4.5).

In each, the approval names the target and the vault entry, the value is
fetched by the vault Worker only after approval, handed to the caller, held
in the caller's memory only, and scrubbed from everything returned to the
model.

Papers Please is a separate project with two Workers:

- the **approvals Worker** (`apps/approvals`) holds approval records, grants,
  passkeys, push subscriptions, tenant policy and audit in Durable Objects
  keyed by tenant + user, serves an approval site behind Cloudflare Access,
  and notifies the approver by Web Push;
- the **vault Worker** (`apps/vault`) is the only holder of vault
  credentials. It releases a secret to a caller only after the approvals
  Worker confirms that the caller holds a matching, live grant.

Callers reach both over service bindings whose caller identity comes from
`ctx.props`. A caller without the bindings behaves exactly as it did before
Papers Please: for the Codemode scaffold that means MCP form elicitation where
the client offers it, and a deny otherwise.

Twenty-one decisions carry the design:

| # | Decision | Why |
|---|---|---|
| D1 | The caller decides *what* needs approval; Papers Please decides *how* it is approved. In the Codemode scaffold, `decision: "elicit"` stays the only trigger, with no new classification. | Every existing `elicit` entry and inspector becomes approvable with no provider change. |
| D2 | **Replay, not resume.** A gated call returns `pending`; after approval the model re-sends the *same* request and a digest-bound grant lets it through. | Keeps "inspected == approved == sent" **[code: `SurfaceReviewEntry.normalizeBody` contract]**; no request bodies stored. Stated exceptions (review spec §5.7): the script, argument and import text a revision 3 `pp run` sends, and the model's review text, kept in the owner's `UserDO` for 30 days; a signed git object's message, display-only, kept 30 days after its approval ends (§5.10). |
| D3 | A grant is bound to `requestDigest` **and** `displayDigest`. | If upstream state changes between approval and replay (the stored contact, the stored event), the re-rendered dialog differs and a new approval is needed. |
| D4 | One origin per tenant (`approve-<tenant>.<domain>`), each with its own Access application, WebAuthn RP ID and push scope. | Tenant isolation is carried by the browser's own origin model and by the Access `aud`, not by a filter. |
| D5 | Durable Objects are named from server-derived identity only: `u:<tenant>:<userId>` and `t:<tenant>`. No handler takes tenant or user from request input. | Cross-tenant and cross-user access has no code path, not a guarded one. |
| D6 | Provider identity is `ctx.props` on the service binding, cross-checked against a registry in the approvals Worker's own config. | Unforgeable without account deploy rights **[doc]**; two-sided config catches a mistyped tenant. |
| D7 | Papers Please introduces its own small user directory and two roles. | The scaffold has none **[code]**; see §3.1 for what "existing tenancy model" actually is. |
| D8 | The approvals Worker never holds provider secrets, vault credentials or secret values. It issues and verifies grants; the **vault Worker** fetches the secret and hands it to the caller (§5.10). | Keeps the approval factor and the secret store in separate deployments: compromising one does not yield the other. |
| D9 | No OAuth scope, upstream or MCP, is added or consulted. | MCP scope is unenforced by design **[code: SECURITY.md §7.3]**; avoids scope-coupled deploys and `invalid_scope`. |
| D10 | Three risk tiers: T1 tap, T2 passkey, T3 passkey + second approver. Default for `elicit` is T2. Tenant policy can raise freely and lower only to a provider-declared floor. A request carrying `release` must resolve to T2: credential release is at least passkey (owner decision, phase-3 item 111; §5.10). | Fatigue control without letting config silently weaken a reviewed entry. |
| D11 | Web Push from the approval origin, VAPID key per deployment, a small in-house RFC 8291/8292 sender on WebCrypto. | `web-push` does not run reliably on Workers; see §5.6. |
| D12 | Every failure of the approval path is a refusal. Absent binding = today's behaviour; present-but-broken binding = deny. | A gated capability must never degrade to `allow`. |
| D13 | **Browser sign-in is an adapter.** Cloudflare Access is the first implementation of a `BrowserIdentity` interface, chosen per tenant; no other code knows which one is in use. (Requirement, §3.7.) The seam is built in phase 1; a second adapter is future work. | Access is priced per user, which is significant for tenants with many users; an in-house OAuth pathway must be able to replace it without touching the security model. |
| D14 | **The secret store is an adapter, inside the vault Worker.** 1Password Connect is the first implementation of a `VaultProvider` contract. Only the vault Worker knows that contract; callers know only the vault Worker's `ConsumerApi`. (Requirement, §5.11.) | 1Password is one possible vault. The contract was checked against HashiCorp Vault, AWS Secrets Manager, Google Secret Manager and Azure Key Vault and adjusted where they differ. |
| D15 | **Every approval carries a plain description of the action**, one sentence built by the host from static text (the OpenAPI operation summary, or a provider template) and the target. It heads the approval page and is returned to the model with `approval_pending`. (§4.8.) | The user must be able to tell what is being asked in one line, and match the prompt on their phone to what the assistant said it was doing. |
| D16 | **How a decision is obtained is an adapter.** The approval site with a passkey is the first `DecisionChannel`; a tenant whose identity provider supports CIBA could have the approvals Worker ask that provider instead. (Requirement, §5.12.) The seam is built in phase 1; the CIBA channel is future work. | Tenants with an existing IAM authenticator app should not need a second enrolment. The approvals Worker stays the party that talks to the IAM provider; providers are unaffected. |
| D17 | **Secrets are released by a separate vault Worker, against a grant the approvals Worker confirms.** The caller presents a grant id; the vault Worker asks the approvals Worker (`GrantVerifierApi`) whether that grant is live and matches the caller's principal, capability and target, and only then reads the vault. (§5.10.) | Vault credentials live in one Worker, not in every consumer; the release check is made by a Worker that did not ask for the secret; D8 holds. |
| D18 | **Papers Please is its own project.** The contract (`@papers-please/contract`: types, `APPROVAL_CONTRACT`, the vault release contract, the adapter interfaces) is Apache-2.0; everything else is BUSL-1.1. Callers depend on the contract package only. (§2.1.) | Any Worker can integrate against permissive types; the service has its own release cadence, security review boundary and licence terms. |
| D19 | **Push is the delivery channel for every caller and client.** An approval is delivered by Web Push to every device the approver enrolled; the caller gets `pending` with the approval page `url` as a convenience link. URL-mode MCP elicitation is not used (dropped 2026-11-20, §6.3, §12). `ApprovalRequest.channel` stays in the contract with `"push"` the only accepted value and `"url"` reserved, so URL mode could return without a contract version bump. (§2.6.) | URL mode puts the prompt wherever the client runs, not on the devices the approver chose, which fails unattended, cloud and Cowork sessions; push reaches phone and laptop alike (first decision wins) and is out of band from the client the model drives. The first caller's spike A3 showed codemode 0.4.2 loses a `-32042` thrown during a tool call (A3). |
| D20 | **A command-line caller with a device key in the Secure Enclave is built for macOS (`pp-agent`, 2026-11-27).** `pp run -- <command>` asks for approval, then injects released secrets into one child process. The device key is non-exportable and meant to be used only through Papers Please's signed helper (the team's signing identity is the boundary: anything it signs can reach the key; §5.13); requests are signed per device (RFC 9421); `pp` waits for the decision rather than replaying; grants bind the exact argv, directory, variable mapping and device, plus facts from optional context providers (git first). (§5.13) | Lets a remotely driven agent use a secret when the owner is reachable only by phone, without a credential any shell can read from the keychain. |
| D21 | **Standing approvals: a decision without a human, created by the owner (2026-12-08).** A standing approval is a record in the user's own `UserDO`, created with a fresh T2 passkey assertion over its spec digest: **timed**, from the approval page (this request's fields, exact; life 15 m, 1 h, 4 h, 12 h or 24 h), or **configured**, on `/grants` (each string field exact or an RE2 pattern; life 1..90 days). On a matching request it is a decision source, not a grant: the approval is inserted already `approved` with the standing actor, a `once` grant is minted, and the grant, redeem and release path is unchanged. The caller still sees `pending` first (no wire change). Tenant policy sets ceilings only, re-applied at every use; off by default; an admin can revoke but never create one. (§5.14.) | Repeated work (a nightly `pp run`, ten deploys in an afternoon) should not need a tap each time. Reusable grants cannot span `pp` runs or sessions without dropping the `recipientKey` binding (§12), so reuse happens one step earlier, at the decision. |

Decisions D22 to D30 (script review and stated intent) are in the review
spec §1.

---

## 1. The first caller: what the Codemode scaffold provides

This section records what the design is fitted to: the Codemode MCP scaffold
as it stands, which is Papers Please's first caller. Everything is **[code]**
in `codemode-mcp`. How the scaffold changes to call Papers Please is in its own
integration design (see the header); this document does not repeat it.

**Decision pipeline.** `handleUpstreamRequest` (`request-handler.ts`) matches
the operation, checks path, query and content type, runs `inspect`, then
`inspectUpstream`, merges with `mostRestrictive`, and on `elicit` calls
`runElicitation`. That function checks `getClientCapabilities()?.elicitation`,
renders `{ headline, facts }` through a provider renderer or the generic
walker, composes the message with `composeDialogMessage` (headline, numbered
`items`, `Request:` line, `Query:`, up to 8 facts, `Attachments:`, fixed
trailer; everything sanitised and length-bounded), sends a single-boolean form
and waits up to 60 s. Outcomes `accepted | declined | cancelled | timeout |
transport-error | unsupported` are audited with the shown facts.

**Identity.** One identity primitive: `principalOf(provider, props)`, the
upstream OAuth `sub` (Google, Xero, Optical). It keys the MCP session binding
(`SESSION_PRINCIPAL_KEY`; a session id presented by another principal gets the
MCP 404), the `TokenBroker` Durable Object (`idFromName(userId)`), and staged
file ownership (`owner`). Xero adds an audit *context* `{ tenantId }`, which is
the upstream Xero organisation, not a Codemode tenant.

**Tenancy.** The README states "no multi-tenant accounting, no shared user
store". The 2026-10-07 review records the owner's threat model as "one
deployment per tenant … cross-user isolation inside one deployment" is in
scope, cross-tenant is not. So the existing model is: **tenant = deployment,
user = principal, no roles, no directory.** Optical's hosted trial
(`optical-trial`) has many users in one deployment and relies on Optical's own
membership list.

**Scopes.** `provider.oauth.scopes` are *upstream* scopes and must match the
upstream allow-list exactly (Optical: `scheduler:read scheduler:write`, else
`invalid_scope`). MCP scope is echoed into the grant and never consulted.
Optical's `admin` and `calendar:raw-token` scopes are deliberately never
requested (`apps/optical/README.md`).

**Durable Objects and config.** Per app: `MCP_OBJECT` and `TOKEN_BROKER`,
SQLite classes declared in `migrations`; config in `wrangler.jsonc` with a
full `env.dev` block (bindings are not inherited); `DEPLOYMENT_NAME` var names
the deployment in audit lines; optional features are detected by binding
presence (staging: `STAGING_D1 && STAGING_R2 && STAGING_UPLOAD_ORIGIN`).
`compatibility_date` is `2025-03-10` on all three apps.

**Audit and logging.** `AUDIT {json}` lines through `createAuditSink`, capped
per field, `elicitFields` redacted unless `ALLOW_PII_IN_LOGS=true`. Sandbox
console output never reaches the Worker log stream. Staging lines carry a
12-hex `fileRef` digest instead of the handle.

**Infra.** OpenTofu `modules/worker`: one KV namespace and an Access
application on `/authorize` per Worker hostname, allow-list by email. Access
there is defence in depth only; the Worker's own consent page is the control.
The Worker does not verify Access JWTs anywhere today.

**Testing.** Vitest with hand-written fakes (`fake-do-state.ts`, `FakeD1`,
`FakeR2`); an attack suite kept in the private repository (one file per
attack family, `REFUTED:` / `FIXED (F-n):` titles, run through its own
Vitest config); a private pen for residuals and live measurements;
operator harnesses under `scripts/harnesses/`; wrangler-config tests
(`apps/optical/src/__tests__/wrangler-config.test.ts`). Papers Please adopts
the same house style; the fakes it needs are copied, not imported, since the
two repositories share no code but the contract package.

**Release.** The scaffold ships `apps`, `packages`, `infra` and `scripts` to
a public mirror through redaction rules, and keeps its `docs/specs` private.
Papers Please's mirror (§8.6) also ships this design document, so the
document, like the code, carries no real hostname or identity.

---

## 2. Architecture

### 2.1 Components

Papers Please is its own repository (`papers-please`), a pnpm workspace:

```
packages/contract/    @papers-please/contract   Apache-2.0  types and constants every caller imports
packages/approval/    @papers-please/approval   BUSL-1.1    approvals Worker library
packages/vault/       @papers-please/vault      BUSL-1.1    vault Worker library and VaultProvider adapters
apps/approvals/       @apps/approvals         BUSL-1.1    deployable Worker: approvals, approvals-dev
apps/vault/           @apps/vault             BUSL-1.1    deployable Worker: vault, vault-dev
infra/                                        BUSL-1.1    OpenTofu: tenant hostnames, Access applications
```

**The contract package** holds everything a caller or an outside adapter
author needs and nothing that runs the service: the `ProviderApi` types and
`APPROVAL_CONTRACT` (§4.2), the vault release contract (`ConsumerApi`,
`GrantVerifierApi`, §5.10), and the adapter interfaces `BrowserIdentity`
(§3.7), `VaultProvider` (§5.11) and `DecisionChannel` (§5.12). It has no
runtime dependencies. Its version moves in lockstep with the contract
versions the Workers serve (§4.3): the server owns `hello()` and
`minContract`, so a contract change and its server change land in one
commit.

**Callers** (the Codemode scaffold first) depend on `@papers-please/contract`
at build time and on nothing from Papers Please at run time unless they add the
bindings. The caller-side client and gate are the caller's own code: for the
scaffold they live in `codemode-mcp` and are described in its integration
design.

**Licensing.** BUSL-1.1 for the service, with its own Change Date and
Additional Use Grant (owner decisions, still open; §8.5); Apache-2.0 for the
contract so that any Worker can integrate and any adapter can be written
against permissive types.

The approvals Worker exports:

| Export | Kind | Reached by | Purpose |
|---|---|---|---|
| `default` | `fetch` handler | Browsers, on tenant hostnames, behind Access; `pp` devices under `/device/v1/`, signed, with Access bypassed (§2.3) | Approval site and PWA; the `pp` `DeviceApi` (§5.13) |
| `ProviderApi` | `WorkerEntrypoint<Env, BindingProps>` | Caller Workers, service binding only | Create, read, cancel approvals; redeem and check grants |
| `GrantVerifierApi` | `WorkerEntrypoint<Env, VerifierProps>` | The vault Worker only, service binding | Confirm that a grant is live and matches a caller, principal, capability and target (§5.10); for a `pp` device, verify the whole signed `release` request and redeem its grant (`verifyDeviceRelease`, §5.13); a read-only pre-check of the same request, `checkDeviceRequest` (no nonce, no grant), which the vault calls before it wakes Connect (§5.10) |
| `UserDO` | Durable Object (SQLite) | Internal | One user in one tenant |
| `TenantDO` | Durable Object (SQLite) | Internal | Directory, policy, tenant audit |

The vault Worker exports:

| Export | Kind | Reached by | Purpose |
|---|---|---|---|
| `default` | `fetch` handler | `pp` devices only, through two zone routes per tenant host (dev, and prod from the vault-backend plan's phase C, C19); no custom domain | Serves only `POST /device/v1/release` and `POST /device/v1/sign` on a host `DEVICE_RELEASE` names (§5.13, phase 4b D2; §5.10 "SSH signing"). 404 (empty body) for anything on a host `DEVICE_RELEASE` does not name; on a named host, `not_found` for every other path and the PROTOCOL §13.9 errors (405, 400, 413) on those two paths; with `DEVICE_RELEASE` absent or `"{}"`, 404 for everything |
| `ConsumerApi` | `WorkerEntrypoint<Env, BindingProps>` | Consumer Workers, service binding only | List entry metadata for a host; release an entry's value against a grant (§5.10) |
| `ConnectContainer` | Durable Object class with a Cloudflare Container (dev; prod from the vault-backend plan's phase C) | The vault Worker's own `CONNECT` binding, one instance named `connect` | Runs 1Password Connect (§5.10). Forwards only `GET /v1/vaults/<id>/items`, `GET /v1/vaults/<id>/items/<id>` and the readiness priming `GET /v1/vaults` to the container's port 8080, and has `ready()`; 404 for anything else, without starting the container |

It has no KV, R2, D1 or storage-using Durable Object of its own; nothing it
handles is written anywhere (§5.1). The one exception is structural and is
now built: 1Password Connect runs as a Cloudflare Container, and its Durable
Object class `ConnectContainer` is declared here, so that only the vault
Worker reaches it (§5.10; vault-backend plan C1). That Durable Object stores
nothing: it never touches its storage, SQL, alarms or a snapshot, and its
SQLite backing is only what the Containers platform requires of the class
(plan N1, P3 V8 as amended by C15). The binding names no `script_name`, so
each environment's `CONNECT` is its own Worker's class (P3 V13 as amended
by C16).

A named entrypoint is not reachable from the internet; only the default
`fetch` is **[doc]**. `workers_dev` and `preview_urls` are off on both
Workers, as on `optical-trial`.

### 2.2 Bindings and secrets of the approvals Worker

(The vault Worker's are in §5.10 and §8.2.)

| Name | Kind | Notes |
|---|---|---|
| `USER_DO`, `TENANT_DO` | Durable Object namespaces | SQLite-backed, declared in `migrations` |
| `VAPID_PRIVATE_KEY` | secret | P-256 private key (JWK). Never written to storage |
| `VAPID_PUBLIC_KEY`, `VAPID_SUBJECT` | vars | Subject is an `https:` contact URL, not a personal address |
| `APPROVAL_STATE_KEY` | secret | HMAC key for CSRF tokens and 2026-07-28 `requestState` (§6.3) |
| `APPROVALS_BOOTSTRAP_KEY` | secret | First-admin bootstrap only; refused once a tenant has a credential (§5.7) |
| `TENANTS` | var (JSON) | `tenant → { host, identity: { kind: "access", teamDomain, aud } }` — `identity` is a tagged union, one adapter per kind (§3.7) |
| `PROVIDERS` | var (JSON) | `deployment → { tenant, provider }` registry of callers (§2.4) |
| `VERIFIERS` | var (JSON) | `deployment → { tenants: string[] }` registry of vault Worker deployments allowed to call `GrantVerifierApi` (§5.10) |
| `DEVICE_SERVER_KEYS` | var (JSON) | `tenant → { serverKey, serverKeyId }`: the public point of each tenant's `pp` release-signing key, handed to devices in `enrol/status` and shown as a fingerprint on `/devices` (§5.13). The private key is a vault Worker secret and never comes here. Absent or `"{}"`: no tenant serves `pp`; malformed stops the Worker, like the other registries |
| `SITE_RATE_LIMIT` | Rate Limiting binding | Per-IP limit on site routes and, under a `device:` key, on each `/device/v1/` request that passes the target, method, query and size checks, before any key lookup (on `release`, inside `verifyDeviceRelease`); approximate by design **[doc]** |
| `DEPLOYMENT_NAME` | var | `approvals` / `approvals-dev`, as in every app |
| `REVIEW` | service binding (optional) | The review Worker's `ReviewApi` entrypoint (review spec D22). Bound to `review` in production and to `review-dev` in the dev env; deploy that Worker first. Absent: every in-scope request is `not-reviewed` / `disabled` |

Per-user limits are *not* on the Rate Limiting binding: its counters are
per-location and eventually consistent **[doc]**. They live in `UserDO`.

### 2.3 Routes (default handler)

All routes are on a tenant hostname. Tenant is resolved from `Host` through
`TENANTS`; an unknown host is 404 before anything else.

| Route | Method | Access | Purpose |
|---|---|---|---|
| `/` | GET | required | The user's pending approvals and device status |
| `/r/<approvalId>` | GET | required | Approval page, rendered server-side from `UserDO` |
| `/r/<approvalId>/begin` | POST | required + CSRF | Mint a single-use nonce and return WebAuthn request options. With a timed standing approval chosen (T2 only), also build its spec from the stored record, validate it against current policy and stage it under the nonce (§5.14) |
| `/r/<approvalId>/approve` | POST | required + CSRF | T1: tap. T2/T3: WebAuthn assertion; a staged standing spec is created in the same transaction, and any `standing…` field here is refused |
| `/r/<approvalId>/decline` | POST | required + CSRF | Explicit decline; no passkey |
| `/grants` | GET, POST | required + CSRF | Own grants and standing approvals; tenant admins see the tenant's grants. `POST /grants/revoke` revokes a grant. `?from=<approvalId>` prefills a new standing approval from the user's own past approval (§5.14) |
| `/standing/begin` | POST | required + CSRF | Configured standing approval: validate the form's spec against current policy and its label, refuse at the 50-live-row cap, mint a `standing-create` nonce, stage the spec, return WebAuthn request options (§5.4, §5.14) |
| `/standing/create` | POST | required + CSRF | Create the staged spec, never a re-posted one, after a fresh assertion over its digest; carries the label and `fromApprovalId`, which the challenge does not bind (SA-R36) |
| `/standing/revoke` | POST | required + CSRF | Revoke one of the user's own standing approvals; no passkey, like decline |
| `/devices` | GET, POST | required + CSRF | Passkeys and push subscriptions; add needs an assertion. `pp` devices (§5.13): enrol by user code and edit a device's allow-list, each with an assertion; revoke |
| `/enrol` | GET, POST | required | Redeem an enrolment or recovery ticket (§5.7) |
| `/link` | GET, POST | required + CSRF | Link a provider principal by user code (§3.3) |
| `/admin/*` | GET, POST | required + CSRF + admin role + fresh assertion | Policy, directory, tickets, tenant audit; `standing-revoke-all` revokes every standing approval of one user (no admin action creates one, §3.5) |
| `/sw.js`, `/manifest.webmanifest`, `/icons/*` | GET | **bypass** | Static, identical for everyone, no cookies read |
| `/device/v1/{hello,enrol,enrol/status,approvals,approvals/get,approvals/cancel,approvals/sign}` | POST | **bypass** | The `pp` `DeviceApi` (§5.13; `approvals/sign` for SSH signing, §5.10). Authenticated by the device key's request signature, not by Access; `hello` is unsigned |
| `/device/v1/release`, `/device/v1/sign` | POST | **bypass** | Served by the vault Worker, not this one: a zone route on the tenant host takes precedence over this Worker's custom domain for each of these paths (§5.13, phase 4b D2; §5.10 "SSH signing") |

A raw path under `/device/v1/` goes to the device handler ahead of the site
pipeline, so no site route is reachable there and no device request reaches
the identity adapter. Access has a bypass application for
`<host>/device/v1/*` (§8.3): `pp` has no browser session. A tenant that does
not serve `pp` answers 404 on every device target but `hello`.

Every non-bypass handler verifies `Cf-Access-Jwt-Assertion` itself (signature
against the team's `/cdn-cgi/access/certs`, `iss` = team domain, `aud` = this
tenant's `accessAud`, `exp`/`nbf`) **[doc]**, exactly as Cloudflare's Workers
example does with `jose`. A missing or invalid assertion is 403 whether or not
Access is configured in front; the route is never trusted. `ctx.access` exists
as a newer alternative, but its documented limitations for service bindings
and static assets were not read **[unverified]**, so the design uses manual
verification.

### 2.4 Caller plug-in

"Provider" in this document means a caller Worker: in the Codemode scaffold,
one provider deployment (`gmail`, `xero`, `optical`, …). Any Worker in the
same Cloudflare account can be a caller on the same terms. A caller opts in
with one block in its `wrangler.jsonc`:

```jsonc
"services": [
  { "binding": "APPROVALS", "service": "approvals", "entrypoint": "ProviderApi",
    "props": { "contract": 1, "deployment": "gmail", "provider": "gmail", "tenant": "acme" } }
]
```

and one registry entry in the approvals Worker's `PROVIDERS` var:

```jsonc
{ "gmail": { "tenant": "acme", "provider": "gmail" } }
```

`ProviderApi` reads `this.ctx.props`. Cloudflare states that `ctx.props` "can
only be set by someone who has permission to edit and deploy the worker to
which it is being delivered" and that no keys or signatures are needed
**[doc]**. The trust boundary is therefore *deploy permission on the account*,
which is also the boundary for redeploying the approvals Worker itself. Every
RPC first checks that `props` equals the `PROVIDERS` entry for
`props.deployment`; a mismatch is refused and audited
(`provider-registry-mismatch`). Tenant, provider and deployment are **never**
RPC arguments.

Signed requests are not used. They would add a shared secret to protect a
channel the platform already authenticates, and a leaked HMAC key would be
weaker than the binding. They become relevant only for a provider in another
Cloudflare account, which is out of scope (§11).

### 2.5 Sequence: pending → approve → resume (every client, D19)

Drawn with the Codemode scaffold as the caller; `await_approval` is the
scaffold's tool, not part of Papers Please (its integration design defines
it). Another caller replaces the model-facing steps (the envelope,
`await_approval` and the re-sent request) with its own way of waiting and
re-sending; the calls to `ProviderApi` are the same for every caller.

```mermaid
sequenceDiagram
    autonumber
    participant M as Model (MCP client)
    participant P as Provider Worker<br/>(session DO)
    participant A as approvals Worker<br/>ProviderApi
    participant U as UserDO u:tenant:user
    participant W as Push service
    participant H as Approver's device<br/>(PWA, behind Access)

    M->>P: execute(code) → codemode.request(op)
    P->>P: match, inspect, inspectUpstream → decision = elicit
    P->>P: render dialog; requestDigest, displayDigest
    P->>A: redeemGrant(principal, sessionRef, digests)
    A->>U: redeem
    U-->>P: no grant
    P->>A: requestApproval(principal, sessionRef, capability, target, display, digests, tier)
    A->>A: props ↔ PROVIDERS; principal → userId (TenantDO)
    A->>U: create (rate limits, cool-down, policy)
    U->>U: store record; set alarm (expiry)
    U->>W: POST encrypted {"id": approvalId} · Urgency: high
    U-->>P: { status: pending, approvalId, expiresAt }
    P-->>M: envelope { success:false, errors:[approval_pending], approval:{…} }
    W-->>H: "Approval pending"
    M->>P: await_approval(approvalId)  (≤25 s, repeatable)
    P->>A: getApproval(principal, sessionRef, approvalId, waitMs)
    H->>A: GET /r/<id>  (Cf-Access-Jwt-Assertion)
    A->>A: verify JWT; host → tenant; identity subject → userId
    A->>U: read approval (own DO only)
    U-->>H: page rendered from the record
    H->>A: POST /begin → nonce, challenge
    H->>H: navigator.credentials.get (UV required)
    H->>A: POST /approve (assertion)
    A->>U: verify; consume nonce; pending → approved; write grant
    U-->>P: (long-poll resolves) approved
    P-->>M: { status: approved, next: "re-send the same request" }
    M->>P: execute(code) → same codemode.request(op)
    P->>P: inspect again; same digests
    P->>A: redeemGrant(…)
    A->>U: atomic consume (once-grant)
    U-->>P: ok
    P->>P: mint token, send upstream
    P-->>M: upstream result
```

### 2.6 How the approver reaches the page

There is one delivery path (D19): §2.5. URL-mode elicitation, which this
section used to draw, is dropped (§6.3, §12).

Approval ids are 128-bit random (§5.1) and never typed. The approver reaches
`/r/<approvalId>` in one of three ways, all landing on the same record,
page, passkey check and grant:

1. **Notification.** A content-free "Approval pending" push to every device
   with a live subscription (phone, laptop; §5.6). Tapping it opens the page.
   The first decision wins; a later tap on another device shows the decided
   state (§5.2).
2. **Pending list.** `/` lists the approver's open approvals, each headed by
   its plain action description (§4.8), for a user who dismissed or never
   got the notification (`notified: 0`, §4.4).
3. **Link in the caller.** `RequestResult.pending.url` (§4.2) is the page
   URL. A caller may show it as a link (the Codemode scaffold returns it in
   its `pending` envelope); it conveys nothing without the approver's
   sign-in and passkey (§6.2).

Callers learn of the decision through `getApproval` (long-poll); there is no
completion notification or client retry protocol.

---

## 3. Tenancy

### 3.1 What exists and what Papers Please adds

The scaffold's tenancy model is per-principal isolation inside a deployment
and nothing above it (§1): no tenant identifier, no directory, no roles.
Papers Please therefore:

- **Reuses** the principal as the only identity a provider asserts, the
  `idFromName(<identity>)` Durable Object pattern, the "owner or the same 403"
  response convention, and the digest-instead-of-identifier audit habit.
- **Adds** an explicit tenant identifier, a per-tenant directory, two roles,
  and an Access-verified browser identity. These do not exist to reuse.

A **tenant** is an operator-defined population with one Access application,
one policy and one audit log. Today that is one per deployment family
(`gmail`, `xero`, `optical` and their `-dev` twins would normally share one
tenant, `optical-trial` is its own). Several deployments may map to one
tenant; one deployment maps to exactly one.

### 3.2 Three identities and how they must agree

| Identity | Issued by | Proven by | Stable key | Seen where |
|---|---|---|---|---|
| Requesting principal | Upstream IdP via the provider's OAuth | The provider's MCP bearer → `principalOf` | `(deployment, principal)` | RPC argument |
| Access identity | The tenant's Access application | `Cf-Access-Jwt-Assertion` verified by the Worker | `(tenant, access sub)`; `email` for display | Browser requests |
| Passkey owner | The approvals Worker at enrolment | WebAuthn assertion | `credentialId` → row in one `UserDO` | Browser requests |

They meet at one directory record:

```
TenantDO t:<tenant>
  user { userId (random, 128-bit), email, role, status }
  identity_link  (issuer, subject)        → userId      unique
  principal_link (deployment, principal)  → userId      unique
UserDO u:<tenant>:<userId>
  credential (credentialId) …             owner is the DO itself
```

Agreement rule, enforced at each step and never by comparing strings supplied
by the caller:

1. **Create.** `(deployment from ctx.props, principal from args)` →
   `principal_link` → `userId`. No link: `link_required` (§3.3). The record is
   written into `u:<tenant>:<userId>` with `approverUserId = userId`.
2. **View and decide.** `Host` → tenant; verified JWT `aud` must be that
   tenant's; `(issuer, sub)` → `identity_link` → `userId`. The handler opens *that user's*
   `UserDO` and asks it for `approvalId`. An approval that lives in another
   user's object is simply not there: the answer is the same 404 as an unknown
   id.
3. **Passkey.** The assertion's `credentialId` must be a row in the `UserDO`
   opened in step 2, and `userHandle` must equal that `userId`. A credential
   of another user is unknown to this object.

Access `sub` is "unique to an email address per account" and changes if the
user is removed from and re-added to the Zero Trust organisation **[doc]**.
The link then breaks and the user sees "not enrolled in this tenant" until an
admin relinks. That is the intended failure direction. `email` alone is never
used as a key.

### 3.3 Linking a provider principal

The principal is a Google `sub` for Gmail, a Xero user id for Xero, an Optical
user id for Optical: three different strings for one person, none of them the
Access identity. A link is created in one of two ways.

- **Admin-provisioned.** A tenant admin adds `(deployment, principal) → user`
  in `/admin/directory`. The principal is shown in the provider's audit lines
  (`principalId`).
- **Self-service with a user code.** The first gated call from an unlinked
  principal returns `{ status: "link_required", linkUrl, userCode }`. The
  model shows the user the eight-character code. The user opens `linkUrl`
  (their tenant's `/link`, behind Access), enters the code, sees the
  deployment and the principal's upstream email label, and confirms with a
  passkey assertion. This is the device-authorisation pattern: entering the
  code proves that the person on the page is looking at that MCP session.
  Codes are single-use, expire after 10 minutes, and are limited to 5 attempts.

Matching on email (`props.email` equals the Access email) is offered as a
tenant policy switch, off by default: it trusts each upstream to have verified
the address, and Optical's `email` is optional **[code: `OpticalProps`]**.

A link can only ever cause *that user's own passkey* to be asked. A wrongly
created link sends requests to the wrong person, who must still approve each
one on a page that names the deployment and the requesting account.

### 3.4 Durable Object naming

| Object | Name | Holds |
|---|---|---|
| `UserDO` | `u:<tenant>:<userId>` | Approvals, grants, credentials, push subscriptions, rate counters, inbox, the user's audit copy |
| `TenantDO` | `t:<tenant>` | Directory, links, policy, tickets index, tenant audit log |

`tenant` matches `^[a-z0-9][a-z0-9-]{0,30}$` and comes only from `TENANTS`
(site) or `PROVIDERS` (RPC). `userId` is generated by the Worker (22
base64url characters). Neither can contain `:`, so names cannot collide. There
is one function, `userStub(env, tenant, userId)`, and a lint rule forbids
`idFromName` anywhere else in the package. There is no global index of
approval ids, so there is nothing to query across tenants.

Per-user objects rather than per-tenant: a tenant-wide object would be one
serialisation point for every user's approvals and would put every user's
credentials one bug away from each other.

### 3.5 Roles and policy

| Role | Can |
|---|---|
| `user` | See and decide own approvals; manage own passkeys, devices, grants and standing approvals; see own history |
| `tenant_admin` | All of `user`, plus: directory and links, enrolment and recovery tickets, tenant policy, revoke any grant in the tenant, revoke every standing approval of a user, read the tenant audit log. Co-approve T3 requests |

An admin cannot approve *on behalf of* a user, cannot create a standing
approval for one (§5.14), cannot see request details of
approvals that were not routed to them as co-approver, and cannot add a
passkey to another user's account; they can only issue a ticket that the user
redeems. Every `/admin` action needs a fresh assertion (T2) from the admin.

There is no scope model to map these to (D9). If the operator wants Access to
carry the admin population too, an Access group can be required for `/admin/*`
as a second application; the directory role remains the check the Worker
makes.

Tenant policy (`TenantDO`, versioned; each approval records the version it
was created under):

```ts
interface TenantPolicy {
  version: number;
  defaults: { approvalTtlSeconds: 120; tier: 2; grant: "once" };
  rules: Array<{
    match: { deployment?: string; capability?: string /* exact or prefix* */; category?: string };
    tier?: 1 | 2 | 3;                 // may raise; may lower only to the entry's minTier
    approvalTtlSeconds?: number;      // 30..900
    grant?: "once" | { reuseSeconds: number };   // reuse only where the entry allows it
    alwaysAsk?: true;                 // forces "once", wins over everything
    coApprover?: "any_admin" | { userIds: string[] };   // T3
  }>;
  limits: { openPerUser: 3; createdPer10Min: 10; createdPerDay: 60;
            denyCoolDownSeconds: 600; sessionLockAfterDenials: 3; sessionLockSeconds: 3600;
            liveReleasedHostsPerSession?: 5 };   // 1..100; provider API only (§5.10 "Site release sets")
  linking: { byEmail: false };
  inBandFormAllowedForTier1: true;
  standing: {                        // §5.14; ceilings only, applied at creation and again at every use
    enabled: false;                  // off unless the tenant turns it on
    maxDays: 90;                     // 1..90: longest life; timed presets above it are hidden
    minNotify: "push";               // "history" | "digest" | "push": the quietest a row may use
    minAssurance: "enclave-app-bound";   // devices below it are never auto-approved
    usesPerHour: 30;                 // 1..3600: ceiling and default of each row's rolling hourly rate
    neverEntries: string[];          // ≤ 64 vault refs (VAULT_LIMITS grammar), never auto-approved
  };
  sign: {                            // §5.10 "SSH signing"; ceilings only, applied at every sign
    enabled: false;                  // off unless the tenant turns it on
    algorithms: ["ssh-ed25519", "ssh-mldsa44-ed25519"];   // a subset of the contract's list, narrows only
    usesPerHour: 60;                 // 1..3600: ceiling and default of a signing standing approval
    allowForwarded: true;            // a forwarded login, or a bound forwarded SSHSIG, may be signed
    minAssurance: "enclave-app-bound";   // devices below it may not ask to sign
  };
  review: {                          // review spec §5–§7
    enabled: false;                  // sending code to the review Worker: opt-in
    standingGate: false;             // wait for a passing review (review spec §6)
    requireIntent: { provider: false };  // refuse in-scope provider requests without a reason
    providerCapabilities: string[];  // ≤ 128 patterns (exact, or one trailing *); default:
                                     // mail sends; Xero invoice, contact, bank, employee writes
    budget: { perDevicePerHour: 30;  // 1..3600 reviews per rolling hour
              perUserPerHour: 60;    // 1..3600
              inputBytesPerUserPerDay: 33554432 };   // 1..1073741824 bytes per rolling day
  };
  audit: {
    adminCanReadReview: false;       // read flagged review text (review spec §7)
  };
}
```

A stored document without `standing` reads as these defaults (disabled), as
one without `device` did in phase 4b; a section of the wrong shape is
refused at validation, and one that cannot be read at use excludes the
request (`unavailable`, §5.14). The resolved terms report a matching rule's
`alwaysAsk` separately (it already forces `once`), so that a standing
approval never decides such a request.

A stored document without `review` or `audit` reads as their defaults
(off). As for `sign`, every key of a present section is required and
unknown keys are refused; each section is stored only when it differs from
its default (`providerCapabilities` compared as a set), so a policy at the
defaults still reads in a build that predates them, and a tenant that sets
either cannot roll back to such a build. A `review` section that cannot be
read at use is a fault: no review is called and the gate is treated as on,
so no standing approval decides a request the review would cover. Turn
`review.enabled` on only once the review Worker is deployed and bound
(review spec §5.7 says what is sent), `review.requireIntent.provider` only
once the scaffold that sends reasons is deployed, and `review.standingGate`
only once the evaluation set has been run against the configured model.

A stored document without `sign` reads as its defaults (disabled), as for
`standing`. Every key of the section is required when it is present, and
unknown keys are refused; `algorithms` is 1 or 2 names of the contract's
`SSH_SIGN_ALGORITHMS`, without repeats. The section is read again, and
refused as `unavailable` if it does not validate, on every `approvals/sign`
and again when the vault asks to sign, so a change applies to the next
signature. Lifetimes, `minNotify` and `neverEntries` of signing standing
approvals come from `standing`; their hourly rate from `sign.usesPerHour`,
which does not draw on `standing.usesPerHour`.

`limits.liveReleasedHostsPerSession` (#70 D3, RS19) is optional on input:
stored policies predate it, so a document without it validates and reads
5. When present it must be an integer from 1 to 100; anything else is
refused at validation (`invalid_request`). It is not a creation limit; at
create it refuses only a set with more entries than the cap (§5.10 "Site
release sets"), and the approvals Worker reads it from the current policy
on every release verify. It is stored only when it differs from the
default: a policy saved at the default is still readable by a build that
predates the key, so a rollback keeps working; a tenant that sets another
value cannot roll back to such a build.

### 3.6 Onboarding and offboarding

**Onboarding a tenant** (operator): add the `TENANTS` entry, apply
`infra/modules/approvals` (hostname, Access application, bypass application),
deploy, run the bootstrap for the first admin (§5.7).

**Onboarding a user** (admin): add the user to the tenant's Access policy;
create the directory record; issue an enrolment ticket; the user redeems it,
registers a first passkey, subscribes a device, and links provider accounts
on first use.

**Offboarding a user** has two halves that must both happen:

1. Remove the user from the Access policy or IdP group. The site is then
   unreachable for them.
2. `deprovisionUser` in `/admin/directory`, which in one `UserDO` call marks
   the user `removed`, fails every pending approval, revokes every grant,
   deletes credentials and push subscriptions, and drops the links.

Access and the directory are separate systems and can drift. A nightly alarm
in `TenantDO` cannot list Access policy membership without an API token the
design does not want the Worker to hold, so drift is handled from the other
side: a directory user whose Access `sub` has not been seen for
`staleAfterDays` (default 30) is flagged in `/admin` and loses the ability to
receive pushes, and any standing decision (§5.14), until they sign in
again. A user removed from Access but not deprovisioned cannot approve
anything (no JWT), so their outstanding grants are the only exposure;
those expire on their own TTL, and §5.5 bounds how long a provider may act
on a revoked grant.

**Removing a provider:** delete its `PROVIDERS` entry. Its binding then fails
the registry check on every call and its gated capabilities deny.

### 3.7 Requirement: browser sign-in is replaceable

Cloudflare Access is charged per user. For a tenant with many users that is a
significant recurring cost for what is, in this design, one job: telling the
approval site who is at the browser. Papers Please must therefore be able to
swap Access for an in-house OAuth pathway, per tenant, without changing the
approval record, the passkey check, the grant model or any provider.

**The seam.** One interface, selected by `TENANTS[tenant].identity.kind`:

```ts
interface BrowserIdentity {
  readonly kind: string;                                   // "access" | "oidc" | …
  /** Who is at the browser, or null. Never throws for a bad credential. */
  verify(req: Request, tenant: TenantConfig): Promise<VerifiedIdentity | null>;
  /** What to do with an unauthenticated browser request: a redirect to start
   *  sign-in (in-house) or a plain 403 (Access, which redirects by itself). */
  challenge(req: Request, tenant: TenantConfig): Response;
  /** Extra routes the adapter owns, mounted under /auth/*. Access: none. */
  routes?(): Array<{ method: string; path: string; handler: Handler }>;
}

interface VerifiedIdentity {
  issuer: string;          // stable id of the identity source for this tenant
  subject: string;         // stable per user within issuer
  email?: string;          // display only, never a key
  authTime: number;        // when the identity source issued this credential (audit only; not sign-in freshness)
  sessionRef: string;      // opaque, stable for this sign-in session (CSRF binding, audit)
}
```

Rules that keep the coupling loose:

1. **Only the adapter knows its mechanism.** `Cf-Access-Jwt-Assertion`, the
   certs endpoint, the `aud` tag and the team domain appear in
   `identity/access.ts` and `infra/modules/approvals/access` and nowhere
   else. A static test (P9) enforces it.
2. **Everything downstream is keyed on `(tenant, issuer, subject)`**, held in
   `identity_link`. Nothing stores or compares an "Access sub" as such.
3. **Routes declare `public` or `authenticated`; they do not mention
   Access.** The Access bypass application for `/sw.js`, the manifest and
   icons is the infra mirror of the `public` flag for that one adapter.
4. **Session-dependent features use only `VerifiedIdentity`.** The CSRF token
   binds to `sessionRef`; `authTime` is recorded for audit. With Access
   these come from the JWT (`identity_nonce`, `iat`); an in-house adapter
   supplies its own. A verified identity is a live session: the adapter has
   checked signature, audience and expiry, so the Worker applies no session
   age rule of its own. Access re-issues the app token silently from the team
   session, so `iat` is the token's issue time, not the sign-in time
   (measured 2026-11-23: `iat` moved, `identity_nonce` did not). How long a
   session lives, and how often the user really signs in, is set in Access
   (the application's `session_duration` and the team session), not here.
5. **No fallback between adapters.** A tenant has exactly one configured
   kind at a time (two during a planned migration window, both listed
   explicitly). A request that fails the configured adapter is refused even
   if another adapter would have accepted it (P11).
6. **Tenant membership is the directory's job, not the adapter's.** An
   identity with no `identity_link` is "not enrolled", whatever signed it in.
   Access's allow-list is then defence in depth, which is what makes it
   removable.

**What Access does today that a replacement must take over.** This is the
real cost of the swap, and none of it is in the approval logic:

| Access provides | In-house pathway needs |
|---|---|
| Sign-in against the tenant's IdP | An OIDC relying party (authorisation code + PKCE) against the tenant's IdP, or passkey-first sign-in (below) |
| A session cookie and its lifetime | A `__Host-` session cookie, server-side session rows in `UserDO`, idle and absolute timeouts, sign-out |
| Refusing people outside the tenant before the Worker runs | Nothing new: rule 6 already refuses them; unauthenticated traffic now reaches the Worker, so the per-IP site limit and body caps matter more |
| Login CSRF and callback binding | The scaffold already solved this for its own `/authorize` and `/callback`: browser-bound `state`, `__Host-` cookies, per-IP limits, body caps (`oauth-handler.ts`, `oauth-hardening.ts`) **[code]**. Port that code with its tests rather than designing a second scheme; the repositories share no runtime code, so it is copied, not imported |
| A second offboarding control beside the directory | Removing the user in the in-house IAM (the tenant's identity provider behind the OIDC adapter) does the same job Access removal does today: no new sign-in is possible. Sessions already open last until their timeout unless `deprovisionUser` deletes them, so both halves are still done, as in §3.6. Only the passkey-first shape, which has no separate IAM, leaves `deprovisionUser` as the single control |
| MFA policy at the IdP | Unchanged if the IdP enforces it; otherwise the passkey is the second factor for T2 and T3 |

**Future work: the in-house adapter.** Not planned. What follows is a
sketch kept so the seam is built to fit it. Two shapes it could take (to be
chosen when it is built, not now):

- *OIDC relying party.* The approval site signs users in directly at the
  tenant's IdP. Closest to Access in behaviour; needs an OAuth client per
  tenant at the IdP.
- *Passkey-first.* The user's enrolled passkey is the sign-in (discoverable
  credentials are already required, §5.8); tickets cover first enrolment and
  recovery exactly as now. No IdP and no per-user cost at all. The trade is
  that sign-in and approval then rest on the same authenticator, so T1 ("tap
  with a live session") is no longer a separate factor from T2; tenants on
  this adapter should treat T1 as T2.

**Migration without re-enrolment.** Passkeys and push subscriptions are bound
to the tenant *origin*, not to Access, so they survive the swap as long as
the hostname stays. Moving a user is: sign in through the new adapter, then
prove ownership with an existing passkey, which writes a second
`identity_link` for the same `userId`. When every active user has one, the
tenant's `identity.kind` is switched and the Access application removed.

**What this costs the first version.** One interface, one adapter, generic
field names, and the static test. No second adapter is built until a tenant
needs it (§11).

---

## 4. Caller interface

### 4.1 Declaring a gated capability

How a caller declares which of its actions need approval is the caller's
business (D1). What Papers Please needs from each gated action is the set of
fields in `ApprovalRequest` (§4.2): a stable `capability` string, a `target`,
a `Display`, the two digests, a tier with its floor, a grant mode and a plain
`action` sentence (§4.8).

In the Codemode scaffold the declaration is `decision: "elicit"` on a
surface-review entry, refined by an optional `approval` field (tier,
`minTier`, grant mode, target extractor, `describe` text), and `capability`
is `<provider>:<operationId>` (`gmail:gmail.users.messages.batchDelete`).
The field and its battery are specified in the scaffold's integration
design.

The shape a caller-side gate should offer, shown for a non-OpenAPI
capability (a browser provider's credential release):

```ts
const gate = approvalGate(env, { principal, sessionRef, audit });   // undefined when no binding
const r = await gate.require({
  capability: "browser:credentials.release",
  target: { kind: "host", value: "app.example.com" },
  tier: 2, minTier: 2,
  grant: { maxReuseSeconds: 900 },
  action: "Start a browser session with credentials for {target}",   // §4.8
  display: { headline: "Release sign-in for app.example.com", facts: { item: "…", session: sessionRef } },
  reason: modelSuppliedReason,              // optional, untrusted
  requestDigest,                            // what exactly is being authorised
});
// r: { ok: true, grant } | { ok: false, pending } | throws (fail closed, §4.4)
```

The gate is caller code: it wraps `ProviderApi` (redeem first, else request)
and owns the caller's fail-closed rules. It is not part of the contract
package, which carries types only.

### 4.2 Contract (`@papers-please/contract`)

```ts
export const APPROVAL_CONTRACT = 1;

/** From the binding's props; never an argument. */
export interface BindingProps { contract: number; deployment: string; provider: string; tenant: string }

export interface Caller {
  principal: string;       // principalOf(provider, props); ≤256 chars
  sessionRef: string;      // 16 hex: SHA-256("papers-please-approval-session" ‖ mcp-session-id)[0..8]
  clientLabel?: string;    // MCP client name as registered, ≤64, shown as a quoted claim
}

export interface Display {            // already sanitised by the scaffold; re-sanitised on arrival
  headline: string;                   // ≤200
  items?: string[];                   // ≤25 × ≤200
  requestLine?: string;               // "DELETE /gmail/v1/users/me/messages/…", ≤340
  query?: string;                     // ≤16 pairs
  facts: Record<string, string | number | boolean>;   // ≤8
  attachments?: string;               // ≤600
  opaqueBody?: string;                // set when the body cannot be shown
}

export interface ApprovalRequest {
  caller: Caller;
  capability: string;                 // ≤256
  category?: string;                  // SurfaceReviewCategory
  target: { kind: string; value: string };
  display: Display;
  reason?: string;                    // model-supplied, untrusted, ≤500
  requestDigest: string;              // 64 hex
  displayDigest: string;              // 64 hex, over the canonical Display
  tier: 1 | 2 | 3; minTier: 1 | 2;
  grant: "once" | { maxReuseSeconds: number };
  channel: "push" | "url";            // only "push" is accepted (D19); "url" is reserved and refused as invalid
  action: string;                     // plain description, ≤160 chars, host-built (§4.8)
  idempotencyKey: string;             // requestDigest ‖ displayDigest ‖ sessionRef: a retry returns the open approval
  release?: { ref: string; version?: string };   // set only for a secret release; also inside requestDigest; stored on the grant as releaseRef; the resolved tier must be 2 (§5.10)
}

export type RequestResult =
  | { status: "pending"; approvalId: string; action: string; expiresAt: string; tier: 1 | 2 | 3; url: string; notified: number }
  | { status: "link_required"; linkUrl: string; userCode: string; expiresAt: string }
  | { status: "not_enrolled"; enrolUrl: string }             // no passkey (T2/T3) or no device and channel = push
  | { status: "cooling_down" | "rate_limited" | "session_locked"; retryAfterSeconds: number };

export type ApprovalState = "pending" | "approved" | "denied" | "expired" | "failed" | "cancelled";

export interface ProviderApi {
  hello(): Promise<{ contract: number; minContract: number; features: string[] }>;
  requestApproval(req: ApprovalRequest): Promise<RequestResult>;
  getApproval(a: { caller: Caller; approvalId: string; waitMs?: number /* ≤25000 */ }):
    Promise<{ status: ApprovalState | "not_found"; expiresAt?: string; retryAfterSeconds?: number }>;
  cancelApproval(a: { caller: Caller; approvalId: string }): Promise<{ status: ApprovalState | "not_found" }>;
  redeemGrant(a: { caller: Caller; capability: string; target: { kind: string; value: string };
                   requestDigest: string; displayDigest: string }):
    Promise<{ ok: true; grantId: string; mode: "once" | "reusable"; expiresAt: string; leaseSeconds: number }
          | { ok: false }>;
  checkGrant(a: { caller: Caller; grantId: string }): Promise<{ valid: boolean; leaseSeconds: number }>;
  releaseGrants(a: { caller: Caller; grantIds?: string[] }): Promise<void>;   // session end
  reportOutcome(a: { caller: Caller; grantId: string; outcome: "executed" | "failed"; upstreamStatus?: number }): Promise<void>;
}
```

`not_found` is the single answer for "no such approval", "another user's",
"another session's" and "another provider's", matching staging's "file not
found or not yours" **[code]**.

**Site release sets** (contract 0.6.0, #70; details in §5.10 "Site release
sets"). `ApprovalRequest` and the other frozen types above are unchanged
(RS1). A request that releases the sign-in entries of several hosts on one
site is a `SiteReleaseApprovalRequest`, from `release-set.ts` in the
contract. It is an exclusive union, and both arms are `ApprovalRequest`s,
so `requestApproval` takes either:

```ts
export type SiteReleaseApprovalRequest =
  | (ApprovalRequest & { releases?: never })
  | (Omit<ApprovalRequest, "release" | "target"> & {
      release?: never;
      target: { kind: "site"; value: string };   // the site: one registrable domain
      releases: SiteReleaseEntry[];               // 2..16, strict host byte order
    });
export interface SiteReleaseEntry { host: string; ref: string; version?: string }
```

The approvals Worker enforces the union at run time as well, because RPC
callers are untyped: `release` and `releases` together, `releases` with a
target kind other than `site`, or a `site` target without `releases` are
`invalid_request`. Target kind `site` is therefore reserved: an earlier
build accepted a plain request on it, so this is not a purely additive
change for a caller that used the kind for ordinary approvals. A plain
approval an earlier build stored on kind `site` (every release column
NULL) still reads as a plain approval, so it lists, expires and fails as
before; only a `site` row that carries a release binding without its
entries is damaged (`unavailable`). The expiry sweep and `failAll` end a
pending row they cannot read by id, with its own history line, rather than
stopping at it. A set asks for `grant: "once"` only, resolves to tier 2
(the release tier floor of §5.10 applies, `release_tier_floor`), and comes
only from a tenant a `VERIFIERS` entry serves (`release_not_served`). Each
entry has exactly the keys `host`, `ref` and an optional `version` (an own
`version: undefined` is refused, not read as absent). Hosts are
`normaliseHost`-stable and in strictly ascending UTF-8 byte order, so a
duplicate is refused and a set is never re-sorted. The site is the target
value, and every host's registrable domain under the public-suffix list
must equal it, so a public-suffix host (`github.io`) cannot be in a set
and `a.github.io` with `b.github.io` is two sites (#70 D1, RS5, RS6).

**The Display rule for a set** (RS10): `display.items` holds exactly one
item per entry, in entry order, and item *i* is `host_i` or starts with
`host_i + " "`. Anything else is `invalid_request`. Since an item is at
most 200 characters and is refused rather than cut, a client cannot hide a
host by truncation or by a misleading item. So set hosts are limited to 200
characters (`LIMITS.display.item`), below the 253 the contract's
`checkSiteReleaseSet` accepts for a host: a set with a longer host passes
that check but is refused `invalid_request` at create. Use the single-host
release for such a host.

A set is one request for every rate limit (#70 D2). A standing approval
decides a set only when its spec names exactly that set (`releases`,
§5.14; #72).

### 4.3 Versioning

- `props.contract` states the version the provider was built against;
  `hello()` states what the Worker serves and the oldest it still accepts.
  The client calls `hello()` once per isolate and refuses to proceed outside
  the range (fail closed, audited `approval-contract-mismatch`).
- Within a major version changes are additive only: new optional fields, new
  result statuses behind a `features` flag the client must have seen in
  `hello()` before it sends anything that depends on them.
- Order of deploys (§8.4): add in the approvals Worker first, remove from it
  last.
- Unknown `status` values from a newer Worker are treated as a refusal.
- `@papers-please/contract` is versioned in lockstep with the contract the
  Workers serve: its major version is `APPROVAL_CONTRACT`, and a minor
  release adds only what a `features` flag announces. A caller pins the
  package version it was built against and states the same number in
  `props.contract`. The vault release contract (§5.10) follows the same
  rules with its own `VAULT_CONTRACT` constant and `hello()`.
- Contract 0.6.0 is such an additive minor: `APPROVAL_CONTRACT` stays 1 and
  `VAULT_CONTRACT` stays 2. The approvals Worker's `hello().features` lists
  `"release"` and `"release-set"` for a tenant a `VERIFIERS` entry serves
  and neither otherwise; the vault Worker's `hello().features` lists
  `"release-set"`. A caller sends `releases`, or calls
  `ConsumerApi.releaseSet`, only after the matching `hello()` has listed
  `"release-set"`. A consumer built on an older contract that meets the new
  refusal code `too_many_live_hosts` must treat the unknown code as a
  refusal; the Codemode client and `apps/stub-consumer` map it to
  `unavailable`, which fails closed.

### 4.4 Failure behaviour (caller obligations)

Papers Please cannot enforce these; every caller must. The scaffold's
implementation of them is in its integration design.

| Condition | Behaviour | Audit |
|---|---|---|
| No `APPROVALS` binding | The caller's behaviour before Papers Please. For the scaffold: form elicitation where the client declares it, else deny `unsupported` | unchanged |
| Binding present, RPC throws or exceeds 3 s (create/redeem) | Deny, with a fixed message such as "Operation X requires approval; the approval service is unavailable" | `approval: { state: "unavailable" }` |
| `hello()` out of range | Deny, as above | `approval-contract-mismatch` |
| Registry mismatch (wrong tenant in props) | Deny on every call | `provider-registry-mismatch` (both sides) |
| `getApproval` long-poll fails | The caller reports `{ status: "pending" }` with `retryAfterSeconds`; nothing is granted | none |
| Approved but `redeemGrant` fails at replay | Deny; the once-grant stays unconsumed until its TTL | `approval: { state: "unavailable" }` |
| Push send fails for every device | Approval is still created; result carries `notified: 0`; the caller tells the model to ask the user to open the approval site | `approval: { notified: 0 }` |
| `ConsumerApi.release` or `releaseSet` throws, times out or refuses | No value; the action that needed it is refused. On `too_many_live_hosts`, nothing is released and the caller may retry after `retryAfterSeconds` | `release: { state: "unavailable" \| "refused" }` |

There is no configuration under which a present binding is skipped. A caller
that already has an in-band approval path (the scaffold's form dialog) must
take the Papers Please path whenever the binding is present, and must never
satisfy a T2 or T3 approval in band.

### 4.5 Grants

| Field | Meaning |
|---|---|
| Key | `(tenant, userId)` by location; `(deployment, capability, targetKey, sessionRef)` by index |
| `mode: "once"` | Also bound to `requestDigest` and `displayDigest`. Consumed atomically by the first matching `redeemGrant`. Unused, it expires 5 minutes after approval |
| `mode: "reusable"` | Bound to capability + target + session. Valid for `min(entry.maxReuseSeconds, policy.reuseSeconds)`. Each redeem is logged |
| `alwaysAsk` | Policy flag that forces `once` whatever the entry allows, and keeps the request from any standing approval |
| Lease | `redeemGrant` and `checkGrant` return `leaseSeconds` (default 15). A consumer that keeps anything alive on the strength of a grant (a secret in memory, an authenticated browser) must re-check within the lease |

**Standing approvals** (D21, §5.14) sit beside `once` and `reusable` but
are not grants: they decide. A matching request's approval is inserted
already `approved`, and the grant minted for it is always `once`, bound to
that request's digests like any other, whatever reuse the tenant's rules
allow a human approval (SA-R31). So every operation is one request and one
counted, audited use. Reuse therefore spans `pp` runs and MCP sessions only
at the decision, never at the grant: the `recipientKey` and `sessionRef`
bindings stay.

**`pending` may already be decided.** With no contract change,
`requestApproval` and `pp`'s `approvals` answer an auto-approved request
exactly as today, `pending` with `notified: 0`, and the first `getApproval`
or `approvals/get` answers `approved`. Existing callers (the scaffold,
`pp`) work unchanged; an explicit `approved` status would need a contract
bump (§11).

**Digests (caller obligation).** Papers Please never sees the request; it
stores and compares the digests the caller computes. Their definitions are
part of the contract, so that "inspected = approved = sent" holds for every
caller:

- `requestDigest` is SHA-256 over a canonical, length-prefixed encoding of
  everything that determines what will be executed. For an HTTP-shaped
  action: deployment, operation id, method, the path as sent, the sorted
  defined query pairs, the effective content type, and the exact outbound
  body bytes, computed from the same payload the send uses. A caller whose
  bodies reference stored content (the scaffold's staged files) must bind
  either a content digest or an immutable version of that content, so the
  content cannot change between approval and replay. For a secret release
  the encoding includes the vault entry `ref` and `version` (§5.10). The
  scaffold's exact encoding, including staged files (A21, R13), is in its
  integration design.
- `displayDigest` is SHA-256 over the canonical `Display`, including the
  `action` sentence (§4.8).

**Replay rule (caller obligation).** On approval the caller does not resume
a stored request. It re-runs its whole decision path on the re-sent request,
recomputes both digests and presents them to `redeemGrant`. A change in
upstream state changes the display, so the grant no longer matches; the
caller gets `{ ok: false }`, raises a new approval, and audits
`grant-display-changed`.

### 4.6 What the model should see (recommendation to callers)

Papers Please does not talk to the model. For callers that put an approval in
front of a model, these semantics are recommended because the rest of the
design assumes them (fatigue limits, the one-line match between phone and
conversation, nothing upstream-derived flowing back):

- **A gated call without a grant resolves to a refusal that is not an
  error of the action.** It says no upstream request was made, carries a
  stable code (`approval_pending`, `approval_link_required`,
  `approval_not_enrolled`, `approval_cooling_down`, `approval_rate_limited`,
  `approval_session_locked`), and carries `{ status, approvalId, action,
  url, expiresAt, tier }`, plus `linkUrl`/`userCode` or `enrolUrl` where
  `RequestResult` has them. `url` is a convenience link to the approval page
  (§2.6), never something the user is asked to type.
- **The model is told to re-send exactly the same request** after
  approval, and given a way to wait (`getApproval` long-poll behind a tool
  or equivalent).
- **What flows back is the `action` sentence and the state only**, never
  the display, the target, the facts or the reason. The model already has
  what it sent, and upstream-derived facts shown to the user must not flow
  back (the same rule as the scaffold's `InspectResult.summary` **[code]**).
- **Fixed text per terminal state** ("Send exactly the same request again.",
  "The user declined. Do not request this again in this session; tell the
  user what you were trying to do.", …).
- **At most one approval per unit of model work.** A loop over twenty
  deletes should raise one request, not twenty. The scaffold enforces one
  approval per `execute` run (`approval_one_per_run`, §5.5).
- **Earlier work in the same unit is not rolled back.** When a gated call
  sits after ungated writes in one unit of model work, those writes have
  already happened under every delivery channel. A `pending` that does not
  abort the unit lets the model see what already ran and re-send only the
  gated request; callers should also tell the model to isolate gated calls.
  Recommended guard (the scaffold adopts it, §4.9 and Q4 there): after a
  gated call is not approved and sent, refuse later non-read calls in the
  unit, and tell the model which requests were already sent and not to
  repeat them without checking state.

The scaffold's envelope, its `await_approval` tool, the per-run cap and the
`approvals` docs section are specified in its integration design.

### 4.7 Callers without Papers Please

A caller must keep working with no `APPROVALS` binding, exactly as before it
integrated: nothing in the contract package does anything at run time, and
the caller's gate is absent. For the Codemode scaffold that means form
elicitation where the client declares it and a deny (`unsupported`)
otherwise; its integration design carries the test that pins this (C4).
The list of scaffold files that change is in that design, not here.

### 4.8 The plain action description

Every approval carries one sentence that says what will happen, in words a
person who has never seen the API would understand:

> Start a browser session with credentials for example.com
> Permanently delete Gmail messages
> Regenerate the secret of a calendar feed

It is the heading of the approval page, the `action` field in
`RequestResult` that the caller returns to the model (§4.6), and the text handed to
any decision channel that can show only a short message (§5.12). The model
is told to repeat it to the user, so the sentence on the phone matches the
sentence in the conversation. That match is how a user with several sessions
open tells which request they are looking at.

**Where it comes from.** The caller builds it (it is a field of
`ApprovalRequest`); Papers Please re-sanitises it, bounds it and refuses a
request without one. In the Codemode scaffold, first that applies:

1. `approval.describe` on the surface-review entry, or `action` passed to
   `gate.require` for a non-OpenAPI capability. Static text written by the
   provider author and reviewed with the entry; `{target}` is replaced by the
   target's value.
2. The operation's OpenAPI `summary`. Optical's spec has one on all 54
   operations (e.g. "Create a new task in optical's planner.") and Xero's on
   279 of 283 **[code]**.
3. `Requires approval: <operationId>`. The provider battery reports every
   `elicit` entry that falls through to this, so it is a gap to close, not a
   normal state. Gmail's spec has no summaries on any of its 79 operations
   **[code]**, so its `elicit` entries need `describe`.

**Rules** (binding on every caller; the scaffold's tests for them are C7
and C8).

- **Never written by the model.** The model's own account of what it is
  doing stays in the separate, labelled "stated reason" box.
- **Static text plus the target only.** No request body field and nothing
  read from upstream. The model therefore learns nothing from it that it did
  not already send, which is what makes it safe to return, unlike the facts
  on the page (§4.6).
- **The target is the host-resolved one** (path parameters, or the consumer's
  own resolved host), sanitised (the scaffold's `cleanDialogText` rules,
  reproduced in Papers Please for the check on arrival) and cut to keep the
  whole sentence within 160 characters.
- **It is part of `displayDigest`,** so it is covered by the passkey
  signature and by the grant.
- **It does not go in the push notification,** which stays content-free
  (§5.6).
- **It complements the detail, it does not replace it.** The headline, items
  and facts below it still say exactly which records and values.

---

## 5. Data model and security mechanics

### 5.1 What is stored where

All tables are SQLite in the named Durable Object. "Memory only" means never
passed to `storage`, KV, R2, D1 or a log call.

**`UserDO u:<tenant>:<userId>`**

| Table | Key | Fields | Lifetime |
|---|---|---|---|
| `approval` | `approvalId` (22 chars, 128-bit random) | `deployment, provider, capability, category, targetKind, targetValue, targetKey, sessionRef, principal, clientLabel, display (JSON), reason, requestDigest, displayDigest, tier, policyVersion, grantSpec, channel, state, createdAt, expiresAt, decidedAt, decidedBy {issuer, subject, credentialRef}, coApproval {userId, state}, displaySnapshotDigest`; for a release (§5.10) also `releaseRef?, releaseWindowMs?` and the plain entry `releaseEntryRef?, releaseEntryVersion?` (shown on the approval page only); for a site release set (§5.10) `releaseRef` holds the set ref and `siteEntries?` the entries (JSON, in entry order; from schema step 6) | Row kept 90 days after a terminal state, then deleted; the audit entry outlives it |
| `nonce` | `nonce` (32 bytes) | `approvalId` or `purpose`, `identityRef`, `expiresAt` (60 s), `usedAt` | Deleted when used or expired |
| `grant` | `grantId` | `approvalId, deployment, capability, targetKey, sessionRef, mode, requestDigest?, displayDigest?, releaseRef?, releaseNotAfter? (the release window end), releasedAt?, releaseHosts?, createdAt, expiresAt, consumedAt, revokedAt, lastCheckedAt`. `releaseHosts` (schema step 6) is the sorted JSON list of hosts the live-hosts cap counts: the target host of a single release on a `normaliseHost`-stable host target, every host of a set, NULL otherwise (device grants, and a single release on any other target, which the cap counts as one host) | Deleted 24 h after expiry |
| `credential` | `credentialId` | `publicKey (COSE), signCount, transports, aaguid, backupEligible, backupState, label, createdAt, lastUsedAt, enrolledVia` | Until removed |
| `push_subscription` | `endpoint` hash | `endpoint, p256dh, auth, vapidKeyId, userAgentLabel, createdAt, lastOkAt, failures` | Deleted on 404/410 from the push service or by the user |
| `counter` | `(scope, window)` | Rate-limit and cool-down state | Rolling |
| `inbox` | `(fromUserId, approvalId)` | Co-approval tasks routed to this user | With the approval |
| `history` | `seq` | The user's copy of their own audit entries | 400 days |
| `grant_use_summary` | `grantRef` | Per-grant use and release counts and last use, kept equal to the grant-use rows in `history` (shown on `/`) | With those rows |
| `standing` | `standingId` (22 chars, 128-bit random) | `kind (timed / configured), callerKind (device / provider), deviceId?, deployment?, label?` (configured only, ≤ 60, clean text), `spec` (canonical JSON: matcher and narrowing controls, §5.14), `specDigest, createdAt, notAfter` (derived from the spec's life, never supplied), `fromApprovalId?, credentialRef` (the creating passkey), `policyVersion` (at creation, for audit only), `uses, lastUsedAt, revokedAt, revokedBy (user / admin / device / device-expired / deprovisioned / recovered), expiredAt` (when `standing.expired` was written). At most 50 unrevoked, unexpired rows per user | Deleted 30 days after `notAfter` or revocation; the audit lines outlive it |
| `standing_use` | (`standingId`, `ts`); `approvalId` unique | One row per auto-approved use: the rolling hour, `minIntervalSeconds` | 25 h |
| `standing_begin` | `nonce` | A begun creation's staged spec: `approvalId` (timed) or none (configured), `spec, specDigest, expiresAt` | With its nonce (60 s); taken once |
| `standing_meta` | (one row) | `digestWatermark`: when the first use waiting for the daily digest was recorded (§5.6) | While a digest waits; deleted on send and on deprovision |
| `schema_meta` | (one row) | The schema version of the `approval`, `grant` and `history` tables (and, from step 5, the standing tables) | For the object's life |

A Durable Object creates its tables with `CREATE TABLE IF NOT EXISTS`, which
cannot add a column to a table an existing object already has. So the
`UserDO`'s `approval`, `grant` and `history` tables carry a schema version:
on every call the object reads the `schema_meta` row and, only when it is
behind, runs the missing ordered steps (`ALTER TABLE … ADD COLUMN` and the
like) in the caller's transaction. New fields are columns, never side tables.
Step 5 creates the four standing tables, and nothing else: no existing row
changes, and an older build never names them.
Step 6 adds two nullable columns, `approval.siteEntries` and
`grant.releaseHosts` (site release sets, §5.10); rows written before it
read NULL.
A version newer than the build's own steps is refused (`unavailable`), so
rolling back to an older build that shares the schema but lacks a shipped
step leaves migrated objects refusing until roll-forward.

**`TenantDO t:<tenant>`**

| Table | Key | Fields |
|---|---|---|
| `user` | `userId` | `email, role, status, createdAt, lastSeenAt, identityLastSeen` |
| `identity_link` | `(issuer, subject)` | `userId, email, linkedAt, linkedVia`. `issuer` is the Access team domain today; an in-house issuer later. A user may hold links from more than one issuer during a migration |
| `principal_link` | `(deployment, principal)` | `userId, linkedAt, linkedVia, emailLabel` |
| `link_code` | `sha256(userCode)` | `deployment, principal, sessionRef, expiresAt, attempts` |
| `ticket` | `sha256(ticketSecret)` | `userId, kind (enrol / recover), issuedBy, notBefore, expiresAt, usedAt` |
| `policy` | `version` | The policy document, author, time |
| `audit` | `seq` | Append-only; see §5.9 |

**Memory only**

| Where | What |
|---|---|
| `UserDO` | Long-poll waiters for `getApproval` |
| Approvals Worker isolate | Access JWKS cache; the imported VAPID signing key |
| Vault Worker isolate | Short-lived vault access tokens derived from its credentials (adapter rule 2, §5.11); a secret value only for the duration of one `release` call |
| Caller (consumer) memory, outside Papers Please | Released secrets, the secret set used for scrubbing, grant leases (§5.10, consumer obligations) |

**Never stored anywhere in Papers Please:** provider tokens, secret values, the
raw MCP session id, the Access JWT. **Never present in the approvals Worker
at all:** vault credentials and secret values (D8). The vault Worker has no
storage binding, so it cannot persist what it handles.

### 5.2 Approval state machine

```
                 ┌──────────── cancelApproval (creator session) ──────────► cancelled
 create ─► pending ── decline (approver, CSRF) ────────────────────────────► denied
              │  └── alarm / read after expiresAt ─────────────────────────► expired
              │  └── deprovision, policy removed, provider unregistered ───► failed
              └── approve (T1 tap | T2 assertion) ─► [T3: awaiting co-approval] ─► approved ─► grant
```

A request a standing approval decides (§5.14) is created and moved
`pending → approved` in the one transaction that creates it, so no human
decision can race it.

Every transition is one synchronous SQLite transaction inside the object, so
"first valid decision wins" follows from the single-threaded object: the
second device's POST finds a terminal state and gets 409 with a page that says
what was decided and when. Expiry is checked against the clock on every read
and every decision; the alarm only tidies up and wakes waiters. An object has
one alarm, delivered at least once and retried six times before it is dropped
**[doc]**, so the handler catches everything, always reschedules for the
earliest outstanding deadline, and nothing depends on it firing.

### 5.3 The approval page

Rendered on the server from the record. The URL carries only `approvalId`; no
query string is read. The page shows, in this order: the plain action
description as its heading (§4.8); tenant name; deployment and provider;
headline; numbered items; request line and query; facts;
attachments; target; session reference and the client's self-declared name
(as a quoted claim, cut at 64 characters, like the consent page **[code]**);
created and expires times; tier; what approving grants (once, or reusable for
N minutes for this target in this session).

**The review box** (review spec §2.3) sits directly under the action
description, above the request details. It replaces the earlier box "The
assistant's stated reason (not verified)". It shows the agent's stated
reason or intent as a quoted claim ("Agent says") and, where the request
was reviewed, the model's description beside it ("Independent review (by a
model, not by Papers Please)"), coloured by the verdict: green for
`matches`, red for `incomplete`, `contradicts` or dangerous (with the
model's reasons and a fixed line), amber for `not-reviewed` with a fixed
reason, grey "Agent says (not checked)" for a request outside the review's
scope, and "Reviewing… Reload to see the result." with a plain link while
the review runs. Below it, for a `pp run`: the files sent for review (as
sent, never comment-stripped, each in a closed block), "Not followed" (code
pp could not follow) and the heuristic remote-code list. A finished red or
dangerous review, or a review row that cannot be read, hides the timed
standing offer and needs an "I have read the warning" tick, which the server
checks, before the passkey prompt. Everything in the box is fixed text or a
quoted literal; the box adds no script.

A site release set (§5.10) has its own page kind, `site-release`. The page
writes its own headline, "Release sign-in for N hosts on <site>", and one
numbered row per **stored** entry (the host, then the client's item text
for it, or "(empty item)"), so the rows come from what the grant will
release, never from `display.items`: an item can neither add a host nor
hide one, and a 16-entry set shows 16 rows with no "more" marker. The
page checks the Display rule again on the stored data and shows a warning
outside every collapsed block when the items do not match the entries.
The grant text reads "Approving releases the sign-in entries of the N
hosts above to <deployment>. One use; every host above is released
together, for up to <window>." Request details list each entry as host,
vault ref and version.

All strings pass through `cleanDialogText` again on arrival and are
HTML-escaped; fact values are rendered as quoted literals as in
`composeDialogMessage` **[code]**. Response headers: `Content-Security-Policy:
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self';
connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri
'none'`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
`X-Content-Type-Options: nosniff`. No third-party resource is ever loaded.

The exact bytes of the canonical `Display` plus the server-added fields are
hashed into `displaySnapshotDigest` and stored with the decision; the
canonical JSON itself goes into the tenant audit entry.

### 5.4 Approve and decline

**T2 approve.**

1. `POST /begin` (CSRF token, `Origin` and `Sec-Fetch-Site: same-origin`
   checked) mints a 32-byte `nonce`, stores it with the Access `sub` and a
   60-second expiry, and returns WebAuthn request options with
   `userVerification: "required"`, `rpId` = the tenant hostname,
   `allowCredentials` = this user's credential ids, and

   ```
   challenge = SHA-256( LP("papers-please-approval-v2") ‖ LP(approvalId) ‖ LP(nonce) ‖ LP(tenant) ‖ LP(userId)
                        ‖ LP(deployment) ‖ LP(provider) ‖ LP(capability) ‖ LP(targetKey) ‖ LP(sessionRef)
                        ‖ LP(expiresAt) ‖ LP(requestDigest) ‖ LP(displaySnapshotDigest)
                        ‖ LP(standingSpecDigest) )
   ```

   `LP(x)` is a 4-byte big-endian length followed by the bytes. Plain
   concatenation is ambiguous (`"ab" ‖ "c"` equals
   `"a" ‖ "bc"`); length prefixes remove that. Adding the two digests binds
   the signature to the exact request and to what the page showed. Every
   field is LP'd as UTF-8, the domain string included; `nonce` is its
   base64url form and `expiresAt` its decimal milliseconds.
   `standingSpecDigest` is the `specDigest` (64 lower-case hex, §5.14) of a
   timed standing approval chosen on the page, staged with the nonce at
   `/begin`, or exactly the empty string when none was chosen. Version 2
   replaces version 1 (the same fields without the last) for every
   approval, and nothing accepts version 1; a ceremony begun on an earlier
   build fails once and is retried (SA-R8). `/begin` refuses a standing
   choice when the option is not offered (§5.14), and `/approve` refuses
   any standing field: the choice travels only where the challenge binds
   it.
2. The page calls `navigator.credentials.get`.
3. `POST /approve` carries the assertion. The object recomputes the challenge
   from its own record and the stored nonce and verifies: `clientDataJSON.type`
   is `webauthn.get`; `challenge` matches; `origin` is exactly
   `https://<tenant host>`; `rpIdHash` matches; UP and UV flags set;
   `credentialId` is this user's; signature valid under the stored key; sign
   count rule (§5.8); record still `pending` and unexpired; nonce unused and
   issued to the same Access `sub`. Then, in one transaction: mark nonce used,
   `pending → approved`, write the grant, append audit, and, when a spec was
   staged with the nonce, take it by the digest the challenge bound,
   validate it again against the current policy and create the standing
   approval. A staged spec that cannot be taken aborts the whole approval;
   it never falls back to an approval without the row.

**T1 approve.** Step 3 without the assertion: CSRF token, same-origin checks,
and a verified identity (for Access, a valid, unexpired application JWT).
There is no separate session-age cap: `iat` is the token's issue time, so a
cap on it would only refuse live sessions (§3.7 rule 4).

**Decline.** `POST /decline` with the CSRF token and same-origin checks,
approver only, no passkey. Recorded as `denied`, distinct from `expired`.

**Configured standing approval** (`/grants`, §5.14). `POST /standing/begin`
(CSRF, same origin) validates the posted spec against the current policy,
mints a nonce of purpose `standing-create` and stages the spec under it, in
one transaction, and returns request options with

```
challenge = SHA-256( LP("papers-please-standing-v1") ‖ LP(nonce) ‖ LP(tenant) ‖ LP(userId) ‖ LP(specDigest) )
```

`POST /standing/create` carries the assertion, verified as in step 3, and in
the transaction that consumes the nonce takes the staged spec (never a
re-posted one) by that digest, validates it again against the current
policy and creates the row. The domain strings keep the approval, purpose
and standing challenges apart, and a `standing-create` nonce serves no
other purpose.

**CSRF token.** `HMAC(APPROVAL_STATE_KEY, identityRef ‖ sessionRef ‖ approvalId ‖ purpose ‖
hour)`, embedded in the page; the Access cookie is the session, and the token
proves the POST came from a page this Worker rendered for this user.

### 5.5 Rate limits, cool-down and fatigue

All counters are in the requester's `UserDO`, so they are exact.

| Control | Default | Result |
|---|---|---|
| Open approvals per user | 3 | `rate_limited` |
| Created per user per 10 min / per day | 10 / 60 | `rate_limited` |
| Created per (user, deployment) per 10 min | 6 | `rate_limited` |
| One approval per unit of model work (caller side; the scaffold's execute run, §4.6) | 1 | `approval_one_per_run` |
| Same `(capability, targetKey, sessionRef)` after `denied` | 10 min | `cooling_down` |
| Denials in one session | 3 → session cannot request for 1 h | `session_locked` |
| `pp` device: a request naming an entry ref of a denied request of the same device, in any session | 10 min | `cooling_down` |
| `pp` device: denials of one device, in any sessions | 3 in a day → the device cannot request for 1 h | `session_locked` |
| Consecutive `expired` for a user | 3 → pushes paused for 15 min; approvals still appear on `/` | `notified: 0` |
| Identical request while one is open | Returns the open approval | `pending` (same id) |
| Auto-approvals by one standing approval in a rolling 60 minutes (§5.14) | `min(row usesPerHour, tenant standing.usesPerHour)`; tenant default 30 | Skipped (`standing.limited`); the request goes on as an ordinary one |
| Distinct hosts with a live release in one provider session (§5.10 "Site release sets") | `limits.liveReleasedHostsPerSession`, 5 (1..100) | Checked at release: the release answers `too_many_live_hosts` with `retryAfterSeconds`. At create, only a set with more entries than the cap is refused (`invalid_request`) |

No push is sent for a request that is refused by a limit.

A site release set is **one request** for every row above (#70 D2): it
counts once towards the open, created and per-deployment counts, and a
declined set is one denial, with one cool-down on its `site` target and
one count towards the session lock. Because the cool-down key is the
target key, a declined set does not cool down a single-host release of
one of its hosts, nor the reverse; the session lock bounds the repeats
(backlog, `docs/plans/2026-12-13-provider-release-set.md` §10).

**Auto-approvals are not counted** toward the human-facing rows above
(S12): an auto-approved request is not open, is not counted as created, and
leaves the expired streak alone, so a busy job cannot lock its owner out
of ordinary approvals. The standing decision runs only after the
idempotency check, `not_enrolled`, and every lock and cool-down row
(SA-R15): a held session or device gets today's refusal
(`session_locked` or `cooling_down`), never an auto-approval. A request
that every matching standing approval skips goes on as an ordinary one and
counts as usual. An idempotent retry after an
auto-approval is decided again, a second counted use (backlog B-SA5).

A `pp` device picks a new recipient key per run, so each of its requests is a
new `sessionRef` (PROTOCOL §12); the two device rows hold it back by device
instead, on top of the session rows (phase 4b D64). They live in the owner's
`UserDO`, so they are per (user, device). A decline also cancels the device's
asks staged before it: those naming a declined ref, or all of them when the
decline locks the device. Only declines count: a device that cancels its own
asks, or whose asks expire unanswered, is bounded by the per-user and
per-deployment rows alone; revoking the device is the remedy.

Grant revocation reaches a consumer through the lease: a consumer re-checks
before each use and at least every `leaseSeconds` while it holds anything
live. Revocation is therefore effective immediately for any *new* use and
within one lease period (15 s) for tearing down something already running.
The vault Worker asks `GrantVerifierApi` on every `release`, so a revoked
grant releases nothing further at once; only values already handed to a
consumer depend on the lease. A truly immediate purge needs the approvals
Worker to call the consumer, which means a binding in the other direction
and a circular deploy dependency. The design does not take that on in the
first phases; it is a residual (§7.3) and a deferred option (§11).

### 5.6 Notifications

**Channel.** Web Push with VAPID, sent by the approvals Worker to
subscriptions created on the tenant's own origin. Only the holder of the VAPID
private key can push to those subscriptions, and a notification can only open
a URL on the origin that owns the service worker. Nobody else can post into
the channel, which is the property a shared ntfy topic or a chat webhook
lacks.

**Notifier interface.**

```ts
interface Notifier {
  readonly id: string;                    // "webpush"
  /** True only when nobody but this deployment can deliver through it. */
  readonly senderAuthenticated: true;
  notify(sub: StoredSubscription, n: { approvalId: string; ttlSeconds: number }): Promise<"ok" | "gone" | "retry" | "config">;
}
```

`config` is a deployment or configuration fault that retrying will not fix
(see Subscription lifecycle below); it alerts the operator and does not
count toward the subscription's `failures`.

`senderAuthenticated` is a literal type, so a channel that others can post to
does not type-check as a `Notifier`. Pushover or a private ntfy server with
per-user credentials could be added later; a public topic could not.

**Payload.** Fixed text and the id, nothing else:

```json
{ "web_push": 8030,
  "notification": { "title": "Approval pending", "body": "Open to review.", "navigate": "https://<tenant host>/r/<approvalId>" } }
```

This is the Declarative Web Push shape (iOS/iPadOS 18.4+, macOS 15.5+;
`web_push: 8030`, `notification.title` and `navigate` required) **[doc:
webkit.org/blog/16535]**. With no service worker installed, WebKit shows it
without running any script. **With a service worker installed, WebKit still
dispatches the `push` event to it**, carrying the payload as a "proposed
notification": if the handler shows a replacement, the proposed one is
dropped; otherwise the proposed one is shown as a fallback, and no
silent-push penalty applies **[doc: same]**. Either way the rule that a push
handler which fails to show a notification loses its subscription (Safari
revokes permission for invisible pushes **[doc: Apple]**) is avoided. The
service worker therefore does nothing for a declarative message on WebKit
(leaving the proposed notification) or shows an equivalent replacement; for
other browsers it handles the same JSON with `showNotification`, then
`notificationclick` → `clients.openWindow`. Both WebKit behaviours are
device checks in phase 0 (A15; device kit item i12). No
host, item name, amount, capability or reason is in the payload; the push
service sees only ciphertext in any case.

**Standing approval notices** (§5.14, S7). Each standing approval has a
`notify` level, `history` < `digest` < `push`; at each use the louder of
the row's level and the tenant's current `standing.minNotify` applies. The
payload kinds stay a closed list of fixed documents in the shape above,
with body "Open to review." (G8; SA-R6):

| Level | What is sent | Payload |
|---|---|---|
| `push` | One push per auto-approved use, after the decision commits | `standing-use`: title "Approved by a standing approval", `navigate` = `https://<tenant host>/r/<approvalId>` |
| `digest` | At most one push per user per 24 h, sent by the `UserDO` alarm only when a use at this level is waiting; the 24 h run from the first waiting use, not a calendar day | `standing-digest`: title "Standing approvals were used", `navigate` = `https://<tenant host>/grants` |
| `history` | No push | (none) |

Every level writes the history row and the audit lines (§5.9). No label,
action, device, count, standing id or request text is in a payload: the
counts are the per-row totals and last-hour uses on `/grants` and the
owner's history (SA-R39). Every payload is padded to the same record
length (512), so a standing notice is the size of an approval push. The
`TTL` header is 86 400 s (24 h), which tells the push service the notice
class, as the suspension notices' TTL already does. A send whose outcome
is `retry` is resent once through `waitUntil`, as for the approval push
(SA-R40). A notice that reaches no subscription (none exists, the host or
the approval id cannot be used, or no send is delivered after the one
resend) writes one `standing.notice-undelivered` line (§5.9, SA-R41), best
effort (a storage fault in the line itself, or an isolate lost between the
commit and the send, leaves none): the loss is recorded, not prevented, and
the decision stands. While the owner's history holds such a line from the
last 24 hours, `/grants` shows one fixed line in its standing section
("Notices about uses of your standing approvals could not be delivered in
the last day. Check that notifications are on for this device."), with no
count, id or request text (SA-R43).
These notices are sent while approval pushes are paused (§5.5): they report
decisions already taken without the owner, and a suppressed one would hide
auto-approvals exactly when the owner is not watching (SA-R38). A waiting
digest is cleared by deprovisioning and kept across recovery.

**Headers.** `TTL` = the approval's remaining lifetime (Apple rejects a
missing or non-positive TTL **[doc]**), `Urgency: high`, no `Topic` (distinct
approvals must not collapse), `Content-Encoding: aes128gcm`.

**VAPID.** One key pair per deployment (`approvals`, `approvals-dev`), the
private key a Worker secret. Per-tenant keys are not used (§12): they would add
no isolation, because subscriptions are already bound to the tenant origin
and stored in the owning user's object, and they would require storing
private keys in Durable Object storage under a wrapping key. Each
subscription records `vapidKeyId` so rotation or a later move to per-tenant
keys is a re-subscribe on next visit, not a migration. The JWT has `aud` =
the push endpoint's origin, `exp` ≤ 24 h, `sub` = `VAPID_SUBJECT` (Apple
requires a URL or `mailto:` **[doc]**), is cached per audience and refreshed
no more than hourly (Apple's stated limit **[doc]**). The key-exchange key is
a fresh ephemeral P-256 pair per message and never the VAPID key (RFC 8292
§3.2 **[doc]**).

**Implementation.** `web-push` 4.0.0 still depends on Node `crypto` and
`https`; its Workers issue is open, with reports of it working for Chrome and
Edge and failing for iOS **[doc: issue thread, not an upstream statement]**.
The design uses a small in-house sender (ECDH `deriveBits`, HKDF, one
AES-128-GCM record, ES256 JWT; the maintained WebCrypto libraries are 230–320
built lines **[doc]**), tested against the RFC 8291 Appendix A vector. The
phase-0 spike's sender (275 lines, WebCrypto and `fetch` only, runs on
workerd with no flags) reproduces that vector byte for byte **[test:
`spikes/webpush`]**. The vector body is **144
octets**: RFC 8291 §5 prints `Content-Length: 145`, which Errata 5230 from
the RFC's author corrects to 144 **[doc: rfc-editor.org errata]**; tests
assert 144. The payload length reveals the approval URL's length to the push
service; ids are fixed length, so this is low risk, and the sender can pad to
a fixed size if wanted. If a dependency is preferred, `@block65/webcrypto-web-push` 2.0.0 (MIT, one
dependency, `aes128gcm`, states Workers support) is the candidate; several
other packages still emit the legacy `aesgcm` encoding and are not
**[doc: registry and tarballs]**.

**Subscription lifecycle.** `pushManager.subscribe({ userVisibleOnly: true,
applicationServerKey })` from a button press on `/devices` (iOS grants
permission only on direct interaction, and only to a Home Screen web app with
`display: standalone`, 16.4+ **[doc]**). Responses map to `Notifier`
outcomes **[doc: Apple, "Sending web push notifications in web apps and
browsers"]**:

| Response | Outcome | Action |
|---|---|---|
| 2xx | `ok` | — |
| 410 (Apple: device token expired) | `gone` | Delete the subscription; audit `push-expired` |
| 404 (Apple: invalid `:path`) | `gone` | Delete the stored endpoint, but audit `push-not-found` separately from 410, since on Apple it can mean a malformed endpoint rather than expiry |
| 400 (`BadWebPushRequest`, `BadTtl`), 403 (`BadJwtToken`, `VapidPkHashMismatch`), 413 (`PayloadTooLarge`) | `config` | No retry; alert the operator; not counted in `failures`. These are deployment faults (wrong VAPID key, bad JWT, oversized payload) |
| Anything else (429, 5xx, network) | `retry` | Counts towards `failures`; retried once |

Apple errors carry a JSON `reason`, which is audited.

**Access and the service worker.** By the HTML spec, service worker update
fetches and a same-origin manifest fetch both send cookies **[doc]**, so
behind Access they work while the session is alive and are redirected to the
login page once it expires, which the browser treats as a failed update.
The fix is a second Access application on each tenant host for exactly
`/sw.js`, `/manifest.webmanifest` and `/icons/*` with a Bypass policy;
Access gives the more specific path precedence **[doc]**. The Worker serves
those paths from constants, reads no cookie or header on them, and sets
`Service-Worker-Allowed: /`. Nothing on them varies by user, so a bypass
exposes nothing. The service worker never caches an HTML response, so it
cannot replay an approval page from before sign-out.

### 5.7 Enrolment, recovery and bootstrap

Rule: **adding a passkey always needs something the Access session alone does
not have** — an existing passkey of the same user, or a ticket.

| Situation | Requirement |
|---|---|
| Add another passkey | Fresh assertion from an existing passkey of this user, then registration, in one flow bound by a nonce |
| First passkey of a new user | Enrolment ticket issued by a tenant admin, redeemed by that user behind Access |
| All passkeys lost | Recovery ticket: admin-issued, 1-hour delay before it becomes valid, notification to every remaining push subscription of the user, redeeming it deletes all old credentials and revokes all grants and every standing approval (`revokedBy = recovered`, SA-R29) |
| First admin of a tenant | Bootstrap key, accepted only while the tenant has no credential at all |

**Tickets.** 32 random bytes, shown once to the admin as a URL
`https://<tenant host>/enrol#<ticket>`. The fragment is never sent to the
server or to Access logs; page script POSTs it. Stored as a hash, single use,
15-minute lifetime (enrol) or valid from +1 h to +25 h (recover). Redemption
requires the Access identity to resolve to the ticket's `userId`. A stolen
ticket without that user's Access session is useless; a hijacked Access
session without the ticket cannot enrol. Both together can: that is the
residual, and it is why tickets are short-lived and should travel on a
channel other than the user's email (§7.3).

**Bootstrap.** `scripts/bootstrap-approvals.sh` (in the style of
`bootstrap-optical.sh`) creates the tenant's first directory user as
`tenant_admin` and prints one enrolment ticket by calling `POST
/admin/bootstrap` with `APPROVALS_BOOTSTRAP_KEY`. The route refuses once any
credential exists in the tenant, and the script ends by deleting the secret.
Losing every admin credential means re-running it after an operator clears
the tenant's credentials with a documented, audited break-glass command; the
Cloudflare account remains the root of trust.

**Providers cannot enrol.** Enrolment tied to a provider's first OAuth
sign-in is not offered (§12): it would let a provider Worker mint enrolment
authority, so a compromised provider could enrol a key. Providers can start a
*link* (§3.3), never an enrolment.

**Independence from the vault.** `/devices` shows each credential's
`backupEligible` / `backupState` flags and a display name from its AAGUID.
Policy `requireDeviceBoundCredential` (default on for tenants that use
credential release) refuses T2 approval of a `credential_change` or
credential-release capability unless the user has at least one credential
with `backupEligible = false`, and the page recommends a hardware key or a
platform passkey outside 1Password. The limits of this are real: the AAGUID
is unattested, so a password manager cannot be identified reliably, and the
community AAGUID list is being retired on 2027-01-06 **[doc]**. A
device-bound flag says the key does not sync; it does not say where a syncing
one lives.

### 5.8 Passkey verification details

- Registration: `residentKey: "required"`, `userVerification: "required"`,
  `attestation: "none"`, `user.id` = `userId` bytes, `excludeCredentials` =
  the user's existing ids. RP ID is the tenant hostname itself, so a
  credential registered for one tenant cannot be used on another tenant's
  origin, and Related Origin Requests are not used.
- Library: `@simplewebauthn/server` 14.1.0, pinned exactly. **It runs on
  workerd with no compatibility flags** (A11, phase-0 spike **[test]**): all
  four entry points ran inside workerd; registration verified on the
  library's own packed, packed-x5c and none fixtures; assertion verified on
  its ES256 fixture and refused with one signature byte flipped; and a
  software authenticator exercised this section's policy end to end
  (discoverable credential, UV required, refusal without UV, with a wrong
  origin, a wrong challenge, or a non-increasing counter). A bundle built
  with no flags has no `node:` imports and passed the same self-test in
  Miniflare with and without `nodejs_compat`. The hand-written verifier
  fallback is not needed. **Cost:** about 723 KiB raw / 130 KiB gzip for the
  wrappers alone (343 / 95 KiB minified), against 0.2 KiB for an empty
  Worker; most of it is X.509/ASN.1 code for certificate-bearing attestation
  formats that `attestation: "none"` never uses but that are imported
  statically. That is well inside Worker limits; phase 1 measures cold-start
  parse time and uses `--minify` if it matters. The spike's wrappers
  (`spikes/a11-webauthn/src/passkeys.ts`) are the starting point for
  `packages/approval`.
- Sign counter: WebAuthn says authenticators without a counter leave it at
  zero, and that a non-increasing non-zero counter is "a signal, but not
  proof" of cloning **[doc]**. Rule: both zero → accept; otherwise the new
  value must exceed the stored one, else the approval is refused, the
  credential is suspended and the user and tenant admins are notified.
- Hybrid (phone as authenticator for a desktop browser) is allowed; it is the
  same credential and the same checks.

### 5.9 Audit

Two sinks, both written for every event:

1. An `AUDIT {json}` line in the same shape as the scaffold's
   `createAuditSink` lines (`deployment: "approvals"`; the format is
   reproduced, not imported), with ids as 12-hex digests and no display
   content, so Workers Logs, Logpush or a Tail Worker see the same shape as
   provider lines. The vault Worker writes the same kind of line for every
   `listEntries`, `release` and `releaseSet` (`deployment: "vault"`, entry
   `ref` as a digest, never a label, host list or value).
2. An append-only row in `TenantDO.audit` holding the full entry: `seq, ts,
   tenant, userId, actor { issuer, subject, email, credentialRef, ip /64 }, event,
   approvalRef, deployment, capability, targetKey, sessionRef, tier,
   policyVersion, state, displaySnapshot (canonical JSON), reason, prevHash`.
   `prevHash` chains each row to the one before, so deletion or reordering
   inside the object is detectable.

Events: `approval.created | approved | denied | expired | failed | cancelled`,
`grant.redeemed | checked-revoked | revoked | expired | verified-for-release |
verify-refused`, `credential.added |
removed | suspended`, `subscription.added | removed`, `ticket.issued |
redeemed`, `link.created | removed`, `policy.changed`, `user.deprovisioned`,
`provider.registry-mismatch`, `verifier.registry-mismatch`, `limit.hit`,
`standing.created | limited | excluded | exhausted | expired | revoked |
revoked-all | notice-undelivered`, `review.completed | admin-read`.

**Standing approval events** (§5.14, S14). Every event in a standing
approval's life (all rows below but `standing.revoked-all`) writes a line
that is stored in the owner's history and, through the outbox, in the
tenant chain, which has no retention cut today, so the record outlives the
row (whose own deletion is not an event). Which pages show them: the home
history on `/` leaves out every `standing.*` line (CR-1), so they never
push the owner's real approvals off it, while an auto-approval's
`approval.approved` line is listed there like any decision; `/grants` shows
each row with its uses, its state and its full matcher, and the fixed
undelivered-notice line of §5.6 (SA-R43); the `standing.limited`,
`standing.excluded` and `standing.notice-undelivered` lines themselves
appear only on `/admin/audit` (redacted as every chain row) and in the log
sink, not on an owner page (per-row skip marks on `/grants`: backlog
B-SA12).

| Event | When | `state` | Summary (`displaySnapshot`) |
|---|---|---|---|
| `standing.created` | Timed or configured creation | `timed` / `configured` | kind, caller kind, device as a 12-hex ref (device rows), life, `notAfter`, effective limits, `specDigest`, `fromApprovalRef?`, `credentialRef` |
| `approval.approved` (standing actor) | Each auto-approved use | `approved` | `standingId`, the use number, uses in the last hour, the notify level in force; the grant's own `grant.redeemed` / `grant.verified-for-release` lines follow as today |
| `standing.limited` | A match skipped by one of its limits | `usesPerHour` / `maxUses` / `notBefore` / `window` / `minIntervalSeconds` | the limit and its effective value; for `window`, the local time evaluated and the row's zone (no weekday, so a skip caused only by `days` shows a time inside the hours; backlog B-SA9); for `minIntervalSeconds`, when the next use is allowed |
| `standing.excluded` | A match blocked by policy or damage (§5.14) | `disabled` / `alwaysAsk` / `neverEntries` / `minAssurance` / `approverStale` / `credentialChange` / `maxDays` / `unavailable`; `releaseSet` is historical (0.6.0 builds, #70): still a valid state of a stored line, never written since #72 | the reason (and, for `maxDays`, the current ceiling) |
| `standing.exhausted` | The use that reaches `maxUses` | `maxUses` | `maxUses`, uses |
| `standing.expired` | `notAfter` passed; written by the `UserDO` alarm, whose deadline includes the earliest unexpired `notAfter` | `expired` | `notAfter`, total uses; `ts` is the write time, so a late alarm is visible |
| `standing.revoked` | By the owner, an admin, a device revocation or expiry, deprovisioning or recovery | `user` / `admin` / `device` / `device-expired` / `deprovisioned` / `recovered` | `revokedBy`, total uses |
| `standing.revoked-all` | An admin's revoke-all action | `count:<n>` | none. Written by the admin route, not the owner's object: an `AUDIT` line (`tenant`, `userRef`, `count`), then one chain row with the admin as actor and `userId` the target user; nothing but the count (SA-R37). A failed append writes a second line with `code: "unavailable"`. Beside it, one `standing.revoked` line per row (`admin`) |
| `standing.notice-undelivered` | A `standing-use` or `standing-digest` notice reached no subscription: none exists, the host or approval id cannot be used, or no send was delivered after the one resend (§5.6, SA-R41) | `use` / `digest` | none. For a use, the approval's id (history) and its 12-hex ref (`approvalRef`, chain); nothing else, no standing id, label, device, endpoint or count. Owner history, outbox to the chain, and the `AUDIT` line (`tenant`, `userRef`, `state`). It changes no decision |

The chain row has fixed columns and no new ones (SA-R5): the actor of a
standing line is `{ issuer: "papers-please:standing", subject: standingId }`,
the reason or limit is `state`, `deployment` is set for provider rows, and
the summary above is the `displaySnapshot`. The tenant row never carries a
matcher field, pattern, path, `requestLine`, entry ref or label (I12; ST12):
the full row is only in the owner's own history, in a user-only field the
tenant forward drops, and on `/grants`. The `AUDIT` line of a standing event
carries refs and fixed values only: `standingRef` (12 hex), `userRef`, the
tenant, `state`, the row's total uses as `count`, and `policyVersion`. The
`AUDIT` line of an auto-approval is an `approval.approved` line that says
`channel: "standing"` and carries `standingRef` (12 hex) and the use number
as `count`, so the log sink tells auto-approvals from human ones (SA-R44);
the stored decision record, the contract's types and the chain row (which
carries the standing actor) are unchanged.
A skip line is written only for a request that a standing approval decides
or that then passes the human-facing limits (SA-R33), so its volume is of
the order of `limit.hit`. A fault in the standing step writes one fixed-text
log line and no chain line.

Tenant admins read `TenantDO.audit` on `/admin/audit`; a user reads their own
`history` on `/`. The display snapshot contains what the user was shown,
which for Gmail or Xero is personal or financial data; it stays in the tenant
object and never goes to the log stream, matching the scaffold's default
redaction **[code: `redactAuditEntry`]**.

**Release sets and the live-hosts cap** (#70 D7, RS27, RS28): one line per
operation, success or refusal, on each side.

- Approvals Worker: every verify, single or set, writes exactly one line.
  A success writes the existing `grant.verified-for-release` history row
  and line. A refusal by the live-hosts cap writes one `verifier.refused`
  line with code `live_hosts` and nothing else: the user object's
  transaction rolls back and writes no history row. Other refusals are
  audited as before.
- Vault Worker: every `releaseSet` call writes exactly one
  `vault.release-set` line, success or refusal. Once the arguments are
  valid it carries `setRef` (the set ref) and `siteRef` (the site), each as
  a 12-hex digest like every other ref, `count` (the number of hosts), the
  caller's refs, `code` on a refusal, and `connect` and `readyMs` once
  `ready` was reached. No host appears, in clear or as a digest. A call
  refused as `invalid_request` has no set ref yet, so its line carries only
  `consumer` and `code`, as `vault.release` does. A props or config refusal
  before identification writes `consumer.registry-mismatch` or
  `config.invalid` instead of a `vault.release-set` line, as for `release`.
- The vault's sink fails open, as for `release`: a log write that throws is
  swallowed and does not stop the release (backlog, plan
  `2026-12-13-provider-release-set.md` §10).

**SSH signing** (§5.10 "SSH signing"): one line per operation on each side,
and never the signed data, the message, a signature, the SSH user name or a
repository path.

- Approvals Worker: a signing approval writes the ordinary `approval.*` and
  `standing.*` lines, and its `once` grant a `grant.redeemed` line when
  `verifyDeviceSign` consumes it. A policy refusal on `approvals/sign` or at
  sign writes one `device.refused` line with the rule: `sign_disabled`,
  `assurance`, `allow_list`, `sign_algorithm` or `sign_forwarded`, and
  nothing from the request. The approval record keeps the derived facts
  (`signRequest`, §5.10) and the Display as for any approval, never the
  data or a signature. A git commit or tag's message is kept in a
  display-only column, never in the facts or a line, and deleted 30 days
  after the approval ends (review spec §9).
- Vault Worker: one `vault.device-sign` line per answered `POST
  /device/v1/sign`, success or refusal: `tenant`, `deviceRef`,
  `approvalRef`, `entryRef`, `keyFingerprint` (OpenSSH `SHA256:` form),
  `algorithm`, `purpose`; for a login `hostKeyRef` (the destination host
  key's fingerprint) and `hops` (a count); for an SSHSIG `namespace` and,
  with a repository, `repoRef` (the first 16 hex of SHA-256 over
  `LP(root) ‖ OPT(origin)`, since a path can name a person), never the
  hash of a hash-only request; then `code`, `ms` and the readiness keys.

**Script review** (review spec §7): fixed vocabularies only, never the
intent, code, a path or the model's text.

- The chain facts ride in the `displaySnapshot` of `approval.approved`,
  `approval.denied`, `approval.expired`, `approval.cancelled` and the new
  `review.completed`: `{ review: { result, dangerous, reasonCodes, path,
  model, promptVersion, intentDigest } }`, with `result` one of `matches`,
  `incomplete`, `contradicts`, `not-reviewed`, `out-of-scope`, `path` how
  the request was decided (`standing-decided`, `standing-fell-back`,
  `human-approved`, `human-approved-red`, `human-approved-dangerous`,
  `human-declined`), and `intentDigest` the hex SHA-256 of the intent. The
  `AUDIT` line of `review.completed` carries the result, the danger flag
  and, when there is no verdict, its fixed `why`.
- An approval with a review row writes no `reason` into the owner's history
  or the chain: the intent stays on the approval row and is purged with the
  review text after 30 days (review spec §5.7). The owner's pages read the
  review record while it is retained.
- `standing.excluded` gains the states `reviewMismatch`, `reviewDangerous`,
  `reviewUnavailable` and `reviewMissing` (§5.14).
- `review.admin-read`: an admin read a flagged review's text (review spec
  §7). One chain row with the admin as actor and the facts above; the user
  gets the fixed push "An admin read a review of your request".

The caller writes its own line for the same request with
`approval: { ref, state, tier, channel }`, so the logs join on `ref`; the
vault Worker's line carries the same `ref` of the grant's approval.

### 5.10 Secret release: the vault Worker (first consumer: a browser provider)

The approvals Worker's part ends at the grant. Releasing a value is the job
of a second Worker, the **vault Worker** (`apps/vault`), which alone holds
vault credentials and the `VaultProvider` adapters (§5.11). A consumer (a
caller that needs a secret, first a browser provider on the Codemode
scaffold) never holds a vault credential and never talks to a vault.

**Why a separate Worker** (D8, D17). Putting the vault in the approvals
Worker would make the approval factor and the secret store one compromise.
Putting it in every consumer, as the first draft of this design did, would
copy vault credentials into every Worker that needs a secret and leave the
consumer, the party asking, as the only one checking that it may have it.
A separate vault Worker keeps credentials in one place and makes the
release decision in a Worker that did not ask.

**Flow.**

```mermaid
sequenceDiagram
    autonumber
    participant C as Consumer Worker<br/>(e.g. browser provider)
    participant V as vault Worker<br/>ConsumerApi
    participant A as approvals Worker<br/>GrantVerifierApi
    participant X as Vault (e.g. 1Password Connect)

    C->>V: listEntries(caller, host)
    V->>V: props ↔ CONSUMERS; principal → scope
    V->>X: ready (start, /heartbeat, priming GET /v1/vaults with the slot's token, /health)
    V->>X: list (metadata only)
    V-->>C: [{ ref, version, label, locators }]  (no values)
    Note over C: digest includes ref + version; approval via ProviderApi (§2.5)
    C->>V: release(caller, grantId, ref, version, target)
    V->>X: ready (as above; warm: nothing is sent)
    V->>A: verifyForRelease(grantId, principal, capability, target, ref, version, approverRef)
    A->>A: props ↔ VERIFIERS; grant live, matches, not consumed beyond its mode
    A-->>V: { ok, leaseSeconds, notAfter }
    V->>X: fetch entry at version
    V->>V: re-check locators against target; entry state; size
    V-->>C: { fields, leaseSeconds, notAfter }
    loop while held, at least every leaseSeconds
        C->>A: checkGrant (ProviderApi)
    end
```

**The vault release contract** (`@papers-please/contract`, `VAULT_CONTRACT = 2`; 2 is the pinned verify, so the approvals Worker accepts verifier props `contract` 2 only and the vault serves consumers contracts 1 to 2, plan item 106):

```ts
/** Vault Worker entrypoint for consumers. Identity from ctx.props (BindingProps,
 *  same shape as §4.2), cross-checked against the vault Worker's CONSUMERS var. */
export interface ConsumerApi {
  hello(): Promise<{ contract: number; minContract: number; features: string[] }>;
  /** Metadata only, from the requesting principal's own scope. Never a value. */
  listEntries(a: { caller: Caller; host: string; cursor?: string }):
    Promise<{ entries: Array<{ ref: string; version?: string; label: string;
                               locators: Array<{ host: string; match: "exact" | "subdomains" }> }>;
              cursor?: string }>;
  /** Release under a grant. Refused unless the approvals Worker confirms it. */
  release(a: { caller: Caller; grantId: string; capability: string;
               target: { kind: "host"; value: string }; ref: string; version?: string }):
    Promise<{ ok: true; fields: Array<{ name: string; value: string; kind?: "cookie" | "header" | "password" | "text" }>;
              locators: Array<{ host: string; match: "exact" | "subdomains" }>;   // as read with the value; the consumer re-checks them
              leaseSeconds: number; notAfter?: number }
          | { ok: false; code: "no_grant" | "not_found" | "locator_mismatch" | "entry_inactive"
                              | "too_short" | "unavailable"; retryAfterSeconds?: number }
          | { ok: false; code: "too_many_live_hosts"; retryAfterSeconds: number /* 1..3600 */ }>;
  /** Give back a dynamic vault lease early (purge, revoke, session end). */
  releaseLease?(a: { caller: Caller; grantId: string }): Promise<void>;
  /** Contract 0.6.0, feature "release-set": a site release set under one grant, all or nothing. */
  releaseSet?(a: { caller: Caller; grantId: string; capability: string;
                   target: { kind: "site"; value: string }; entries: SiteReleaseEntry[] }):
    Promise<{ ok: true; entries: Array<{ host: string; ref: string; fields: /* as release */ ReleasedField[];
                                         locators: Locator[] }>;          // in the request's entry order
              leaseSeconds: number; notAfter?: number }
          | /* either refusal arm of release above, one code for the whole set */
            Extract<Awaited<ReturnType<ConsumerApi["release"]>>, { ok: false }>>;
}

/** Approvals Worker entrypoint for the vault Worker only. Identity from
 *  ctx.props { contract, deployment } of the vault Worker, cross-checked
 *  against the approvals Worker's VERIFIERS var. */
export interface GrantVerifierApi {
  verifyForRelease(a: { tenant: string; deployment: string; principal: string; sessionRef: string;
                        grantId: string; capability: string; target: { kind: string; value: string };
                        ref: string; version?: string;
                        approverRef: string /* the user the consumer's SCOPES entry pins (P3-14) */ }):
    Promise<VerifyForReleaseResult>;
  /** Contract 0.6.0: the same arguments with the site as target and the entries in place of ref and version. */
  verifySiteRelease(a: Omit<VerifyForReleaseArgs, "target" | "ref" | "version">
                       & { target: { kind: "site"; value: string }; entries: SiteReleaseEntry[] }):
    Promise<VerifyForReleaseResult>;
  // also verifyDeviceRelease, checkDeviceRequest and noteEntryLabels (§5.13)
}

/** Every refusal is exactly { ok: false } (G6), except the live-hosts cap. */
type VerifyForReleaseResult =
  | { ok: true; leaseSeconds: number; expiresAt: string }
  | { ok: false }
  | { ok: false; code: "too_many_live_hosts"; retryAfterSeconds: number };
```

`tenant` and `deployment` in `verifyForRelease` are not the vault Worker's
own claims about itself: they are the consumer's identity, taken by the
vault Worker from the consumer's `ctx.props` after its `CONSUMERS` check.
The approvals Worker accepts them only from a verifier whose `VERIFIERS`
entry lists that tenant, and then applies the same lookup it applies to a
`ProviderApi` call: `(deployment, principal)` → `principal_link` → `userId`
→ that user's `UserDO`.

**The approver pin** (phase-3 plan item 106). The vault Worker picks the
vault from its deploy-time `SCOPES`, while the approver is whoever the
principal is linked to at run time, so the two could drift apart: a
principal relinked from Alice to Bob would let Bob's passkey release
Alice's vault. Each `SCOPES` entry therefore names the `approverRef` of the
user it was provisioned for, and the vault Worker sends it with every
`verifyForRelease`. The approvals Worker refuses (`{ ok: false }`, audited
as a `verifier.refused` line with code `approver`) unless the user the
principal resolves to has exactly that ref, before it addresses any
`UserDO`, and the `UserDO` checks it again against its own user before its
transaction. A mismatch marks, records and releases nothing; a `once` grant
stays usable. `approverRef = hex(SHA-256(LP("papers-please-approver-ref-v1")
‖ LP(tenant) ‖ LP(userId)))[0..32]`: stable, per tenant, not reversible to
the userId, shown on the approvals site's admin directory page for the
operator to copy. After a relink nothing is released until `SCOPES` pins the
new user; an intentional handover is exactly that `SCOPES` change.

**What `verifyForRelease` checks**, in the approver's `UserDO`, in one
transaction:

1. The grant exists in this user's object (else `{ ok: false }`, the same
   answer as for any other mismatch).
2. It belongs to that deployment and session, and its capability and
   target equal the request's.
3. Its approval's `requestDigest` covered this `ref` and `version`: the
   consumer must include them in the digest (§4.5), and the approvals
   Worker stores them on the grant at approval time as `releaseRef`, so the
   check is an equality, not a recomputation.
4. It is live: not revoked, not expired, and for `once` grants used for
   release, within the release window (policy, default 10 minutes) and not
   already released once. A `once` grant releases exactly one value.
5. Its approval is recorded at tier 2 (passkey). A grant whose approval was
   tier 1 (one minted before the tier floor below), or whose approval row is
   gone, does not verify.
6. It records `verified-for-release` in the audit and returns the lease.

**Tier floor for release** (owner decision, phase-3 item 111). Credential
release is at least passkey. A request carrying `release` whose resolved
tier (the request's `tier` and `minTier`, then tenant policy, §4.5) is below
2 is refused `invalid_request` by `requestApproval` before a user object is
addressed or a link code minted, and again by the user object's create
check. The refusal writes one fixed-field `approval.refused` audit line
(`refusal: "release_tier_floor"`, tier, policy version, refs only), so a
tenant rule that lowers a release is visible to the operator; a release for
a tenant no `VERIFIERS` entry serves writes the same line with
`release_not_served`. It is refused, not raised to tier 2: a consumer that declares a
tier-1 release has a wrong entry, and the refusal says so. Tier 3 is
refused as for any request (`unsupported_tier`), so a release approval is
always tier 2. `alwaysAsk` still only forces `once`; the floor is separate.

Before the transaction, the `UserDO` refuses an `approverRef` that is not
its own user's (the approver pin above).

The vault Worker then performs its own checks (entry enabled and within its
validity window, locators read **with** the value still match the target,
value at least 8 characters so it can be scrubbed) and refuses on any
failure. It returns a consumer's values only over the `ConsumerApi`
binding. Its route `POST /device/v1/release` on the hosts
`DEVICE_RELEASE` names (phase 4b) releases values to `pp` devices only after the
approvals Worker has verified the signed request and redeemed its grant
(`verifyDeviceRelease`), and only with values sealed to the requesting
process and signed by the tenant's release key (§5.13). Its second route,
`POST /device/v1/sign`, returns only SSH signatures, never a value or a key
(§5.10 "SSH signing"). There is no other way out.

**First adapter: 1Password Connect.** The contract every adapter meets is in
§5.11; this is how the first one meets it.

- The JavaScript SDK does not run on Workers: `@1password/sdk` 0.5.0 loads a
  13.9 MB WebAssembly core with `fs.readFileSync` and `__dirname`, its only
  stated runtime is Node, and the issue asking for Workers support is open
  with no maintainer reply **[doc: npm tarball, GitHub issue #184]**.
- The design uses **1Password Connect** over `fetch`. Its item list returns
  `urls` (with `href`, `primary`) and no `fields`, and the full item is a
  separate call **[doc: Connect OpenAPI spec]**, which is exactly the split
  the URL index needs. It does not expose the per-URL autofill behaviour that
  the SDK does, and it filters by title only **[doc]**, so matching rules are
  ours.
- **Hosting Connect (decided and built; vault-backend plan C1 to C14,
  A7 verified).** A Cloudflare Container, which "can only be accessed
  through its Durable Object" **[doc]**, whose Durable Object class
  `ConnectContainer` the vault Worker declares, so Connect is reachable from
  the vault Worker and from nothing else.
  - *The image.* One image holds both `connect-api` and `connect-sync`
    (Connect 1.8.4), copied from the official images onto
    `debian:bookworm-slim`, every `FROM` pinned by multi-arch index digest,
    run as uid 999 under a small supervisor that turns either process dying
    into one container exit. It is built from `apps/vault/container/`,
    pushed once to the account's registry and referenced by digest in
    `apps/vault/wrangler.jsonc`, so a vault deploy needs no Docker and
    cannot change the image silently (C4). Each environment pins its own
    reference: prod runs an image dev has soaked, and moves only by a
    deliberate edit of its own pin, never with a dev rebuild (vault-backend
    plan R60). A version bump is dev first, then prod (C10;
    `docs/runbooks/connect-rotation.md`).
  - *Credentials.* Two Worker secrets per environment, put from 1Password
    over stdin by the upgrade script: `OP_SESSION` (base64 of
    `1password-credentials.json`, which the Durable Object passes to the
    container at start and nothing else reads) and the slot's Connect token
    (`OP_TOKEN_<SLOT>`, read only by the adapter). No credentials file is
    written to the image, a disk or a var (C11).
  - *One instance per environment.* The Durable Object is addressed by one
    constant name, `connect`; no request input reaches the name. Wrangler
    refuses `max_instances` for this kind of application, so the bound rests
    on the constant name (plan R2). Instance type `basic`; it sleeps 10
    minutes after its last request (C9). Disk is ephemeral, so every start
    is a full sync from 1Password, 4.2 to 5.8 s measured on Cloudflare.
  - *What the Durable Object forwards* (C5, R27): `GET
    /v1/vaults/<26>/items`, `GET /v1/vaults/<26>/items/<26>` (no query, no
    fragment; only `accept` and `authorization` passed on), and the
    priming request, exactly `GET /v1/vaults` with no query and the same
    two headers. The Durable Object discards the response's body and
    headers and answers its status alone; each forward is bounded at 4000 ms
    (503 at the limit, the forwarded request aborted). Once Connect is
    synced, or once one priming request of the current start was answered
    200, it answers later priming requests 204 and sends Connect nothing
    (plan R29). Calls already waiting when the container came up may each
    have sent one before that, and a non-200 answer (for example a 5xx
    before the sync lands) does not stop further tries. Everything else is 404 without
    starting the container. It only ever opens port 8080. Connect's own
    listeners bind every interface inside the container (8080, 8081, 11220,
    11221; only the bus peers are loopback, R9); the container has no
    inbound address, so the port constant is the control.
  - *Egress* stays open (`enableInternet: true`): connect-sync must reach
    1Password. Limiting it to 1Password's hosts is backlog (C14).
  - The alternative, the operator's existing host reached by Tunnel or
    Workers VPC, is not used.
- **Readiness: credentialed, after authentication, before the grant is
  consumed** (C6 and §15 of the vault-backend plan, confirmed by the owner
  on 2026-11-27). Connect does not sync until a request carries a valid
  token (`/health` reports `sync=TOKEN_NEEDED`), so readiness is: start the
  container and wait for `/heartbeat` (no token); then, while the stub
  waits for `/health` ready (`sqlite`, `sync`, `account_data` ACTIVE,
  ACTIVE, AVAILABLE), the port sends the priming `GET /v1/vaults` with the
  slot's token (its response stays inside the Durable Object), up to 8
  times 250 ms apart, stopping on 200 or 204, and at once on 401 or 403 (a
  refused token is never retried; `ready` then runs to its limit and
  answers `"timeout"`). The consumer path primes with the caller's
  resolved scope; the device route with the first slot it built for the
  tenant, so if that slot's token were revoked while another's was valid,
  a cold device release would time out until another call primed (one
  slot exists today; availability only, set by config order, not by the
  caller; R29). A warm call still makes one round trip to the Durable
  Object, answered 204. Its place in each path:
  - device route (§5.13): the shape, config, scope, adapter and release-key
    checks; then the verifier's read-only `checkDeviceRequest` (signature,
    freshness, device status and policy; it records no nonce and consumes
    nothing); then `ready`; then `verifyDeviceRelease` (records the nonce
    and consumes the grant); then fetch, seal, sign. A request refused
    before the pre-check passes never reaches the Connect stub. The route
    answers within 9 s, so `ready`'s limit is `min(6500, 9000 - elapsed -
    2000 - 500)` ms;
  - consumer `release`: the `CONSUMERS`, `SCOPES`, approver-pin and
    `canServe` checks; then `ready(6500 ms)`; then `verifyForRelease`; then
    the fetch. `listEntries`: the same checks, then `ready`, then the list
    (so a registered consumer's `listEntries` may start the container).
  - A `ready` that times out answers `unavailable` (`retryAfterSeconds: 5`
    on a release) **before** the grant is consumed, so a cold start costs
    time, never a grant. After a cold `ready`, one adapter call that fails
    `unavailable` is retried once after 500 ms inside the existing adapter
    window (C7).
  - P3 V5 narrows to: **no vault data is read by the vault Worker or
    released before the verifier.** The priming request carries the token
    but its response never leaves the Durable Object.
  - Residuals the owner accepted: an enrolled, active device can wake the
    container without a grant; one captured signed request can, for up to
    120 s (60 s either side of its `created`; the pre-check records no
    nonce); a device revoked in its owner's row but still active in the
    tenant index can (the failed tenant half of a revoke shows as an
    `rpc.refused` line, and the operator offboards the device properly);
    and an authenticated caller with no grant can cause one sync against
    1Password per cold start. All are bounded by one instance, about $7 a
    month per environment if something keeps it awake. A grantless wake is
    attributed to a device from the approvals Worker's lines only; the
    vault's line carries the tenant.
  - Deploy order follows §8.4 rule 1, with one more reason: a vault facing
    an approvals Worker without `checkDeviceRequest` answers every device
    release `unavailable`. The method is additive (contract 0.4.0;
    `VAULT_CONTRACT` stays 2).
  - The audit lines `vault.list`, `vault.release` and
    `vault.device-release` carry `connect` (`warm`, `cold`, `timeout`) and
    `readyMs`; nothing else is added, and the Durable Object writes no log
    (C13). The vault writes no invocation logs either
    (`observability.logs.invocation_logs: false` in every env, §8.2;
    vault-backend plan R30): the audit line is the only log, and it logs
    the item id only hashed, where an invocation log of a Durable Object
    call would carry the raw vault and item ids and the token header.
    Connect's own output goes to the container logs at
    `OP_LOG_LEVEL=warn`.
- 1Password's own human-approved fill ("Agentic Autofill", and "1Password for
  Agents" announced 2026-10-22) fills forms rather than returning values
  **[snippet]**, so it does not fit a consumer that needs raw cookie or
  header values. An SDK tag named `credential-broker-dev-preview` exists on
  npm, marked not for production, with semantics that could not be read
  **[doc: registry; semantics unverified]**; worth re-checking before
  phase 3.

**Tenancy mapping (1Password adapter).** 1Password scopes access by vault, not by item
**[snippet; no item-level control was found]**, and a token's vault set
cannot be edited after creation **[snippet]**. So:

- One vault per user per tenant (`papers-please-<tenant>-<user>`), holding only
  the items that user wants an agent to be able to request. Built-in
  Personal/Private/Employee vaults cannot be granted to a token anyway
  **[snippet]**.
- One Connect token per vault, read-only. The token for user U can read only
  U's vault, so "one user's approval releases another user's secret" needs
  the wrong token to be selected, not just a wrong filter.
- Tokens are Worker secrets of the **vault Worker**, named by a
  directory-assigned slot (`OP_TOKEN_<slot>`), and the mapping
  `(deployment, principal) → slot → vaultId` is the vault Worker's config
  (`SCOPES` var) with a wrangler-config test. Each entry also pins the
  `approverRef` of the user it was provisioned for, so the user's token is
  selected only for that user's approvals (the approver pin above). No
  consumer holds a token.
  This scales to a small tenant. Beyond
  roughly a few dozen users the per-user secret count becomes the limit and
  the fallback is one per-tenant token with per-user vault ids enforced in
  code; that fallback is weaker and is a residual when used.
- Connect tokens expire after 30, 90 or 180 days **[snippet]**; rotation is
  an operator task with a reminder in the runbook. The owner chose 90 days
  with a calendar reminder (vault-backend plan U5); the steps, the
  compromise order (revoke the token first) and the monthly check are in
  `docs/runbooks/connect-rotation.md`.
- Dev and prod use separate Connect servers scoped to separate vaults
  ("Papers Please Dev" for `vault-dev`): dev never holds prod's vault, its
  credentials file or its token (plan U4, U6).

**URL index.** Built by the vault Worker on `listEntries`, from the item
list of the requesting principal's vault only: `itemId → [urls]`, no field
values. The consumer may cache the metadata for its session; it is a hint,
and the vault Worker re-checks the locators read with the value at release.
Matching is on exact host
after IDNA normalisation; subdomains match only when the item carries an
explicit marker. For 1Password that marker is the URL's own label set to
`papers-please:subdomains`: Connect does not expose 1Password's autofill setting,
and a custom field would not do, because the item list returns URLs with
their labels but no fields **[doc]**, and the index must be built without
reading fields. An item with no URL never
matches. Optional policy: navigation to a host with no entry is blocked
(consumer-enforced).

**Consumer obligations** (Papers Please cannot enforce these; the scaffold's
implementation is in its integration design). The rest of this section
describes them so that the contract can be checked against a real consumer.

**Holding and purging.** Values live only in the consumer's memory (for the
scaffold, a `Map` in the session Durable Object), each with
`{ grantId, leaseUntil, notAfter }`. They are purged when: the grant
expires, `checkGrant` says invalid, `notAfter` passes, the session ends, the
lease cannot be renewed (approvals Worker unreachable for longer than the
lease → fail closed), or the object is evicted. They are never written to
storage, KV, R2, D1 or a log. Eviction is the normal case, not an edge:
an object without a hibernatable WebSocket is evicted after 70–140 s of
inactivity, and a hibernated one discards memory after 10 s **[doc]**.
A reusable grant therefore means "may call `release` again without a new
approval until the grant expires", and a `once` grant for credential release
is given a short release window (policy, default 10 minutes, enforced by
`verifyForRelease`) for the same reason; otherwise every idle minute would
cost the user another passkey prompt. On purge the consumer calls
`releaseLease` where the vault Worker reported a dynamic lease.

**Scrubbing.** One function, `scrub(text, liveSecrets)`, applied at the last
point before bytes leave the consumer for the model: tool result text, the
envelope's `result` and `errors`, sandbox `logs`, and thrown error messages.
It matches each live value and its URL-encoded, base64, base64url and
hex forms, plus JSON-escaped forms, at any offset. Values shorter than 8
characters cannot be scrubbed safely; the vault Worker refuses them at
release time (`too_short`).

Paths that must be closed by construction rather than by scrubbing:

| Path | Control |
|---|---|
| `console.log` of a request or response object on the host | Secret-bearing objects are never passed to a logger; a lint rule bans logging `Request`, `Headers` and CDP event objects in the consumer package |
| Error stacks | The injector catches and rethrows fixed messages, as the scaffold's refresh path does ("Refresh failed <status>") **[code]** |
| The vault Worker's own logs | Values pass through it but are never logged: the same lint rule and console-capture test apply to `packages/vault` (S2) |
| Workers Logs, Tail Workers, Logpush | Follow from the two rows above; a POC test asserts no live value appears in captured `console` output |
| CDP event passthrough | No raw CDP event is ever returned by a tool. Events are reduced to a typed summary (URL without query, status, type) built field by field |
| Screenshots, PDFs, raw network dumps, HAR | Cannot be scrubbed. No tool returns them while a credential grant is live in the session; Browser Run session recording (which offers HAR export) stays off, and Live View URLs, which Cloudflare says to treat as credentials, are never returned **[doc]** |
| Page-readable cookies | Cookies are set `httpOnly`; a secret that the site itself exposes to script is out of our control and is why there is no raw `evaluate` tool |

**Browser consumer, to the depth needed to validate the interface.** (A
scaffold provider; specified in full in its own design when it is built.)

- Headers: CDP `Fetch.enable` with a pattern for the granted host;
  on `Fetch.requestPaused` the injector parses `request.url`, compares the
  **request** host with the grant's `target.value`, calls `checkGrant` if the
  lease is stale, and only then `Fetch.continueRequest` with the header
  added. A redirect produces a new paused request and is checked again; a
  request to any other host continues without the header. The page's origin
  is never consulted.
- Cookies: `Network.setCookies` / `Storage.setCookies` with `httpOnly: true`,
  `secure: true`, host-only where the item allows.
- No raw `evaluate`; if one is ever added, its output goes through `scrub`
  and it is unavailable while a credential grant is live.
- Engine: Chromium only. Kitesurf is documented as stateless, without session
  reuse, and not for "a long-running, authenticated session" **[doc]**, which
  rules it out for this use regardless of its CDP coverage. Whether Browser
  Run's Chromium exposes the `Fetch` domain is **verified [test]
  2026-11-24** (A4): `Fetch.requestPaused` with `Fetch.continueRequest`
  adding a header was seen on the wire, and `Network.setCookies` sets
  `httpOnly` cookies (`docs/spikes/2026-11-24-passkey-browser-signin.md`).
- Browser Run's Outbound Workers are not a substitute: they route HTTP only
  ("HTTPS requests do not use the outbound Worker") and work with binding
  methods only **[doc]**.
- After approval, the grant can carry action limits the consumer enforces:
  `target` host only, GET-only navigation unless a separate capability
  (`browser:submit`) is approved, a per-grant request budget. These are
  consumer policy; the approval record shows them on the page.

**Site release sets** (papers-please #70, contract 0.6.0; plan
`docs/plans/2026-12-13-provider-release-set.md`, RSn). One approval on the
provider API can release the sign-in entries of several hosts on **one
site**, and the approvals Worker caps how many hosts a provider session
holds live at once. The request shape and its Display rule are in §4.2.

- *Site.* The site is one registrable domain under the public-suffix list
  (#70 D1). The approvals Worker is the authority: it holds a copy of the
  list (`packages/approval/src/psl/`, the same rules as codemode-mcp's
  copy, whose rules body is byte-identical, Chromium's at Chrome tag 152.0.7977.64, pinned by sha256) and, at
  create, requires every host's registrable domain to equal the target
  value. The vault and the verify check only the suffix rule (each host is
  the site or ends with `"." + site`, the site has more than one label);
  site membership is then bound by the set ref, which the approvals Worker
  computed from the hosts it validated (RS5).
- *Set ref* (RS4). `siteReleaseSetRefOf(site, entries)` = hex SHA-256 of
  `LP("papers-please-site-release-set-v1") ‖ LP(site) ‖ U32(n) ‖` then for
  each entry `LP(host) ‖ LP(ref) ‖ OPT(version)`. It refuses (throws
  `invalid_request`) fewer than 2 or more than 16 entries (the length is
  checked before the array is copied), a host that is not
  `normaliseHost`-stable or not under the site, hosts not in strictly
  ascending byte order, and a ref or version outside the `VAULT_LIMITS`
  grammar. Its own domain label keeps it apart from a single release's
  `releaseRef` and from the `pp` device set's ref. A reordered, changed,
  added or removed entry gives no match: the set is never re-sorted.
- *Create and decide.* The approval stores the set ref in `releaseRef`
  and the entries in `siteEntries`; the release window and once life are a
  single release's. An idempotent retry with the same key and a different
  set (another host, ref or version, an added entry, or a single release)
  is refused `invalid_request`; the first approval is unchanged. Approving
  writes a `once` grant with the set ref and every entry host in
  `releaseHosts`. A `site` approval whose stored entries are missing is not
  approved (`unavailable`). A standing approval decides a set only when
  its spec's `releases` names exactly that set (§5.14 "Site release sets
  are matched exactly"); the grant it writes is the same `once` set grant.
- *Verify.* `GrantVerifierApi.verifySiteRelease` runs the steps of
  `verifyForRelease` (props, tenant, consumer, principal, approver pin)
  with strict argument checks of its own: the target is exactly
  `{ kind: "site", value }`, the entries exactly `{ host, ref, version? }`
  read as own data properties (an unknown key is refused), the count
  checked before any entry is read. It recomputes the set ref and matches
  the grant on that ref and the site's target key in the user object's
  existing release transaction, so a set grant is released only by the
  exact set approved, and a single release ref for one of its hosts never
  matches it. A once set grant releases once; reuse is refused.
- *Vault `releaseSet`* (RS24), in order: props; the arguments
  (`invalid_request`: shape, kind `site`, length caps before any
  normalisation, the suffix rule and strict order, the set ref); the
  caller's scope; the adapter; `canServe` for **every** entry; `ready`;
  `verifySiteRelease` (a verifier without it, a throw or a timeout:
  `unavailable`); every entry fetched, one at a time, stopping at the first
  failure; then every entry checked against its **own** host
  (`locator_mismatch` for any one), entry state and size. The value checks
  and the grant's expiry are read at one instant after the last fetch, so
  a grant that expires while the vault is fetching releases nothing
  (`no_grant`, unless an entry check refuses first). It is all or nothing: any refusal drops every value read
  and answers one code for the whole set. On success it returns every
  entry's fields and locators in the request's order, one `leaseSeconds`,
  and `notAfter` = the smallest of every entry's and the grant's. The same
  one-instant rule now applies to the single `release`.

**The cap on live released hosts** (#70 D3 to D5, RS13 to RS20). A
provider session may hold at most `limits.liveReleasedHostsPerSession`
distinct hosts live (tenant policy, default 5, 1..100, §3.5).

- *Live.* A grant on the same binding (`deployment`, `principal`,
  `sessionRef`) is live when it is released (`releasedAt` set), not
  revoked, and `MAX(expiresAt, releaseNotAfter, releasedAt + leaseSeconds
  × 1000) > now` (a NULL `releaseNotAfter` falls back to `expiresAt`). So a
  once release counts until the `notAfter` answered to the vault, even
  past the grant's own expiry, and at least one lease (15 s) after its
  release. Approved but unreleased grants never count; revoking a grant
  frees its hosts at once.
- *Counted.* Distinct hosts: the union of the live grants' `releaseHosts`
  and the hosts of the grant being released must not exceed the cap.
  Releasing a host that is already live takes no second slot. A single
  release grant with no readable `releaseHosts` (written before step 6, a
  single release on a target that is not a normalised host, or a damaged
  value) counts as one host of its own (fail closed). A set grant is
  counted as the set's hosts, which the verifier passes bound by the set
  ref: when its stored `releaseHosts` cannot be read or is not those hosts
  (a rollback or damaged storage), the verify is `unavailable` and marks
  nothing, rather than counting up to 16 hosts as one.
- *Where.* At release, not at create (RS21; `RequestResult` is frozen, so
  there is no early refusal on the session's live state; backlog). The one
  check at create is static: a set with more entries than the tenant's cap
  could never be released, so it is refused `invalid_request` with one
  audit line, before any approval is created or the owner notified. The
  release verify of the user
  object, single and set alike, checks the cap inside the same
  transaction as the update that marks the grant released: over the cap,
  the transaction rolls back (no `releasedAt`, no history row, a once
  grant not used up) and the verify answers
  `{ ok: false, code: "too_many_live_hosts", retryAfterSeconds }`, the one
  coded refusal the verifier gives. Durable Object transactions are
  serial, so of two approvals that fit the cap alone but not together, the
  first release wins and the second is refused (#70 D5; "redeem" there is
  this release verify, RS30).
- *The cap value.* The verifier reads it from the tenant's current policy
  on every verify, after the approver check and before the user object,
  so a policy change takes effect on the next release. A cap that is not
  an own integer in 1..100, or a policy read that fails, is `unavailable`
  and no user object is addressed: it never falls back to a default. The
  user object refuses a missing or out-of-range cap with `{ ok: false }`.
- *Retry-after.* `retryAfterSeconds` is always present:
  `min(3600, max(1, ceil((T − now) / 1000)))`, where T is the earliest live
  lease end after which enough of the other live grants have ended for this
  grant's hosts to fit under the cap (hosts it shares with live grants
  counted once). It is 3600 too when no T exists, because the grant's own
  hosts alone exceed the cap (only a policy change can let it through). So
  3600 means "not within the hour, or never". The retry-after is advice for
  a new request, not a promise about the refused grant: the consumer
  revokes the refused grant and asks again with a new approval after the
  wait, so the grant's own release deadline (its `releaseNotAfter`) does
  not bound it.
  It is computed in the same transaction, and only after a matching grant
  was found, so it tells a vault without one nothing. The vault passes the refusal through on
  both `release` and `releaseSet`, rounding up and clamping the value to
  1..3600; a cap refusal without a numeric retry-after is malformed and,
  like every other non-ok verifier answer, `no_grant`.
- *Device releases* (§5.13) are never counted and never refused by the
  cap: their grants sit on the `pp-device` deployment's binding, never a
  provider session's, and the device path does not run the cap (backlog:
  a cap on device releases).

**SSH signing** (`docs/plans/2026-11-29-pp-ssh-agent.md` D1-D20 and the
build plan `docs/plans/2026-12-14-pp-ssh-agent-build.md`; wire in
`clients/pp/PROTOCOL.md` §6.4, §13.10, §13.11, client in §14.4). `pp
ssh-agent` serves `SSH_AUTH_SOCK`, and `pp ssh-sign` is git's
`gpg.ssh.program`. Neither ever holds the private key: the vault Worker
reads it, signs, and returns **only the signature**. Signing is its own
operation end to end, never a release (D14):

1. `pp` sends `POST /device/v1/approvals/sign` to the approvals Worker,
   body exactly `{ sign, requestDigest }`. `sign` carries the entry ref and
   optional version, the SSH public key blob, the OpenSSH algorithm name,
   the purpose (`login` or `sshsig`), the exact bytes to sign, and either
   every `session-bind@openssh.com` the agent received on the connection
   (`login`) or the message and the repository `pp ssh-sign` collected
   (`sshsig`). An SSHSIG that reached the agent's socket carries no message
   (hash-only, below).
2. The owner's `UserDO` reads it strictly (the contract's
   `parseStrictJson`, which refuses a repeated member, a lone surrogate, or
   nesting deeper than 32, the depth checked by one scan before anything is
   parsed; then exact members at every level), recomputes `requestDigest` with
   the device id, applies the tenant's `sign` policy (§3.5: on, the device's
   assurance, the device's entry allow-list as for `pp run`, the algorithm
   list, forwarding), re-derives every fact from the bytes with the
   contract's checks, and creates an approval: deployment `pp-device`,
   capability `pp:ssh-sign`, target kind `ssh-sign`, target value the key's
   OpenSSH fingerprint, tier 2, a `once` grant. The derived facts are
   stored in the approval's `signRequest` column (never the data, the
   message or a signature). A standing approval may decide it (§5.14 "Sign
   matcher").
3. Once approved, `pp` sends `POST /device/v1/sign` to the vault Worker,
   body exactly `{ approvalId, requestDigest, sign }`, on the tenant host's
   second zone route next to `/device/v1/release`.
4. The vault runs the release route's order (C6) with this path: host,
   exact path, `POST`, no query, body at most 1 835 008 bytes; the config,
   `DEVICE_SCOPES` and an adapter that can fetch signing keys, before
   anything is asked; `checkDeviceRequest`; Connect `ready`; then
   `GrantVerifierSignApi.verifyDeviceSign`, which verifies the device
   request, re-runs the checks under the current policy and consumes the
   `once` grant. A signing grant is refused by `verifyDeviceRelease` and a
   release grant by `verifyDeviceSign` (`no_grant`). The vault trusts none
   of it until it has re-derived it: the body read again, its digest, the
   checks, equality with the verifier's answer; then the key read with the
   signing-only reader (§5.11) through the owner's scope, its public half
   equal to `publicKey` (`key_mismatch`), its type the request's algorithm;
   then it signs `data` and answers `{ ok: true, signature }`, the SSH
   signature blob. Refusals are the device release codes plus
   `algorithm_not_allowed`, `key_mismatch`, `bad_data` and
   `not_signing_key`.

*Key types* (D2, D6): `ssh-ed25519` and `ssh-mldsa44-ed25519` (ML-DSA-44
with Ed25519), by OpenSSH's own names; no RSA or ECDSA keys. ML-DSA is
signed with Workers WebCrypto under the `webcrypto_modern_algorithms`
flag, which only `apps/vault` carries (G11 as amended); the approvals
Worker runs flag-free. Host keys a session bind may carry, which both
Workers verify: `ssh-ed25519`, ECDSA P-256, P-384 and P-521, and `ssh-rsa`
of 2048 to 8192 bits signed with SHA-256 or SHA-512; a hybrid host key
cannot be verified flag-free, so a login to a server that offers only one
cannot be signed.

*What is checked.* A login: 1 to 8 binds, unique session ids, each host
signature valid over its session id, the last bind not forwarding and
every earlier one forwarding; the userauth request's session id is the
last bind's, its method `publickey` or
`publickey-hostbound-v00@openssh.com` (hostbound with more than one bind),
its key and algorithm the request's. The destination is the last bind's
host key, the hops the earlier ones; with more than one bind it is
forwarded and needs `sign.allowForwarded`. A login without a bind is
refused (D5). An SSHSIG: the blob parses with hash `sha256` or `sha512`,
its hash equals that hash of the message, and a repository is accepted
only for namespace `git`, whose page details (author, first line, parents,
or tag name and object) are parsed from the message. Caps: data 64 KiB
(login) or 1 KiB (SSHSIG), message 1 MiB, `repo.root` and `repo.origin`
1024 UTF-8 bytes each without control characters (`root` absolute,
`origin` without userinfo, query or fragment), every byte field's text
length checked before it is decoded.

*Hash-only SSHSIG.* `ssh-keygen -Y sign` through the agent's socket
(direct, forwarded, or as git's default `gpg.ssh.program`) gives the agent
only the signed-data blob, never the message, so the request has no
message and no repository. The server checks the blob's shape, and any
binds (every one forwarding); it shows first a fixed warning, "Only the
hash of what will be signed is known. If you did not start this or do not
recognise it, do not approve.", then the key, entry, device, namespace,
hash algorithm, the full hash in groups of 8 hex digits, and the hops, or
"no session bind (local, or forwarded by a client that does not bind)"
when there are none. It is approved once and never matched or offered as a
standing approval. The requester computes the hash from its own data before
asking and shows it to the user, who compares it with the phone (recipes in
the README and PROTOCOL §14.4); `pp ssh-agent pending` lets it confirm its
hash is waiting, and is only as trustworthy as the socket it asks. A script
or AI agent goes on only when `pending --check` exits 0 with no other
request waiting; on any other exit, or with any other request waiting, it
tells the user and does not ask them to approve.
`sign.allowForwarded: false` stops only bound forwarding: a socket
forwarded by a client that sends no session bind reaches the agent as an
unbound connection, which neither the agent nor the server can tell from a
local one.

*The approval page* shows a signing request from the stored facts, never
from the data, a message or a signature (none is stored), and names no
host: host keys appear as fingerprints with their type, a hybrid key as
"hybrid post-quantum". It shows the key (its fingerprint and type) and
vault entry, and, once the vault has signed with that key for that entry,
the entry's title: after each signature the vault reports the title from
its own read of the item that signed (`noteSignKeyLabel`), and approvals
stores it under that approval's own entry and key fingerprint, so a later
request shows it only for the same entry and key; a note whose grant was
consumed before the stored title's is ignored. It is quoted in the `key`
fact (`, vault title '…'`), shortened by code point and ended in "…" when
the fact would cut it, and shown, that same text quoted as a literal, in a
"Key name" row as "the vault entry's title when this key last signed", display-only, and never in
the action or headline; the first approval for a key has none. For a login
it shows the user, the destination and, when forwarded, every hop in order
("via …", then "to …"), followed by a warning outside every details block:
"Forwarded: this login reaches its destination through other hosts. Every
hop is listed above, in order."; a login signed with plain `publickey` (not
hostbound) shows first, before every fact, the fixed warning "This login is
not bound to the server's host key. A program on your device could use this
approval at a different server than the one named. Approve only if you
started this login yourself."; for an SSHSIG with a message the namespace, the message SHA-256, the
repository and origin under the fixed label "Reported by your device", and
the commit's author, first line and parents or the tag's name and object,
each labelled with its source ("from the signed commit"), then the whole
message, "Commit message" or "Tag message" ("Empty commit message" or
"Empty tag message" when empty), drawn as a numbered literal block and cut
at 4000 characters with a page-written line saying so (review spec
§9). A value that cleaning changed carries "(contains hidden characters)".
A hash-only SSHSIG shows its fixed warning first, before every fact, then the key and entry,
the namespace, the hash algorithm, the full hash in groups of 8 hex digits
and the forwarded fact; with binds it lists each hop and adds "This request
came through forwarded connections. Every hop is listed above. If you do
not recognise one, do not approve." A Display fact the hash-only page needs
and does not find shows "(not available: do not approve)". What approving
grants reads "Approving lets pp sign this one request with the key above."
with the `once` grant's life.

*Repository* (D12, D15). Only `pp ssh-sign` reports one, because git runs
it in the repository: the top level and `remote.origin.url`, with userinfo,
query and fragment removed. The page marks it as reported by the device: a
local process running as the user can enter an approved repository and
sign there, so it scopes standing approvals but is no defence against a
local attacker.

*Contract.* `VAULT_CONTRACT` is 3 (the approvals entrypoint implements
`GrantVerifierSignApi`), the vault's verifier props say `contract: 3`, and
`VERIFIER_MIN_CONTRACT` stays 2, so consumers keep their contracts. Deploy
the approvals Worker first: a vault at 3 facing an approvals build at 2 is
refused with `contract_mismatch`. Signing left `DEVICE_CONTRACT` at 1 (it
is 2 since `--no-masking`, §5.13); a 404 on `approvals/sign` tells `pp`
the server cannot sign.

### 5.11 Requirement: the secret store is a replaceable vault provider

1Password is one possible vault. The vault Worker must depend only on a
`VaultProvider` contract, so that a connector for another vault can be added
later without changing the approval flow, the grant model, `ConsumerApi`, or
any consumer. Consumers do not see this contract at all; they see
`ConsumerApi` (§5.10). The interface lives in `@papers-please/contract` so
that adapters can be written outside this repository against permissive
types; the adapters shipped with Papers Please live in `packages/vault`.

The contract is shaped so that HashiCorp Vault KV v2, AWS Secrets Manager,
Google Cloud Secret Manager and Azure Key Vault could implement it as well as
1Password **[doc, except where marked]**. **Nothing fundamental blocks any
of the four.** All are plain HTTPS/JSON usable with `fetch`, all can list
entries with metadata and no values, and all separate list permission from
read permission. They differ from 1Password, and from each other, in ways
the contract has to absorb; the table after it gives the reason for each
element.

```ts
type Isolation = "per-user" | "per-container" | "adapter";

interface VaultProvider {
  readonly kind: string;                       // "onepassword-connect" | "hashicorp-kv2" | "aws-secrets-manager" | …
  readonly capabilities: {
    /** Who enforces that user U's credential reaches only U's entries: the
     *  vault per user, the vault per container (so one container per user is
     *  needed), or only this adapter's own code. Listing and reading differ
     *  in most vaults, so they are stated separately. */
    isolation: { list: Isolation; read: Isolation };
    listCost: "single" | "perEntry";           // one call per page, or one metadata call per entry
    nativeLocators: boolean;                   // first-class URL field, else the metadata convention below
    versions: boolean;
    leases: boolean;                           // values can be dynamic and expire
    accessAudit: "always" | "configurable" | "none";   // does the vault itself record each read
    maxValueBytes: number;
  };

  /** Metadata only. An adapter must never cause a secret value to reach the
   *  Worker from this call. May return a partial page; the caller continues
   *  with `cursor`. */
  listEntries(scope: VaultScope, cursor?: string):
    Promise<{ entries: EntryMeta[]; cursor?: string }>;

  /** Called only under a live grant. `version` is the one the approval saw. */
  fetchEntry(scope: VaultScope, ref: string, opts: { version?: string }): Promise<SecretMaterial>;

  /** Give back a dynamic lease early (purge, revoke, session end). */
  release?(scope: VaultScope, leaseId: string): Promise<void>;
}

interface VaultScope {
  tenant: string; userId: string;
  credentialSlot: string;                      // which vault Worker secret authenticates
  container: { endpoint: string; namespace?: string; path?: string };   // region/host, mount/project/vault, prefix
}

interface EntryMeta {
  ref: string;                                 // opaque to the consumer; returned through ConsumerApi.listEntries
  label: string;                               // shown to the approver; never to the model
  locators: Array<{ host: string; match: "exact" | "subdomains" }>;
  version?: string; updatedAt?: string;
  enabled: boolean; notBefore?: number; notAfter?: number;
  fieldNames?: string[];                       // where the vault can give names without values
}

interface SecretMaterial {
  fields: Array<{ name: string; value: string; kind?: "cookie" | "header" | "password" | "text" }>;
  version?: string;
  locators: EntryMeta["locators"];             // as read together with the value
  notAfter?: number; leaseId?: string;
}

class VaultError extends Error {
  code: "not_found" | "forbidden" | "auth_failed" | "throttled" | "unavailable" | "expired" | "malformed_entry";
  retryAfterSeconds?: number;                  // message is fixed text per code; never vault output
}
```

**Rules for every adapter** (the contract test battery checks each):

1. **Listing never returns values to the Worker.** A vault whose only list
   call returns values, or which needs a native client-side decryption
   library, cannot be an adapter until it offers a names-and-metadata call.
2. **The adapter owns its authentication.** It turns the Worker secret named
   by `credentialSlot` into whatever the vault needs (a login token, a signed
   request, an OAuth access token), caches short-lived tokens in memory keyed
   by tenant and slot, and never stores or logs them. Only `fetch` and
   WebCrypto are available.
3. **The adapter re-filters by scope.** Whatever the vault returns, entries
   outside `scope.container` are dropped before they leave the adapter.
4. **Entry state is enforced by the adapter.** `enabled`, `notBefore` and
   `notAfter` are checked on both list and fetch; a vault that serves an
   expired entry does not get to decide.
5. **Cursors are opaque and pinned.** A cursor that is a URL is accepted only
   for the configured endpoint host.
6. **Errors are typed and fixed-text.** Vault response bodies never reach an
   error message, a log line or the model.
7. **Nothing outside the adapter names the vault product.** A static test
   enforces it, as P9 does for Access.

**SSH keys are read only for signing** (§5.10 "SSH signing"; card D9, D19).
Release never returns an SSH key, and two readers keep it so:

- *The release mapping* (`itemToSecretMaterial`) releases only `CONCEALED`
  fields, so an `SSHKEY` field never passes. It also skips any field whose
  label is, loosely, `ssh-private-key` (after NFKC, with control and format
  characters, outer space and a `cookie:` or `header:` tag dropped, lower
  case, and runs of space, `_` and dashes read as one `-`), whatever its
  type or purpose; a released field's final name is checked the same way.
  An item whose released value holds an OpenSSH private key (its armour
  line, or that line's base64 at any alignment) is `malformed_entry`,
  whatever the label.
- *The signing reader* (`itemToSigningKey`, reached only from the sign
  route through the adapter's optional `fetchSigningKey`) returns the one
  key an item holds: an `SSHKEY` field (`private_key` of a 1Password SSH Key
  item, a PKCS#8 PEM), or a `CONCEALED` field labelled exactly
  `ssh-private-key` in any ASCII case (one base64 line of an OpenSSH private
  key file, for the hybrid type, which SSH Key items do not hold), with an
  optional public line (`public_key`, or a `STRING` field labelled
  `ssh-public-key`). No key is `not_signing_key`; two keys, both kinds, a
  loosely-but-not-exactly labelled field, or a field so labelled of another
  type, is `malformed_entry`.
- *Parsing.* PKCS#8 only in the exact 83-byte Ed25519 layout with the public
  key attached, rebuilt as the seed-only form before import; OpenSSH files
  only `openssh-key-v1`, unencrypted, one key, of type `ssh-ed25519` or
  `ssh-mldsa44-ed25519`. The derived public key must equal every copy the
  item states (the attached one, the file's, the public line; else
  `key_mismatch`), and the signing key must equal the request's
  `publicKey`. Seeds and key bytes are zeroed once imported, the imported
  keys are not extractable and serve one signature, and no key is cached
  across requests. The sign route calls the parsed key's `drop()` on every
  path after the parse, refusals included, so the keys are let go at once
  rather than when the collector runs.

An adapter without `fetchSigningKey` cannot sign; the sign route answers
`unavailable` for its tenant before the verifier is asked, so no grant is
spent.

**How the vault Worker uses the contract.**

- *Before approval:* `ConsumerApi.listEntries` calls `listEntries` and
  returns the matches for the requested host. Labels are for the approval
  page only; the consumer passes them in the `Display` and never to the
  model.
- *The approval names the entry and its version.* `ref` and `version` are
  part of `requestDigest` (§4.5) and are stored on the grant as
  `releaseRef`; the page shows the label and host.
- *After approval:* `ConsumerApi.release` confirms the grant with
  `verifyForRelease` (§5.10), then calls `fetchEntry` with that version.
  The locators returned
  **with the value** are checked against the granted host again; if they no
  longer match, the release is refused. Lists can lag (AWS: "ListSecrets
  might not reflect changes from the last five minutes", and "all Secrets
  Manager operations are eventually consistent" **[doc]**), so the list is a
  hint and the fetch is the decision.
- *Isolation is a stated property, not an assumption.* At start-up the
  vault Worker reads `capabilities.isolation`. `per-user` is accepted.
  `per-container` is accepted only with one container per user. `adapter`
  (isolation exists only in our code) needs the tenant policy
  `allowAdapterEnforcedIsolation`, off by default, and is residual R11.
- *Labels and hosts may be visible across users inside the vault* where list
  isolation is weaker than read isolation. They are treated as non-secret,
  are never returned to the model, and rule 3 filters them anyway.
- *Leases:* `notAfter` caps how long a value may be held, whatever the grant
  says; the vault Worker passes it to the consumer, and calls the adapter's
  `release` when the consumer calls `releaseLease` on purge.

**Conventions for vaults without native structure** (versioned, so they can
change without ambiguity):

- *Locators (v1),* for vaults with tags, annotations or custom metadata:
  keys `papers-please-host-1` … `papers-please-host-5`, each value one bare lower-case
  hostname (punycode for IDN, ≤253 characters); optional
  `papers-please-match-<n>` = `subdomains`. One host per key, no lists, no
  wildcards: the tightest vault limits are 256 characters per AWS tag value
  and 15 tags per Azure secret **[doc]**, and hyphenated keys are legal in
  all four. An entry with no locator key never matches.
- *Fields (v1),* for vaults that store one opaque string:
  `{"papers-please":1,"fields":{"<name>":{"value":"…","kind":"cookie"}}}`.
  Anything else is `malformed_entry`. Budget for the smallest limit, Azure's
  25 KB **[doc]**.

**Why the contract has this shape.**

| Contract element | Because |
|---|---|
| `isolation` is stated separately for list and read, not as one flag | Read can usually be scoped per user; list usually cannot. Vault: "no policy-based filtering is performed on keys". Azure: a caller with list or get permission can read tags, and per-secret role assignment "is not recommended" **[doc]**. AWS `ListSecrets` is account-wide **[unverified]** |
| `listCost` and partial pages | Vault KV v2 lists key names only, so metadata is one further call per entry; Azure returns at most 25 per page **[doc]** |
| `fetchEntry` takes a `version` | All four support versioned reads; without a pin the released value could differ from the approved entry |
| `SecretMaterial` carries `locators`, re-checked at fetch | Eventual consistency of lists (AWS, quoted above) |
| `EntryMeta` carries `enabled`, `notBefore`, `notAfter` | Azure: "A secret's get operation works for not-yet-valid and expired secrets"; Google deletes a secret at `expireTime` **[doc]** |
| `accessAudit` is three-valued | CloudTrail records every Secrets Manager call **[doc]**; Google and Azure read logging is opt-in **[unverified]**; self-managed Vault audit devices are opt-in **[unverified]** |
| `container` is structured; errors are typed with `retryAfterSeconds`; cursors are pinned | Region, mount, project and vault name differ per product; Azure and AWS throttle; Azure's cursor is a full URL **[doc]** |
| Written locator and field conventions | Three of the four store one opaque blob and have no URL field. Google labels cannot hold a hostname (no dots), so annotations are used there **[doc]** |

**Fit per vault.**

| | 1Password Connect | HashiCorp Vault KV v2 | AWS Secrets Manager | Google Secret Manager | Azure Key Vault |
|---|---|---|---|---|---|
| List without values | Yes, one call | Yes, per-entry metadata call | Yes, one call | Yes, one call | Yes, 25 per page |
| Locators | Native URLs | `custom_metadata` | Tags | Annotations | Tags |
| Read isolation | Per container (one vault and token per user) | Per user (templated path policy, one identity entity per user) | Per user (tag-based access control on `GetSecretValue`) | Per user (IAM policy per secret) | Per container (one key vault per user) or adapter |
| List isolation | Per container | Adapter | Adapter **[unverified]** | Adapter (project-wide) | Per container |
| Fields | Native | Native (JSON map) | Convention | Convention | Convention |
| Versions | Not exposed by Connect | Yes | Yes | Yes | Yes |
| Leases | No | Dynamic engines only | No | No | No |
| Auth from a Worker | Bearer token | Login for a time-limited token **[unverified]** | SigV4 signing per request (HMAC-SHA-256, in WebCrypto) | Service-account JWT exchanged for a token **[unverified]** | Client-credentials token **[unverified]** |
| Independent read audit | Unknown (A10) | Opt-in; on by default on HCP Vault Dedicated | Always | Opt-in **[unverified]** | Opt-in **[unverified]** |

Notes that matter for a later connector:

- **Self-hosted Vault** is often reachable only on a private network; the
  same Tunnel or Workers VPC route as Connect applies **[unverified]**.
- **HCP Vault Secrets** appears to be retired (its end-of-sale page now
  redirects) **[unverified]**; target Vault itself.
- **Azure** is the weakest fit for per-user isolation: a key vault per user,
  or isolation in our code.
- **Vaults that may not fit rule 1** (from memory only, **[unverified]**):
  Bitwarden Secrets Manager and Keeper Secrets Manager decrypt client-side
  through their own SDKs; Doppler and Infisical list calls return values
  unless a names-only form is used. Akeyless and CyberArk Conjur look
  compatible. Each needs its own check before a connector is promised.

**What this costs the first version.** The contract, the two conventions,
the contract test battery, and one adapter, all inside the vault Worker. No
second adapter is built until a tenant needs one.

### 5.12 Requirement: the decision channel is replaceable (CIBA)

The approval record, the grant and the provider contract must not depend on
*how* the approver's decision is obtained. The approval site with a passkey
is one way. A tenant whose identity provider supports OpenID Connect
Client-Initiated Backchannel Authentication (CIBA) already has another: an
authenticator app its users are enrolled in. Such a tenant should be able to
use it without the provider Workers knowing.

**The seam.** Chosen per tenant, optionally per tier:

```ts
interface DecisionChannel {
  readonly kind: string;                    // "site-passkey" | "ciba"
  /** Begin asking. Returns what the object must remember to follow up. */
  start(a: ApprovalRecord, approver: DirectoryUser): Promise<{ handle?: string; pollAfterSeconds?: number }>;
  /** Called from the object's alarm for channels that are polled. */
  poll?(a: ApprovalRecord, handle: string): Promise<Decision | { pending: true; pollAfterSeconds: number }>;
}

interface Decision {
  outcome: "approved" | "denied";
  actor: { issuer: string; subject: string };   // must resolve to the approver through identity_link
  assurance: { userVerified: boolean; authTime: number; method: string };
  evidence: unknown;                             // stored in the audit entry: assertion, or ID token claims
}
```

`site-passkey` is everything in §5.3, §5.4 and §5.6: `start` sends the push,
and the decision arrives through the site's routes. Whatever the channel,
the same code then checks the actor against the approver, checks the
assurance against the tier, and performs the single state transition that
writes the grant (§5.2).

**Future work: the CIBA channel.** Not planned. The rest of this section,
down to "What this costs the first version", is a sketch kept so the seam is
built to fit it.

**How a CIBA channel would work.** The approvals Worker is the CIBA client; no
provider talks to the identity provider.

```mermaid
sequenceDiagram
    autonumber
    participant P as Provider Worker
    participant A as approvals Worker (UserDO)
    participant I as Tenant IAM provider
    participant D as User's authenticator app
    P->>A: requestApproval (unchanged)
    A->>I: backchannel authentication request<br/>login_hint, binding_message = action,<br/>authorization_details, requested_expiry
    I-->>A: auth_req_id, interval
    A-->>P: pending, approvalId, action
    I->>D: prompt showing the binding message
    D->>I: user approves or denies
    loop alarm, every interval
        A->>I: token request (auth_req_id)
        I-->>A: authorization_pending | tokens | access_denied
    end
    A->>A: verify ID token, actor = approver, assurance meets tier
    A->>A: pending → approved, write grant
    P->>A: getApproval / redeemGrant (unchanged)
```

- `login_hint` is the approver's subject at that issuer, from
  `identity_link`. A user with no link at that issuer cannot be asked.
- `binding_message` is the plain action description (§4.8). This is the
  only text the user is certain to see, which is why that sentence must be
  good.
- `authorization_details` (Rich Authorization Requests) carries the approval
  reference and both digests where the provider supports it; if the response
  echoes them, they are checked.
- Polling runs from the `UserDO` alarm at the provider's `interval`, never
  faster; `slow_down` lengthens it. Ping and push delivery modes are not
  used: they need an inbound endpoint and add nothing here.
- The ID token is verified against the issuer's keys; its `sub` must resolve
  through `identity_link` to the approver's `userId`. A token for anyone
  else is a failed approval, audited.
- The CIBA client credential is a secret of the approvals Worker, one per
  tenant, preferably a private key (`private_key_jwt`) over a shared secret.
  This is an IAM credential, not a provider or vault secret, so D8 holds.

**What stays the same.** The provider contract, every caller's wait and
replay path, the vault release path, the record, rate limits and cool-downs, expiry, the grant and its binding to
`requestDigest` and `displayDigest`. Whatever the user saw, the grant still
only matches the exact request that was inspected.

**What is weaker, and how it is bounded.**

| Property | `site-passkey` | `ciba` |
|---|---|---|
| What the user sees | The full page, rendered from the record | The binding message, as the identity provider's app chooses to show it. The approval site still shows the detail to anyone who opens it |
| What the signature covers | The request, the display, the identities | Whatever the provider binds: the request digests only if it supports rich authorisation details |
| Assurance | Passkey with user verification, checked by the Worker | The provider's claim (`acr`, `amr`, `auth_time`), trusted as the tenant's IAM is trusted |
| Enrolment | Tickets and passkeys in Papers Please | None in Papers Please |

So the channel is a tenant policy choice per tier, not a default. A tier
that requires the user to have seen the detail (T3, and any entry marked
`alwaysAsk`) stays on `site-passkey` unless the tenant states otherwise, and
a tier mapped to `ciba` must name the `acr` or `amr` values it accepts; an
ID token without one of them does not approve.

**What this costs the first version.** The interface, with `site-passkey`
as its only implementation, and the rule that the transition code takes a
`Decision` instead of a WebAuthn assertion. The CIBA channel is future
work, built only when a tenant needs it (§11).

### 5.13 Caller outside the account: the `pp` command-line tool

**Status:** phase 4, after phase 3 and before the browser provider (§11). Added 2026-11-20. Built in two
parts: the client (`clients/pp`, wire protocol `clients/pp/PROTOCOL.md`, phase 4a) with a software key only,
and the server side (phase 4b, "Server side" below), proven locally and prepared for dev. Since 2026-11-27
`pp-agent` and the Secure Enclave key are built too (Apple Development signed; "pp-agent" below), so a Mac can
enrol at `enclave-app-bound`: plan `docs/plans/2026-11-27-pp-agent.md`, key-class review
`docs/plans/2026-11-27-pp-agent-key-class-review.md` (A31, A32). Since 2026-12-04 both are released
Developer ID signed and notarised, and a Mac is enrolled against production (§11, phase 4 status).

**The problem it solves.** A coding agent on the owner's laptop is driven
remotely (for example a Claude Code session under Remote Control, steered
from a phone). It needs a secret for one command, such as
`op run -- wrangler deploy`. The owner is present in the conversation but
not at the laptop, so the local vault cannot be unlocked: its biometric
prompt is on a screen nobody is looking at. Today the choices are "wait
until the owner is back" or "leave a long-lived token where the agent can
read it".

**The shape.** `pp run` is as generic as `op run`: any command, any
directory, any secrets.

```
pp run --env-file=.pp.env -- <command> [args…]
```

`.pp.env` maps environment variable names to vault references, as an
`op run` env file does (`CLOUDFLARE_API_TOKEN=vault://<entry-ref>/<field>`).
The command:

1. Builds the request from the **core binding**, which is always present:
   argv exactly as given, the working directory, the variable → entry
   mapping, and this device's id. Optional **context providers** (below)
   may add facts about the directory, such as a git commit; with none, the
   request is the core binding alone.
2. Asks the approvals Worker for an approval, pushed to the owner's
   devices and headed by the action description (§4.8), for example "Run
   `wrangler deploy` in `~/code/papers-please` on MacBook with
   CLOUDFLARE_API_TOKEN".
3. **Waits** for the decision, polling `getApproval` (§4.2) until it is
   approved, declined or expired; `--timeout` caps the wait (default: the
   approval's own lifetime). There is no replay: the shell has no strict
   tool timeout, so the same process that asked redeems the grant at once.
   Declined, expired or timed out ends `pp` with a non-zero status and a
   one-line reason, and the child is never started. Replay (D2) remains the
   model for MCP callers, whose tool calls have short, strict timeouts.
4. With a grant, calls the vault Worker's `release` for each entry (§5.10).
   Values are encrypted to a key that exists only in this `pp` process
   (below), decrypted in memory, placed in the child's environment, and
   never written to disk or passed on the command line.
5. Runs the child, masks every released value in its stdout and stderr (the
   agent reads that output), and purges the values when the child exits.
   With `pp run --no-masking` the child inherits `pp`'s stdout and stderr
   and nothing is masked. The flag is part of the request: bound into
   `requestDigest`, shown on the approval page, matched exactly by standing
   approvals, and allowed only by tenant policy ("Unmasked output", below).

**Context providers (optional, pluggable).** Facts about *what* a command
will act on depend on the tooling around it, so they are plugins, not part
of the core:

```ts
interface ContextProvider {
  readonly name: string;                      // "git" first; "gerrit", "hg", … later
  /** Cheap check: does this provider apply to cwd? Must not walk the tree. */
  detect(cwd: string): Promise<boolean>;
  /** Facts to show, and bytes for the digest. Must finish within budgetMs. */
  collect(cwd: string, budgetMs: number):
    Promise<{ facts: Record<string, string>; digestInput: Uint8Array } | { unavailable: string }>;
}
```

- **The first provider is git.** It runs only when `cwd` is inside a git
  work tree. It reports the commit (`git rev-parse HEAD`), whether the tree
  is dirty, and a digest of `git status --porcelain=v2 -z` plus
  `git diff HEAD --binary`, which git computes from its own index without
  rehashing unchanged files. Untracked files are listed by path and size;
  since card G2 their contents are bound too (PROTOCOL §10.2).
- **The `script` provider always runs** (PROTOCOL §10.3). It binds the
  contents of `program` and of every argument that names a regular file,
  inside a repository or not, and they are re-checked before spawn. It
  does not follow what those files load.
- **No repository → no git context.** In a plain folder nothing is walked:
  hashing an arbitrary directory is a performance risk and is never done.
  The approval page shows "No repository context" in a fixed line; the
  `script` provider still binds the files the command names.
- **Budget, then degrade.** Each provider gets a time budget (default
  2 s). Over budget, the git provider returns `unavailable` with a reason
  ("diff too large"), the page shows that, and the request goes ahead
  without it. The `script` provider is the exception: if it cannot bind
  the files, `pp` refuses before any request (exit 65), because an
  unbound script could be swapped after approval.
- **The digest is per provider.** `requestDigest` covers the core binding
  plus each provider's name and `digestInput`, length-prefixed, so adding
  a provider later does not change what the core binds. Providers are
  chosen in the user's `pp` configuration, and the request records which
  ran.

**What is new compared with the Worker callers.**

| Concern | Worker callers | `pp` |
|---|---|---|
| Where the caller runs | Inside the Cloudflare account | On a laptop, outside it |
| How the caller is identified | `ctx.props` on a service binding (§2.4) | A device key held in the Secure Enclave, enrolled by the owner (below) |
| Entry point | `ProviderApi` / `ConsumerApi`, not reachable from the internet | A new `DeviceApi` HTTPS route on each tenant host, every request signed by the device key |
| What the grant binds | `requestDigest` over the upstream request (§4.5) | `requestDigest` over argv, cwd, the variable mapping and the device id, plus whatever context providers added |
| Waiting for the decision | Replay: return `pending`, re-send after approval (D2) | Wait in the same process, then redeem at once |
| Where the secret ends up | Worker memory, injected by the host, never shown to the model | The child process's environment on the laptop, masked in output unless the request says `--no-masking` |

This is the "callers outside the Cloudflare account" case that §12 named as
the reopen condition for signed requests. It is met with per-device
asymmetric keys, never a shared secret.

**Device key: why the macOS keychain alone is not enough.** A generic
keychain item (a password or token) can be read by any process the user
runs once access is granted, and `security find-generic-password` is all it
takes from a shell. That is how command-line tools commonly store
credentials, and it gives an agent with shell access the credential
outright. The device key is therefore:

- **Generated inside the Secure Enclave** (P-256), so the private key can
  never be exported by anyone, including `pp` itself. Stealing it means
  using it on this laptop, not copying it elsewhere.
- **Usable only by Papers Please's own signed code.** The key lives in a
  keychain access group tied to the Team ID and entitlements of a
  Developer ID–signed, notarised helper (`pp-agent`, a small app bundle with
  a provisioning profile, which the access-group entitlement requires).
  Other processes, `security` included, cannot use it.
- **Reached over XPC.** The `pp` command is a thin client. `pp-agent`
  checks the caller's code signature from its audit token, so only the
  genuine signed `pp` binary can ask for a signature. `pp-agent` signs only
  a request it built or checked itself, and shows nothing secret.
- **No biometric prompt on use.** The point is remote use, so the key's
  access control does not require user presence on the laptop. The human
  decision is the passkey approval on the owner's phone; the device key
  only proves which machine and which client asked.

What this does not prevent, stated plainly: anything running on the laptop
can execute `pp`, and the agent is expected to. The device key binds a
request to this laptop and to the genuine client; it does not bind it to a
person.

**Windows and Linux.** The same model works with a TPM 2.0, with a weaker
second property. The design relies on two properties of the Mac key: it
cannot leave the machine, and only the genuine signed `pp` can use it.

| Property | macOS (Secure Enclave) | Windows (TPM 2.0) | Linux (TPM 2.0) |
|---|---|---|---|
| Non-exportable hardware key | Yes | Yes: CNG, Microsoft Platform Crypto Provider | Yes: `tpm2-tss` (Rust `tss-esapi`); the key blob on disk works only with this TPM |
| P-256 for request signing | Yes | Yes (mandatory in the PC Client TPM profile) | Yes (same profile) |
| Only the genuine client can use it | Yes, enforced by the OS (access group tied to the code signature) | Weaker: TPM keys belong to the user, not the app. A service under its own account can hold the key and check the caller's Authenticode signature, but a same-user process can inject into the genuine `pp` | Mostly absent: any process of the user that can open the TPM can load the blob. A daemon under a separate account checking the peer (`SO_PEERCRED`, `/proc/<pid>/exe`) helps a little; same-user `ptrace` can still drive the genuine process unless Yama restricts it |
| No prompt on use (remote use) | Yes | Yes, with no PIN or Windows Hello requirement on the key | Yes, with no auth value set |

The gap matters less than it looks: anything on the machine can already run
`pp`, so the human decision on the phone is the safeguard on every
platform. Non-exportability, which stops a stolen key being used from
elsewhere, holds on all three. Windows and Linux keys are therefore like an
SSH key in a hardware-backed agent: bound to the machine, usable by the
user's own processes. Where there is no TPM (WSL, containers, many CI
runners) the only option is a software key in the OS keystore.

**Assurance levels.** Each enrolled device records how its key is held:

| Level | Meaning |
|---|---|
| `enclave-app-bound` | macOS: Secure Enclave key usable only by the signed client |
| `tpm` | Windows or Linux: TPM-held, non-exportable, usable by the user's processes |
| `software` | Key in the OS keystore or a file; exportable by anything running as the user |

The client reports the level at enrolment and the enrolment page shows it,
so the owner confirms it with the same passkey assertion that enrols the
device. Where a platform offers evidence the server can check (a TPM
key's certification against the TPM's endorsement key, A35), the device
row is marked `attested`. macOS offers no remote attestation for Enclave
keys to a developer-signed command-line tool, so a Mac level rests on the
signed client and the owner's confirmation. The exception is a Mac enrolled
in MDM: Managed Device Attestation (A36) can have Apple certify that a key
is Enclave-held on a named device, but not which program may use it.

**An unattested level is a claim, not something the server enforces.** A
client can report any level, and the server cannot tell an honest Enclave
key from a client that only says it has one. What the owner confirms at
enrolment is the level that client reports. What `minAssurance` buys is
protection against the key of an honest client being copied later, for
example by malware reading a `software` key file. It does nothing against a
dishonest client that the owner enrols. Only `attested` is checked by the
server. Until a platform can produce it, read `tpm` and `enclave-app-bound`
as "the owner vouched for this at enrolment", and rely on the per-request
approval and the device's allow-list as the main controls. The approval page
shows it next to the device name ("on build-box, software key"), and tenant
policy can require a minimum per entry or capability, for example `tpm` or
better for production deploy tokens while allowing `software` for
low-value ones. Policy can additionally require `attested` for its most sensitive
entries. The client is written so the three platforms share one
codebase (Rust; on macOS an XPC client of `pp-agent`, since `pp` cannot
hold the key, A31; `windows` NCrypt, `tss-esapi`).

**Enrolment** follows the user-code pattern of §3.3:

1. `pp enrol` asks `pp-agent` to create the Enclave key and prints an
   eight-character code and the key's fingerprint.
2. The owner opens the approval site's `/devices` page (signed in, §3.7),
   enters the code, checks the fingerprint and device name, and confirms
   with a passkey assertion.
3. The approvals Worker stores the device's public key in that user's
   `UserDO` as a `device` row, with a name, the enrolling assertion's
   reference, the assurance level (below) and an optional expiry. Revoking it there takes effect on the
   next request.

A device key cannot enrol another device, approve anything, or add a
passkey. It can only ask.

**Request signing.** Every `DeviceApi` request carries an HTTP Message
Signature (RFC 9421) by the device key over the method, path, a fresh nonce,
a timestamp (±60 s) and a content digest of the body. The approvals Worker
looks the key up by id in the tenant's directory, verifies, and rejects a
replayed nonce. The vault Worker accepts `release` from a device only with
both a device signature and a grant that `verifyForRelease` confirms for that
device id (§5.10), so a grant issued to one device is useless to another.

**Values are encrypted to the requesting process.** Each `pp run` generates
an ephemeral P-256 key pair in memory and sends the public half with the
`release` call. The vault Worker returns each value sealed to it with HPKE
(Hybrid Public Key Encryption, RFC 9180: a one-off Diffie–Hellman with the
recipient's public key derives an AES-GCM key, so only the holder of the
private half can decrypt). TLS already protects the transport; this also keeps values out of
anything that terminates or logs TLS on the laptop's side (corporate
proxies, debugging tools), and the private half dies with the process.

**What the owner is really approving.** The phone shows the exact argv, the
directory, the device, which secrets go into which variables, and any
context providers' facts (for git: commit, dirty or clean). Two limits,
which the approval page states in a fixed line:

- **Approving a command approves the code it runs.** A build or deploy
  tool executes scripts, configuration and dependencies from the
  directory, which the agent may have edited. Where a context provider ran,
  its facts show what state was approved, and the waiting process checks
  them again just before starting the child: if the git digest changed
  while the owner was deciding, `pp` refuses to start it. Without a
  provider there is no such check. Either way this narrows the window; it
  does not make arbitrary code in the directory safe.
- **A command can be written to leak.** `pp run -- sh -c '… $TOKEN …'` is
  shown verbatim; the owner must read it. Policy can refuse shell
  interpreters (`sh -c`, `bash -c`, `node -e`, `python -c`) as the child,
  and can restrict which entries a device may request (per-device
  allow-list).

**Policy defaults for this caller.** Tier 2 (passkey) minimum, `once`
grants, `alwaysAsk` available per entry, no reuse across different argv
(except under a standing approval the owner created, §5.14),
a device-scoped allow-list of entries, a minimum device assurance level per entry (default `tpm`), and refusal of interpreter-with-inline-
code children unless the tenant enables them.

**Setup cost the owner accepts.** The secret must be in a vault that the
vault Worker's 1Password Connect can read (§5.10), not only in a private
vault. That is a deliberate copy and widens who can reach it; the
per-user-vault mapping keeps it to the owner's own Connect-readable vault.

**Compared with today's `op run`.** 1Password's unlock prompt says which
app asked, not what the secret is for, and it can be answered only at the
laptop. `pp` shows the command, directory, commit and secret names on the
owner's phone, binds the release to exactly that, and works from anywhere.
The secret still ends up in a process the agent started, as it does with
`op run`.

**Server side (phase 4b).** Specified in
`docs/plans/2026-11-24-phase-4b-device-api.md` (cited here as 4b Dn); the
client's `PROTOCOL.md` is authoritative and unchanged on the wire. Where it
refines the text above:

- **Where each target runs.** The approvals Worker serves the seven targets
  other than `release` and `sign` (§2.3; §5.10 "SSH signing" for `sign`).
  The vault Worker serves `release` through one zone route on the tenant
  host, and does not verify the device itself: it forwards the raw request
  to `GrantVerifierApi.verifyDeviceRelease` over its existing `VERIFIER`
  binding (not `verifyForRelease`; after the read-only `checkDeviceRequest`
  and the Connect `ready` step, §5.10), which verifies the signature against
  the tenant's directory; the owner's `UserDO` then records the nonce, checks
  ownership and policy and redeems the `once` grant in one transaction
  (4b D2, D3, D26). The vault itself checks no approval, so a compromised
  approvals Worker can release this tenant's `pp` entries (R15). The vault
  then fetches through the owner's `DEVICE_SCOPES` entry, seals and signs.
  The approvals Worker still has no vault credential and no binding to the
  vault (its one `services` binding, since script review, is `REVIEW`, the
  review Worker); it holds only the release key's public point.
- **Mapping and grant.** A device approval is an ordinary approval with
  deployment `pp-device`, capability `pp:run`, target kind `device`, tier 2
  and a `once` grant (a tenant rule that lowers either is clamped). One grant
  releases the whole mapped set in one call, all or nothing (4b D8, D9, D52).
  Before verification an `unavailable` marks nothing; once the grant is
  redeemed, a failed fetch keeps it burned, and `pp` must ask again (4b D27).
- **Serving `pp` is per tenant.** A tenant serves `pp` when a `VERIFIERS`
  entry lists it and `DEVICE_SERVER_KEYS` names it. Otherwise `hello` lists
  no feature and the approvals Worker's six signed targets answer 404.
  On the vault, `release` and `sign` answer 404 with an empty body on a host
  no `DEVICE_RELEASE` entry names, and pass on the verifier's 404 for a
  tenant without a `DEVICE_SERVER_KEYS` entry; both answer `no_grant` if the
  vault's `VERIFIERS` entry does not list the tenant. Before any verifier
  call, `release` answers `unavailable` when the vault lacks the tenant's
  scopes, release key or adapter. `sign` needs no release key: it answers
  `unavailable` when the tenant's `DEVICE_SCOPES` entry is missing or empty
  or a scope's adapter cannot fetch a signing key. `/devices` shows no enrol
  form and answers `pp_unavailable` for a tenant that does not serve `pp`
  (4b D21, D53). Absent device vars read as `"{}"`, which turns `pp` off and
  changes nothing else.
- **Enrolment.** A code lives 10 minutes and allows five lookups: each page
  lookup and each "Enrol with your passkey" press uses one, and the sixth
  kills the code. The page shows the device's self-reported assurance, its
  fingerprint and the tenant's server key fingerprint. An empty allow-list
  (the default) means the device may ask for nothing; `*` alone means every
  entry. Expiry is never, 30, 90 or 365 days; an expired device is treated
  as revoked. At most 20 unrevoked devices per user (4b D13, D18, D19).
  At most 100 enrolments are pending per tenant and 5 per client address
  (an IPv6 /64), both answered `rate_limited`; callers behind one address
  share its 5 (4b D13, D58, D60).
- **Policy.** Tenant policy gains a `device` section; its defaults are those
  above, with minimum assurance `tpm`, so a software key is refused until the
  tenant lowers it (4b D23, D24). Every rule is checked at `approvals` and
  again at `release`. The interpreter rule is **best effort**: the argv shown
  on the phone is the control. It deliberately leaves to the reader, for
  example, programs
  whose program text is the argv itself (`awk`, `sed`), `make --eval`,
  `git -c alias`, remote commands (`ssh host '…'`), a shell copied or linked
  under another name, and tools that run their directory's scripts
  (`make`, `npm run`); it also refuses some harmless commands, for which a
  script file (`bash deploy.sh`) is the workaround. `allowInlineInterpreters:
  true` switches the whole rule off, not one command (4b D25, D50, D51).
  `device.noMasking` is `{ entries, minAssurance }`, default
  `{ entries: [], minAssurance: "enclave-app-bound" }`: no entry may be
  released to an unmasked run until the tenant lists it. `entries` is `[]`,
  exactly `["*"]` (every entry), or 1 to 64 distinct vault refs of the
  allow-list grammar; anything else is `invalid_request`. An unmasked
  request is refused (`refusal` `masking`) unless every mapped ref is
  listed and the device meets `noMasking.minAssurance`. That floor sits on
  top of `device.minAssurance` and the entry's `entryMinAssurance`: the
  device must meet all three. The section is optional in a stored
  document; when present both keys are required and unknown keys refused.
  It is stored only when it differs from the default, so a policy at the
  default still reads in a build that predates it. A listed entry is listed
  with all its fields: keep a secret that may be printed in its own entry.
- **Unmasked output (#77).** `pp run --no-masking` adds `masking: "off"` to
  the binding (absent means masked; any other value is `invalid_request`)
  and the trailer `LP("masking-off")` after the providers in
  `requestDigest`, so a grant for a masked run never releases to an
  unmasked one; a masked request's digest is unchanged. The Display
  headline gains `, output not masked`, so `displayDigest` differs too, and
  the approval page shows the fixed line "Output is not masked: this
  command can print the secret." The policy check above runs at
  `approvals`, before any standing approval is considered, and again at
  `release`; a refusal at create never prompts. History and tenant-chain
  lines of such an approval, and of every standing use that decides one,
  carry `masking: "off"` in `displaySnapshot`. `DEVICE_CONTRACT` is 2 with
  `minContract` 1, so older `pp` clients keep working; a `pp` given the
  flag calls `hello` first and, facing contract 1, exits 69 with
  `pp: the approval server does not support --no-masking` (PROTOCOL §6.1,
  §6.2, §8.2, §14.1, §15).
- **Stated intent and script review (revision 3).** `pp run` requires
  `--intent "<text>"`, one sentence from the agent on what the run does and
  why: missing or empty is exit 65 before any request. It is bound as
  `binding.intent`, appended to `requestDigest` as `LP("intent") ‖
  LP(intent)` after the providers and before the masking trailer, and
  stored as the approval's reason, so `displaySnapshotDigest` and the
  passkey assertion cover it; it is not a Display item and no standing
  approval matches on it. The `script` provider becomes version 2
  (`papers-please-ctx-script-v2`): it also binds the local files the
  scripts load, each file's kind, inline code and the lists of what was not
  followed and of remote fetches, and `approvals` carries a `review` member
  with the records and the text of the text files (up to 1 MiB) so the
  server can recompute `digestInput` and refuse any difference. The
  `approvals` body cap is 1 835 008 bytes. `DEVICE_CONTRACT` is 3 with
  `minContract` 1: older `pp` clients keep working unreviewed. pp always
  asks `hello` first (except `--dry-run`) and exits 69 with `pp: the
  approval server does not support --intent; deploy the approvals Worker
  first` facing a contract below 3; an intent or `review` member the server
  refuses is exit 65. What the server reviews, and what that sends where, is
  the review spec (§4, §5.7) (PROTOCOL §6.1, §6.2, §10.3, §13.2, §13.5,
  §14.1, §14.3, §15).
- **Request handling and audit.** Requests run a fixed pipeline, numbered 0
  to 11 (4b D15); for targets an object serves, the body schema is checked
  before the nonce is recorded, so a validly signed malformed request can be
  replayed for the same 400 inside the window and authorises nothing (4b
  D54). Each refusal by the approvals handler writes one
  `device.request-refused` line carrying a `step`; lines from
  `verifyDeviceRelease` carry none, and a `policy` refusal there writes
  `device.refused` instead (4b D55). How to read `step` is in
  `docs/runbooks/phase-4b-pp-check.md`. Refusals before the rate limit, and
  the 429 itself, each write a line, so a zone rate-limiting rule on
  `/device/v1/*` is recommended.

**pp-agent (2026-11-27).** Specified in `docs/plans/2026-11-27-pp-agent.md`;
the procedure is `docs/runbooks/pp-agent.md`. `PPAgent.app` (bundle id
`dev.papers-please.pp-agent`, team `U8Q784665S`, macOS 14 or later) holds
the device key in the access group `U8Q784665S.dev.papers-please.pp-agent`
and serves exactly three XPC calls on the Mach service
`U8Q784665S.dev.papers-please.pp-agent.xpc`: read the public key, create
the key, and sign. It signs only a PROTOCOL §9.2 base it has checked
itself (that shape, its own `keyid`, `created` within ±60 s, a signed
target), converts the Enclave's DER signature to low-S `r ‖ s` and
verifies it before answering; `pp` checks it again. Both sides pin each
other's code signature: the agent accepts only a caller signed by the team
as `dev.papers-please.pp`, and `pp` only an agent signed as
`dev.papers-please.pp-agent`, each without `get-task-allow` or a
dyld-environment or library-validation opt-out. The key is created
after-first-unlock with `.privateKeyUsage` only, so it can sign with no
prompt while the screen is locked (A32, shown by the spike; on the real
agent it is a manual runbook check); the key-class review
`docs/plans/2026-11-27-pp-agent-key-class-review.md` covers what that
exposes. Development builds are Apple Development signed; releases
are Developer ID signed and notarised by `scripts/release/pp-macos.sh`
(PROTOCOL §16; first release 2026-12-04). `pp-agent install` writes a
launch agent to `~/Library/LaunchAgents` for the executable it is run as
(the runbook installs the copy in `~/Applications`), and launchd starts it
on demand in the user's `gui/<uid>` domain. **The signing identity is the
boundary for development builds:** Xcode's automatic signing issues a
wildcard development profile (`keychain-access-groups = [U8Q784665S.*]`),
so anything that can get a signature from the team's Apple Development
identity can build an app that uses the device key directly, bypassing
the agent's caller pin and base check (review §1).

**SSH signing.** `pp ssh-agent` (an SSH agent on `SSH_AUTH_SOCK`) and
`pp ssh-sign` (git's `gpg.ssh.program`) ask the vault to sign with keys
that never leave it: the server side is §5.10 "SSH signing", the matcher
§5.14 "Sign matcher", and the client's behaviour, messages and exit codes
`clients/pp/PROTOCOL.md` §14.4.

### 5.14 Standing approvals

**Status:** planned in `docs/plans/2026-12-08-standing-approvals.md` (D21;
its decisions S1–S14 and rulings SA-Rn); in build, not deployed (§11).

**What it is.** A standing approval is a record, owned by the user and
created with a passkey, that **decides** matching requests without a human.
Both features asked for, timed reuse ("approve once, and let the same thing
through for a while") and permission policy ("release these to these
consumers without asking"), are this one record, created two ways:

| Kind | Created | Matcher | Life |
|---|---|---|---|
| **Timed** | On the approval page, while approving a T2 request (SA-R9) | Built by the server from the **stored** approval record, every field exact (`eq`) | 15 m, 1 h, 4 h, 12 h or 24 h |
| **Configured** | On `/grants`, empty or from a past approval (`?from=<approvalId>`) | Each string field exact or an RE2 pattern | 1..90 whole days |

On a match the owner's `UserDO` inserts the approval already `approved`,
with `decidedBy = { issuer: "papers-please:standing", subject: standingId,
credentialRef: <the creating passkey> }`, and mints a `once` grant for it
(SA-R31); the grant, `recipientKey`, HPKE, `verifyForRelease`,
`verifyDeviceRelease` and once-release marking are unchanged (§4.5). It
fits the `DecisionChannel` seam (D16). Both caller kinds are served: `pp`
devices and Worker callers, with separate matchers.

**The record** is the `standing` table (§5.1). Its `spec` is the matcher
plus the narrowing controls, serialised canonically, and

```
specDigest = SHA-256( LP("papers-please-standing-spec-v1") ‖ LP(canonical JSON of the spec) )
```

which is what the creating challenge binds (§5.4). The spec carries a life,
never a `notAfter`: `notAfter` is derived from `createdAt` (or, for a timed
preset, from `notBefore`) and stored; a row whose stored `notAfter` is not
the derived one is damaged (SA-R25, SA-R27).

**Device matcher** (`callerKind: device`):

| Field | Match |
|---|---|
| `deviceId` | Exact, always (one device per standing approval) |
| `cwd`, `program` | Field matcher |
| `requestLine` | Field matcher over the Display's `requestLine` (PROTOCOL §8.1: argv quoted with `q`, single spaces), the line the owner reads on the phone |
| `env` | The exact set of `(name, ref, field)`; `version` exact if the spec pins it, else any |
| `passEnv` | The exact set |
| `masking` | Exact. Absent means on and adds no key, so every spec written before #77 keeps its `specDigest` and matches only masked requests; `"off"` matches only `pp run --no-masking`. A timed one copies the request; a configured one sets it on `/grants`, which shows "Output is not masked: this command can print the secret." for such a row. Tenant policy `device.noMasking` still applies at every use |
| `review` | Not a matcher: `"always"` asks for a script review of every match whatever the trigger says (review spec §4.4); absent adds no key, so every existing `specDigest` is unchanged. The server enforces it; neither `/grants` nor the timed offer sets it yet |
| `conditions` | Up to 8 `{ label, re }` over the request's context-provider facts (`git commit`, `git tree`, `git untracked`, `script files`): each must match a fact with that label from a provider that ran (`collected`); a missing or `unavailable` provider is no match. A timed one offers one checkbox, "only while the git tree is clean" (`git tree` = `clean`), when git was collected |

**Provider matcher** (`callerKind: provider`):

| Field | Match |
|---|---|
| `deployment`, `principal` | Exact, always (from `ctx.props` and the request) |
| `capability` | Field matcher |
| `category` | Exact if present in the spec; absent, any category |
| `targetKind` | Exact. `site` only with `releases`, and `releases` only with `site` (SR2) |
| `targetValue` | Field matcher |
| `release` | Absent: the request must carry no `release`. Present: `ref` field matcher, `version` exact or any |
| `releases` | A site release set (§5.10), never with `release` (SR1). Absent: the request must carry no `releases`; any own, non-`undefined` `releases` member is no match, whatever its value. Present: the request carries no `release` and a `releases` list of the same length whose i-th host equals the spec's i-th host exactly, position by position (no sorting, no set semantics); each `ref` by its field matcher; a pinned `version` must equal the entry's own string `version`, an unpinned one accepts any or none, and an entry's non-string `version` is no match (SR3) |

`recipientKey`, `sessionRef`, `requestDigest`, `displayDigest`, digest
inputs and any time the client sends are never matched or read: they change
every run, and only the server clock decides. For a gated operation that is
not a release (a Gmail bulk delete), a provider matcher with neither
`release` nor `releases` approves **any request body** for that capability
and target, as a reusable grant already does within one session, but
across sessions; both forms say so in a fixed line. Such a matcher never
matches a release: not a single release (no `release` in the spec means
none in the request) and not a site release set (no `releases` in the spec
means none in the request), so the approval page's timed offer shows the
any-body line for neither kind of release (SR3, SR7). A provider record
with no category yields a timed matcher with no `category`, which matches any category for that capability and target;
`credential_change` is still never decided (below, SA-R32).

**Sign matcher** (`callerKind: sign`; §5.10 "SSH signing"; card D10, D12,
D15). Every member exact, never a pattern:

| Field | Match |
|---|---|
| `deviceId`, `entryRef`, `keyFingerprint` | Exact, always (the key as its OpenSSH `SHA256:` fingerprint) |
| `purpose` | `login` or `sshsig`, exact |
| `login.user` | The SSH user name, exact |
| `login.destinations` | The destination host key's fingerprint must be in this set: 1 to 16 fingerprints, strictly ascending; a timed spec has exactly the request's one |
| `login.hops` | The forwarding hops' fingerprints, exactly and in order; `[]` is "direct only" |
| `sshsig.namespace` | `git`, always |
| `sshsig.repo` | `root` exact; `origin` exact when the spec has one, else the request must have none |

A login row matches only a userauth request signed with the
`publickey-hostbound-v00@openssh.com` method, whose signed data names the
host key; a plain `publickey` login gets one-off approvals only. A git row
matches only a commit or a tag sent by `pp ssh-sign` with a repository; an
SSHSIG of another namespace, without a repository, or neither a commit nor
a tag, and every hash-only SSHSIG from the agent's socket, is one-off only.
The timed offer follows the same rule, built from the stored facts: for a
hostbound login, its user, its one destination and its hop chain; for a git
commit or tag with a repository, the namespace and that repository, with
its origin when the request had one (the typical "24 h in this repo"). It
is offered only when such a row could match under the current policy:
standing approvals and signing both on, the device at `sign.minAssurance` and `standing.minAssurance`,
the request's algorithm in `sign.algorithms`, a forwarded login only with
`sign.allowForwarded`, the entry not in `standing.neverEntries`, with SB20's
ceilings (life and `minNotify` from `standing`, the rate from
`sign.usesPerHour`). It is never offered on a hash-only SSHSIG page, and a
signing page never shows another kind's offer. Its fixed line reads "Later
logins with this key, as this user, to this host by the same path are
signed without asking." or "Later git commits and tags signed with this
key in this repository are signed without asking."

On `/grants`, while `sign.enabled` is on, the New form offers a Signing
kind: the device, the key's vault entry and fingerprint, then either SSH
logins (the user, 1 to 16 destination host keys, the forwarding hops in
order, empty for direct only) or git commits and tags (the repository root
as the device reports it, and the origin, empty for a repository without
one). It has its own rate box, "At most this many signatures per hour",
pre-filled with and bounded by `sign.usesPerHour`, and two fixed lines: "A
login row matches only logins that bind the host key (OpenSSH 8.9 or
later), as this user, to one of these host keys, by exactly this path. A
git row matches only commits and tags signed in this repository." and
"Signing rows allow at most N signatures in any hour (the tenant's signing
limit)." A listed signing row shows its entry, key, and either the user,
every destination and the path, or the namespace, repository and origin;
it is listed under the signing ceilings, and as "policy unavailable" when
the `sign` section cannot be read. A sign row is stored with `callerKind =
'device'` and `matcherKind = 'sign'`, so revoking or expiring the device
ends it; a row whose spec and columns disagree is damaged. A sign row has
no `conditions`; its timed offer has no "only while the git tree is clean"
option. A sign request
sees only sign rows, and device and provider requests never see them.

At every use a sign row decides only when the tenant's `standing` and
`sign` sections are both enabled, the algorithm is in `sign.algorithms`, a
forwarded login is allowed by `sign.allowForwarded`, the device meets both
`sign.minAssurance` and `standing.minAssurance`, and the entry is not in
`standing.neverEntries`. Life and `minNotify` come from `standing`; the
hourly rate's ceiling and default from `sign.usesPerHour` (default 60), so
a signed rebase does not use up the release ceiling. The narrowing controls
below apply unchanged.

**Field matcher.** `{ eq: string }` compares exactly. `{ re: string }` is an
RE2 pattern run by `re2js` (linear time, never JS `RegExp`), implicitly
anchored (`^(?:p)$`), no flags, at most 512 characters, and refused when its
compiled program exceeds 256 instructions ("too complex", SA-R22); the only
group forms allowed are `(?:`, `(?P<name>` and `(?<name>`. A field longer
than 1024 UTF-16 units never matches (SA-R23). Patterns are compiled,
matched and dropped per request, never cached. Timed specs hold `eq` only.
The validator is strict like `validatePolicy`: unknown keys refused, every
pattern compiled, caps applied (field 1024, pattern 512, conditions 8, env
25, `passEnv` 16).

**Narrowing controls** (S13). Part of the spec and of `specDigest`, so the
passkey binds them; offered on both pages; each defaults to the tenant
ceiling, can only be set tighter, is validated (refused, never clamped)
against the policy at creation, and is applied again at every use as the
stricter of the row and the **current** policy (S6).

| Control | Values | Default | Tenant bound |
|---|---|---|---|
| Life | Timed presets or 1..90 days, as above | (chosen) | `maxDays` |
| `usesPerHour` | 1..ceiling, rolling 60 minutes, counted in the `UserDO` | Ceiling | `usesPerHour` |
| `maxUses` | 1..10 000 in the row's life, or unlimited | Unlimited | none |
| `notify` | `history` < `digest` < `push` (§5.6) | Tenant minimum | `minNotify` (the louder applies) |
| `conditions` | As above (`pp` only) | None | none |
| `notBefore` | From now (300 s of slack) to the end of the life | Now | The whole span from creation to `notAfter` counts toward `maxDays` |
| `window` | Daily `start`–`end` as `HH:MM` (may wrap past midnight, `start` ≠ `end`), optional `days` (Mon..Sun), `tz` an IANA zone name (never an offset, SA-R24) | Any time | none |
| `minIntervalSeconds` | 1..86 400 since the row's last auto-approved use | None | none |

`maxUses` caps the total, `usesPerHour` caps bursts. A window is evaluated
on the wall clock of `tz`; `days` are the days of the window's start, so a
Friday 22:00–02:00 window runs into Saturday; on a DST change night the
window keeps its local length; an unknown zone decides nothing. Offsets
and wrong-case variants of the runtime's canonical names are refused
(SA-R24); a lower-case alias or link name (`us/eastern`) passes, an
accepted residual: the runtime resolves it the same way at validation and
at every use, an unknown name fails closed, and the digest binds the name
as typed. Skipped requests do not reset `minIntervalSeconds`. Every time
and time of day is entered with a native picker (`datetime-local`, `time`, seven day
checkboxes, a `<select>` of zones pre-set to the browser's; a valid
browser zone missing from the list is added and selected). The `notBefore`
picker's range moves with the zone: on a zone change a picked start that
the moved range no longer holds is cleared, never converted or clamped, and
the owner picks again. The server converts the local value with `tz` and
validates it again, refusing a time in the spring-forward gap or the
repeated fall-back hour. Before any restatement, both pages refuse a life
or number that is not a whole number within its input's range, and a start
the life cannot reach. Both pages then restate each value in words, with
its zone and UTC, before the passkey step, and the passkey step starts only
from that restatement; any later edit of the form discards it, so the owner
reviews again. The approval page posts its zone only with a start time or a
window, so a plain life is never refused over a zone it does not use
(CR-5). These are page-script courtesies: the server validates whatever is
posted.

**Creation.** The timed option appears on the approval page only for a
pending T2 request when `standing.enabled` is on, none of the `disabled`,
`alwaysAsk`, `neverEntries` or `minAssurance` exclusions below applies, the
request is not `credential_change`, every field fits its cap (SA-R18) and
at least one preset fits `maxDays`. On the approval page, Approve with a
life chosen first restates the choice, including the hourly limit the
server applies (the ceiling when the rate is left empty); an edit of the
block during the passkey prompt aborts with no `/approve` posted; and a
refused standing `/begin` is shown, never retried without the choices.
`POST /r/<id>/begin` then receives only the life and the narrowing
controls, builds the matcher from the stored record, validates the spec
against the current policy and stages it with the nonce; `/approve`
creates the row in the approval's own transaction (§5.4), and the decided
page then shows one fixed line (`#standing-created`) pointing to `/grants`,
where the row is listed and can be revoked (on that response only, not on a
later visit; backlog B-SA7). A configured spec is built from the `/grants`
form (`?from=` prefills what is stored, binding nothing: SA-R11); a
condition pattern with leading or trailing whitespace is refused there,
since an anchored pattern with it could never match (CR-3). It is staged by
`POST /standing/begin` and created by `POST /standing/create` (§5.4). The
50-live-row cap is checked in the creating transaction; `/r/<id>/begin`
(detail `unavailable`) and `/standing/begin` (`too_many`) also refuse when
it is reached, before any nonce is minted, so the owner is not asked for a
passkey that can only fail (SA-R34). The label (configured only) and
`fromApprovalId` are owner metadata outside the signed spec (SA-R36;
backlog B-SA6); the label is validated at `/standing/begin` with the
store's own rule, so a bad label is refused before the passkey step. The
`/grants` form's "Review" step is its restatement. `/grants` lists each
row's full matcher beside its label, every value in full up to the spec
caps, and marks a value that contains hidden characters ("contains hidden
characters"); it also shows the fixed undelivered-notice line of §5.6 when
one is due (SA-R43). Rows that have ended (revoked or expired) are listed
after the live ones inside one native `<details>`, "Ended standing
approvals (N)", closed by default; live, not yet active, exhausted and
damaged rows stay in the main list (SR13; no script, CSP unchanged).
Editing is revoke plus create. Fixed lines on both
forms: "Approving a command approves the code it runs, every time it
runs." (R-S1), and, for a provider spec with neither `release` nor
`releases`, that it approves any request body for that action and target.
Creation arms the alarm for the row's `notAfter`.

**Use.** One hook, inside the transaction that creates the approval, for
both callers (`create-service`, fed by the provider path and the device
`approvals` step). It runs after every existing check, exactly as today
(device allow-list, assurance, interpreters, `passEnv`, unbound context),
after `resolveTerms`, the idempotency check and `not_enrolled`, and only
when no lock or cool-down holds the request and the user has a usable
passkey (SA-R15). Tier 3 is refused before it, as today (SA-R2). Then:

1. **Request-level exclusion**, computed on its own, before and apart from
   matching, so no matcher fault can turn an excluded request into a
   decision: `disabled`; `alwaysAsk` (unless the terms say exactly `false`,
   SA-R21); `neverEntries` (an entry ref of the request is listed; for a
   site release set, any ref of the set, SR4); `minAssurance` (a device
   below `standing.minAssurance`, read from the device row);
   `approverStale` (SA-R30; the request takes today's path, pending with
   no push); `credentialChange` (SA-R32); `unavailable` (the section or the
   request facts cannot be read, SA-R27; also a request with both
   `release` and `releases`, or a `releases` that is not a list of entries
   with string refs, SR4). A site release set is not excluded as such:
   it is matched like any request (SR5; the `releaseSet` reason of 0.6.0
   builds is no longer produced). Rows are still
   matched, nothing is decided, and one `standing.excluded` line is written
   against the earliest-created matching row (SA-R4).
2. **Live rows** of the caller kind (unrevoked, before `notAfter`), oldest
   first. A row is skipped with `standing.excluded`: `maxDays` when its life
   exceeds the current `maxDays`; `unavailable` when its stored spec no
   longer parses or validates, its digest or columns disagree, its counters
   disagree, or the passkey that created it is gone or suspended (SA-R12,
   SA-R27, SA-R29). A matching row that one of its own limits blocks is
   skipped with `standing.limited`.
3. **The earliest-created** matching row that nothing blocks decides. In
   one savepoint: the approval is inserted and moved to `approved`, the
   `once` grant is written as a human approval's would be, the use is
   counted (`standing.exhausted` on the use that reaches `maxUses`), and
   `approval.created` and `approval.approved` are recorded (§5.9). After
   the commit the notification of §5.6 is sent. The caller gets `pending`
   with `notified: 0` (§4.5).
4. If every match is skipped, or none matches, the request goes on as an
   ordinary one: never a refusal, the human path stays. A throw anywhere in
   the step rolls the savepoint back, writes one fixed-text log line, and
   the request goes on as an ordinary one (fail closed: nothing is approved
   by an error).

**The script review gate** (review spec §6), only while tenant policy
`review.standingGate` is true (off by default; a `review` section that
cannot be read counts as on). When a row would decide a request that the
review trigger marks, or the row says `review: "always"`, the request is not
decided at once: it is inserted as an ordinary pending approval (after the
create limits, so it counts toward them), the row is recorded as its hold,
its review starts after the commit, and no push is sent. When the review
completes, the rows are matched again over live rows in a new transaction,
and a row decides (counting the use, as in step 3) only on `reviewed`,
`matches`, not dangerous, with nothing listed as not followed and every
text file's content sent. Anything else writes `standing.excluded` with
`reviewMismatch`, `reviewDangerous`, `reviewUnavailable` (with its `why`)
or `reviewMissing` (an older `pp` body, which is never reviewed) and pushes
the request with the fixed title "Approval needed: the review did not
pass". An alarm completes a review still running after 75 s, or 10 s
before the approval expires if that is sooner, as `not-reviewed` /
`timeout`, so the request still reaches a person. A request that cannot be
reviewed at all (review off or unbound, over budget, too large, a file
whose kind cannot be trusted, an older body) is excluded at once, in the
create transaction, and pushed with the same fixed title. With the gate off, a
review still runs and is shown and audited, and rows decide as above.

**Site release sets are matched exactly** (#72, SR1-SR9; this replaces
RS12 of #70 (contract 0.6.0), under which no standing approval decided a set). A provider
spec decides a site release set (§5.10) only when its `releases` names
exactly that set; a spec without `releases`, with or without `release`,
never matches a request that carries `releases`.

- *Spec.* `releases` is a list of 2 to 16 entries, each exactly
  `{ host, ref, version? }`, never beside `release`. With `releases`,
  `targetKind` is exactly `site` and `targetValue` is `{ eq: <site> }` (a
  pattern site is refused, timed or configured); `targetKind: "site"`
  without `releases` is refused. The rules are the request's
  (`checkSiteReleaseSet`): the site is a stable normalised host of more
  than one label, every host is under the site and has the site as its
  registrable domain, and the hosts are in strictly ascending byte order.
  A list out of order is refused, never re-sorted. A `version` passes the
  release-version grammar; a `ref` is a field matcher (`eq` only in a timed
  spec), and an `eq` ref passes the release-ref grammar (SR2). At most 8
  refs of one spec are patterns (`re`); a spec with more is refused
  (SR14). These checks run on creation and on every re-read of a stored row.
- *Match.* Position by position, as in the `releases` row of the provider
  matcher table above: same length, each host equal, each ref by its
  matcher, a pinned version equal; every `eq` comparison before any
  pattern (SA-R23). A reordered request is already refused at arrival
  (the set ref binds the order, RS4), and the matcher does not undo that
  (SR3).
- *Facts.* The set the matcher sees is read from the stored approval
  (`siteEntries`), never from the caller's input; a stored record whose
  set and target kind disagree (entries without kind `site`, or kind
  `site` without entries) decides nothing: the step ends on its fault
  path, as for a throw in step 4 (SR6).
- *Timed offer.* The approval page offers a timed standing approval for a
  pending set approval under the same conditions as any other request,
  with every ref of the set checked against `neverEntries` and every host
  and ref against the field cap. Its matcher is built from the stored
  record: kind `site`, `{ eq: <site> }`, and `releases` from the stored
  entries with `eq` refs and each version pinned exactly when the stored
  entry has one. A `site` record without a stored set, or one whose target
  kind cannot be read, is still offered nothing. The block shows no
  any-body line and one fixed line (`#standing-set`): "Later requests are
  approved only for exactly these hosts and vault entries." (SR7).
- *Configured.* The `/grants` form has a host-list editor of 16 rows (host,
  ref with exact/regex, version), shown while the target kind is `site`;
  a row hidden by the page script posts blank values. Rows are posted in
  order and blank rows are skipped; a half-filled row, fewer than two
  rows, hosts out of strict byte order and a bad version are each reported
  as a problem on the field name, and the server never sorts the rows. The
  form's fixed line reads "Later requests are approved only for exactly
  these hosts, each with the vault entry or pattern given." `?from=` a
  set approval prefills the kind, the site and the rows. `/grants` lists
  such a row as one "Release set" line: each host with its ref matcher and
  its version or "any version" (SR10).
- *Unchanged* (SR8). An auto-approved set writes one `once` grant carrying
  the set ref and every host, as a human approval does; the live-hosts cap
  is enforced at release verify as for any set; a set is one request for
  the creation rate limits and one use against `usesPerHour` and
  `maxUses`, whatever its number of hosts; one audit line per operation.
- *Old rows* (SR9). Nothing is migrated and the digest domain is
  unchanged: a spec without `releases` has the same canonical form and
  digest as before. A row created before 0.6.0 with target kind `site` and no
  `releases` is read as damaged (`unavailable`), as since 0.6.0; revoke it
  and create a set row. `standing.excluded` lines with reason `releaseSet`
  written by 0.6.0 builds remain valid; no new one is written (§5.9).

**Ending.** A row stops deciding at `notAfter`; on revocation by the owner
(`/grants`, CSRF and same origin, no passkey) or an admin (all of a user's,
never one created); when its device is revoked (same transaction,
`revokedBy = device`) or expires (the alarm, `device-expired`, SA-R10); on
deprovisioning (`deprovisioned`) and account recovery (`recovered`, in the
transaction that deletes the old passkeys, SA-R29); while the passkey that
created it is removed or suspended (§5.8; backlog B-SA4 would revoke it at
once); and while policy excludes it (S6: the row stays, and works again if
the policy is relaxed). Expiry and reaching `maxUses` are written when they
happen (§5.9). Rows are deleted 30 days after `notAfter` or revocation; the
audit lines stay.

---

## 6. Elicitation compatibility

### 6.1 What the specifications say

**2025-11-25** **[doc]**: the client declares `capabilities.elicitation` at
initialisation as `{ form?: {}, url?: {} }`; an empty object means form only.
"Servers MUST NOT send elicitation requests with modes that are not supported
by the client." URL mode is `elicitation/create` with `mode: "url"`, `url`,
`elicitationId`, `message`; `accept` means the user agreed to open the URL,
not that the flow finished. The server may send
`notifications/elicitation/complete { elicitationId }`, or return error
`-32042` with `data.elicitations` so the client retries. Server duties
include: no sensitive data in the URL, no pre-authenticated URL, bind the
elicitation to the client and user, verify that the user who opens the URL is
the user who started it, and never associate state with a session id alone.

**2026-07-28** **[doc]**: the initialise handshake and sessions are removed.
Every request carries `_meta["io.modelcontextprotocol/clientCapabilities"]`
with the same `elicitation` shape. Servers no longer send requests to the
client: a tool call returns an `InputRequiredResult` whose `inputRequests`
carry the elicitation, and the client retries with `inputResponses` and an
echoed `requestState`. `elicitationId` and the completion notification are
removed; the server correlates through `requestState`, which the SDK
documentation says to treat as attacker-controlled.

`notifications/elicitation/complete` can therefore be sent on resolution
only on 2025-11-25 connections; on 2026-07-28 it no longer exists.

### 6.2 The URL-mode duties, as properties of the approval link

URL-mode elicitation is not used (D19), but the approval page URL is still
handed out: in every push and in `RequestResult.pending.url` (§2.6). It meets
the duties the specification sets for URL mode, so a caller may show it:

| Duty | Met by |
|---|---|
| No sensitive data in the URL | The URL is `https://<tenant host>/r/<approvalId>`; the id is random and conveys nothing |
| Not pre-authenticated | The page is behind Access and needs the passkey; the URL alone shows nothing |
| Bound to client and user | The record stores principal, `sessionRef`, client label; the grant is redeemable only by that principal and session |
| Same user completes | §3.2: Access identity must resolve to the record's approver, and the passkey must be theirs |
| Resilient to a modified URL | A different id is not found in this user's object; a different host is a different tenant origin with a different RP ID |
| Not session id alone | State is keyed by tenant + user; the session is one extra condition, never the key |

### 6.3 Detection and channel choice

Papers Please does not speak MCP. A caller that is an MCP server detects what
the client declares only to decide whether a T1 approval may stay in band;
everything that reaches Papers Please is `channel: "push"` (D19). A request
with `channel: "url"` is refused as invalid. The scaffold's detection (both
capability sources, logging, its library support and the state of
`@cloudflare/codemode` and `agents`) is specified in its integration design.

The channel table every MCP caller should follow:

| Client declares | Effective tier | Channel |
|---|---|---|
| `form` (with or without `url`) | T1 and policy allows in-band | The caller's existing form dialog, if it has one (no Papers Please call) |
| `form` (with or without `url`) | T2, T3 | Push + `pending` (`channel: "push"`) |
| `url` only, or nothing | any | Push + `pending` (`channel: "push"`) |

**Why not URL mode (decided 2026-11-20).** URL-mode elicitation puts the
prompt in whichever client runs the session, not on the devices the
approver chose. For unattended, cloud and Cowork sessions there may be
nobody at that client. Push reaches every enrolled device, phone and laptop
alike (first decision wins), and is out of band from the client the model
drives. For the first caller, spike A3 also showed that a `-32042` thrown
during a codemode tool call reaches the client as a plain error result with
its URL lost (A3); the workarounds and why they were not taken are in the
scaffold's integration design (§6.3 and §12 there). The only thing URL mode
added over the link in `pending` (§2.6) was the client prompting the user to
open it. `"url"` stays reserved in the contract so URL mode could return
without a version bump (§12).

A mode is never sent unless the client declared it. An empty
`elicitation: {}` means form only. Claude Code's documentation says it
declares `{ form: {}, url: {} }` on its own configured servers and on
2026-07-28 connections, but bare `{}` "on its other connections on the
earlier revisions, such as to claude.ai connectors" **[doc]**; the table
handles both. Claude.ai's own behaviour is not documented either way
**[unverified]**, and the design does not depend on it.

**2026-07-28 is not reachable for the first caller today.** The scaffold's
MCP surface comes from `@cloudflare/codemode`, which does not support the
2026-07-28 revision yet (A3b). Claude's side is not the blocker: Anthropic
says the revision is supported across Claude products (2026-11-24
announcement, A1). Nothing in phases 1 to 4 may depend on it.
The paragraph below describes what the contract must not preclude; it is
not work to schedule.

**Sessions on 2026-07-28 (forward-looking only).** With no `Mcp-Session-Id`,
`sessionRef` has no source. There the approval is bound to principal + MCP
client id. If an `InputRequiredResult` retry flow is ever used (it is not,
under D19), its `requestState` would be `HMAC(key, approvalId ‖
requestDigest ‖ displayDigest ‖ principal)` so a tampered or replayed state
cannot point a retry at someone else's approval. This is why the contract
treats `sessionRef` as an opaque caller-scoping string rather than a session
id.

---

## 7. Security design and threat model

### 7.1 Assets and trust boundaries

Assets: the authority to perform a gated action; vault credentials;
released secrets; the approver's attention; the audit record.

Trusted: the Cloudflare account and those with deploy rights on it; the
tenant's Access configuration and IdP; the approver's authenticator.

Not trusted: the model and anything in its context; MCP clients; caller and
consumer Workers beyond their own registry entry; URL parameters; push
services (they carry ciphertext and can drop or delay); other tenants; other
users of the same tenant.

Boundaries inside Papers Please: the approvals Worker and the vault Worker
trust each other only through the `GrantVerifierApi` binding and its
registry check. The approvals Worker cannot read a vault; the vault Worker
cannot create, approve or extend a grant. Releasing a secret needs both to
agree and a registered consumer to ask.

### 7.2 Threats and controls

| # | Threat | Controls |
|---|---|---|
| 1 | Prompt-injected model requests approval with a persuasive reason | The page is built from host-resolved facts; the reason is a quoted claim in the review box ("Agent says"), compared with an independent model's description where the request is reviewed and marked "not checked" where it is not (review spec §2.3), capped at 500 characters, sanitised; it is not in the notification; the model cannot influence headline, target or facts except through the request it is actually making, which is what gets executed (D2, D3) |
| 2 | Approval fatigue | One approval per execute run; per-user, per-deployment and per-session limits; identical requests coalesce; deny cool-down; session lock after three denials; push back-off after ignored requests; tiers so that low-risk actions are a tap; `alwaysAsk` for the highest-value ones |
| 3 | Replay of an approval | Nonce is single-use and 60 s; challenge covers approval id, identities, target, session, expiry and both digests; a once-grant is consumed atomically; a reusable grant is bound to capability, target and session and expires |
| 4 | Approving one thing, executing another | Grant bound to `requestDigest`; replay re-inspects; changed display invalidates the grant |
| 5 | Tampered or look-alike approval page | Passkeys are origin-bound: an assertion made on another origin fails the `origin` and `rpIdHash` checks; strict CSP, no third-party resources, `frame-ancestors 'none'`; details never come from the URL |
| 6 | Spoofed notification | Only the VAPID key holder can push to these subscriptions; notification opens a same-origin URL; a fake notification from elsewhere cannot produce a valid assertion for a real approval because the page it leads to is not this origin |
| 7 | Enrolment hijack | New passkey needs an existing passkey or a single-use ticket bound to the user and redeemed behind Access; providers cannot mint tickets |
| 8 | Recovery abuse | Admin-issued only, admin must assert with their own passkey, 1 h delay, notification to the user's remaining devices, old credentials, grants and standing approvals revoked on redemption, audited |
| 9 | Cross-user: a user sees or approves another's request | The handler opens only the Access identity's own `UserDO`; another user's approval id is not found there; a credential of another user is unknown there |
| 10 | Cross-tenant: ids guessed across tenants | Tenant comes from `Host` and must match the JWT `aud`; object names include the tenant; RP ID and push subscriptions are per origin; no global index exists |
| 11 | A provider resolves or reads another provider's approvals | `deployment` comes from `ctx.props`; every read and redeem filters on it inside the user's object; `not_found` for everything else |
| 12 | Compromised provider Worker | It can create requests for its own principals and redeem grants for its own capabilities. It cannot approve, cannot name another deployment or tenant, cannot read displays back, and is rate-limited per user. A human still has to approve each request on a page that names the deployment, except inside the matcher of a standing approval the owner created for that deployment (§5.14). See residuals R2 and R-S4 |
| 13 | Misconfigured provider (wrong tenant in props) | Registry cross-check refuses every call; audited on both sides; a wrangler-config test pins props against the registry |
| 14 | Approvals Worker or vault Worker down, or a binding broken | Deny (§4.4). No cached "approved" state exists on the caller side beyond a live lease; the vault Worker releases nothing when `verifyForRelease` fails or times out |
| 15 | Secret exfiltration through tool output or logs | Consumer: `scrub` at the single exit; structural bans in §5.10. Vault Worker: no storage binding, fixed-text errors, the same logging bans; minimum secret length refused at release; two routes only: `POST /device/v1/release` (§5.13), whose values leave only HPKE-sealed to the requesting `pp` process and never appear in a log line, error or non-200 body, and `POST /device/v1/sign` (§5.10), which returns only an SSH signature and never a key. `pp`: released values are masked in the child's output (best effort, A33, R17) unless the request carries `--no-masking`, which is bound into `requestDigest`, shown on the approval page, matched exactly by standing approvals and allowed only for entries the tenant's `device.noMasking` lists, at or above its minimum assurance |
| 16 | Exfiltration through redirects or third-party subresources | Header injection keyed on the request host and re-checked per hop; cookies host-only and `httpOnly`; optional block of hosts with no entry |
| 17 | Durable Object eviction mid-session | Approval state is durable in the approvals Worker; long-poll waiters are disposable; secrets are re-fetched under a live grant; nothing security-relevant exists only in memory |
| 18 | Concurrent approvals on two devices | Single-threaded object, one transaction per transition, 409 for the loser |
| 19 | User offboarding | Access removal blocks the site; `deprovisionUser` fails approvals, revokes grants and standing approvals, deletes credentials and subscriptions; the vault Worker's next `verifyForRelease` fails at once; consumers drop held secrets within the lease; the operator removes the user's vault slot |
| 20 | Actions inside an authenticated session after approval | Grant-carried action limits enforced by the consumer; reusable grants scoped to target and session and short; per-site request budget; read-only by default |
| 21 | CSRF on approve or decline | HMAC token bound to Access `sub`, approval and hour; `Origin` and `Sec-Fetch-Site` checks; no state-changing GET |
| 22 | Stolen sign-in session (Access today, the in-house session later) | T2 and T3 still need the passkey with user verification; T1 does not, which is why T1 is opt-in per entry and bounded by `minTier`. A credential release is never T1: a request carrying `release` must resolve to T2, and `verifyForRelease` refuses a grant whose approval was not T2 (§5.10) |
| 23 | Link confusion (attacker links their principal to a victim) | User code shown only in the attacker's own MCP session; the victim would have to obtain and enter it and confirm with a passkey on a page naming the foreign account; the only effect is that the victim is *asked*, never that the attacker can approve |
| 24 | Malicious text in display fields (bidi, look-alike lines) | `cleanDialogText` on arrival, quoted literals, numbered items, length bounds, the same rules as SECURITY.md §7.9 and §7.14 |
| 25 | Log or audit leakage of what was shown | Display snapshot only in the tenant object; log lines carry digests |
| 26 | A consumer asks for a secret it has no grant for, or uses a grant for another entry, host, principal or session | `verifyForRelease` checks the grant in the approver's own object against deployment, principal, session, capability, target and the `ref`/`version` bound at approval (§5.10); one answer for every mismatch |
| 27 | A Worker that is not a registered consumer calls `ConsumerApi` | Identity from `ctx.props`, cross-checked against `CONSUMERS`; a mismatch is refused and audited. Reaching the entrypoint at all needs a service binding, i.e. deploy rights (R3) |
| 28 | Compromised approvals Worker tries to obtain secrets | It holds no vault credential and has no binding to the vault Worker (its one service binding is the review Worker, which holds no vault credential either); it can only answer `verifyForRelease`. A forged "ok" releases a value only to a registered consumer that asked for it, not to the attacker. Not so for a `pp` device release (§5.13): the vault seals to the recipient key in the request it received and fetches the entries the verifier names, so a forged `verifyDeviceRelease` "ok" for a request the attacker sends releases any entry of the tenant's `DEVICE_SCOPES` containers to the attacker. See R15 |
| 29 | Compromised vault Worker | It holds every vault credential of its tenants, so it can read their vaults. It cannot create or approve grants, cannot reach the approval site, and its reads are audited by vaults whose `accessAudit` is `always`. This is the concentration that option 2 accepts in exchange for removing credentials from every consumer (R16) |
| 30 | A vault Worker deployment asks `verifyForRelease` about a tenant it does not serve | `VERIFIERS` lists the tenants each vault deployment may ask about; any other tenant is refused and audited (`verifier.registry-mismatch`) |
| 31 | A `once` grant reused to release twice, or to release after its window | `verifyForRelease` marks the grant released in the same transaction that confirms it; the release window is checked against the clock |
| 32 | A standing approval (§5.14) decides more than its owner signed: a tampered page or form widens the spec, a pattern matches a prefix or burns CPU, a row outlives its policy, device or passkey | The creating challenge binds `specDigest`, and a timed matcher is built from the stored record, never the form; the staged spec is taken by the signed digest. Patterns are RE2, anchored, linear time, at most 256 program instructions, inputs capped at 1024 units. Ceilings re-applied at every use; S10 exclusions computed apart from matching; tier 3 refused before it. A damaged row, an unread policy section or a throw decides nothing. Device revocation, recovery and deprovisioning revoke the rows; a removed or suspended creating passkey stops them. One `once` grant and one audit line per use, and a notice at the louder of the row's level and the tenant's `minNotify` (a push per use by default). See R-S1 to R-S4 |
| 33 | An admin reads another user's requests, or decides for them, through standing approvals | No admin action creates one; an admin can only revoke all of a user's. The tenant chain carries the `specDigest` and fixed summaries, never a matcher field, pattern, path, `requestLine`, ref or label (I12, §5.9) |
| 34 | The agent shows the script reviewer different code from what runs | The approvals Worker recomputes the script provider's `digestInput` from the sent records, checks every sent file's hash and re-classifies it; imports are bound and re-checked before spawn (review spec §3.4) |
| 35 | Prompt injection makes the reviewer pass misaligned code | Two model calls (describe without the intent), comment stripping only where it cannot change what runs (never shell), a deterministic reviewer-addressed scan, schema-only output; the review only gates and never approves (review spec D26, §5.5) |
| 36 | The agent hides code from the review by choosing what pp follows | What pp does not follow is listed, bound, shown and triggers a review; the standing gate never decides with anything unfollowed; `review: "always"` for broad rows (review spec §3.2, §6) |
| 37 | The stated intent impersonates the page | The intent rule (one line, no control, bidirectional, private-use or invisible characters), quoted-claim rendering, fixed labels (review spec §2.1, §2.3) |
| 38 | Spend exhaustion through large or repeated reviews | Size and prompt caps, a 30-day cache, per-device and per-user budgets in the user's object; over budget only costs a tap (review spec §5.6) |
| 39 | Code, and secrets hard-coded in it, leak through the review | Tenant opt-in (`review.enabled`), a zero-data-retention API account, no AI Gateway, 30-day retention, no content in logs, lines or errors, admins never see file contents (review spec §5.7) |

### 7.3 Residual risks

| # | Residual | Why accepted or what would close it |
|---|---|---|
| R1 | A user who is deceived approves a request that is exactly what it says | Papers Please guarantees the page is truthful about the request, not that the request is wise. Tiers, `alwaysAsk` and second approvers reduce it |
| R2 | A compromised provider can ask its own users for approvals of real, harmful requests within its own capabilities, and can redeem reusable grants it was legitimately given | Inherent in a provider being the executor. Bounded by rate limits, target and session scoping, short TTLs, and the audit trail joining both sides |
| R3 | Anyone with deploy rights on the Cloudflare account can forge `ctx.props` or replace either Papers Please Worker | The account is the root of trust, as it already is for every provider's tokens |
| R4 | Revocation reaches a value already held by a consumer within one lease period (15 s), not instantly. New releases stop at once | A reverse binding would close it at the cost of a circular deploy dependency (§11) |
| R5 | Ticket + hijacked Access session of the same user together enrol a key | Short ticket life; deliver tickets out of band; recovery delay and notification |
| R6 | Synced passkeys make the approval factor as strong as the sync account. A passkey stored in 1Password makes approval and secret store one factor | `requireDeviceBoundCredential` policy; cannot be enforced perfectly because AAGUIDs are unattested |
| R7 | T1 approvals rest on the Access session alone, for as long as Access keeps it alive | By definition of T1; providers set `minTier`, and the default is T2. Never for a credential release, which is T2 at least (§5.10). Session length and re-authentication are Access settings (application `session_duration`, team session), set in infra |
| R8 | Push delivery is best effort; a dropped push looks like an ignored request | Approvals are listed on `/`; `notified` is returned to the model; expiry is short |
| R9 | The push service and anyone observing the device learn that an approval is pending and when | Accepted; payload carries no content |
| R10 | What a site does with an injected credential, and anything the site exposes to page script | Outside Papers Please; reason there is no raw `evaluate` and no screenshot under a live credential grant |
| R11 | Per-tenant-token fallback for 1Password (large tenants) makes cross-user release a code check in the vault Worker, not a credential boundary | Prefer per-user tokens; test coverage in §9 |
| R12 | Access policy and the directory can drift | Stale-user flag; grants expire; a user outside Access cannot approve |
| R13 | A staged file's bytes might change between approval and replay if no content digest is available | Pin the staging row version in the digest; confirm in phase 2 (§10) |
| R14 | Clients that fold long dialogs (noted for Claude Code's form dialog in SECURITY.md §7.14) do not affect the approval page, but T1 in-band form approval inherits that limit | Policy can disable in-band form for T1 |
| R15 | A compromised approvals Worker can answer `verifyForRelease` with "ok" for a grant that was never approved, so a registered consumer that asks would receive the value | The value goes only to that consumer, which is itself bounded by its own controls; both Workers would have to be wrong for a value to reach an attacker. That holds for registered consumers only. For a `pp` device release the vault verifies nothing itself (phase 4b D3): it seals to the request's recipient key and fetches what the verifier's answer names, so a forged `verifyDeviceRelease` "ok" for a request the attacker sends releases any entry of the tenant's `DEVICE_SCOPES` containers to the attacker's key (phase 4b plan D56, for the owner). Mitigation: keep each `DEVICE_SCOPES` container limited to entries meant for `pp`. Closing it fully, for both, would need the approval assertion itself to be checked by the vault Worker, which is a deferred option (§11). For the production tenant the owner accepted the `pp` case (vault-backend plan §15, U7, D56): both Workers deploy with the same account and token, so against an account or token compromise a vault-side check adds nothing, and the prod vault holds only low-value entries (U1). Revisit trigger: before any high-value secret is released through `pp`, move the vault to a separate Cloudflare account |
| R16 | The vault Worker concentrates every tenant vault credential it serves | Decided 2026-11-20: one vault Worker deployment per tenant, shared by all of that tenant's providers (e.g. one for the owner's Gmail, Xero and Optical deployments), never shared across tenants. That bounds it; per-user tokens bound what one leaked token reads; vault-side audit where available |
| R17 | The `pp` caller (§5.13) puts a released secret in a process on a laptop the agent controls; approving a command approves the code it runs, and a command can be written to leak | Client and server built (phases 4a and 4b, §11); the interpreter rule is best effort. The approval shows the exact argv, directory, variable mapping and device, plus context-provider facts where one applies (git: commit and dirty state, re-checked before the child starts); grants are once and bound to all of them; output is masked unless the bound, shown and policy-allowed `--no-masking` is set (§5.13); policy can refuse inline-interpreter children and limit entries per device. The secret still reaches the child, as with `op run` today |
| R-S1 | **The command a standing approval allows runs code that can change** (§5.14). A standing approval for `wrangler deploy` in a repository the agent can edit lets the agent change that code to leak the token and run it with no prompt. A per-request approval at least showed the git facts; a standing one skips that unless it has conditions, and `git tree` = `clean` does not stop an agent that commits. A request whose script files are bound by size only may be decided too (SA-R28) | The good fit is a fixed program outside any agent-writable directory, with a fixed `requestLine`, or an entry whose leak the owner accepts. Stated on the approval page's option and the `/grants` form ("Approving a command approves the code it runs, every time it runs.") and accepted by the owner per row. Conditions on `script files` or `git untracked`, and the tenant's `refuseUnboundContext`, narrow it |
| R-S2 | **A stolen device key releases silently** within the matchers of that device's standing approvals, until the owner revokes | Bounded by `standing.minAssurance` (`enclave-app-bound` by default), `usesPerHour`, `maxUses`, the time controls, a `once` grant per use and the notification floor (`minNotify`). The floor needs a live push subscription: a notice that reaches none is recorded, best effort (`standing.notice-undelivered`, SA-R41; `/grants` shows a fixed line for 24 h, SA-R43), not prevented, and standing decisions continue (backlog B-SA11 would exclude instead). Revoking the device revokes its rows in the same transaction |
| R-S3 | **Broad regexes are the owner's responsibility** (S8). A pattern can match more than the owner meant, and `[^;]*` or `\s` can cross a newline | Anchored, linear-time matching with a program cap protects the server, not the owner's intent. `/grants` shows the full matcher beside the label. A later version limits who may write patterns (§11, power users) |
| R-S4 | **A compromised provider Worker of the deployment** a provider standing approval names gets its requests approved with no human inside that row's matcher. Threat 12's "a human still has to approve each request" does not hold there; for a matcher with neither `release` nor `releases` it holds for any request body for that capability and target (§5.14) | Bounded by the matcher (deployment and principal always exact), the row's limits, a `once` grant per use, the per-use audit line, the notification floor (`minNotify`, a push per use by default), and revocation on `/grants`. The floor needs a live push subscription: an undelivered notice is recorded, best effort (`standing.notice-undelivered`; a fixed line on the owner's `/grants` for 24 h), not prevented, and standing decisions continue. `credential_change`, `alwaysAsk` and `neverEntries` requests are never decided. A provider row with no `category` matches any category for its capability and target |
| R-R1 | **The review model is wrong** (review spec §10). A clever script passes; a harmless one is flagged. A passing review is not evidence of safety | It only gates: a pass lets an owner-created standing approval decide as before, and only with `review.standingGate` on; a false flag costs a tap. The evaluation set measures both rates and must be run before the gate is turned on |
| R-R2 | **Review nondeterminism** after a model or prompt change | Results are cached by content, intent, model, prompt and stripper version; changes go through the evaluation set |
| R-R3 | **Import following is heuristic** | What pp detects but cannot follow is listed as unresolved; the known gaps are listed in review spec §10.1; R-S1's guidance stands |
| R-R4 | **The pre-spawn race** (PROTOCOL §15) covers the newly bound files too | Unchanged; the review raises the stakes of losing it |
| R-R5 | **The file classification trusts pp at `enclave-app-bound`** | Below it the server classifies from content; at every level interpreter arguments, imports and unbound files are unverified (review spec §4.3) |
| R-R6 | **Local file text leaves the machine.** Every revision 3 `pp run` sends up to 1 MiB of script, argument and import text (anything a script sources, `.env` files included) to the approvals Worker, kept 30 days; with review on, also to the review Worker and the model provider | Never in logs, lines, errors or the chain; the tenant opts in to the model; the provider account should have zero data retention (review spec §5.7) |

What standing approvals leave unchanged: a compromised approvals Worker
could already create approved approvals (R15); the vault still checks the
grant for every release; no binding was added. Controls they add: the
creating passkey challenge binds the spec, so a tampered page or form
cannot widen it; matching is linear-time and anchored; the tenant ceilings
are re-applied at every use; device revocation, deprovisioning and
recovery revoke the rows, and a suspended or removed creating passkey stops
them deciding (§5.14).

---

## 8. Deployment plan

### 8.1 Approvals Worker (`apps/approvals/wrangler.jsonc`)

```jsonc
{
  "name": "approvals",
  "main": "src/index.ts",
  // A new Worker, so it starts on a current date: from 2026-10-01 pending RPC
  // calls, waitUntil promises and timers keep a Durable Object from being
  // evicted (the long-poll and the post-decision writes rely on it).
  "compatibility_date": "2026-11-01",
  "compatibility_flags": ["nodejs_compat"],
  "workers_dev": false,
  "preview_urls": false,
  "routes": [{ "pattern": "approve-<tenant>.<domain>", "custom_domain": true }],
  "durable_objects": { "bindings": [
    { "name": "USER_DO", "class_name": "ApprovalUser" },
    { "name": "TENANT_DO", "class_name": "ApprovalTenant" } ] },
  "migrations": [{ "tag": "v1", "new_sqlite_classes": ["ApprovalUser", "ApprovalTenant"] }],
  "ratelimits": [{ "name": "SITE_RATE_LIMIT", "namespace_id": "2001", "simple": { "limit": 60, "period": 60 } }],
  "vars": {
    "DEPLOYMENT_NAME": "approvals",
    "ALLOW_PII_IN_LOGS": "false",
    "VAPID_PUBLIC_KEY": "…", "VAPID_SUBJECT": "https://<domain>/contact",
    "TENANTS": "{\"<tenant>\":{\"host\":\"approve-<tenant>.<domain>\",\"identity\":{\"kind\":\"access\",\"teamDomain\":\"https://<team>.cloudflareaccess.com\",\"aud\":\"…\"}}}",
    "PROVIDERS": "{\"gmail\":{\"tenant\":\"<tenant>\",\"provider\":\"gmail\"}}",
    "VERIFIERS": "{\"vault\":{\"tenants\":[\"<tenant>\"]}}",
    // pp (§5.13): the public half of each tenant's release-signing key. Committed as "{}" (pp off);
    // the phase-4b upgrade script deploys dev with the real value (--var).
    "DEVICE_SERVER_KEYS": "{\"<tenant>\":{\"serverKey\":\"<base64url point>\",\"serverKeyId\":\"pps_…\"}}"
  },
  "observability": { "enabled": true, "head_sampling_rate": 1 },
  "env": { "dev": { "name": "approvals-dev", /* full copy: routes, DOs, migrations, vars with -dev hosts and deployments */ } }
}
```

Secrets per environment: `VAPID_PRIVATE_KEY`, `APPROVAL_STATE_KEY`,
`APPROVALS_BOOTSTRAP_KEY` (temporary); `pp` adds none. Custom domain only: the dev twin of
Optical already records why a `workers.dev` hostname causes trouble
**[code]**, and passkeys need a stable RP ID.

Hostnames are flat (`approve-<tenant>.<domain>`) rather than nested
(`<tenant>.approve.<domain>`), on the understanding that Universal SSL covers
one wildcard level only **[unverified]**.

### 8.2 Vault Worker (`apps/vault/wrangler.jsonc`)

```jsonc
{
  "name": "vault",
  "main": "src/index.ts",
  "compatibility_date": "2026-11-01",
  // Exactly this flag, here and in env.dev (G11 as amended, card D20): ML-DSA signing in WebCrypto.
  // No nodejs_compat.
  "compatibility_flags": ["webcrypto_modern_algorithms"],
  "minify": true,
  "workers_dev": false,
  "preview_urls": false,
  // No custom domain. Two zone routes per environment for pp (§5.13, phase 4b D2; prod since the
  // vault-backend plan's phase C, C19; the sign route since §5.10 "SSH signing"), which take
  // precedence over the approvals Worker's custom domain for exactly these paths; everything else
  // reaches the vault only through service bindings:
  "routes": [{ "pattern": "approve-<tenant>.<domain>/device/v1/release", "zone_name": "<domain>" },
             { "pattern": "approve-<tenant>.<domain>/device/v1/sign", "zone_name": "<domain>" }],
  "services": [
    { "binding": "VERIFIER", "service": "approvals", "entrypoint": "GrantVerifierApi",
      "props": { "contract": 3, "deployment": "vault" } }
  ],
  // 1Password Connect in a Cloudflare Container (A7; vault-backend plan C1-C4, N2). Not inherited
  // by environments, so each env carries its own copy: env.dev, and the top level (prod) since the
  // plan's phase C (C19). Exactly these keys: wrangler refuses max_instances and instance_type for a
  // durable_object application (plan R2); the instance type is set at start. The image is a
  // digest reference in the account's registry, committed as PASTE_CONNECT_IMAGE until the dev
  // upgrade script's image step prints it (wrangler refuses the placeholder: fail closed). The top
  // level carries env.dev's reference, never a placeholder: prod runs the image dev soaked (the
  // prod upgrade script refuses to deploy otherwise).
  "containers": [{ "class_name": "ConnectContainer", "scheduling_policy": "durable_object",
    "images": { "connect": { "image": "registry.cloudflare.com/<account id>/vault-connect@sha256:<64 hex>" } } }],
  // CONNECT is this Worker's own class (no script_name, P3 V13 as amended).
  "durable_objects": { "bindings": [{ "name": "CONNECT", "class_name": "ConnectContainer" }] },
  "migrations": [{ "tag": "v1", "new_sqlite_classes": ["ConnectContainer"] }],
  "vars": {
    "DEPLOYMENT_NAME": "vault",
    "CONSUMERS": "{\"browser\":{\"tenant\":\"<tenant>\",\"provider\":\"browser\"}}",
    // Each entry pins the approver it was provisioned for: approverRef from the approvals site's /admin page.
    "SCOPES": "{\"browser\":{\"<principal>\":{\"slot\":\"u1\",\"adapter\":\"onepassword-connect\",\"user\":\"<label>\",\"approverRef\":\"<32 hex>\",\"container\":{\"endpoint\":\"…\",\"namespace\":\"<vaultId>\"}}}}",
    // pp (§5.13). Committed as "{}" (pp off); the phase-4b upgrade script deploys dev with real
    // values, scripts/upgrade/vault-prod.sh prod (vault-backend plan C19).
    // DEVICE_RELEASE: tenant → the host served, the secret holding the release key, and its id
    // (which must equal the approvals Worker's DEVICE_SERVER_KEYS entry).
    "DEVICE_RELEASE": "{\"<tenant>\":{\"host\":\"approve-<tenant>.<domain>\",\"keySecret\":\"PP_RELEASE_KEY_<NAME>\",\"serverKeyId\":\"pps_…\"}}",
    // DEVICE_SCOPES: tenant → approverRef → the SCOPES entry shape without approverRef (the key
    // is the approverRef); a device release uses its owner's entry. One user label maps to one approverRef across SCOPES and DEVICE_SCOPES.
    "DEVICE_SCOPES": "{\"<tenant>\":{\"<32 hex>\":{\"slot\":\"u1\",\"adapter\":\"onepassword-connect\",\"user\":\"<label>\",\"container\":{…}}}}"
  },
  // No invocation logs, in every env (vault-backend plan R30, C13): an invocation log of a call to
  // the Durable Object would carry the raw vault and item ids in its URL and the token header. The
  // audit lines the Worker writes itself are kept; they are the only log and hash the item id.
  "observability": { "enabled": true, "head_sampling_rate": 1, "logs": { "enabled": true, "invocation_logs": false } },
  "env": { "dev": { "name": "vault-dev", /* full copy, VERIFIER → approvals-dev, -dev tenants and deployments */ } }
}
```

Secrets per environment: one per vault credential slot (`OP_TOKEN_<slot>`
for 1Password Connect; the adapter decides the form for others); where
Connect runs in the Container, `OP_SESSION` (base64 of the Connect server's
`1password-credentials.json`, passed to the container at start and read by
nothing else; no slot name or release-key name can resolve to it); and, for
each tenant that serves `pp`, the release-signing key as a P-256 JWK under
the name its `DEVICE_RELEASE` entry gives (`PP_RELEASE_KEY_DEV` in dev,
`PP_RELEASE_KEY_PROD` in prod),
imported non-extractable and refused unless its point matches `serverKeyId`.
Nothing else. The Connect secrets are put from 1Password over stdin by the
upgrade script (`scripts/upgrade/vault-connect-dev.sh` in dev,
`scripts/upgrade/vault-prod.sh` in prod, from a Connect server
and vault of its own, vault-backend plan U4, U6);
rotation is in `docs/runbooks/connect-rotation.md`. The approvals Worker has none of these; a wrangler-config test asserts
that no vault secret name appears in `apps/approvals` and no approval secret
name in `apps/vault`.

### 8.3 Infra (`infra/modules/approvals`)

Per tenant and environment:

- `cloudflare_zero_trust_access_application` for the whole host, session
  duration set by the tenant (suggest 24 h), policy `include` by IdP group or
  email list. Output: its `aud`, pasted into `TENANTS` (the README's
  "paste the tofu output" step, as in the scaffold).
- A second application for `/sw.js`, `/manifest.webmanifest`, `/icons/*` with
  a Bypass policy.
- A device application (`<name>-device`, destination `<host>/device/v1/*`)
  with a Bypass policy including everyone (phase 4b): `pp` has no browser
  session, and the Workers authenticate every device request but `hello` by
  its signature. It covers the vault Worker's `release` path too. Dev and
  prod both have it (prod since the vault-backend plan's phase C, U2, C20);
  a deployment with no `pp` client sets `device_api = false` and has none.
- Optionally a third for `/admin/*` requiring an admin group.

In front of the device application, one zone rate-limiting rule on
`/device/v1/` (`cloudflare_ruleset.device_ratelimit` in the infra root, 4b
D55) lists every host that has one: dev's and, since phase C, prod's. It
bounds request and log volume, not a container wake (vault-backend plan §5).

These Access resources live in their own sub-module
(`infra/modules/approvals/access`), applied only for tenants whose
`identity.kind` is `access`, so a tenant on another adapter provisions the
hostname without them (§3.7).

Unlike the scaffold's provider Workers, Access here is a required control
and the Worker verifies it. The closing check of the scaffold's
`scripts/apply-custom-domain-access.sh` (expect a 302 to
`cloudflareaccess.com`) is ported, plus a check that `/sw.js` returns 200
without a session.

The vault Worker needs no infra beyond the Worker itself; where Connect is
hosted outside Cloudflare, the Tunnel or Workers VPC route is per operator
(A7).

### 8.4 Callers opting in, and deploy order

Per environment in the caller's `wrangler.jsonc` (bindings are not
inherited by environments, and the service name carries the environment
suffix **[doc]**):

```jsonc
"services": [{ "binding": "APPROVALS", "service": "approvals", "entrypoint": "ProviderApi",
  "props": { "contract": 1, "deployment": "optical", "provider": "optical", "tenant": "<tenant>" } }],
"env": { "dev": { "services": [{ "binding": "APPROVALS", "service": "approvals-dev", "entrypoint": "ProviderApi",
  "props": { "contract": 1, "deployment": "optical-dev", "provider": "optical", "tenant": "<tenant>-dev" } }] } }
```

A consumer of secrets adds a second binding, `VAULT` → `vault` /
`vault-dev`, entrypoint `ConsumerApi`, with the same `props` shape and a
matching `CONSUMERS` entry in the vault Worker.

Rules that keep deploys from coupling:

1. **Order: approvals → vault → callers.** The vault Worker binds the
   approvals Worker and callers bind both, and a Worker that binds a service
   which does not exist fails to deploy **[doc]**, which is the safe failure.
2. **Registry before binding.** Add the `PROVIDERS` (and, for a consumer,
   `CONSUMERS`) entry and the `VERIFIERS` entry, deploy `approvals`, then
   `vault`, then the caller. In any other order the caller deploys and
   every gated call or release denies until the registry catches up; nothing
   is ever allowed by the gap.
3. **Expand, then contract.** New contract features ship in the Papers Please
   Workers first and are used by callers only after `hello()` reports them.
   A field is removed only after no deployed caller's `props.contract` needs
   it. Because callers are several Workers deployed separately, both
   Papers Please Workers must always accept the current and the previous
   contract. The same applies between the vault Worker and
   `GrantVerifierApi`.
4. **No scope is involved** (D9). Enabling approvals changes nothing in a
   caller's upstream OAuth scopes or MCP scope, so it cannot produce
   `invalid_scope`.
5. **A caller's own re-classifications ship with the binding or after it.**
   For the scaffold: moving an Optical operation from `allow` to `elicit`
   before the binding exists turns it into a deny on Claude.ai, so the
   order is `approvals-dev`, provider `-dev` with binding, then the
   surface-review change; prod the same way. The scaffold's upgrade script
   is in its integration design.
6. **Dev and prod never cross.** Wrangler-config tests in this repository
   assert that `vault-dev` binds only `approvals-dev`, that every `-dev`
   registry entry names a `-dev` tenant and deployment, and that prod never
   does; that each environment's `CONNECT` is its own Worker's
   `ConnectContainer` class (no `script_name`, so no environment reaches
   another's Connect); and that no environment binds the dev fake Connect
   Worker. Outside the configs, dev and prod run separate Connect servers
   scoped to separate 1Password vaults, so no dev secret can read prod's
   vault (vault-backend plan U4). Each caller carries the matching test for
   its own bindings.

**Contract 0.6.0 (site release sets) deploys the vault first, then
approvals** (#70; plan `2026-12-13-provider-release-set.md` §9). This is
an existing-binding upgrade, not a new binding, so rule 1's order of
first deployment does not decide it. The vault goes first because it must
accept the verifier's new coded answer: an older vault in front of a newer
approvals Worker reads `too_many_live_hosts` as `no_grant`, which fails
closed but hides the retry-after. While only the vault is new, it
announces `release-set` but a `releaseSet` reaches an approvals Worker
without `verifySiteRelease` and answers `unavailable` before any fetch;
and the approvals Worker does not yet announce `release-set`, so a caller
that follows rule 3 sends no set until approvals is deployed too. Neither
gap releases anything.

An upgrade script in the house style
(`scripts/upgrade/<date>-papers-please-enable.sh`, `--dry-run`,
`--env-only=<name>`, dev first) wraps steps 1–2 for the Papers Please side.

### 8.5 Licensing

| Path | Licence |
|---|---|
| `packages/contract` | Apache-2.0 (own `LICENSE` file) |
| Everything else | BUSL-1.1 (root `LICENSE`) |

The BUSL parameters (Additional Use Grant, Change Date) are owner decisions
not yet taken; the root `LICENSE` carries placeholders that grant no
production use until they are filled in. They are independent of the
scaffold's parameters, which is one of the reasons for the split.

### 8.6 Public release

Papers Please gets its own public mirror, separate from the scaffold's, set up
when there is code to publish. Needed then: `wrangler.example.jsonc` files
for both Workers with placeholders; redaction rules for approval hostnames,
tenant slugs, the Access team domain, vault ids and slot names; leak-guard
patterns for the same; and the wrangler-config tests on the denylist if
they pin private tenants. Unlike the scaffold's, `docs/specs` ships with the
mirror, so it names no private path, tenant or host.

---

## 9. Test plan

### 9.1 Layers

| Layer | Tooling | Covers |
|---|---|---|
| Unit | Vitest, fakes ported from the scaffold (`fake-do-state.ts`) and extended with a SQLite-backed fake | State machine, canonical encodings, policy resolution, limits, challenge construction, CSRF tokens, `verifyForRelease` rules |
| Crypto vectors | Vitest | RFC 8291 Appendix A vector for the push encryption; RFC 8292 JWT shape; WebAuthn assertions from a software authenticator written for the tests (P-256 key, hand-built `authenticatorData` and `clientDataJSON`) |
| workerd integration | `@cloudflare/vitest-pool-workers`, approvals Worker, vault Worker and a stub caller Worker joined by real service bindings with `props`; a fake vault HTTP server | RPC contracts (`ProviderApi`, `ConsumerApi`, `GrantVerifierApi`), `ctx.props` handling, registry checks, Durable Object alarms, long-poll, eviction behaviour |
| No-flags build | Node-side Vitest: `wrangler deploy --dry-run` with no `compatibility_flags`, a scan of the bundle for `node:` imports, then the bundle's self-test run in Miniflare with `compatibilityFlags: []` (as `spikes/a11-webauthn/test/noflags.node.test.ts`) | That no dependency quietly needs Node built-ins. Required because `@cloudflare/vitest-pool-workers` 0.12 injects `nodejs_compat` into its own runtime whatever the config says, so workerd integration tests alone cannot show it **[test]** |
| Contract | Vitest in `packages/contract` | Type-level tests that the contract compiles under `strict` and `exactOptionalPropertyTypes`; `APPROVAL_CONTRACT` matches the package major version (`VAULT_CONTRACT` is 2 inside the unpublished 0.x line, plan item 106) |
| Adapter batteries | Exported from `packages/vault` and `packages/approval` | `VaultProvider` rules 1–7 (§5.11); `BrowserIdentity` contract (P10); `DecisionChannel` contract (C9) |
| Config | Per-app `wrangler-config.test.ts` | Props match the registries; dev/prod separation; no vault secret in `apps/approvals` and no approval secret in `apps/vault`; Durable Object classes and migrations present in every environment |
| Attack suite | Kept in the private repository for `packages/approval` and `packages/vault`, own Vitest config, `REFUTED:` titles | §9.2 |
| Live harness | `scripts/harnesses/approval-ladder.ts`, not in CI | Access in front, a real phone, each target browser |
| Callers | In each caller's repository | Caller obligations (§4.4–§4.7, consumer obligations in §5.10). The scaffold's tests, including its envelope, replay, one-per-run, batteries and the no-binding guarantee, are in its integration design |

### 9.2 Adversarial tests

Each is a file in the attack suite, which is kept in the private
repository. Every file carries the house header (attacker, precondition,
payload, control). Titles below are the `it` names.

**I — Isolation (cross-tenant, cross-user, cross-provider)**

- I1 `REFUTED: user B (same tenant) opening /r/<A's approvalId> gets the same 404 as an unknown id`
- I2 `REFUTED: user B's passkey assertion over A's approval is refused (credential unknown to A's object)`
- I3 `REFUTED: a JWT for tenant T2 presented on tenant T1's host is refused before any Durable Object is addressed`
- I4 `REFUTED: the same person in two tenants cannot use a tenant-1 credential on tenant 2 (rpIdHash)`
- I5 `REFUTED: provider gmail calling getApproval / redeemGrant with an approvalId created by xero gets not_found`
- I6 `REFUTED: tenant, provider or deployment supplied as an RPC argument is ignored (not part of the type; extra keys dropped)`
- I7 `REFUTED: props naming a tenant other than the registry's are refused on every method`
- I8 `REFUTED: principal P2 in the same deployment cannot await or redeem P1's approval`
- I9 `REFUTED: the same principal in another MCP session cannot redeem a session-scoped grant`
- I10 `REFUTED: no code path derives a Durable Object name from request input` (static: grep-based test that `idFromName` appears in one function)
- I11 `REFUTED: a tenant slug or userId containing ":" or "/" cannot be constructed`
- I12 `REFUTED: a tenant admin cannot read the display of an approval not routed to them`
- I13 `REFUTED: /grants for a user lists only their own; for an admin only their tenant's`
- I14 `REFUTED: a link code created in tenant T1 cannot be redeemed on tenant T2's host`

**Y — Replay and binding**

- Y1 `REFUTED: an assertion replayed with the same nonce is refused`
- Y2 `REFUTED: an assertion for approval X is refused for approval Y (challenge differs)`
- Y3 `REFUTED: a nonce issued to Access sub S1 is refused when used with S2`
- Y4 `REFUTED: field-boundary shifting (approvalId "ab", tenant "c" vs "a", "bc") yields different challenges`
- Y5 `REFUTED: a once-grant redeemed twice concurrently succeeds exactly once`
- Y6 `REFUTED: a replay whose body differs by one byte does not match the grant`
- Y7 `REFUTED: a replay whose rendered facts changed (upstream state moved) does not match the grant`
- Y8 `REFUTED: approve after expiresAt is refused even when the alarm has not fired`
- Y9 `REFUTED: two devices approving and declining at once produce one terminal state and one 409`

**P — Page, CSRF, notification**

- P1 `REFUTED: query parameters on /r/<id> change nothing that is rendered`
- P2 `REFUTED: HTML, bidi controls and newline forgeries in headline, facts, items and reason are rendered inert`
- P3 `REFUTED: POST /approve and /decline without the token, with a cross-site Origin, or as GET are refused`
- P4 `REFUTED: a request with no Cf-Access-Jwt-Assertion, a wrong aud, a wrong iss or an expired token is refused on every non-bypass route`
- P9 `REFUTED: outside the Access adapter and its infra module, nothing references Cf-Access, CF_Authorization or cloudflareaccess.com` (static, grep-based, like I10)
- P10 `REFUTED: a fake adapter that returns null makes every non-public route refuse; one that returns identity X never reaches user Y's object` (the adapter contract battery, run against every adapter)
- P11 `REFUTED: a tenant configured for adapter A rejects a credential that only adapter B would accept` (no fallback between adapters)
- P5 `REFUTED: the bypass paths return identical bytes with and without a session and set no cookie`
- P6 `REFUTED: the push payload contains only the fixed text and the approval id`
- P7 `REFUTED: a clientDataJSON origin of a look-alike host fails verification`
- P8 `REFUTED: the page is not frameable and loads no third-party resource` (header assertions)

**E — Enrolment and recovery**

- E1 `REFUTED: registering a credential with a valid Access session and no ticket or assertion is refused`
- E2 `REFUTED: a ticket for user A redeemed under user B's Access identity is refused`
- E3 `REFUTED: a ticket cannot be redeemed twice, or after expiry, or (recovery) before its delay`
- E4 `REFUTED: the bootstrap route is refused once the tenant has a credential`
- E5 `REFUTED: no ProviderApi method can create a ticket or a credential`
- E6 `REFUTED: a non-increasing non-zero sign count refuses the approval and suspends the credential`

**F — Fatigue and limits**

- F1 `REFUTED: the 4th open approval, the 11th in ten minutes and the 2nd in one execute run are refused without a push`
- F2 `REFUTED: after a denial the same capability, target and session is refused for the cool-down`
- F3 `REFUTED: three denials lock the session; a new session of the same principal is not locked but shares the user limits`
- F4 `REFUTED: identical concurrent requests return one approval id`

**C — Fail closed**

C1–C8 are caller tests: they run in the caller's repository against a stub
of the Papers Please Workers, and the scaffold's versions are in its
integration design. They are listed here because every caller must have
them. C9 and C10 run here.

- C1 `REFUTED: with the binding present and the approvals Worker throwing, an elicit operation is denied, never sent` (caller)
- C2 `REFUTED: a hello() outside the contract range denies` (caller)
- C3 `REFUTED: an unknown status from a newer Worker is treated as a refusal` (caller)
- C4 `REFUTED: with no binding, behaviour is byte-identical to today's (existing elicit tests unchanged)` (caller)
- C5 `REFUTED: a T2 entry is never satisfied by the in-band form dialog` (caller)
- C6 `REFUTED: an elicitation mode the client did not declare is never sent, URL mode is never sent even when declared, and a request with channel "url" is refused` (caller and approvals Worker; form-only, url-only, form+url, bare {}, none; both capability sources)
- C7 `REFUTED: the action description contains no request-body or upstream-derived text, whatever the request` (caller; property test over renderers and templates)
- C8 `REFUTED: a model-supplied string cannot become, or alter, the action description` (caller)
- C9 `REFUTED: a Decision whose actor is not the designated approver, or whose assurance is below the tier, never produces a grant, whichever channel returned it` (run against a fake channel)
- C10 `REFUTED: with GrantVerifierApi throwing or timing out, ConsumerApi.release returns no value`

**S — Secrets (phases 3 and 4)**

S1, S3, S6 and S7 are consumer tests (the browser provider's repository);
the rest run here against the vault Worker, with S2 and S8 also run by each
consumer.

- S1 `REFUTED: a released value, and its URL-encoded, base64, base64url, hex and JSON-escaped forms, never appear in a tool result, sandbox log or error` (consumer)
- S2 `REFUTED: no live value appears in captured console output across the release, inject and purge paths` (vault Worker and consumer)
- S3 `REFUTED: the header is not added to a request for any host other than the grant's, including after a redirect and for subresources` (consumer)
- S4 `REFUTED: user A's approval cannot cause a fetch from user B's vault (token slot selection)`
- S5 `REFUTED: an item with no URL, or a sibling subdomain without the marker, never matches`
- S6 `REFUTED: after revoke, checkGrant fails and the next use purges; after lease expiry with the approvals Worker unreachable, the value is gone` (consumer)
- S7 `REFUTED: screenshot, PDF and network-dump tools are unavailable while a credential grant is live` (consumer)
- S8 `REFUTED: nothing is written to Durable Object storage, KV or R2 during release` (fake stores assert zero writes; vault Worker and consumer)
- S9 `REFUTED: listEntries of any adapter never yields a secret value to the Worker` (fake vault HTTP server records every response body the adapter read)
- S10 `REFUTED: an entry whose locators changed between list and fetch is not released to the previously matched host`
- S11 `REFUTED: a fetch pinned to the approved version does not return a newer version's value`
- S12 `REFUTED: an entry that is disabled, not yet valid or expired is neither indexed nor released, even when the vault serves it`
- S13 `REFUTED: entries outside scope.container returned by a permissive vault never leave the adapter`
- S14 `REFUTED: a cursor pointing at another host is refused; vault response text never appears in an error or log`
- S15 `REFUTED: an adapter declaring isolation "adapter" is refused at start-up unless the tenant policy allows it`
- S16 `REFUTED: outside the adapter directory nothing names a vault product` (static)
- S17 `REFUTED: release with no grant, a revoked grant, an expired grant or a grant of another principal, session, capability or target returns no value and the same refusal`
- S18 `REFUTED: release of an entry ref or version other than the one bound at approval returns no value`
- S19 `REFUTED: a once grant releases exactly one value, also under two concurrent release calls, and none after its release window`
- S20 `REFUTED: a Worker whose props do not match CONSUMERS gets no metadata and no value`
- S21 `REFUTED: a vault deployment not listed in VERIFIERS for a tenant gets ok: false for every grant of that tenant`
- S22 `REFUTED: no ProviderApi or site route of the approvals Worker returns, or can be made to fetch, a vault value` (static: no vault binding or vault secret in apps/approvals; dynamic: fake vault records zero requests during an approvals-only run)

**O — Offboarding**

- O1 `REFUTED: after deprovisionUser every pending approval is failed, every grant refuses, and no credential or subscription remains`
- O2 `REFUTED: removing a PROVIDERS entry makes every call from that deployment refuse`
- O3 `REFUTED: after deprovisionUser, the vault Worker releases nothing for that user's grants, including reusable ones issued before`

**ST — Standing approvals (§5.14)**

In the attack suite's standing-approvals file (kept in the private repository). ST14 to ST21 go beyond the plan's
card rows (SA-R29 and SA-R15, the push payloads, whole-request matching, a
row's end, the 50-row cap, and S16's no stored push subscription).

- ST1 `REFUTED: a tampered approval form or /grants create body cannot widen a standing approval: the matcher is the stored request's, the spec the staged one, and no limit is clamped`
- ST2 `REFUTED: a standing approval for device A never decides a request from the owner's device B or from another user's device, and nobody else can create one naming A`
- ST3 `REFUTED: tier 3, alwaysAsk, neverEntries, credential_change, a device below minAssurance, a disabled section and a stale approver are never auto-approved, each with one standing.excluded line; a device-policy refusal and a cool-down answer as they do without standing approvals`
- ST4 `REFUTED: a catastrophic pattern costs linear time and decides nothing, and lookarounds, backreferences, inline flags and oversized programs are refused at creation`
- ST5 `REFUTED: a pattern matches the whole field or nothing: a longer command line, target or path that merely contains the match is never auto-approved`
- ST6 `REFUTED: revoking a device ends every standing approval for it, another device's row is untouched, and the revoked key cannot be enrolled again to revive them`
- ST7 `REFUTED: maxUses, the row's rate and the tenant's current ceilings each stop auto-approval, a retry is a counted use, and a standing decision mints a once grant even where a human approval would be reusable`
- ST8 `REFUTED: a standing approval decides only for its owner in its tenant: another user's or tenant's row naming the same principal decides nothing, and nobody else can read, prefill from or revoke it`
- ST9 `REFUTED: a stored standing approval that no longer parses, validates or agrees with its digest, life, counters or creator decides nothing and is audited standing.excluded unavailable; a damaged policy approves nothing`
- ST10 `REFUTED: the approval challenge binds the staged spec: an assertion for a plain approval, another duration, the other creation page or another approval creates nothing, a ceremony finished under a tightened policy creates nothing, and none of them falls back to an ordinary approval`
- ST11 `REFUTED: a burst past usesPerHour auto-approves exactly the rate, and every request past it writes its own standing.limited line and waits for the owner`
- ST12 `REFUTED: the tenant audit chain, the admin audit page and the logs carry no label, pattern, path, request line, ref or condition of a standing approval, for any event including the admin's revoke-all`
- ST13 `REFUTED: a request outside window, before notBefore or inside minIntervalSeconds is never auto-approved, and a time the client sends (the signature's created) moves none of them`
- ST14 `REFUTED: a standing approval never outlives its authority: it decides nothing once its creating passkey is suspended, recovery revokes every row, and after deprovisioning a request is refused before any standing decision even if a row survived`
- ST15 `REFUTED: a standing-use or standing-digest push carries a fixed title and a same-origin link only: no label, count, device or request text`
- ST16 `REFUTED: a standing approval matches the whole request: an extra or different variable, pass-through name or program, an unmet condition, or a release the row does not name is never auto-approved`
- ST17 `REFUTED: a standing approval decides nothing after its life ends, after its owner revokes it, or after an admin revokes the user's standing approvals`
- ST18 `REFUTED: a 51st live standing approval is refused at begin on both pages, and a ceremony begun below the cap creates nothing once the cap is reached, never an ordinary approval instead`
- ST19 `REFUTED: no stored subscription: a matching request is never auto-approved`
- ST20 `REFUTED: no stored subscription: creation is refused on both pages, never an ordinary approval for a staged spec; history exempt`
- ST21 `REFUTED: a set with one never-auto-approve entry, a credential_change set, or a set while the owner is stale is auto-approved` (#72, SR4)

Residuals that are reproduced and accepted (R4's lease window, R5, R11) go in
the private pen with their decision record, per the existing rule that a
published test never documents an open gap.

### 9.3 Live checks left to the operator

On `approvals-dev` with a real phone: push arrives on Android Chrome, desktop
Chrome and Edge, and an iOS Home Screen app; tapping it opens the approval
page; Access sign-in completes inside the installed app; a passkey assertion
succeeds inside the installed app on iOS and Android; the service worker
still updates after the Access session has expired; an approval decided on
one device shows as decided on the other.

---

## 10. Assumptions that could not be verified

Each is something the design depends on. None is assumed without a
fallback.

| # | Assumption | Status | If false |
|---|---|---|---|
| A1 | Claude.ai does not support MCP elicitation | **Superseded [doc] 2026-11-24**: Anthropic's announcement (https://claude.com/resources/articles/skills-over-mcp-tasks-and-more) makes elicitation by "a form or link" generally available in Claude and Claude Code for Pro, Max and Ultra plans, rolling out to Team and Enterprise. Not yet checked from Claude.ai against the first caller. Papers Please is still needed where it is: Cowork and scheduled sessions are not covered by the announcement, and an in-client form has no second factor (D19). True when written: Anthropic's connector documentation does not mention elicitation; third-party reports say unsupported. Consistent with what the scaffold observes | Nothing breaks: §6.3 uses whatever is declared |
| A2 | Cowork's elicitation behaviour | **[unverified]** Only third-party issue titles found. The 2026-11-24 announcement (A1) does not mention Cowork or scheduled sessions | Same as A1 |
| A3 | `agents` 0.17.1 and codemode 0.4.2 let a `UrlElicitationRequiredError` thrown inside `codemode.request` surface to the client as `-32042` | **Verified false [test]**, first caller's spike 2026-11-20: the client gets an `isError` tool result with the message only (`docs/spikes/2026-11-20-a3-url-elicitation.md` on `codemode-mcp` branch `spike/a3-url-elicitation`) | Not needed: URL mode dropped (D19) |
| A3b | Upstream `@cloudflare/codemode` does not yet support MCP 2026-07-28 | **[unverified]** against the package itself; consistent with the pinned SDK 1.x topping out at 2025-11-25 **[doc]** | If it gains support, the deferred MRTR path becomes buildable; nothing else changes |
| A4 | Browser Run's Chromium supports CDP `Fetch.requestPaused` / `continueRequest` and `Network.setCookies` | **Verified true [test] 2026-11-24**: `Fetch.requestPaused` / `Fetch.continueRequest` adding a header was seen on the wire, and `Network.setCookies` / `Storage.setCookies` with `httpOnly` worked, hidden from `document.cookie` (`docs/spikes/2026-11-24-passkey-browser-signin.md`). No command was refused. True when written: no per-domain list found; only a general statement that CDP exposes "all domains" | Phase 5 (browser provider) blocked; fall back to `setExtraHTTPHeaders` scoped by navigation, which is weaker (not per-request-host) and would need its own review |
| A5 | Kitesurf's `Fetch` support | Not needed: Kitesurf is documented as unsuitable for authenticated sessions **[doc]** | — |
| A6 | 1Password JS SDK cannot run on Workers | **[doc]** for 0.5.0 (Node-only loader). A future build could change this | Connect remains valid either way |
| A7 | 1Password Connect runs in Cloudflare Containers (two processes, shared volume, credentials file), with its Durable Object declared by the vault Worker | **Verified [test]** 2026-11-27 (`spikes/a7-connect-container/README.md`): one image runs connect-api and connect-sync under a supervisor, credentials as base64 `OP_SESSION` (no file, no volume), `durable_object` scheduling policy; no public URL serves it (all paths 404 with the real token); the unchanged adapter reads the dummy item through `env.CONNECT.getByName()` (hash matches). Disk is ephemeral: cold start 4.2–5.8 s (full re-sync), so the adapter's first call after idle timed out (4000 ms) and was `unavailable`. **Fix as built** (vault-backend plan C6, C7, R27, R29): readiness is its own step after the caller is authenticated and before the grant is consumed (start, `/heartbeat`, then, while waiting for `/health` ready, a priming `GET /v1/vaults` with the slot's token, all within 6.5 s (less on the device route, §5.10); the Durable Object forwards one accepted priming per start, bounded at 4000 ms, and keeps its response; the device route primes with the first slot it built for the tenant, an availability matter only), a timeout answers `unavailable` before any grant is spent, and after a cold start one `unavailable` adapter call is retried once; the adapter's 4000 ms limit is unchanged. The image check against the dev Connect server (2026-11-27) found that Connect does not sync until a request carries a valid token (`sync=TOKEN_NEEDED`), which is why readiness carries the token. The `CONNECT` port accepts a Durable Object namespace (`getByName("connect")`) or a fetcher (the fake, in tests). Cost bounded by one instance (§5.10). Phase B (`docs/runbooks/vault-connect-dev.md`) measures it on `vault-dev` | Host Connect elsewhere and reach it from the vault Worker by Tunnel or Workers VPC |
| A8 | Service account and Connect token facts: vault-level scope only, immutable vault set, token expiry options, rate limits, built-in vaults excluded | **[snippet]** 1Password's documentation was not read directly | Re-read before phase 3; the per-user-vault design holds under any of them, the token rotation runbook may change |
| A9 | 1Password's agent features do not release raw values | **[snippet]**; and a `credential-broker-dev-preview` SDK tag exists with unknown semantics | Re-assess in phase 3; could replace part of §5.10 |
| A10 | Service-account or Connect reads appear in 1Password's item-usage events | **[unverified]** | No independent audit trail from 1Password; ours stands alone |
| A11 | `@simplewebauthn/server` 14.1.0 runs on workerd | **Verified true [test]**, phase-0 spike: all four entry points in workerd, no compatibility flags; about 130 KiB gzip (§5.8). Findings: `docs/spikes/2026-11-20-phase-0.md` | Hand-written verifier (§5.8); not needed |
| A12 | WebAuthn works inside an installed Home Screen web app on iOS and Android | **Android: verified true [device 2026-11-23]**: register and assert (UV=true) in the installed app, and approve-with-passkey after a notification tap (a5, a6); a passkey synced through 1Password works across devices. Tab on Android (a2) not run. **iOS: unverified, deferred** (no iPhone; i2, i3, i6, i7, i13), one forum report of failures on iOS 18.6. Findings: `docs/spikes/2026-11-20-phase-0.md` | The notification opens the approval URL in the browser instead of the installed app on that platform; push still needs the installed app on iOS |
| A13 | Access sign-in (IdP redirects) completes inside an installed web app | **Android and desktop Chrome: verified true [device 2026-11-23]** (a1, a4); Android installed apps share Chrome's cookie jar, so no second sign-in arises. **iOS: unverified, deferred** (i1, i5): the separate cookie store is the real risk | Same mitigation as A12 |
| A14 | Browsers actually send cookies on service worker update and manifest fetches as the HTML spec says | **Verified [device 2026-11-23]**, Chrome on Android and macOS: `/sw.js` and page icon fetches **carry** the Access cookie; the manifest and the launcher's 512 px icon fetch do not. The bypass application is needed, and with it `/sw.js` loaded on every request. iOS not observed | Irrelevant once the bypass application covers those paths |
| A15 | `notificationclick` → `clients.openWindow` works in iOS web apps | **Android: verified true [device 2026-11-23]**: a tap opened `/approve/<id>` in the installed app (a6). **iOS: unverified, deferred** (i11 via `openWindow`, i12 via declarative `navigate`) | Declarative `navigate` covers iOS 18.4+; older iOS is a known gap |
| A16 | Apple's push service accepts `aes128gcm` from this sender | **[doc]** for the protocol requirements; sender reproduces the RFC 8291 vector byte for byte **[test]**; end to end **unverified, deferred** (no iPhone; i8–i10) | Live check on a borrowed iPhone before any user approves from iOS; phase 1 and 2 are proven on Android |
| A17 | Android Chrome and desktop Chrome/Edge Web Push support | **Android: verified true [device 2026-11-23]**: FCM 201, delivered and shown, service-worker and declarative-shaped payloads (a6). Desktop Chrome on macOS: delivered to the service worker; not seen on screen, attributed to the OS notification setting | Live check with the device kit; desktop in phase 1 |
| A18 | Universal SSL covers `approve-<tenant>.<domain>` but not a nested wildcard | **[unverified]** | Naming changes or an advanced certificate is ordered |
| A19 | `ctx.access` could replace manual JWT verification | **[unverified]** Its limits with service bindings and static assets were not read | Manual verification is what the design uses |
| A20 | Access `sub` is stable for a user | **[doc]**: per email per account, and changes on remove and re-add | Handled: the link breaks and an admin relinks |
| A21 | A staged file exposes a content digest without decryption | **[unverified]** Not checked in `staging/` | Pin the row version (R13) |
| A22 | The `McpAgent` session object's eviction behaviour (hibernatable or not) under streamable HTTP (first caller) | **[unverified]** | Design treats memory loss as normal either way (§5.10) |
| A23 | Rate Limiting binding namespace ids and Secrets Store status | **[doc]** for syntax; Secrets Store still labelled beta | Secrets stay as per-Worker secrets |
| A24 | The existing tenancy model to match | **[code]** shows tenant = deployment, user = principal, no roles or directory, which is less than a multi-tenant service needs | §3.1 states what is reused and what is new |
| A25 | Worker-compatible authentication for Vault (AppRole or JWT login), Google (service-account JWT exchange) and Azure (client credentials) | **[unverified]** From general knowledge; the auth pages were not read. AWS SigV4 needs only HMAC-SHA-256 **[doc]** | A connector for that vault needs its auth confirmed first; the contract already lets an adapter own a token lifecycle |
| A26 | AWS `ListSecrets` cannot be restricted per user; Google and Azure read auditing is opt-in | **[unverified]** | Only the capability values an adapter declares would change |
| A27 | Bitwarden Secrets Manager, Keeper, Doppler, Infisical, Akeyless and CyberArk fit or break rule 1 as described | **[unverified]** From memory only | Check each before promising a connector |
| A28 | A given tenant identity provider supports CIBA poll mode, rich authorisation details, and a binding message long enough for the action description | **[unverified]** Varies by product and plan; nothing was checked. Only relevant to future work (§5.12) | That tenant stays on `site-passkey`; a shorter binding message falls back to a truncated description plus the approval reference |
| A29 | A service-binding chain (consumer → vault Worker → approvals Worker, then vault Worker → vault) completes within the consumer's time budget, and `ctx.props` is delivered on each hop as documented | Single-hop `ctx.props` is **[doc]**. **Verified [live] 2026-11-24 against the fake Connect** (`docs/runbooks/phase-3-release-check.md` §4): p95 list + p95 refused release 73 ms (budget 1500), one approved release 265 ms (budget 3000), props evidence on each hop. **To be re-measured in phase B** with the real Connect in its Container (`docs/runbooks/vault-connect-dev.md` §6.5): a warm leg adds Connect's own time; a cold start adds up to 6.5 s of readiness before the verifier, which the 3 s budget does not cover and C8's pre-warm by `listEntries` is meant to hide | Phase 3 measured it; if too slow, `verifyForRelease` and the vault fetch run in parallel with the value discarded on a refusal, which changes no check |
| A30 | A Worker with no route and no custom domain, `workers_dev` and `preview_urls` off, is reachable only through service bindings | **[doc]** for named entrypoints; the default `fetch` with no route not re-read. Since phase 4b the vault Worker has one zone route in dev (`<host>/device/v1/release`), relying on a route taking precedence over another Worker's custom domain on the same host **[doc]**, which the phase-4b runbook checks live | The default handler answers only `POST /device/v1/release` on a host `DEVICE_RELEASE` names, and only after `verifyDeviceRelease`; on that host other paths get 404 and the release path's HTTP errors (405, 400, 413), and every other host gets 404 regardless (§2.1) |
| A31 | A Secure Enclave key in a keychain access group can be used only by binaries signed with that Team ID and entitlement, and a command-line tool can hold the entitlement only inside an app bundle with a provisioning profile | **[verified 2026-11-27]** `spikes/secure-enclave` stage 1: only the profiled bundle's main executable can hold the access-group entitlement (bare CLI and a second executable in the bundle: AMFI -413); unentitled binaries cannot see the key | Built: `pp-agent` (2026-11-27, §5.13) holds the key inside its profiled app bundle. The team's wildcard development profile lets any bundle the Apple Development identity signs declare the group, so that identity is the boundary (key-class review §1) |
| A32 | An unattended Enclave key (no user-presence flag) is usable over XPC by a launch agent while the screen is locked | **[verified 2026-11-27]** `spikes/secure-enclave`: over XPC from a launchd agent, 28/28 signatures while locked with an after-first-unlock key; a when-unlocked key fails (`-25308`), so the after-first-unlock fallback (and its review) is required | If not, remote use is blocked whenever the laptop locks; the fallback is a key usable "after first unlock", which needs its own review. Review: `docs/plans/2026-11-27-pp-agent-key-class-review.md`; the manual locked-screen check on the real agent is in `docs/runbooks/pp-agent.md` §6 |
| A33 | Masking released values in a child's output catches the forms a tool prints (raw, quoted, base64 or URL-encoded) | **Verified [test] 2026-11-24** for raw, JSON-escaped, base64/base64url (three alignments), URL-encoded and hex, also trimmed, LF↔CRLF and per-line variants; streaming (split reads, overlapping, prefix and contained values): recall 20 000/20 000 planted, 0 false positives in 3 GiB, 136–182 MB/s with 10–25 values; `op run` masks raw values only. Output ending in a prefix of a form waits for the next write (no timer). Residuals (stdout/stderr split, other transforms, partial prints, unaligned base64 edges, files and network) in `docs/spikes/2026-11-24-a33-masking.md` | Mask the common encodings too; residual R17 already assumes masking is best-effort |
| A34 | Windows CNG's Platform Crypto Provider creates non-exportable TPM-held P-256 signing keys usable without a PIN or Windows Hello prompt | **[unverified]** General knowledge; not re-read | The Windows client is `software` level until shown otherwise |
| A35 | A TPM key's certification (TPM2_Certify against the endorsement key) can be checked by the approvals Worker well enough to trust a reported `tpm` level | **[unverified]** Needs the TPM vendor's EK certificate chain | Without it, `tpm` rests on the client's report and the owner's confirmation, as on macOS; only `attested` policies are affected |
| A36 | On an MDM-enrolled Mac with Apple silicon (macOS 14 or later), Managed Device Attestation (an ACME payload with `Attest` set, `device-attest-01`) creates a P-256/384 key that the Secure Enclave protects. Apple's attestation servers issue a leaf and an intermediate certificate for it, rooted in the Apple Enterprise Attestation Root CA. The leaf carries the serial number (OID `1.2.840.113635.100.8.9.1`), the UDID (`…8.9.2`), the OS and sepOS versions (`…8.10.1`, `…8.10.2`), a freshness value (`…8.11.1`, the SHA-256 of the ACME token) and, on a Mac, the SIP, secure boot and kext states (`…8.13.1`–`.3`). Under User Enrollment the serial and UDID are left out. The organisation's ACME server checks the chain and then issues its own certificate | **Verified [doc] 2026-11-26**: Apple Platform Security guide "Managed Device Attestation" (support.apple.com/guide/security/sec8a37b4cb2), the Deployment guide page dep28afbde6a, and the `ACMECertificate` reference. T1 and older Intel Macs are not supported. **Unverified:** whether a third-party binary can sign with that identity. The documented consumers are system payloads (802.1X, VPN, Exchange, Kerberos, MDM), referenced by `PayloadUUID`, and the attestation names no app. App Attest is no alternative: `isSupported` is false on every Mac | An attested Mac level would need MDM plus the organisation's ACME/CA. It would prove "hardware-bound key on device X", comparable to `tpm`, not `enclave-app-bound`. Personal Macs keep the unattested level |

---

## 11. Phased implementation plan

Each phase ends deployable on `-dev` with its tests green, and each is
planned in its own `docs/plans/` file in the house TDD style (failing test
first, for every change). Phases 2 and 4 are work in caller repositories;
they are listed here because Papers Please's phases are proven by them.

**Order, and what becomes usable when** (decided 2026-11-20). The order is chosen so the owner's most-felt needs arrive first and each step can be the last for a while. Credit figures are the 2026-11-20 estimate (Opus implementers, Mythos only for security review; a week is about 100M credits), cumulative:

| After | Usable | Cumulative credits |
|---|---|---|
| Scaffold run guard (ships on its own, codemode-mcp) | Safer gated runs on today's form path: later writes stop, and the model is told what already ran | ~5M |
| Phase 1 | Nothing yet (no callers); a test approval on the phone | ~60M |
| Phase 2 | Gated operations work from Claude.ai, Cowork and unattended sessions, approved by passkey on the phone | ~85M |
| Phase 3 | Nothing new on its own (no consumer for secrets yet) | ~115M |
| Phase 4 (`pp`, macOS) | `pp run -- <command>` with vault secrets, approved from the phone | ~150M |
| Phase 5 (browser provider) | Signed-in browsing with vault credentials | ~175M |

Phase 2 and phase 4 are natural stopping points.

**Phase 0 — Spikes (throwaway, a few days).** Answer the assumptions that
could change the design: A3 (error passthrough, in the scaffold), A11
(WebAuthn library on workerd), A12/A13 (passkey and Access inside installed
apps, on real devices), A16 (push to an iPhone). Outcome: a short findings
note; this document is amended if any answer is "no".

*Status 2026-11-20.* Done without devices: A3 **no**, so URL mode is dropped
(D19); A11 **yes**, no flags (§5.8); the push sender reproduces the RFC 8291
vector (§5.6). Findings: `docs/spikes/2026-11-20-phase-0.md`, and the A3 note in `codemode-mcp`. *Status 2026-11-23.* Device checks on Android (Chrome 158, Android 10) and
desktop Chrome: A12, A13, A15 and A17 **yes** on Android, in the installed
app, behind Access; A14 confirms the bypass application is needed. No answer
was "no", so the design stands. **iOS (A12, A13, A15, A16) is deferred**: no
iPhone was available. Phases 1 and 2 are proven with Android as the approving
device; an iPhone check (`spikes/device-kit/RUNBOOK.md`, i1–i13) is needed
before any user approves from iOS. The spike branch is merged to `main`;
the kit Worker and its Access applications are deleted.

**Phase 1 — Approvals Worker, no callers, no secrets.**

1. Repository skeleton: `packages/contract` (`ProviderApi` types,
   `APPROVAL_CONTRACT`, the three adapter interfaces); `packages/approval`;
   `apps/approvals` with `-dev`; `infra/modules/approvals`.
2. `TenantDO`: directory, links, policy, audit with hash chain.
3. `UserDO`: approvals, nonces, grants, state machine, alarm, limits. The
   transition takes a `Decision` from a `DecisionChannel` (§5.12).
4. Site: the `BrowserIdentity` interface and its Access adapter (§3.7), tenant resolution, pages, CSRF, CSP. The static check P9 is in place from the first commit so coupling cannot creep in.
5. Passkeys: bootstrap, tickets, registration, assertion, `/devices`.
6. Web Push: sender, subscriptions, service worker, bypass application.
7. `/grants`, `/admin`.
8. Attack suite groups I, Y, P, E, F, O against a stub caller.

   Exit: an approval created by a test RPC client can be approved on a phone
   in `approvals-dev`, with every isolation test green; `@papers-please/contract`
   0.x published. Up to 0.3.0 it went privately to GitHub Packages under the repository owner's scope (GitHub's npm registry requires that scope); that channel is retired. From 0.5.0 it is published publicly to npmjs as `@papers-please/contract`, from the public repository.

*Status 2026-12-08.* Done. Merged as PR #1 (2026-11-23); the dev exit passed on Android on 2026-11-24 (`docs/runbooks/phase-1-phone-check.md` §6). Production approvals for the first tenant were brought up on 2026-11-27 (`docs/runbooks/prod-approvals-bringup.md`). The contract was last published to GitHub Packages as 0.3.0; the workspace is at 0.5.0, unpublished; 0.5.0 is to be the first npmjs release, made with the first public release.

**Phase 2 — First caller: the Codemode scaffold** (in `codemode-mcp`;
planned and specified in its integration design). `codemode-mcp` consumes the contract as a pinned tarball in its `vendor/`, taken from the GitHub Packages release, so its public mirror never needs a private registry (its integration design, Q1). Moving to the public npmjs package later replaces the vendored tarball; imports do not change. The scaffold-side gate,
digests, replay, `await_approval`, per-run cap, docs, the no-binding
guarantee and caller tests C1–C8; enabled first on `gmail-dev`, then the
Optical re-classifications (`regenerateCalendarFeedSecret`, `deleteTask`)
as the proof.

   Exit: Gmail bulk delete approved from Claude.ai on dev, end to end.

*Status 2026-12-08.* Done, with one change: the Optical re-classifications were not made. Optical delegated callers name the owner in a header, and headers are in neither digest nor the approval display, so gating those operations would lock delegated callers out (`providers/optical/src/surface-review.ts` in `codemode-mcp`); Optical deployments are not bound. The gate merged as `codemode-mcp` PR #80 (2026-11-25) and the dev exit passed. Gmail and Xero are bound in dev and production (`codemode-mcp` PRs #82, #83). Since then the scaffold sends structured displays for the redesigned approval page: Gmail sender groups and Xero cards (`codemode-mcp` #86, #87), and Xero invoice approval and payments behind an approval (#89, in production 2026-12-04).

**Phase 3 — Vault Worker.**

1. Contract: `ConsumerApi`, `GrantVerifierApi`, `VAULT_CONTRACT` in
   `packages/contract`.
2. Approvals Worker: `GrantVerifierApi`, `VERIFIERS` registry, `releaseRef`
   on grants, release window and once-release marking.
3. `packages/vault` and `apps/vault` with `-dev`: `CONSUMERS` and `SCOPES`
   registries, `ConsumerApi`, no storage, logging bans.
4. `VaultProvider` contract battery (§5.11) and the 1Password Connect
   adapter; hosting decision (A7); per-user vaults and token slots; URL
   index and matching.
5. Measure the binding chain (A29).
6. Suite groups S (S2, S4, S5, S8–S22) and C10 with a fake Connect; O3.

   Exit: a stub consumer releases a test secret after approval, every leak
   and verifier test is green, and no vault credential exists outside
   `apps/vault`.

*Status 2026-12-08.* Done. Merged as PR #2 (2026-11-24); the dev exit passed against the fake Connect on 2026-11-24 (`docs/runbooks/phase-3-release-check.md` §4), and contract 0.2.0 was published then. The real backend is the Container step below. No Worker consumer exists yet: in production only `pp` releases (`CONSUMERS` is `"{}"`).

**Phase 4 — `pp` command-line caller, macOS (after phase 3; before the browser provider).** macOS only; Windows and Linux are designed in §5.13 and planned for a later phase (below). `DeviceApi` with RFC 9421 verification and nonce store; `device` rows, `/devices` enrolment by user code; the signed `pp-agent` helper (Secure Enclave key, XPC, caller signature check) and the `pp` client (env-file mapping, wait-then-redeem, HPKE unwrap, masking) and the `ContextProvider` interface with the git provider; vault Worker `release` for device callers; policy defaults of §5.13; spike A31–A33 first on a real Mac. Exit: from a remotely driven session, `pp run -- wrangler deploy` on the owner's laptop is approved on the phone and deploys with the token never on disk.

*Status 2026-11-24.* Split in two. Phase 4a (`docs/plans/2026-11-24-phase-4a-pp-client.md`) built the client in `clients/pp` with a software key, its wire protocol `clients/pp/PROTOCOL.md` and test vectors. Phase 4b (`docs/plans/2026-11-24-phase-4b-device-api.md`) built the server side: the `DeviceApi`, nonce stores, `device` rows, `/devices` enrolment, device policy, the vault Worker's `release` route, the `/device/v1/*` Access bypass and the device vars, proven locally with chain and attack suites; the dev upgrade script and runbook are written for the owner to run with a real `pp` (`software` key, dev tenant minimum lowered to `software`). Still open: `pp-agent`, the Secure Enclave key and spikes A31, A32, hardened-runtime signing of `pp`, and so the full exit above; production keeps the device vars at `"{}"` and the vault without a route.

*Status 2026-11-27.* `pp-agent` (`docs/plans/2026-11-27-pp-agent.md`) built the macOS helper `PPAgent.app` (Apple Development signed, macOS 14 or later) and the Secure Enclave key: `pp enrol --key=enclave` enrols a Mac at `enclave-app-bound`, and `pp` signs every `DeviceApi` request except `hello` through the agent over XPC (§5.13, "pp-agent"). Spikes A31 and A32 are verified, and the after-first-unlock key class has its review (`docs/plans/2026-11-27-pp-agent-key-class-review.md`). The signed integration run (`clients/pp-agent/scripts/integration.sh`) passed all 13 checks (1–9, 10a, 10b, 11, 12) once, against the **test** identity (`PPAgentTest.app`, `dev.papers-please.pp-agent.test`): the signed app's entitlements; ad hoc, wrong-identifier and `get-task-allow` callers refused; the key created over XPC, and a second create refused; `self-test`; a signature that verifies under `pp-sign` and the server's `verifyDeviceRequest`; the key invisible to an unentitled binary (-25300); ad hoc and team-signed impostor agents refused by `pp`; off-profile bases (`created` an hour ahead, `@method` `GET`) refused by the agent; and environment redirection not changing the agent's identity. Still open: Developer ID signing, notarisation and the hardened-runtime release of `pp` (PROTOCOL §16); the manual locked-screen check on the real agent and a real enrolment of this Mac at `enclave-app-bound` against dev (`docs/runbooks/pp-agent.md` §5, §6); `pp` from an `ssh` session (expected not to reach the agent, unverified); and so the full exit above.

*Status 2026-12-08.* Built and in use. The `pp-agent` runbook's real-Mac checks, the locked-screen check and an enrolment at `enclave-app-bound` against dev included, passed on 2026-12-02 (`docs/runbooks/pp-agent.md`). The same Mac was enrolled against production on 2026-12-03 (`docs/runbooks/vault-prod-bringup.md`). `PPAgent.app` and `pp` are Developer ID signed and notarised, with the app stapled, by `scripts/release/pp-macos.sh` (PR #39; release from `3c4a11d`, 2026-12-04). `pp run` has released production vault entries, for example a token for a `git push`. Still unverified: `pp` from an `ssh` session. The exit's exact `pp run -- wrangler deploy` from a remotely driven session is not recorded.

**Container step — 1Password Connect in a Cloudflare Container (after phase 4b; before any real secret).** The step phase 3 deferred (P3 E4–E6, Q27; `docs/runbooks/phase-3-exit-checklist.md`, "Pending for the Container step"), planned in `docs/plans/2026-11-27-vault-backend.md`. Dev first (its phases A and B), then production with the device API (phases C and D).

1. The image (`apps/vault/container/`: both Connect processes in one image, every `FROM` digest-pinned), its Docker check, and the digest reference in the vault config (§5.10, §8.2).
2. The `ConnectContainer` Durable Object in `apps/vault`: forwards only the item paths and the priming request; stores nothing; one instance per environment.
3. The `CONNECT` port and credentialed readiness on both release paths and `listEntries`, after authentication and before the grant is consumed; the device route's read-only `checkDeviceRequest` pre-check on the approvals Worker (contract 0.4.0); one retry after a cold start; `connect` and `readyMs` on the audit lines.
4. The amended guards (P3 V1, V8, V13; S-leaks), the config tests, and an attack suite on the Container's boundaries.
5. The dev upgrade script (`scripts/upgrade/vault-connect-dev.sh`) and runbooks (`docs/runbooks/vault-connect-dev.md`, `connect-rotation.md`); the phase-3 script's fake-token steps refuse.

   Exit (dev, phase B; `docs/runbooks/vault-connect-dev-exit-checklist.md`): the image is pushed and its reference committed; five cold and five warm runs are recorded and no cold run spent a grant (a ready timeout answered `unavailable`, then `ok` on the same approval, counts); one consumer release and one `pp` release of the dev dummy item through the real Connect match `op read` of the same field by SHA-256; the exposure checks pass and the container logs carry no title or value; P3 E5, A8, A9 and A10 are recorded (the `lite` trial moves to a later card); `vault-fake-connect-dev` is deleted and the day's cost is read from the Containers usage. Production enablement has its own entry, next.

*Status 2026-12-08.* Done: phase A merged as PR #22 (2026-11-28), and the dev exit (phase B) passed on 2026-11-29 (`docs/runbooks/vault-connect-dev-exit-checklist.md`; PRs #23–#28). Its one open item, publishing contract 0.4.0, was deferred by the owner. `vault-dev` stays up on the real Connect.

**Production enablement — the device API and the Container in `vault` (vault-backend plan phases C and D; after the Container step's dev exit and `pp-agent`).** Planned in `docs/plans/2026-11-27-vault-backend.md` (C19–C21; the owner's decisions in its §15).

1. Infra: the prod tenant gets the `/device/v1/*` Access bypass, and its host joins the D55 rate-limit rule (§8.3; U2, C20).
2. Approvals: prod `VERIFIERS` registers `vault` for the prod tenant, committed; `DEVICE_SERVER_KEYS` stays `"{}"` in the file and is passed by the upgrade script (C20). Deployed before the vault (§8.4 rule 1).
3. Vault: the top level gets the same container application as dev, with its own image pin (an image dev soaked; R60), and the zone route for `/device/v1/release` on the prod host (§8.2, C19). `CONSUMERS` and `SCOPES` stay `"{}"`: only `pp` releases in prod. `DEVICE_RELEASE` and `DEVICE_SCOPES` are committed `"{}"` and passed by the script, so a deploy without it turns `pp` off (404). Prod has its own Connect server, token and 1Password vault, freshly issued and never shared with dev (U4, U6); the token lives 90 days (U5); the vault holds one low-risk entry to start (U1).
4. The prod upgrade script (`scripts/upgrade/vault-prod.sh`), its runbook (`docs/runbooks/vault-prod-bringup.md`) and an attack suite for the prod shape.

   Accepted for the prod tenant (U7): R15 (4b D56), the filling of pending-enrolment slots (4b D60(a)/D62(a)) and a stolen device key using up the approval budget (4b D63(b)/D64(g)(2)). Prod keeps its `tpm` minimum, so the first prod `pp` use is with `pp-agent` and its Secure Enclave key (U3). A billing notification watches the §6 cost ceiling of the plan (U8).

   Exit (prod, phase D): one `pp` release of a real entry against prod matches by hash, the token's expiry is in `docs/runbooks/connect-rotation.md`, and the first week's usage is under the plan's §6 ceiling.

*Status 2026-12-08.* Phase C merged as PRs #30–#32 (2026-11-29). Phase D brought production up on 2026-12-03 (`docs/runbooks/vault-prod-bringup.md`, Results): the `pp` release matched by hash, and the token's expiry (2027-03-04) is recorded. Still open: confirming the expiry reminder, and the first-week usage check (due 2026-12-10).

**Phase 5 — Browser provider** (a consumer on the scaffold; its own design; last, and optional until signed-in browsing is wanted).

*Status 2026-12-19.* Built as a consumer in the Codemode scaffold (codemode-mcp), not in this repository; its design and plans live there. Papers Please's side is configuration: `browser-dev` is a provider and vault consumer on dev (papers-please #49), and `browser` a provider on the production approvals Worker, with its vault consumer entry deployed only when the prod vault script is given its principal (#50, 2026-12-09; runbook `vault-prod-bringup.md` §3.3). The CDP check (item 1) passed in the 2026-11-24 spike (A4).

1. Confirm CDP `Fetch` on Browser Run (A4) before anything else. Done 2026-11-24.
2. Provider with typed tools only; in-memory holder with leases; purge
   paths; `scrub`; header and cookie injectors; redirect handling; action
   limits; no screenshot under a live grant.
3. Consumer suite S1, S3, S6, S7 (and S2, S8 on the consumer side); live
   ladder against a test site that echoes headers.
4. Release request obligation (phase-3 plan item 76, confirmed by the owner):
   the consumer shows `release.ref` and `release.version` in the approval
   dialog and includes both in its `requestDigest`. The approvals Worker
   binds only `releaseRef`, which it compares for equality. Since item 110
   it also stores the plain ref and version, but only to show them on the
   owner's approval page; they are not bound into anything it verifies.
   So nothing on the approvals side can check that the consumer's dialog
   named that entry, and the consumer obligation stands.

**Standing approvals** (D21, §5.14; plan
`docs/plans/2026-12-08-standing-approvals.md`). Independent of phase 5.
Policy `standing` section; matcher, spec and digest (`re2js`); the store,
schema step 5, audit lines and alarm expiry; the approval challenge v2 and
the standing challenge; the use path; the approval page's timed option;
`/grants` and the admin revoke-all; notifications; attack group ST.

*Status 2026-12-19.* Every plan card built (C, B1, B2, D1, D2, E, H, F1,
G1, A, F2, I, and G2's Bombadil invariants for both pages), with the
code-review gate's fixes (SA-R43, SA-R44), and merged to `main` as
papers-please #58 (2026-12-10); in v0.5.0. Extended since to site release
sets (#73) and SSH signing (#78). `standing.enabled` is off by default. Rollout notes:

- Deploy the feature all at once, never gradually. An older tenant object
  refuses the append of an event name it does not know, so a `standing.*`
  outbox row it refuses is parked for good (not retried; later rows are not
  blocked; backlog B-SA10), and an admin revoke-all under version skew
  commits but loses its `standing.revoked-all` chain row, leaving an
  `AUDIT` line with `code: "unavailable"`. After any rollback, look for
  `audit.forward-refused`.
- Schema step 5 must not be deployed anywhere in an earlier form than the
  one merged (its `revokedBy` check was amended in place).
- On dev, `standing.minAssurance` must be lowered beside
  `device.minAssurance` for a software key (SA-R19).

**Site release sets and the live-hosts cap** (papers-please #70; plan
`docs/plans/2026-12-13-provider-release-set.md`; §4.2, §5.10). Contract
0.6.0: the `SiteReleaseApprovalRequest` union, the set ref, the
`release-set` feature, `ConsumerApi.releaseSet`,
`GrantVerifierApi.verifySiteRelease` and the refusal code
`too_many_live_hosts`; the approvals Worker's public-suffix list, policy
limit, schema step 6, set validation, create, decide, page and verify; the
vault's `releaseSet`. The dependent consumer work is codemode-mcp #100.

*Status 2026-12-19.* Built (cards RS-01 to RS-13: RS-01 to RS-11, the
approvals PoCs and integration test RS-12, and the vault PoC RS-13) and
merged to `main` as papers-please #71 (2026-12-14); contract 0.6.0.
Standing approvals for a set followed as #73 (2026-12-14). Deploy the vault
before approvals (§8.4). Backlog in the plan's §10: an early cap refusal at
create, a cap on device releases, a public-suffix list refresh script,
the vault's fail-open audit sink, a deny cool-down shared between a set
and a single release, and an upper bound on the device set ref's entries.

**SSH signing with `pp`** (papers-please #46; plan
`docs/plans/2026-11-29-pp-ssh-agent.md`; §5.10 "SSH signing", §5.13;
PROTOCOL §6.4, §13.10, §13.11, §14.4). `pp ssh-agent` and `pp ssh-sign`
with keys that stay in the vault; the `sign` matcher kind for standing
approvals; tenant policy `sign` (off by default); contract 0.7.0,
`VAULT_CONTRACT` 3.

*Status 2026-12-19.* Merged to `main` as papers-please #78 (2026-12-16),
with `pp-agent` signing the new targets (#80) and the key's vault title on
the page (#81, #82). Deploy the approvals Worker before the vault Worker.

**Unmasked output** (papers-please #77; §5.13, §15; PROTOCOL §6.1, §6.2,
§8.2, §14.1, §15). `pp run --no-masking`, bound into `requestDigest`,
shown, matched exactly by standing approvals, and allowed only for entries
tenant policy `device.noMasking` lists.

*Status 2026-12-19.* Merged to `main` as papers-please #79 (2026-12-17);
`DEVICE_CONTRACT` 2 with `minContract` 1.

**Script review and stated intent** (proposed 2026-12-19;
`docs/specs/2026-12-19-script-review-and-intent-design.md`). Not built.

**Future work and deferred options (not planned, recorded so they are not
rediscovered).**

- **Standing approvals, version 2.** Power users: admins enable regex
  matchers, or configured standing approvals as a whole, for chosen users
  only (R-S3). An explicit `approved` status in `RequestResult` (a contract
  bump) to save the first `getApproval`. Provider Display facts as
  conditions, as `pp` context facts are.

- **`pp` on Windows and Linux (future phase).** Designed in §5.13 (TPM 2.0 keys, assurance levels): a Windows service holding a CNG Platform Crypto Provider key, and a Linux daemon using `tpm2-tss`, both at the `tpm` level, with a `software` fallback where there is no TPM. Built after the macOS client has been in use; check A34 and A35 first. The client codebase is portable from phase 4 so this phase adds platform modules only.
- **Retention and log management for history and the audit chain (future phase).** Every grant use writes a history row (kept 400 days) and a tenant audit-chain row (no retention today), with no cap on redeems of a live reusable grant (phase-3 plan items 105 and 108). The owner chose retention and log management over a redeem cap: a tenant policy for chain retention or archival, with the chain's `prevHash` continuity preserved across a cut.
- Reverse revocation channel (approvals Worker calls the consumer) for
  instant purge.
- The vault Worker verifying the approval assertion itself rather than
  trusting `verifyForRelease`, to close R15. Dropped for the prod tenant
  (vault-backend plan §15, U7): if high-value secrets are ever to be
  released through `pp`, the first move is a separate Cloudflare account for
  the vault (R15).
- Callers in another Cloudflare account, over HTTP with request signing.
- **Enterprise adapters (future work).** The in-house OAuth or
  passkey-first `BrowserIdentity` adapter (§3.7), built when a tenant's
  size makes Access cost matter; and the CIBA `DecisionChannel` (§5.12),
  built when a tenant with a CIBA-capable identity provider needs it. Both
  seams are phase 1 requirements; neither adapter is planned.
- 2026-07-28 MRTR path. Blocked on upstream: `@cloudflare/codemode` and
  `agents` must support the revision before the first caller can use it
  (§6.3). Not something to do ahead of them.
- Additional notifiers (Pushover, private ntfy with per-user credentials).

---

## 12. Considered and rejected

Alternatives that were weighed and not taken, with the reason, so they are
not proposed again without new information. Deferred work (wanted, not yet
scheduled) is in §11, not here.

| Alternative | Rejected because | Would be reopened by |
|---|---|---|
| **Resume instead of replay**: on approval, the host executes the stored request and `await_approval` returns the result | The request body, possibly with staged files, would have to be stored between request and decision, and executed outside the sandbox run that produced it. Replay keeps "inspected = approved = sent" with nothing stored (D2) | A class of unattended session that cannot re-send a request |
| **A new OAuth scope to gate approval-requiring operations** | MCP scope is unenforced by design in the scaffold, and upstream scopes must match each upstream's allow-list exactly; a new scope would couple provider and Papers Please deploys and risk `invalid_scope` (D9) | Nothing foreseeable |
| **Signed requests between providers and the approvals Worker** | The service binding's `ctx.props` is already unforgeable without deploy rights; a shared HMAC key would be a weaker secret guarding the same channel (§2.4) | Callers outside the account: met by the planned `pp` caller with per-device asymmetric keys (§5.13), never a shared key |
| **One Durable Object per tenant** | A single serialisation point for every user's approvals, and every user's credentials one bug apart (§3.4) | Nothing foreseeable |
| **One shared origin for all tenants** | Tenant isolation would rest on filters. Per-tenant origins put it in the Access audience, the passkey RP ID and the push scope (D4) | A single-tenant deployment, where it is the same thing |
| **Matching provider accounts to users by email by default** | It trusts every upstream to have verified the address, and Optical's email is optional. Available as an opt-in tenant policy (§3.3) | An upstream that attests `email_verified` |
| **Enrolment tied to a provider's first OAuth sign-in** | A provider Worker could then mint enrolment authority, so a compromised provider could enrol a passkey (§5.7) | Nothing foreseeable |
| **Plain concatenation of challenge fields** | Ambiguous at field boundaries; length prefixes cost nothing (§5.4) | Nothing |
| **The `web-push` npm package** | Depends on Node `crypto` and `https`; reports of it failing on Workers for iOS (§5.6) | An upstream release that states Workers support |
| **Per-tenant VAPID keys** | No added isolation, and private keys would have to live in Durable Object storage (§5.6). `vapidKeyId` on each subscription keeps the door open | A tenant that requires its own key for offboarding or compliance |
| **Third-party notification channels as the default** (chat webhooks, public ntfy topics) | Anyone who can post to the channel can spoof an approval notification (§5.6) | A channel with per-user sender authentication, behind the `Notifier` interface |
| **Workers Rate Limiting binding for per-user limits** | Counters are per-location and eventually consistent; fatigue limits need to be exact, so they are in `UserDO` (§2.2) | Nothing foreseeable |
| **The approvals Worker holds vault credentials and fetches the secret** | It would make the approval factor and the secret store one compromise (D8); a bug or compromise in the most exposed Worker (the one with a public site) would read every vault | Nothing foreseeable |
| **The consumer holds vault credentials and fetches the secret after redeeming a grant** (this design's first draft) | Every consumer Worker would hold vault credentials, and the only party checking that a release is allowed would be the one asking for it. A separate vault Worker keeps credentials in one place and checks the grant with the approvals Worker before reading (D17, §5.10) | A deployment with exactly one consumer and no other use for a vault Worker, where the extra hop buys nothing; even then the separation of the check is lost |
| **The approval module inside the scaffold repository** | Different product shape (multi-tenant directory, roles, passkeys, push, vault), a larger security surface than the scaffold's, and licence terms that should not follow the scaffold's Change Date. The scaffold depends only on the contract package (D18, §2.1) | Nothing foreseeable |
| **The 1Password JavaScript SDK inside the Worker** | Node-only loader and a 13.9 MB WebAssembly core; does not run on Workers (§5.10) | An SDK build for edge runtimes |
| **1Password's own human-approved fill** (Agentic Autofill, 1Password for Agents) | It fills forms and does not release raw cookie or header values (§5.10) | A release mode that returns values under approval |
| **Kitesurf as the browser engine** | Documented as stateless with no session reuse, so unsuitable for authenticated sessions (§5.10) | Session support in Kitesurf |
| **Browser Run Outbound Workers for header injection** | HTTP only and binding-only; HTTPS requests bypass them (§5.10) | HTTPS support |
| **A raw `evaluate` tool in the browser provider** | Page script can read whatever the site exposes, and its output cannot be bounded (§5.10) | An output filter that is shown to hold, and never while a credential grant is live |
| **URL-mode MCP elicitation as a delivery channel** (`channel: "url"`: no push, the caller hands the client the page URL by `-32042` or `elicitInput`) | It puts the prompt wherever the client runs, not on the approver's enrolled devices, which fails unattended, cloud and Cowork sessions; push is out of band from the client the model drives and reaches phone and laptop alike. The first caller's stack also loses a thrown `-32042` (A3). The page URL in `pending` covers the in-client case (§2.6, D19) | A caller whose users cannot enrol any device for push, or a caller stack that passes `-32042` through and has a client population that prefers it; `"url"` is reserved in the contract for this |
| **Hand-written WebAuthn verifier** | `@simplewebauthn/server` runs on workerd with no flags (A11, §5.8) | The library dropping workerd compatibility, or its bundle cost proving material at cold start |
| **Moving to `@modelcontextprotocol/server` 2.x ahead of upstream** to reach MCP 2026-07-28 | It would fork what `@cloudflare/codemode` owns (§6.3) | Upstream support, at which point it is an upgrade, not a fork |
| **Making the provider contract itself CIBA-conformant** | It runs over a service binding, where OAuth client registration and token issuance add nothing, and CIBA has no rule that the executed request must match the approved one byte for byte. CIBA is used where it fits: between the approvals Worker and a tenant's identity provider (§5.12) | Callers outside the Cloudflare account, for whom a CIBA-shaped HTTP entry point is the natural form (§11) |
| **Providers calling the tenant's identity provider directly for CIBA** | Every provider would hold an IAM client credential and reimplement identity mapping, limits and audit. One caller, the approvals Worker, keeps those in one place (§5.12) | Nothing foreseeable |
| **Letting the model write the action description** | The one line the user reads first would be attacker-influenced under prompt injection (§4.8) | Nothing |
| **Reusable grants across `pp` runs** instead of standing approvals | They would have to drop the `recipientKey` binding (each run's key is in `requestDigest` and `sessionRef`), so a release could reach a process that did not ask. Standing approvals reuse the decision and keep the grant per request (D21, §5.14) | Nothing foreseeable |
| **Standing approvals in tenant policy, written by admins** | An admin would then approve on a user's behalf, which §3.5 forbids. Policy sets ceilings only; the user creates each row with their own passkey | Nothing foreseeable |
| **JS `RegExp` with a timeout for configured matchers** | workerd has no regex timeout, and the string matched comes from the agent; an RE2 engine is linear time by construction (§5.14) | Nothing foreseeable |

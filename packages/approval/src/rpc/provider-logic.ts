// SPDX-License-Identifier: BUSL-1.1
/**
 * The ProviderApi logic (§2.4, §2.5, §3.2 step 1, §3.3, §4.2–§4.4). The
 * entrypoint class (P1-13) calls `createProviderApi(this.ctx.props, deps)`
 * and delegates each method; everything a caller can do is here.
 *
 * Caller identity (G5): every method first checks `ctx.props` against
 * `PROVIDERS` and `TENANTS` (`checkProps`); tenant, provider and deployment
 * come only from there, never from an argument. A mismatch, an unknown
 * deployment, a registry or tenant config that does not parse (G2), or a
 * contract outside the served range writes one `provider.registry-mismatch`
 * AUDIT line and throws (I7, O2). Props are re-checked on every call.
 *
 * Arguments are validated into fresh objects (`validate-request.ts`, I6).
 * The principal is resolved in the tenant's object; the user's object is
 * then asked with `(deployment, principal, sessionRef)`, so another
 * deployment's, principal's or session's approval or grant is simply absent
 * (G6). An unlinked principal gets `link_required` from `requestApproval`
 * and `not_found` / `{ ok: false }` / `valid: false` / nothing elsewhere,
 * without any user object being addressed.
 *
 * Release (§4.3, decision 103): `hello` announces `release` only when a
 * `VERIFIERS` entry serves the caller's tenant, and a request carrying
 * `release` for a tenant no entry serves is `invalid_request` before any
 * object is addressed. `VERIFIERS = "{}"` (prod) serves no tenant.
 * Credential release is at least passkey (P3-16): a release whose resolved
 * tier (`resolveTerms`: request tier and `minTier`, tenant policy) is below
 * 2 is `invalid_request` before a user object is addressed or a link code
 * is minted.
 *
 * Site release sets (#70 RS8, RS11): `hello` announces `release-set` with
 * `release`, under the same `servesTenant` rule. A request carrying
 * `releases` is refused like a `release` when the tenant is not served
 * (`release_not_served`) or its tier resolves below 2
 * (`release_tier_floor`), and is `invalid_request` unless it asks for a
 * `once` grant (a reusable set grant would multiply the live-host exposure).
 * A set with more entries than the tenant's `limits.liveReleasedHostsPerSession`
 * could never be released, so it is refused `invalid_request` with one
 * `release_set_over_cap` line once the policy is read, before an approval is
 * created, a link code minted or the owner notified (RS21, CR-PP finding 1).
 *
 * Tier 3 (Q12): a request asking for tier 3, or one the tenant policy raises
 * to 3 (or a matching `coApprover` rule), throws `unsupported_tier` before
 * anything is created; it is recorded as `approval.refused` in the user's
 * object (`recordTierRefusal`), or, for an unlinked principal, as an AUDIT
 * line only. No link code is minted for it.
 *
 * Errors (§6, G9): a refusal from a validator or a store is rethrown as a
 * fresh refusal with the same code; anything else becomes `unavailable`. No
 * other message, property or cause leaves this module.
 *
 * Script review (plan 2026-12-19 SR-D11, SR-D12, SR-D25): the tenant's
 * `review` section is resolved (null when it cannot be read) and passed to
 * the user object, which decides the review there. When
 * `review.requireIntent.provider` is on, a request whose capability the
 * section covers and whose `reason` is not a valid intent (`checkIntent`)
 * is `invalid_request` with one fixed-field `approval.refused` line, before
 * a link code is minted or a user object is asked.
 *
 * E5: the ports expose nothing that creates a ticket, credential, identity
 * or principal link, or user; link codes are the one thing a caller can
 * cause to exist in the tenant.
 */
import { checkIntent, RELEASE_FEATURE, RELEASE_SET_FEATURE } from "@papers-please/contract";
import type {
  ApprovalState,
  CancelApprovalArgs,
  CheckGrantArgs,
  GetApprovalArgs,
  GetApprovalResult,
  HelloResult,
  ProviderApi,
  RedeemGrantArgs,
  RedeemGrantResult,
  ReleaseGrantsArgs,
  ReportOutcomeArgs,
  RequestResult,
} from "@papers-please/contract";
import { auditLine, type AuditEntry } from "../audit/log-line";
import { MIN_CONTRACT, SERVED_CONTRACT, checkCallerProps, type CheckedProps } from "../config/providers";
import { servesTenant } from "../config/verifiers";
import { tenantBySlug } from "../config/tenants";
import { isDeploymentName, isTenantSlug } from "../naming";
import { activeUser, toDirectoryUser, type ResolvedUser } from "../tenant/directory";
import { liveHostsCapOf, resolveReviewPolicy, resolveStandingPolicy, resolveTerms, reviewCapabilityMatches, type ReviewPolicy, type StandingPolicy, type Terms } from "../tenant/policy";
import { LEASE_SECONDS } from "../user/grants";
import { isRefusal, refusal, refusalCodeOf, type ErrorCode } from "../util/errors";
import { isUserCode } from "../util/ids";
import type { ProviderDeps, UserPort } from "./ports";
import {
  validateCancelArgs,
  validateCheckArgs,
  validateGetArgs,
  validateOutcomeArgs,
  validateRedeemArgs,
  validateReleaseArgs,
  validateRequest,
} from "./validate-request";

/** The eight §4.2 methods, and nothing else (E5). */
export const PROVIDER_API_METHODS = [
  "hello",
  "requestApproval",
  "getApproval",
  "cancelApproval",
  "redeemGrant",
  "checkGrant",
  "releaseGrants",
  "reportOutcome",
] as const satisfies readonly (keyof ProviderApi)[];

/** Server-derived caller identity plus the tenant's host. */
interface Who extends CheckedProps {
  host: string;
}

/**
 * The well-formed name fields of untrusted props, for the mismatch line
 * (never throws, never calls a getter). These are the caller's *claimed*
 * deployment, tenant and provider, charset-checked only: a
 * `provider.registry-mismatch` line naming `tenant: beta` means the props
 * claimed beta, not that beta's registry entry or objects were involved
 * (review N5). Every other line carries registry-derived names.
 */
function propNames(props: unknown): Pick<AuditEntry, "caller" | "tenant" | "provider"> {
  const out: Pick<AuditEntry, "caller" | "tenant" | "provider"> = {};
  try {
    if (typeof props !== "object" || props === null) return out;
    const get = (k: string): unknown => {
      const d = Object.getOwnPropertyDescriptor(props, k);
      return d !== undefined && "value" in d ? d.value : undefined;
    };
    const deployment = get("deployment");
    const tenant = get("tenant");
    const provider = get("provider");
    // names as `PROVIDERS` allows them (`isDeploymentName`); anything else is left out of the mismatch line
    if (isDeploymentName(deployment)) out.caller = deployment;
    if (isTenantSlug(tenant)) out.tenant = tenant;
    if (isDeploymentName(provider)) out.provider = provider;
  } catch {
    // a hostile props object: log the code only
  }
  return out;
}

/** The fresh refusal for `e`: its own code when it is one, else `unavailable`. */
function normalise(e: unknown): Error {
  return refusal(refusalCodeOf(e) ?? "unavailable");
}

const posInt = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;

/** `link_required` from a minted code, or `rate_limited` from the tenant's live-code cap (review S2); anything else is a fault. */
function linkCodeResult(r: unknown, host: string): RequestResult {
  const o = (typeof r === "object" && r !== null ? r : {}) as Record<string, unknown>;
  if (o.ok === true && typeof o.code === "string" && isUserCode(o.code) && posInt(o.expiresAt)) {
    return { status: "link_required", linkUrl: `https://${host}/link`, userCode: o.code, expiresAt: new Date(o.expiresAt).toISOString() };
  }
  if (o.ok === false && o.reason === "rate_limited" && posInt(o.retryAfterSeconds) && o.retryAfterSeconds >= 1) {
    return { status: "rate_limited", retryAfterSeconds: o.retryAfterSeconds };
  }
  throw refusal("unavailable");
}

/** The user object's `createApproval` result, rebuilt with the contract's fields for its status (review N2). */
function requestResultOf(r: unknown): RequestResult {
  const o = (typeof r === "object" && r !== null ? r : {}) as Record<string, unknown>;
  const str = (k: string): string => {
    const v = o[k];
    if (typeof v !== "string") throw refusal("unavailable");
    return v;
  };
  switch (o.status) {
    case "pending": {
      const tier = o.tier;
      if ((tier !== 1 && tier !== 2 && tier !== 3) || !posInt(o.notified)) throw refusal("unavailable");
      return { status: "pending", approvalId: str("approvalId"), action: str("action"), expiresAt: str("expiresAt"), tier, url: str("url"), notified: o.notified };
    }
    case "not_enrolled":
      return { status: "not_enrolled", enrolUrl: str("enrolUrl") };
    case "cooling_down":
    case "rate_limited":
    case "session_locked":
      if (!posInt(o.retryAfterSeconds)) throw refusal("unavailable");
      return { status: o.status, retryAfterSeconds: o.retryAfterSeconds };
    default:
      // link_required is this module's own answer, never the user object's
      throw refusal("unavailable");
  }
}

const STATES: ReadonlySet<string> = new Set(["pending", "approved", "denied", "expired", "failed", "cancelled", "not_found"]);

function stateOf(x: unknown): ApprovalState | "not_found" {
  if (typeof x !== "string" || !STATES.has(x)) throw refusal("unavailable");
  return x as ApprovalState | "not_found";
}

/** The registry-derived fields of a refused request's `approval.refused` line, with its `code` (refs only, G9). */
function refusedLine(who: Who, req: { capability: string; caller: { sessionRef: string } }, code: "invalid_request" | "unsupported_tier"): AuditEntry {
  return {
    event: "approval.refused",
    code,
    tenant: who.tenant,
    caller: who.deployment,
    provider: who.provider,
    capability: req.capability,
    sessionRef: req.caller.sessionRef,
  };
}

/** Builds the API for one binding's props; every method re-checks them. */
export function createProviderApi(props: unknown, deps: ProviderDeps): ProviderApi {
  const { env } = deps;

  async function identify(): Promise<Who> {
    let code: ErrorCode = "registry_mismatch";
    try {
      const checked = checkCallerProps(env, props);
      const host = tenantBySlug(env, checked.tenant)?.host;
      if (host === undefined) throw refusal("registry_mismatch");
      return { ...checked, host };
    } catch (e) {
      if (isRefusal(e, "contract_mismatch")) code = "contract_mismatch";
    }
    await auditLine(env, { event: "provider.registry-mismatch", code, ...propNames(props) }, deps.now());
    throw refusal(code);
  }

  /** Runs `fn` for the checked caller; every error leaves as a bare refusal. */
  async function run<R>(fn: (who: Who) => Promise<R>): Promise<R> {
    const who = await identify();
    try {
      return await fn(who);
    } catch (e) {
      throw normalise(e);
    }
  }

  /** The user's object for a caller's principal, or null when unlinked. */
  async function userFor(who: Who, principal: string): Promise<{ user: ResolvedUser; port: UserPort } | null> {
    const user = activeUser(await deps.tenantDo(who.tenant).resolvePrincipal(who.deployment, principal));
    if (user === null) return null;
    return { user, port: deps.userDo(who.tenant, user.userId) };
  }

  /**
   * Refuses a request that resolves to tier 3 (Q12): recorded on the user's object when the principal is linked, and only if
   * that fails, the `approval.refused` line with the user (review N1); an unlinked principal gets the line. Always throws
   * `unsupported_tier`.
   */
  async function refuseUnsupportedTier(
    who: Who,
    req: { capability: string; caller: { sessionRef: string } },
    user: ResolvedUser | null,
  ): Promise<never> {
    const refused = { deployment: who.deployment, capability: req.capability, sessionRef: req.caller.sessionRef, provider: who.provider };
    const line: AuditEntry = { ...refusedLine(who, req, "unsupported_tier"), tier: 3 };
    if (user !== null) {
      try {
        await deps.userDo(who.tenant, user.userId).recordTierRefusal(refused);
      } catch {
        // the request is refused either way; the log line still records it (review N1)
        await auditLine(env, { ...line, userId: user.userId }, deps.now());
      }
    } else {
      await auditLine(env, line, deps.now());
    }
    throw refusal("unsupported_tier");
  }

  const binding = (who: Who, caller: { principal: string; sessionRef: string }) => ({
    deployment: who.deployment,
    principal: caller.principal,
    sessionRef: caller.sessionRef,
  });

  return {
    // §4.3: `release` (and since #70 RS11 `release-set`) is announced only when a `VERIFIERS` entry serves the caller's
    // tenant (from props), so a caller never sends a release no vault can serve (decision 103, supersedes 88)
    hello: () =>
      run(
        async (who): Promise<HelloResult> => ({
          contract: SERVED_CONTRACT,
          minContract: MIN_CONTRACT,
          features: servesTenant(env, who.tenant) ? [RELEASE_FEATURE, RELEASE_SET_FEATURE] : [],
        }),
      ),

    requestApproval: (raw) =>
      run(async (who): Promise<RequestResult> => {
        const req = await validateRequest(raw);
        // a single release or a site release set (#70) is a credential release for the checks below
        const isRelease = req.release !== undefined || req.releases !== undefined;
        // a release for a tenant no vault serves is refused before anything is addressed or stored (decision 103),
        // with one attributable fixed-field line (Mythos VG I2)
        if (isRelease && !servesTenant(env, who.tenant)) {
          await auditLine(env, { ...refusedLine(who, req, "invalid_request"), refusal: "release_not_served" }, deps.now());
          throw refusal("invalid_request");
        }
        // RS8: a set asks for one use only (one `once` grant releases the bound set); after the line above, so an
        // unserved tenant's reusable set is still attributable
        if (req.releases !== undefined && req.grant !== "once") throw refusal("invalid_request");
        const tenantDo = deps.tenantDo(who.tenant);
        const [resolved, policy] = await Promise.all([
          tenantDo.resolvePrincipal(who.deployment, req.caller.principal),
          tenantDo.currentPolicy(),
        ]);
        const user = activeUser(resolved);
        // RS21 (CR-PP finding 1): a set with more entries than the tenant's live-hosts cap could never be released, so it
        // is refused here, before an approval is created, a link code minted or the owner notified. A static size check
        // against the current policy (a damaged cap is `unavailable`); the session's live state is the release's.
        if (req.releases !== undefined && req.releases.length > liveHostsCapOf(policy)) {
          const line: AuditEntry = { ...refusedLine(who, req, "invalid_request"), refusal: "release_set_over_cap" };
          await auditLine(env, user === null ? line : { ...line, userId: user.userId }, deps.now());
          throw refusal("invalid_request");
        }

        let terms: Terms | null = null;
        if (req.tier !== 3) {
          try {
            terms = resolveTerms(policy, {
              deployment: who.deployment,
              capability: req.capability,
              ...(req.category !== undefined ? { category: req.category } : {}),
              tier: req.tier,
              minTier: req.minTier,
              grant: req.grant,
            });
          } catch (e) {
            if (!isRefusal(e, "unsupported_tier")) throw e;
          }
        }
        if (terms === null) return refuseUnsupportedTier(who, req, user);
        // P3-16 (owner decision on Mythos L1): credential release is at least passkey. A release whose resolved tier is
        // below 2 is refused here, before a user object is addressed or a link code minted; createApproval checks it again.
        if (isRelease && terms.tier < 2) {
          // one attributable fixed-field line, so a tenant rule that lowers a release is visible (Mythos P316 L1)
          const line: AuditEntry = { ...refusedLine(who, req, "invalid_request"), refusal: "release_tier_floor", tier: terms.tier, policyVersion: terms.policyVersion };
          await auditLine(env, user === null ? line : { ...line, userId: user.userId }, deps.now());
          throw refusal("invalid_request");
        }

        // script review (SR-D11, SR-D12, SR-D25): the current review section (resolved before any capability match), or
        // null when it cannot be read, which the user object treats as review off with the standing gate on (fail closed)
        let reviewPolicy: ReviewPolicy | null;
        try {
          reviewPolicy = resolveReviewPolicy(policy);
        } catch {
          reviewPolicy = null;
        }
        // SR-D12: a reviewed operation must state its intent when the tenant says so; one fixed-field line, no text
        if (reviewPolicy !== null && reviewPolicy.requireIntent.provider === true && reviewCapabilityMatches(reviewPolicy, req.capability) && !checkIntent(req.reason)) {
          const line = refusedLine(who, req, "invalid_request");
          await auditLine(env, user === null ? line : { ...line, userId: user.userId }, deps.now());
          throw refusal("invalid_request");
        }

        if (user === null) {
          const minted = await tenantDo.createLinkCode({
            deployment: who.deployment,
            principal: req.caller.principal,
            sessionRef: req.caller.sessionRef,
            ...(req.caller.clientLabel !== undefined ? { clientLabel: req.caller.clientLabel } : {}),
          });
          return linkCodeResult(minted, who.host);
        }

        // standing approvals (Card E, SA-R3, S6): the current section, re-validated at every use; null when it cannot be
        // read, which the user object audits as an `unavailable` exclusion (SA-R27) and never decides on
        let standingPolicy: StandingPolicy | null;
        try {
          standingPolicy = resolveStandingPolicy(policy);
        } catch {
          standingPolicy = null;
        }
        const created = await deps.userDo(who.tenant, user.userId).createApproval({
          request: req,
          deployment: who.deployment,
          provider: who.provider,
          terms,
          limits: policy.limits,
          approver: toDirectoryUser(user),
          approverStale: user.stale === true,
          tenant: { slug: who.tenant, host: who.host },
          standing: { policy: standingPolicy, alwaysAsk: terms.alwaysAsk },
          reviewPolicy,
        });
        return requestResultOf(created);
      }),

    getApproval: (raw: GetApprovalArgs) =>
      run(async (who): Promise<GetApprovalResult> => {
        const a = validateGetArgs(raw);
        const u = await userFor(who, a.caller.principal);
        if (u === null) return { status: "not_found" };
        const r = await u.port.getApproval({
          ...binding(who, a.caller),
          approvalId: a.approvalId,
          ...(a.waitMs !== undefined ? { waitMs: a.waitMs } : {}),
        });
        const out: GetApprovalResult = { status: stateOf(r?.status) };
        if (typeof r.expiresAt === "string") out.expiresAt = r.expiresAt;
        if (typeof r.retryAfterSeconds === "number") out.retryAfterSeconds = r.retryAfterSeconds;
        return out;
      }),

    cancelApproval: (raw: CancelApprovalArgs) =>
      run(async (who) => {
        const a = validateCancelArgs(raw);
        const u = await userFor(who, a.caller.principal);
        if (u === null) return { status: "not_found" as const };
        const r = await u.port.cancelApproval({ ...binding(who, a.caller), approvalId: a.approvalId });
        return { status: stateOf(r?.status) };
      }),

    redeemGrant: (raw: RedeemGrantArgs) =>
      run(async (who): Promise<RedeemGrantResult> => {
        const a = await validateRedeemArgs(raw);
        const u = await userFor(who, a.caller.principal);
        if (u === null) return { ok: false };
        const r = await u.port.redeemGrant({
          ...binding(who, a.caller),
          capability: a.capability,
          targetKey: a.targetKey,
          requestDigest: a.requestDigest,
          displayDigest: a.displayDigest,
        });
        if (r?.ok !== true) return { ok: false };
        const out: RedeemGrantResult = { ok: true, grantId: r.grantId, mode: r.mode, expiresAt: r.expiresAt, leaseSeconds: r.leaseSeconds };
        // §4.5 "each redeem is logged": the log line only (ids as refs; no principal, target or digest)
        deps.waitUntil(
          auditLine(
            env,
            {
              event: "grant.redeemed",
              tenant: who.tenant,
              caller: who.deployment,
              provider: who.provider,
              userId: u.user.userId,
              grantId: r.grantId,
              capability: a.capability,
              sessionRef: a.caller.sessionRef,
              targetKey: a.targetKey,
            },
            deps.now(),
          ),
        );
        return out;
      }),

    checkGrant: (raw: CheckGrantArgs) =>
      run(async (who) => {
        const a = validateCheckArgs(raw);
        const u = await userFor(who, a.caller.principal);
        if (u === null) return { valid: false, leaseSeconds: LEASE_SECONDS };
        const r = await u.port.checkGrant({ ...binding(who, a.caller), grantId: a.grantId });
        return { valid: r?.valid === true, leaseSeconds: typeof r?.leaseSeconds === "number" ? r.leaseSeconds : LEASE_SECONDS };
      }),

    releaseGrants: (raw: ReleaseGrantsArgs) =>
      run(async (who) => {
        const a = validateReleaseArgs(raw);
        const u = await userFor(who, a.caller.principal);
        if (u === null) return;
        await u.port.releaseGrants({ ...binding(who, a.caller), ...(a.grantIds !== undefined ? { grantIds: a.grantIds } : {}) });
      }),

    reportOutcome: (raw: ReportOutcomeArgs) =>
      run(async (who) => {
        const a = validateOutcomeArgs(raw);
        const u = await userFor(who, a.caller.principal);
        if (u === null) return;
        await u.port.reportGrantOutcome({
          ...binding(who, a.caller),
          grantId: a.grantId,
          outcome: a.outcome,
          ...(a.upstreamStatus !== undefined ? { upstreamStatus: a.upstreamStatus } : {}),
        });
      }),
  };
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * `/grants` (§2.3, §4.5, I13): the signed-in user's own grants.
 *
 *   GET  /grants          the page (tenant admins also get a link to
 *                         `/admin/grants`, which needs the admin gate)
 *   POST /grants/revoke   { csrf, grantId } → revokes that grant in the
 *                         signed-in user's own object
 *
 * Standing approvals (plan 2026-12-08 §4.3, Card G1):
 *
 *   GET  /grants?from=<id>   the New form prefilled from this user's own past
 *                            approval (SA-R11); another user's or an unknown
 *                            id is the one 404
 *   POST /standing/begin     { csrf, form } → the form becomes a configured
 *                            spec here (`configuredSpecFromForm`: per-field
 *                            problems by name and fixed code, never the
 *                            value), then the owner's object validates it
 *                            against the CURRENT policy, mints the
 *                            `standing-create` nonce and stages the spec in
 *                            one transaction → { nonce, options }
 *   POST /standing/create    { csrf, nonce, response, label, fromApprovalId? }
 *                            → the staged spec (never a re-posted one) is
 *                            created after a fresh assertion over its digest
 *   S16: begin and create answer 409 `no_subscription` when the level in
 *                            force needs a push and the owner has no stored
 *                            subscription (decided in the owner's object)
 *   POST /standing/revoke    { csrf, standingId } (CSRF and same origin, no
 *                            passkey: revoking only lowers access, like
 *                            decline)
 *
 * Every POST runs `guardSignedIn` (G12: POST, same origin, JSON, the
 * "grants" CSRF token for this tenant and identity). The handler only ever
 * reaches the signed-in user's object (`ctx.user`, built by the router from
 * the directory's userId, G1), so another user's grant, standing approval or
 * approval id is simply not there: 404, the same bytes as an unknown id (G6,
 * I1). Nothing here logs a form value (SA8).
 */
import { auditLine } from "../../audit/log-line";
import type { AuditChainRpc } from "../../tenant/audit-chain";
import { isActiveAdmin, type DirectoryRpc } from "../../tenant/directory";
import type { GrantRow, GrantsRpc } from "../../user/grants";
import type { DeviceServiceRpc } from "../../user/device-service";
import type { SubscriptionsRpc } from "../../user/subscriptions";
import type { StandingRpc } from "../../user/standing";
import { ceilingsOf, type StandingCeilings } from "../../standing/spec";
import { signCeilingsOf } from "../../user/sign-service";
import { configuredSpecFromForm, type StandingCeremonyRpc } from "../../user/standing-ceremony";
import { resolveSignPolicy, resolveStandingPolicy, type PolicyRpc, type StandingPolicy, type TenantPolicy } from "../../tenant/policy";
import { isRecord } from "../../util/record";
import { isId, isToken } from "../../util/ids";
import { ref12 } from "../../util/lp";
import type { Route, SiteContext, SiteHandler } from "../context";
import { identityRefOf, issueCsrfFor } from "../csrf";
import { guardMutation, guardSignedIn } from "../guards";
import { jsonResponse, notFoundPage, statusPage } from "../headers";
import { grantsPageResponse, zoneNames } from "../pages/grants-page";
import { onPasskeySuspended, type SuspensionUsers } from "./approvals";
import { actorOf, jsonError, rpOf } from "./enrol";

export const GRANTS_CSRF_PURPOSE = "grants";

export type GrantsUser = Pick<GrantsRpc, "listGrants" | "revokeGrant"> &
  Pick<StandingRpc, "listStanding" | "revokeStanding" | "standingNoticeUndelivered"> &
  StandingCeremonyRpc &
  Pick<DeviceServiceRpc, "listOwnDevices"> &
  Pick<SubscriptionsRpc, "listSubscriptions"> &
  SuspensionUsers;
export type GrantsTenant = Pick<DirectoryRpc, "getUser" | "listUsers" | "setCredentialCount"> & Pick<AuditChainRpc, "appendAudit"> & Pick<PolicyRpc, "currentPolicy">;
type Ctx = SiteContext<GrantsUser, GrantsTenant>;

/**
 * Records a grant revocation: the `AUDIT` line, then the tenant audit row.
 * The revocation is already committed, so a failed row append writes a
 * second line with `code: "unavailable"` instead of failing the request.
 */
export async function recordGrantRevoked(
  ctx: Pick<SiteContext, "env" | "tenant" | "identity" | "now"> & { tenantDo: Pick<AuditChainRpc, "appendAudit"> },
  userId: string,
  g: GrantRow,
): Promise<void> {
  const now = ctx.now();
  const line = { event: "grant.revoked" as const, tenant: ctx.tenant.tenant, userId, grantId: g.grantId, approvalId: g.approvalId, capability: g.capability, targetKey: g.targetKey, sessionRef: g.sessionRef };
  await auditLine(ctx.env, line, now);
  try {
    await ctx.tenantDo.appendAudit({
      event: "grant.revoked",
      ts: now,
      userId,
      actor: actorOf(ctx.identity),
      approvalRef: await ref12(g.approvalId),
      deployment: g.deployment,
      capability: g.capability,
      targetKey: g.targetKey,
      sessionRef: g.sessionRef,
      state: "revoked",
    });
  } catch {
    await auditLine(ctx.env, { ...line, code: "unavailable" }, now);
  }
}

/**
 * The current policy and its `standing` section, or null when either cannot
 * be read (fail closed); with SB20's ceilings of a signing row
 * (`signCeilingsOf`: null when the sign section cannot be read) and whether
 * signing is on (only then is a signing row offered on the New form).
 */
async function standingSection(
  ctx: Pick<Ctx, "tenantDo">,
): Promise<{ policy: TenantPolicy; section: StandingPolicy; signCeilings: StandingCeilings | null; signEnabled: boolean } | null> {
  try {
    const policy = await ctx.tenantDo.currentPolicy();
    const section = resolveStandingPolicy(policy);
    const signCeilings = signCeilingsOf(policy);
    let signEnabled = false;
    try {
      signEnabled = signCeilings !== null && resolveSignPolicy(policy).enabled === true;
    } catch {
      signEnabled = false;
    }
    return { policy, section, signCeilings, signEnabled };
  } catch {
    return null;
  }
}

/** GET /grants (and `?from=<approvalId>`) */
export const grantsPage: SiteHandler<GrantsUser, GrantsTenant> = async (_req, ctx) => {
  if (ctx.userId === null) return statusPage(403);
  const from = ctx.url.searchParams.get("from");
  let prefill: Record<string, string> | null = null;
  if (from !== null) {
    if (!isId(from)) return notFoundPage();
    prefill = await ctx.user.standingPrefill(from);
    if (prefill === null) return notFoundPage();
  }
  const sec = await standingSection(ctx);
  // a section that cannot be read lists every row as "policy unavailable" (listStanding never throws for bad ceilings)
  const ceilings = sec === null ? (null as never) : ceilingsOf(sec.section);
  const [grants, me, csrf, standing, devices, noticeUndelivered, subscriptions] = await Promise.all([
    ctx.user.listGrants(),
    ctx.tenantDo.getUser(ctx.userId),
    issueCsrfFor(ctx, GRANTS_CSRF_PURPOSE),
    // a signing row is listed under SB20's ceilings, never the standing section's (null: "policy unavailable")
    ctx.user.listStanding(ceilings, sec?.signCeilings ?? null),
    ctx.user.listOwnDevices(),
    ctx.user.standingNoticeUndelivered(),
    ctx.user.listSubscriptions(),
  ]);
  const isAdmin = me !== null && isActiveAdmin(me);
  return grantsPageResponse({
    csrf,
    grants,
    isAdmin,
    standing: {
      section: sec?.section ?? null,
      // SB19: the New form's signing kind, only while signing is on, with its rate ceiling
      sign: sec !== null && sec.signEnabled && sec.signCeilings !== null ? { usesPerHour: sec.signCeilings.usesPerHour } : null,
      rows: standing,
      devices: devices.filter((d) => d.active),
      prefill,
      fromApprovalId: prefill === null ? null : from,
      now: ctx.now(),
      zones: zoneNames(),
      ...(noticeUndelivered === true ? { noticeUndelivered: true } : {}),
      // S16: no stored push subscription: the section carries the fixed prompt linking to /devices
      ...(subscriptions.length === 0 ? { noSubscription: true as const } : {}),
    },
  });
};

/** POST /standing/begin */
export const grantsStandingBegin: SiteHandler<GrantsUser, GrantsTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, GRANTS_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const sec = await standingSection(ctx);
  if (sec === null) return jsonError(503, "unavailable");
  if (sec.section.enabled !== true) return jsonError(409, "standing_disabled");
  const ceilings = ceilingsOf(sec.section);
  // a signing form is parsed under SB20's ceilings, and only while signing is on
  const f = configuredSpecFromForm(g.body.form, { now: ctx.now(), ceilings, signCeilings: sec.signEnabled ? sec.signCeilings : null });
  if (!f.ok) return jsonResponse(400, { error: "invalid_form", fields: f.problems });
  const r = await ctx.user.beginStandingCreate({ identityRef: await identityRefOf(ctx.identity), rpID: rpOf(ctx).rpID, spec: f.spec, policy: sec.policy });
  if (r.ok) return jsonResponse(200, { nonce: r.nonce, options: r.options });
  if (r.reason === "disabled") return jsonError(409, "standing_disabled");
  if (r.reason === "no_passkey") return jsonError(409, "no_passkey");
  if (r.reason === "no_subscription") return jsonError(409, "no_subscription");
  if (r.reason === "too_many") return jsonError(409, "too_many");
  if (r.reason === "unavailable") return jsonError(503, "unavailable");
  return jsonError(400, "invalid_spec");
};

/** POST /standing/create */
export const grantsStandingCreate: SiteHandler<GrantsUser, GrantsTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, GRANTS_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  // only these: the spec is the one staged at begin, whatever else the body carries
  const { nonce, response, label, fromApprovalId } = g.body;
  if (!isToken(nonce) || !isRecord(response)) return jsonError(403, "assertion_refused", { reason: "malformed" });
  if (typeof label !== "string") return jsonError(400, "invalid_form");
  if (fromApprovalId !== undefined && fromApprovalId !== null && !isId(fromApprovalId)) return jsonError(400, "invalid_form");
  const sec = await standingSection(ctx);
  if (sec === null) return jsonError(503, "unavailable");
  const r = await ctx.user.finishStandingCreate({
    identityRef: await identityRefOf(ctx.identity),
    ...rpOf(ctx),
    nonce,
    assertion: response as never,
    policy: sec.policy,
    label,
    ...(typeof fromApprovalId === "string" ? { fromApprovalId } : {}),
  });
  if (r.ok) return jsonResponse(200, { ok: true, standingId: r.standingId });
  if (r.reason === "counter") {
    await onPasskeySuspended(ctx, g.userId, r);
    return jsonError(403, "assertion_refused", { reason: "counter" });
  }
  if (r.reason === "disabled") return jsonError(409, "standing_disabled");
  if (r.reason === "no_subscription") return jsonError(409, "no_subscription");
  if (r.reason === "too_many") return jsonError(409, "too_many");
  if (r.reason === "rejected") return jsonError(409, "refused");
  if (r.reason === "unavailable") return jsonError(503, "unavailable");
  return jsonError(403, "assertion_refused", { reason: r.reason });
};

/** POST /standing/revoke (CSRF and same origin, no passkey) */
export const grantsStandingRevoke: SiteHandler<GrantsUser, GrantsTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, GRANTS_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const standingId = g.body.standingId;
  if (!isId(standingId)) return jsonError(404, "not_found");
  if (!(await ctx.user.revokeStanding(standingId))) return jsonError(404, "not_found");
  return jsonResponse(200, { ok: true });
};

/** POST /grants/revoke */
export const grantsRevoke: SiteHandler<GrantsUser, GrantsTenant> = async (req, ctx: Ctx) => {
  const g = await guardMutation(req, ctx, GRANTS_CSRF_PURPOSE, null);
  if (!g.ok) return g.response;
  if (ctx.userId === null) return statusPage(403);
  const grantId = g.body.grantId;
  if (!isId(grantId)) return jsonError(404, "not_found");
  const grant = (await ctx.user.listGrants()).find((x) => x.grantId === grantId);
  if (grant === undefined) return jsonError(404, "not_found");
  if (!(await ctx.user.revokeGrant(grantId, "user"))) return jsonError(404, "not_found");
  await recordGrantRevoked(ctx, ctx.userId, grant);
  return jsonResponse(200, { ok: true });
};

export const GRANTS_ROUTES: Route<GrantsUser, GrantsTenant>[] = [
  { method: "GET", path: "/grants", access: "authenticated", handler: grantsPage },
  { method: "POST", path: "/grants/revoke", access: "authenticated", handler: grantsRevoke },
  { method: "POST", path: "/standing/begin", access: "authenticated", handler: grantsStandingBegin },
  { method: "POST", path: "/standing/create", access: "authenticated", handler: grantsStandingCreate },
  { method: "POST", path: "/standing/revoke", access: "authenticated", handler: grantsStandingRevoke },
];

// SPDX-License-Identifier: BUSL-1.1
/**
 * `/admin/*` (§2.3, §3.5, §3.6, §5.7, §5.9, Q16, I12, I13, O1).
 *
 * Every route requires an active `tenant_admin` (re-read from the directory
 * on each request); anyone else gets 403. Pages:
 *
 *   GET /admin          directory (role, status, last seen, stale flag, links,
 *                       and each active user's vault pin, `approverRef`, P3-14)
 *   GET /admin/grants   every live grant in the tenant (fan-out over the directory)
 *   GET /admin/policy   current policy and history
 *   GET /admin/audit    the tenant audit chain, paged by `?after=<seq>`,
 *                       read with `redactForAdmin` and rendered from an
 *                       allow-list of columns (no display snapshot, no
 *                       request free text: Q16, I12)
 *   GET /admin/review?user=<userId>&ref=<approvalRef>
 *                       card ADM (SR-D22, SR-D48): the confirm page for
 *                       reading a flagged review, only while the tenant
 *                       policy's `audit.adminCanReadReview` is on (else the
 *                       fixed 404). It reads nothing, writes nothing and
 *                       pushes nothing; its button runs the `review-read`
 *                       action below.
 *
 * Actions, each `POST /admin/<action>/begin` then `/finish` through the
 * admin gate (`admin-assert.ts`: CSRF, role, fresh assertion bound to the
 * body):
 *
 *   user-create     { email, role }
 *   user-role       { userId, role }           (never the last active admin)
 *   link-add        { userId, deployment, principal }   (a deployment of this tenant in PROVIDERS)
 *   link-remove     { deployment, principal }
 *   ticket-enrol    { userId }                 → https://<host>/enrol#<ticket>
 *   ticket-recover  { userId }                 → URL; recovery push to the user's devices
 *   policy-replace  { policy }                 (validated; bumps the version)
 *   deprovision     { userId }                 (O1; `last_admin` refused, decision 33)
 *   grant-revoke    { grantId }                (found by fan-out; any user of this tenant)
 *   standing-revoke-all { userId }             (every standing approval of that user, S5;
 *                                              there is no admin action that creates one)
 *   review-read     { userId, approvalRef }    (card ADM, SR-D22, SR-D48: policy
 *                                              `audit.adminCanReadReview`, else 404; the
 *                                              intent, description and reasons of a flagged
 *                                              review as JSON, never a file, path or remote
 *                                              target; one `review.admin-read` chain row with
 *                                              the admin actor and one `review-read` push,
 *                                              both in the user's object)
 *
 * A `userId` in an action body is only ever used after the tenant's own
 * directory returned that row (G1): the router's `forUser` is called with the
 * directory's value. An unknown id is 404 (G6). No admin route returns an
 * approval's display, action sentence or reason (I12), except
 * `/admin/review`'s intent of a flagged review, by tenant policy (SR-D22).
 */
import type { DirectoryRole } from "@papers-please/contract";
import { auditLine } from "../../audit/log-line";
import { providerRegistry } from "../../config/providers";
import type { AuditChainRpc, AuditRow } from "../../tenant/audit-chain";
import { isStale, type DirectoryRow, type DirectoryRpc } from "../../tenant/directory";
import { DEFAULT_POLICY, type PolicyRpc, type PolicyVersion, type TenantPolicy } from "../../tenant/policy";
import type { TicketsRpc } from "../../tenant/tickets";
import type { AdminServiceRpc } from "../../user/admin-service";
import { adminReviewConfirmResponse } from "../pages/admin-page";
import type { ApproveServiceRpc } from "../../user/approve-service";
import { deprovisionUser, type DeprovisionRpc } from "../../user/deprovision-service";
import type { GrantRow, GrantsRpc } from "../../user/grants";
import type { StandingRpc } from "../../user/standing";
import { isRefusal } from "../../util/errors";
import { isId } from "../../util/ids";
import { ADMIN_CSRF_PURPOSE, adminBegin, adminFinish, currentAdmin, type AdminSelf } from "../admin-assert";
import type { Route, SiteContext, SiteHandler } from "../context";
import { issueCsrfFor } from "../csrf";
import { jsonResponse, statusPage } from "../headers";
import { adminAuditResponse, adminGrantsResponse, adminHomeResponse, adminPolicyResponse, type TenantGrant } from "../pages/admin-page";
import { actorOf, jsonError } from "./enrol";
import { recordGrantRevoked } from "./grants";
import { approverRefOf } from "../../user/approver-ref";

/** What an action does to another user's object; the router builds it for a userId the directory returned. */
export type AdminOtherUser = Pick<GrantsRpc, "listGrants" | "revokeGrant"> &
  DeprovisionRpc &
  Pick<AdminServiceRpc, "sendRecoveryNotice" | "readReviewForAdmin"> &
  Pick<ApproveServiceRpc, "notifySuspension"> &
  Pick<StandingRpc, "revokeAllStanding">;
export type AdminUser = Omit<AdminSelf, "forUser"> & { forUser(userId: string): AdminOtherUser };
export type AdminTenant = Pick<
  DirectoryRpc,
  "getUser" | "listUsers" | "listLinks" | "createUser" | "setRole" | "linkPrincipal" | "unlinkPrincipal" | "markRemoved" | "setCredentialCount"
> &
  Pick<TicketsRpc, "issueTicket"> &
  Pick<PolicyRpc, "currentPolicy" | "setPolicy" | "policyHistory"> &
  Pick<AuditChainRpc, "appendAudit" | "readAudit">;
type Ctx = SiteContext<AdminUser, AdminTenant>;

export const AUDIT_PAGE_SIZE = 100;

/** The policy, or null when the stored document does not validate (decision 29). */
async function policyOrNull(ctx: Ctx): Promise<TenantPolicy | null> {
  try {
    return await ctx.tenantDo.currentPolicy();
  } catch (e) {
    if (isRefusal(e, "unavailable")) return null;
    throw e;
  }
}

// ---------------------------------------------------------------------------
// Pages

/** GET /admin */
export const adminHome: SiteHandler<AdminUser, AdminTenant> = async (_req, ctx) => {
  const admin = await currentAdmin(ctx);
  if (admin === null) return statusPage(403);
  const [users, policy, csrf] = await Promise.all([ctx.tenantDo.listUsers(), policyOrNull(ctx), issueCsrfFor(ctx, ADMIN_CSRF_PURPOSE)]);
  const now = ctx.now();
  const entries = await Promise.all(
    users.map(async (user) => ({
      user,
      stale: isStale(user, policy ?? DEFAULT_POLICY, now),
      links: user.status === "active" ? await ctx.tenantDo.listLinks(user.userId) : { identities: [], principals: [] },
      // P3-14: what the vault's scope entries for this user's principals must pin
      ...(user.status === "active" ? { approverRef: await approverRefOf(ctx.tenant.tenant, user.userId) } : {}),
    })),
  );
  return adminHomeResponse({ csrf, self: admin.userId, entries, policyOk: policy !== null, deployments: tenantDeployments(ctx) });
};

/** Every live grant of every user in this tenant's directory. */
async function tenantGrants(ctx: Ctx): Promise<TenantGrant[]> {
  const users = await ctx.tenantDo.listUsers();
  const per = await Promise.all(
    users.map(async (u) => (await ctx.user.forUser(u.userId).listGrants()).map((grant) => ({ user: { userId: u.userId, email: u.email }, grant }))),
  );
  return per.flat();
}

/** GET /admin/grants */
export const adminGrantsPage: SiteHandler<AdminUser, AdminTenant> = async (_req, ctx) => {
  if ((await currentAdmin(ctx)) === null) return statusPage(403);
  const [grants, csrf] = await Promise.all([tenantGrants(ctx), issueCsrfFor(ctx, ADMIN_CSRF_PURPOSE)]);
  return adminGrantsResponse({ csrf, grants });
};

/** GET /admin/policy */
export const adminPolicyPage: SiteHandler<AdminUser, AdminTenant> = async (_req, ctx) => {
  if ((await currentAdmin(ctx)) === null) return statusPage(403);
  const policy = await policyOrNull(ctx);
  let history: PolicyVersion[] | null = null;
  if (policy !== null) {
    try {
      history = await ctx.tenantDo.policyHistory(20);
    } catch (e) {
      if (!isRefusal(e, "unavailable")) throw e;
    }
  }
  return adminPolicyResponse({ csrf: await issueCsrfFor(ctx, ADMIN_CSRF_PURPOSE), policy, history });
};

/** `?after=<seq>`: a non-negative safe integer, anything else is 0. */
function afterParam(url: URL): number {
  const raw = url.searchParams.get("after");
  if (raw === null || !/^\d{1,15}$/.test(raw)) return 0;
  const n = Number(raw);
  return Number.isSafeInteger(n) ? n : 0;
}

/** Only the columns Q16 allows, whatever the store returns; `unmasked` is a plain boolean (SEC L1). */
function redacted(r: AuditRow): AuditRow {
  const { displaySnapshot: _s, reason: _r, unmasked, ...rest } = r;
  return { ...rest, unmasked: unmasked === true };
}

/** GET /admin/audit */
export const adminAuditPage: SiteHandler<AdminUser, AdminTenant> = async (_req, ctx) => {
  if ((await currentAdmin(ctx)) === null) return statusPage(403);
  const [page, users, csrf] = await Promise.all([
    ctx.tenantDo.readAudit({ after: afterParam(ctx.url), limit: AUDIT_PAGE_SIZE, redactForAdmin: true }),
    ctx.tenantDo.listUsers(),
    issueCsrfFor(ctx, ADMIN_CSRF_PURPOSE),
  ]);
  const emails = new Map(users.map((u) => [u.userId, u.email]));
  const reviewLinks = await adminCanReadReview(ctx);
  return adminAuditResponse({ csrf, rows: page.rows.map(redacted), next: page.next, emails, reviewLinks });
};

const APPROVAL_REF = /^[0-9a-f]{12}$/;

/** The one value of `name` in the query, or null when it is absent or repeated. */
function single(url: URL, name: string): string | null {
  const all = url.searchParams.getAll(name);
  return all.length === 1 ? all[0]! : null;
}

/** The review-read policy: on only when the stored policy validates and says so (an unreadable policy is off). */
async function adminCanReadReview(ctx: Ctx): Promise<boolean> {
  return (await policyOrNull(ctx))?.audit.adminCanReadReview === true;
}

/**
 * GET /admin/review?user=<userId>&ref=<approvalRef> (card ADM, SR-D48): the
 * confirm page only. Reading is the `review-read` admin action (fresh
 * passkey assertion bound to `{ userId, approvalRef }`), so this GET never
 * addresses the user's object: a reload, prefetch or cross-site link does
 * nothing.
 */
export const adminReviewPage: SiteHandler<AdminUser, AdminTenant> = async (_req, ctx) => {
  // the existing guard first: nothing below runs for anyone else
  if ((await currentAdmin(ctx)) === null) return statusPage(403);
  if (!(await adminCanReadReview(ctx))) return statusPage(404);
  const ref = single(ctx.url, "ref");
  if (ref === null || !APPROVAL_REF.test(ref)) return statusPage(404);
  const user = await directoryUser(ctx, single(ctx.url, "user"));
  if (user === null) return statusPage(404);
  return adminReviewConfirmResponse({ csrf: await issueCsrfFor(ctx, ADMIN_CSRF_PURPOSE), email: user.email, userId: user.userId, approvalRef: ref });
};

// ---------------------------------------------------------------------------
// Actions

type Action = (ctx: Ctx, admin: DirectoryRow, body: Record<string, unknown>) => Promise<Response>;

/** The directory row for a userId named in an action body, only if this tenant's directory has it (G1, G6). */
async function directoryUser(ctx: Ctx, raw: unknown): Promise<DirectoryRow | null> {
  if (!isId(raw)) return null;
  const row = await ctx.tenantDo.getUser(raw);
  return row !== null && row.userId === raw ? row : null;
}

function isRole(x: unknown): x is DirectoryRole {
  return typeof x === "string" && (x === "user" || x === "tenant_admin");
}

/** This tenant's deployments in `PROVIDERS` (never another tenant's). */
function tenantDeployments(ctx: Pick<Ctx, "env" | "tenant">): string[] {
  const reg = providerRegistry(ctx.env);
  if (reg === null) return [];
  return [...reg.entries()].filter(([, e]) => e.tenant === ctx.tenant.tenant).map(([d]) => d);
}

const notFound = () => jsonError(404, "not_found");

const ACTIONS: Record<string, Action> = {
  "user-create": async (ctx, _admin, body) => {
    const { email, role } = body;
    if (typeof email !== "string" || !isRole(role)) return jsonError(400, "invalid_user");
    try {
      const { userId } = await ctx.tenantDo.createUser({ email, role });
      return jsonResponse(200, { ok: true, userId });
    } catch (e) {
      if (isRefusal(e, "invalid_request")) return jsonError(400, "invalid_user");
      throw e;
    }
  },

  "user-role": async (ctx, _admin, body) => {
    if (!isRole(body.role)) return jsonError(400, "invalid_user");
    const user = await directoryUser(ctx, body.userId);
    if (user === null) return notFound();
    const r = await ctx.tenantDo.setRole(user.userId, body.role, actorOf(ctx.identity));
    if (!r.ok) return jsonError(409, r.reason);
    return jsonResponse(200, { ok: true, changed: r.changed });
  },

  "link-add": async (ctx, _admin, body) => {
    const { deployment, principal } = body;
    if (typeof deployment !== "string" || !tenantDeployments(ctx).includes(deployment)) return jsonError(400, "unknown_deployment");
    if (typeof principal !== "string") return jsonError(400, "invalid_link");
    const user = await directoryUser(ctx, body.userId);
    if (user === null) return notFound();
    let r;
    try {
      r = await ctx.tenantDo.linkPrincipal({ deployment, principal, userId: user.userId, via: "admin" }, actorOf(ctx.identity));
    } catch (e) {
      if (isRefusal(e, "invalid_request")) return jsonError(400, "invalid_link");
      throw e;
    }
    if (!r.ok) return jsonError(409, r.reason);
    return jsonResponse(200, { ok: true });
  },

  "link-remove": async (ctx, _admin, body) => {
    const { deployment, principal } = body;
    if (typeof deployment !== "string" || typeof principal !== "string") return jsonError(400, "invalid_link");
    const removed = await ctx.tenantDo.unlinkPrincipal(deployment, principal, actorOf(ctx.identity));
    return jsonResponse(200, { ok: true, removed });
  },

  "ticket-enrol": async (ctx, admin, body) => issue(ctx, admin, body, "enrol"),
  "ticket-recover": async (ctx, admin, body) => issue(ctx, admin, body, "recover"),

  "policy-replace": async (ctx, admin, body) => {
    try {
      const p = await ctx.tenantDo.setPolicy(body.policy, admin.userId, actorOf(ctx.identity));
      return jsonResponse(200, { ok: true, version: p.version });
    } catch (e) {
      if (isRefusal(e, "invalid_request")) return jsonError(400, "invalid_policy");
      throw e;
    }
  },

  deprovision: async (ctx, _admin, body) => {
    const user = await directoryUser(ctx, body.userId);
    if (user === null) return notFound();
    const r = await deprovisionUser({
      tenantDo: ctx.tenantDo,
      user: ctx.user.forUser(user.userId),
      userId: user.userId,
      actor: actorOf(ctx.identity),
      env: ctx.env,
      tenant: ctx.tenant.tenant,
      now: ctx.now(),
    });
    if (!r.ok) return jsonError(409, r.reason);
    return jsonResponse(200, r);
  },

  "grant-revoke": async (ctx, _admin, body) => {
    const grantId = body.grantId;
    if (!isId(grantId)) return notFound();
    for (const u of await ctx.tenantDo.listUsers()) {
      const obj = ctx.user.forUser(u.userId);
      const grant: GrantRow | undefined = (await obj.listGrants()).find((g) => g.grantId === grantId);
      if (grant === undefined) continue;
      if (!(await obj.revokeGrant(grantId, "admin"))) return notFound();
      await recordGrantRevoked(ctx, u.userId, grant);
      return jsonResponse(200, { ok: true });
    }
    return notFound();
  },

  // S5: an admin may only reduce access; D1's store writes one standing.revoked line per row (revokedBy admin)
  "standing-revoke-all": async (ctx, _admin, body) => {
    const user = await directoryUser(ctx, body.userId);
    if (user === null) return notFound();
    const revoked = await ctx.user.forUser(user.userId).revokeAllStanding();
    // SA-R37: both sinks, as recordGrantRevoked: the AUDIT line first, then one admin-actor chain row; the target user and
    // the count only, never a label, matcher or id list (SA8). The log-line allow-list has no actor field: the actor is in the row.
    const now = ctx.now();
    const line = { event: "standing.revoked-all" as const, tenant: ctx.tenant.tenant, userId: user.userId, count: revoked };
    await auditLine(ctx.env, line, now);
    try {
      await ctx.tenantDo.appendAudit({ event: "standing.revoked-all", ts: now, userId: user.userId, actor: actorOf(ctx.identity), state: `count:${revoked}` });
    } catch {
      // the revocation is committed; a failed row append writes a second line with code unavailable instead of failing the request
      await auditLine(ctx.env, { ...line, code: "unavailable" }, now);
    }
    return jsonResponse(200, { ok: true, revoked });
  },

  // card ADM (SR-D22, SR-D48): reached only after adminFinish (CSRF, origin, role before and after, a fresh assertion
  // bound to this exact body); then the policy, the ref and the directory, and only then the user's object
  "review-read": async (ctx, _admin, body) => {
    if (!(await adminCanReadReview(ctx))) return notFound();
    const approvalRef = body.approvalRef;
    if (typeof approvalRef !== "string" || !APPROVAL_REF.test(approvalRef)) return notFound();
    const user = await directoryUser(ctx, body.userId);
    if (user === null) return notFound();
    let read;
    try {
      read = await ctx.user.forUser(user.userId).readReviewForAdmin({ approvalRef, host: ctx.tenant.host, actor: actorOf(ctx.identity) });
    } catch {
      // nothing is answered; the user's object committed no row without the read
      return jsonError(503, "unavailable");
    }
    switch (read.kind) {
      case "read": {
        const { intent, description, reasons, result, dangerous, notified } = read;
        // whether any push service accepted the notice, not how many devices the user has (sec-ADM R2-1)
        return jsonResponse(200, { ok: true, review: { intent, description, reasons, result, dangerous }, notified: notified > 0 });
      }
      case "purged":
        return jsonResponse(200, { ok: true, purged: true });
      case "not-flagged":
        return jsonError(403, "not_flagged");
      default:
        return notFound();
    }
  },
};

async function issue(ctx: Ctx, admin: DirectoryRow, body: Record<string, unknown>, kind: "enrol" | "recover"): Promise<Response> {
  const user = await directoryUser(ctx, body.userId);
  if (user === null) return notFound();
  let t;
  try {
    t = await ctx.tenantDo.issueTicket({ userId: user.userId, kind, issuedBy: admin.userId }, actorOf(ctx.identity));
  } catch (e) {
    if (isRefusal(e, "invalid_request")) return jsonError(409, "cannot_issue");
    throw e;
  }
  const url = `https://${ctx.tenant.host}/enrol#${t.secret}`;
  const ok = { ok: true, url, notBefore: t.notBefore, expiresAt: t.expiresAt };
  if (kind === "enrol") return jsonResponse(200, ok);
  // §5.7: a recovery ticket notifies every remaining subscription of that user
  let notified = 0;
  try {
    notified = (await ctx.user.forUser(user.userId).sendRecoveryNotice({ host: ctx.tenant.host })).notified;
  } catch {
    // the ticket is issued; only the notice failed, so the line names the push, not the ticket (review N1)
    await auditLine(ctx.env, { event: "push.config-fault", tenant: ctx.tenant.tenant, userId: user.userId, code: "unavailable" }, ctx.now());
  }
  return jsonResponse(200, { ...ok, notified });
}

export const ADMIN_ACTION_NAMES = Object.keys(ACTIONS);

function beginHandler(action: string): SiteHandler<AdminUser, AdminTenant> {
  return (req, ctx) => adminBegin(req, ctx, action);
}

function finishHandler(action: string): SiteHandler<AdminUser, AdminTenant> {
  return async (req, ctx) => {
    const f = await adminFinish(req, ctx, action);
    if (!f.ok) return f.response;
    return ACTIONS[action]!(ctx, f.admin, f.body);
  };
}

export const ADMIN_ROUTES: Route<AdminUser, AdminTenant>[] = [
  { method: "GET", path: "/admin", access: "authenticated", handler: adminHome },
  { method: "GET", path: "/admin/grants", access: "authenticated", handler: adminGrantsPage },
  { method: "GET", path: "/admin/policy", access: "authenticated", handler: adminPolicyPage },
  { method: "GET", path: "/admin/audit", access: "authenticated", handler: adminAuditPage },
  { method: "GET", path: "/admin/review", access: "authenticated", handler: adminReviewPage },
  ...ADMIN_ACTION_NAMES.flatMap((a): Route<AdminUser, AdminTenant>[] => [
    { method: "POST", path: `/admin/${a}/begin`, access: "authenticated", handler: beginHandler(a) },
    { method: "POST", path: `/admin/${a}/finish`, access: "authenticated", handler: finishHandler(a) },
  ]),
];

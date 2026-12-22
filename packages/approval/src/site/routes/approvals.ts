// SPDX-License-Identifier: BUSL-1.1
/**
 * The approval site (§2.3 rows `/` and `/r/*`, §2.6, §3.2 step 2, §5.3,
 * §5.4; G2, G4, G6, G7, G12).
 *
 *   GET  /                    the signed-in user's pending list, devices, history
 *   GET  /r/<approvalId>      the approval page (no query parameter is read, P1)
 *   POST /r/<id>/begin        { csrf, standing…? } → { nonce, options } for a T2 passkey
 *   POST /r/<id>/approve      { csrf } (T1) or { csrf, nonce, response } (T2)
 *
 * Timed standing approvals (Card F1, plan 2026-12-08 §4.2): the page shows
 * the block only when `timedOfferOf` offers it; `/begin` takes the block's
 * fields (`STANDING_FIELDS`; any other `standing…` key is 400) and the user object
 * builds, validates and stages the spec (400 `{ error: "standing", detail }`
 * when refused: `not_offered`, `invalid`, `gap`, `repeated`,
 * `unavailable`); `/approve` refuses any `standing…` field (400) and passes
 * the current policy, against which the object re-checks the staged spec.
 *   POST /r/<id>/decline      { csrf }
 *
 * Script review (SR-D23): while an approval's review is red (`incomplete`,
 * `contradicts`) or dangerous, `/begin` and `/approve` need `reviewAck:
 * true` (the page's "I have read the warning" tick; 400 `review_ack`
 * otherwise); and while its review runs or is red or dangerous, no timed
 * offer is rendered and `/begin` refuses any standing field (400 `standing`
 * `not_offered`). Decline never needs the tick.
 *
 * The approval id comes from the path only and must be 22 base64url
 * characters; the record is read only from the signed-in user's own object
 * (`ctx.user`, opened by the router from the directory's userId, G1), so
 * another user's approval is the same 404 as an unknown id (G6). Every POST
 * runs `guardMutation` (method, same origin, JSON, CSRF bound to tenant,
 * identity, session, approval and step, G12).
 *
 * Answers: approve and decline return the page in its decided state (200),
 * or the page as already decided (409, Y9), or the fixed 403 page for any
 * verification or assurance failure, or the one 404. A passkey whose
 * counter failed has just been suspended: the route audits it, updates the
 * tenant's credential count and notifies the user and the tenant admins
 * (§5.8, decision 37) before answering 403. A replay is a plain 403
 * (decision 30).
 */
import type { AuditChainRpc } from "../../tenant/audit-chain";
import { isActiveAdmin, type DirectoryRpc } from "../../tenant/directory";
import type { PolicyRpc, TenantPolicy } from "../../tenant/policy";
import { pickerBounds } from "../../standing/time";
import { STANDING_FIELDS, timedOfferOf, type ApproveServiceRpc, type DecideResult } from "../../user/approve-service";
import type { OwnerApprovalView } from "../../user/create-service";
import type { StandingRpc } from "../../user/standing";
import type { ApprovalsRpc } from "../../user/create-service";
import type { CredentialsRpc } from "../../user/credentials";
import type { SubscriptionsRpc } from "../../user/subscriptions";
import { isId, isToken } from "../../util/ids";
import type { Route, SiteContext, SiteHandler } from "../context";
import { identityRefOf, issueCsrfFor } from "../csrf";
import { guardMutation } from "../guards";
import { jsonResponse, notFoundPage, statusPage } from "../headers";
import { standingZones, type StandingBlockInput } from "../pages/approval-blocks";
import { approvalPageResponse } from "../pages/approval-page";
import { reviewHidesStanding, reviewNeedsAck } from "../pages/review-box";
import { homePageResponse } from "../pages/home-page";
import { afterPasskeyChange, jsonError, rpOf } from "./enrol";
import { isRecord } from "../../util/record";

/** CSRF purposes, one per step, each bound to the approval id. */
export const APPROVAL_CSRF = Object.freeze({ begin: "approval-begin", approve: "approval-approve", decline: "approval-decline" } as const);

const PAGE_PATH = /^\/r\/([^/]+)$/;
const STEP_PATH = /^\/r\/([^/]+)\/(?:begin|approve|decline)$/;
const HISTORY_SHOWN = 20;

/** The other user objects the router can open (userIds from the directory only, G1). */
export interface SuspensionUsers {
  forUser(userId: string): Pick<ApproveServiceRpc, "notifySuspension">;
}

export type ApprovalsUser = Pick<ApprovalsRpc, "listPending" | "viewApproval" | "listHomeHistory"> &
  Pick<ApproveServiceRpc, "beginApproval" | "approveWithAssertion" | "approveWithSession" | "declineApproval"> &
  Pick<CredentialsRpc, "listCredentials"> &
  Pick<SubscriptionsRpc, "listSubscriptions"> &
  Pick<StandingRpc, "standingOffer"> &
  SuspensionUsers;
export type ApprovalsTenant = Pick<PolicyRpc, "currentPolicy"> & Pick<DirectoryRpc, "listUsers" | "setCredentialCount"> & Pick<AuditChainRpc, "appendAudit">;
type Ctx = SiteContext<ApprovalsUser, ApprovalsTenant>;

// ---------------------------------------------------------------------------
// Passkey suspension (§5.8; shared with the P1-11 ceremonies, decision 37)

type NotifyCtx = Pick<SiteContext, "tenant"> & { user: SuspensionUsers; tenantDo: Pick<DirectoryRpc, "listUsers"> };

/**
 * Sends the "passkey suspended" push to the suspended user's devices and
 * the "passkey in your tenant suspended" push to every active tenant
 * admin's devices (an admin who is the suspended user gets the first only).
 * Best effort: never throws.
 */
export async function notifyPasskeySuspended(ctx: NotifyCtx, userId: string): Promise<void> {
  const host = ctx.tenant.host;
  const sends: Promise<unknown>[] = [];
  const send = (u: string, audience: "owner" | "admin") => {
    try {
      sends.push(ctx.user.forUser(u).notifySuspension({ host, audience }));
    } catch {
      // a stub that cannot be built is a notice that cannot be sent
    }
  };
  send(userId, "owner");
  try {
    for (const u of await ctx.tenantDo.listUsers()) {
      if (isActiveAdmin(u) && u.userId !== userId) send(u.userId, "admin");
    }
  } catch {
    // the directory is unreachable: the owner's notice still goes out
  }
  await Promise.allSettled(sends);
}

type SuspensionCtx = NotifyCtx &
  Pick<SiteContext, "env" | "identity" | "now"> & { tenantDo: Pick<DirectoryRpc, "listUsers" | "setCredentialCount"> & Pick<AuditChainRpc, "appendAudit"> };

/**
 * After a ceremony answered `counter` (the user object has just suspended
 * the passkey): set the tenant's credential count, audit
 * `credential.suspended`, and notify the user and the tenant admins. Every
 * passkey ceremony route (approval, /devices, /link, admin) calls this on
 * `counter`.
 */
export async function onPasskeySuspended(ctx: SuspensionCtx, userId: string, r: { usable: number; credentialId: string }): Promise<void> {
  await afterPasskeyChange(ctx, { event: "credential.suspended", userId, usable: r.usable, credentialId: r.credentialId });
  await notifyPasskeySuspended(ctx, userId);
}

// ---------------------------------------------------------------------------

/** The approval id from the path, when it is well formed. Never reads the query. */
function idFrom(ctx: Ctx, pattern: RegExp): string | null {
  const m = pattern.exec(ctx.url.pathname);
  const id = m?.[1];
  return id !== undefined && isId(id) ? id : null;
}

async function csrfFor(ctx: Ctx, approvalId: string) {
  const [begin, approve, decline] = await Promise.all([
    issueCsrfFor(ctx, APPROVAL_CSRF.begin, approvalId),
    issueCsrfFor(ctx, APPROVAL_CSRF.approve, approvalId),
    issueCsrfFor(ctx, APPROVAL_CSRF.decline, approvalId),
  ]);
  return { begin, approve, decline };
}

/**
 * The timed standing approval block for a pending T2 approval, when it is
 * offered (Card F1: `timedOfferOf`, the one definition `/begin` and
 * `/approve` apply again in the user object); null otherwise. Nothing is
 * asked of the user object unless the tenant has standing approvals on.
 * Any fault: no block (SA1).
 */
async function standingFor(ctx: Ctx, record: OwnerApprovalView): Promise<StandingBlockInput | null> {
  try {
    if (record.state !== "pending" || record.tier !== 2) return null;
    // SR-D23: no timed offer while the review runs, nor from a red or dangerous result
    if (reviewHidesStanding(record.review)) return null;
    const policy = await ctx.tenantDo.currentPolicy();
    if (policy?.standing?.enabled !== true) return null;
    const offer = timedOfferOf(policy, record, await ctx.user.standingOffer(record.approvalId));
    if (offer === null) return null;
    // the picker's bounds in the pre-selected zone (UTC); the page script moves them to the browser's zone
    const picker = pickerBounds(ctx.now(), offer.ceilings.maxDays, "UTC");
    if (picker === null) return null;
    // S16: no stored subscription: the block carries the fixed prompt (a push or digest level would be refused)
    const noSubscription = (await ctx.user.listSubscriptions()).length === 0;
    return { offer: { ...offer, presets: [...offer.presets] }, picker, zones: standingZones(), ...(noSubscription ? { noSubscription: true as const } : {}) };
  } catch {
    return null;
  }
}

/** The page for `approvalId` as it now is, with `status`; the one 404 when it is not this user's. */
async function pageFor(ctx: Ctx, approvalId: string, status: number, standingCreated = false): Promise<Response> {
  const record = await ctx.user.viewApproval(approvalId);
  if (record === null) return notFoundPage();
  const csrf = record.state === "pending" ? await csrfFor(ctx, approvalId) : null;
  const standing = csrf !== null ? await standingFor(ctx, record) : null;
  return approvalPageResponse(status, {
    tenantName: ctx.tenant.tenant,
    record,
    csrf,
    ...(standing !== null ? { standing } : {}),
    // the approve that just succeeded also created a standing approval: one fixed line points at /grants
    ...(standingCreated ? { standingCreated: true } : {}),
  });
}

const STANDING_KEYS: ReadonlySet<string> = new Set(STANDING_FIELDS);

/** Whether a posted body names any standing field (`standing…`). */
function hasStandingKey(body: Record<string, unknown>): boolean {
  return Object.keys(body).some((k) => k.startsWith("standing"));
}

const actorOf = (ctx: Ctx) => ({ issuer: ctx.identity.issuer, subject: ctx.identity.subject });

/** Maps a decision outcome to the response (see the module comment). */
async function answer(ctx: Ctx, userId: string, approvalId: string, r: DecideResult): Promise<Response> {
  if (r.ok) return pageFor(ctx, approvalId, 200, r.standingCreated === true);
  switch (r.reason) {
    case "not_found":
      return notFoundPage();
    case "conflict":
      return pageFor(ctx, approvalId, 409);
    case "counter":
      await onPasskeySuspended(ctx, userId, r);
      return statusPage(403);
    default:
      return statusPage(403);
  }
}

/** GET / */
export const homePage: SiteHandler<ApprovalsUser, ApprovalsTenant> = async (_req, ctx) => {
  if (ctx.userId === null) return statusPage(403);
  // grant uses are listed apart, grouped per grant, so replays of a reusable grant cannot push other events off (review M1)
  const [pending, credentials, subscriptions, { history, grantUses }] = await Promise.all([
    ctx.user.listPending(),
    ctx.user.listCredentials(),
    ctx.user.listSubscriptions(),
    ctx.user.listHomeHistory(HISTORY_SHOWN),
  ]);
  return homePageResponse({ tenantName: ctx.tenant.tenant, pending, credentials, subscriptions, history, grantUses });
};

/** GET /r/<approvalId> */
export const approvalPage: SiteHandler<ApprovalsUser, ApprovalsTenant> = async (_req, ctx) => {
  if (ctx.userId === null) return statusPage(403);
  const id = idFrom(ctx, PAGE_PATH);
  if (id === null) return notFoundPage();
  return pageFor(ctx, id, 200);
};

/** POST /r/<id>/begin (T2) */
export const approvalBegin: SiteHandler<ApprovalsUser, ApprovalsTenant> = async (req, ctx) => {
  if (ctx.userId === null) return statusPage(403);
  const id = idFrom(ctx, STEP_PATH);
  if (id === null) return notFoundPage();
  const g = await guardMutation(req, ctx, APPROVAL_CSRF.begin, id);
  if (!g.ok) return g.response;
  // the standing block's fields (Card F1): every `standing…` key must be one of them; other keys are ignored as before
  const choices: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(g.body)) {
    if (!k.startsWith("standing")) continue;
    if (!STANDING_KEYS.has(k)) return jsonError(400, "standing", { detail: "invalid" });
    choices[k] = v;
  }
  // SR-D23: the review, read now. A pending review only moves from reviewing to done, so a standing choice refused
  // while it runs, and allowed only on a done result that is not red, cannot meet a red result later.
  const view = await ctx.user.viewApproval(id);
  if (view === null) return notFoundPage();
  if (view.state === "pending") {
    if (reviewNeedsAck(view.review) && g.body.reviewAck !== true) return jsonError(400, "review_ack");
    if (Object.keys(choices).length > 0 && reviewHidesStanding(view.review)) return jsonError(400, "standing", { detail: "not_offered" });
  }
  const policy: TenantPolicy = await ctx.tenantDo.currentPolicy();
  const r = await ctx.user.beginApproval({
    approvalId: id,
    identityRef: await identityRefOf(ctx.identity),
    rpID: rpOf(ctx).rpID,
    requireDeviceBoundCredential: policy.requireDeviceBoundCredential === true,
    // any standing field, "(no)" included, goes to the object, which refuses it unless the option is offered
    ...(Object.keys(choices).length > 0 ? { standing: { choices, policy } } : {}),
  });
  if (r.ok) return jsonResponse(200, { nonce: r.nonce, options: r.options });
  if (r.reason === "standing") return jsonError(400, "standing", { detail: r.detail });
  if (r.reason === "not_found") return notFoundPage();
  if (r.reason === "conflict") return jsonError(409, "decided");
  if (r.reason === "no_passkey") return jsonError(409, "no_passkey");
  return jsonError(400, "not_passkey");
};

/** POST /r/<id>/approve */
export const approvalApprove: SiteHandler<ApprovalsUser, ApprovalsTenant> = async (req, ctx) => {
  if (ctx.userId === null) return statusPage(403);
  const userId = ctx.userId;
  const id = idFrom(ctx, STEP_PATH);
  if (id === null) return notFoundPage();
  const g = await guardMutation(req, ctx, APPROVAL_CSRF.approve, id);
  if (!g.ok) return g.response;
  const view = await ctx.user.viewApproval(id);
  if (view === null) return notFoundPage();
  // standing choices travel only with /begin, where the challenge binds them; here they are refused, never ignored
  // (after the one 404, so an id that is not this user's never reaches a standing check, G6)
  if (hasStandingKey(g.body)) return jsonError(400, "standing", { detail: "invalid" });
  if (view.state !== "pending") return pageFor(ctx, id, 409);
  // SR-D23: a red or dangerous review needs the owner's tick, checked again here (the review may have ended since begin)
  if (reviewNeedsAck(view.review) && g.body.reviewAck !== true) return jsonError(400, "review_ack");
  if (view.tier !== 2) {
    // T1 (and T3, which the decision refuses): a session decision; the object checks the tier again
    const r = await ctx.user.approveWithSession({ approvalId: id, actor: actorOf(ctx), actorUserId: userId, authTime: ctx.identity.authTime });
    return answer(ctx, userId, id, r);
  }
  const { nonce, response } = g.body;
  if (!isToken(nonce) || !isRecord(response)) return statusPage(403);
  const policy = await ctx.tenantDo.currentPolicy();
  const r = await ctx.user.approveWithAssertion({
    approvalId: id,
    actor: actorOf(ctx),
    actorUserId: userId,
    identityRef: await identityRefOf(ctx.identity),
    nonce,
    response: response as never,
    ...rpOf(ctx),
    requireDeviceBoundCredential: policy.requireDeviceBoundCredential === true,
    // read by the object only when a standing spec was staged with this nonce (Card F1)
    policy,
  });
  return answer(ctx, userId, id, r);
};

/** POST /r/<id>/decline */
export const approvalDecline: SiteHandler<ApprovalsUser, ApprovalsTenant> = async (req, ctx) => {
  if (ctx.userId === null) return statusPage(403);
  const userId = ctx.userId;
  const id = idFrom(ctx, STEP_PATH);
  if (id === null) return notFoundPage();
  const g = await guardMutation(req, ctx, APPROVAL_CSRF.decline, id);
  if (!g.ok) return g.response;
  const r = await ctx.user.declineApproval({ approvalId: id, actor: actorOf(ctx), actorUserId: userId, authTime: ctx.identity.authTime });
  return answer(ctx, userId, id, r);
};

export const APPROVAL_ROUTES: Route<ApprovalsUser, ApprovalsTenant>[] = [
  { method: "GET", path: "/", access: "authenticated", handler: homePage },
  { method: "GET", pattern: PAGE_PATH, access: "authenticated", handler: approvalPage },
  { method: "POST", pattern: /^\/r\/[^/]+\/begin$/, access: "authenticated", handler: approvalBegin },
  { method: "POST", pattern: /^\/r\/[^/]+\/approve$/, access: "authenticated", handler: approvalApprove },
  { method: "POST", pattern: /^\/r\/[^/]+\/decline$/, access: "authenticated", handler: approvalDecline },
];

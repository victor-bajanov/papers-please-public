// SPDX-License-Identifier: BUSL-1.1
/**
 * `/enrol` (§2.3, §5.7, §5.8, Q14, E1-E3): redeem an enrolment or recovery
 * ticket by registering a passkey.
 *
 *   GET  /enrol         the page; its script reads the ticket from the URL
 *                       fragment (never sent to the server) and POSTs it.
 *   POST /enrol/begin   { csrf, ticket } → TenantDO.lookupTicket (read only:
 *                       the ticket must be usable by this identity under the
 *                       Q14 rules) → the ticket's user object mints a nonce
 *                       bound to the ticket hash → registration options.
 *   POST /enrol/finish  { csrf, ticket, nonce, response, label? } →
 *                       lookupTicket again → the user object verifies the
 *                       registration (no writes) → TenantDO.consumeTicket
 *                       (atomic; writes the Q14 first link) → the user object
 *                       verifies again and stores the credential (a recovery
 *                       first deletes every old credential and revokes every
 *                       grant) → TenantDO.setCredentialCount.
 *
 * Decision 26: the ticket is consumed only after the registration has
 * verified, in the same request. A failure after consumption leaves the
 * ticket spent (fail closed) and is audited.
 *
 * The userId is never read from the request: it is the signed-in user (when
 * the identity is linked) or the ticket's user as the TenantDO reports it,
 * and the two must agree (G1). Reachable by an unlinked identity (Q19).
 */
import type { VerifiedIdentity } from "@papers-please/contract";
import { auditLine, type AuditEntry } from "../../audit/log-line";
import type { AuditActor, AuditChainRpc } from "../../tenant/audit-chain";
import type { DirectoryRpc, IdentityClaim } from "../../tenant/directory";
import type { LookupTicketResult, TicketsRpc } from "../../tenant/tickets";
import type { EnrolServiceRpc } from "../../user/enrol-service";
import { utf8 } from "../../util/bytes";
import { cleanDialogText } from "../../util/clean-text";
import { isToken } from "../../util/ids";
import { ref12, sha256Hex } from "../../util/lp";
import type { Route, SiteContext, SiteHandler } from "../context";
import { identityRefOf, issueCsrfFor } from "../csrf";
import { guardMutation } from "../guards";
import { jsonResponse } from "../headers";
import { enrolPageResponse } from "../pages/enrol-page";

export const ENROL_CSRF_PURPOSE = "enrol";

// ---------------------------------------------------------------------------
// Shared by the P1-11 routes

/** A JSON refusal `{ error }` (plus fixed extra fields) with the site headers. */
export function jsonError(status: number, error: string, extra: Record<string, string> = {}): Response {
  return jsonResponse(status, { error, ...extra });
}

/** The identity as the TenantDO stores take it: from the verified identity only. */
export function identityClaim(id: VerifiedIdentity): IdentityClaim {
  return { issuer: id.issuer, subject: id.subject, ...(typeof id.email === "string" ? { email: id.email } : {}) };
}

/** The actor recorded on tenant audit rows (no email: G9 keeps PII out unless the operator opts in). */
export function actorOf(id: VerifiedIdentity, extra: Partial<AuditActor> = {}): AuditActor {
  return { issuer: id.issuer, subject: id.subject, ...extra };
}

/** The display name an authenticator shows for the account. */
export function passkeyUserName(id: VerifiedIdentity): string {
  const e = typeof id.email === "string" ? [...cleanDialogText(id.email).trim()].slice(0, 64).join("") : "";
  return e.length > 0 ? e : "approver";
}

/** The ceremony constants for this tenant: RP ID is the tenant host, origin exactly `https://<host>` (§5.8). */
export function rpOf(ctx: Pick<SiteContext, "tenant">): { rpID: string; origin: string } {
  return { rpID: ctx.tenant.host, origin: `https://${ctx.tenant.host}` };
}

type AuditPort = Pick<AuditChainRpc, "appendAudit">;

/**
 * Records a device event: the `AUDIT` line (sink 1), then the tenant audit
 * row. A failure to append the row does not undo the change already made;
 * it writes a second line with `code: "unavailable"` so the gap is visible.
 */
export async function recordEvent(
  ctx: Pick<SiteContext, "env" | "tenant" | "identity" | "now"> & { tenantDo: AuditPort },
  e: { event: AuditEntry["event"]; userId: string; credentialId?: string; subscriptionId?: string; failed?: boolean },
): Promise<void> {
  const now = ctx.now();
  const line: AuditEntry = {
    event: e.event,
    tenant: ctx.tenant.tenant,
    userId: e.userId,
    ...(e.credentialId !== undefined ? { credentialId: e.credentialId } : {}),
    ...(e.subscriptionId !== undefined ? { subscriptionId: e.subscriptionId } : {}),
    ...(e.failed ? { code: "invalid_request" as const } : {}),
  };
  await auditLine(ctx.env, line, now);
  const credentialRef = e.credentialId !== undefined ? await ref12(e.credentialId) : undefined;
  try {
    await ctx.tenantDo.appendAudit({
      event: e.event,
      ts: now,
      userId: e.userId,
      actor: actorOf(ctx.identity, credentialRef !== undefined ? { credentialRef } : {}),
      ...(e.failed ? { state: "failed" } : {}),
    });
  } catch {
    await auditLine(ctx.env, { ...line, code: "unavailable" }, now);
  }
}

type CountPort = Pick<DirectoryRpc, "setCredentialCount">;
type EventCtx = Pick<SiteContext, "env" | "tenant" | "identity" | "now"> & { tenantDo: AuditPort & CountPort };

/**
 * After a passkey change has been committed in the user object: set the
 * tenant's credential count (decision 26: from `countUsable`) and record the
 * event. Neither may turn the committed change into an error response, so a
 * failure writes an `AUDIT` line with `code: "unavailable"` instead (N3).
 */
export async function afterPasskeyChange(
  ctx: EventCtx,
  e: { event: "credential.added" | "credential.removed" | "credential.suspended"; userId: string; usable: number; credentialId: string },
): Promise<void> {
  try {
    await ctx.tenantDo.setCredentialCount(e.userId, e.usable);
  } catch {
    await auditLine(ctx.env, { event: e.event, tenant: ctx.tenant.tenant, userId: e.userId, credentialId: e.credentialId, code: "unavailable" }, ctx.now());
  }
  try {
    await recordEvent(ctx, { event: e.event, userId: e.userId, credentialId: e.credentialId });
  } catch {
    // recordEvent already falls back to a line; nothing more can be done here
  }
}

// ---------------------------------------------------------------------------

export type EnrolTenant = Pick<TicketsRpc, "lookupTicket" | "consumeTicket"> & Pick<DirectoryRpc, "setCredentialCount"> & AuditPort;

/** The router hands the handler the user object of a userId the TenantDO reported (G1). */
export interface EnrolUser {
  forUser(userId: string): Pick<EnrolServiceRpc, "beginRegistration" | "checkRegistration" | "commitRegistration">;
}

type Ctx = SiteContext<EnrolUser, EnrolTenant>;

type TicketReason = Extract<LookupTicketResult, { ok: false }>["reason"];

/**
 * A ticket that is not this identity's, or whose user is inactive, gets the
 * same answer as an unknown ticket (G6, N1). The other reasons (used,
 * expired, not yet valid, already enrolled) are decided before the identity
 * is checked, so anyone who holds the ticket can see them, not only its own
 * user. That tells a ticket thief only the state of a 256-bit secret they
 * already have, and it helps the real user act.
 */
const TICKET_STATUS: Record<TicketReason, [number, string]> = {
  not_found: [404, "not_found"],
  user_inactive: [404, "not_found"],
  identity_mismatch: [404, "not_found"],
  used: [410, "used"],
  expired: [410, "expired"],
  not_yet_valid: [409, "not_yet_valid"],
  already_enrolled: [409, "already_enrolled"],
};

function ticketRefusal(reason: TicketReason): Response {
  const [status, code] = TICKET_STATUS[reason] ?? [404, "not_found"];
  return jsonError(status, code);
}

/** GET /enrol */
export const enrolPage: SiteHandler<EnrolUser, EnrolTenant> = async (_req, ctx) => {
  const csrf = await issueCsrfFor(ctx, ENROL_CSRF_PURPOSE);
  return enrolPageResponse({ host: ctx.tenant.host, csrf });
};

/**
 * The ticket from the body and the user it belongs to for this identity, or
 * a refusal. The ticket is only ever read from the JSON body.
 */
async function resolveTicket(
  ctx: Ctx,
  body: Record<string, unknown>,
): Promise<{ ok: true; ticket: string; userId: string; kind: "enrol" | "recover"; ticketHash: string } | { ok: false; response: Response }> {
  const ticket = body.ticket;
  if (!isToken(ticket)) return { ok: false, response: ticketRefusal("not_found") };
  const found = await ctx.tenantDo.lookupTicket(ticket, identityClaim(ctx.identity));
  if (!found.ok) return { ok: false, response: ticketRefusal(found.reason) };
  // a linked identity may only redeem its own user's ticket (the store checks this too)
  if (ctx.userId !== null && ctx.userId !== found.userId) return { ok: false, response: ticketRefusal("identity_mismatch") };
  return { ok: true, ticket, userId: found.userId, kind: found.kind, ticketHash: await sha256Hex(utf8(ticket)) };
}

/** POST /enrol/begin */
export const enrolBegin: SiteHandler<EnrolUser, EnrolTenant> = async (req, ctx) => {
  const g = await guardMutation(req, ctx, ENROL_CSRF_PURPOSE, null);
  if (!g.ok) return g.response;
  const t = await resolveTicket(ctx, g.body);
  if (!t.ok) return t.response;
  const { rpID } = rpOf(ctx);
  const begun = await ctx.user.forUser(t.userId).beginRegistration({
    identityRef: await identityRefOf(ctx.identity),
    ticketHash: t.ticketHash,
    rpID,
    userName: passkeyUserName(ctx.identity),
  });
  if (!begun.ok) return jsonError(409, begun.reason);
  return jsonResponse(200, { nonce: begun.nonce, options: begun.options });
};

/** POST /enrol/finish */
export const enrolFinish: SiteHandler<EnrolUser, EnrolTenant> = async (req, ctx) => {
  const g = await guardMutation(req, ctx, ENROL_CSRF_PURPOSE, null);
  if (!g.ok) return g.response;
  const t = await resolveTicket(ctx, g.body);
  if (!t.ok) return t.response;
  const { nonce, response, label } = g.body;
  if (!isToken(nonce) || typeof response !== "object" || response === null) return jsonError(400, "passkey_refused", { reason: "malformed" });
  const user = ctx.user.forUser(t.userId);
  const input = {
    identityRef: await identityRefOf(ctx.identity),
    ticketHash: t.ticketHash,
    kind: t.kind,
    nonce,
    response: response as never,
    ...rpOf(ctx),
    label,
  };

  // 1. the registration must verify before the ticket is touched (decision 26)
  const checked = await user.checkRegistration(input);
  if (!checked.ok) return jsonError(400, "passkey_refused", { reason: checked.reason });

  // 2. consume the ticket (atomic; the Q14 first link is written here)
  const consumed = await ctx.tenantDo.consumeTicket(t.ticket, identityClaim(ctx.identity), actorOf(ctx.identity));
  if (!consumed.ok) return ticketRefusal(consumed.reason);
  if (consumed.userId !== t.userId || consumed.kind !== t.kind) {
    await recordEvent(ctx, { event: "ticket.redeemed", userId: consumed.userId, failed: true });
    return jsonError(500, "ticket_spent");
  }

  // 3. store the credential; from here on a failure leaves the ticket spent
  let committed: Awaited<ReturnType<typeof user.commitRegistration>>;
  try {
    committed = await user.commitRegistration(input);
  } catch {
    committed = { ok: false, reason: "rejected" };
  }
  if (!committed.ok) {
    await recordEvent(ctx, { event: "ticket.redeemed", userId: t.userId, failed: true });
    return jsonError(500, "ticket_spent");
  }
  await afterPasskeyChange(ctx, { event: "credential.added", userId: t.userId, usable: committed.usable, credentialId: committed.credentialId });
  return jsonResponse(200, { ok: true, next: "/devices" });
};

export const ENROL_ROUTES: Route<EnrolUser, EnrolTenant>[] = [
  { method: "GET", path: "/enrol", access: "authenticated", allowUnlinked: true, handler: enrolPage },
  { method: "POST", path: "/enrol/begin", access: "authenticated", allowUnlinked: true, handler: enrolBegin },
  { method: "POST", path: "/enrol/finish", access: "authenticated", allowUnlinked: true, handler: enrolFinish },
];

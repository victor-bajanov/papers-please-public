// SPDX-License-Identifier: BUSL-1.1
/**
 * The admin gate (§2.3 `/admin/*`: required + CSRF + admin role + fresh
 * assertion; §3.5). Every `/admin` mutation is two POSTs:
 *
 *   POST /admin/<action>/begin  { csrf, body }
 *        → the admin's own object mints a nonce (purpose "admin", this
 *          identity) bound to bindingDigest = hex(SHA-256(canonical JSON of
 *          { action, body })) and answers assertion options for the admin's
 *          own usable passkeys.
 *   POST /admin/<action>/finish { csrf, body, nonce, response }
 *        → the digest is recomputed from the finish body, so an assertion
 *          for body A (or for another action) cannot authorise body B; the
 *          assertion must verify against one of the admin's own credentials
 *          with that nonce (spent in the same transaction that stores the
 *          counter; a replay is `replay`, never a suspension); and the
 *          caller must be an active `tenant_admin`, re-read from the
 *          directory both before and after the assertion.
 *
 * Both run `guardMutation` (G12: POST, same origin, JSON, the "admin" CSRF
 * token for this tenant and identity). GET pages need only the role check.
 * Nothing here reads a tenant or the admin's userId from the request (G1).
 */
import { bindingDigestOf } from "../passkeys/challenge";
import { isActiveAdmin, type DirectoryRow, type DirectoryRpc } from "../tenant/directory";
import type { AuditChainRpc } from "../tenant/audit-chain";
import type { AdminServiceRpc } from "../user/admin-service";
import { isRefusal } from "../util/errors";
import { isToken } from "../util/ids";
import { isPlainRecord } from "../util/record";
import type { SiteContext } from "./context";
import { identityRefOf } from "./csrf";
import { guardMutation } from "./guards";
import { jsonResponse, statusPage } from "./headers";
import { onPasskeySuspended, type SuspensionUsers } from "./routes/approvals";
import { jsonError, rpOf } from "./routes/enrol";

export const ADMIN_CSRF_PURPOSE = "admin";

/** The admin's own object, plus `forUser` for the suspension notices (userIds from the directory only, G1). */
export type AdminSelf = Pick<AdminServiceRpc, "beginAdminAssertion" | "finishAdminAssertion"> & SuspensionUsers;
export type AdminGateTenant = Pick<DirectoryRpc, "getUser" | "listUsers" | "setCredentialCount"> & Pick<AuditChainRpc, "appendAudit">;
type GateCtx = SiteContext<AdminSelf, AdminGateTenant>;

/** The signed-in user's directory row when they are an active tenant admin, else null. */
export async function currentAdmin(ctx: Pick<SiteContext<unknown, Pick<DirectoryRpc, "getUser">>, "userId" | "tenantDo">): Promise<DirectoryRow | null> {
  if (ctx.userId === null) return null;
  const row = await ctx.tenantDo.getUser(ctx.userId);
  if (row === null || row.userId !== ctx.userId || !isActiveAdmin(row)) return null;
  return row;
}

/** What the assertion binds: the action name and its body, canonically (Q10 `bindingDigest`). Throws `invalid_request` for a body canonical JSON refuses. */
export function adminBindingDigest(action: string, body: Record<string, unknown>): Promise<string> {
  return bindingDigestOf({ action, body });
}

async function digestOr400(action: string, body: unknown): Promise<{ ok: true; digest: string; body: Record<string, unknown> } | { ok: false; response: Response }> {
  if (!isPlainRecord(body)) return { ok: false, response: jsonError(400, "invalid_request") };
  try {
    return { ok: true, digest: await adminBindingDigest(action, body), body };
  } catch (e) {
    if (isRefusal(e)) return { ok: false, response: jsonError(400, "invalid_request") };
    throw e;
  }
}

/** POST /admin/<action>/begin */
export async function adminBegin(req: Request, ctx: GateCtx, action: string): Promise<Response> {
  const g = await guardMutation(req, ctx, ADMIN_CSRF_PURPOSE, null);
  if (!g.ok) return g.response;
  if ((await currentAdmin(ctx)) === null) return statusPage(403);
  const d = await digestOr400(action, g.body.body);
  if (!d.ok) return d.response;
  const begun = await ctx.user.beginAdminAssertion({ identityRef: await identityRefOf(ctx.identity), rpID: rpOf(ctx).rpID, bindingDigest: d.digest });
  if (begun === null) return jsonError(409, "no_passkey");
  return jsonResponse(200, { nonce: begun.nonce, options: begun.options });
}

export type AdminFinish = { ok: true; admin: DirectoryRow; body: Record<string, unknown> } | { ok: false; response: Response };

/**
 * POST /admin/<action>/finish, up to the action itself: on `ok` the caller
 * performs `action` with `body` (and validates it; it was signed, not checked).
 */
export async function adminFinish(req: Request, ctx: GateCtx, action: string): Promise<AdminFinish> {
  const g = await guardMutation(req, ctx, ADMIN_CSRF_PURPOSE, null);
  if (!g.ok) return g;
  if ((await currentAdmin(ctx)) === null) return { ok: false, response: statusPage(403) };
  const d = await digestOr400(action, g.body.body);
  if (!d.ok) return d;
  const { nonce, response } = g.body;
  if (!isToken(nonce) || !isPlainRecord(response)) return { ok: false, response: jsonError(403, "assertion_refused", { reason: "malformed" }) };
  const r = await ctx.user.finishAdminAssertion({
    identityRef: await identityRefOf(ctx.identity),
    ...rpOf(ctx),
    nonce,
    bindingDigest: d.digest,
    assertion: response as never,
  });
  if (!r.ok) {
    // §5.8, decision 37: count, audit, and notify the admin and the other admins
    if (r.reason === "counter" && ctx.userId !== null) await onPasskeySuspended(ctx, ctx.userId, r);
    return { ok: false, response: jsonError(403, "assertion_refused", { reason: r.reason }) };
  }
  // re-read at finish, after the ceremony: a demotion or removal meanwhile refuses
  const admin = await currentAdmin(ctx);
  if (admin === null) return { ok: false, response: statusPage(403) };
  return { ok: true, admin, body: d.body };
}

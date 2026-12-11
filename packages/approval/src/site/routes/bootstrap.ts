// SPDX-License-Identifier: BUSL-1.1
/**
 * `/admin/bootstrap` (Q15, §5.7, E4): the first admin of a tenant.
 *
 * The operator script sets `APPROVALS_BOOTSTRAP_KEY`, prints it once with
 * this URL and deletes the secret afterwards. Behind Access like every other
 * route; the route needs a verified identity but neither an identity link
 * nor an admin role.
 *
 *   GET  /admin/bootstrap  the form (404 while no secret is set)
 *   POST /admin/bootstrap  { csrf, key } → 404 without a secret → guards →
 *                          constant-time key check → TenantDO.bootstrapAdmin
 *                          (refused once anyone has enrolled or holds a
 *                          credential; binds the admin to this identity) →
 *                          an enrolment ticket → `{ enrolUrl }`.
 *
 * The enrolment URL carries the ticket in its fragment and is returned only
 * to the identity it was issued for; enrolling still needs that identity.
 */
import { auditLine } from "../../audit/log-line";
import { constantTimeEqual, utf8 } from "../../util/bytes";
import { sha256 } from "../../util/lp";
import type { DirectoryRpc } from "../../tenant/directory";
import type { TicketsRpc } from "../../tenant/tickets";
import type { Route, SiteHandler } from "../context";
import { issueCsrfFor } from "../csrf";
import { guardMutation } from "../guards";
import { jsonResponse, notFoundPage } from "../headers";
import { bootstrapPageResponse } from "../pages/bootstrap-page";
import { actorOf, identityClaim, jsonError } from "./enrol";

export const BOOTSTRAP_CSRF_PURPOSE = "bootstrap";
const KEY_MAX = 512;

export type BootstrapTenant = Pick<DirectoryRpc, "bootstrapAdmin"> & Pick<TicketsRpc, "issueTicket">;

function secretOf(env: { APPROVALS_BOOTSTRAP_KEY?: string }): string | null {
  const k = env.APPROVALS_BOOTSTRAP_KEY;
  return typeof k === "string" && k.length > 0 ? k : null;
}

/**
 * Whether `presented` is the bootstrap secret. Both sides are digested with
 * SHA-256 first and the digests compared in constant time, so neither the
 * length nor the position of a difference shows in the timing.
 */
export async function bootstrapKeyMatches(secret: string, presented: unknown): Promise<boolean> {
  if (typeof presented !== "string" || presented.length === 0 || presented.length > KEY_MAX) return false;
  const [a, b] = await Promise.all([sha256(utf8(secret)), sha256(utf8(presented))]);
  return constantTimeEqual(a, b);
}

/** GET /admin/bootstrap */
export const bootstrapPage: SiteHandler<unknown, BootstrapTenant> = async (_req, ctx) => {
  if (secretOf(ctx.env) === null) return notFoundPage();
  const csrf = await issueCsrfFor(ctx, BOOTSTRAP_CSRF_PURPOSE);
  return bootstrapPageResponse({ host: ctx.tenant.host, csrf, email: typeof ctx.identity.email === "string" ? ctx.identity.email : null });
};

/** POST /admin/bootstrap */
export const bootstrapPost: SiteHandler<unknown, BootstrapTenant> = async (req, ctx) => {
  const secret = secretOf(ctx.env);
  if (secret === null) return notFoundPage();
  const g = await guardMutation(req, ctx, BOOTSTRAP_CSRF_PURPOSE, null);
  if (!g.ok) return g.response;
  if (!(await bootstrapKeyMatches(secret, g.body.key))) {
    // N2: leave a trace of every failed attempt; never any key material
    await auditLine(ctx.env, { event: "bootstrap.refused", tenant: ctx.tenant.tenant }, ctx.now());
    return jsonError(403, "wrong_key");
  }
  const r = await ctx.tenantDo.bootstrapAdmin(identityClaim(ctx.identity));
  if (!r.ok) return jsonError(r.reason === "email_required" ? 403 : 409, r.reason);
  const ticket = await ctx.tenantDo.issueTicket({ userId: r.userId, kind: "enrol", issuedBy: "bootstrap" }, actorOf(ctx.identity));
  return jsonResponse(200, { enrolUrl: `https://${ctx.tenant.host}/enrol#${ticket.secret}`, expiresAt: ticket.expiresAt });
};

export const BOOTSTRAP_ROUTES: Route<unknown, BootstrapTenant>[] = [
  { method: "GET", path: "/admin/bootstrap", access: "authenticated", allowUnlinked: true, handler: bootstrapPage },
  { method: "POST", path: "/admin/bootstrap", access: "authenticated", allowUnlinked: true, handler: bootstrapPost },
];

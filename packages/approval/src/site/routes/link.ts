// SPDX-License-Identifier: BUSL-1.1
/**
 * `/link` (§3.3, Q25, I14): link a provider principal to the signed-in user
 * with the eight-character code the model showed them.
 *
 *   GET  /link         the form
 *   POST /link/lookup  { csrf, code } → TenantDO.lookupLinkCode(code, userId)
 *                      → deployment, quoted principal (cut at 64 code
 *                      points), session reference, client label
 *   POST /link/begin   { csrf, code } → lookup again (what is signed is what
 *                      the code links now) → the user object mints a nonce
 *                      bound to the code hash, deployment and principal →
 *                      assertion options plus that binding
 *   POST /link/finish  { csrf, code, nonce, assertion, deployment, principal }
 *                      → the user object verifies the assertion over that
 *                      binding and spends the nonce → TenantDO.redeemLinkCode
 *                      (code, userId) → the principal is linked to this user
 *
 * The userId is always the signed-in user's (G1); codes live in the tenant
 * object of the host's tenant only (I14). Typed codes are trimmed, stripped
 * of spaces and dashes and upper-cased before they reach the store
 * (decision 34). Each lookup of an existing code counts against its five
 * lookups (lookup and begin are one each); wrong guesses count against the
 * user and the tenant in the store.
 */
import type { AuditChainRpc } from "../../tenant/audit-chain";
import type { DirectoryRpc } from "../../tenant/directory";
import type { LinkCodesRpc, RedeemLinkResult } from "../../tenant/link-codes";
import type { EnrolServiceRpc } from "../../user/enrol-service";
import { utf8 } from "../../util/bytes";
import { isToken } from "../../util/ids";
import { sha256Hex } from "../../util/lp";
import type { Route, SiteContext, SiteHandler } from "../context";
import { identityRefOf, issueCsrfFor } from "../csrf";
import { guardSignedIn } from "../guards";
import { jsonResponse, statusPage } from "../headers";
import { linkPageResponse } from "../pages/link-page";
import { onPasskeySuspended, type SuspensionUsers } from "./approvals";
import { actorOf, jsonError, rpOf } from "./enrol";

export const LINK_CSRF_PURPOSE = "link";
const CODE_INPUT_MAX = 64;
const PRINCIPAL_SHOWN = 64;

export type LinkTenant = Pick<LinkCodesRpc, "lookupLinkCode" | "redeemLinkCode"> & Pick<AuditChainRpc, "appendAudit"> & Pick<DirectoryRpc, "setCredentialCount" | "listUsers">;
/** `forUser` sends suspension notices to the owner and the tenant admins (decision 41; userIds from `listUsers` only, G1). */
export type LinkUser = Pick<EnrolServiceRpc, "beginLinkAssertion" | "finishLinkAssertion"> & SuspensionUsers;
type Ctx = SiteContext<LinkUser, LinkTenant>;

/** A typed code as the store expects it: no surrounding or inner spaces or dashes, upper case; null for a non-string or overlong input. */
export function normaliseLinkCode(x: unknown): string | null {
  if (typeof x !== "string" || x.length > CODE_INPUT_MAX) return null;
  return x.replace(/[\s-]/gu, "").toUpperCase();
}

/** The principal as `/link` shows it (Q25): quoted, cut at 64 code points with an ellipsis. */
export function principalShown(principal: string): string {
  const cps = [...principal];
  return cps.length > PRINCIPAL_SHOWN ? `"${cps.slice(0, PRINCIPAL_SHOWN).join("")}…"` : `"${principal}"`;
}

const INVALID = () => jsonError(404, "invalid_code");

const REDEEM_STATUS: Record<Extract<RedeemLinkResult, { ok: false }>["reason"], number> = {
  invalid_code: 404,
  too_many_attempts: 429,
  principal_taken: 409,
  user_inactive: 403,
};

/** GET /link */
export const linkPage: SiteHandler<LinkUser, LinkTenant> = async (_req, ctx) => {
  if (ctx.userId === null) return statusPage(403);
  const csrf = await issueCsrfFor(ctx, LINK_CSRF_PURPOSE);
  return linkPageResponse({ csrf });
};

/** POST /link/lookup */
export const linkLookup: SiteHandler<LinkUser, LinkTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, LINK_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const code = normaliseLinkCode(g.body.code);
  if (code === null) return INVALID();
  const info = await ctx.tenantDo.lookupLinkCode(code, g.userId);
  if (info === null) return INVALID();
  return jsonResponse(200, {
    deployment: info.deployment,
    principal: principalShown(info.principal),
    sessionRef: info.sessionRef,
    ...(typeof info.clientLabel === "string" ? { clientLabel: info.clientLabel } : {}),
  });
};

/** POST /link/begin */
export const linkBegin: SiteHandler<LinkUser, LinkTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, LINK_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const code = normaliseLinkCode(g.body.code);
  if (code === null) return INVALID();
  const info = await ctx.tenantDo.lookupLinkCode(code, g.userId);
  if (info === null) return INVALID();
  const binding = { codeHash: await sha256Hex(utf8(code)), deployment: info.deployment, principal: info.principal };
  const begun = await ctx.user.beginLinkAssertion({ identityRef: await identityRefOf(ctx.identity), rpID: rpOf(ctx).rpID, ...binding });
  if (begun === null) return jsonError(409, "no_passkey");
  return jsonResponse(200, { nonce: begun.nonce, options: begun.options, binding: { deployment: info.deployment, principal: info.principal } });
};

/** POST /link/finish */
export const linkFinish: SiteHandler<LinkUser, LinkTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, LINK_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const { nonce, assertion, deployment, principal } = g.body;
  const code = normaliseLinkCode(g.body.code);
  if (code === null) return INVALID();
  if (!isToken(nonce) || typeof assertion !== "object" || assertion === null || typeof deployment !== "string" || typeof principal !== "string") {
    return jsonError(403, "passkey_refused", { reason: "malformed" });
  }
  // the assertion must be over exactly what begin showed for this code; the nonce is spent here
  const verified = await ctx.user.finishLinkAssertion({
    identityRef: await identityRefOf(ctx.identity),
    ...rpOf(ctx),
    nonce,
    assertion: assertion as never,
    codeHash: await sha256Hex(utf8(code)),
    deployment,
    principal,
  });
  if (!verified.ok) {
    if (verified.reason === "counter") await onPasskeySuspended(ctx, g.userId, verified);
    return jsonError(403, "passkey_refused", { reason: verified.reason });
  }
  const r = await ctx.tenantDo.redeemLinkCode(code, g.userId, actorOf(ctx.identity));
  if (!r.ok) return jsonError(REDEEM_STATUS[r.reason] ?? 403, r.reason);
  // N4: the answer names what the store linked. A code names one (deployment,
  // principal) for its whole life and the assertion was bound to it, so this
  // is what the user confirmed.
  return jsonResponse(200, { ok: true, deployment: r.deployment, principal: principalShown(r.principal) });
};

export const LINK_ROUTES: Route<LinkUser, LinkTenant>[] = [
  { method: "GET", path: "/link", access: "authenticated", handler: linkPage },
  { method: "POST", path: "/link/lookup", access: "authenticated", handler: linkLookup },
  { method: "POST", path: "/link/begin", access: "authenticated", handler: linkBegin },
  { method: "POST", path: "/link/finish", access: "authenticated", handler: linkFinish },
];

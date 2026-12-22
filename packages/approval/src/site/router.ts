// SPDX-License-Identifier: BUSL-1.1
/**
 * The approval site's route table and request pipeline (§2.3, Q19).
 *
 * Pipeline, in order; each step refuses before the next runs:
 *  1. Deployment config: `TENANTS`, `PROVIDERS`, `VERIFIERS`,
 *     `APPROVAL_RETENTION_DAYS` and `DEVICE_SERVER_KEYS` must parse and no two tenants may share an
 *     identity scope (`identityConfigsDistinct`; a throw counts as false).
 *     Otherwise every request is the one 404 (G2, decisions 27, 32 and 103).
 *  2. Host → tenant through `TENANTS` only; unknown → 404, before any object
 *     is addressed (G1).
 *  3. Public routes (`/sw.js`, `/manifest.webmanifest`, `/icons/*`): fixed
 *     constants; nothing of the request is read.
 *  4. `SITE_RATE_LIMIT` by client address → 429.
 *  5. The tenant's browser identity adapter (`identityFor`): no adapter →
 *     403; no identity → the adapter's challenge (never 2xx) and one
 *     `identity.refused` AUDIT line with the tenant and a fixed reason code.
 *  6. Route match: unknown path → 404, known path with another method → 405.
 *  7. Any method but GET must come from this tenant's own origin (a belt to
 *     each POST handler's own `guardMutation`, G12).
 *  8. `TenantDO.resolveIdentity` → the signed-in user's directory userId, or
 *     null. Unlinked identities reach only routes marked `allowUnlinked`
 *     (`/enrol*`, `/admin/bootstrap`, the page assets); elsewhere a fixed
 *     "not enrolled" 403.
 *  9. The handler, with object handles built here and nowhere else: `ctx.tenantDo` is
 *     the tenant's object; `ctx.user` is the signed-in user's own object plus
 *     `forUser(userId)`, which addresses another user's object only after the
 *     tenant's directory confirms that userId (G1). An exception anywhere is
 *     a fixed 500 page, never a partial answer (G2), and one `site.error`
 *     AUDIT line with fixed fields. A config failure writes `config.invalid`
 *     once per isolate and value.
 */
import type { TenantConfig } from "@papers-please/contract";
import { configGate } from "../config/gate";
import { tenantByHost } from "../config/tenants";
import type { Env } from "../env";
import { identityRefusalOf } from "../identity/refusal";
import { identityFor } from "../identity/registry";
import { auditLine } from "../audit/log-line";
import { tenantObject, type TenantApi } from "../tenant/tenant-do";
import { userObject, type UserApi } from "../user/user-do";
import { refusal, refusalCodeOf, type ErrorCode } from "../util/errors";
import { ADMIN_JS } from "./assets/admin-js";
import { APP_CSS } from "./assets/app-css";
import { APPROVE_JS } from "./assets/approve-js";
import { DEVICES_JS } from "./assets/devices-js";
import type { PublicContext, Route, SiteContext } from "./context";
import { methodNotAllowed, requireSameOrigin } from "./guards";
import { notFoundPage, securityHeaders, statusPage, typedResponse } from "./headers";
import { notEnrolledPage } from "./pages/not-enrolled-page";
import { limitSite } from "./rate-limit";
import { ADMIN_ROUTES } from "./routes/admin";
import { APPROVAL_ROUTES } from "./routes/approvals";
import { BOOTSTRAP_ROUTES } from "./routes/bootstrap";
import { DEVICES_ROUTES } from "./routes/devices";
import { ENROL_ROUTES } from "./routes/enrol";
import { GRANTS_ROUTES } from "./routes/grants";
import { LINK_ROUTES } from "./routes/link";
import { staticResponse } from "./static";

// ---------------------------------------------------------------------------
// What handlers may reach

/** The signed-in user's own object: the methods the site's handlers call on it. */
export const SELF_METHODS = [
  "listPending",
  "viewApproval",
  "listHomeHistory",
  "beginApproval",
  "approveWithAssertion",
  "approveWithSession",
  "declineApproval",
  "listCredentials",
  "listSubscriptions",
  "addSubscription",
  "removeSubscription",
  "beginAddPasskey",
  "finishAddPasskey",
  "beginRemovePasskey",
  "finishRemovePasskey",
  "beginLinkAssertion",
  "finishLinkAssertion",
  "listGrants",
  "revokeGrant",
  "beginAdminAssertion",
  "finishAdminAssertion",
  // /devices pp section (P4B-12); never the device-call methods, which only the DeviceApi handler reaches
  "enrolDeviceBegin",
  "enrolDeviceFinish",
  "allowDeviceBegin",
  "allowDeviceFinish",
  "listOwnDevices",
  "revokeOwnDevice",
  // standing approvals (Card D1): the owner's list, revoke and the approval page's offer; never a create here
  "listStanding",
  "revokeStanding",
  "standingOffer",
  // SA-R43: a read-only flag from the owner's own history for /grants (never on OTHER_USER_METHODS)
  "standingNoticeUndelivered",
  // /grants configured standing approvals (Card G1): the owner's own ceremony and the ?from= prefill
  "beginStandingCreate",
  "finishStandingCreate",
  "standingPrefill",
] as const satisfies readonly (keyof UserApi)[];

/** Another user's object (enrolment by ticket, suspension notices, admin actions). */
export const OTHER_USER_METHODS = [
  "beginRegistration",
  "checkRegistration",
  "commitRegistration",
  "notifySuspension",
  "listGrants",
  "revokeGrant",
  "deprovision",
  "sendRecoveryNotice",
  // card ADM (SR-D22): the text of a flagged review, behind the admin route's role, policy and directory checks
  "readReviewForAdmin",
  // an admin may revoke a user's standing approvals, never create one (S5)
  "revokeAllStanding",
] as const satisfies readonly (keyof UserApi)[];

export type OtherUser = Pick<UserApi, (typeof OTHER_USER_METHODS)[number]>;
export type SiteUser = Pick<UserApi, (typeof SELF_METHODS)[number]> & { forUser(userId: string): OtherUser };
export type SiteTenant = TenantApi;

type AnyFn = (...a: unknown[]) => Promise<unknown>;

function delegate<K extends string>(methods: readonly K[], target: () => Promise<unknown>): Record<K, AnyFn> {
  const out = {} as Record<K, AnyFn>;
  for (const m of methods) out[m] = async (...a: unknown[]) => ((await target()) as Record<K, AnyFn>)[m](...a);
  return out;
}

/**
 * `ctx.user`: the signed-in user's object (`userId` from `resolveIdentity`)
 * and `forUser`, which first asks the tenant's directory for `userId` and
 * refuses one it does not hold (G1). With no signed-in user (an unlinked
 * identity on an `allowUnlinked` route) every own-object method refuses.
 */
export function siteUser(env: Pick<Env, "USER_DO">, tenant: string, userId: string | null, tenantDo: Pick<TenantApi, "getUser">): SiteUser {
  const self = delegate(SELF_METHODS, async () => {
    if (userId === null) throw refusal("invalid_request");
    return userObject(env, { tenant, userId }, SELF_METHODS);
  });
  const forUser = (other: string): OtherUser => {
    let checked: Promise<OtherUser> | undefined;
    const target = () =>
      (checked ??= (async () => {
        const row = await tenantDo.getUser(other);
        if (row === null || row.userId !== other) throw refusal("invalid_request");
        return userObject(env, { tenant, userId: other }, OTHER_USER_METHODS);
      })());
    return delegate(OTHER_USER_METHODS, target) as unknown as OtherUser;
  };
  return { ...(self as unknown as Pick<UserApi, (typeof SELF_METHODS)[number]>), forUser };
}

// ---------------------------------------------------------------------------
// Route table

type SiteRoute = Route<SiteUser, SiteTenant>;

function assetResponse(body: string, contentType: string): Response {
  return typedResponse(200, body, contentType);
}

const JS = "text/javascript; charset=utf-8";

/** Page scripts and the stylesheet (Q19): constants, behind sign-in, reachable while unlinked so /enrol works. */
export const ASSET_ROUTES: SiteRoute[] = [
  { method: "GET", path: "/assets/app.css", access: "authenticated", allowUnlinked: true, handler: async () => assetResponse(APP_CSS, "text/css; charset=utf-8") },
  { method: "GET", path: "/assets/approve.js", access: "authenticated", allowUnlinked: true, handler: async () => assetResponse(APPROVE_JS, JS) },
  { method: "GET", path: "/assets/devices.js", access: "authenticated", allowUnlinked: true, handler: async () => assetResponse(DEVICES_JS, JS) },
  { method: "GET", path: "/assets/admin.js", access: "authenticated", allowUnlinked: true, handler: async () => assetResponse(ADMIN_JS, JS) },
];

/** The bypass asset with the site's security headers added; its own caching and type headers are kept (review N2). */
const staticHandler = async (req: Request, ctx: PublicContext): Promise<Response> => {
  const res = staticResponse(req.method, ctx.url.pathname);
  if (res === null) return notFoundPage();
  for (const [k, v] of securityHeaders()) if (k.toLowerCase() !== "cache-control") res.headers.set(k, v);
  return res;
};

/** The only public routes (§2.3 "bypass"). */
export const PUBLIC_ROUTES: SiteRoute[] = (["GET", "HEAD"] as const).flatMap((method): SiteRoute[] => [
  { method, path: "/sw.js", access: "public", handler: staticHandler },
  { method, path: "/manifest.webmanifest", access: "public", handler: staticHandler },
  { method, pattern: /^\/icons\/[^/]+$/, access: "public", handler: staticHandler },
]);

/**
 * A route table typed for `U`/`T`, accepted only when the router's `ctx.user`
 * and `ctx.tenantDo` provide everything it needs (review N1): a table whose
 * `U` asks for a method `SiteUser` lacks fails to compile here, not at the
 * first click.
 */
function mount<U, T>(
  routes: readonly Route<U, T>[],
  ..._provided: [SiteUser] extends [U] ? ([SiteTenant] extends [T] ? [] : [never]) : [never]
): SiteRoute[] {
  return routes as unknown as SiteRoute[];
}

/** Every route of §2.3, in match order. */
export const ROUTES: readonly SiteRoute[] = Object.freeze([
  ...PUBLIC_ROUTES,
  ...ASSET_ROUTES,
  ...mount(APPROVAL_ROUTES),
  ...mount(ENROL_ROUTES),
  ...mount(DEVICES_ROUTES),
  ...mount(LINK_ROUTES),
  ...mount(BOOTSTRAP_ROUTES),
  ...mount(GRANTS_ROUTES),
  ...mount(ADMIN_ROUTES),
]);

function pathMatches(r: SiteRoute, path: string): boolean {
  return r.path !== undefined ? r.path === path : r.pattern.test(path);
}

type Match = { route: SiteRoute } | { allow: string[] } | null;

/** The route for `method path`; `{ allow }` when only the method is wrong; null when no route has the path. */
export function matchRoute(routes: readonly SiteRoute[], method: string, path: string): Match {
  const allow: string[] = [];
  for (const r of routes) {
    if (!pathMatches(r, path)) continue;
    if (r.method === method) return { route: r };
    if (!allow.includes(r.method)) allow.push(r.method);
  }
  return allow.length > 0 ? { allow } : null;
}

// ---------------------------------------------------------------------------
// Pipeline

/** The site's response to `req` (Q19). Never throws. */
export async function handleSite(req: Request, env: Env, now: () => number = () => Date.now()): Promise<Response> {
  let tenantSlug: string | undefined;
  let routeName: string | undefined;
  try {
    if (!(await configGate(env, now()))) return notFoundPage();
    const url = new URL(req.url);
    const tenant: TenantConfig | null = tenantByHost(env, url.host);
    if (tenant === null) return notFoundPage();
    tenantSlug = tenant.tenant;
    const path = url.pathname;

    const pub = matchRoute(PUBLIC_ROUTES, req.method, path);
    if (pub !== null) {
      if (!("route" in pub)) return methodNotAllowed(pub.allow);
      const r = pub.route;
      if (r.access !== "public") return notFoundPage();
      return await r.handler(req, { env, tenant, url, now });
    }

    const limited = await limitSite(env, req);
    if (limited !== null) return limited;

    const adapter = identityFor(tenant);
    if (adapter === null) return statusPage(403);
    const identity = await adapter.verify(req, tenant);
    if (identity === null) {
      // Fixed fields only (G9): the tenant slug and the adapter's reason code; never the token, a claim or the path.
      await auditLine(env, { event: "identity.refused", tenant: tenant.tenant, code: identityRefusalOf(req) ?? "unspecified" }, now()).catch(() => undefined);
      return adapter.challenge(req, tenant);
    }

    const m = matchRoute(ROUTES, req.method, path);
    if (m === null) return notFoundPage();
    if (!("route" in m)) return methodNotAllowed(m.allow);
    const route = m.route;
    routeName = route.path ?? route.pattern.source;
    if (route.access !== "authenticated") return notFoundPage();

    if (req.method !== "GET") {
      const cross = requireSameOrigin(req, tenant);
      if (cross !== null) return cross;
    }

    const tenantDo = tenantObject(env, tenant.tenant);
    const resolved = await tenantDo.resolveIdentity(identity.issuer, identity.subject);
    const userId = resolved !== null && resolved.status === "active" ? resolved.userId : null;
    if (userId === null && route.allowUnlinked !== true) return notEnrolledPage();

    const ctx: SiteContext<SiteUser, SiteTenant> = {
      env,
      tenant,
      url,
      now,
      identity,
      userId,
      user: siteUser(env, tenant.tenant, userId, tenantDo),
      tenantDo,
    };
    return await route.handler(req, ctx);
  } catch (e) {
    // Fixed fields only (G9): the tenant slug, the route-table path and a refusal code; never the error's text.
    const code: ErrorCode = refusalCodeOf(e) ?? "unavailable";
    const entry = { event: "site.error" as const, code, ...(tenantSlug !== undefined ? { tenant: tenantSlug } : {}), ...(routeName !== undefined ? { route: routeName } : {}) };
    await auditLine(env, entry, Date.now()).catch(() => undefined);
    return statusPage(500);
  }
}

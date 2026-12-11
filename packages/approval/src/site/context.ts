// SPDX-License-Identifier: BUSL-1.1
/**
 * Route and handler shapes for the approval site (§6 "Route handlers", Q19).
 *
 * The router (P1-13) resolves the tenant from `Host`, applies the rate limit,
 * verifies the browser identity through the tenant's configured adapter and
 * resolves it in the directory before calling an authenticated handler.
 * Handlers never build a Durable Object stub and never read tenant, user or
 * identity from the request: everything server-derived arrives in the
 * context.
 */
import type { TenantConfig, VerifiedIdentity } from "@papers-please/contract";
import type { Env } from "../env";

/** What every handler gets. */
export interface PublicContext {
  env: Env;
  tenant: TenantConfig;
  url: URL;
  /** Milliseconds since the epoch (injected; handlers never call `Date.now()`). */
  now(): number;
}

/**
 * What an authenticated handler gets. `userId` is null only on routes that
 * set `allowUnlinked` (the identity has no `identity_link` in this tenant).
 * `user` is the subset of user `Rpc` interfaces the handler needs (stubs for
 * `userId`'s object, built by the router); `tenantDo` the tenant's.
 */
export interface SiteContext<U = unknown, T = unknown> extends PublicContext {
  identity: VerifiedIdentity;
  userId: string | null;
  user: U;
  tenantDo: T;
}

export type SiteHandler<U = unknown, T = unknown> = (req: Request, ctx: SiteContext<U, T>) => Promise<Response>;

/** A handler for a route that needs no identity (constants only, §5.6 bypass assets). */
export type PublicHandler = (req: Request, ctx: PublicContext) => Promise<Response>;

/** `public` routes never see an identity; `authenticated` routes refuse without one (§3.7 rule 3). */
export type RouteAccess = "public" | "authenticated";

/** An exact path, or a pattern matched against the whole path (anchor it). */
export type RouteMatch = { path: string; pattern?: never } | { pattern: RegExp; path?: never };

export type Route<U = unknown, T = unknown> = RouteMatch & { method: string } & (
    | { access: "public"; handler: PublicHandler }
    | {
        access: "authenticated";
        handler: SiteHandler<U, T>;
        /** Reachable by a verified identity with no directory link (only `/enrol` and `/admin/bootstrap`, Q19). */
        allowUnlinked?: true;
      }
  );

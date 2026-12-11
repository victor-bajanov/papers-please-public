// SPDX-License-Identifier: Apache-2.0
/** The browser sign-in seam (design §3.7). */

/**
 * Seconds since the Unix epoch (an alias of `number`, for documentation).
 * Used for authentication times; record timestamps such as
 * `ApprovalRecord.createdAt` are milliseconds.
 */
export type EpochSeconds = number;

/**
 * Per-adapter identity configuration: a tagged union selected by `kind`.
 * The adapter for that kind validates the remaining fields.
 */
export interface IdentityConfig {
  readonly kind: string;
  readonly [field: string]: unknown;
}

/** One tenant, as configured in the approvals Worker's `TENANTS` var. */
export interface TenantConfig {
  /** Tenant slug, `^[a-z0-9][a-z0-9-]{0,30}$`. */
  tenant: string;
  /** The tenant's approval site hostname, lower-case. */
  host: string;
  identity: IdentityConfig;
}

export interface VerifiedIdentity {
  /** Stable id of the identity source for this tenant. */
  issuer: string;
  /** Stable per user within issuer. */
  subject: string;
  /** Display only, never a key. */
  email?: string;
  /** When the user last authenticated (T1 freshness), seconds since the epoch. */
  authTime: EpochSeconds;
  /** Opaque, stable for this sign-in session (CSRF binding, audit). */
  sessionRef: string;
}

export type RouteHandler = (req: Request, tenant: TenantConfig) => Promise<Response>;

export interface AdapterRoute {
  method: string;
  /** Under `/auth/*`. */
  path: string;
  handler: RouteHandler;
}

export interface BrowserIdentity {
  /** "access" | "oidc" | … */
  readonly kind: string;
  /** Who is at the browser, or null. Never throws for a bad credential. */
  verify(req: Request, tenant: TenantConfig): Promise<VerifiedIdentity | null>;
  /**
   * What to do with an unauthenticated browser request: a redirect to start
   * sign-in (in-house) or a plain 403 (an adapter whose gateway redirects by itself).
   */
  challenge(req: Request, tenant: TenantConfig): Response;
  /** Extra routes the adapter owns, mounted under /auth/*. */
  routes?(): AdapterRoute[];
}

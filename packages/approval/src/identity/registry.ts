// SPDX-License-Identifier: BUSL-1.1
/**
 * The identity registry (§3.7 rules 5 and 6): a tenant's `identity.kind`
 * selects exactly one adapter; an unknown kind, a config the adapter refuses,
 * or an adapter registered under another kind gives no adapter, and the
 * tenant then refuses every authenticated route. There is no fallback
 * between kinds (P11).
 *
 * The adapter is returned wrapped so the seam itself enforces the contract
 * whatever the adapter does (G2): `verify` only answers for the tenant it was
 * looked up for, an exception becomes `null`, a malformed identity becomes
 * `null` (including any lone surrogate) and extra fields are dropped; a `challenge` that would let the
 * request through (2xx) or throws becomes a 403. A refusal the seam makes
 * itself is noted as `adapter_error` (`noteIdentityRefusal`); an adapter's own
 * note, made first, stays.
 */
import type { BrowserIdentity, IdentityConfig, TenantConfig, VerifiedIdentity } from "@papers-please/contract";
import { statusPage } from "../site/headers";
import { AccessIdentity, validateAccessConfig, type AccessConfig } from "./access";
import { noteIdentityRefusal } from "./refusal";
import { isWellFormedText } from "./text";

export interface IdentityKind {
  /** The validated config, or null when the tenant's config is unusable. */
  validate(config: IdentityConfig): unknown;
  /** One instance per isolate (it may cache, e.g. signing keys). */
  adapter: BrowserIdentity;
  /**
   * What makes a credential belong to one tenant (Access: the application
   * `aud`). Two tenants with the same scope would accept each other's
   * credentials, so `identityConfigsDistinct` refuses that config.
   */
  scopeKey?(validated: unknown): string;
}

const MAX_FIELD = 1024;

function nonEmpty(x: unknown): x is string {
  return isWellFormedText(x, MAX_FIELD);
}

/** A copy of `x` holding only the `VerifiedIdentity` fields, or null when any is malformed. */
export function sanitiseIdentity(x: unknown): VerifiedIdentity | null {
  if (typeof x !== "object" || x === null) return null;
  const v = x as Record<string, unknown>;
  if (!nonEmpty(v.issuer) || !nonEmpty(v.subject) || !nonEmpty(v.sessionRef)) return null;
  if (typeof v.authTime !== "number" || !Number.isFinite(v.authTime)) return null;
  if (v.email !== undefined && !nonEmpty(v.email)) return null;
  const out: VerifiedIdentity = { issuer: v.issuer, subject: v.subject, authTime: v.authTime, sessionRef: v.sessionRef };
  if (v.email !== undefined) out.email = v.email;
  return out;
}

function sameTenant(a: TenantConfig, b: TenantConfig): boolean {
  if (a === b) return true;
  try {
    return a.tenant === b.tenant && a.host === b.host && JSON.stringify(a.identity) === JSON.stringify(b.identity);
  } catch {
    return false;
  }
}

function guarded(adapter: BrowserIdentity, bound: TenantConfig): BrowserIdentity {
  const wrapper: BrowserIdentity = {
    kind: adapter.kind,
    async verify(req, tenant) {
      if (!sameTenant(tenant, bound)) {
        noteIdentityRefusal(req, "adapter_error");
        return null;
      }
      try {
        const raw: unknown = await adapter.verify(req, bound);
        if (raw === null) return null;
        const identity = sanitiseIdentity(raw);
        if (identity === null) noteIdentityRefusal(req, "adapter_error");
        return identity;
      } catch {
        noteIdentityRefusal(req, "adapter_error");
        return null;
      }
    },
    challenge(req, tenant) {
      try {
        const res = adapter.challenge(req, tenant);
        return res instanceof Response && (res.status < 200 || res.status >= 300) ? res : statusPage(403);
      } catch {
        return statusPage(403);
      }
    },
  };
  const routes = adapter.routes;
  if (routes !== undefined) wrapper.routes = () => routes.call(adapter);
  return Object.freeze(wrapper);
}

/** A lookup over `kinds` (own keys only), memoised per tenant config object. */
export function createIdentityRegistry(
  kinds: Readonly<Record<string, IdentityKind>>,
): (tenant: TenantConfig) => BrowserIdentity | null {
  const table = new Map<string, IdentityKind>(Object.entries(kinds));
  const memo = new WeakMap<TenantConfig, BrowserIdentity | null>();
  const build = (tenant: TenantConfig): BrowserIdentity | null => {
    const kind = tenant.identity?.kind;
    if (typeof kind !== "string") return null;
    const entry = table.get(kind);
    if (entry === undefined || entry.adapter.kind !== kind) return null;
    let valid: unknown;
    try {
      valid = entry.validate(tenant.identity);
    } catch {
      return null;
    }
    if (valid === null || valid === undefined) return null;
    return guarded(entry.adapter, tenant);
  };
  return (tenant) => {
    if (typeof tenant !== "object" || tenant === null) return null;
    if (memo.has(tenant)) return memo.get(tenant) ?? null;
    const adapter = build(tenant);
    memo.set(tenant, adapter);
    return adapter;
  };
}

const DEFAULT_KINDS: Readonly<Record<string, IdentityKind>> = {
  access: {
    validate: validateAccessConfig,
    adapter: new AccessIdentity(),
    scopeKey: (c) => (c as AccessConfig).aud,
  },
};

/** The adapter for `tenant.identity.kind`, or null (the tenant refuses every authenticated route). */
export const identityFor = createIdentityRegistry(DEFAULT_KINDS);

/**
 * False when two tenants' identity configs share a scope (Access: the same
 * `aud`), which would let a credential for one be accepted by the other
 * (threat 10). The router treats false like a config that fails to parse
 * (G2: every route 404). Tenants whose kind is unknown or whose config is
 * invalid are skipped: they refuse every authenticated route anyway.
 */
export function identityConfigsDistinct(
  tenants: Iterable<TenantConfig>,
  kinds: Readonly<Record<string, IdentityKind>> = DEFAULT_KINDS,
): boolean {
  const table = new Map<string, IdentityKind>(Object.entries(kinds));
  const seen = new Set<string>();
  for (const tenant of tenants) {
    const kind = tenant.identity?.kind;
    if (typeof kind !== "string") continue;
    const entry = table.get(kind);
    if (entry?.scopeKey === undefined) continue;
    let validated: unknown;
    try {
      validated = entry.validate(tenant.identity);
    } catch {
      continue;
    }
    if (validated === null || validated === undefined) continue;
    const key = JSON.stringify([kind, entry.scopeKey(validated)]);
    if (seen.has(key)) return false;
    seen.add(key);
  }
  return true;
}

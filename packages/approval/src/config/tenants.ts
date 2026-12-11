// SPDX-License-Identifier: BUSL-1.1
/**
 * The `TENANTS` registry (§2.2, §3.4): `tenant → { host, identity }`. The
 * whole config is valid or none of it is (G2): a malformed entry, a bad slug,
 * an upper-case or malformed host, or a duplicate host or slug makes every
 * lookup fail. `identity` is left opaque (`{ kind, …rest }`) for the
 * identity registry to validate per kind. Parsing is memoised per isolate on
 * the raw string; returned configs are frozen.
 */
import type { IdentityConfig, TenantConfig } from "@papers-please/contract";
import type { Env } from "../env";
import { isTenantSlug } from "../naming";
import { isRecord } from "../util/record";
import { parseRegistryJson } from "./shared";

export interface TenantRegistry {
  readonly byHost: ReadonlyMap<string, TenantConfig>;
  readonly bySlug: ReadonlyMap<string, TenantConfig>;
}

const LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const HOSTNAME = new RegExp(`^(?=.{1,253}$)${LABEL}(?:\\.${LABEL})+$`);

/** A tenant host: lower-case dotted labels, at least two, at most 253 octets. */
export function isTenantHost(x: unknown): x is string {
  return typeof x === "string" && HOSTNAME.test(x);
}

function deepFreeze<T>(x: T): T {
  if (typeof x === "object" && x !== null && !Object.isFrozen(x)) {
    Object.freeze(x);
    for (const v of Object.values(x)) deepFreeze(v);
  }
  return x;
}

/**
 * Parses a `TENANTS` value; `null` when any part of it is invalid. A key
 * repeated in any object (a tenant slug, or a field of one entry or its
 * identity) invalidates the whole config, as for `VERIFIERS` (CR#6);
 * duplicate hosts across different slugs invalidate it too.
 */
export function parseTenants(raw: unknown): TenantRegistry | null {
  const parsed = parseRegistryJson(raw);
  if (parsed === null) return null;
  const byHost = new Map<string, TenantConfig>();
  const bySlug = new Map<string, TenantConfig>();
  for (const [tenant, entry] of Object.entries(parsed)) {
    if (!isTenantSlug(tenant) || bySlug.has(tenant)) return null;
    if (!isRecord(entry)) return null;
    const { host, identity } = entry;
    if (!isTenantHost(host) || byHost.has(host)) return null;
    if (!isRecord(identity) || typeof identity.kind !== "string" || identity.kind === "") return null;
    const config: TenantConfig = deepFreeze({ tenant, host, identity: identity as IdentityConfig });
    byHost.set(host, config);
    bySlug.set(tenant, config);
  }
  return { byHost, bySlug };
}

let memo: { raw: unknown; value: TenantRegistry | null } | undefined;

/** The parsed `TENANTS` of `env`, memoised on the raw string; `null` when invalid. */
export function tenantRegistry(env: Pick<Env, "TENANTS">): TenantRegistry | null {
  const raw = env.TENANTS;
  if (memo === undefined || memo.raw !== raw) memo = { raw, value: parseTenants(raw) };
  return memo.value;
}

/** Printable ASCII only; anything else in a Host never matches a tenant. */
const ASCII_HOST = /^[\x21-\x7e]+$/;

/**
 * The tenant served on `host` (ASCII `A-Z` lower-cased; any non-ASCII
 * character or a port never matches), or `null`.
 */
export function tenantByHost(env: Pick<Env, "TENANTS">, host: string): TenantConfig | null {
  if (typeof host !== "string" || !ASCII_HOST.test(host)) return null;
  return tenantRegistry(env)?.byHost.get(host.replace(/[A-Z]/g, (c) => c.toLowerCase())) ?? null;
}

/** The tenant with slug `slug`, or `null`. */
export function tenantBySlug(env: Pick<Env, "TENANTS">, slug: string): TenantConfig | null {
  return tenantRegistry(env)?.bySlug.get(slug) ?? null;
}

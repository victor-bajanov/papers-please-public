// SPDX-License-Identifier: BUSL-1.1
/**
 * The `ISOLATION_POLICY` var (Q31): `tenant → { allowAdapterEnforcedIsolation }`.
 * The vault Worker cannot read the tenant policy held by the approvals
 * Worker, so this allowance is the vault operator's config. An absent tenant
 * means false. Valid as a whole or not at all.
 */
import { TENANT_SLUG, isPlainObject, onlyKeys, parseJson } from "./shared";

export type IsolationPolicy = ReadonlyMap<string, { readonly allowAdapterEnforcedIsolation: boolean }>;

const ENTRY_KEYS: ReadonlySet<string> = new Set(["allowAdapterEnforcedIsolation"]);

/** Parses an `ISOLATION_POLICY` value; `null` when any part of it is invalid. */
export function parseIsolationPolicy(raw: unknown): IsolationPolicy | null {
  const parsed = parseJson(raw);
  if (!isPlainObject(parsed)) return null;
  const policy = new Map<string, { readonly allowAdapterEnforcedIsolation: boolean }>();
  for (const [tenant, entry] of Object.entries(parsed)) {
    if (!TENANT_SLUG.test(tenant) || !isPlainObject(entry) || !onlyKeys(entry, ENTRY_KEYS)) return null;
    const allow = entry.allowAdapterEnforcedIsolation;
    if (typeof allow !== "boolean") return null;
    policy.set(tenant, Object.freeze({ allowAdapterEnforcedIsolation: allow }));
  }
  return policy;
}

/** Whether `tenant` allows `adapter` isolation; false when absent. */
export function adapterIsolationAllowed(policy: IsolationPolicy, tenant: string): boolean {
  return policy.get(tenant)?.allowAdapterEnforcedIsolation === true;
}

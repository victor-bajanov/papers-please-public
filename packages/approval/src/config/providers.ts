// SPDX-License-Identifier: BUSL-1.1
/**
 * The `PROVIDERS` registry (§2.4) and the per-RPC props check (G5). A caller
 * is identified only by its binding's `ctx.props`; every RPC first checks
 * that the props equal the registry entry for `props.deployment` and that the
 * entry's tenant is configured. The registry is valid as a whole or not at
 * all; parsing is memoised per isolate on the raw string.
 */
import { APPROVAL_CONTRACT, PP_DEPLOYMENT } from "@papers-please/contract";
import type { Env } from "../env";
import { isDeploymentName, isTenantSlug } from "../naming";
import { refusal } from "../util/errors";
import { isPlainRecord, isRecord } from "../util/record";
import { parseRegistryJson } from "./shared";
import { tenantRegistry, type TenantRegistry } from "./tenants";

/** The contract version this Worker serves, and the oldest it accepts. */
export const SERVED_CONTRACT = APPROVAL_CONTRACT;
export const MIN_CONTRACT = 1;

export interface ProviderEntry {
  readonly tenant: string;
  readonly provider: string;
}

export type ProviderRegistry = ReadonlyMap<string, ProviderEntry>;

/** The caller identity derived from props; the only source of tenant, deployment and provider on the RPC path. */
export interface CheckedProps {
  tenant: string;
  deployment: string;
  provider: string;
}

/** The value of own data property `key`; `undefined` when absent, inherited or an accessor (G5: own data only). */
function ownData(o: object, key: string): unknown {
  const d = Object.getOwnPropertyDescriptor(o, key);
  if (d === undefined) return undefined;
  if (!("value" in d)) throw refusal("registry_mismatch");
  return d.value;
}

/**
 * Parses a `PROVIDERS` value; `null` when any part of it is invalid. A key
 * repeated in any object (a deployment name, or a field of one entry)
 * invalidates the whole registry, as for `VERIFIERS` (CR#6); so does an
 * entry key other than `tenant` and `provider` (P3-16).
 */
export function parseProviders(raw: unknown): ProviderRegistry | null {
  const parsed = parseRegistryJson(raw);
  if (parsed === null) return null;
  const registry = new Map<string, ProviderEntry>();
  for (const [deployment, entry] of Object.entries(parsed)) {
    // phase 4b D9: the device API's own deployment is reserved; no registered caller may claim it
    if (!isDeploymentName(deployment) || deployment === PP_DEPLOYMENT || !isRecord(entry)) return null;
    // closed key set, as VERIFIERS (Mythos final L2): an unknown key would be silently ignored (P3-16)
    if (Object.keys(entry).some((k) => k !== "tenant" && k !== "provider")) return null;
    const { tenant, provider } = entry;
    if (!isTenantSlug(tenant) || !isDeploymentName(provider)) return null;
    registry.set(deployment, Object.freeze({ tenant, provider }));
  }
  return registry;
}

let memo: { raw: unknown; value: ProviderRegistry | null } | undefined;

/** The parsed `PROVIDERS` of `env`, memoised on the raw string; `null` when invalid. */
export function providerRegistry(env: Pick<Env, "PROVIDERS">): ProviderRegistry | null {
  const raw = env.PROVIDERS;
  if (memo === undefined || memo.raw !== raw) memo = { raw, value: parseProviders(raw) };
  return memo.value;
}

/**
 * Checks binding props against the registries. `registry_mismatch` for an
 * unparseable registry, unknown deployment, a tenant or provider that differs
 * from the entry, or a tenant absent from `TENANTS`; then `contract_mismatch`
 * for a contract outside [MIN_CONTRACT, SERVED_CONTRACT]. Other keys are ignored.
 */
export function checkProps(props: unknown, registry: ProviderRegistry | null, tenants: TenantRegistry | null): CheckedProps {
  if (registry === null || tenants === null || !isPlainRecord(props)) throw refusal("registry_mismatch");
  const deployment = ownData(props, "deployment");
  const tenant = ownData(props, "tenant");
  const provider = ownData(props, "provider");
  const contract = ownData(props, "contract");
  if (typeof deployment !== "string") throw refusal("registry_mismatch");
  const entry = registry.get(deployment);
  if (entry === undefined || tenant !== entry.tenant || provider !== entry.provider) throw refusal("registry_mismatch");
  if (!tenants.bySlug.has(entry.tenant)) throw refusal("registry_mismatch");
  if (typeof contract !== "number" || !Number.isInteger(contract) || contract < MIN_CONTRACT || contract > SERVED_CONTRACT) {
    throw refusal("contract_mismatch");
  }
  return { tenant: entry.tenant, deployment, provider: entry.provider };
}

/** `checkProps` against `env`'s memoised registries. */
export function checkCallerProps(env: Pick<Env, "PROVIDERS" | "TENANTS">, props: unknown): CheckedProps {
  return checkProps(props, providerRegistry(env), tenantRegistry(env));
}

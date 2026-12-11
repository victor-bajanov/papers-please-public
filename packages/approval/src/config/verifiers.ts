// SPDX-License-Identifier: BUSL-1.1
/**
 * The `VERIFIERS` registry (§2.2, Q28) and the per-RPC props check of
 * `GrantVerifierApi` (G5, V7). A vault Worker is identified only by its
 * binding's `ctx.props` (`VerifierProps { contract, deployment }`); every
 * call first checks that the deployment is a registry entry and the contract
 * is in [VERIFIER_MIN_CONTRACT, VAULT_CONTRACT]. The props carry exactly those two keys: any
 * other key (a `tenant`, a `provider`) is a mismatch, never read.
 *
 * `VERIFIERS` is `deployment → { tenants: string[] }`: non-empty, distinct
 * tenant slugs that all exist in `TENANTS`; `tenants` is the only key an
 * entry may carry (any other key invalidates the registry). The registry is valid as a whole
 * or not at all (a key repeated in any object invalidates it, CR#6);
 * parsing is memoised per isolate on the raw strings. Follows
 * `providers.ts` (same deployment names, own-data props only).
 */
import { PP_DEPLOYMENT, VAULT_CONTRACT } from "@papers-please/contract";
import type { Env } from "../env";
import { isDeploymentName, isTenantSlug } from "../naming";
import { refusal } from "../util/errors";
import { isPlainRecord, isRecord } from "../util/record";
import { parseRegistryJson } from "./shared";
import { tenantRegistry, type TenantRegistry } from "./tenants";

/**
 * The oldest vault contract this Worker accepts; the newest is `VAULT_CONTRACT`.
 * 2: a contract-1 vault sends no approver pin (P3-14, Mythos SP L1).
 */
export const VERIFIER_MIN_CONTRACT = 2;

/** The only keys verifier props may carry. */
const PROP_KEYS: ReadonlySet<string> = new Set(["contract", "deployment"]);

export interface VerifierEntry {
  readonly tenants: readonly string[];
}

export type VerifierRegistry = ReadonlyMap<string, VerifierEntry>;

/** The verifier identity derived from props: the only source of the vault deployment and the tenants it serves. */
export interface CheckedVerifier {
  deployment: string;
  tenants: readonly string[];
}

/**
 * Parses a `VERIFIERS` value against the parsed `TENANTS`; `null` when any
 * part of it is invalid (or `TENANTS` is).
 */
export function parseVerifiers(raw: unknown, tenants: TenantRegistry | null): VerifierRegistry | null {
  if (tenants === null) return null;
  // a repeated key would silently shadow an entry the operator reviewed (CR#6)
  const parsed = parseRegistryJson(raw);
  if (parsed === null) return null;
  const registry = new Map<string, VerifierEntry>();
  for (const [deployment, entry] of Object.entries(parsed)) {
    // phase 4b D9: the device API's own deployment is reserved; no vault Worker may claim it
    if (!isDeploymentName(deployment) || deployment === PP_DEPLOYMENT || !isRecord(entry)) return null;
    // closed key set: an unknown key (say a narrower `consumers` scope) would be silently ignored (Mythos final L2)
    if (Object.keys(entry).some((k) => k !== "tenants")) return null;
    const list = entry.tenants;
    if (!Array.isArray(list) || list.length === 0) return null;
    const seen = new Set<string>();
    for (const t of list as unknown[]) {
      if (!isTenantSlug(t) || !tenants.bySlug.has(t) || seen.has(t)) return null;
      seen.add(t);
    }
    registry.set(deployment, Object.freeze({ tenants: Object.freeze([...seen]) }));
  }
  return registry;
}

let memo: { raw: unknown; tenantsRaw: unknown; value: VerifierRegistry | null } | undefined;

/** The parsed `VERIFIERS` of `env`, memoised on the raw strings; `null` when invalid. */
export function verifierRegistry(env: Pick<Env, "VERIFIERS" | "TENANTS">): VerifierRegistry | null {
  const raw = env.VERIFIERS;
  const tenantsRaw = env.TENANTS;
  if (memo === undefined || memo.raw !== raw || memo.tenantsRaw !== tenantsRaw) {
    memo = { raw, tenantsRaw, value: parseVerifiers(raw, tenantRegistry(env)) };
  }
  return memo.value;
}

/**
 * Whether some `VERIFIERS` entry serves `tenant`; false when the registry is
 * invalid. `VERIFIERS = "{}"` is the explicit "no vault" setting: it serves
 * no tenant, so no tenant is offered release (decision 103).
 */
export function servesTenant(env: Pick<Env, "VERIFIERS" | "TENANTS">, tenant: string): boolean {
  const registry = verifierRegistry(env);
  if (registry === null) return false;
  for (const entry of registry.values()) if (entry.tenants.includes(tenant)) return true;
  return false;
}

/**
 * Checks verifier props against `VERIFIERS`. `registry_mismatch` for an
 * unparseable registry, props that are not a plain object of own data
 * properties, any key other than `contract` and `deployment`, or an unknown
 * deployment; then `contract_mismatch` for a contract outside
 * [VERIFIER_MIN_CONTRACT, VAULT_CONTRACT]. Never calls a getter.
 */
export function checkVerifierProps(env: Pick<Env, "VERIFIERS" | "TENANTS">, props: unknown): CheckedVerifier {
  const registry = verifierRegistry(env);
  if (registry === null || !isPlainRecord(props)) throw refusal("registry_mismatch");
  const descriptors = Object.getOwnPropertyDescriptors(props);
  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== "string" || !PROP_KEYS.has(key)) throw refusal("registry_mismatch");
  }
  const d = descriptors.deployment;
  const c = descriptors.contract;
  if (d === undefined || !("value" in d) || (c !== undefined && !("value" in c))) throw refusal("registry_mismatch");
  const deployment: unknown = d.value;
  if (typeof deployment !== "string") throw refusal("registry_mismatch");
  const entry = registry.get(deployment);
  if (entry === undefined) throw refusal("registry_mismatch");
  const contract: unknown = c?.value;
  if (typeof contract !== "number" || !Number.isInteger(contract) || contract < VERIFIER_MIN_CONTRACT || contract > VAULT_CONTRACT) {
    throw refusal("contract_mismatch");
  }
  return { deployment, tenants: entry.tenants };
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * The `CONSUMERS` registry (Q31) and the per-call props check (V7). A
 * consumer is identified only by its binding's `ctx.props`; every
 * `ConsumerApi` call first checks that the props equal the registry entry
 * for `props.deployment`. The registry has the approvals Worker's
 * `PROVIDERS` shape (`deployment → { tenant, provider }`) and is valid as a
 * whole or not at all. It is parsed and memoised by `loadConfig`, together
 * with `SCOPES` and `ISOLATION_POLICY`.
 */
import { VAULT_CONTRACT } from "@papers-please/contract";
import { vaultRefusal } from "../util/errors";
import { ownData } from "../util/own";
import type { VaultConfig } from "./load";
import { NAME, TENANT_SLUG, isPlainObject, isPlainRecord, onlyKeys, parseJson } from "./shared";

/** The vault contract version this Worker serves, and the oldest it accepts. */
export const SERVED_CONTRACT = VAULT_CONTRACT;
export const MIN_CONTRACT = 1;

export interface ConsumerEntry {
  readonly tenant: string;
  readonly provider: string;
}

export type ConsumerRegistry = ReadonlyMap<string, ConsumerEntry>;

/** The consumer identity derived from props; the only source of tenant, deployment and provider. */
export interface CheckedConsumer {
  tenant: string;
  deployment: string;
  provider: string;
}

const ENTRY_KEYS: ReadonlySet<string> = new Set(["tenant", "provider"]);

/** Parses a `CONSUMERS` value; `null` when any part of it is invalid. */
export function parseConsumers(raw: unknown): ConsumerRegistry | null {
  const parsed = parseJson(raw);
  if (!isPlainObject(parsed)) return null;
  const registry = new Map<string, ConsumerEntry>();
  for (const [deployment, entry] of Object.entries(parsed)) {
    if (!NAME.test(deployment) || !isPlainObject(entry) || !onlyKeys(entry, ENTRY_KEYS)) return null;
    const { tenant, provider } = entry;
    if (typeof tenant !== "string" || !TENANT_SLUG.test(tenant) || typeof provider !== "string" || !NAME.test(provider)) return null;
    registry.set(deployment, Object.freeze({ tenant, provider }));
  }
  return registry;
}

function mismatch(): never {
  throw vaultRefusal("registry_mismatch");
}

/**
 * Checks binding props against `CONSUMERS`. `registry_mismatch` for props
 * that are not a plain object of own data
 * properties, an unknown deployment, or a tenant or provider that differs
 * from the entry; then `contract_mismatch` for a contract outside
 * [MIN_CONTRACT, SERVED_CONTRACT]. Other keys are ignored.
 */
export function checkProps(props: unknown, registry: ConsumerRegistry): CheckedConsumer {
  // props are structured-cloned, so always a plain record
  if (!isPlainRecord(props)) throw vaultRefusal("registry_mismatch");
  // own data properties only; an accessor refuses without being invoked
  const deployment = ownData(props, "deployment", mismatch);
  const tenant = ownData(props, "tenant", mismatch);
  const provider = ownData(props, "provider", mismatch);
  const contract = ownData(props, "contract", mismatch);
  if (typeof deployment !== "string") throw vaultRefusal("registry_mismatch");
  const entry = registry.get(deployment);
  if (entry === undefined || tenant !== entry.tenant || provider !== entry.provider) throw vaultRefusal("registry_mismatch");
  if (typeof contract !== "number" || !Number.isInteger(contract) || contract < MIN_CONTRACT || contract > SERVED_CONTRACT) {
    throw vaultRefusal("contract_mismatch");
  }
  return { tenant: entry.tenant, deployment, provider: entry.provider };
}

/**
 * `checkProps` against the `CONSUMERS` of a whole, checked config (the result
 * of `loadConfig`), so props are never checked against a half-valid config.
 * A `null` config (anything invalid, the isolation check included) throws
 * `unavailable` (fail closed, Q31); the caller writes one `config.invalid` line.
 */
export function checkConsumerProps(config: VaultConfig | null, props: unknown): CheckedConsumer {
  if (config === null) throw vaultRefusal("unavailable");
  return checkProps(props, config.consumers);
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * The deployment-config gate (G2, decisions 27, 32 and 103). Kept apart from
 * the site router, which imports the object classes, so the app's node
 * config test can run the Worker's own gate on the shipped wrangler vars.
 */
import type { TenantConfig } from "@papers-please/contract";
import type { Env } from "../env";
import { identityConfigsDistinct } from "../identity/registry";
import { deviceServerKeys } from "./device-keys";
import { providerRegistry } from "./providers";
import { approvalRetentionMs } from "./retention";
import { tenantRegistry } from "./tenants";
import { verifierRegistry } from "./verifiers";

/**
 * Whether this deployment's config is usable: the four registries
 * (`TENANTS`, `PROVIDERS`, `VERIFIERS`, `DEVICE_SERVER_KEYS`) and the approval retention
 * (`approvalRetentionMs`, which must cover the longest grant) parse, and no
 * two tenants share an identity scope. Anything that throws counts as not
 * usable. The site, ProviderApi and GrantVerifierApi all refuse everything
 * when it is false (G2). `VERIFIERS = "{}"` parses: it is the explicit "no
 * vault" setting, not a failure (decision 103); `DEVICE_SERVER_KEYS = "{}"`
 * likewise means "no tenant serves pp" (phase 4b D22), while a malformed,
 * duplicate-key, unknown-tenant, bad-point or mismatched-id value stops the
 * gate; an absent `DEVICE_SERVER_KEYS` reads as `"{}"` (D45). With the
 * default scope check the answer is memoised per isolate on the five raw
 * values.
 */
export function deploymentConfigOk(
  env: GateEnv,
  distinct: (tenants: Iterable<TenantConfig>) => boolean = identityConfigsDistinct,
): boolean {
  if (distinct !== identityConfigsDistinct) return check(env, distinct);
  const raw = [env.TENANTS, env.PROVIDERS, env.VERIFIERS, env.APPROVAL_RETENTION_DAYS, env.DEVICE_SERVER_KEYS] as const;
  if (memo === undefined || memo.raw.some((v, i) => v !== raw[i])) memo = { raw, value: check(env, distinct) };
  return memo.value;
}

/** The values the gate reads. */
type GateEnv = Pick<Env, "TENANTS" | "PROVIDERS" | "VERIFIERS" | "APPROVAL_RETENTION_DAYS" | "DEVICE_SERVER_KEYS">;

/** The default-check result, memoised per isolate on the raw values (as each registry is). */
let memo: { raw: readonly unknown[]; value: boolean } | undefined;

function check(
  env: GateEnv,
  distinct: (tenants: Iterable<TenantConfig>) => boolean,
): boolean {
  try {
    approvalRetentionMs(env);
    const tenants = tenantRegistry(env);
    if (tenants === null || providerRegistry(env) === null || verifierRegistry(env) === null) return false;
    if (deviceServerKeys(env) === null) return false;
    return distinct(tenants.bySlug.values()) === true;
  } catch {
    return false;
  }
}

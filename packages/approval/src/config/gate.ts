// SPDX-License-Identifier: BUSL-1.1
/**
 * The deployment-config gate every entry point runs first (G2): the site
 * router, the device handler, `ProviderApi` and `GrantVerifierApi`. Kept out
 * of the site router so those entry points do not import the route table,
 * the pages and the object classes to reach it. There is one
 * `reportedInvalid` set per isolate, here.
 */
import { auditLine } from "../audit/log-line";
import type { Env } from "../env";
import { deploymentConfigOk } from "./deployment";

type ConfigEnv = Pick<Env, "TENANTS" | "PROVIDERS" | "VERIFIERS" | "APPROVAL_RETENTION_DAYS" | "DEVICE_SERVER_KEYS" | "DEPLOYMENT_NAME" | "ALLOW_PII_IN_LOGS">;

/** Raw config values already reported as invalid in this isolate (one line per distinct value, review N3). */
const reportedInvalid = new Set<string>();

/**
 * `deploymentConfigOk`, plus one `config.invalid` AUDIT line (fixed fields,
 * no config text) the first time this isolate sees a given bad config.
 */
export async function configGate(env: ConfigEnv, now: number): Promise<boolean> {
  if (deploymentConfigOk(env)) return true;
  let key: string;
  try {
    key = JSON.stringify([env.TENANTS, env.PROVIDERS, env.VERIFIERS ?? null, env.APPROVAL_RETENTION_DAYS ?? null, env.DEVICE_SERVER_KEYS ?? null]);
  } catch {
    key = "unserialisable";
  }
  if (!reportedInvalid.has(key)) {
    reportedInvalid.add(key);
    await auditLine(env, { event: "config.invalid", code: "registry_mismatch" }, now).catch(() => undefined);
  }
  return false;
}

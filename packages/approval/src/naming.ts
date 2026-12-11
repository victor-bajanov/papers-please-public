// SPDX-License-Identifier: BUSL-1.1
/**
 * Durable Object names (§3.4, G1). This module is the only place a name is
 * turned into an object id (static test I10). `tenant` must come from
 * `TENANTS` or `PROVIDERS`, `userId` from a directory lookup; both are
 * validated here so neither can carry a ':' and two names can never collide.
 *
 *   UserDO   u:<tenant>:<userId>
 *   TenantDO t:<tenant>
 */
import type { Env } from "./env";
import { isId } from "./util/ids";
import { refusal } from "./util/errors";

const TENANT_SLUG = /^[a-z0-9][a-z0-9-]{0,30}$/;

/** A tenant slug per §3.4: `^[a-z0-9][a-z0-9-]{0,30}$`. */
export function isTenantSlug(x: unknown): x is string {
  return typeof x === "string" && TENANT_SLUG.test(x);
}

const DEPLOYMENT_NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/;

/** A registry deployment (or provider) name: lower-case, digits, `-` and `_`, at most 64 (`PROVIDERS`, `VERIFIERS`). */
export function isDeploymentName(x: unknown): x is string {
  return typeof x === "string" && DEPLOYMENT_NAME.test(x);
}

/** A userId: exactly 22 base64url characters. */
export function isUserId(x: unknown): x is string {
  return isId(x);
}

/** The stub of `u:<tenant>:<userId>`; invalid inputs throw `invalid_request` before any lookup. */
export function userStub<T extends Rpc.DurableObjectBranded | undefined = undefined>(
  env: Pick<Env, "USER_DO">,
  tenant: string,
  userId: string,
): DurableObjectStub<T> {
  if (!isTenantSlug(tenant) || !isUserId(userId)) throw refusal("invalid_request");
  const ns = env.USER_DO as unknown as DurableObjectNamespace<T>;
  return ns.get(ns.idFromName(`u:${tenant}:${userId}`));
}

/** The stub of `t:<tenant>`; an invalid slug throws `invalid_request` before any lookup. */
export function tenantStub<T extends Rpc.DurableObjectBranded | undefined = undefined>(
  env: Pick<Env, "TENANT_DO">,
  tenant: string,
): DurableObjectStub<T> {
  if (!isTenantSlug(tenant)) throw refusal("invalid_request");
  const ns = env.TENANT_DO as unknown as DurableObjectNamespace<T>;
  return ns.get(ns.idFromName(`t:${tenant}`));
}

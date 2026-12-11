// SPDX-License-Identifier: BUSL-1.1
/**
 * The state a TenantDO store works over (§6 "Store modules"). Time comes
 * from `now()`, never from the system clock inside a store.
 */
import type { Env } from "../env";

export interface TenantState {
  storage: DurableObjectStorage;
  env: Env;
  /** Server-derived tenant slug of this object (Q18); checked by `bindTenant`. */
  tenant: string;
  now(): number;
  waitUntil(p: Promise<unknown>): void;
}

export interface TenantStateInit {
  ctx: Pick<DurableObjectState, "storage" | "waitUntil">;
  env: Env;
  tenant: string;
  /** The clock (injected; the object class passes the real one). */
  now: () => number;
  /** Defaults to `ctx.waitUntil`. */
  waitUntil?: (p: Promise<unknown>) => void;
}

/** Builds a `TenantState`. */
export function tenantState(init: TenantStateInit): TenantState {
  const { ctx } = init;
  return {
    storage: ctx.storage,
    env: init.env,
    tenant: init.tenant,
    now: init.now,
    waitUntil: init.waitUntil ?? ((p) => ctx.waitUntil(p)),
  };
}

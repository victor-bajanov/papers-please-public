// SPDX-License-Identifier: BUSL-1.1
/**
 * The state a UserDO store works over (§6 "Store modules"). Stores are
 * functions of this object, never classes with hidden storage. Time comes
 * from `now()`, never from the system clock inside a store.
 */
import type { Env } from "../env";

export interface Who {
  readonly tenant: string;
  readonly userId: string;
}

export interface UserState {
  storage: DurableObjectStorage;
  env: Env;
  /** Server-derived identity of this object (Q18); checked by `bindWho`. */
  who: Who;
  now(): number;
  waitUntil(p: Promise<unknown>): void;
  /** Per-isolate cache owned by the object instance; never authoritative. */
  memory: Map<string, unknown>;
}

export interface UserStateInit {
  ctx: Pick<DurableObjectState, "storage" | "waitUntil">;
  env: Env;
  who: { tenant: string; userId: string };
  /** The clock (injected; the object class passes the real one). */
  now: () => number;
  /** Defaults to `ctx.waitUntil`. */
  waitUntil?: (p: Promise<unknown>) => void;
  /** The object's own map, kept across calls; a fresh one when absent. */
  memory?: Map<string, unknown>;
}

/** Builds a `UserState`; `who` is copied and frozen. */
export function userState(init: UserStateInit): UserState {
  const { ctx } = init;
  return {
    storage: ctx.storage,
    env: init.env,
    who: Object.freeze({ tenant: init.who.tenant, userId: init.who.userId }),
    now: init.now,
    waitUntil: init.waitUntil ?? ((p) => ctx.waitUntil(p)),
    memory: init.memory ?? new Map(),
  };
}

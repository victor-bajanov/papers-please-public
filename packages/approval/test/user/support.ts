// SPDX-License-Identifier: BUSL-1.1
/**
 * Test helpers for user stores (P1-02; reused by P1-04 and later cards).
 * `inUserDo` runs `fn` inside a harness Durable Object with a real SQLite
 * storage and a `UserState` built by the production builder, a controllable
 * clock and a `waitUntil` the test can settle.
 */
import { env, runInDurableObject } from "cloudflare:test";
import type { Env } from "../../src/env";
import { userState, type UserState } from "../../src/user/state";

/** The default test user: tenant `acme` and a fixed, valid userId. */
export const TEST_WHO = { tenant: "acme", userId: "AAAAAAAAAAAAAAAAAAAAAA" } as const;

export interface TestClock {
  now(): number;
  set(ms: number): void;
  advance(ms: number): void;
}

/** A clock that only moves when told to. */
export function testClock(start = Date.UTC(2026, 10, 23, 12, 0, 0)): TestClock {
  let t = start;
  return {
    now: () => t,
    set: (ms) => {
      t = ms;
    },
    advance: (ms) => {
      t += ms;
    },
  };
}

/**
 * The harness bindings as an `Env`. The unit pool has no USER_DO/TENANT_DO,
 * so both are the harness namespace (method-less objects); pass `env` in the
 * options when a test needs something else there.
 */
export function testEnv(overrides: Partial<Env> = {}): Env {
  return { ...env, USER_DO: env.HARNESS_DO, TENANT_DO: env.HARNESS_DO, ...overrides } as unknown as Env;
}

/** A fresh harness object; pass it as `stub` to reach the same storage again. */
export function newHarnessStub(): DurableObjectStub {
  return env.HARNESS_DO.get(env.HARNESS_DO.newUniqueId());
}

export interface DoTools {
  clock: TestClock;
  /** Awaits every promise handed to `state.waitUntil` so far (and any they add). */
  settle(): Promise<void>;
}

export interface InDoOptions {
  stub?: DurableObjectStub;
  clock?: TestClock;
  env?: Env;
}

/** Collects `waitUntil` promises so a test can await them. */
export function waitUntilCollector(): { waitUntil(p: Promise<unknown>): void; settle(): Promise<void> } {
  const pending: Promise<unknown>[] = [];
  return {
    waitUntil: (p) => {
      pending.push(p);
    },
    settle: async () => {
      while (pending.length > 0) await Promise.allSettled(pending.splice(0));
    },
  };
}

/** Runs `fn` with a `UserState` for `who` (default `TEST_WHO`) over a harness object's storage. */
export async function inUserDo<R>(
  fn: (state: UserState, tools: DoTools) => R | Promise<R>,
  opts: InDoOptions & { who?: { tenant: string; userId: string }; memory?: Map<string, unknown> } = {},
): Promise<R> {
  const clock = opts.clock ?? testClock();
  const stub = (opts.stub ?? newHarnessStub()) as DurableObjectStub<import("../harness/harness-worker").HarnessDO>;
  return runInDurableObject(stub, async (_instance, ctx) => {
    const w = waitUntilCollector();
    const state = userState({
      ctx,
      env: opts.env ?? testEnv(),
      who: opts.who ?? TEST_WHO,
      now: clock.now,
      waitUntil: w.waitUntil,
      ...(opts.memory ? { memory: opts.memory } : {}),
    });
    return fn(state, { clock, settle: w.settle });
  });
}

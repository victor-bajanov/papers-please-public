// SPDX-License-Identifier: BUSL-1.1
/**
 * Test helpers for tenant stores (P1-02; reused by P1-03 and later cards).
 * `inTenantDo` runs `fn` inside a harness Durable Object with a real SQLite
 * storage and a `TenantState` built by the production builder.
 */
import { runInDurableObject } from "cloudflare:test";
import { tenantState, type TenantState } from "../../src/tenant/state";
import { newHarnessStub, testClock, testEnv, waitUntilCollector, type DoTools, type InDoOptions } from "../user/support";

export { newHarnessStub, testClock, testEnv, type DoTools, type InDoOptions, type TestClock } from "../user/support";

/** The default test tenant. */
export const TEST_TENANT = "acme";

/** Runs `fn` with a `TenantState` for `tenant` (default `acme`) over a harness object's storage. */
export async function inTenantDo<R>(
  fn: (state: TenantState, tools: DoTools) => R | Promise<R>,
  opts: InDoOptions & { tenant?: string } = {},
): Promise<R> {
  const clock = opts.clock ?? testClock();
  const stub = (opts.stub ?? newHarnessStub()) as DurableObjectStub<import("../harness/harness-worker").HarnessDO>;
  return runInDurableObject(stub, async (_instance, ctx) => {
    const w = waitUntilCollector();
    const state = tenantState({
      ctx,
      env: opts.env ?? testEnv(),
      tenant: opts.tenant ?? TEST_TENANT,
      now: clock.now,
      waitUntil: w.waitUntil,
    });
    // Drain background work inside the object call (test/harness/drain.test.ts).
    try {
      return await fn(state, { clock, settle: w.settle });
    } finally {
      await w.settle();
    }
  });
}

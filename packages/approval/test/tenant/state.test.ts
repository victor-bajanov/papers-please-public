// SPDX-License-Identifier: BUSL-1.1
import { runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { tenantState } from "../../src/tenant/state";
import { inTenantDo, newHarnessStub, testEnv } from "./support";

describe("tenant state", () => {
  it("tenantState carries the object's storage, env, tenant, injected clock and waitUntil", async () => {
    const env = testEnv();
    const seen: Promise<unknown>[] = [];
    await runInDurableObject(newHarnessStub() as DurableObjectStub<import("../harness/harness-worker").HarnessDO>, (_i, ctx) => {
      const p = Promise.resolve(1);
      const s = tenantState({ ctx, env, tenant: "beta", now: () => 42, waitUntil: (x) => seen.push(x) });
      expect(s.storage).toBe(ctx.storage);
      expect(s.env).toBe(env);
      expect(s.tenant).toBe("beta");
      expect(s.now()).toBe(42);
      s.waitUntil(p);
      expect(seen).toEqual([p]);
    });
  });

  it("inTenantDo settles waitUntil work on request", async () => {
    let done = false;
    await inTenantDo(async (s, t) => {
      s.waitUntil(
        (async () => {
          await Promise.resolve();
          done = true;
        })(),
      );
      await t.settle();
      expect(done).toBe(true);
    });
  });
});

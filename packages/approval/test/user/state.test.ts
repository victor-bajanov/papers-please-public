// SPDX-License-Identifier: BUSL-1.1
import { runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { userState } from "../../src/user/state";
import { inUserDo, newHarnessStub, TEST_WHO, testClock, testEnv } from "./support";

describe("user state", () => {
  it("userState carries the object's storage, env, who, injected clock and waitUntil", async () => {
    const stub = newHarnessStub();
    const env = testEnv();
    const seen: Promise<unknown>[] = [];
    await runInDurableObject(stub as DurableObjectStub<import("../harness/harness-worker").HarnessDO>, (_i, ctx) => {
      const p = Promise.resolve(1);
      const s = userState({ ctx, env, who: TEST_WHO, now: () => 1234, waitUntil: (x) => seen.push(x) });
      expect(s.storage).toBe(ctx.storage);
      expect(s.env).toBe(env);
      expect(s.who).toEqual(TEST_WHO);
      expect(s.now()).toBe(1234);
      s.waitUntil(p);
      expect(seen).toEqual([p]);
      expect(s.memory).toBeInstanceOf(Map);
    });
  });

  it("who is a frozen copy, so a caller cannot change it after the state is built", async () => {
    const who = { tenant: "acme", userId: TEST_WHO.userId };
    await inUserDo(
      (s) => {
        who.tenant = "beta";
        expect(s.who.tenant).toBe("acme");
        expect(Object.isFrozen(s.who)).toBe(true);
      },
      { who },
    );
  });

  it("the memory map passed in is kept, so the object can share it across calls", async () => {
    const memory = new Map<string, unknown>([["k", 1]]);
    await inUserDo((s) => expect(s.memory).toBe(memory), { memory });
  });

  it("the test clock is the state's clock", async () => {
    const clock = testClock(1000);
    await inUserDo(
      (s, t) => {
        expect(s.now()).toBe(1000);
        t.clock.advance(500);
        expect(s.now()).toBe(1500);
      },
      { clock },
    );
  });
});

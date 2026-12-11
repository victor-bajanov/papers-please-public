// SPDX-License-Identifier: BUSL-1.1
import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";

describe("unit harness", () => {
  it("the unit entry answers 404", async () => {
    for (const [method, path] of [
      ["GET", "/"],
      ["POST", "/release"],
      ["OPTIONS", "/"],
    ] as const) {
      const res = await SELF.fetch(`https://vault.example.test${path}`, { method });
      expect(res.status, `${method} ${path}`).toBe(404);
      expect(await res.text(), `${method} ${path}`).toBe("");
    }
  });

  it("the harness carries the test registries and the test-only slot tokens", () => {
    expect(env.DEPLOYMENT_NAME).toBe("vault-test");
    expect(Object.keys(JSON.parse(env.CONSUMERS) as object).sort()).toEqual(["browser-beta", "browser-test"]);
    const scopes = JSON.parse(env.SCOPES) as Record<string, Record<string, { slot: string; user: string; container: { namespace: string } }>>;
    const alice = scopes["browser-test"]?.["alice@example.com"];
    const bob = scopes["browser-test"]?.["bob@example.com"];
    expect([alice?.slot, alice?.user, bob?.slot, bob?.user]).toEqual(["a", "alice", "b", "bob"]);
    expect(alice?.container.namespace).toMatch(/^[a-z0-9]{26}$/);
    expect(bob?.container.namespace).toMatch(/^[a-z0-9]{26}$/);
    expect(alice?.container.namespace).not.toBe(bob?.container.namespace);
    expect(env.ISOLATION_POLICY).toBe("{}");
    expect(env.OP_TOKEN_A).not.toBe(env.OP_TOKEN_B);
    expect(env.OP_TOKEN_A.length).toBeGreaterThan(16);
  });
});

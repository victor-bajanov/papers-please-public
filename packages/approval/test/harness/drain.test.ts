// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { inTenantDo } from "../tenant/support";
import { inUserDo, testEnv } from "../user/support";

// Work handed to `waitUntil` inside a harness object must finish before the
// object call returns. Left running, it touches Durable Object storage after
// the test ends: with files in parallel workers the pool then fails with
// "Isolated storage failed" (a `.sqlite-shm` still open), and its rejections
// surface as unhandled errors.
const later = (ms: number, then: () => void): Promise<void> =>
  new Promise((resolve) => setTimeout(() => (then(), resolve()), ms));

describe("harness objects drain waitUntil work before returning", () => {
  it("inUserDo, including work added by that work", async () => {
    let first = false;
    let second = false;
    await inUserDo((s) => {
      s.waitUntil(later(20, () => {
        first = true;
        s.waitUntil(later(20, () => (second = true)));
      }));
    });
    expect([first, second]).toStrictEqual([true, true]);
  });

  it("inUserDo when the test body throws", async () => {
    let done = false;
    await expect(
      inUserDo((s) => {
        s.waitUntil(later(20, () => (done = true)));
        throw new Error("body failed");
      }),
    ).rejects.toThrow("body failed");
    expect(done).toBe(true);
  });

  it("inTenantDo", async () => {
    let done = false;
    await inTenantDo((t) => {
      t.waitUntil(later(20, () => (done = true)));
    });
    expect(done).toBe(true);
  });

  it("a rejected background promise does not fail the call", async () => {
    await expect(inUserDo((s) => s.waitUntil(Promise.reject(new Error("background fault"))))).resolves.toBeUndefined();
  });
});

// In the unit pool the user side's calls to the tenant object (the audit
// outbox, device-service lookups) always failed: TENANT_DO was the harness
// object, which implements none of them. Each call still started a second
// harness object, whose SQLite files could be opening as the test's storage
// frame was popped ("Isolated storage failed", grants.test.ts "two redeems in
// one tick"). testEnv's TENANT_DO now fails the same way without starting one.
describe("testEnv's TENANT_DO starts no object", () => {
  it("every method rejects like an unimplemented RPC method", async () => {
    const e = testEnv();
    const stub = e.TENANT_DO.get(e.TENANT_DO.idFromName("acme")) as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    await expect(stub.appendAudit!("acme", {})).rejects.toThrow('does not implement "appendAudit"');
    await expect(stub.resolveDevice!("acme")).rejects.toThrow('does not implement "resolveDevice"');
    const harness = (e as unknown as { HARNESS_DO: unknown }).HARNESS_DO;
    expect(harness).toBeDefined();
    expect(e.TENANT_DO).not.toBe(harness);
  });

  it("an explicit TENANT_DO override still wins", () => {
    const ns = { idFromName: () => ({}), get: () => ({}) } as unknown as DurableObjectNamespace;
    expect(testEnv({ TENANT_DO: ns }).TENANT_DO).toBe(ns);
  });
});

// SPDX-License-Identifier: BUSL-1.1
// The TenantDO's object-name parser (the production `ctx.id.name` belt, review S3a).
import { b64urlEncode, deviceIdOf } from "@papers-please/contract";
import { runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import type { Env } from "../../src/env";
import { ApprovalTenant, TENANT_METHODS, tenantFromName, tenantObject } from "../../src/tenant/tenant-do";
import { newHarnessStub, testEnv } from "./support";

describe("tenantFromName", () => {
  it("accepts t:<tenant>", () => {
    expect(tenantFromName("t:acme")).toBe("acme");
    expect(tenantFromName("t:your-tenant-dev")).toBe("your-tenant-dev");
  });

  it("refuses anything else", () => {
    for (const bad of [undefined, null, 7, {}, "", "t:", "t:ACME", "acme", "u:acme", "t:acme:x", "t::acme", "T:acme", "t: acme", "t:-acme", `t:${"a".repeat(32)}`, "x:t:acme"]) {
      expect(tenantFromName(bad), String(bad)).toBeNull();
    }
  });
});

// P4B-06: the device directory is wired into the TenantDO and its method list.
describe("ApprovalTenant device directory", () => {
  const DEVICE_METHODS = [
    "startEnrolment", "enrolmentStatus", "lookupEnrolment", "claimEnrolment",
    "activateDevice", "revokeDevice", "lookupDevice", "revokeUserDevices",
  ] as const;

  it("TENANT_METHODS lists every device directory method once", () => {
    for (const m of DEVICE_METHODS) expect(TENANT_METHODS.filter((x) => x === m), m).toHaveLength(1);
    expect(new Set(TENANT_METHODS).size).toBe(TENANT_METHODS.length);
  });

  it("tenantObject sends the tenant slug first to each device method", async () => {
    const calls: unknown[][] = [];
    const stub = Object.fromEntries(DEVICE_METHODS.map((m) => [m, async (...a: unknown[]) => void calls.push([m, ...a])]));
    const env = { TENANT_DO: { idFromName: () => ({}), get: () => stub } } as unknown as Pick<Env, "TENANT_DO">;
    const t = tenantObject(env, "acme", DEVICE_METHODS);
    await t.lookupDevice("ppd_x");
    await t.revokeUserDevices("AAAAAAAAAAAAAAAAAAAAAA");
    expect(calls).toEqual([
      ["lookupDevice", "acme", "ppd_x"],
      ["revokeUserDevices", "acme", "AAAAAAAAAAAAAAAAAAAAAA"],
    ]);
  });

  it("the object serves enrol, status and lookup through its RPC methods, bound to the tenant", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const point = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
    const deviceId = await deviceIdOf(point);
    const publicKey = b64urlEncode(point);
    await runInDurableObject(newHarnessStub(), async (_i, ctx) => {
      const obj = new ApprovalTenant(ctx as unknown as DurableObjectState, testEnv());
      const created = Math.floor(Date.now() / 1000);
      const nonce = () => b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
      const r = await obj.startEnrolment("acme", { deviceId, publicKey, name: "ci box", assurance: "software", platform: "linux", keyid: deviceId, nonce: nonce(), created, source: "ip4:192.0.2.1" });
      expect(r.status).toBe("pending");
      expect(await obj.enrolmentStatus("acme", { deviceId, nonce: nonce(), created })).toEqual({ status: "pending" });
      expect(await obj.lookupDevice("acme", deviceId)).toMatchObject({ status: "pending-claim", publicKey });
      // the object is bound to its first tenant
      await expect(obj.lookupDevice("beta", deviceId)).rejects.toThrow();
      await expect(obj.lookupDevice("NOT A SLUG", deviceId)).rejects.toThrow("papers-please: invalid_request");
    });
  });
});

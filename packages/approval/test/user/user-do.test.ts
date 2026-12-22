// SPDX-License-Identifier: BUSL-1.1
// The UserDO's object-name parser (the production `ctx.id.name` belt, review S3a).
import { describe, expect, it } from "vitest";
import type { Env } from "../../src/env";
import { deviceServiceRpc } from "../../src/user/device-service";
import { ApprovalUser, userObject, whoFromName } from "../../src/user/user-do";

const ID = "AAAAAAAAAAAAAAAAAAAAAA";

describe("whoFromName", () => {
  it("accepts u:<tenant>:<userId>", () => {
    expect(whoFromName(`u:acme:${ID}`)).toEqual({ tenant: "acme", userId: ID });
    expect(whoFromName(`u:your-tenant-dev:${"a-_Zz09".padEnd(22, "x")}`)).toEqual({ tenant: "your-tenant-dev", userId: "a-_Zz09".padEnd(22, "x") });
  });

  it("refuses anything else", () => {
    for (const bad of [
      undefined,
      null,
      42,
      {},
      "",
      "u:acme",
      `u:acme:${ID}:x`,
      `u::${ID}`,
      `u:ACME:${ID}`,
      `t:acme:${ID}`,
      `U:acme:${ID}`,
      "u:acme:short",
      `u:acme:${ID.slice(0, 21)}:`,
      `u:acme:${ID}x`,
      `u:acme:${ID.slice(0, 21)}=`,
      `u:acme :${ID}`,
      `x:u:acme:${ID}`,
    ]) {
      expect(whoFromName(bad), String(bad)).toBeNull();
    }
  });
});

describe("userObject: release (P3-02)", () => {
  it("the user object exposes verifyForRelease through userObject", async () => {
    // the class has the method (Workers RPC exposes public prototype methods only)
    expect(typeof (ApprovalUser.prototype as unknown as Record<string, unknown>).verifyForRelease).toBe("function");
    // userObject addresses u:<tenant>:<userId> and sends who first, then the arguments unchanged
    const calls: { name: string; method: string; args: unknown[] }[] = [];
    const ns = {
      idFromName: (name: string) => ({ name }),
      get: (id: { name: string }) =>
        new Proxy(
          {},
          {
            get: (_t, method: string) => async (...args: unknown[]) => {
              calls.push({ name: id.name, method, args });
              return { ok: false };
            },
          },
        ),
    };
    const env = { USER_DO: ns } as unknown as Pick<Env, "USER_DO">;
    const u = userObject(env, { tenant: "acme", userId: ID }, ["verifyForRelease"] as const);
    expect(Object.keys(u)).toEqual(["verifyForRelease"]);
    const a = {
      verifier: "vault-test",
      deployment: "vault-stub-consumer-test",
      principal: "p",
      sessionRef: "0123456789abcdef",
      grantId: ID,
      capability: "c",
      targetKey: "f".repeat(64),
      releaseRef: "e".repeat(64),
      approverRef: "d".repeat(32),
      liveHostsCap: 5,
    };
    expect(await u.verifyForRelease(a)).toEqual({ ok: false });
    expect(calls).toEqual([{ name: `u:acme:${ID}`, method: "verifyForRelease", args: [{ tenant: "acme", userId: ID }, a] }]);
  });
});

describe("userObject: the pp device service (P4B-09)", () => {
  const DEVICE_METHODS = [
    "createDeviceApproval",
    "deviceGetApproval",
    "deviceCancelApproval",
    "deviceRelease",
    "enrolDeviceBegin",
    "enrolDeviceFinish",
    "allowDeviceBegin",
    "allowDeviceFinish",
    "listOwnDevices",
    "revokeOwnDevice",
    "noteEntryLabels",
  ] as const;

  it("the class exposes every DeviceServiceRpc method, and the factory has exactly these", () => {
    const proto = ApprovalUser.prototype as unknown as Record<string, unknown>;
    for (const m of DEVICE_METHODS) expect(typeof proto[m], m).toBe("function");
    expect(Object.keys(deviceServiceRpc({} as never)).sort()).toStrictEqual([...DEVICE_METHODS].sort());
  });

  it("userObject sends who first and the arguments unchanged to each device method", async () => {
    const calls: { name: string; method: string; args: unknown[] }[] = [];
    const ns = {
      idFromName: (name: string) => ({ name }),
      get: (id: { name: string }) =>
        new Proxy(
          {},
          {
            get: (_t, method: string) => async (...args: unknown[]) => {
              calls.push({ name: id.name, method, args });
              return { status: "not_found" };
            },
          },
        ),
    };
    const env = { USER_DO: ns } as unknown as Pick<Env, "USER_DO">;
    const u = userObject(env, { tenant: "acme", userId: ID }, DEVICE_METHODS);
    const a = { verified: { keyid: "k", nonce: "n", created: 1 }, approvalId: "x" };
    await u.deviceCancelApproval(a as never);
    expect(calls).toEqual([{ name: `u:acme:${ID}`, method: "deviceCancelApproval", args: [{ tenant: "acme", userId: ID }, a] }]);
  });
});

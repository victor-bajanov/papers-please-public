// SPDX-License-Identifier: BUSL-1.1
// Q32 step 2 and V7: ConsumerApi arguments are validated into fresh objects;
// unknown keys (tenant, deployment, provider, ...) are dropped, accessors are
// refused without being called, and every failure is `invalid_request`.
import { describe, expect, it } from "vitest";
import { validateListArgs, validateReleaseArgs } from "../../src/consumer/validate";
import { isVaultRefusal } from "../../src/util/errors";

const caller = { principal: "alice@example.com", sessionRef: "0123456789abcdef" };
const release = {
  caller,
  grantId: "A".repeat(22),
  capability: "browser:login",
  target: { kind: "host", value: "app.example.com" },
  ref: "abcdefghijklmnopqrstuvwxyz",
};

function refusedInvalid(fn: () => unknown): boolean {
  try {
    fn();
  } catch (e) {
    return isVaultRefusal(e, "invalid_request");
  }
  return false;
}

describe("validateListArgs", () => {
  it("returns a fresh object with the caller, the normalised host and the cursor only", () => {
    const raw = { caller: { ...caller, clientLabel: "Claude", tenant: "evil" }, host: "App.Example.COM", cursor: "c1", tenant: "beta", deployment: "x" };
    const v = validateListArgs(raw);
    expect(v).toEqual({ caller: { ...caller, clientLabel: "Claude" }, host: "app.example.com", cursor: "c1" });
    expect(v.caller).not.toBe(raw.caller);
    expect(validateListArgs({ caller, host: "app.example.com" })).toEqual({ caller, host: "app.example.com" });
  });

  it("refuses a bad caller, host or cursor with invalid_request", () => {
    const bad: unknown[] = [
      undefined,
      null,
      [],
      "x",
      { host: "app.example.com" },
      { caller: { ...caller, sessionRef: "xyz" }, host: "app.example.com" },
      { caller: { ...caller, principal: "" }, host: "app.example.com" },
      { caller: { ...caller, principal: "a".repeat(257) }, host: "app.example.com" },
      { caller: { ...caller, principal: "a‮b" }, host: "app.example.com" },
      { caller: { ...caller, clientLabel: "x".repeat(65) }, host: "app.example.com" },
      { caller, host: "app.example.com:443" },
      { caller, host: "127.0.0.1" },
      { caller, host: "" },
      { caller, host: 7 },
      { caller, host: "app.example.com", cursor: "" },
      { caller, host: "app.example.com", cursor: "c".repeat(513) },
      { caller, host: "app.example.com", cursor: 3 },
    ];
    for (const b of bad) expect(refusedInvalid(() => validateListArgs(b)), JSON.stringify(b)).toBe(true);
  });

  it("refuses an accessor without calling it", () => {
    let called = 0;
    const raw = { caller, get host() {
      called++;
      return "app.example.com";
    } };
    expect(refusedInvalid(() => validateListArgs(raw))).toBe(true);
    expect(called).toBe(0);
  });
});

describe("validateReleaseArgs", () => {
  it("returns a fresh object with the contract's fields only; unknown keys are dropped (V7)", () => {
    const raw = { ...release, tenant: "beta", deployment: "ghost", provider: "x", principal: "bob@example.com", target: { ...release.target, extra: 1 }, version: "3" };
    const v = validateReleaseArgs(raw);
    expect(v).toEqual({ caller, grantId: release.grantId, capability: "browser:login", target: { kind: "host", value: "app.example.com" }, ref: release.ref, version: "3" });
    expect(v.target).not.toBe(raw.target);
    expect(Object.keys(v).sort()).toEqual(["caller", "capability", "grantId", "ref", "target", "version"]);
    expect(Object.keys(validateReleaseArgs(release)).includes("version")).toBe(false);
  });

  it("refuses bad fields with invalid_request", () => {
    const bad: unknown[] = [
      null,
      { ...release, caller: undefined },
      { ...release, grantId: "A".repeat(21) },
      { ...release, grantId: "A".repeat(21) + "+" },
      { ...release, capability: "" },
      { ...release, capability: "c".repeat(257) },
      { ...release, target: { kind: "url", value: "app.example.com" } },
      { ...release, target: { kind: "host", value: "App.Example.com" } },
      { ...release, target: { kind: "host", value: "app.example.com." } },
      { ...release, target: { kind: "host", value: "app.example.com:8443" } },
      { ...release, target: "app.example.com" },
      { ...release, ref: "" },
      { ...release, ref: ".." },
      { ...release, ref: "a/b" },
      { ...release, ref: "r".repeat(129) },
      { ...release, version: "" },
      { ...release, version: "1:2" },
      { ...release, version: 3 },
    ];
    for (const b of bad) expect(refusedInvalid(() => validateReleaseArgs(b)), JSON.stringify(b)).toBe(true);
  });
});

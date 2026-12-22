// SPDX-License-Identifier: BUSL-1.1
// Q32 step 2 and V7: ConsumerApi arguments are validated into fresh objects;
// unknown keys (tenant, deployment, provider, ...) are dropped, accessors are
// refused without being called, and every failure is `invalid_request`.
import { describe, expect, it } from "vitest";
import { validateListArgs, validateReleaseArgs, validateReleaseSetArgs } from "../../src/consumer/validate";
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

describe("validateReleaseSetArgs (RS-11)", () => {
  const set = {
    caller,
    grantId: "A".repeat(22),
    capability: "browser:login",
    target: { kind: "site", value: "example.com" },
    entries: [
      { host: "app.example.com", ref: "abcdefghijklmnopqrstuvwxyz", version: "3" },
      { host: "example.com", ref: "zzzzzzzzzzzzzzzzzzzzzzzzzz" },
    ],
  };
  // "app.example.com" < "example.com" in byte order, so the set above is in strict ascending order

  it("returns a fresh object with the contract's fields only, entries copied in order; unknown top-level keys are dropped (V7)", () => {
    const raw = { ...set, tenant: "beta", deployment: "ghost", ref: "x", target: { ...set.target, extra: 1 } };
    const v = validateReleaseSetArgs(raw);
    expect(v).toEqual({ caller, grantId: set.grantId, capability: "browser:login", target: { kind: "site", value: "example.com" }, entries: set.entries });
    expect(Object.keys(v).sort()).toEqual(["caller", "capability", "entries", "grantId", "target"]);
    expect(v.entries).not.toBe(raw.entries);
    expect(v.entries[0]).not.toBe(raw.entries[0]);
    expect(Object.keys(v.entries[1]!)).toEqual(["host", "ref"]);
  });

  it("refuses a bad set with invalid_request: kind, site, count, order, duplicate, host outside the site, ref, version, entry shape", () => {
    const [a, b] = set.entries as unknown as [Record<string, unknown>, Record<string, unknown>];
    const bad: unknown[] = [
      null,
      { ...set, caller: undefined },
      { ...set, grantId: "short" },
      { ...set, capability: "" },
      { ...set, target: { kind: "host", value: "example.com" } },
      { ...set, target: { kind: "site", value: "Example.com" } },
      { ...set, target: { kind: "site", value: "com" } },
      { ...set, target: "example.com" },
      { ...set, entries: undefined },
      { ...set, entries: "x" },
      { ...set, entries: [] },
      { ...set, entries: [a] },
      { ...set, entries: Array.from({ length: 17 }, (_, i) => ({ host: `h${String(i).padStart(2, "0")}.example.com`, ref: "r" })) },
      { ...set, entries: [b, a] },
      { ...set, entries: [a, a] },
      { ...set, entries: [a, { ...b, host: "example.org" }] },
      { ...set, entries: [a, { ...b, host: "badexample.com" }] },
      { ...set, entries: [a, { ...b, host: "Example.com" }] },
      { ...set, entries: [a, { ...b, ref: "" }] },
      { ...set, entries: [a, { ...b, ref: "a/b" }] },
      { ...set, entries: [a, { ...b, version: "" }] },
      { ...set, entries: [a, { ...b, version: undefined }] },
      { ...set, entries: [a, { ...b, version: 3 }] },
      { ...set, entries: [a, { ...b, extra: "x" }] },
      { ...set, entries: [a, null] },
      { ...set, entries: [a, "example.com"] },
      // eslint-disable-next-line no-sparse-arrays
      { ...set, entries: [a, , b] },
    ];
    for (const x of bad) expect(refusedInvalid(() => validateReleaseSetArgs(x)), JSON.stringify(x)).toBe(true);
    // 16 entries is the most
    const sixteen = Array.from({ length: 16 }, (_, i) => ({ host: `h${String(i).padStart(2, "0")}.example.com`, ref: "r" }));
    expect(validateReleaseSetArgs({ ...set, entries: sixteen }).entries.length).toBe(16);
  });

  it("refuses an accessor on an entry without calling it", () => {
    let called = 0;
    const entry = {
      ref: "abcdefghijklmnopqrstuvwxyz",
      get host() {
        called++;
        return "app.example.com";
      },
    };
    expect(refusedInvalid(() => validateReleaseSetArgs({ ...set, entries: [entry, set.entries[1]] }))).toBe(true);
    expect(called).toBe(0);
  });

  it("refuses more than 16 entries by the length alone: no entry is read (review F2)", () => {
    const reads: PropertyKey[] = [];
    const seventeen = new Proxy(
      Array.from({ length: 17 }, (_, i) => ({ host: `h${String(i).padStart(2, "0")}.example.com`, ref: "r" })),
      {
        get(t, k, r) {
          if (k !== "length") reads.push(k);
          return Reflect.get(t, k, r);
        },
        getOwnPropertyDescriptor(t, k) {
          reads.push(k);
          return Reflect.getOwnPropertyDescriptor(t, k);
        },
        has(t, k) {
          reads.push(k);
          return Reflect.has(t, k);
        },
        ownKeys(t) {
          reads.push("ownKeys");
          return Reflect.ownKeys(t);
        },
      },
    );
    expect(refusedInvalid(() => validateReleaseSetArgs({ ...set, entries: seventeen }))).toBe(true);
    expect(reads).toEqual([]);
  });

  it("refuses a site, host, ref or version over its length cap (review F6)", () => {
    const [a, b] = set.entries as unknown as [Record<string, unknown>, Record<string, unknown>];
    // each grammatical except for its length, so only the cap can refuse it
    const longLabel = `${"a".repeat(63)}.`;
    const longSite = `${longLabel.repeat(3)}${"b".repeat(61)}.com`; // 257 characters
    expect(longSite.length).toBeGreaterThan(253);
    for (const x of [
      { ...set, target: { kind: "site", value: longSite } },
      { ...set, entries: [a, { ...b, host: `${"x".repeat(250)}.example.com` }] },
      { ...set, entries: [a, { ...b, ref: "r".repeat(129) }] },
      { ...set, entries: [a, { ...b, version: "7".repeat(65) }] },
      { ...set, entries: [a, { ...b, host: `${"x".repeat(8 * 1024 * 1024)}.example.com` }] },
    ]) {
      expect(refusedInvalid(() => validateReleaseSetArgs(x))).toBe(true);
    }
    // at the caps: accepted
    expect(validateReleaseSetArgs({ ...set, entries: [a, { ...b, ref: "r".repeat(128), version: "7".repeat(64) }] }).entries[1]).toEqual({
      host: "example.com",
      ref: "r".repeat(128),
      version: "7".repeat(64),
    });
  });

  it("refuses a huge array by its length, without reading it", () => {
    const huge: unknown[] = [];
    huge.length = 2 ** 31;
    expect(refusedInvalid(() => validateReleaseSetArgs({ ...set, entries: huge }))).toBe(true);
  });
});

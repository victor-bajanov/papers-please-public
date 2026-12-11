// SPDX-License-Identifier: BUSL-1.1
/** Arrival checks of ProviderApi arguments (§4.2, §4.8, G5, G7; I6, C6, Q9, Q10, Q11). */
import { describe, expect, it } from "vitest";
import {
  validateCancelArgs,
  validateCheckArgs,
  validateGetArgs,
  validateOutcomeArgs,
  validateRedeemArgs,
  validateReleaseArgs,
  validateRequest,
} from "../../src/rpc/validate-request";
import { targetKey } from "../../src/display/target";
import { REQUEST_DIGEST, SESSION, caller, request } from "./support";

const INVALID = "papers-please: invalid_request";

/** Wraps `o` so every key read (get, has, own-key listing, descriptor) is recorded. */
function spied<T extends object>(o: T, seen: Set<string>): T {
  return new Proxy(o, {
    get(t, k, r) {
      if (typeof k === "string") seen.add(k);
      return Reflect.get(t, k, r);
    },
    has(t, k) {
      if (typeof k === "string") seen.add(k);
      return Reflect.has(t, k);
    },
    getOwnPropertyDescriptor(t, k) {
      if (typeof k === "string") seen.add(k);
      return Reflect.getOwnPropertyDescriptor(t, k);
    },
    ownKeys(t) {
      seen.add("<ownKeys>");
      return Reflect.ownKeys(t);
    },
  });
}

describe("validateRequest", () => {
  it("a valid request comes back as a fresh copy with only the contract's fields", async () => {
    const raw = await request();
    const v = await validateRequest(raw);
    expect(v).toEqual(raw);
    expect(v).not.toBe(raw);
    expect(v.caller).not.toBe(raw.caller);
    expect(v.display).not.toBe(raw.display);
    expect(v.target).not.toBe(raw.target);
  });

  it("tenant/provider/deployment and other unknown keys are dropped and never read (I6)", async () => {
    const raw = {
      ...(await request()),
      tenant: "beta",
      provider: "xero",
      deployment: "beta-mail",
      props: { tenant: "beta" },
      __proto__polluted: 1,
    };
    const seen = new Set<string>();
    const callerSeen = new Set<string>();
    const targetSeen = new Set<string>();
    const wrapped = spied(
      {
        ...raw,
        caller: spied({ ...raw.caller, tenant: "beta", deployment: "beta-mail" }, callerSeen),
        target: spied({ ...raw.target, tenant: "beta" }, targetSeen),
      },
      seen,
    );
    const v = await validateRequest(wrapped);
    for (const k of ["tenant", "provider", "deployment", "props", "__proto__polluted", "<ownKeys>"]) {
      expect(seen.has(k), k).toBe(false);
      expect(callerSeen.has(k), k).toBe(false);
      expect(targetSeen.has(k), k).toBe(false);
    }
    expect(Object.keys(v).sort()).toEqual(
      ["action", "caller", "capability", "category", "channel", "display", "displayDigest", "grant", "idempotencyKey", "minTier", "reason", "requestDigest", "target", "tier"].sort(),
    );
    expect(Object.keys(v.caller).sort()).toEqual(["clientLabel", "principal", "sessionRef"]);
    expect(Object.keys(v.target).sort()).toEqual(["kind", "value"]);
  });

  it("channel 'url' (or anything but 'push') is invalid_request (C6)", async () => {
    await expect(validateRequest(await request({ channel: "url" }))).rejects.toThrow(INVALID);
    await expect(validateRequest({ ...(await request()), channel: undefined })).rejects.toThrow(INVALID);
  });

  it("a well-formed release passes as a fresh { ref, version? } (P3-03, VAULT_LIMITS)", async () => {
    const withVersion = await validateRequest(await request({ release: { ref: "ppdevitem00000000000000001", version: "7" } }));
    expect(withVersion.release).toEqual({ ref: "ppdevitem00000000000000001", version: "7" });
    const noVersion = await validateRequest(await request({ release: { ref: "a.b:c-d_e" } }));
    expect(noVersion.release).toEqual({ ref: "a.b:c-d_e" });
    expect(Object.keys(noVersion.release!)).toEqual(["ref"]);
    expect((await validateRequest(await request({ release: { ref: "r".repeat(128), version: "v".repeat(64) } }))).release).toBeDefined();
    // an explicit undefined is absent, and gives no release key
    const absent = await validateRequest({ ...(await request()), release: undefined });
    expect("release" in absent).toBe(false);
    // the copy is fresh
    const rel = { ref: "entry-1" };
    const v = await validateRequest(await request({ release: rel }));
    expect(v.release).not.toBe(rel);
  });

  it("a release with an over-long ref, bad characters, empty version or extra keys is invalid_request", async () => {
    const bad: unknown[] = [
      { ref: "r".repeat(129) },
      { ref: "" },
      { ref: "." },
      { ref: ".." },
      { ref: "a/b" },
      { ref: "a b" },
      { ref: "é" },
      { ref: 1 },
      {},
      { ref: "ok", version: "" },
      { ref: "ok", version: "v".repeat(65) },
      { ref: "ok", version: "a:b" },
      { ref: "ok", version: ".." },
      { ref: "ok", version: 7 },
      { ref: "ok", version: null },
      { ref: "ok", tenant: "beta" },
      { ref: "ok", version: "1", extra: 1 },
      null,
      "ok",
      ["ok"],
    ];
    for (const release of bad) {
      await expect(validateRequest({ ...(await request()), release }), JSON.stringify(release)).rejects.toThrow(INVALID);
    }
    const getter = { version: "1" };
    Object.defineProperty(getter, "ref", { get: () => "ok", enumerable: true });
    await expect(validateRequest({ ...(await request()), release: getter })).rejects.toThrow(INVALID);
  });

  it("displayDigest mismatch is invalid_request (Q9, G7)", async () => {
    const raw = await request();
    const other = "f".repeat(64);
    await expect(validateRequest(await request({ displayDigest: other }))).rejects.toThrow(INVALID);
    // a display that sanitising would change is refused even with its own digest
    await expect(validateRequest(await request({ display: { headline: "Delete‮one", facts: {} } }))).rejects.toThrow(INVALID);
    expect(raw.displayDigest).not.toBe(other);
  });

  it("the idempotency key must be requestDigest ‖ displayDigest ‖ sessionRef (Q10)", async () => {
    const raw = await request();
    await expect(validateRequest({ ...raw, idempotencyKey: raw.idempotencyKey.slice(1) })).rejects.toThrow(INVALID);
    await expect(validateRequest({ ...raw, idempotencyKey: "x" })).rejects.toThrow(INVALID);
  });

  it("digests are 64 lower-case hex and sessionRef 16 lower-case hex", async () => {
    await expect(validateRequest(await request({ requestDigest: "A".repeat(64) }))).rejects.toThrow(INVALID);
    await expect(validateRequest(await request({ requestDigest: "1".repeat(63) }))).rejects.toThrow(INVALID);
    await expect(validateRequest(await request({ sessionRef: "0123456789ABCDEF" }))).rejects.toThrow(INVALID);
    await expect(validateRequest(await request({ sessionRef: "0123456789abcde" }))).rejects.toThrow(INVALID);
  });

  it("tier ∈ {1,2,3}, minTier ∈ {1,2}, minTier ≤ tier", async () => {
    for (const tier of [0, 4, "2", 2.5, null]) {
      await expect(validateRequest(await request({ tier: tier as 1 }))).rejects.toThrow(INVALID);
    }
    for (const minTier of [0, 3, "1"]) {
      await expect(validateRequest(await request({ minTier: minTier as 1 }))).rejects.toThrow(INVALID);
    }
    await expect(validateRequest(await request({ tier: 1, minTier: 2 }))).rejects.toThrow(INVALID);
    await expect(validateRequest(await request({ tier: 3, minTier: 2 }))).resolves.toMatchObject({ tier: 3 });
  });

  it("every contract bound is applied", async () => {
    const long = (n: number) => "a".repeat(n);
    const bad: Partial<Parameters<typeof request>[0]>[] = [
      { principal: "" },
      { principal: long(257) },
      { principal: "alice‮" },
      { caller: { principal: "a", sessionRef: SESSION, clientLabel: long(65) } },
      { caller: { principal: "a", sessionRef: SESSION, clientLabel: "" } },
      { caller: { principal: "a", sessionRef: SESSION, clientLabel: "x​y" } },
      { capability: "" },
      { capability: long(257) },
      { category: long(65) },
      { category: "a\nb" },
      { target: { kind: "Message", value: "m" } },
      { target: { kind: "message", value: "" } },
      { reason: long(501) },
      { reason: "ok \ud800" },
      { action: "" },
      { action: long(161) },
      { grant: "always" as "once" },
      { grant: { maxReuseSeconds: 0 } },
      { grant: { maxReuseSeconds: 1.5 } },
    ];
    for (const o of bad) {
      await expect(validateRequest(await request(o)), JSON.stringify(o)).rejects.toThrow(INVALID);
    }
    for (const raw of [null, undefined, "x", 1, [], { caller: null }]) {
      await expect(validateRequest(raw)).rejects.toThrow(INVALID);
    }
  });

  it("the model's reason is sanitised on arrival, not refused for formatting", async () => {
    const v = await validateRequest(await request({ reason: "  line one\nline‮ two  " }));
    expect(v.reason).toBe("line one line two");
    const blank = await validateRequest(await request({ reason: " \n " }));
    expect("reason" in blank).toBe(false);
  });

  it("a grant offer keeps only maxReuseSeconds", async () => {
    const v = await validateRequest(await request({ grant: { maxReuseSeconds: 900, extra: 1 } as { maxReuseSeconds: number } }));
    expect(v.grant).toEqual({ maxReuseSeconds: 900 });
  });

  it("an accessor property is refused, never invoked", async () => {
    const raw = await request();
    let called = false;
    const o = { ...raw };
    Object.defineProperty(o, "capability", {
      enumerable: true,
      get() {
        called = true;
        return raw.capability;
      },
    });
    await expect(validateRequest(o)).rejects.toThrow(INVALID);
    expect(called).toBe(false);
  });
});

describe("other method arguments", () => {
  const ID = "AAAAAAAAAAAAAAAAAAAAAA";

  it("getApproval: caller, id and a clamped waitMs; unknown keys dropped", () => {
    const v = validateGetArgs({ caller: { ...caller(), tenant: "beta" }, approvalId: ID, waitMs: 60_000, deployment: "x" });
    expect(v).toEqual({ caller: caller(), approvalId: ID, waitMs: 25_000 });
    expect(validateGetArgs({ caller: caller(), approvalId: ID })).toEqual({ caller: caller(), approvalId: ID });
    expect(() => validateGetArgs({ caller: caller(), approvalId: "short" })).toThrow(INVALID);
    expect(() => validateGetArgs({ caller: caller(), approvalId: ID, waitMs: -1 })).toThrow(INVALID);
    expect(() => validateGetArgs({ caller: caller(), approvalId: ID, waitMs: Number.NaN })).toThrow(INVALID);
    expect(() => validateGetArgs({ caller: { principal: "a", sessionRef: "nothex" }, approvalId: ID })).toThrow(INVALID);
  });

  it("cancelApproval: caller and id", () => {
    expect(validateCancelArgs({ caller: caller(), approvalId: ID, waitMs: 5 })).toEqual({ caller: caller(), approvalId: ID });
    expect(() => validateCancelArgs({ caller: caller() })).toThrow(INVALID);
  });

  it("redeemGrant: digests and target are checked; the target becomes its key", async () => {
    const target = { kind: "message", value: "msg-1" };
    const v = await validateRedeemArgs({
      caller: caller(),
      capability: "gmail:x",
      target,
      requestDigest: REQUEST_DIGEST,
      displayDigest: "2".repeat(64),
      tenant: "beta",
    });
    expect(v).toEqual({ caller: caller(), capability: "gmail:x", targetKey: await targetKey(target), requestDigest: REQUEST_DIGEST, displayDigest: "2".repeat(64) });
    await expect(validateRedeemArgs({ caller: caller(), capability: "gmail:x", target, requestDigest: "x", displayDigest: "2".repeat(64) })).rejects.toThrow(INVALID);
    await expect(validateRedeemArgs({ caller: caller(), capability: "gmail:x", target: { kind: "", value: "v" }, requestDigest: REQUEST_DIGEST, displayDigest: "2".repeat(64) })).rejects.toThrow(INVALID);
  });

  it("checkGrant, releaseGrants and reportOutcome check ids, outcome and status; grantIds is bounded", () => {
    expect(validateCheckArgs({ caller: caller(), grantId: ID })).toEqual({ caller: caller(), grantId: ID });
    expect(() => validateCheckArgs({ caller: caller(), grantId: 1 })).toThrow(INVALID);
    expect(validateReleaseArgs({ caller: caller() })).toEqual({ caller: caller() });
    expect(validateReleaseArgs({ caller: caller(), grantIds: [ID] })).toEqual({ caller: caller(), grantIds: [ID] });
    expect(() => validateReleaseArgs({ caller: caller(), grantIds: ["nope"] })).toThrow(INVALID);
    expect(() => validateReleaseArgs({ caller: caller(), grantIds: ID })).toThrow(INVALID);
    expect(() => validateReleaseArgs({ caller: caller(), grantIds: Array.from({ length: 101 }, () => ID) })).toThrow(INVALID);
    expect(validateOutcomeArgs({ caller: caller(), grantId: ID, outcome: "executed", upstreamStatus: 204 })).toEqual({
      caller: caller(),
      grantId: ID,
      outcome: "executed",
      upstreamStatus: 204,
    });
    expect(() => validateOutcomeArgs({ caller: caller(), grantId: ID, outcome: "maybe" })).toThrow(INVALID);
    expect(() => validateOutcomeArgs({ caller: caller(), grantId: ID, outcome: "failed", upstreamStatus: 99 })).toThrow(INVALID);
  });
});

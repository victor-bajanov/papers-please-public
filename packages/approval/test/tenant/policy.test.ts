// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_DEVICE_POLICY,
  DEFAULT_POLICY,
  DEFAULT_STANDING_POLICY,
  MAX_NEVER_ENTRIES,
  MAX_REUSE_SECONDS as POLICY_MAX_REUSE_SECONDS,
  STANDING_MAX_DAYS,
  STANDING_MAX_USES_PER_HOUR,
  resolveStandingPolicy,
  type StandingPolicy,
  type Terms,
  currentPolicy,
  currentPolicyReadonly,
  policyHistory,
  policyRpc,
  meetsAssurance,
  resolveDevicePolicy,
  resolveTerms,
  setPolicy,
  validatePolicy,
  type PolicyRule,
  type TenantPolicy,
  type TermsRequest,
} from "../../src/tenant/policy";
import { readAudit } from "../../src/tenant/audit-chain";
import { MAX_REUSE_SECONDS } from "../../src/user/grants";
import { isRefusal } from "../../src/util/errors";
import { inTenantDo } from "./support";

const REQ: TermsRequest = { deployment: "gmail-test", capability: "gmail:send", category: "write", tier: 2, minTier: 1, grant: "once" };

function withRules(rules: PolicyRule[], patch: Partial<TenantPolicy> = {}): TenantPolicy {
  return { ...structuredClone(DEFAULT_POLICY), ...patch, rules };
}

function expectRefusal(fn: () => unknown, code: Parameters<typeof isRefusal>[1]): void {
  let thrown: unknown;
  try {
    fn();
  } catch (e) {
    thrown = e;
  }
  expect(isRefusal(thrown, code), String(thrown)).toBe(true);
}

describe("policy", () => {
  it("default policy validates and resolves tier 2, TTL 120, once", () => {
    expect(validatePolicy(structuredClone(DEFAULT_POLICY))).toEqual(DEFAULT_POLICY);
    expect(DEFAULT_POLICY.version).toBe(1);
    expect(resolveTerms(DEFAULT_POLICY, REQ)).toEqual({ tier: 2, approvalTtlSeconds: 120, grant: "once", policyVersion: 1, releaseWindowSeconds: 600, onceGrantSeconds: 300, alwaysAsk: false });
  });

  it("tier1MaxSessionAgeSeconds is no longer a policy key (D25: T1 rests on the Access session)", () => {
    expectRefusal(() => validatePolicy({ ...structuredClone(DEFAULT_POLICY), tier1MaxSessionAgeSeconds: 43_200 }), "invalid_request");
  });

  it("default limits carry the s3.5 and Q13 values under the names the limits store reads", () => {
    expect(DEFAULT_POLICY.limits).toEqual({
      openPerUser: 3,
      createdPer10Min: 10,
      createdPerDay: 60,
      denyCoolDownSeconds: 600,
      sessionLockAfterDenials: 3,
      sessionLockSeconds: 3600,
      createdPerDeploymentPer10Min: 6,
      expiredStreakPause: 3,
      expiredPauseSeconds: 900,
    });
    expect("tier1MaxSessionAgeSeconds" in DEFAULT_POLICY).toBe(false); // T1 rests on the Access session (D25)
    expect(DEFAULT_POLICY.requireDeviceBoundCredential).toBe(false);
    expect(DEFAULT_POLICY.staleAfterDays).toBe(30);
    expect(DEFAULT_POLICY.linking).toEqual({ byEmail: false });
  });

  it("DEFAULT_POLICY is frozen at every depth and currentPolicy hands out a copy", async () => {
    const d = DEFAULT_POLICY as unknown as { limits: Record<string, number>; defaults: Record<string, unknown>; linking: Record<string, unknown>; rules: unknown[] };
    expect(() => {
      d.limits.openPerUser = 999;
    }).toThrow(TypeError);
    expect(() => {
      d.defaults.approvalTtlSeconds = 900;
    }).toThrow(TypeError);
    expect(() => {
      d.linking.byEmail = true;
    }).toThrow(TypeError);
    expect(() => d.rules.push({ match: {} })).toThrow(TypeError);
    expect(DEFAULT_POLICY.limits.openPerUser).toBe(3);
    await inTenantDo((s) => {
      const p = currentPolicy(s);
      p.limits.openPerUser = 1;
      expect(currentPolicy(s).limits.openPerUser).toBe(3);
    });
  });

  it("a rule may raise to 3 -> unsupported_tier", () => {
    const p = withRules([{ match: { capability: "gmail:*" }, tier: 3 }]);
    expectRefusal(() => resolveTerms(p, REQ), "unsupported_tier");
  });

  it("a request asking for tier 3 -> unsupported_tier", () => {
    expectRefusal(() => resolveTerms(DEFAULT_POLICY, { ...REQ, tier: 3 }), "unsupported_tier");
  });

  it("a matching coApprover rule forces unsupported_tier (Q12)", () => {
    const p = withRules([{ match: { deployment: "gmail-test" }, coApprover: "any_admin" }]);
    expectRefusal(() => resolveTerms(p, REQ), "unsupported_tier");
  });

  it("lowering stops at minTier", () => {
    const p = withRules([{ match: { capability: "gmail:send" }, tier: 1 }]);
    expect(resolveTerms(p, REQ).tier).toBe(1);
    expect(resolveTerms(p, { ...REQ, minTier: 2 }).tier).toBe(2);
  });

  it("raising beats lowering", () => {
    const p = withRules([
      { match: { capability: "gmail:send" }, tier: 1 },
      { match: { category: "write" }, tier: 2 },
    ]);
    expect(resolveTerms(p, { ...REQ, tier: 1 }).tier).toBe(2);
    // a lowering rule cannot cancel a raise: the raise to 3 wins and is refused
    const both = withRules([
      { match: { capability: "gmail:send" }, tier: 1 },
      { match: { category: "write" }, tier: 3 },
    ]);
    expectRefusal(() => resolveTerms(both, REQ), "unsupported_tier");
  });

  it("rules match deployment exactly, capability exactly or by prefix*, category exactly", () => {
    const raise = (match: PolicyRule["match"]) => resolveTerms(withRules([{ match, tier: 2 }]), { ...REQ, tier: 1 }).tier;
    expect(raise({ deployment: "gmail-test" })).toBe(2);
    expect(raise({ deployment: "gmail" })).toBe(1);
    expect(raise({ capability: "gmail:*" })).toBe(2);
    expect(raise({ capability: "gmail:sen" })).toBe(1);
    expect(raise({ capability: "xero:*" })).toBe(1);
    expect(raise({ category: "write" })).toBe(2);
    expect(raise({ category: "read" })).toBe(1);
    expect(resolveTerms(withRules([{ match: { category: "write" }, tier: 2 }]), { deployment: "d", capability: "c", tier: 1, minTier: 1, grant: "once" }).tier).toBe(1);
    expect(raise({ deployment: "gmail-test", category: "read" })).toBe(1);
  });

  it("alwaysAsk forces once over a reuse rule", () => {
    const p = withRules([
      { match: {}, grant: { reuseSeconds: 600 } },
      { match: { capability: "gmail:send" }, alwaysAsk: true },
    ]);
    expect(resolveTerms(p, { ...REQ, grant: { maxReuseSeconds: 900 } }).grant).toBe("once");
  });

  it("reuse is min(request max, rule reuse) and needs both", () => {
    const p = withRules([{ match: {}, grant: { reuseSeconds: 600 } }]);
    expect(resolveTerms(p, { ...REQ, grant: { maxReuseSeconds: 900 } }).grant).toEqual({ reuseSeconds: 600 });
    expect(resolveTerms(p, { ...REQ, grant: { maxReuseSeconds: 300 } }).grant).toEqual({ reuseSeconds: 300 });
    expect(resolveTerms(p, REQ).grant).toBe("once");
    expect(resolveTerms(DEFAULT_POLICY, { ...REQ, grant: { maxReuseSeconds: 300 } }).grant).toBe("once");
  });

  it("a matching once rule wins over a reuse rule; several reuse rules take the minimum", () => {
    const req = { ...REQ, grant: { maxReuseSeconds: 900 } };
    expect(resolveTerms(withRules([{ match: {}, grant: { reuseSeconds: 600 } }, { match: {}, grant: "once" }]), req).grant).toBe("once");
    expect(resolveTerms(withRules([{ match: {}, grant: { reuseSeconds: 600 } }, { match: {}, grant: { reuseSeconds: 200 } }]), req).grant).toEqual({ reuseSeconds: 200 });
  });

  it("TTL is the minimum over the default and matching rules, clamped to 30..900", () => {
    expect(resolveTerms(withRules([{ match: {}, approvalTtlSeconds: 60 }]), REQ).approvalTtlSeconds).toBe(60);
    expect(resolveTerms(withRules([{ match: {}, approvalTtlSeconds: 600 }]), REQ).approvalTtlSeconds).toBe(120);
    const raw = withRules([], { defaults: { approvalTtlSeconds: 5, tier: 2, grant: "once" } });
    expect(resolveTerms(raw, REQ).approvalTtlSeconds).toBe(30);
    const big = withRules([], { defaults: { approvalTtlSeconds: 5000, tier: 2, grant: "once" } });
    expect(resolveTerms(big, REQ).approvalTtlSeconds).toBe(900);
  });

  it("the reuse bound is the grant store's MAX_REUSE_SECONDS, enforced at the edge", () => {
    expect(POLICY_MAX_REUSE_SECONDS).toBe(MAX_REUSE_SECONDS);
    const at = withRules([{ match: {}, grant: { reuseSeconds: MAX_REUSE_SECONDS } }]);
    expect(validatePolicy(structuredClone(at)).rules[0]!.grant).toEqual({ reuseSeconds: MAX_REUSE_SECONDS });
    expectRefusal(() => validatePolicy(withRules([{ match: {}, grant: { reuseSeconds: MAX_REUSE_SECONDS + 1 } }])), "invalid_request");
  });

  it("invalid documents are refused", () => {
    const bad: unknown[] = [
      null,
      "x",
      [],
      { ...DEFAULT_POLICY, extra: 1 },
      { ...DEFAULT_POLICY, defaults: { ...DEFAULT_POLICY.defaults, approvalTtlSeconds: 29 } },
      { ...DEFAULT_POLICY, defaults: { ...DEFAULT_POLICY.defaults, approvalTtlSeconds: 901 } },
      { ...DEFAULT_POLICY, defaults: { ...DEFAULT_POLICY.defaults, tier: 4 } },
      { ...DEFAULT_POLICY, defaults: { ...DEFAULT_POLICY.defaults, grant: { reuseSeconds: 5 } } },
      { ...DEFAULT_POLICY, limits: { ...DEFAULT_POLICY.limits, openPerUser: 0 } },
      { ...DEFAULT_POLICY, limits: { ...DEFAULT_POLICY.limits, createdPerDay: 1.5 } },
      { ...DEFAULT_POLICY, limits: { ...DEFAULT_POLICY.limits, extra: 1 } },
      { ...DEFAULT_POLICY, rules: [{ match: { principal: "x" } }] },
      { ...DEFAULT_POLICY, rules: [{ match: {}, tier: 0 }] },
      { ...DEFAULT_POLICY, rules: [{ match: {}, approvalTtlSeconds: 10 }] },
      { ...DEFAULT_POLICY, rules: [{ match: {}, alwaysAsk: false }] },
      { ...DEFAULT_POLICY, rules: [{ match: {}, grant: { reuseSeconds: 0 } }] },
      { ...DEFAULT_POLICY, rules: [{ match: {}, coApprover: { userIds: ["nope"] } }] },
      { ...DEFAULT_POLICY, rules: [{ match: { capability: "a*b" } }] },
      { ...DEFAULT_POLICY, rules: [{ match: {}, surprise: true }] },
      { ...DEFAULT_POLICY, staleAfterDays: -1 },
      { ...DEFAULT_POLICY, linking: { byEmail: "yes" } },
    ];
    for (const doc of bad) expectRefusal(() => validatePolicy(doc), "invalid_request");
  });

  it("a valid rule set with every rule field validates", () => {
    const doc = withRules([
      { match: { deployment: "gmail-test", capability: "gmail:*", category: "write" }, tier: 3, approvalTtlSeconds: 300, grant: { reuseSeconds: 60 }, alwaysAsk: true, coApprover: { userIds: ["AAAAAAAAAAAAAAAAAAAAAA"] } },
      { match: {}, coApprover: "any_admin" },
    ]);
    expect(validatePolicy(structuredClone(doc))).toEqual(doc);
  });

  it("setPolicy bumps the version and keeps history", async () => {
    await inTenantDo(async (s, t) => {
      expect(currentPolicy(s)).toEqual(DEFAULT_POLICY);
      const doc = withRules([{ match: { capability: "gmail:*" }, tier: 2 }]);
      const v2 = setPolicy(s, doc, "admin-user-id", s.now());
      expect(v2.version).toBe(2);
      t.clock.advance(1000);
      const v3 = setPolicy(s, withRules([]), "admin-user-id", s.now());
      expect(v3.version).toBe(3);
      expect(currentPolicy(s)).toEqual(v3);
      const hist = policyHistory(s);
      expect(hist.map((h) => h.version)).toEqual([3, 2]);
      expect(hist[1]!.policy.rules).toEqual(doc.rules);
      expect(hist[1]!.author).toBe("admin-user-id");
      expect(readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows.map((r) => [r.event, r.policyVersion])).toEqual([
        ["policy.changed", 2],
        ["policy.changed", 3],
      ]);
      await t.settle();
    });
  });

  it("setPolicy refuses an invalid document and changes nothing", async () => {
    await inTenantDo((s) => {
      expectRefusal(() => setPolicy(s, { ...DEFAULT_POLICY, rules: [{ match: { x: 1 } }] }, "a", s.now()), "invalid_request");
      expect(currentPolicy(s).version).toBe(1);
      expect(policyHistory(s)).toEqual([]);
    });
  });

  it("the Rpc factory exposes current, set and history as promises", async () => {
    await inTenantDo(async (s, t) => {
      const rpc = policyRpc(s);
      expect((await rpc.currentPolicy()).version).toBe(1);
      expect((await rpc.setPolicy(withRules([]), "a")).version).toBe(2);
      expect((await rpc.policyHistory()).length).toBe(1);
      await t.settle();
    });
  });
});

describe("policy: release window (P3-02, Q29)", () => {
  it("releaseWindowSeconds defaults to 600, accepts 60..900, refuses outside", () => {
    expect(DEFAULT_POLICY.releaseWindowSeconds).toBe(600);
    expect(resolveTerms(DEFAULT_POLICY, REQ).releaseWindowSeconds).toBe(600);
    for (const ok of [60, 61, 600, 899, 900]) {
      // a window below the default once life needs a once life within it (item 107)
      const p = validatePolicy({ ...structuredClone(DEFAULT_POLICY), releaseWindowSeconds: ok, onceGrantSeconds: Math.min(300, ok) });
      expect(p.releaseWindowSeconds).toBe(ok);
      expect(resolveTerms(p, REQ).releaseWindowSeconds).toBe(ok);
    }
    for (const bad of [59, 901, 0, -600, 600.5, "600", null, true, Number.NaN, Number.POSITIVE_INFINITY]) {
      expectRefusal(() => validatePolicy({ ...structuredClone(DEFAULT_POLICY), releaseWindowSeconds: bad }), "invalid_request");
    }
  });

  it("a stored phase-1 policy document without it validates", async () => {
    const { releaseWindowSeconds: _w, ...phase1 } = structuredClone(DEFAULT_POLICY);
    expect("releaseWindowSeconds" in phase1).toBe(false);
    expect(validatePolicy(structuredClone(phase1)).releaseWindowSeconds).toBe(600);
    await inTenantDo((s) => {
      // a phase-1 Worker stored this document (no releaseWindowSeconds); the phase-3 reader still serves it
      s.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS policy (version INTEGER PRIMARY KEY, doc TEXT NOT NULL, author TEXT NOT NULL, createdAt INTEGER NOT NULL)",
      );
      s.storage.sql.exec("INSERT INTO policy (version, doc, author, createdAt) VALUES (?, ?, ?, ?)", 2, JSON.stringify({ ...phase1, version: 2 }), "a", s.now());
      const p = currentPolicy(s);
      expect(p.version).toBe(2);
      expect(p.releaseWindowSeconds).toBe(600);
      expect(resolveTerms(p, REQ).releaseWindowSeconds).toBe(600);
    });
  });
});

describe("policy: once-grant life (P3-15, plan item 107)", () => {
  it("onceGrantSeconds defaults to 300 and reaches the terms", () => {
    expect(DEFAULT_POLICY.onceGrantSeconds).toBe(300);
    expect(resolveTerms(DEFAULT_POLICY, REQ).onceGrantSeconds).toBe(300);
    expect(resolveTerms(DEFAULT_POLICY, REQ)).toEqual({
      tier: 2,
      approvalTtlSeconds: 120,
      grant: "once",
      policyVersion: 1,
      releaseWindowSeconds: 600,
      onceGrantSeconds: 300,
      alwaysAsk: false,
    });
  });

  it("accepts 60..900 (never above releaseWindowSeconds), refuses outside", () => {
    for (const ok of [60, 61, 120, 300, 600]) {
      const p = validatePolicy({ ...structuredClone(DEFAULT_POLICY), onceGrantSeconds: ok });
      expect(p.onceGrantSeconds).toBe(ok);
      expect(resolveTerms(p, REQ).onceGrantSeconds).toBe(ok);
    }
    expect(validatePolicy({ ...structuredClone(DEFAULT_POLICY), releaseWindowSeconds: 900, onceGrantSeconds: 900 }).onceGrantSeconds).toBe(900);
    for (const bad of [59, 901, 30, 0, -300, 300.5, "300", null, true, Number.NaN, Number.POSITIVE_INFINITY]) {
      expectRefusal(() => validatePolicy({ ...structuredClone(DEFAULT_POLICY), releaseWindowSeconds: 900, onceGrantSeconds: bad }), "invalid_request");
    }
    // fail safe: a once grant never outlives its release window (decision in item 107)
    expectRefusal(() => validatePolicy({ ...structuredClone(DEFAULT_POLICY), releaseWindowSeconds: 600, onceGrantSeconds: 601 }), "invalid_request");
    expectRefusal(() => validatePolicy({ ...structuredClone(DEFAULT_POLICY), releaseWindowSeconds: 60, onceGrantSeconds: 120 }), "invalid_request");
    expect(validatePolicy({ ...structuredClone(DEFAULT_POLICY), releaseWindowSeconds: 120, onceGrantSeconds: 120 }).onceGrantSeconds).toBe(120);
  });

  it("a stored document without it gets min(300, releaseWindowSeconds), so it still validates", async () => {
    const { onceGrantSeconds: _o, ...older } = structuredClone(DEFAULT_POLICY);
    expect("onceGrantSeconds" in older).toBe(false);
    expect(validatePolicy(structuredClone(older)).onceGrantSeconds).toBe(300);
    expect(validatePolicy({ ...structuredClone(older), releaseWindowSeconds: 120 }).onceGrantSeconds).toBe(120);
    await inTenantDo((s) => {
      s.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS policy (version INTEGER PRIMARY KEY, doc TEXT NOT NULL, author TEXT NOT NULL, createdAt INTEGER NOT NULL)",
      );
      s.storage.sql.exec("INSERT INTO policy (version, doc, author, createdAt) VALUES (?, ?, ?, ?)", 2, JSON.stringify({ ...older, version: 2 }), "a", s.now());
      expect(resolveTerms(currentPolicy(s), REQ).onceGrantSeconds).toBe(300);
    });
  });

  it("changing it is a new policy version with a policy.changed audit row; a refused value changes nothing", async () => {
    await inTenantDo(async (s, t) => {
      const v2 = setPolicy(s, { ...structuredClone(DEFAULT_POLICY), onceGrantSeconds: 120 }, "admin-user-id", s.now());
      expect(v2).toMatchObject({ version: 2, onceGrantSeconds: 120 });
      expect(currentPolicy(s).onceGrantSeconds).toBe(120);
      expect(policyHistory(s)[0]!.policy.onceGrantSeconds).toBe(120);
      expectRefusal(() => setPolicy(s, { ...structuredClone(DEFAULT_POLICY), onceGrantSeconds: 901 }, "admin-user-id", s.now()), "invalid_request");
      expect(currentPolicy(s).version).toBe(2);
      expect(readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows.map((r) => [r.event, r.policyVersion])).toEqual([["policy.changed", 2]]);
      await t.settle();
    });
  });
});

describe("policy: device section (P4B-07, D23, D24, D31, D32)", () => {
  const DEVICE_DEFAULTS = {
    minAssurance: "tpm",
    entryMinAssurance: {},
    allowInlineInterpreters: false,
    allowCodeLoadingPassEnv: false,
    refuseUnboundContext: false,
  };

  function withDevice(device: unknown): unknown {
    return { ...structuredClone(DEFAULT_POLICY), device };
  }

  it("the default device section is D23's: minimum tpm, no entry minimums, every allowance off", () => {
    expect(DEFAULT_POLICY.device).toEqual(DEVICE_DEFAULTS);
    expect(DEFAULT_DEVICE_POLICY).toEqual(DEVICE_DEFAULTS);
    expect(Object.isFrozen(DEFAULT_POLICY.device)).toBe(true);
    expect(Object.isFrozen(DEFAULT_POLICY.device.entryMinAssurance)).toBe(true);
    expect(resolveDevicePolicy(DEFAULT_POLICY)).toEqual(DEVICE_DEFAULTS);
  });

  it("a stored policy without device gets the defaults", async () => {
    const { device: _d, ...older } = structuredClone(DEFAULT_POLICY);
    expect("device" in older).toBe(false);
    expect(validatePolicy(structuredClone(older)).device).toEqual(DEVICE_DEFAULTS);
    expect(resolveDevicePolicy(older as unknown as TenantPolicy)).toEqual(DEVICE_DEFAULTS);
    await inTenantDo((s) => {
      s.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS policy (version INTEGER PRIMARY KEY, doc TEXT NOT NULL, author TEXT NOT NULL, createdAt INTEGER NOT NULL)",
      );
      s.storage.sql.exec("INSERT INTO policy (version, doc, author, createdAt) VALUES (?, ?, ?, ?)", 2, JSON.stringify({ ...older, version: 2 }), "a", s.now());
      expect(currentPolicy(s).device).toEqual(DEVICE_DEFAULTS);
      expect(resolveDevicePolicy(currentPolicy(s))).toEqual(DEVICE_DEFAULTS);
    });
  });

  it("a full device section validates and round-trips through setPolicy and currentPolicy", async () => {
    const device = {
      minAssurance: "software",
      entryMinAssurance: { "cloudflare-token": "enclave-app-bound", "npm:publish": "tpm" },
      allowInlineInterpreters: true,
      allowCodeLoadingPassEnv: true,
      refuseUnboundContext: true,
    };
    expect(validatePolicy(withDevice(device)).device).toEqual(device);
    await inTenantDo((s) => {
      setPolicy(s, withDevice(device), "admin-user-id", s.now());
      expect(currentPolicy(s).device).toEqual(device);
      expect(resolveDevicePolicy(currentPolicy(s))).toEqual(device);
    });
  });

  it("minAssurance outside the three levels, entryMinAssurance with 65 keys or a bad ref, or a non-boolean flag is invalid_request (the card's invalid_policy)", () => {
    const bad: unknown[] = [
      null,
      "tpm",
      [],
      {},
      { ...DEVICE_DEFAULTS, minAssurance: "none" },
      { ...DEVICE_DEFAULTS, minAssurance: "TPM" },
      { ...DEVICE_DEFAULTS, minAssurance: undefined },
      { ...DEVICE_DEFAULTS, entryMinAssurance: Object.fromEntries(Array.from({ length: 65 }, (_, i) => [`ref-${i}`, "tpm"])) },
      { ...DEVICE_DEFAULTS, entryMinAssurance: { "bad ref": "tpm" } },
      { ...DEVICE_DEFAULTS, entryMinAssurance: { "": "tpm" } },
      { ...DEVICE_DEFAULTS, entryMinAssurance: { "..": "tpm" } },
      { ...DEVICE_DEFAULTS, entryMinAssurance: { ["x".repeat(129)]: "tpm" } },
      { ...DEVICE_DEFAULTS, entryMinAssurance: { ok: "high" } },
      { ...DEVICE_DEFAULTS, entryMinAssurance: [] },
      { ...DEVICE_DEFAULTS, entryMinAssurance: null },
      { ...DEVICE_DEFAULTS, allowInlineInterpreters: "false" },
      { ...DEVICE_DEFAULTS, allowCodeLoadingPassEnv: 0 },
      { ...DEVICE_DEFAULTS, refuseUnboundContext: null },
      { ...DEVICE_DEFAULTS, extra: true },
      (({ refuseUnboundContext: _r, ...rest }) => rest)(DEVICE_DEFAULTS),
    ];
    for (const device of bad) expectRefusal(() => validatePolicy(withDevice(device)), "invalid_request");
  });

  it("64 entry minimums are accepted; refs follow VAULT_LIMITS (colons allowed, dots only refused)", () => {
    const entries = Object.fromEntries(Array.from({ length: 64 }, (_, i) => [`op:vault/item-${i}`.replace("/", "."), "enclave-app-bound"]));
    expect(Object.keys(validatePolicy(withDevice({ ...DEVICE_DEFAULTS, entryMinAssurance: entries })).device.entryMinAssurance)).toHaveLength(64);
    expectRefusal(() => validatePolicy(withDevice({ ...DEVICE_DEFAULTS, entryMinAssurance: { "a/b": "tpm" } })), "invalid_request");
  });

  it("an entry minimum keyed __proto__ is kept as an own key, never as a prototype", () => {
    const doc = JSON.parse(JSON.stringify(withDevice({ ...DEVICE_DEFAULTS, entryMinAssurance: {} })));
    doc.device.entryMinAssurance = JSON.parse('{"__proto__":"enclave-app-bound","constructor":"tpm"}');
    const p = validatePolicy(doc);
    expect(Object.hasOwn(p.device.entryMinAssurance, "__proto__")).toBe(true);
    expect(Object.hasOwn(p.device.entryMinAssurance, "constructor")).toBe(true);
    // a plain object (Workers RPC cannot serialize a null-prototype one), its prototype untouched
    expect(Object.getPrototypeOf(p.device.entryMinAssurance)).toBe(Object.prototype);
    expect(p.device.entryMinAssurance["__proto__"]).toBe("enclave-app-bound");
    expect(JSON.parse(JSON.stringify(p.device.entryMinAssurance))).toEqual(JSON.parse('{"__proto__":"enclave-app-bound","constructor":"tpm"}'));
  });

  it("every object in DEFAULT_POLICY and in a validated or resolved policy has a plain prototype (Workers RPC refuses null-prototype objects)", () => {
    function plainEverywhere(v: unknown, path: string): void {
      if (v === null || typeof v !== "object") return;
      const proto = Object.getPrototypeOf(v);
      expect(proto === Object.prototype || proto === Array.prototype, path).toBe(true);
      for (const [k, x] of Object.entries(v)) plainEverywhere(x, `${path}.${k}`);
    }
    plainEverywhere(DEFAULT_POLICY, "DEFAULT_POLICY");
    const doc = JSON.parse(JSON.stringify(withDevice({ ...DEVICE_DEFAULTS, entryMinAssurance: { a: "tpm" } })));
    plainEverywhere(validatePolicy(doc), "validatePolicy");
    plainEverywhere(resolveDevicePolicy(validatePolicy(doc)), "resolveDevicePolicy");
  });

  it("resolveDevicePolicy returns a fresh frozen section and throws unavailable for one of the wrong shape", () => {
    const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
    const r = resolveDevicePolicy(p);
    expect(Object.isFrozen(r)).toBe(true);
    expect(Object.isFrozen(r.entryMinAssurance)).toBe(true);
    expect(r).not.toBe(p.device);
    for (const device of [null, "x", { ...DEVICE_DEFAULTS, minAssurance: "none" }]) {
      expectRefusal(() => resolveDevicePolicy({ ...p, device } as unknown as TenantPolicy), "unavailable");
    }
    expectRefusal(() => resolveDevicePolicy(null as unknown as TenantPolicy), "unavailable");
  });
});

describe("policy: meetsAssurance (review item 15)", () => {
  it("a device meets a minimum only when both are levels and the device's is at least as high; anything else fails closed", () => {
    expect(meetsAssurance("tpm", "tpm")).toBe(true);
    expect(meetsAssurance("enclave-app-bound", "software")).toBe(true);
    expect(meetsAssurance("software", "tpm")).toBe(false);
    expect(meetsAssurance("tpm", "bogus")).toBe(false);
    expect(meetsAssurance("bogus", "software")).toBe(false);
    expect(meetsAssurance(undefined, undefined)).toBe(false);
  });
});

// S4-d (eff-3, C7): the validated-policy memo. Every read still selects the newest row; the memo is used only when the
// stored text is the text it validated, is never written for a doc that fails, and hands out a frozen value only to
// currentPolicyReadonly (currentPolicy returns a fresh mutable copy).
describe("validated-policy memo (S4-d)", () => {
  function isDeepFrozen(v: unknown): boolean {
    if (v === null || typeof v !== "object") return true;
    return Object.isFrozen(v) && Object.values(v).every(isDeepFrozen);
  }

  it("two currentPolicy reads after setPolicy are equal, distinct and mutable; a mutation reaches neither the other nor the next read", async () => {
    await inTenantDo((s) => {
      const stored = setPolicy(s, withRules([{ match: { capability: "gmail:*" }, tier: 1 }], { staleAfterDays: 7 }), "admin-user-id", s.now());
      const a = currentPolicy(s);
      const b = currentPolicy(s);
      expect(a).toEqual(stored);
      expect(b).toEqual(stored);
      expect(a).not.toBe(b);
      expect(Object.isFrozen(a)).toBe(false);
      expect(Object.isFrozen(a.rules[0]!.match)).toBe(false);
      a.staleAfterDays = 999;
      a.rules.push({ match: {}, tier: 3 });
      (a.rules[0]!.match as Record<string, unknown>).capability = "xero:*";
      a.limits.openPerUser = 1;
      expect(b).toEqual(stored);
      expect(currentPolicy(s)).toEqual(stored);
      expect(currentPolicyReadonly(s)).toEqual(stored);
    });
  });

  it("currentPolicyReadonly is frozen at every depth, the same object for the same stored text, and a frozen default with no row", async () => {
    await inTenantDo((s) => {
      const d = currentPolicyReadonly(s);
      expect(d).toEqual(DEFAULT_POLICY);
      expect(isDeepFrozen(d)).toBe(true);
      setPolicy(s, withRules([{ match: { capability: "gmail:*" }, tier: 1 }]), "admin-user-id", s.now());
      const p = currentPolicyReadonly(s);
      expect(isDeepFrozen(p)).toBe(true);
      expect(currentPolicyReadonly(s)).toBe(p);
      expect(() => {
        (p as TenantPolicy).staleAfterDays = 1;
      }).toThrow();
    });
  });

  it("a second setPolicy is seen by the next currentPolicy and currentPolicyReadonly", async () => {
    await inTenantDo((s) => {
      setPolicy(s, withRules([], { staleAfterDays: 30 }), "admin-user-id", s.now());
      expect(currentPolicyReadonly(s).staleAfterDays).toBe(30);
      expect(currentPolicy(s).staleAfterDays).toBe(30);
      const v3 = setPolicy(s, withRules([], { staleAfterDays: 1 }), "admin-user-id", s.now());
      expect(currentPolicyReadonly(s)).toEqual(v3);
      expect(currentPolicy(s)).toEqual(v3);
      expect(currentPolicy(s).version).toBe(3);
    });
  });

  it("a stored doc that does not validate throws unavailable on every call, also right after a valid read of another doc", async () => {
    await inTenantDo((s) => {
      setPolicy(s, withRules([]), "admin-user-id", s.now());
      expect(currentPolicyReadonly(s).version).toBe(2);
      expect(currentPolicy(s).version).toBe(2);
      // written behind setPolicy's back: valid JSON that fails validation, then text that is not JSON
      for (const [version, doc] of [
        [3, JSON.stringify({ ...structuredClone(DEFAULT_POLICY), version: 3, staleAfterDays: 0 })],
        [4, "{not json"],
      ] as const) {
        s.storage.sql.exec("INSERT INTO policy (version, doc, author, createdAt) VALUES (?, ?, ?, ?)", version, doc, "sql", s.now());
        for (let i = 0; i < 3; i++) {
          expectRefusal(() => currentPolicy(s), "unavailable");
          expectRefusal(() => currentPolicyReadonly(s), "unavailable");
        }
      }
      // the bad rows gone, the last valid doc reads again (from its own text, never the failed one)
      s.storage.sql.exec("DELETE FROM policy WHERE version > 2");
      expect(currentPolicy(s).version).toBe(2);
    });
  });

  it("a rolled-back setPolicy leaves the old policy in force", async () => {
    await inTenantDo((s) => {
      const v2 = setPolicy(s, withRules([], { staleAfterDays: 30 }), "admin-user-id", s.now());
      expect(currentPolicyReadonly(s)).toEqual(v2);
      // the audit row is written inside setPolicy's transaction; refusing it rolls the policy row back
      s.storage.sql.exec("CREATE TRIGGER refuse_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'refused by test'); END");
      expect(() => setPolicy(s, withRules([], { staleAfterDays: 1 }), "admin-user-id", s.now())).toThrow();
      s.storage.sql.exec("DROP TRIGGER refuse_audit");
      expect(s.storage.sql.exec<{ v: number }>("SELECT MAX(version) AS v FROM policy").one().v).toBe(2);
      expect(currentPolicyReadonly(s)).toEqual(v2);
      expect(currentPolicy(s)).toEqual(v2);
    });
  });

  it("two reads of the same stored text validate it once", async () => {
    await inTenantDo((s) => {
      setPolicy(s, withRules([{ match: { capability: "gmail:*" }, tier: 1 }]), "admin-user-id", s.now());
      const doc = s.storage.sql.exec<{ doc: string }>("SELECT doc FROM policy ORDER BY version DESC LIMIT 1").one().doc;
      // parseStored is JSON.parse then validatePolicy, so a parse of the stored text counts one validation
      const spy = vi.spyOn(JSON, "parse");
      try {
        currentPolicy(s);
        currentPolicy(s);
        currentPolicyReadonly(s);
        expect(spy.mock.calls.filter((c) => c[0] === doc)).toHaveLength(1);
        // a new text is validated once more
        setPolicy(s, withRules([]), "admin-user-id", s.now());
        currentPolicy(s);
        currentPolicyReadonly(s);
        const docs = spy.mock.calls.map((c) => c[0]).filter((x) => typeof x === "string" && x.startsWith("{") && x.includes('"rules"'));
        expect(docs).toHaveLength(2);
      } finally {
        spy.mockRestore();
      }
    });
  });
});

// Standing approvals Card C (plan §5, S6, S10, S11, S12, SA-R1): the `standing` section and `Terms.alwaysAsk`.
describe("policy: standing section (standing approvals §5)", () => {
  const STANDING_DEFAULTS: StandingPolicy = {
    enabled: false,
    maxDays: 90,
    minNotify: "push",
    minAssurance: "enclave-app-bound",
    usesPerHour: 30,
    neverEntries: [],
  };

  function withStanding(standing: unknown): unknown {
    return { ...structuredClone(DEFAULT_POLICY), standing };
  }

  function withoutStanding(): Omit<TenantPolicy, "standing"> {
    const { standing: _s, ...older } = structuredClone(DEFAULT_POLICY);
    return older;
  }

  function isDeepFrozen(v: unknown): boolean {
    if (v === null || typeof v !== "object") return true;
    return Object.isFrozen(v) && Object.values(v).every(isDeepFrozen);
  }

  function storeRaw(s: Parameters<Parameters<typeof inTenantDo>[0]>[0], version: number, doc: unknown): void {
    s.storage.sql.exec("CREATE TABLE IF NOT EXISTS policy (version INTEGER PRIMARY KEY, doc TEXT NOT NULL, author TEXT NOT NULL, createdAt INTEGER NOT NULL)");
    s.storage.sql.exec("INSERT INTO policy (version, doc, author, createdAt) VALUES (?, ?, ?, ?)", version, JSON.stringify(doc), "a", s.now());
  }

  it("absent section reads as defaults (disabled)", () => {
    expect(STANDING_MAX_DAYS).toBe(90);
    expect(STANDING_MAX_USES_PER_HOUR).toBe(3600);
    expect(MAX_NEVER_ENTRIES).toBe(64);
    // the default is §5's, and it is off (S11)
    expect(DEFAULT_POLICY.standing).toEqual(STANDING_DEFAULTS);
    expect(DEFAULT_STANDING_POLICY).toEqual(STANDING_DEFAULTS);
    expect(DEFAULT_STANDING_POLICY).toBe(DEFAULT_POLICY.standing);
    expect(DEFAULT_POLICY.standing.enabled).toBe(false);
    expect(isDeepFrozen(DEFAULT_POLICY.standing)).toBe(true);
    expect(() => (DEFAULT_POLICY.standing.neverEntries as string[]).push("x")).toThrow(TypeError);
    expect(validatePolicy(structuredClone(DEFAULT_POLICY))).toEqual(DEFAULT_POLICY);
    // a document without it validates to the defaults, and resolveStandingPolicy gives them too
    const older = withoutStanding();
    expect("standing" in older).toBe(false);
    const v = validatePolicy(structuredClone(older));
    expect(v.standing).toEqual(STANDING_DEFAULTS);
    expect(v.standing.enabled).toBe(false);
    expect(resolveStandingPolicy(older as unknown as TenantPolicy)).toEqual(STANDING_DEFAULTS);
    expect(resolveStandingPolicy(DEFAULT_POLICY)).toEqual(STANDING_DEFAULTS);
    // fresh copies: never the frozen default itself, so callers share nothing
    expect(v.standing).not.toBe(DEFAULT_POLICY.standing);
    expect(v.standing.neverEntries).not.toBe(DEFAULT_POLICY.standing.neverEntries);
  });

  it("a full standing section validates as a fresh copy", () => {
    const standing: StandingPolicy = {
      enabled: true,
      maxDays: 7,
      minNotify: "history",
      minAssurance: "software",
      usesPerHour: 3600,
      neverEntries: ["cloudflare-token", "op:vault.item"],
    };
    const v = validatePolicy(withStanding(standing));
    expect(v.standing).toEqual(standing);
    expect(v.standing).not.toBe(standing);
    expect(v.standing.neverEntries).not.toBe(standing.neverEntries);
    for (const minNotify of ["history", "digest", "push"] as const) {
      expect(validatePolicy(withStanding({ ...STANDING_DEFAULTS, minNotify })).standing.minNotify).toBe(minNotify);
    }
    for (const minAssurance of ["software", "tpm", "enclave-app-bound"] as const) {
      expect(validatePolicy(withStanding({ ...STANDING_DEFAULTS, minAssurance })).standing.minAssurance).toBe(minAssurance);
    }
    for (const maxDays of [1, 2, 89, 90]) expect(validatePolicy(withStanding({ ...STANDING_DEFAULTS, maxDays })).standing.maxDays).toBe(maxDays);
    for (const usesPerHour of [1, 30, 3599, 3600]) {
      expect(validatePolicy(withStanding({ ...STANDING_DEFAULTS, usesPerHour })).standing.usesPerHour).toBe(usesPerHour);
    }
  });

  it("ranges and grammar refused", () => {
    // the well-formed section is accepted, so each refusal below is the value's, not the section's
    expect(validatePolicy(withStanding(STANDING_DEFAULTS)).standing).toEqual(STANDING_DEFAULTS);
    const bad: unknown[] = [
      null,
      "standing",
      [],
      true,
      0,
      { ...STANDING_DEFAULTS, enabled: "true" },
      { ...STANDING_DEFAULTS, enabled: 1 },
      { ...STANDING_DEFAULTS, enabled: null },
      { ...STANDING_DEFAULTS, maxDays: 0 },
      { ...STANDING_DEFAULTS, maxDays: 91 },
      { ...STANDING_DEFAULTS, maxDays: -1 },
      { ...STANDING_DEFAULTS, maxDays: 1.5 },
      { ...STANDING_DEFAULTS, maxDays: "30" },
      { ...STANDING_DEFAULTS, maxDays: Number.NaN },
      { ...STANDING_DEFAULTS, maxDays: Number.POSITIVE_INFINITY },
      { ...STANDING_DEFAULTS, maxDays: null },
      { ...STANDING_DEFAULTS, usesPerHour: 0 },
      { ...STANDING_DEFAULTS, usesPerHour: 3601 },
      { ...STANDING_DEFAULTS, usesPerHour: 30.5 },
      { ...STANDING_DEFAULTS, usesPerHour: "30" },
      { ...STANDING_DEFAULTS, usesPerHour: -30 },
      { ...STANDING_DEFAULTS, usesPerHour: Number.NaN },
      { ...STANDING_DEFAULTS, usesPerHour: Number.POSITIVE_INFINITY },
      { ...STANDING_DEFAULTS, usesPerHour: null },
      { ...STANDING_DEFAULTS, minNotify: "none" },
      { ...STANDING_DEFAULTS, minNotify: "Push" },
      { ...STANDING_DEFAULTS, minNotify: "" },
      { ...STANDING_DEFAULTS, minNotify: null },
      { ...STANDING_DEFAULTS, minNotify: ["push"] },
      { ...STANDING_DEFAULTS, minAssurance: "none" },
      { ...STANDING_DEFAULTS, minAssurance: "TPM" },
      { ...STANDING_DEFAULTS, minAssurance: null },
      { ...STANDING_DEFAULTS, neverEntries: null },
      { ...STANDING_DEFAULTS, neverEntries: "cloudflare-token" },
      { ...STANDING_DEFAULTS, neverEntries: {} },
      { ...STANDING_DEFAULTS, neverEntries: { 0: "a", length: 1 } },
      { ...STANDING_DEFAULTS, neverEntries: [1] },
      { ...STANDING_DEFAULTS, neverEntries: [null] },
      // every key is required inside the section
      ...(["enabled", "maxDays", "minNotify", "minAssurance", "usesPerHour", "neverEntries"] as const).map((k) => {
        const { [k]: _gone, ...rest } = STANDING_DEFAULTS;
        return rest;
      }),
      { ...STANDING_DEFAULTS, enabled: undefined },
    ];
    for (const standing of bad) expectRefusal(() => validatePolicy(withStanding(standing)), "invalid_request");
  });

  it("neverEntries uses the VAULT_LIMITS grammar", () => {
    // 64 refs of the grammar (colons and dots allowed) are accepted
    const many = Array.from({ length: MAX_NEVER_ENTRIES }, (_, i) => `op:vault.item-${i}`);
    expect(validatePolicy(withStanding({ ...STANDING_DEFAULTS, neverEntries: many })).standing.neverEntries).toEqual(many);
    expect(validatePolicy(withStanding({ ...STANDING_DEFAULTS, neverEntries: ["x".repeat(128)] })).standing.neverEntries).toEqual(["x".repeat(128)]);
    // 65, a ref outside the grammar, or a duplicate is refused
    const refused: unknown[][] = [
      [...many, "one-more"],
      [""],
      ["."],
      [".."],
      ["..."],
      ["bad ref"],
      ["a/b"],
      ["tilde~ref"],
      ["x".repeat(129)],
      ["ok", "café"],
      ["ok\n"],
      ["cloudflare-token", "cloudflare-token"],
      ["a", "b", "a"],
    ];
    for (const neverEntries of refused) expectRefusal(() => validatePolicy(withStanding({ ...STANDING_DEFAULTS, neverEntries })), "invalid_request");
    // a sparse array has a hole, which is not a ref
    const sparse: unknown[] = ["a"];
    sparse[2] = "b";
    expectRefusal(() => validatePolicy(withStanding({ ...STANDING_DEFAULTS, neverEntries: sparse })), "invalid_request");
  });

  it("unknown keys in standing are refused", () => {
    expect(validatePolicy(withStanding(STANDING_DEFAULTS)).standing).toEqual(STANDING_DEFAULTS);
    for (const extra of [{ extra: 1 }, { tier3: true }, { maxdays: 30 }, { entryMinAssurance: {} }]) {
      expectRefusal(() => validatePolicy(withStanding({ ...STANDING_DEFAULTS, ...extra })), "invalid_request");
    }
    // an own __proto__ key from JSON is an unknown key too
    const doc = JSON.parse(JSON.stringify(withStanding(STANDING_DEFAULTS)));
    doc.standing = JSON.parse(JSON.stringify(STANDING_DEFAULTS).replace(/^\{/, '{"__proto__":{"enabled":true},'));
    expectRefusal(() => validatePolicy(doc), "invalid_request");
    // the section name itself is checked: a misspelt one is an unknown top-level key, never silently ignored
    expectRefusal(() => validatePolicy({ ...withoutStanding(), Standing: { ...STANDING_DEFAULTS, enabled: true } }), "invalid_request");
  });

  it("a stored document without standing still validates and round-trips through setPolicy", async () => {
    const older = withoutStanding();
    await inTenantDo(async (s, t) => {
      // a pre-standing Worker stored this document; the reader serves the defaults
      storeRaw(s, 2, { ...older, version: 2 });
      expect(currentPolicy(s).version).toBe(2);
      expect(currentPolicy(s).standing).toEqual(STANDING_DEFAULTS);
      expect(currentPolicyReadonly(s).standing).toEqual(STANDING_DEFAULTS);
      expect(resolveStandingPolicy(currentPolicy(s))).toEqual(STANDING_DEFAULTS);
      expect(policyHistory(s)[0]!.policy.standing).toEqual(STANDING_DEFAULTS);
      // what an admin reads back and stores again (without the section) is accepted, and stores the defaults
      const v3 = setPolicy(s, older, "admin-user-id", s.now());
      expect(v3.version).toBe(3);
      expect(v3.standing).toEqual(STANDING_DEFAULTS);
      // currentPolicy's own answer stores again unchanged
      const v4 = setPolicy(s, currentPolicy(s), "admin-user-id", s.now());
      expect({ ...v4, version: 3 }).toEqual(v3);
      // a full section round-trips through setPolicy, currentPolicy, policyHistory and the stored text
      const standing: StandingPolicy = { enabled: true, maxDays: 14, minNotify: "digest", minAssurance: "tpm", usesPerHour: 5, neverEntries: ["npm:publish"] };
      const v5 = setPolicy(s, withStanding(standing), "admin-user-id", s.now());
      expect(v5.standing).toEqual(standing);
      expect(currentPolicy(s).standing).toEqual(standing);
      expect(currentPolicyReadonly(s).standing).toEqual(standing);
      expect(policyHistory(s)[0]!.policy.standing).toEqual(standing);
      const stored = s.storage.sql.exec<{ doc: string }>("SELECT doc FROM policy ORDER BY version DESC LIMIT 1").one().doc;
      expect(JSON.parse(stored).standing).toEqual(standing);
      expect(resolveStandingPolicy(currentPolicy(s))).toEqual(standing);
      // a refused section changes nothing
      expectRefusal(() => setPolicy(s, withStanding({ ...standing, maxDays: 91 }), "admin-user-id", s.now()), "invalid_request");
      expect(currentPolicy(s).version).toBe(5);
      await t.settle();
    });
  });

  it("a stored document with a malformed standing section is unavailable (fail closed)", async () => {
    await inTenantDo((s) => {
      // a well-formed stored section reads; the next version, malformed, makes the whole policy unavailable
      storeRaw(s, 2, { ...structuredClone(DEFAULT_POLICY), version: 2, standing: { ...STANDING_DEFAULTS, enabled: true } });
      expect(currentPolicy(s).standing.enabled).toBe(true);
      storeRaw(s, 3, { ...structuredClone(DEFAULT_POLICY), version: 3, standing: { ...STANDING_DEFAULTS, enabled: "yes" } });
      expectRefusal(() => currentPolicy(s), "unavailable");
      expectRefusal(() => currentPolicyReadonly(s), "unavailable");
    });
  });

  it("resolveStandingPolicy throws unavailable on a malformed section", () => {
    const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
    const r = resolveStandingPolicy(p);
    expect(r).toEqual(STANDING_DEFAULTS);
    expect(isDeepFrozen(r)).toBe(true);
    expect(r).not.toBe(p.standing);
    expect(r.neverEntries).not.toBe(p.standing.neverEntries);
    // fresh on every call, and the frozen default is never handed out
    expect(resolveStandingPolicy(p)).not.toBe(r);
    expect(resolveStandingPolicy(DEFAULT_POLICY)).not.toBe(DEFAULT_STANDING_POLICY);
    // a caller's later change to its policy does not reach the resolved copy
    const own = { ...STANDING_DEFAULTS, enabled: true, neverEntries: ["a"] };
    const mine = resolveStandingPolicy({ ...p, standing: own } as TenantPolicy);
    own.neverEntries.push("b");
    own.enabled = false;
    expect(mine).toEqual({ ...STANDING_DEFAULTS, enabled: true, neverEntries: ["a"] });
    expect(() => (mine.neverEntries as string[]).push("c")).toThrow(TypeError);
    // plain prototypes everywhere (Workers RPC refuses null-prototype objects)
    expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
    expect(Object.getPrototypeOf(r.neverEntries)).toBe(Array.prototype);
    const malformed: unknown[] = [
      null,
      "x",
      [],
      42,
      { ...STANDING_DEFAULTS, enabled: "true" },
      { ...STANDING_DEFAULTS, maxDays: 91 },
      { ...STANDING_DEFAULTS, usesPerHour: 0 },
      { ...STANDING_DEFAULTS, minNotify: "never" },
      { ...STANDING_DEFAULTS, minAssurance: "none" },
      { ...STANDING_DEFAULTS, neverEntries: ["a", "a"] },
      { ...STANDING_DEFAULTS, neverEntries: ["bad ref"] },
      { ...STANDING_DEFAULTS, extra: 1 },
      (({ enabled: _e, ...rest }) => rest)(STANDING_DEFAULTS),
    ];
    for (const standing of malformed) {
      expectRefusal(() => resolveStandingPolicy({ ...p, standing } as unknown as TenantPolicy), "unavailable");
    }
    expectRefusal(() => resolveStandingPolicy(null as unknown as TenantPolicy), "unavailable");
    expectRefusal(() => resolveStandingPolicy(undefined as unknown as TenantPolicy), "unavailable");
    expectRefusal(() => resolveStandingPolicy("policy" as unknown as TenantPolicy), "unavailable");
    // a getter that throws is unavailable too, never a crash or the defaults
    const trap = Object.defineProperty({ ...p }, "standing", {
      get() {
        throw new Error("boom");
      },
    });
    expectRefusal(() => resolveStandingPolicy(trap as TenantPolicy), "unavailable");
  });

  it("resolveTerms reports alwaysAsk only when a matching rule sets it", () => {
    // no rule, or no matching rule: false
    expect(resolveTerms(DEFAULT_POLICY, REQ).alwaysAsk).toBe(false);
    expect(resolveTerms(withRules([{ match: { capability: "xero:*" }, alwaysAsk: true }]), REQ).alwaysAsk).toBe(false);
    expect(resolveTerms(withRules([{ match: { deployment: "other" }, alwaysAsk: true }]), REQ).alwaysAsk).toBe(false);
    expect(resolveTerms(withRules([{ match: { category: "read" }, alwaysAsk: true }]), REQ).alwaysAsk).toBe(false);
    // a plain once rule is not alwaysAsk, though both force once
    expect(resolveTerms(withRules([{ match: {}, grant: "once" }]), REQ).alwaysAsk).toBe(false);
    // a matching alwaysAsk rule: true, whatever else matches
    expect(resolveTerms(withRules([{ match: {}, alwaysAsk: true }]), REQ).alwaysAsk).toBe(true);
    expect(resolveTerms(withRules([{ match: { capability: "gmail:*" }, alwaysAsk: true }]), REQ).alwaysAsk).toBe(true);
    expect(
      resolveTerms(
        withRules([
          { match: { capability: "xero:*" }, alwaysAsk: true },
          { match: {}, grant: { reuseSeconds: 600 } },
          { match: { deployment: "gmail-test", category: "write" }, alwaysAsk: true, tier: 1 },
        ]),
        { ...REQ, grant: { maxReuseSeconds: 900 } },
      ).alwaysAsk,
    ).toBe(true);
    // always an own boolean
    const t = resolveTerms(DEFAULT_POLICY, REQ);
    expect(Object.hasOwn(t, "alwaysAsk")).toBe(true);
    expect(typeof t.alwaysAsk).toBe("boolean");
    // an alwaysAsk rule never turns a refusal into terms
    expectRefusal(() => resolveTerms(withRules([{ match: {}, alwaysAsk: true }, { match: {}, tier: 3 }]), REQ), "unsupported_tier");
    expectRefusal(() => resolveTerms(withRules([{ match: {}, alwaysAsk: true, coApprover: "any_admin" }]), REQ), "unsupported_tier");
    expectRefusal(() => resolveTerms(withRules([{ match: {}, alwaysAsk: true }]), { ...REQ, tier: 3 }), "unsupported_tier");
    expectRefusal(() => resolveTerms(withRules([{ match: {}, alwaysAsk: true }]), { ...REQ, minTier: 3 as 1 }), "invalid_request");
  });

  it("resolveTerms changes in nothing but alwaysAsk (SA-R1): the full terms of the existing cases", () => {
    const base = { tier: 2, approvalTtlSeconds: 120, grant: "once", policyVersion: 1, releaseWindowSeconds: 600, onceGrantSeconds: 300 } as const;
    const reuse = { ...REQ, grant: { maxReuseSeconds: 900 } };
    const cases: [string, TenantPolicy, TermsRequest, Terms][] = [
      ["default", DEFAULT_POLICY, REQ, { ...base, alwaysAsk: false }],
      ["lowered to 1", withRules([{ match: { capability: "gmail:send" }, tier: 1 }]), REQ, { ...base, tier: 1, alwaysAsk: false }],
      ["lowering stops at minTier", withRules([{ match: { capability: "gmail:send" }, tier: 1 }]), { ...REQ, minTier: 2 }, { ...base, alwaysAsk: false }],
      ["raised to 2", withRules([{ match: { category: "write" }, tier: 2 }]), { ...REQ, tier: 1 }, { ...base, alwaysAsk: false }],
      ["reuse", withRules([{ match: {}, grant: { reuseSeconds: 600 } }]), reuse, { ...base, grant: { reuseSeconds: 600 }, alwaysAsk: false }],
      ["reuse min of request", withRules([{ match: {}, grant: { reuseSeconds: 600 } }]), { ...REQ, grant: { maxReuseSeconds: 300 } }, { ...base, grant: { reuseSeconds: 300 }, alwaysAsk: false }],
      ["reuse needs the request", withRules([{ match: {}, grant: { reuseSeconds: 600 } }]), REQ, { ...base, alwaysAsk: false }],
      ["once rule wins", withRules([{ match: {}, grant: { reuseSeconds: 600 } }, { match: {}, grant: "once" }]), reuse, { ...base, alwaysAsk: false }],
      ["alwaysAsk forces once", withRules([{ match: {}, grant: { reuseSeconds: 600 } }, { match: { capability: "gmail:send" }, alwaysAsk: true }]), reuse, { ...base, alwaysAsk: true }],
      ["non-matching alwaysAsk leaves reuse", withRules([{ match: {}, grant: { reuseSeconds: 600 } }, { match: { capability: "xero:*" }, alwaysAsk: true }]), reuse, { ...base, grant: { reuseSeconds: 600 }, alwaysAsk: false }],
      ["alwaysAsk with ttl and tier", withRules([{ match: {}, alwaysAsk: true, approvalTtlSeconds: 60, tier: 1 }]), REQ, { ...base, tier: 1, approvalTtlSeconds: 60, alwaysAsk: true }],
      ["ttl min", withRules([{ match: {}, approvalTtlSeconds: 60 }]), REQ, { ...base, approvalTtlSeconds: 60, alwaysAsk: false }],
      [
        "policy fields carried",
        validatePolicy({ ...structuredClone(DEFAULT_POLICY), version: 7, releaseWindowSeconds: 900, onceGrantSeconds: 120, standing: { ...DEFAULT_STANDING_POLICY, enabled: true, neverEntries: [] } }),
        REQ,
        { ...base, policyVersion: 7, releaseWindowSeconds: 900, onceGrantSeconds: 120, alwaysAsk: false },
      ],
    ];
    for (const [name, policy, req, want] of cases) {
      const got = resolveTerms(policy, req);
      expect(got, name).toEqual(want);
      expect(Object.keys(got).sort(), name).toEqual([...Object.keys(base), "alwaysAsk"].sort());
    }
    // the standing section never reaches the terms: enabling it changes nothing
    const on = validatePolicy(withStanding({ ...STANDING_DEFAULTS, enabled: true, minNotify: "history", usesPerHour: 1, neverEntries: ["x"] }));
    expect(resolveTerms(on, REQ)).toEqual(resolveTerms(DEFAULT_POLICY, REQ));
  });
});

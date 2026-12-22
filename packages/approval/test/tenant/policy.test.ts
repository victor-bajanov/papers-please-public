// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_DEVICE_POLICY,
  DEFAULT_POLICY,
  DEFAULT_SIGN_POLICY,
  DEFAULT_STANDING_POLICY,
  DEFAULT_AUDIT_POLICY,
  DEFAULT_REVIEW_POLICY,
  AUDIT_KEYS,
  MAX_REVIEW_CAPABILITIES,
  REVIEW_BUDGET_KEYS,
  REVIEW_BUDGET_MAX,
  REVIEW_KEYS,
  resolveAuditPolicy,
  resolveReviewPolicy,
  reviewCapabilityMatches,
  validateAuditPolicy,
  validateReviewPolicy,
  type AuditPolicy,
  type ReviewPolicy,
  MAX_NEVER_ENTRIES,
  SIGN_KEYS,
  resolveSignPolicy,
  validateSignPolicy,
  type SignPolicy,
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
  ALLOW_ALL,
  parseRefAllowList,
  refListAllows,
  resolveDevicePolicy,
  resolveTerms,
  setPolicy,
  validatePolicy,
  type PolicyRule,
  type TenantPolicy,
  type TermsRequest,
} from "../../src/tenant/policy";
import { SSH_SIGN_ALGORITHMS } from "@papers-please/contract";
import { readAudit } from "../../src/tenant/audit-chain";
import { MAX_REUSE_SECONDS } from "../../src/user/grants";
import { LIVE_HOSTS_DEFAULT, LIVE_HOSTS_MAX } from "../../src/user/limits";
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
      liveReleasedHostsPerSession: 5,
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
    noMasking: { entries: [], minAssurance: "enclave-app-bound" },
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
      noMasking: { entries: ["cloudflare-token"], minAssurance: "tpm" },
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
    expect(Object.isFrozen(r.noMasking)).toBe(true);
    expect(Object.isFrozen(r.noMasking.entries)).toBe(true);
    expect(r).not.toBe(p.device);
    for (const device of [null, "x", { ...DEVICE_DEFAULTS, minAssurance: "none" }]) {
      expectRefusal(() => resolveDevicePolicy({ ...p, device } as unknown as TenantPolicy), "unavailable");
    }
    expectRefusal(() => resolveDevicePolicy(null as unknown as TenantPolicy), "unavailable");
  });
});

describe("policy: device.noMasking (#77 NM5, NM15)", () => {
  const DEFAULT_NO_MASKING = { entries: [], minAssurance: "enclave-app-bound" };

  function withNoMasking(noMasking: unknown): unknown {
    const p = structuredClone(DEFAULT_POLICY);
    return { ...p, device: { ...p.device, noMasking } };
  }

  function withoutNoMasking(): unknown {
    const p = structuredClone(DEFAULT_POLICY);
    const { noMasking: _n, ...device } = p.device;
    return { ...p, device };
  }

  const refs = (n: number) => Array.from({ length: n }, (_, i) => `op:item-${i}`);

  it("a stored document without device.noMasking validates and resolves to entries [] and minAssurance enclave-app-bound", async () => {
    const old = withoutNoMasking() as TenantPolicy;
    expect("noMasking" in old.device).toBe(false);
    expect(DEFAULT_POLICY.device.noMasking).toEqual(DEFAULT_NO_MASKING);
    expect(Object.isFrozen(DEFAULT_POLICY.device.noMasking.entries)).toBe(true);
    expect(validatePolicy(structuredClone(old)).device.noMasking).toEqual(DEFAULT_NO_MASKING);
    expect(resolveDevicePolicy(old).noMasking).toEqual(DEFAULT_NO_MASKING);
    await inTenantDo((s) => {
      // a build before #77 stored this document (no device.noMasking); the reader fills the default
      s.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS policy (version INTEGER PRIMARY KEY, doc TEXT NOT NULL, author TEXT NOT NULL, createdAt INTEGER NOT NULL)",
      );
      s.storage.sql.exec("INSERT INTO policy (version, doc, author, createdAt) VALUES (?, ?, ?, ?)", 2, JSON.stringify({ ...old, version: 2 }), "a", s.now());
      expect(currentPolicy(s).device.noMasking).toEqual(DEFAULT_NO_MASKING);
      expect(resolveDevicePolicy(currentPolicy(s)).noMasking).toEqual(DEFAULT_NO_MASKING);
    });
  });

  it('noMasking with entries ["*"], with 1 and 64 refs, and each minAssurance level validates', () => {
    for (const entries of [[], ["*"], ["cloudflare-token"], refs(64)]) {
      for (const minAssurance of ["software", "tpm", "enclave-app-bound"]) {
        const got = validatePolicy(withNoMasking({ entries, minAssurance })).device.noMasking;
        expect(got).toEqual({ entries, minAssurance });
        // a fresh copy, never the caller's array
        expect(got.entries).not.toBe(entries);
      }
    }
  });

  it("entries with a ref outside the isVaultRef grammar, * beside a ref, a repeat, 65 refs, a non-array; a missing key, an unknown key, a bad level: each invalid_request", () => {
    const ok = { entries: ["cloudflare-token"], minAssurance: "tpm" };
    const bad: unknown[] = [
      null,
      "*",
      [],
      ["*"],
      { ...ok, entries: ["a/b"] },
      { ...ok, entries: [""] },
      { ...ok, entries: [".."] },
      { ...ok, entries: ["x".repeat(129)] },
      { ...ok, entries: ["has space"] },
      { ...ok, entries: ["*", "cloudflare-token"] },
      { ...ok, entries: ["cloudflare-token", "*"] },
      { ...ok, entries: ["*", "*"] },
      { ...ok, entries: ["**"] },
      { ...ok, entries: ["cloudflare-token", "cloudflare-token"] },
      { ...ok, entries: refs(65) },
      { ...ok, entries: "cloudflare-token" },
      { ...ok, entries: "*" },
      { ...ok, entries: null },
      { ...ok, entries: { 0: "cloudflare-token", length: 1 } },
      { ...ok, entries: [1] },
      { ...ok, entries: [null] },
      // a hole in a sparse array
      { ...ok, entries: [, "cloudflare-token"] }, // eslint-disable-line no-sparse-arrays
      { minAssurance: "tpm" },
      { entries: [] },
      {},
      { ...ok, extra: true },
      { ...ok, minAssurance: "none" },
      { ...ok, minAssurance: "TPM" },
      { ...ok, minAssurance: null },
      { ...ok, minAssurance: undefined },
    ];
    for (const noMasking of bad) expectRefusal(() => validatePolicy(withNoMasking(noMasking)), "invalid_request");
  });

  it("storedForm leaves noMasking out at its default and keeps it otherwise; the stored form re-validates to the same policy", async () => {
    await inTenantDo((s) => {
      const storedDoc = () =>
        JSON.parse(s.storage.sql.exec<{ doc: string }>("SELECT doc FROM policy ORDER BY version DESC LIMIT 1").one().doc) as { device: Record<string, unknown> };
      // named at the default, or not named: the stored device section has only the keys an earlier build knows
      for (const doc of [withNoMasking({ entries: [], minAssurance: "enclave-app-bound" }), withoutNoMasking()]) {
        const r = setPolicy(s, doc, "admin-user-id", s.now());
        expect(r.device.noMasking).toEqual(DEFAULT_NO_MASKING);
        expect("noMasking" in storedDoc().device).toBe(false);
        expect(Object.keys(storedDoc().device).sort()).toEqual(
          ["minAssurance", "entryMinAssurance", "allowInlineInterpreters", "allowCodeLoadingPassEnv", "refuseUnboundContext"].sort(),
        );
        expect(validatePolicy(storedDoc())).toEqual(r);
        expect(currentPolicy(s)).toEqual(r);
        expect(currentPolicyReadonly(s).device.noMasking).toEqual(DEFAULT_NO_MASKING);
      }
      // anything else is stored, and reads back the same
      for (const noMasking of [
        { entries: [], minAssurance: "tpm" },
        { entries: ["*"], minAssurance: "enclave-app-bound" },
        { entries: ["cloudflare-token", "op:npm.publish"], minAssurance: "software" },
      ]) {
        const r = setPolicy(s, withNoMasking(noMasking), "admin-user-id", s.now());
        expect(storedDoc().device.noMasking).toEqual(noMasking);
        expect(validatePolicy(storedDoc())).toEqual(r);
        expect(currentPolicy(s)).toEqual(r);
        expect(policyHistory(s, 1)[0]!.policy.device.noMasking).toEqual(noMasking);
      }
    });
  });

  it("parseRefAllowList is the D18 rule", () => {
    expect(ALLOW_ALL).toBe("*");
    expect(parseRefAllowList([])).toEqual([]);
    expect(parseRefAllowList(["*"])).toEqual(["*"]);
    expect(parseRefAllowList(["cloudflare-token", "op:npm.publish"])).toEqual(["cloudflare-token", "op:npm.publish"]);
    expect(parseRefAllowList(refs(64))).toEqual(refs(64));
    const input = ["a"];
    expect(parseRefAllowList(input)).not.toBe(input);
    for (const v of [null, undefined, "*", "a", {}, refs(65), ["*", "a"], ["a", "*"], ["*", "*"], ["a", "a"], ["a/b"], [""], [".."], [1], [null], [, "a"]]) { // eslint-disable-line no-sparse-arrays
      expect(parseRefAllowList(v), JSON.stringify(v)).toBeNull();
    }
  });

  it('refListAllows: ["*"] allows every ref, otherwise exact case-sensitive membership; never throws', () => {
    expect(refListAllows(["*"], "anything")).toBe(true);
    expect(refListAllows(["*"], "*")).toBe(true);
    expect(refListAllows(["*"], "a~b")).toBe(true);
    expect(refListAllows(["cloudflare-token", "op:npm.publish"], "cloudflare-token")).toBe(true);
    expect(refListAllows(["cloudflare-token", "op:npm.publish"], "op:npm.publish")).toBe(true);
    expect(refListAllows(["cloudflare-token"], "Cloudflare-Token")).toBe(false);
    expect(refListAllows(["cloudflare-token"], "cloudflare")).toBe(false);
    expect(refListAllows(["cloudflare-token"], "*")).toBe(false);
    expect(refListAllows([], "cloudflare-token")).toBe(false);
    expect(refListAllows([], "*")).toBe(false);
    expect(refListAllows(["cloudflare-token"], 1 as unknown as string)).toBe(false);
    expect(refListAllows(null as unknown as string[], "a")).toBe(false);
    expect(refListAllows("*" as unknown as string[], "*")).toBe(false);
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

describe("policy: liveReleasedHostsPerSession (RS-03, #70 D3, D6)", () => {
  const LIMIT_NAMES_REQUIRED = [
    "openPerUser",
    "createdPer10Min",
    "createdPerDay",
    "denyCoolDownSeconds",
    "sessionLockAfterDenials",
    "sessionLockSeconds",
    "createdPerDeploymentPer10Min",
    "expiredStreakPause",
    "expiredPauseSeconds",
  ] as const;

  function withCap(v: unknown): unknown {
    return { ...structuredClone(DEFAULT_POLICY), limits: { ...structuredClone(DEFAULT_POLICY.limits), liveReleasedHostsPerSession: v } };
  }

  function withoutCap(): TenantPolicy {
    const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
    const { liveReleasedHostsPerSession: _cap, ...limits } = p.limits;
    return { ...p, limits: limits as TenantPolicy["limits"] };
  }

  it("the default policy carries a cap of 5, the user limits default", () => {
    expect(DEFAULT_POLICY.limits.liveReleasedHostsPerSession).toBe(5);
    expect(DEFAULT_POLICY.limits.liveReleasedHostsPerSession).toBe(LIVE_HOSTS_DEFAULT);
    expect(validatePolicy(structuredClone(DEFAULT_POLICY)).limits.liveReleasedHostsPerSession).toBe(5);
  });

  it("a stored policy without liveReleasedHostsPerSession validates and reads 5", async () => {
    const old = withoutCap();
    expect("liveReleasedHostsPerSession" in old.limits).toBe(false);
    expect(validatePolicy(structuredClone(old)).limits.liveReleasedHostsPerSession).toBe(5);
    await inTenantDo((s) => {
      // a Worker before RS-03 stored this document (no liveReleasedHostsPerSession); the reader fills the default
      s.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS policy (version INTEGER PRIMARY KEY, doc TEXT NOT NULL, author TEXT NOT NULL, createdAt INTEGER NOT NULL)",
      );
      s.storage.sql.exec("INSERT INTO policy (version, doc, author, createdAt) VALUES (?, ?, ?, ?)", 2, JSON.stringify({ ...old, version: 2 }), "a", s.now());
      const p = currentPolicy(s);
      expect(p.version).toBe(2);
      expect(p.limits.liveReleasedHostsPerSession).toBe(5);
      expect(currentPolicyReadonly(s).limits.liveReleasedHostsPerSession).toBe(5);
    });
  });

  it("liveReleasedHostsPerSession 1 and 100 are accepted", async () => {
    expect(LIVE_HOSTS_MAX).toBe(100);
    expect(validatePolicy(withCap(1)).limits.liveReleasedHostsPerSession).toBe(1);
    expect(validatePolicy(withCap(100)).limits.liveReleasedHostsPerSession).toBe(100);
    await inTenantDo((s) => {
      setPolicy(s, withCap(7), "admin-user-id", s.now());
      expect(currentPolicy(s).limits.liveReleasedHostsPerSession).toBe(7);
    });
  });

  it("a cap at the default is not stored, so a build without the key still reads the document (CR-PP 4)", async () => {
    await inTenantDo((s) => {
      const storedDoc = () =>
        JSON.parse(s.storage.sql.exec<{ doc: string }>("SELECT doc FROM policy ORDER BY version DESC LIMIT 1").one().doc) as { limits: Record<string, unknown> };
      // named at the default, or not named: the stored limits are exactly the nine keys an earlier build requires
      for (const doc of [withCap(5), withoutCap()]) {
        const r = setPolicy(s, doc, "admin-user-id", s.now());
        expect(r.limits.liveReleasedHostsPerSession).toBe(5);
        expect(Object.keys(storedDoc().limits).sort()).toEqual([...LIMIT_NAMES_REQUIRED].sort());
        // still filled in on read
        expect(currentPolicy(s).limits.liveReleasedHostsPerSession).toBe(5);
        expect(currentPolicyReadonly(s).limits.liveReleasedHostsPerSession).toBe(5);
        expect(policyHistory(s, 1)[0]!.policy.limits.liveReleasedHostsPerSession).toBe(5);
      }
      // any other value is stored
      for (const v of [1, 4, 6, 100]) {
        setPolicy(s, withCap(v), "admin-user-id", s.now());
        expect(storedDoc().limits.liveReleasedHostsPerSession).toBe(v);
        expect(currentPolicy(s).limits.liveReleasedHostsPerSession).toBe(v);
      }
    });
  });

  it("0, 101, 2.5, '5' and null are refused", () => {
    for (const v of [0, 101, 2.5, "5", null, -1, Number.NaN, Number.POSITIVE_INFINITY, true, [5], { n: 5 }]) {
      expectRefusal(() => validatePolicy(withCap(v)), "invalid_request");
    }
  });

  it("an unknown limits key is still refused", () => {
    expectRefusal(() => validatePolicy({ ...structuredClone(DEFAULT_POLICY), limits: { ...DEFAULT_POLICY.limits, liveReleasedHosts: 5 } }), "invalid_request");
    expectRefusal(() => validatePolicy({ ...structuredClone(DEFAULT_POLICY), limits: { ...DEFAULT_POLICY.limits, extra: 1 } }), "invalid_request");
  });

  it("the nine existing limits keys stay required", () => {
    for (const k of LIMIT_NAMES_REQUIRED) {
      const limits: Record<string, unknown> = { ...DEFAULT_POLICY.limits };
      delete limits[k];
      expectRefusal(() => validatePolicy({ ...structuredClone(DEFAULT_POLICY), limits }), "invalid_request");
    }
    expect(Object.keys(DEFAULT_POLICY.limits).sort()).toEqual([...LIMIT_NAMES_REQUIRED, "liveReleasedHostsPerSession"].sort());
  });
});

describe("policy: sign section (D8, D11, D16, D18)", () => {
  const SIGN_DEFAULTS: SignPolicy = {
    enabled: false,
    algorithms: ["ssh-ed25519", "ssh-mldsa44-ed25519"],
    usesPerHour: 60,
    allowForwarded: true,
    minAssurance: "enclave-app-bound",
  };

  function withSign(sign: unknown): unknown {
    return { ...structuredClone(DEFAULT_POLICY), sign };
  }

  function withoutSign(): Omit<TenantPolicy, "sign"> {
    const { sign: _s, ...older } = structuredClone(DEFAULT_POLICY);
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

  it("a document without sign reads as the defaults", () => {
    expect(SIGN_KEYS).toEqual(["enabled", "algorithms", "usesPerHour", "allowForwarded", "minAssurance"]);
    // the default is the card's: off, every contract algorithm, 60 an hour, forwarding allowed, enclave-app-bound
    expect(DEFAULT_POLICY.sign).toEqual(SIGN_DEFAULTS);
    expect(DEFAULT_SIGN_POLICY).toBe(DEFAULT_POLICY.sign);
    expect(DEFAULT_SIGN_POLICY.algorithms).toEqual([...SSH_SIGN_ALGORITHMS]);
    expect(isDeepFrozen(DEFAULT_POLICY.sign)).toBe(true);
    expect(() => (DEFAULT_POLICY.sign.algorithms as string[]).push("x")).toThrow(TypeError);
    expect(validatePolicy(structuredClone(DEFAULT_POLICY))).toEqual(DEFAULT_POLICY);
    const older = withoutSign();
    expect("sign" in older).toBe(false);
    const v = validatePolicy(structuredClone(older));
    expect(v.sign).toEqual(SIGN_DEFAULTS);
    expect(v.sign).not.toBe(DEFAULT_POLICY.sign);
    expect(v.sign.algorithms).not.toBe(DEFAULT_POLICY.sign.algorithms);
    expect(resolveSignPolicy(older as unknown as TenantPolicy)).toEqual(SIGN_DEFAULTS);
    expect(resolveSignPolicy(DEFAULT_POLICY)).toEqual(SIGN_DEFAULTS);
    // the sign section never reaches the terms
    expect(resolveTerms(validatePolicy(withSign({ ...SIGN_DEFAULTS, enabled: true })), REQ)).toEqual(resolveTerms(DEFAULT_POLICY, REQ));
  });

  it("sign validates: each key's range and type", () => {
    const full: SignPolicy = { enabled: true, algorithms: ["ssh-mldsa44-ed25519"], usesPerHour: 3600, allowForwarded: false, minAssurance: "software" };
    const v = validatePolicy(withSign(full));
    expect(v.sign).toEqual(full);
    expect(v.sign).not.toBe(full);
    expect(v.sign.algorithms).not.toBe(full.algorithms);
    expect(validateSignPolicy(full)).toEqual(full);
    for (const usesPerHour of [1, 60, 3599, 3600]) expect(validatePolicy(withSign({ ...SIGN_DEFAULTS, usesPerHour })).sign.usesPerHour).toBe(usesPerHour);
    for (const minAssurance of ["software", "tpm", "enclave-app-bound"] as const) {
      expect(validatePolicy(withSign({ ...SIGN_DEFAULTS, minAssurance })).sign.minAssurance).toBe(minAssurance);
    }
    for (const algorithms of [["ssh-ed25519"], ["ssh-mldsa44-ed25519"], ["ssh-mldsa44-ed25519", "ssh-ed25519"]]) {
      // the order as given
      expect(validatePolicy(withSign({ ...SIGN_DEFAULTS, algorithms })).sign.algorithms).toEqual(algorithms);
    }
    for (const b of [true, false]) {
      expect(validatePolicy(withSign({ ...SIGN_DEFAULTS, enabled: b })).sign.enabled).toBe(b);
      expect(validatePolicy(withSign({ ...SIGN_DEFAULTS, allowForwarded: b })).sign.allowForwarded).toBe(b);
    }
  });

  it("sign refused: unknown keys, an unknown or repeated algorithm, an empty list, usesPerHour 0 and 3601, wrong types, a missing key", () => {
    expect(validatePolicy(withSign(SIGN_DEFAULTS)).sign).toEqual(SIGN_DEFAULTS);
    const sparse: unknown[] = ["ssh-ed25519"];
    sparse[2] = "ssh-mldsa44-ed25519";
    const bad: unknown[] = [
      null,
      "sign",
      [],
      true,
      0,
      { ...SIGN_DEFAULTS, extra: 1 },
      { ...SIGN_DEFAULTS, maxDays: 30 },
      { ...SIGN_DEFAULTS, neverEntries: [] },
      { ...SIGN_DEFAULTS, Enabled: true },
      { ...SIGN_DEFAULTS, algorithms: [] },
      { ...SIGN_DEFAULTS, algorithms: ["ssh-rsa"] },
      { ...SIGN_DEFAULTS, algorithms: ["ssh-ed25519", "ssh-ed25519"] },
      { ...SIGN_DEFAULTS, algorithms: ["ssh-ed25519", "rsa-sha2-256"] },
      { ...SIGN_DEFAULTS, algorithms: ["SSH-ED25519"] },
      { ...SIGN_DEFAULTS, algorithms: ["ssh-ed25519 "] },
      { ...SIGN_DEFAULTS, algorithms: "ssh-ed25519" },
      { ...SIGN_DEFAULTS, algorithms: { 0: "ssh-ed25519", length: 1 } },
      { ...SIGN_DEFAULTS, algorithms: [null] },
      { ...SIGN_DEFAULTS, algorithms: sparse },
      { ...SIGN_DEFAULTS, algorithms: ["ssh-ed25519", "ssh-mldsa44-ed25519", "ssh-ed25519"] },
      { ...SIGN_DEFAULTS, usesPerHour: 0 },
      { ...SIGN_DEFAULTS, usesPerHour: 3601 },
      { ...SIGN_DEFAULTS, usesPerHour: 60.5 },
      { ...SIGN_DEFAULTS, usesPerHour: "60" },
      { ...SIGN_DEFAULTS, usesPerHour: -1 },
      { ...SIGN_DEFAULTS, usesPerHour: Number.NaN },
      { ...SIGN_DEFAULTS, usesPerHour: null },
      { ...SIGN_DEFAULTS, enabled: "true" },
      { ...SIGN_DEFAULTS, enabled: 1 },
      { ...SIGN_DEFAULTS, allowForwarded: "false" },
      { ...SIGN_DEFAULTS, allowForwarded: null },
      { ...SIGN_DEFAULTS, minAssurance: "none" },
      { ...SIGN_DEFAULTS, minAssurance: "TPM" },
      { ...SIGN_DEFAULTS, minAssurance: null },
      ...SIGN_KEYS.map((k) => {
        const { [k]: _gone, ...rest } = SIGN_DEFAULTS;
        return rest;
      }),
    ];
    for (const sign of bad) {
      expectRefusal(() => validatePolicy(withSign(sign)), "invalid_request");
      expectRefusal(() => validateSignPolicy(sign), "invalid_request");
    }
    // an own __proto__ key from JSON is an unknown key too
    const doc = JSON.parse(JSON.stringify(withSign(SIGN_DEFAULTS)));
    doc.sign = JSON.parse(JSON.stringify(SIGN_DEFAULTS).replace(/^\{/, '{"__proto__":{"enabled":true},'));
    expectRefusal(() => validatePolicy(doc), "invalid_request");
    // a misspelt section is an unknown top-level key
    expectRefusal(() => validatePolicy({ ...withoutSign(), Sign: { ...SIGN_DEFAULTS, enabled: true } }), "invalid_request");
  });

  it("the stored document keeps sign as given", async () => {
    const older = withoutSign();
    await inTenantDo(async (s, t) => {
      // a Worker before sign stored this document; the reader serves the defaults
      storeRaw(s, 2, { ...older, version: 2 });
      expect(currentPolicy(s).sign).toEqual(SIGN_DEFAULTS);
      expect(currentPolicyReadonly(s).sign).toEqual(SIGN_DEFAULTS);
      expect(policyHistory(s)[0]!.policy.sign).toEqual(SIGN_DEFAULTS);
      // a full section round-trips through setPolicy, currentPolicy, policyHistory and the stored text, order kept
      const sign: SignPolicy = { enabled: true, algorithms: ["ssh-mldsa44-ed25519", "ssh-ed25519"], usesPerHour: 7, allowForwarded: false, minAssurance: "tpm" };
      const v3 = setPolicy(s, withSign(sign), "admin-user-id", s.now());
      expect(v3.version).toBe(3);
      expect(v3.sign).toEqual(sign);
      expect(currentPolicy(s).sign).toEqual(sign);
      expect(currentPolicyReadonly(s).sign).toEqual(sign);
      expect(policyHistory(s)[0]!.policy.sign).toEqual(sign);
      const stored = s.storage.sql.exec<{ doc: string }>("SELECT doc FROM policy ORDER BY version DESC LIMIT 1").one().doc;
      expect(JSON.parse(stored).sign).toEqual(sign);
      expect(resolveSignPolicy(currentPolicy(s))).toEqual(sign);
      // currentPolicy's own answer stores again unchanged
      const v4 = setPolicy(s, currentPolicy(s), "admin-user-id", s.now());
      expect({ ...v4, version: 3 }).toEqual(v3);
      // a refused section changes nothing
      expectRefusal(() => setPolicy(s, withSign({ ...sign, usesPerHour: 3601 }), "admin-user-id", s.now()), "invalid_request");
      expect(currentPolicy(s).version).toBe(4);
      // a stored malformed section makes the whole policy unavailable (fail closed)
      storeRaw(s, 5, { ...structuredClone(DEFAULT_POLICY), version: 5, sign: { ...sign, algorithms: ["ssh-rsa"] } });
      expectRefusal(() => currentPolicy(s), "unavailable");
      await t.settle();
    });
  });

  it("resolveSignPolicy returns a fresh frozen section and throws unavailable for one of the wrong shape", () => {
    const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
    const r = resolveSignPolicy(p);
    expect(r).toEqual(SIGN_DEFAULTS);
    expect(isDeepFrozen(r)).toBe(true);
    expect(r).not.toBe(p.sign);
    expect(resolveSignPolicy(DEFAULT_POLICY)).not.toBe(DEFAULT_SIGN_POLICY);
    expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
    expect(Object.getPrototypeOf(r.algorithms)).toBe(Array.prototype);
    const own = { ...SIGN_DEFAULTS, algorithms: ["ssh-ed25519"] };
    const mine = resolveSignPolicy({ ...p, sign: own } as unknown as TenantPolicy);
    own.algorithms.push("ssh-mldsa44-ed25519");
    expect(mine.algorithms).toEqual(["ssh-ed25519"]);
    for (const sign of [null, "x", [], 1, { ...SIGN_DEFAULTS, algorithms: [] }, { ...SIGN_DEFAULTS, usesPerHour: 0 }, { ...SIGN_DEFAULTS, extra: 1 }]) {
      expectRefusal(() => resolveSignPolicy({ ...p, sign } as unknown as TenantPolicy), "unavailable");
    }
    expectRefusal(() => resolveSignPolicy(null as unknown as TenantPolicy), "unavailable");
    const trap = Object.defineProperty({ ...p }, "sign", {
      get() {
        throw new Error("boom");
      },
    });
    expectRefusal(() => resolveSignPolicy(trap as TenantPolicy), "unavailable");
  });
});

describe("policy: review and audit sections (SR-D11, SR-D12, SR-D13)", () => {
  const PROVIDER_CAPABILITIES = [
    "gmail:gmail.users.messages.send",
    "gmail:gmail.users.messages.send.media",
    "gmail:gmail.users.drafts.send",
    "xero:xero.accounting.createInvoices",
    "xero:xero.accounting.updateOrCreateInvoices",
    "xero:xero.accounting.updateInvoice",
    "xero:xero.accounting.emailInvoice",
    "xero:xero.accounting.createContacts",
    "xero:xero.accounting.updateOrCreateContacts",
    "xero:xero.accounting.updateContact",
    "xero:xero.accounting.createBankTransactions",
    "xero:xero.accounting.updateBankTransaction",
    "xero:xero.payroll.au.createEmployee",
    "xero:xero.payroll.au.updateEmployee",
  ];
  const REVIEW_DEFAULTS: ReviewPolicy = {
    enabled: false,
    standingGate: false,
    requireIntent: { provider: false },
    providerCapabilities: PROVIDER_CAPABILITIES,
    budget: { perDevicePerHour: 30, perUserPerHour: 60, inputBytesPerUserPerDay: 33554432 },
  };
  const AUDIT_DEFAULTS: AuditPolicy = { adminCanReadReview: false };

  function withSections(patch: { review?: unknown; audit?: unknown }): unknown {
    return { ...structuredClone(DEFAULT_POLICY), ...patch };
  }

  function withoutSections(): Omit<TenantPolicy, "review" | "audit"> {
    const { review: _r, audit: _a, ...older } = structuredClone(DEFAULT_POLICY);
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

  const REVIEW_FULL: ReviewPolicy = {
    enabled: true,
    standingGate: true,
    requireIntent: { provider: true },
    providerCapabilities: ["gmail:*", "xero:xero.accounting.createInvoices"],
    budget: { perDevicePerHour: 5, perUserPerHour: 9, inputBytesPerUserPerDay: 1024 },
  };

  it("a document without review/audit validates to the SR-D13 defaults", () => {
    expect(REVIEW_KEYS).toEqual(["enabled", "standingGate", "requireIntent", "providerCapabilities", "budget"]);
    expect(REVIEW_BUDGET_KEYS).toEqual(["perDevicePerHour", "perUserPerHour", "inputBytesPerUserPerDay"]);
    expect(AUDIT_KEYS).toEqual(["adminCanReadReview"]);
    expect(DEFAULT_POLICY.review).toEqual(REVIEW_DEFAULTS);
    expect(DEFAULT_POLICY.audit).toEqual(AUDIT_DEFAULTS);
    expect(DEFAULT_REVIEW_POLICY).toBe(DEFAULT_POLICY.review);
    expect(DEFAULT_AUDIT_POLICY).toBe(DEFAULT_POLICY.audit);
    expect(isDeepFrozen(DEFAULT_POLICY.review)).toBe(true);
    expect(isDeepFrozen(DEFAULT_POLICY.audit)).toBe(true);
    expect(() => (DEFAULT_POLICY.review.providerCapabilities as string[]).push("x")).toThrow(TypeError);
    expect(validatePolicy(structuredClone(DEFAULT_POLICY))).toEqual(DEFAULT_POLICY);
    const older = withoutSections();
    expect("review" in older || "audit" in older).toBe(false);
    const v = validatePolicy(structuredClone(older));
    expect(v.review).toEqual(REVIEW_DEFAULTS);
    expect(v.audit).toEqual(AUDIT_DEFAULTS);
    expect(v.review).not.toBe(DEFAULT_POLICY.review);
    expect(v.review.providerCapabilities).not.toBe(DEFAULT_POLICY.review.providerCapabilities);
    expect(v.audit).not.toBe(DEFAULT_POLICY.audit);
    // either section alone: the other gets its defaults
    expect(validatePolicy({ ...older, review: REVIEW_FULL }).audit).toEqual(AUDIT_DEFAULTS);
    expect(validatePolicy({ ...older, audit: { adminCanReadReview: true } }).review).toEqual(REVIEW_DEFAULTS);
    expect(resolveReviewPolicy(older as unknown as TenantPolicy)).toEqual(REVIEW_DEFAULTS);
    expect(resolveAuditPolicy(older as unknown as TenantPolicy)).toEqual(AUDIT_DEFAULTS);
    // neither section reaches the terms
    expect(resolveTerms(validatePolicy(withSections({ review: REVIEW_FULL, audit: { adminCanReadReview: true } })), REQ)).toEqual(resolveTerms(DEFAULT_POLICY, REQ));
  });

  it("each section present with every key validates, as given", () => {
    const v = validatePolicy(withSections({ review: REVIEW_FULL, audit: { adminCanReadReview: true } }));
    expect(v.review).toEqual(REVIEW_FULL);
    expect(v.audit).toEqual({ adminCanReadReview: true });
    expect(v.review).not.toBe(REVIEW_FULL);
    expect(v.review.providerCapabilities).not.toBe(REVIEW_FULL.providerCapabilities);
    expect(v.review.requireIntent).not.toBe(REVIEW_FULL.requireIntent);
    expect(v.review.budget).not.toBe(REVIEW_FULL.budget);
    expect(validateReviewPolicy(REVIEW_FULL)).toEqual(REVIEW_FULL);
    expect(validateAuditPolicy({ adminCanReadReview: true })).toEqual({ adminCanReadReview: true });
    for (const b of [true, false]) {
      expect(validatePolicy(withSections({ review: { ...REVIEW_DEFAULTS, enabled: b } })).review.enabled).toBe(b);
      expect(validatePolicy(withSections({ review: { ...REVIEW_DEFAULTS, standingGate: b } })).review.standingGate).toBe(b);
      expect(validatePolicy(withSections({ review: { ...REVIEW_DEFAULTS, requireIntent: { provider: b } } })).review.requireIntent.provider).toBe(b);
      expect(validatePolicy(withSections({ audit: { adminCanReadReview: b } })).audit.adminCanReadReview).toBe(b);
    }
    // capability lists: empty, the PolicyMatch.capability grammar, up to the cap, the order as given
    const many = Array.from({ length: MAX_REVIEW_CAPABILITIES }, (_, i) => `p:${i}`);
    expect(MAX_REVIEW_CAPABILITIES).toBe(128);
    for (const providerCapabilities of [[], ["*"], ["gmail:*"], ["x".repeat(256)], [`${"x".repeat(255)}*`], ["b:op", "a:op"], many]) {
      expect(validatePolicy(withSections({ review: { ...REVIEW_DEFAULTS, providerCapabilities } })).review.providerCapabilities).toEqual(providerCapabilities);
    }
    // budget bounds: 1 up to each maximum
    expect(REVIEW_BUDGET_MAX).toEqual({ perDevicePerHour: 3600, perUserPerHour: 3600, inputBytesPerUserPerDay: 1_073_741_824 });
    for (const k of REVIEW_BUDGET_KEYS) {
      for (const n of [1, REVIEW_BUDGET_MAX[k]]) {
        const budget = { ...REVIEW_DEFAULTS.budget, [k]: n };
        expect(validatePolicy(withSections({ review: { ...REVIEW_DEFAULTS, budget } })).review.budget).toEqual(budget);
      }
    }
  });

  it("refused: a missing key, an unknown key, a bad type, a negative or zero budget, too many or malformed capability patterns", () => {
    const sparse: unknown[] = ["gmail:*"];
    sparse[2] = "xero:*";
    const tooMany = Array.from({ length: MAX_REVIEW_CAPABILITIES + 1 }, (_, i) => `p:${i}`);
    const badReview: unknown[] = [
      null,
      "review",
      [],
      true,
      0,
      {},
      { ...REVIEW_DEFAULTS, extra: 1 },
      { ...REVIEW_DEFAULTS, Enabled: true },
      ...REVIEW_KEYS.map((k) => {
        const { [k]: _gone, ...rest } = REVIEW_DEFAULTS;
        return rest;
      }),
      ...(["enabled", "standingGate"] as const).flatMap((k) => [{ ...REVIEW_DEFAULTS, [k]: "true" }, { ...REVIEW_DEFAULTS, [k]: 1 }, { ...REVIEW_DEFAULTS, [k]: null }]),
      // requireIntent
      { ...REVIEW_DEFAULTS, requireIntent: true },
      { ...REVIEW_DEFAULTS, requireIntent: null },
      { ...REVIEW_DEFAULTS, requireIntent: [] },
      { ...REVIEW_DEFAULTS, requireIntent: {} },
      { ...REVIEW_DEFAULTS, requireIntent: { provider: "false" } },
      { ...REVIEW_DEFAULTS, requireIntent: { provider: false, device: true } },
      // providerCapabilities
      { ...REVIEW_DEFAULTS, providerCapabilities: "gmail:*" },
      { ...REVIEW_DEFAULTS, providerCapabilities: null },
      { ...REVIEW_DEFAULTS, providerCapabilities: { 0: "gmail:*", length: 1 } },
      { ...REVIEW_DEFAULTS, providerCapabilities: tooMany },
      { ...REVIEW_DEFAULTS, providerCapabilities: ["x".repeat(257)] },
      { ...REVIEW_DEFAULTS, providerCapabilities: [`${"x".repeat(256)}*`] },
      { ...REVIEW_DEFAULTS, providerCapabilities: ["gmail*:send"] },
      { ...REVIEW_DEFAULTS, providerCapabilities: ["*gmail"] },
      { ...REVIEW_DEFAULTS, providerCapabilities: ["gmail:**"] },
      { ...REVIEW_DEFAULTS, providerCapabilities: [""] },
      { ...REVIEW_DEFAULTS, providerCapabilities: ["gmail: send"] },
      { ...REVIEW_DEFAULTS, providerCapabilities: ["gmail:send\n"] },
      { ...REVIEW_DEFAULTS, providerCapabilities: ["gmail:\u202esend"] },
      { ...REVIEW_DEFAULTS, providerCapabilities: ["gmail:\ud800"] },
      { ...REVIEW_DEFAULTS, providerCapabilities: [1] },
      { ...REVIEW_DEFAULTS, providerCapabilities: [null] },
      { ...REVIEW_DEFAULTS, providerCapabilities: sparse },
      { ...REVIEW_DEFAULTS, providerCapabilities: ["gmail:*", "gmail:*"] },
      // budget
      { ...REVIEW_DEFAULTS, budget: null },
      { ...REVIEW_DEFAULTS, budget: 30 },
      { ...REVIEW_DEFAULTS, budget: [] },
      { ...REVIEW_DEFAULTS, budget: { ...REVIEW_DEFAULTS.budget, extra: 1 } },
      ...REVIEW_BUDGET_KEYS.flatMap((k) => {
        const { [k]: _gone, ...rest } = REVIEW_DEFAULTS.budget;
        return [
          { ...REVIEW_DEFAULTS, budget: rest },
          ...[0, -1, REVIEW_BUDGET_MAX[k] + 1, 1.5, "30", null, Number.NaN, Number.POSITIVE_INFINITY].map((n) => ({
            ...REVIEW_DEFAULTS,
            budget: { ...REVIEW_DEFAULTS.budget, [k]: n },
          })),
        ];
      }),
    ];
    for (const review of badReview) {
      expectRefusal(() => validatePolicy(withSections({ review })), "invalid_request");
      expectRefusal(() => validateReviewPolicy(review), "invalid_request");
    }
    const badAudit: unknown[] = [null, "audit", [], true, {}, { adminCanReadReview: "true" }, { adminCanReadReview: 1 }, { adminCanReadReview: null }, { adminCanReadReview: false, extra: 1 }];
    for (const audit of badAudit) {
      expectRefusal(() => validatePolicy(withSections({ audit })), "invalid_request");
      expectRefusal(() => validateAuditPolicy(audit), "invalid_request");
    }
    // an own __proto__ key from JSON is an unknown key too
    const doc = JSON.parse(JSON.stringify(withSections({ review: REVIEW_DEFAULTS })));
    doc.review = JSON.parse(JSON.stringify(REVIEW_DEFAULTS).replace(/^\{/, '{"__proto__":{"enabled":true},'));
    expectRefusal(() => validatePolicy(doc), "invalid_request");
    const doc2 = JSON.parse(JSON.stringify(withSections({ audit: AUDIT_DEFAULTS })));
    doc2.audit = JSON.parse('{"__proto__":{"adminCanReadReview":true},"adminCanReadReview":false}');
    expectRefusal(() => validatePolicy(doc2), "invalid_request");
    // a misspelt section is an unknown top-level key
    expectRefusal(() => validatePolicy({ ...withoutSections(), Review: REVIEW_FULL }), "invalid_request");
    expectRefusal(() => validatePolicy({ ...withoutSections(), audits: { adminCanReadReview: true } }), "invalid_request");
  });

  it("storedForm leaves each section out at its default and keeps it otherwise; the stored form re-validates equal", async () => {
    await inTenantDo(async (s, t) => {
      const storedDoc = () => JSON.parse(s.storage.sql.exec<{ doc: string }>("SELECT doc FROM policy ORDER BY version DESC LIMIT 1").one().doc) as Record<string, unknown>;
      // named at the default (the capability list as a set: any order), or not named: an earlier build can read the stored document
      const reorderedDefaults = { ...REVIEW_DEFAULTS, providerCapabilities: [...PROVIDER_CAPABILITIES].reverse() };
      for (const doc of [
        withSections({ review: REVIEW_DEFAULTS, audit: AUDIT_DEFAULTS }),
        withoutSections(),
        withSections({ review: reorderedDefaults }),
        withSections({ review: { ...REVIEW_DEFAULTS, providerCapabilities: [...PROVIDER_CAPABILITIES.slice(7), ...PROVIDER_CAPABILITIES.slice(0, 7)] } }),
      ]) {
        const r = setPolicy(s, doc, "admin-user-id", s.now());
        expect(r.review).toEqual(REVIEW_DEFAULTS);
        expect(r.audit).toEqual(AUDIT_DEFAULTS);
        expect("review" in storedDoc()).toBe(false);
        expect("audit" in storedDoc()).toBe(false);
        expect(validatePolicy(storedDoc())).toEqual(r);
        expect(currentPolicy(s)).toEqual(r);
        expect(currentPolicyReadonly(s).review).toEqual(REVIEW_DEFAULTS);
      }
      // any difference from the default keeps the whole section; the other stays out
      for (const review of [
        REVIEW_FULL,
        { ...REVIEW_DEFAULTS, enabled: true },
        { ...REVIEW_DEFAULTS, standingGate: true },
        { ...REVIEW_DEFAULTS, requireIntent: { provider: true } },
        { ...REVIEW_DEFAULTS, providerCapabilities: [] },
        { ...REVIEW_DEFAULTS, providerCapabilities: PROVIDER_CAPABILITIES.slice(1) },
        { ...REVIEW_DEFAULTS, providerCapabilities: [...PROVIDER_CAPABILITIES.slice(1), "gmail:other"] },
        { ...REVIEW_DEFAULTS, providerCapabilities: [...PROVIDER_CAPABILITIES, "gmail:other"] },
        { ...REVIEW_DEFAULTS, budget: { ...REVIEW_DEFAULTS.budget, inputBytesPerUserPerDay: 1 } },
      ]) {
        const r = setPolicy(s, withSections({ review }), "admin-user-id", s.now());
        expect(storedDoc().review).toEqual(review);
        expect("audit" in storedDoc()).toBe(false);
        expect(validatePolicy(storedDoc())).toEqual(r);
        expect(currentPolicy(s)).toEqual(r);
        expect(policyHistory(s, 1)[0]!.policy.review).toEqual(review);
      }
      const r = setPolicy(s, withSections({ audit: { adminCanReadReview: true } }), "admin-user-id", s.now());
      expect(storedDoc().audit).toEqual({ adminCanReadReview: true });
      expect("review" in storedDoc()).toBe(false);
      expect(validatePolicy(storedDoc())).toEqual(r);
      expect(currentPolicy(s).audit).toEqual({ adminCanReadReview: true });
      // currentPolicy's own answer stores again unchanged
      const again = setPolicy(s, currentPolicy(s), "admin-user-id", s.now());
      expect({ ...again, version: r.version }).toEqual(r);
      // a stored malformed section makes the whole policy unavailable (fail closed)
      storeRaw(s, again.version + 1, { ...structuredClone(DEFAULT_POLICY), version: again.version + 1, review: { ...REVIEW_DEFAULTS, budget: { ...REVIEW_DEFAULTS.budget, perUserPerHour: 0 } } });
      expectRefusal(() => currentPolicy(s), "unavailable");
      storeRaw(s, again.version + 2, { ...structuredClone(DEFAULT_POLICY), version: again.version + 2, audit: { adminCanReadReview: "yes" } });
      expectRefusal(() => currentPolicy(s), "unavailable");
      await t.settle();
    });
  });

  it("reviewCapabilityMatches takes the resolved review section and follows the PolicyMatch.capability rule", () => {
    const section = (providerCapabilities: string[]) =>
      resolveReviewPolicy(validatePolicy(withSections({ review: { ...REVIEW_DEFAULTS, providerCapabilities } })));
    const r = section(["gmail:gmail.users.messages.send", "xero:xero.accounting.*"]);
    expect(reviewCapabilityMatches(r, "gmail:gmail.users.messages.send")).toBe(true);
    // exact: case-sensitive, no prefix, no suffix
    expect(reviewCapabilityMatches(r, "gmail:gmail.users.messages.send.media")).toBe(false);
    expect(reviewCapabilityMatches(r, "gmail:gmail.users.messages")).toBe(false);
    expect(reviewCapabilityMatches(r, "Gmail:gmail.users.messages.send")).toBe(false);
    // a trailing * is a prefix, the empty rest included
    expect(reviewCapabilityMatches(r, "xero:xero.accounting.createInvoices")).toBe(true);
    expect(reviewCapabilityMatches(r, "xero:xero.accounting.")).toBe(true);
    expect(reviewCapabilityMatches(r, "xero:xero.accounting")).toBe(false);
    expect(reviewCapabilityMatches(r, "xero:xero.payroll.au.createEmployee")).toBe(false);
    // the same answer as a rule's match on the same pattern
    const termsMatch = (pattern: string, capability: string): boolean =>
      resolveTerms(withRules([{ match: { capability: pattern }, alwaysAsk: true }]), { ...REQ, capability }).alwaysAsk;
    for (const [pattern, capability] of [
      ["gmail:*", "gmail:x"],
      ["gmail:*", "gmail:"],
      ["gmail:*", "gmai"],
      ["*", ""],
      ["*", "anything"],
      ["a:b", "a:b"],
      ["a:b", "a:bc"],
      ["a:b*", "a:b"],
    ] as const) {
      expect(reviewCapabilityMatches(section([pattern]), capability), `${pattern} ${capability}`).toBe(termsMatch(pattern, capability));
    }
    // the defaults: every SR-D11 operation, nothing else of those providers
    const d = resolveReviewPolicy(DEFAULT_POLICY);
    for (const c of PROVIDER_CAPABILITIES) expect(reviewCapabilityMatches(d, c)).toBe(true);
    expect(reviewCapabilityMatches(DEFAULT_REVIEW_POLICY, PROVIDER_CAPABILITIES[0]!)).toBe(true);
    for (const c of ["gmail:gmail.users.messages.list", "xero:xero.accounting.getInvoices", "gmail:*"]) expect(reviewCapabilityMatches(d, c)).toBe(false);
    // an empty list matches nothing; a document without the section resolves to the defaults
    expect(reviewCapabilityMatches(section([]), "gmail:gmail.users.messages.send")).toBe(false);
    expect(reviewCapabilityMatches(resolveReviewPolicy(withoutSections() as unknown as TenantPolicy), "gmail:gmail.users.messages.send")).toBe(true);
    // a malformed policy never reaches the matcher: the resolver refuses it
    for (const review of [null, 1, "x", { ...REVIEW_DEFAULTS, providerCapabilities: ["*", "*"] }, { ...REVIEW_DEFAULTS, providerCapabilities: null }]) {
      expectRefusal(() => resolveReviewPolicy({ ...structuredClone(DEFAULT_POLICY), review } as unknown as TenantPolicy), "unavailable");
    }
    // and a malformed section or capability handed to it directly is a refusal, never "not reviewed"
    for (const bad of [null, undefined, 1, "x", {}, { providerCapabilities: null }, { providerCapabilities: "gmail:*" }, { providerCapabilities: [1] }, DEFAULT_POLICY]) {
      expectRefusal(() => reviewCapabilityMatches(bad as unknown as ReviewPolicy, "gmail:gmail.users.messages.send"), "unavailable");
    }
    for (const capability of [null, undefined, 1, {}, ["gmail:gmail.users.messages.send"]]) {
      expectRefusal(() => reviewCapabilityMatches(d, capability as unknown as string), "invalid_request");
    }
  });

  it("resolveReviewPolicy and resolveAuditPolicy return frozen copies and throw unavailable for a section of the wrong shape", () => {
    const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
    const r = resolveReviewPolicy(p);
    const a = resolveAuditPolicy(p);
    expect(r).toEqual(REVIEW_DEFAULTS);
    expect(a).toEqual(AUDIT_DEFAULTS);
    expect(isDeepFrozen(r)).toBe(true);
    expect(isDeepFrozen(a)).toBe(true);
    expect(r).not.toBe(p.review);
    expect(a).not.toBe(p.audit);
    expect(resolveReviewPolicy(DEFAULT_POLICY)).not.toBe(DEFAULT_REVIEW_POLICY);
    expect(resolveAuditPolicy(DEFAULT_POLICY)).not.toBe(DEFAULT_AUDIT_POLICY);
    expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
    expect(Object.getPrototypeOf(r.providerCapabilities)).toBe(Array.prototype);
    const own = { ...REVIEW_FULL, providerCapabilities: ["gmail:*"], budget: { ...REVIEW_FULL.budget } };
    const mine = resolveReviewPolicy({ ...p, review: own } as unknown as TenantPolicy);
    own.providerCapabilities.push("xero:*");
    own.budget.perUserPerHour = 1000;
    expect(mine.providerCapabilities).toEqual(["gmail:*"]);
    expect(mine.budget.perUserPerHour).toBe(9);
    for (const review of [null, "x", [], 1, { ...REVIEW_DEFAULTS, providerCapabilities: ["*x"] }, { ...REVIEW_DEFAULTS, budget: { ...REVIEW_DEFAULTS.budget, perDevicePerHour: 0 } }, { ...REVIEW_DEFAULTS, extra: 1 }]) {
      expectRefusal(() => resolveReviewPolicy({ ...p, review } as unknown as TenantPolicy), "unavailable");
    }
    for (const audit of [null, "x", [], 1, {}, { adminCanReadReview: 1 }, { adminCanReadReview: true, extra: 1 }]) {
      expectRefusal(() => resolveAuditPolicy({ ...p, audit } as unknown as TenantPolicy), "unavailable");
    }
    expectRefusal(() => resolveReviewPolicy(null as unknown as TenantPolicy), "unavailable");
    expectRefusal(() => resolveAuditPolicy(null as unknown as TenantPolicy), "unavailable");
    for (const key of ["review", "audit"] as const) {
      const trap = Object.defineProperty({ ...p }, key, {
        get() {
          throw new Error("boom");
        },
      });
      const resolve = key === "review" ? resolveReviewPolicy : resolveAuditPolicy;
      expectRefusal(() => resolve(trap as TenantPolicy), "unavailable");
    }
  });
});

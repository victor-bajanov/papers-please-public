// SPDX-License-Identifier: BUSL-1.1
import { RE2JS } from "re2js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { INPUT_MAX_UNITS } from "../../src/standing/engine";
import {
  CONDITIONS_MAX,
  ENV_MAX,
  FIELD_MAX_UNITS,
  MAX_USES_MAX,
  NOT_BEFORE_PAST_SLACK_SECONDS,
  SPEC_DIGEST_DOMAIN,
  TIMED_PRESET_MINUTES,
  canonicalSpec,
  effectiveLimits,
  eqMatches,
  notAfterOf,
  parseStoredSpec,
  specDigest,
  timedPresets,
  validateSpec,
  type DeviceMatcher,
  type StandingCeilings,
  type StandingSpec,
} from "../../src/standing/spec";
import { canonicalJson } from "../../src/util/canonical-json";
import { isRefusal } from "../../src/util/errors";
import { lp, sha256Hex } from "../../src/util/lp";

const NOW = Date.UTC(2026, 11, 8, 10, 0, 0);
const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const CEIL: StandingCeilings = { maxDays: 90, minNotify: "history", usesPerHour: 30 };
const DEVICE_ID = "ppd_" + "A".repeat(42) + "A";

afterEach(() => {
  vi.restoreAllMocks();
});

function unavailable(fn: () => unknown): boolean {
  try {
    fn();
  } catch (e) {
    return isRefusal(e, "unavailable");
  }
  return false;
}

type Raw = Record<string, unknown>;

function deviceMatcher(o: Raw = {}): Raw {
  return {
    callerKind: "device",
    deviceId: DEVICE_ID,
    cwd: { eq: "/home/v/repo" },
    program: { eq: "/usr/local/bin/wrangler" },
    requestLine: { eq: "wrangler deploy" },
    env: [{ name: "CLOUDFLARE_API_TOKEN", ref: "cf-token", field: "password" }],
    passEnv: [],
    conditions: [],
    ...o,
  };
}

function providerMatcher(o: Raw = {}): Raw {
  return {
    callerKind: "provider",
    deployment: "codemode",
    principal: "victor@example.com",
    capability: { eq: "gmail.send" },
    targetKind: "mailbox",
    targetValue: { eq: "victor@example.com" },
    ...o,
  };
}

function configured(o: Raw = {}, limits: Raw = {}): Raw {
  return {
    kind: "configured",
    matcher: deviceMatcher(),
    life: { days: 7 },
    limits: { usesPerHour: 10, notify: "push", ...limits },
    ...o,
  };
}

function timed(o: Raw = {}, limits: Raw = {}): Raw {
  return {
    kind: "timed",
    matcher: deviceMatcher(),
    life: { minutes: 60 },
    limits: { usesPerHour: 30, notify: "push", ...limits },
    ...o,
  };
}

function refused(raw: unknown, ceilings: StandingCeilings = CEIL, now = NOW): boolean {
  try {
    validateSpec(raw, ceilings, now);
  } catch (e) {
    return isRefusal(e, "invalid_request");
  }
  return false;
}

function ok(raw: unknown, ceilings: StandingCeilings = CEIL, now = NOW): StandingSpec {
  return validateSpec(raw, ceilings, now);
}

function isDeepFrozen(v: unknown): boolean {
  if (v === null || typeof v !== "object") return true;
  return Object.isFrozen(v) && Object.values(v).every(isDeepFrozen);
}

describe("eq (§3.4)", () => {
  it("eq compares bytes exactly", () => {
    const m = { eq: "café /tmp" };
    expect(eqMatches(m, "café /tmp")).toBe(true);
    // the same text, another normalisation (NFD), case, or white space is another value
    expect(eqMatches(m, "café /tmp")).toBe(false);
    expect(eqMatches(m, "Café /tmp")).toBe(false);
    expect(eqMatches(m, "café /tmp ")).toBe(false);
    expect(eqMatches(m, "café  /tmp")).toBe(false);
    expect(eqMatches(m, "café /tm")).toBe(false);
    for (const s of [undefined, null, 1, {}, ["café /tmp"]]) expect(eqMatches(m, s)).toBe(false);
    // a lone surrogate never equals a well-formed eq (UTF-8 would map both to U+FFFD)
    expect(eqMatches({ eq: "a�" }, "a\uD800")).toBe(false);
    // validation keeps eq byte-exact: no trimming, folding or normalising
    const spec = ok(configured({ matcher: deviceMatcher({ requestLine: { eq: " wrangler  deploý " } }) }));
    expect((spec.matcher as { requestLine: { eq: string } }).requestLine.eq).toBe(" wrangler  deploý ");
    const nfc = ok(configured({ matcher: deviceMatcher({ cwd: { eq: "/home/v/café" } }) }));
    const nfd = ok(configured({ matcher: deviceMatcher({ cwd: { eq: "/home/v/café" } }) }));
    expect(canonicalSpec(nfc)).not.toBe(canonicalSpec(nfd));
  });
});

describe("validateSpec: patterns and caps (S8, §3.4)", () => {
  it("invalid or over-long patterns are refused at validation", () => {
    const withRe = (re: unknown) => configured({ matcher: deviceMatcher({ requestLine: { re } }) });
    expect(refused(withRe("wrangler deploy( --env [a-z]+)?"))).toBe(false);
    // a class is one instruction however long: this tests the 512-unit text cap alone
    expect(refused(withRe("[" + "a".repeat(510) + "]"))).toBe(false);
    for (const re of ["a".repeat(513), "(", "a)|(b", "(?i)wrangler", "(?s).*", "", "\uD800", 1, null]) {
      expect(refused(withRe(re))).toBe(true);
    }
    // a condition's pattern is held to the same rules
    const cond = (re: unknown) => configured({ matcher: deviceMatcher({ conditions: [{ label: "git tree", re }] }) });
    expect(refused(cond("clean|dirty"))).toBe(false);
    for (const re of ["(", "a".repeat(513), "(?m)^clean$"]) expect(refused(cond(re))).toBe(true);
    // and a provider's fields
    const prov = (o: Raw) => configured({ matcher: providerMatcher(o) });
    expect(refused(prov({ capability: { re: "gmail\\.(send|draft)" }, targetValue: { re: "[^@]+@example\\.com" } }))).toBe(false);
    expect(refused(prov({ capability: { re: "gmail.(" } }))).toBe(true);
    expect(refused(prov({ release: { ref: { re: "cf-.*)|(.*" } } }))).toBe(true);
  });

  it("field values: 1..1024 UTF-16 units, well-formed", () => {
    expect(FIELD_MAX_UNITS).toBe(1024);
    expect(FIELD_MAX_UNITS).toBe(INPUT_MAX_UNITS);
    const eq = (v: unknown) => configured({ matcher: deviceMatcher({ cwd: { eq: v } }) });
    expect(refused(eq("/" + "a".repeat(1023)))).toBe(false);
    expect(refused(eq("/" + "a".repeat(1024)))).toBe(true);
    for (const v of ["", "/a\uD800", "/\uDC00", 1, null, ["/a"], { eq: "/a" }]) expect(refused(eq(v))).toBe(true);
  });

  it("a field matcher is exactly one of {eq} or {re}", () => {
    const m = (v: unknown) => configured({ matcher: deviceMatcher({ program: v }) });
    for (const v of [{}, { eq: "/a", re: "/a" }, { eq: "/a", x: 1 }, { value: "/a" }, "/a", ["/a"], null, { eq: undefined }]) {
      expect(refused(m(v))).toBe(true);
    }
  });

  it("caps: conditions ≤ 8, env ≤ 25, passEnv ≤ 16", () => {
    expect(CONDITIONS_MAX).toBe(8);
    expect(ENV_MAX).toBe(25);
    const conds = (n: number) => Array.from({ length: n }, (_, i) => ({ label: `p${i} fact`, re: "x" }));
    expect(refused(configured({ matcher: deviceMatcher({ conditions: conds(8) }) }))).toBe(false);
    expect(refused(configured({ matcher: deviceMatcher({ conditions: conds(9) }) }))).toBe(true);
    const env = (n: number) => Array.from({ length: n }, (_, i) => ({ name: `V${i}`, ref: "r", field: "f" }));
    expect(refused(configured({ matcher: deviceMatcher({ env: env(25) }) }))).toBe(false);
    expect(refused(configured({ matcher: deviceMatcher({ env: env(26) }) }))).toBe(true);
    expect(refused(configured({ matcher: deviceMatcher({ env: [] }) }))).toBe(true);
    const pass = (n: number) => Array.from({ length: n }, (_, i) => `P${i}`);
    expect(refused(configured({ matcher: deviceMatcher({ passEnv: pass(16) }) }))).toBe(false);
    expect(refused(configured({ matcher: deviceMatcher({ passEnv: pass(17) }) }))).toBe(true);
  });
});

describe("validateSpec: strict shape", () => {
  it("unknown keys refused", () => {
    // at every level: top, matcher, field matcher, env entry, condition, release, life, limits, window
    const cases: Raw[] = [
      configured({ extra: 1 }),
      configured({ notAfter: NOW + DAY }),
      configured({ matcher: deviceMatcher({ argv: ["wrangler"] }) }),
      configured({ matcher: deviceMatcher({ recipientKey: "x" }) }),
      configured({ matcher: deviceMatcher({ cwd: { eq: "/a", flags: "i" } }) }),
      configured({ matcher: deviceMatcher({ requestLine: { re: "a", flags: "" } }) }),
      configured({ matcher: deviceMatcher({ env: [{ name: "A", ref: "r", field: "f", extra: 1 }] }) }),
      configured({ matcher: deviceMatcher({ conditions: [{ label: "git tree", re: "clean", extra: 1 }] }) }),
      configured({ matcher: providerMatcher({ sessionRef: "0123456789abcdef" }) }),
      configured({ matcher: providerMatcher({ release: { ref: { eq: "r" }, extra: 1 } }) }),
      configured({ life: { days: 7, hours: 1 } }),
      configured({}, { extra: 1 }),
      configured({}, { usesPerHour: 10, notify: "push", notAfter: NOW + DAY }),
      configured({}, { window: { start: "09:00", end: "17:00", tz: "UTC", extra: 1 } }),
      // the other caller kind's members
      configured({ matcher: deviceMatcher({ capability: { eq: "x" } }) }),
      configured({ matcher: providerMatcher({ deviceId: DEVICE_ID }) }),
    ];
    for (const c of cases) expect(refused(c)).toBe(true);
    // prototype keys as own members (what JSON.parse makes) are unknown keys too
    for (const text of [
      `{"__proto__":{"x":1},"kind":"configured","matcher":${JSON.stringify(deviceMatcher())},"life":{"days":7},"limits":{"usesPerHour":10,"notify":"push"}}`,
      `{"kind":"configured","matcher":${JSON.stringify(deviceMatcher())},"life":{"days":7},"limits":{"usesPerHour":10,"notify":"push","__proto__":{"maxUses":1}}}`,
      `{"kind":"configured","matcher":${JSON.stringify(deviceMatcher({ cwd: JSON.parse('{"eq":"/a","__proto__":{}}') }))},"life":{"days":7},"limits":{"usesPerHour":10,"notify":"push"}}`,
      `{"constructor":{},"kind":"configured","matcher":${JSON.stringify(deviceMatcher())},"life":{"days":7},"limits":{"usesPerHour":10,"notify":"push"}}`,
    ]) {
      expect(refused(JSON.parse(text))).toBe(true);
    }
  });

  it("missing required members are refused", () => {
    for (const k of ["kind", "matcher", "life", "limits"]) {
      const c = configured();
      delete c[k];
      expect(refused(c)).toBe(true);
    }
    for (const k of ["callerKind", "deviceId", "cwd", "program", "requestLine", "env", "passEnv", "conditions"]) {
      const m = deviceMatcher();
      delete m[k];
      expect(refused(configured({ matcher: m }))).toBe(true);
    }
    for (const k of ["callerKind", "deployment", "principal", "capability", "targetKind", "targetValue"]) {
      const m = providerMatcher();
      delete m[k];
      expect(refused(configured({ matcher: m }))).toBe(true);
    }
    expect(refused(configured({}, { usesPerHour: undefined }))).toBe(true);
    expect(refused(configured({}, { notify: undefined }))).toBe(true);
  });

  it("wrong types and arrays for objects are refused, at every level", () => {
    const cases: unknown[] = [
      null,
      [],
      "spec",
      [configured()],
      configured({ kind: "standing" }),
      configured({ matcher: [deviceMatcher()] }),
      configured({ matcher: deviceMatcher({ callerKind: "browser" }) }),
      configured({ matcher: deviceMatcher({ deviceId: "ppd_short" }) }),
      configured({ matcher: deviceMatcher({ env: { 0: { name: "A", ref: "r", field: "f" }, length: 1 } }) }),
      configured({ matcher: deviceMatcher({ env: [["A", "r", "f"]] }) }),
      configured({ matcher: deviceMatcher({ passEnv: "HOME" }) }),
      configured({ matcher: deviceMatcher({ conditions: {} }) }),
      configured({ matcher: providerMatcher({ release: null }) }),
      configured({ matcher: providerMatcher({ release: [] }) }),
      configured({ matcher: providerMatcher({ category: 1 }) }),
      configured({ life: [7] }),
      configured({ life: { days: "7" } }),
      configured({}, { usesPerHour: "10" }),
      configured({}, { usesPerHour: 10.5 }),
      configured({}, { maxUses: null }),
      configured({}, { notBefore: "2026-12-09T00:00:00Z" }),
      configured({}, { window: [] }),
      configured({}, { window: { start: "09:00", end: "17:00", tz: "UTC", days: "Mon" } }),
      // a class instance is not a plain record
      Object.assign(new (class Spec {})(), configured()),
    ];
    for (const c of cases) expect(refused(c)).toBe(true);
  });

  it("device grammar: env names, refs, fields, versions, passEnv as in the binding", () => {
    const env = (e: unknown[]) => configured({ matcher: deviceMatcher({ env: e }) });
    expect(refused(env([{ name: "A", ref: "r.1~x", field: "pass word", version: "v1.2" }]))).toBe(false);
    for (const e of [
      { name: "1A", ref: "r", field: "f" },
      { name: "PATH", ref: "r", field: "f" },
      { name: "LD_PRELOAD", ref: "r", field: "f" },
      { name: "A", ref: "..", field: "f" },
      { name: "A", ref: "r/x", field: "f" },
      { name: "A", ref: "r", field: "a/b" },
      { name: "A", ref: "r", field: "" },
      { name: "A", ref: "r", field: "f", version: "" },
      { name: "A", ref: "r", field: "f", version: "v 1" },
      { name: "A", ref: "r", field: "f", version: null },
    ]) {
      expect(refused(env([e]))).toBe(true);
    }
    const pass = (p: unknown[]) => configured({ matcher: deviceMatcher({ passEnv: p }) });
    expect(refused(pass(["NODE_ENV"]))).toBe(false);
    for (const p of [["PATH"], ["HOME"], ["LC_ALL"], ["1X"], ["CLOUDFLARE_API_TOKEN"], [1]]) expect(refused(pass(p))).toBe(true);
    // condition labels as a collected provider's fact labels
    const cond = (label: unknown) => configured({ matcher: deviceMatcher({ conditions: [{ label, re: "x" }] }) });
    expect(refused(cond("git tree"))).toBe(false);
    for (const l of ["tree", "Git tree", "git  tree", "git tree ", "git", "program path", "x".repeat(41), "git\ttree", 1]) {
      expect(refused(cond(l))).toBe(true);
    }
  });

  it("duplicates in sets are refused: env names, passEnv, condition labels, days", () => {
    const e = { name: "A", ref: "r", field: "f" };
    expect(refused(configured({ matcher: deviceMatcher({ env: [e, { ...e, ref: "s" }] }) }))).toBe(true);
    expect(refused(configured({ matcher: deviceMatcher({ passEnv: ["X", "X"] }) }))).toBe(true);
    // a name both in env and passEnv
    expect(refused(configured({ matcher: deviceMatcher({ env: [e], passEnv: ["A"] }) }))).toBe(true);
    const c = { label: "git tree", re: "clean" };
    expect(refused(configured({ matcher: deviceMatcher({ conditions: [c, { ...c, re: "dirty" }] }) }))).toBe(true);
    const w = (days: unknown) => configured({}, { window: { start: "09:00", end: "17:00", tz: "UTC", days } });
    expect(refused(w(["Mon", "Mon"]))).toBe(true);
    expect(refused(w([]))).toBe(true);
    expect(refused(w(["Mon", "Funday"]))).toBe(true);
    expect(refused(w(["mon"]))).toBe(true);
    expect(refused(w(["Mon", "Sun"]))).toBe(false);
  });

  it("provider grammar", () => {
    const p = (o: Raw) => configured({ matcher: providerMatcher(o) });
    expect(refused(p({ category: "email", release: { ref: { eq: "cf:token" }, version: "3" } }))).toBe(false);
    for (const o of [
      { deployment: "Codemode" },
      { deployment: "pp-device" }, // the device path's reserved deployment is never a provider spec
      { deployment: "" },
      { principal: "" },
      { principal: "x".repeat(257) },
      { targetKind: "x".repeat(33) },
      { targetKind: "" },
      { category: "" },
      { category: "x".repeat(65) },
      { release: { ref: { eq: "r" }, version: "" } },
      { release: { ref: { eq: "r" }, version: "a b" } },
      { release: {} },
    ]) {
      expect(refused(p(o))).toBe(true);
    }
  });

  it("returns a fresh, deeply frozen spec with sets in canonical order, and leaves the input alone", () => {
    const raw = configured({
      matcher: deviceMatcher({
        env: [
          { name: "B", ref: "r", field: "f" },
          { name: "A", ref: "r", field: "f", version: "2" },
        ],
        passEnv: ["Z_VAR", "A_VAR"],
        conditions: [
          { label: "git tree", re: "clean" },
          { label: "git commit", re: "[0-9a-f]{40}" },
        ],
      }),
    }, { window: { start: "22:00", end: "02:00", tz: "Australia/Sydney", days: ["Fri", "Mon"] } });
    const before = JSON.stringify(raw);
    const spec = ok(raw);
    expect(JSON.stringify(raw)).toBe(before);
    expect(spec).not.toBe(raw);
    expect(isDeepFrozen(spec)).toBe(true);
    const m = spec.matcher as DeviceMatcher;
    expect(m.env.map((e) => e.name)).toEqual(["A", "B"]);
    expect(m.passEnv).toEqual(["A_VAR", "Z_VAR"]);
    expect(m.conditions.map((c) => c.label)).toEqual(["git commit", "git tree"]);
    expect(spec.limits.window?.days).toEqual(["Mon", "Fri"]);
    expect(Object.getPrototypeOf(spec)).toBe(Object.prototype);
  });

  it("reads each member once and ignores inherited members (prototype pollution)", () => {
    const proto = Object.prototype as Record<string, unknown>;
    try {
      proto.maxUses = 1;
      proto.window = { start: "09:00", end: "10:00", tz: "UTC" };
      proto.release = { ref: { eq: "r" } };
      proto.version = "9";
      const spec = ok(configured({ matcher: providerMatcher() }));
      expect(Object.hasOwn(spec.limits, "maxUses")).toBe(false);
      expect(Object.hasOwn(spec.limits, "window")).toBe(false);
      expect(Object.hasOwn(spec.matcher, "release")).toBe(false);
      const d = ok(configured());
      expect(Object.hasOwn((d.matcher as DeviceMatcher).env[0]!, "version")).toBe(false);
    } finally {
      delete proto.maxUses;
      delete proto.window;
      delete proto.release;
      delete proto.version;
    }
    // a getter that answers differently on each read cannot pass one value to the check and keep another
    let reads = 0;
    const limits = {
      notify: "push",
      get usesPerHour() {
        reads++;
        return reads === 1 ? 10 : 10_000;
      },
    };
    const spec = ok({ ...configured(), limits });
    expect(spec.limits.usesPerHour).toBe(10);
  });

  it("parseStoredSpec checks shape alone; validateSpec adds the ceilings and the clock", () => {
    // parseStoredSpec: a stored spec read back, whatever today's ceilings and clock
    const raw = configured({ life: { days: 90 } }, { usesPerHour: 3600, notify: "history", notBefore: NOW - 10 * DAY });
    expect(() => parseStoredSpec(raw)).not.toThrow();
    expect(refused(raw)).toBe(true);
    // and it still refuses what no ceiling allows
    expect(() => parseStoredSpec(configured({ life: { days: 91 } }))).toThrow();
    expect(() => parseStoredSpec(configured({}, { usesPerHour: 3601 }))).toThrow();
    expect(() => parseStoredSpec(configured({ extra: 1 }))).toThrow();
    expect(isDeepFrozen(parseStoredSpec(raw))).toBe(true);
  });
});

describe("validateSpec: kinds and life (S3)", () => {
  it("a timed spec with a `re` is refused", () => {
    expect(refused(timed())).toBe(false);
    expect(refused(timed({ matcher: deviceMatcher({ requestLine: { re: "wrangler deploy" } }) }))).toBe(true);
    expect(refused(timed({ matcher: deviceMatcher({ cwd: { re: "/home/.*" } }) }))).toBe(true);
    expect(refused(timed({ matcher: providerMatcher({ targetValue: { re: "x" } }) }))).toBe(true);
    expect(refused(timed({ matcher: providerMatcher({ release: { ref: { re: "r" } } }) }))).toBe(true);
    expect(refused(timed({ matcher: providerMatcher({ release: { ref: { eq: "r" } } }) }))).toBe(false);
  });

  it("a timed spec's only condition is the git-clean checkbox (S9)", () => {
    expect(refused(timed({ matcher: deviceMatcher({ conditions: [{ label: "git tree", re: "clean" }] }) }))).toBe(false);
    expect(refused(timed({ matcher: deviceMatcher({ conditions: [{ label: "git tree", re: "clean|dirty" }] }) }))).toBe(true);
    expect(refused(timed({ matcher: deviceMatcher({ conditions: [{ label: "git commit", re: "abc" }] }) }))).toBe(true);
  });

  it("timed life is one of the presets; configured life is 1..90 whole days", () => {
    expect(TIMED_PRESET_MINUTES).toEqual([15, 60, 240, 720, 1440]);
    for (const minutes of TIMED_PRESET_MINUTES) expect(refused(timed({ life: { minutes } }))).toBe(false);
    for (const minutes of [0, 1, 30, 120, 1441, 15.5, "60"]) expect(refused(timed({ life: { minutes } }))).toBe(true);
    expect(refused(timed({ life: { days: 1 } }))).toBe(true);
    for (const days of [1, 45, 90]) expect(refused(configured({ life: { days } }))).toBe(false);
    for (const days of [0, 91, 1.5, -1]) expect(refused(configured({ life: { days } }))).toBe(true);
    expect(refused(configured({ life: { minutes: 60 } }))).toBe(true);
  });

  it("notAfterOf: configured from creation; timed from notBefore when set", () => {
    expect(notAfterOf(ok(configured({ life: { days: 7 } })), NOW)).toBe(NOW + 7 * DAY);
    expect(notAfterOf(ok(configured({ life: { days: 7 } }, { notBefore: NOW + DAY })), NOW)).toBe(NOW + 7 * DAY);
    expect(notAfterOf(ok(timed({ life: { minutes: 60 } })), NOW)).toBe(NOW + HOUR);
    expect(notAfterOf(ok(timed({ life: { minutes: 60 } }, { notBefore: NOW + 2 * HOUR })), NOW)).toBe(NOW + 3 * HOUR);
  });
});

describe("validateSpec: narrowing controls against the ceilings (S6, S12, S13)", () => {
  it("validation refuses `usesPerHour` above the ceiling, `maxUses` outside 1..10 000, `notify` below the tenant minimum, a `notBefore`-to-`notAfter` span from creation above `maxDays`, `start` = `end`, `minIntervalSeconds` outside 1..86 400", () => {
    // usesPerHour: 1..ceiling
    expect(refused(configured({}, { usesPerHour: 30 }))).toBe(false);
    expect(refused(configured({}, { usesPerHour: 1 }))).toBe(false);
    for (const u of [31, 0, -1, 3600]) expect(refused(configured({}, { usesPerHour: u }))).toBe(true);
    expect(refused(configured({}, { usesPerHour: 5 }), { ...CEIL, usesPerHour: 4 })).toBe(true);
    // maxUses: 1..10 000, or absent (unlimited)
    expect(MAX_USES_MAX).toBe(10_000);
    for (const n of [1, 10_000]) expect(refused(configured({}, { maxUses: n }))).toBe(false);
    for (const n of [0, 10_001, -5, 2.5, Infinity, NaN]) expect(refused(configured({}, { maxUses: n }))).toBe(true);
    // notify: at least the tenant minimum
    const digestMin: StandingCeilings = { ...CEIL, minNotify: "digest" };
    expect(refused(configured({}, { notify: "history" }), digestMin)).toBe(true);
    expect(refused(configured({}, { notify: "digest" }), digestMin)).toBe(false);
    expect(refused(configured({}, { notify: "push" }), digestMin)).toBe(false);
    expect(refused(configured({}, { notify: "loud" }))).toBe(true);
    expect(refused(configured({}, { notify: "push" }), { ...CEIL, minNotify: "push" })).toBe(false);
    expect(refused(configured({}, { notify: "digest" }), { ...CEIL, minNotify: "push" })).toBe(true);
    // the span from creation to notAfter: configured days above maxDays
    const ten: StandingCeilings = { ...CEIL, maxDays: 10 };
    expect(refused(configured({ life: { days: 10 } }), ten)).toBe(false);
    expect(refused(configured({ life: { days: 11 } }), ten)).toBe(true);
    // timed: a notBefore pushes notAfter out; the whole span from creation must fit
    const one: StandingCeilings = { ...CEIL, maxDays: 1 };
    expect(refused(timed({ life: { minutes: 1440 } }), one)).toBe(false);
    expect(refused(timed({ life: { minutes: 60 } }, { notBefore: NOW + 23 * HOUR }), one)).toBe(false);
    expect(refused(timed({ life: { minutes: 60 } }, { notBefore: NOW + 23 * HOUR + 1 }), one)).toBe(true);
    expect(refused(timed({ life: { minutes: 1440 } }, { notBefore: NOW + MIN }), one)).toBe(true);
    // notBefore must fall inside the life
    expect(refused(configured({ life: { days: 7 } }, { notBefore: NOW + 7 * DAY - 1 }))).toBe(false);
    expect(refused(configured({ life: { days: 7 } }, { notBefore: NOW + 7 * DAY }))).toBe(true);
    // window: start ≠ end, HH:MM grammar
    const win = (start: unknown, end: unknown) => configured({}, { window: { start, end, tz: "UTC" } });
    expect(refused(win("09:00", "17:00"))).toBe(false);
    expect(refused(win("22:00", "02:00"))).toBe(false);
    expect(refused(win("00:00", "23:59"))).toBe(false);
    expect(refused(win("09:00", "09:00"))).toBe(true);
    for (const t of ["9:00", "24:00", "09:60", "09:00:00", "0900", " 09:00", "09:0", "", 900, "１９:００"]) {
      expect(refused(win(t, "17:00"))).toBe(true);
    }
    // minIntervalSeconds: 1..86 400
    for (const s of [1, 86_400]) expect(refused(configured({}, { minIntervalSeconds: s }))).toBe(false);
    for (const s of [0, 86_401, 1.5, -1]) expect(refused(configured({}, { minIntervalSeconds: s }))).toBe(true);
  });

  it("notBefore: from now (less a small slack for the ceremony) to the end of the life", () => {
    expect(NOT_BEFORE_PAST_SLACK_SECONDS).toBe(300);
    expect(refused(configured({}, { notBefore: NOW - 300_000 }))).toBe(false);
    expect(refused(configured({}, { notBefore: NOW - 300_001 }))).toBe(true);
    expect(refused(configured({}, { notBefore: -1 }))).toBe(true);
    expect(refused(configured({}, { notBefore: Number.MAX_SAFE_INTEGER + 2 }))).toBe(true);
    expect(refused(configured({}, { notBefore: NOW + 0.5 }))).toBe(true);
  });

  it("an unknown `tz` is refused", () => {
    const tz = (z: unknown) => configured({}, { window: { start: "09:00", end: "17:00", tz: z } });
    for (const z of ["Australia/Sydney", "America/New_York", "UTC", "Europe/London"]) expect(refused(tz(z))).toBe(false);
    // links and aliases are kept as posted: browsers and the server disagree on which is canonical
    expect(refused(tz("Europe/Kyiv")) && refused(tz("Europe/Kiev"))).toBe(false);
    expect(refused(tz("Asia/Kolkata")) && refused(tz("Asia/Calcutta"))).toBe(false);
    // offsets (no DST, not a zone a picker offers) and spellings that differ from the zone only by case
    for (const z of ["+10", "-0330", "+00", "+1000", "0", "10", "utc", "Utc", "australia/sydney", "AUSTRALIA/SYDNEY", "america/new_york"]) {
      expect(refused(tz(z))).toBe(true);
    }
    // and a stored spec read back is held to the same rule
    expect(() => parseStoredSpec(tz("+10"))).toThrow();
    for (const z of ["Mars/Olympus_Mons", "Australia/Sydny", "", "x".repeat(65), "Australia/Sydney\u0000", 10, null, "../../etc"]) {
      expect(refused(tz(z))).toBe(true);
    }
  });

  it("the ceilings and the clock are checked too: bad ones refuse every spec (fail closed)", () => {
    for (const c of [
      { ...CEIL, maxDays: 0 },
      { ...CEIL, maxDays: 91 },
      { ...CEIL, maxDays: NaN },
      { ...CEIL, usesPerHour: 0 },
      { ...CEIL, usesPerHour: 3601 },
      { ...CEIL, minNotify: "loud" },
      null,
    ]) {
      expect(() => validateSpec(configured(), c as StandingCeilings, NOW)).toThrow();
    }
    for (const now of [NaN, -1, 1.5, Infinity]) expect(() => validateSpec(configured(), CEIL, now)).toThrow();
  });
});

describe("canonical encoding and digest (§3.4)", () => {
  it("spec digest is stable across key order", async () => {
    const a = configured();
    const reordered = {
      limits: { notify: "push", usesPerHour: 10 },
      life: { days: 7 },
      matcher: Object.fromEntries(Object.entries(deviceMatcher()).reverse()),
      kind: "configured",
    };
    expect(canonicalSpec(ok(a))).toBe(canonicalSpec(ok(reordered)));
    expect(await specDigest(ok(a))).toBe(await specDigest(ok(reordered)));
    // and across the order of a set's members
    const e1 = { name: "A", ref: "r", field: "f" };
    const e2 = { name: "B", ref: "r", field: "f" };
    const s1 = ok(configured({ matcher: deviceMatcher({ env: [e1, e2], passEnv: ["X", "Y"] }) }, { window: { start: "09:00", end: "17:00", tz: "UTC", days: ["Tue", "Mon"] } }));
    const s2 = ok(configured({ matcher: deviceMatcher({ env: [e2, e1], passEnv: ["Y", "X"] }) }, { window: { tz: "UTC", days: ["Mon", "Tue"], end: "17:00", start: "09:00" } }));
    expect(await specDigest(s1)).toBe(await specDigest(s2));
  });

  it("the digest is hex SHA-256 of LP(domain) ‖ LP(canonical JSON)", async () => {
    expect(SPEC_DIGEST_DOMAIN).toBe("papers-please-standing-spec-v1");
    const spec = ok(configured());
    expect(canonicalSpec(spec)).toBe(canonicalJson(spec));
    const want = await sha256Hex(lp("papers-please-standing-spec-v1"), lp(canonicalJson(spec)));
    expect(await specDigest(spec)).toBe(want);
    expect(await specDigest(spec)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("known answers: one device spec and one provider spec", async () => {
    const device = ok(configured());
    expect(canonicalSpec(device)).toBe(
      `{"kind":"configured","life":{"days":7},"limits":{"notify":"push","usesPerHour":10},"matcher":{"callerKind":"device","conditions":[],"cwd":{"eq":"/home/v/repo"},"deviceId":"${DEVICE_ID}","env":[{"field":"password","name":"CLOUDFLARE_API_TOKEN","ref":"cf-token"}],"passEnv":[],"program":{"eq":"/usr/local/bin/wrangler"},"requestLine":{"eq":"wrangler deploy"}}}`,
    );
    // computed outside this codebase (Node crypto over the literal above)
    expect(await specDigest(device)).toBe("5142d5000fdc607c25d521c04423d0c3756f60ecf90ae2ae07f1bdbb689ccd4f");
    const provider = ok(
      timed({ matcher: providerMatcher({ category: "email", release: { ref: { eq: "cf:token" }, version: "3" } }) }, { maxUses: 5 }),
    );
    expect(canonicalSpec(provider)).toBe(
      `{"kind":"timed","life":{"minutes":60},"limits":{"maxUses":5,"notify":"push","usesPerHour":30},"matcher":{"callerKind":"provider","capability":{"eq":"gmail.send"},"category":"email","deployment":"codemode","principal":"victor@example.com","release":{"ref":{"eq":"cf:token"},"version":"3"},"targetKind":"mailbox","targetValue":{"eq":"victor@example.com"}}}`,
    );
    expect(await specDigest(provider)).toBe("a3f9821944f4ceda2efc915b8e3b7a00db4983bb498eebc4bdfe2ed681fc2422");
  });

  it("canonicalSpec and specDigest refuse anything that is not a valid spec", async () => {
    expect(unavailable(() => canonicalSpec({ kind: "configured" } as unknown as StandingSpec))).toBe(true);
    await expect(specDigest({ ...ok(configured()), extra: 1 } as unknown as StandingSpec)).rejects.toThrow("papers-please: unavailable");
  });

  it("narrowing controls are in the spec digest: changing `usesPerHour`, `maxUses`, `notify` or a condition changes it", async () => {
    const base = await specDigest(ok(configured({}, { maxUses: 5 })));
    const variants: Raw[] = [
      configured({}, { maxUses: 5, usesPerHour: 9 }),
      configured({}, { maxUses: 6 }),
      configured({}, {}),
      configured({}, { maxUses: 5, notify: "digest" }),
      configured({ matcher: deviceMatcher({ conditions: [{ label: "git tree", re: "clean" }] }) }, { maxUses: 5 }),
      configured({ life: { days: 8 } }, { maxUses: 5 }),
      configured({}, { maxUses: 5, notBefore: NOW + HOUR }),
      configured({}, { maxUses: 5, window: { start: "09:00", end: "17:00", tz: "UTC" } }),
      configured({}, { maxUses: 5, minIntervalSeconds: 60 }),
      configured({ kind: "timed", life: { minutes: 60 } }, { maxUses: 5 }),
    ];
    const seen = new Set([base]);
    for (const v of variants) seen.add(await specDigest(ok(v)));
    expect(seen.size).toBe(variants.length + 1);
    // a condition's pattern, the window's zone and days count too
    const c1 = await specDigest(ok(configured({ matcher: deviceMatcher({ conditions: [{ label: "git tree", re: "clean" }] }) })));
    const c2 = await specDigest(ok(configured({ matcher: deviceMatcher({ conditions: [{ label: "git tree", re: "clean|x" }] }) })));
    expect(c1).not.toBe(c2);
  });

  it("eq and re of the same text, and values that would collide when concatenated, digest differently", async () => {
    const eq = await specDigest(ok(configured({ matcher: deviceMatcher({ requestLine: { eq: "wrangler" } }) })));
    const re = await specDigest(ok(configured({ matcher: deviceMatcher({ requestLine: { re: "wrangler" } }) })));
    expect(eq).not.toBe(re);
    const a = await specDigest(ok(configured({ matcher: deviceMatcher({ cwd: { eq: "/ab" }, program: { eq: "/c" } }) })));
    const b = await specDigest(ok(configured({ matcher: deviceMatcher({ cwd: { eq: "/a" }, program: { eq: "b/c" } }) })));
    expect(a).not.toBe(b);
    const q1 = await specDigest(ok(configured({ matcher: deviceMatcher({ requestLine: { eq: 'a","b' } }) })));
    const q2 = await specDigest(ok(configured({ matcher: deviceMatcher({ requestLine: { eq: "a\\\",\\\"b" } }) })));
    expect(q1).not.toBe(q2);
  });
});

describe("effectiveLimits and timedPresets (S6, S7, S12)", () => {
  it("effectiveLimits takes the stricter of row and ceiling, and the louder notify", () => {
    const spec = ok(configured({}, { usesPerHour: 20, notify: "digest", maxUses: 7, minIntervalSeconds: 30 }));
    expect(effectiveLimits(spec, CEIL)).toEqual({ usesPerHour: 20, maxUses: 7, notify: "digest", minIntervalSeconds: 30 });
    // ceiling lowered below the row
    expect(effectiveLimits(spec, { ...CEIL, usesPerHour: 5 }).usesPerHour).toBe(5);
    // tenant minimum raised above the row: the louder wins
    expect(effectiveLimits(spec, { ...CEIL, minNotify: "push" }).notify).toBe("push");
    // row louder than the minimum is kept
    expect(effectiveLimits(ok(configured({}, { notify: "push" })), CEIL).notify).toBe("push");
    // absent controls are null
    expect(effectiveLimits(ok(configured()), CEIL)).toEqual({ usesPerHour: 10, maxUses: null, notify: "push", minIntervalSeconds: null });
    expect(Object.isFrozen(effectiveLimits(spec, CEIL))).toBe(true);
    // bad ceilings throw (the caller decides nothing)
    expect(() => effectiveLimits(spec, { ...CEIL, usesPerHour: 0 })).toThrow();
    expect(() => effectiveLimits(spec, { ...CEIL, minNotify: "silent" as "push" })).toThrow();
  });

  it("timedPresets hides presets above maxDays", () => {
    expect(timedPresets(CEIL)).toEqual([15, 60, 240, 720, 1440]);
    expect(timedPresets({ ...CEIL, maxDays: 1 })).toEqual([15, 60, 240, 720, 1440]);
    // a later start leaves less of maxDays for the preset
    expect(timedPresets({ ...CEIL, maxDays: 1 }, 12 * 3600)).toEqual([15, 60, 240, 720]);
    expect(timedPresets({ ...CEIL, maxDays: 1 }, 23 * 3600 + 30 * 60)).toEqual([15]);
    expect(timedPresets({ ...CEIL, maxDays: 1 }, 24 * 3600)).toEqual([]);
    expect(timedPresets({ ...CEIL, maxDays: 2 }, 24 * 3600)).toEqual([15, 60, 240, 720, 1440]);
    // bad ceilings or offsets offer nothing (fail closed)
    expect(timedPresets({ ...CEIL, maxDays: 0 })).toEqual([]);
    expect(timedPresets({ ...CEIL, maxDays: NaN })).toEqual([]);
    expect(timedPresets(null as unknown as StandingCeilings)).toEqual([]);
    expect(timedPresets(CEIL, -1)).toEqual([]);
    expect(timedPresets(CEIL, NaN)).toEqual([]);
    expect(Object.isFrozen(timedPresets(CEIL))).toBe(true);
  });
});

describe("only parsed specs are trusted (SA1)", () => {
  /** What JSON.parse of a damaged stored row gives: a spec-shaped object that was never parsed. */
  function damaged(limits: Raw | undefined, life: Raw = { days: 7 }, kind = "configured"): StandingSpec {
    const raw: Raw = { kind, matcher: deviceMatcher(), life };
    if (limits !== undefined) raw.limits = limits;
    return JSON.parse(JSON.stringify(raw)) as StandingSpec;
  }

  it("effectiveLimits, notAfterOf, canonicalSpec and specDigest throw `unavailable` for a spec that was not parsed", async () => {
    const cases: StandingSpec[] = [
      damaged({ notify: "push" }), // usesPerHour missing
      damaged({ usesPerHour: NaN, notify: "push" }),
      damaged({ usesPerHour: -1, notify: "push" }),
      damaged({ usesPerHour: 0, notify: "push" }),
      damaged({ usesPerHour: 10, notify: "push", maxUses: "3" }),
      damaged({ usesPerHour: 10, notify: "push", minIntervalSeconds: 1e9 }),
      damaged(undefined), // limits missing
      damaged({ usesPerHour: 10, notify: "push" }, {}, "timed"), // timed without minutes
      // even a perfectly shaped copy of a parsed spec is not the parsed spec
      JSON.parse(JSON.stringify(ok(configured()))) as StandingSpec,
      { ...ok(configured()) },
      null as unknown as StandingSpec,
    ];
    for (const spec of cases) {
      expect(unavailable(() => effectiveLimits(spec, CEIL))).toBe(true);
      expect(unavailable(() => notAfterOf(spec, NOW))).toBe(true);
      expect(unavailable(() => canonicalSpec(spec))).toBe(true);
      await expect(specDigest(spec)).rejects.toThrow("papers-please: unavailable");
    }
  });

  it("notAfterOf throws `unavailable` unless createdAt is a safe integer >= 0", () => {
    const spec = ok(configured());
    for (const t of [NaN, "5", -1, 1.5, Infinity, -Infinity, undefined, null, Number.MAX_SAFE_INTEGER + 2]) {
      expect(unavailable(() => notAfterOf(spec, t as number))).toBe(true);
    }
    expect(notAfterOf(spec, 0)).toBe(7 * DAY);
  });

  it("validateSpec throws `unavailable` for a clock that is not a safe integer >= 0", () => {
    for (const now of [NaN, "5", -1, 1.5, Infinity, undefined, null]) {
      expect(unavailable(() => validateSpec(configured(), CEIL, now as number))).toBe(true);
    }
  });

  it("a spec from parseStoredSpec or validateSpec is accepted by all four", async () => {
    const stored = parseStoredSpec(JSON.parse(canonicalSpec(ok(configured()))));
    for (const spec of [stored, ok(configured())]) {
      expect(effectiveLimits(spec, CEIL).usesPerHour).toBe(10);
      expect(notAfterOf(spec, NOW)).toBe(NOW + 7 * DAY);
      expect(await specDigest(spec)).toBe(await specDigest(stored));
    }
  });
});

describe("cost: each pattern is compiled once per parse (bare and anchored)", () => {
  it("validation compiles each pattern twice (bare, anchored); encoding a parsed spec compiles nothing", async () => {
    const compile = vi.spyOn(RE2JS, "compile");
    const spec = ok(
      configured({
        matcher: deviceMatcher({
          cwd: { re: "/home/[a-z]+" },
          program: { re: "/usr/(local/)?bin/wrangler" },
          requestLine: { re: "wrangler deploy( --env [a-z]+)?" },
          conditions: [{ label: "git tree", re: "clean" }],
        }),
      }),
    );
    // twice per pattern: the bare pattern alone (the anchoring guard), then the anchored form
    expect(compile).toHaveBeenCalledTimes(8);
    compile.mockClear();
    canonicalSpec(spec);
    await specDigest(spec);
    effectiveLimits(spec, CEIL);
    notAfterOf(spec, NOW);
    expect(compile).not.toHaveBeenCalled();
  });
});

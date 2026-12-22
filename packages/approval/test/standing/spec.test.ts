// SPDX-License-Identifier: BUSL-1.1
import { RE2JS } from "re2js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SITE_TARGET_KIND } from "@papers-please/contract";
import { INPUT_MAX_UNITS } from "../../src/standing/engine";
import {
  CONDITIONS_MAX,
  ENV_MAX,
  FIELD_MAX_UNITS,
  MAX_USES_MAX,
  NOT_BEFORE_PAST_SLACK_SECONDS,
  SET_RE_REFS_MAX,
  SPEC_DIGEST_DOMAIN,
  TIMED_PRESET_MINUTES,
  canonicalSpec,
  effectiveLimits,
  eqMatches,
  notAfterOf,
  parseStoredSpec,
  specDigest,
  specDigestSync,
  timedPresets,
  validateSpec,
  type DeviceMatcher,
  type ProviderMatcher,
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

const SET_ENTRIES: Raw[] = [
  { host: "a.example.com", ref: { eq: "cf:a" } },
  { host: "b.example.com", ref: { eq: "cf:b" }, version: "3" },
];

/** A site release set matcher (SR1): kind site, the site as an `eq` target value, `releases` in byte order. */
function setMatcher(releases: Raw[] = SET_ENTRIES, o: Raw = {}): Raw {
  return providerMatcher({ capability: { eq: "site.signin" }, targetKind: SITE_TARGET_KIND, targetValue: { eq: "example.com" }, releases, ...o });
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

/** Digests of existing device and provider specs, computed by the code before sign specs existed. */
const PINNED_DIGESTS: readonly string[] = [
  "5142d5000fdc607c25d521c04423d0c3756f60ecf90ae2ae07f1bdbb689ccd4f",
  "bebf70fac12a494e9752bef99cfe372388b0e66443f606ed6275a7febe66f2aa",
  "2e0d366c3f269bd30fd398737ccc6c036dacdca300af5157107283d84ce88ff7",
  "cd513eda8988b3a5d2a6d153433e68ede488f6592d0ddaf7c56d5fdfc42fb4e0",
  "a3f9821944f4ceda2efc915b8e3b7a00db4983bb498eebc4bdfe2ed681fc2422",
  "f908e092b62b67cca674acaac72946ef4110c49b884ae4aa55af05afa5eca010",
  "798c301a5902dbf500581a011000bc472b1b44dd75b5ef64635b9bc2e02c3f9f",
];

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

  it("a provider spec with releases validates: site kind, eq site, 2 and 16 entries, eq and re refs, pinned and unpinned versions", () => {
    const two = ok(configured({ matcher: setMatcher() }));
    expect(two.matcher.callerKind).toBe("provider");
    expect((two.matcher as ProviderMatcher).releases).toEqual(SET_ENTRIES);
    expect(isDeepFrozen(two)).toBe(true);
    const sixteen = Array.from({ length: 16 }, (_, i) => ({ host: `h${String(i).padStart(2, "0")}.example.com`, ref: { eq: `cf:${i}` } }));
    expect(refused(configured({ matcher: setMatcher(sixteen) }))).toBe(false);
    // the site itself is a host of its own set; re refs; pinned and unpinned versions
    expect(
      refused(configured({ matcher: setMatcher([{ host: "example.com", ref: { re: "cf:.*" }, version: "7" }, { host: "www.example.com", ref: { re: "[a-z]+" } }]) })),
    ).toBe(false);
    // a timed set spec: every field eq
    expect(refused(timed({ matcher: setMatcher() }))).toBe(false);
    // a registrable domain under a multi-label public suffix
    expect(refused(configured({ matcher: setMatcher([{ host: "a.example.co.uk", ref: { eq: "r1" } }, { host: "b.example.co.uk", ref: { eq: "r2" } }], { targetValue: { eq: "example.co.uk" } }) }))).toBe(false);
    // parseStoredSpec accepts it too (the re-read path)
    expect(() => parseStoredSpec(configured({ matcher: setMatcher() }))).not.toThrow();
  });

  it("a set spec holds at most SET_RE_REFS_MAX (8) re refs (SR14): 8 accepted, 9 refused, on creation and re-read; 16 eq refs accepted", () => {
    expect(SET_RE_REFS_MAX).toBe(8);
    const host = (i: number) => `h${String(i).padStart(2, "0")}.example.com`;
    const withRe = (n: number) => Array.from({ length: 16 }, (_, i) => ({ host: host(i), ref: i < n ? { re: `cf:${i}.*` } : { eq: `cf:${i}` } }));
    expect(refused(configured({ matcher: setMatcher(withRe(8)) }))).toBe(false);
    expect(() => parseStoredSpec(configured({ matcher: setMatcher(withRe(8)) }))).not.toThrow();
    expect(refused(configured({ matcher: setMatcher(withRe(9)) }))).toBe(true);
    let err: unknown;
    try {
      parseStoredSpec(configured({ matcher: setMatcher(withRe(9)) }));
    } catch (e) {
      err = e;
    }
    expect(isRefusal(err, "invalid_request")).toBe(true);
    // 9 re refs in a 9-entry set, too
    expect(refused(configured({ matcher: setMatcher(withRe(9).slice(0, 9)) }))).toBe(true);
    expect(refused(configured({ matcher: setMatcher(withRe(0)) }))).toBe(false);
    expect(() => parseStoredSpec(configured({ matcher: setMatcher(withRe(0)) }))).not.toThrow();
  });

  it("releases is refused: 1 entry, 17 entries, not an array, an entry with an unknown key, a missing host or ref, an own version undefined, a non-string host", () => {
    const e = (i: number) => ({ host: `h${String(i).padStart(2, "0")}.example.com`, ref: { eq: `cf:${i}` } });
    const cases: unknown[] = [
      [e(0)],
      Array.from({ length: 17 }, (_, i) => e(i)),
      [],
      "a.example.com",
      null,
      { 0: e(0), 1: e(1), length: 2 },
      [e(0), { ...e(1), extra: 1 }],
      [e(0), { ref: { eq: "cf:1" } }],
      [e(0), { host: "h01.example.com" }],
      [e(0), { ...e(1), version: undefined }],
      [e(0), { ...e(1), version: 3 }],
      [e(0), { host: 1, ref: { eq: "cf:1" } }],
      [e(0), { host: ["h01.example.com"], ref: { eq: "cf:1" } }],
      [e(0), null],
      [e(0), "h01.example.com"],
      [e(0), { ...e(1), ref: "cf:1" }],
      [e(0), { ...e(1), ref: { eq: "cf:1", re: "cf:1" } }],
    ];
    for (const releases of cases) {
      expect(refused(configured({ matcher: setMatcher(releases as Raw[]) })), JSON.stringify(releases)).toBe(true);
      expect(() => parseStoredSpec(configured({ matcher: setMatcher(releases as Raw[]) })), JSON.stringify(releases)).toThrow();
    }
  });

  it("releases with a target kind other than site is refused; site without releases is refused; release and releases together are refused", () => {
    for (const targetKind of ["host", "Site", "sites", "mailbox"]) {
      expect(refused(configured({ matcher: setMatcher(SET_ENTRIES, { targetKind }) })), targetKind).toBe(true);
    }
    // the site kind without releases: refused on creation and on re-read
    const p = (o: Raw) => configured({ matcher: providerMatcher(o) });
    expect(refused(p({ targetKind: SITE_TARGET_KIND, targetValue: { eq: "example.com" } }))).toBe(true);
    expect(refused(timed({ matcher: providerMatcher({ targetKind: SITE_TARGET_KIND, targetValue: { eq: "example.com" } }) }))).toBe(true);
    expect(refused(p({ targetKind: SITE_TARGET_KIND, targetValue: { eq: "example.com" }, release: { ref: { eq: "cf:a" } } }))).toBe(true);
    // release and releases together
    expect(refused(configured({ matcher: setMatcher(SET_ENTRIES, { release: { ref: { eq: "cf:a" } } }) }))).toBe(true);
    // other kinds, including a near miss of the site kind, are still accepted without releases
    for (const targetKind of ["host", "Site", "sites", "mailbox"]) expect(refused(p({ targetKind })), targetKind).toBe(false);
  });

  it("releases with targetValue re is refused, configured and timed", () => {
    expect(refused(configured({ matcher: setMatcher(SET_ENTRIES, { targetValue: { re: "example\\.com" } }) }))).toBe(true);
    expect(refused(timed({ matcher: setMatcher(SET_ENTRIES, { targetValue: { re: "example\\.com" } }) }))).toBe(true);
  });

  it("a host outside the site, a host on another registrable domain under a public suffix (a.github.io + b.github.io with site github.io), an unnormalised host or site, a single-label site: each refused", () => {
    const pair = (a: string, b: string, site = "example.com") =>
      configured({ matcher: setMatcher([{ host: a, ref: { eq: "r1" } }, { host: b, ref: { eq: "r2" } }], { targetValue: { eq: site } }) });
    expect(refused(pair("a.example.com", "b.example.com"))).toBe(false);
    for (const [a, b, site] of [
      ["a.example.com", "b.example.org", "example.com"], // outside the site
      ["a.example.com", "bexample.com", "example.com"], // not on a label boundary
      ["a.github.io", "b.github.io", "github.io"], // the site is a public suffix: each host is its own registrable domain
      ["a.co.uk", "b.co.uk", "co.uk"],
      ["a.example.com", "B.example.com", "example.com"], // unnormalised host
      ["a.example.com", "b.example.com.", "example.com"],
      ["a.example.com", "b.example.com", "Example.com"], // unnormalised site
      ["a.com", "b.com", "com"], // single-label site
    ] as const) {
      expect(refused(pair(a, b, site)), `${a} ${b} ${site}`).toBe(true);
    }
  });

  it("hosts out of strict byte order or duplicated are refused, never re-sorted", () => {
    const [a, b] = SET_ENTRIES;
    expect(refused(configured({ matcher: setMatcher([b!, a!]) }))).toBe(true);
    expect(refused(configured({ matcher: setMatcher([a!, { ...a!, ref: { eq: "cf:other" } }]) }))).toBe(true);
    expect(refused(configured({ matcher: setMatcher([{ host: "b.example.com", ref: { eq: "r" } }, { host: "1.example.com", ref: { eq: "r" } }]) }))).toBe(true);
    // an accepted spec keeps the given order
    const kept = ok(configured({ matcher: setMatcher([{ host: "1.example.com", ref: { eq: "r1" } }, { host: "b.example.com", ref: { eq: "r2" } }]) }));
    expect(canonicalSpec(kept)).toContain(`"releases":[{"host":"1.example.com","ref":{"eq":"r1"}},{"host":"b.example.com","ref":{"eq":"r2"}}]`);
  });

  it("an eq ref outside the release-ref grammar and a bad version are refused; a timed spec with an re ref is refused; a bad pattern is refused", () => {
    const [a] = SET_ENTRIES;
    const withB = (b: Raw) => configured({ matcher: setMatcher([a!, { host: "b.example.com", ...b }]) });
    for (const b of [
      { ref: { eq: "a b" } },
      { ref: { eq: "a/b" } },
      { ref: { eq: ".." } },
      { ref: { eq: "r".repeat(129) } },
      { ref: { eq: "r" }, version: "" },
      { ref: { eq: "r" }, version: "a b" },
      { ref: { re: "(" } },
      { ref: { re: "" } },
    ]) {
      expect(refused(withB(b)), JSON.stringify(b)).toBe(true);
    }
    expect(refused(withB({ ref: { re: "a b|c/d" } }))).toBe(false); // a pattern is not held to the ref grammar
    expect(refused(timed({ matcher: setMatcher([a!, { host: "b.example.com", ref: { re: "cf:.*" } }]) }))).toBe(true);
  });

  it("canonicalSpec of a releases spec lists entries in order with keys host, ref, version; two specs differing in one host, ref, version or order have different digests", () => {
    const s = ok(configured({ matcher: setMatcher() }));
    expect(canonicalSpec(s)).toContain(`"releases":[{"host":"a.example.com","ref":{"eq":"cf:a"}},{"host":"b.example.com","ref":{"eq":"cf:b"},"version":"3"}]`);
    const variants: Raw[][] = [
      SET_ENTRIES,
      [SET_ENTRIES[0]!, { ...SET_ENTRIES[1]!, host: "c.example.com" }], // one host
      [SET_ENTRIES[0]!, { ...SET_ENTRIES[1]!, ref: { eq: "cf:c" } }], // one ref
      [SET_ENTRIES[0]!, { ...SET_ENTRIES[1]!, ref: { re: "cf:b" } }], // eq and re of the same text
      [SET_ENTRIES[0]!, { ...SET_ENTRIES[1]!, version: "4" }], // one version
      [SET_ENTRIES[0]!, { host: "b.example.com", ref: { eq: "cf:b" } }], // version unpinned
      [{ ...SET_ENTRIES[0]!, ref: { eq: "cf:b" } }, { ...SET_ENTRIES[1]!, ref: { eq: "cf:a" } }], // the refs in the other order
    ];
    const digests = new Set(variants.map((v) => specDigestSync(ok(configured({ matcher: setMatcher(v) })))));
    expect(digests.size).toBe(variants.length);
  });

  it("a stored spec with targetKind site and no releases re-reads as invalid (the damaged-row path)", () => {
    // a row written before release sets: it is read as damaged, never as a spec that could match
    const legacy = configured({ matcher: providerMatcher({ targetKind: SITE_TARGET_KIND, targetValue: { eq: "example.com" } }) });
    let err: unknown;
    try {
      parseStoredSpec(JSON.parse(JSON.stringify(legacy)));
    } catch (e) {
      err = e;
    }
    expect(isRefusal(err, "invalid_request")).toBe(true);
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

  it("digest vectors: specs without releases keep their digest", () => {
    // SR9: pinned from the code before `releases` existed; a spec without it keeps its canonical form and digest
    const timedDevice = ok(timed());
    const withRelease = ok(configured({ matcher: providerMatcher({ release: { ref: { eq: "cf:token" }, version: "3" } }) }));
    const noRelease = ok(configured({ matcher: providerMatcher({ capability: { re: "gmail\\..*" } }) }));
    expect([timedDevice, withRelease, noRelease].map(specDigestSync)).toEqual([
      "bebf70fac12a494e9752bef99cfe372388b0e66443f606ed6275a7febe66f2aa",
      "beae01555665ec76d2b103a62f50c1c7fd3aee2e766b8da37a0318b92e92c516",
      "f908e092b62b67cca674acaac72946ef4110c49b884ae4aa55af05afa5eca010",
    ]);
  });

  it("digest vectors of existing device and provider specs are unchanged by signing specs (pinned before sign existed)", () => {
    const specs = [
      ok(configured()),
      ok(timed()),
      ok(timed({ matcher: deviceMatcher({ conditions: [{ label: "git tree", re: "clean" }] }) })),
      ok(configured({ matcher: deviceMatcher({ cwd: { re: "/home/v/.*" }, passEnv: ["TERM_X"], conditions: [{ label: "git branch", re: "main" }] }) }, { maxUses: 3, minIntervalSeconds: 60 })),
      ok(timed({ matcher: providerMatcher({ category: "email", release: { ref: { eq: "cf:token" }, version: "3" } }) }, { maxUses: 5 })),
      ok(configured({ matcher: providerMatcher({ capability: { re: "gmail\\..*" } }) })),
      ok(configured({ matcher: setMatcher() })),
    ];
    expect(specs.map(specDigestSync)).toEqual(PINNED_DIGESTS);
  });

  it("digest vectors: device specs without masking keep their digest", () => {
    // NM7: pinned from the code before `masking` existed; absent masking adds no key
    const specs = [
      ok(timed()),
      ok(configured({ matcher: deviceMatcher({ cwd: { re: "/home/v/.*" }, program: { re: "/usr/(local/)?bin/wrangler" }, passEnv: ["TERM_X", "EDITOR_X"] }) })),
      ok(configured({ matcher: deviceMatcher({ conditions: [{ label: "git branch", re: "main" }, { label: "git tree", re: "clean" }] }) })),
    ];
    expect(specs.map(specDigestSync)).toEqual([
      "bebf70fac12a494e9752bef99cfe372388b0e66443f606ed6275a7febe66f2aa",
      "74eaf2385004981430dd31125de3ce1e81f1c43d18cf9febb6afcf48633bc6eb",
      "2e67e3aa2a47e555f29fe3d558c1e330b70e30d6ade9691c72f733c8d8d9bde1",
    ]);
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

// ---------------------------------------------------------------------------
// Signing (SB17, SB17a, SB18)

/** A valid OpenSSH SHA-256 fingerprint: `SHA256:`, 42 base64 characters and a last one whose two low bits are zero. */
function fp(c: string): string {
  return "SHA256:" + c.repeat(42) + "A";
}
const KEY_FP = fp("k");
const DEST_A = fp("A");
const DEST_B = fp("B");
const HOP_1 = fp("h");
const HOP_2 = fp("j");

function signLogin(o: Raw = {}, login: Raw = {}): Raw {
  return {
    callerKind: "sign",
    deviceId: DEVICE_ID,
    entryRef: "ssh-deploy",
    keyFingerprint: KEY_FP,
    purpose: "login",
    login: { user: "git", destinations: [DEST_A], hops: [], ...login },
    ...o,
  };
}

function signGit(o: Raw = {}, repo: Raw = { root: "/home/v/repo", origin: "git@github.com:v/repo.git" }): Raw {
  return {
    callerKind: "sign",
    deviceId: DEVICE_ID,
    entryRef: "ssh-git",
    keyFingerprint: KEY_FP,
    purpose: "sshsig",
    sshsig: { namespace: "git", repo },
    ...o,
  };
}

describe("sign specs (SB17, SB17a, SB18)", () => {
  it("a sign spec validates for login (1 and 16 destinations, hops [] and two hops) and for git (repo with and without origin)", () => {
    const sixteen = Array.from({ length: 16 }, (_, i) => fp(String.fromCharCode(65 + i)));
    const cases: Raw[] = [
      signLogin(),
      signLogin({}, { destinations: sixteen }),
      signLogin({}, { destinations: [DEST_A, DEST_B], hops: [HOP_2, HOP_1] }),
      signLogin({}, { hops: [HOP_1, HOP_1] }), // a chain may pass the same host twice; it is a chain, not a set
      signLogin({}, { user: "u".repeat(255) }),
      signLogin({}, { user: "vïctor" }),
      signLogin({ entryRef: "a.b_c~d-e" }),
      signLogin({}, { hops: Array.from({ length: 7 }, () => HOP_1) }),
      signGit(),
      signGit({}, { root: "/home/v/repo" }),
      signGit({}, { root: "/" + "r".repeat(1023), origin: "o".repeat(1024) }),
      signGit({}, { root: "/home/vïctor/répo" }),
    ];
    for (const m of cases) {
      const spec = ok(configured({ matcher: m }));
      expect(spec.matcher).toEqual(m);
      expect(isDeepFrozen(spec)).toBe(true);
      expect(parseStoredSpec(JSON.parse(canonicalSpec(spec)))).toEqual(spec);
    }
    // timed with exactly one destination
    expect(ok(timed({ matcher: signLogin() })).matcher).toEqual(signLogin());
    expect(ok(timed({ matcher: signLogin({}, { hops: [HOP_1] }) })).matcher).toEqual(signLogin({}, { hops: [HOP_1] }));
    expect(ok(timed({ matcher: signGit() })).matcher).toEqual(signGit());
  });

  it("refused: a pattern anywhere, destinations unsorted or repeated or 17, a namespace other than git, sshsig without repo, login fields on sshsig and the reverse, a bad fingerprint or ref", () => {
    const seventeen = Array.from({ length: 17 }, (_, i) => fp(String.fromCharCode(65 + i)));
    const bad: Raw[] = [
      // patterns, anywhere
      signLogin({ entryRef: { re: ".*" } }),
      signLogin({ entryRef: { eq: "ssh-deploy" } }),
      signLogin({ keyFingerprint: { re: "SHA256:.*" } }),
      signLogin({ deviceId: { eq: DEVICE_ID } }),
      signLogin({}, { user: { re: ".*" } }),
      signLogin({}, { destinations: [{ re: ".*" }] }),
      signLogin({}, { destinations: { re: ".*" } }),
      signLogin({}, { hops: [{ eq: HOP_1 }] }),
      signLogin({}, { hops: { re: ".*" } }),
      signGit({}, { root: { re: "/home/.*" } }),
      signGit({}, { root: "/home/v/repo", origin: { re: ".*" } }),
      signGit({ sshsig: { namespace: { re: "git" }, repo: { root: "/r" } } }),
      // destinations
      signLogin({}, { destinations: [DEST_B, DEST_A] }),
      signLogin({}, { destinations: [DEST_A, DEST_A] }),
      signLogin({}, { destinations: seventeen }),
      signLogin({}, { destinations: [] }),
      signLogin({}, { destinations: DEST_A }),
      // hops
      signLogin({}, { hops: Array.from({ length: 8 }, () => HOP_1) }),
      signLogin({}, { hops: HOP_1 }),
      signLogin({}, { hops: [null] }),
      // namespace and repo
      signGit({ sshsig: { namespace: "file", repo: { root: "/r" } } }),
      signGit({ sshsig: { namespace: "Git", repo: { root: "/r" } } }),
      signGit({ sshsig: { namespace: "git" } }),
      signGit({ sshsig: { namespace: "git", repo: null } }),
      signGit({}, {}),
      signGit({}, { root: "relative/path" }),
      signGit({}, { root: "" }),
      signGit({}, { root: "/" + "r".repeat(1024) }),
      signGit({}, { root: "/r\u0000" }),
      signGit({}, { root: "/r\n" }),
      signGit({}, { root: "/r\u0085" }),
      signGit({}, { root: "/r\ud800" }),
      signGit({}, { root: "/r", origin: "" }),
      signGit({}, { root: "/r", origin: "o".repeat(1025) }),
      signGit({}, { root: "/r", origin: "a\tb" }),
      signGit({}, { root: "/" + "é".repeat(512) }), // 1025 UTF-8 bytes
      signGit({}, { root: "/r", extra: 1 }),
      signGit({ sshsig: { namespace: "git", repo: { root: "/r" }, extra: 1 } }),
      // purpose and its section must agree, and only one section
      signLogin({ purpose: "sshsig" }),
      signGit({ purpose: "login" }),
      signLogin({ sshsig: { namespace: "git", repo: { root: "/r" } } }),
      signGit({ login: { user: "git", destinations: [DEST_A], hops: [] } }),
      signLogin({ login: undefined }),
      signLogin({ purpose: "other" }),
      // login members
      signLogin({}, { user: "" }),
      signLogin({}, { user: "u".repeat(256) }),
      signLogin({}, { user: "é".repeat(128) }), // 256 UTF-8 bytes
      signLogin({}, { user: "a\nb" }),
      signLogin({}, { user: "a​b" }),
      signLogin({}, { user: "a\ud800" }),
      signLogin({}, { user: 7 }),
      signLogin({ login: { destinations: [DEST_A], hops: [] } }),
      signLogin({ login: { user: "git", hops: [] } }),
      signLogin({ login: { user: "git", destinations: [DEST_A] } }),
      signLogin({}, { method: "publickey" }),
      signLogin({}, { extra: 1 }),
      // fingerprints
      signLogin({ keyFingerprint: "SHA256:" + "k".repeat(42) + "B" }), // non-canonical last character
      signLogin({ keyFingerprint: "SHA256:" + "k".repeat(43) + "=" }),
      signLogin({ keyFingerprint: "SHA256:" + "k".repeat(42) }),
      signLogin({ keyFingerprint: "SHA256:" + "k".repeat(44) }),
      signLogin({ keyFingerprint: "sha256:" + "k".repeat(42) + "A" }),
      signLogin({ keyFingerprint: "MD5:" + "k".repeat(42) + "A" }),
      signLogin({ keyFingerprint: "SHA256:" + "-".repeat(42) + "A" }),
      signLogin({ keyFingerprint: "SHA256:" + "_".repeat(42) + "A" }),
      signLogin({}, { destinations: ["SHA256:" + "A".repeat(42) + "B"] }),
      signLogin({}, { hops: ["SHA256:"] }),
      // refs and devices
      signLogin({ entryRef: "" }),
      signLogin({ entryRef: "." }),
      signLogin({ entryRef: ".." }),
      signLogin({ entryRef: "a/b" }),
      signLogin({ entryRef: "a b" }),
      signLogin({ entryRef: "x".repeat(129) }),
      signLogin({ entryRef: "op:vault" }),
      signLogin({ deviceId: "ppd_short" }),
      signLogin({ deviceId: undefined }),
      // unknown and missing members
      signLogin({ extra: 1 }),
      signLogin({ algorithm: "ssh-ed25519" }),
      signLogin({ entryVersion: "3" }),
      ...(["callerKind", "deviceId", "entryRef", "keyFingerprint", "purpose"] as const).map((k) => {
        const { [k]: _gone, ...rest } = signLogin();
        return rest;
      }),
      signLogin({ callerKind: "Sign" }),
    ];
    for (const m of bad) {
      expect(refused(configured({ matcher: m })), JSON.stringify(m)).toBe(true);
      expect(refused(timed({ matcher: m })), JSON.stringify(m)).toBe(true);
    }
    // inherited members are not members
    const inherited = Object.assign(Object.create({ purpose: "login" }) as Raw, signLogin());
    delete inherited.purpose;
    expect(refused(configured({ matcher: inherited }))).toBe(true);
  });

  it("a timed sign spec has exactly one destination", () => {
    expect(ok(timed({ matcher: signLogin() })).kind).toBe("timed");
    expect(refused(timed({ matcher: signLogin({}, { destinations: [DEST_A, DEST_B] }) }))).toBe(true);
    // the configured path may name a set
    expect(ok(configured({ matcher: signLogin({}, { destinations: [DEST_A, DEST_B] }) })).kind).toBe("configured");
  });

  it("sign specs digest by their facts: user, destinations, hops (and their order), repo, purpose, key and entry all count", async () => {
    const base = specDigestSync(ok(configured({ matcher: signLogin() })));
    const variants: Raw[] = [
      signLogin({}, { user: "root" }),
      signLogin({}, { destinations: [DEST_B] }),
      signLogin({}, { destinations: [DEST_A, DEST_B] }),
      signLogin({}, { hops: [HOP_1] }),
      signLogin({}, { hops: [HOP_1, HOP_2] }),
      signLogin({}, { hops: [HOP_2, HOP_1] }),
      signLogin({ entryRef: "other" }),
      signLogin({ keyFingerprint: fp("m") }),
      signLogin({ deviceId: "ppd_" + "B".repeat(42) + "A" }),
      signGit(),
      signGit({}, { root: "/home/v/repo" }),
      signGit({}, { root: "/home/v/other", origin: "git@github.com:v/repo.git" }),
    ];
    const seen = new Set([base]);
    for (const v of variants) seen.add(specDigestSync(ok(configured({ matcher: v }))));
    expect(seen.size).toBe(variants.length + 1);
    // the canonical form, pinned
    const spec = ok(timed({ matcher: signLogin({}, { hops: [HOP_1] }) }));
    expect(canonicalSpec(spec)).toBe(
      `{"kind":"timed","life":{"minutes":60},"limits":{"notify":"push","usesPerHour":30},"matcher":{"callerKind":"sign","deviceId":"${DEVICE_ID}","entryRef":"ssh-deploy","keyFingerprint":"${KEY_FP}","login":{"destinations":["${DEST_A}"],"hops":["${HOP_1}"],"user":"git"},"purpose":"login"}}`,
    );
    expect(await specDigest(spec)).toBe(await sha256Hex(lp(SPEC_DIGEST_DOMAIN), lp(canonicalSpec(spec))));
  });

  it("a sign spec's usesPerHour is held to the ceiling the caller passes (sign.usesPerHour)", () => {
    const signCeil: StandingCeilings = { ...CEIL, usesPerHour: 60 };
    expect(ok(configured({ matcher: signLogin() }, { usesPerHour: 60 }), signCeil).limits.usesPerHour).toBe(60);
    expect(refused(configured({ matcher: signLogin() }, { usesPerHour: 61 }), signCeil)).toBe(true);
    expect(refused(configured({ matcher: signLogin() }, { usesPerHour: 60 }), CEIL)).toBe(true);
  });
});

describe("device masking (NM7)", () => {
  it("a device spec with masking off validates, timed and configured; its canonical JSON has \"masking\":\"off\" and its digest differs from the same spec without it", () => {
    for (const make of [timed, configured]) {
      const off = ok(make({ matcher: deviceMatcher({ masking: "off" }) }));
      const on = ok(make());
      expect((off.matcher as DeviceMatcher).masking).toBe("off");
      expect(canonicalSpec(off)).toContain('"masking":"off"');
      expect(canonicalSpec(off)).toBe(canonicalSpec(on).replace('"passEnv":', '"masking":"off","passEnv":'));
      expect(specDigestSync(off)).not.toBe(specDigestSync(on));
      expect(isDeepFrozen(off)).toBe(true);
      // and it re-reads from its stored JSON unchanged
      expect(canonicalSpec(parseStoredSpec(JSON.parse(canonicalSpec(off))))).toBe(canonicalSpec(off));
    }
  });

  it("masking \"on\", null, true, \"OFF\", \"\", a number, or an object is refused (invalid_request)", () => {
    const values: unknown[] = ["on", null, true, false, "OFF", "", " off", "off ", 0, 1, {}, { off: true }, ["off"], undefined];
    for (const masking of values) {
      expect(refused(configured({ matcher: deviceMatcher({ masking }) })), String(masking)).toBe(true);
      expect(refused(timed({ matcher: deviceMatcher({ masking }) })), String(masking)).toBe(true);
      expect(() => parseStoredSpec(configured({ matcher: deviceMatcher({ masking }) })), String(masking)).toThrow();
    }
  });

  it("masking is read as an own member only: an inherited masking is not a masking", () => {
    // a plain record with a polluted Object.prototype: the inherited masking is never read
    const proto = Object.prototype as Raw;
    try {
      proto.masking = "off";
      for (const make of [timed, configured]) {
        const spec = ok(make());
        expect(Object.hasOwn(spec.matcher, "masking")).toBe(false);
        expect(canonicalSpec(spec)).not.toContain("masking");
      }
      expect(specDigestSync(ok(timed()))).toBe("bebf70fac12a494e9752bef99cfe372388b0e66443f606ed6275a7febe66f2aa");
    } finally {
      delete proto.masking;
    }
  });

  it("a device spec without masking re-reads unchanged and its canonical form has no masking key", () => {
    for (const make of [timed, configured]) {
      const spec = ok(make());
      expect(Object.hasOwn(spec.matcher, "masking")).toBe(false);
      expect(canonicalSpec(spec)).not.toContain("masking");
      const again = parseStoredSpec(JSON.parse(canonicalSpec(spec)));
      expect(canonicalSpec(again)).toBe(canonicalSpec(spec));
      expect(Object.hasOwn(again.matcher, "masking")).toBe(false);
    }
  });

  it("masking on a provider or sign spec is refused (unknown key)", () => {
    expect(refused(configured({ matcher: providerMatcher({ masking: "off" }) }))).toBe(true);
    expect(refused(configured({ matcher: setMatcher(SET_ENTRIES, { masking: "off" }) }))).toBe(true);
    expect(refused(configured({ matcher: signLogin({ masking: "off" }) }))).toBe(true);
    expect(refused(configured({ matcher: signGit({ masking: "off" }) }))).toBe(true);
  });
});

describe("device review always (script review SR-D14, spec §4.4)", () => {
  /** Pinned before `review` existed: three device specs (timed; configured with patterns; configured with conditions) and one with masking off. */
  const PINNED_BEFORE_REVIEW: readonly string[] = [
    "bebf70fac12a494e9752bef99cfe372388b0e66443f606ed6275a7febe66f2aa",
    "74eaf2385004981430dd31125de3ce1e81f1c43d18cf9febb6afcf48633bc6eb",
    "2e67e3aa2a47e555f29fe3d558c1e330b70e30d6ade9691c72f733c8d8d9bde1",
    "1c748f068733167e27fd32fb1cc496c4a8635ad2a3f7b1f1f602ae83a52b2a3b",
  ];

  function pinnedSpecs(): StandingSpec[] {
    return [
      ok(timed()),
      ok(configured({ matcher: deviceMatcher({ cwd: { re: "/home/v/.*" }, program: { re: "/usr/(local/)?bin/wrangler" }, passEnv: ["TERM_X", "EDITOR_X"] }) })),
      ok(configured({ matcher: deviceMatcher({ conditions: [{ label: "git branch", re: "main" }, { label: "git tree", re: "clean" }] }) })),
      ok(timed({ matcher: deviceMatcher({ masking: "off" }) })),
    ];
  }

  it("digest vectors: device specs without review keep their digest", () => {
    expect(pinnedSpecs().map(specDigestSync)).toEqual(PINNED_BEFORE_REVIEW);
  });

  it("a device spec with review always validates, timed and configured; its canonical JSON has \"review\":\"always\" and its digest differs from the same spec without it", () => {
    for (const make of [timed, configured]) {
      const always = ok(make({ matcher: deviceMatcher({ review: "always" }) }));
      const auto = ok(make());
      expect((always.matcher as DeviceMatcher).review).toBe("always");
      // sorted keys: review is the matcher's last member
      expect(canonicalSpec(always)).toBe(canonicalSpec(auto).replace('"requestLine":{"eq":"wrangler deploy"}', '"requestLine":{"eq":"wrangler deploy"},"review":"always"'));
      expect(specDigestSync(always)).not.toBe(specDigestSync(auto));
      expect(isDeepFrozen(always)).toBe(true);
      expect(canonicalSpec(parseStoredSpec(JSON.parse(canonicalSpec(always))))).toBe(canonicalSpec(always));
    }
    // with masking off too: both members, each in the digest
    const both = ok(configured({ matcher: deviceMatcher({ masking: "off", review: "always" }) }));
    const maskOnly = ok(configured({ matcher: deviceMatcher({ masking: "off" }) }));
    expect(canonicalSpec(both)).toContain('"masking":"off"');
    expect(canonicalSpec(both)).toContain('"review":"always"');
    expect(specDigestSync(both)).not.toBe(specDigestSync(maskOnly));
  });

  it("review of any other value is refused (invalid_request), on creation and re-read", () => {
    const values: unknown[] = ["auto", "never", "on", "off", "Always", "ALWAYS", " always", "always ", "", null, true, false, 0, 1, {}, ["always"], { always: true }, undefined];
    for (const review of values) {
      expect(refused(configured({ matcher: deviceMatcher({ review }) })), String(review)).toBe(true);
      expect(refused(timed({ matcher: deviceMatcher({ review }) })), String(review)).toBe(true);
      expect(() => parseStoredSpec(configured({ matcher: deviceMatcher({ review }) })), String(review)).toThrow();
    }
  });

  it("review on a provider or sign spec is refused (unknown key)", () => {
    expect(refused(configured({ matcher: providerMatcher({ review: "always" }) }))).toBe(true);
    expect(refused(timed({ matcher: providerMatcher({ review: "always" }) }))).toBe(true);
    expect(refused(configured({ matcher: setMatcher(SET_ENTRIES, { review: "always" }) }))).toBe(true);
    expect(refused(configured({ matcher: signLogin({ review: "always" }) }))).toBe(true);
    expect(refused(configured({ matcher: signGit({ review: "always" }) }))).toBe(true);
    // nor anywhere else in the spec
    expect(refused(configured({ review: "always" }))).toBe(true);
    expect(refused(configured({}, { review: "always" }))).toBe(true);
  });

  it("a spec without review keeps its canonical form: no review key, and it re-reads unchanged", () => {
    for (const spec of pinnedSpecs()) {
      expect(Object.hasOwn(spec.matcher, "review")).toBe(false);
      expect(canonicalSpec(spec)).not.toContain("review");
      const again = parseStoredSpec(JSON.parse(canonicalSpec(spec)));
      expect(canonicalSpec(again)).toBe(canonicalSpec(spec));
      expect(Object.hasOwn(again.matcher, "review")).toBe(false);
    }
  });

  it("review is read as an own member only: an inherited review is not a review", () => {
    const proto = Object.prototype as Raw;
    try {
      proto.review = "always";
      for (const spec of pinnedSpecs()) {
        expect(Object.hasOwn(spec.matcher, "review")).toBe(false);
        expect(canonicalSpec(spec)).not.toContain("review");
      }
      expect(pinnedSpecs().map(specDigestSync)).toEqual(PINNED_BEFORE_REVIEW);
    } finally {
      delete proto.review;
    }
  });
});

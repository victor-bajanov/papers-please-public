// SPDX-License-Identifier: BUSL-1.1
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as engine from "../../src/standing/engine";
import {
  chooseRow,
  matchDevice,
  matchProvider,
  matchSign,
  type ChooseInput,
  type DeviceRequestFacts,
  type ProviderRequestFacts,
  type SignRequestFacts,
  type StandingRowInput,
} from "../../src/standing/matcher";
import { notAfterOf, parseStoredSpec, type StandingSpec } from "../../src/standing/spec";
import { DEFAULT_STANDING_POLICY, type StandingPolicy } from "../../src/tenant/policy";

// Pass-through spy on the engine's compile: counts compiles without changing behaviour.
vi.mock("../../src/standing/engine", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/standing/engine")>();
  return { ...real, compilePattern: vi.fn(real.compilePattern), fullMatch: vi.fn(real.fullMatch) };
});

const compileSpy = vi.mocked(engine.compilePattern);
const matchSpy = vi.mocked(engine.fullMatch);
const realEngine = await vi.importActual<typeof import("../../src/standing/engine")>("../../src/standing/engine");

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const NOW = Date.UTC(2026, 11, 8, 10, 0, 0); // Tue 2026-12-08 10:00 UTC
const DEVICE_ID = "ppd_" + "A".repeat(42) + "A";
const OTHER_DEVICE = "ppd_" + "B".repeat(42) + "A";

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

function spec(matcher: Raw, limits: Raw = {}): StandingSpec {
  return parseStoredSpec({ kind: "configured", matcher, life: { days: 7 }, limits: { usesPerHour: 10, notify: "push", ...limits } });
}

function gitCollected(facts: [string, string][] = [["git commit", "abc123"], ["git tree", "clean"]]): Raw {
  return { name: "git", status: "collected", digestInput: "A".repeat(43), facts };
}

function dfacts(o: Raw = {}): DeviceRequestFacts {
  return {
    callerKind: "device",
    deviceId: DEVICE_ID,
    recipientKey: "BRK" + "x".repeat(84),
    sessionRef: "sess-1",
    requestDigest: "a".repeat(64),
    displayDigest: "b".repeat(64),
    cwd: "/home/v/repo",
    program: "/usr/local/bin/wrangler",
    requestLine: "wrangler deploy",
    env: [{ name: "CLOUDFLARE_API_TOKEN", ref: "cf-token", field: "password" }],
    passEnv: [],
    context: [gitCollected()],
    masking: "on",
    ...o,
  } as unknown as DeviceRequestFacts;
}

function pfacts(o: Raw = {}): ProviderRequestFacts {
  return {
    callerKind: "provider",
    deployment: "codemode",
    principal: "victor@example.com",
    capability: "gmail.send",
    targetKind: "mailbox",
    targetValue: "victor@example.com",
    sessionRef: "sess-1",
    requestDigest: "a".repeat(64),
    displayDigest: "b".repeat(64),
    ...o,
  } as unknown as ProviderRequestFacts;
}

const FORBIDDEN = ["recipientKey", "sessionRef", "requestDigest", "displayDigest", "digestInput"];

/** `o`, deeply, with every forbidden member throwing when read. */
function guarded<T>(o: T): T {
  if (o === null || typeof o !== "object") return o;
  const inner = Array.isArray(o) ? o.map(guarded) : Object.fromEntries(Object.entries(o).map(([k, v]) => [k, guarded(v)]));
  return new Proxy(inner, {
    get(t, k, r) {
      if (typeof k === "string" && FORBIDDEN.includes(k)) throw new Error(`read ${k}`);
      return Reflect.get(t, k, r);
    },
    getOwnPropertyDescriptor(t, k) {
      if (typeof k === "string" && FORBIDDEN.includes(k)) throw new Error(`read ${k}`);
      return Reflect.getOwnPropertyDescriptor(t, k);
    },
  }) as T;
}

function policy(o: Partial<StandingPolicy> = {}): StandingPolicy {
  return { ...DEFAULT_STANDING_POLICY, enabled: true, minAssurance: "tpm", usesPerHour: 30, maxDays: 90, ...o };
}

let seq = 0;
/**
 * A consistent row: `notAfter` derived from the spec's life (finding 3), `uses` at least `usesInLastHour`,
 * and `lastUsedAt` set exactly when `uses > 0` (finding 2), unless `o` says otherwise.
 */
function row(s: StandingSpec | null, o: Partial<StandingRowInput> = {}): StandingRowInput {
  seq++;
  const createdAt = Object.hasOwn(o, "createdAt") ? (o.createdAt as number) : NOW - DAY + seq;
  const usesInLastHour = Object.hasOwn(o, "usesInLastHour") ? (o.usesInLastHour as number) : 0;
  const uses = Object.hasOwn(o, "uses") ? (o.uses as number) : usesInLastHour;
  const lastUsedAt = Object.hasOwn(o, "lastUsedAt")
    ? (o.lastUsedAt as number | null)
    : typeof uses === "number" && uses > 0
      ? usesInLastHour > 0
        ? NOW - MIN
        : createdAt
      : null;
  let notAfter = NOW + 6 * DAY;
  if (s !== null) {
    try {
      notAfter = notAfterOf(s, createdAt);
    } catch {
      // a forged spec or bad createdAt: keep the default
    }
  }
  const base = {
    standingId: `row${String(seq).padStart(3, "0")}`,
    callerKind: (s?.matcher.callerKind ?? "device") as "device" | "provider" | "sign",
    createdAt,
    notAfter,
    uses,
    usesInLastHour,
    lastUsedAt,
  };
  return (s === null ? { ...base, damaged: true, ...o } : { ...base, spec: s, ...o }) as StandingRowInput;
}

function timedSpec(matcher: Raw, minutes: number, limits: Raw = {}): StandingSpec {
  return parseStoredSpec({ kind: "timed", matcher, life: { minutes }, limits: { usesPerHour: 10, notify: "push", ...limits } });
}

function input(rows: StandingRowInput[], o: Partial<ChooseInput> = {}): ChooseInput {
  return { rows, request: dfacts(), now: NOW, policy: policy(), alwaysAsk: false, assurance: "tpm", ...o };
}

beforeEach(() => {
  compileSpy.mockReset();
  compileSpy.mockImplementation(realEngine.compilePattern);
  matchSpy.mockReset();
  matchSpy.mockImplementation(realEngine.fullMatch);
});

describe("matchDevice", () => {
  it("matches the request it was made from", () => {
    expect(matchDevice(spec(deviceMatcher()), dfacts())).toBe(true);
  });

  it("another deviceId never matches", () => {
    expect(matchDevice(spec(deviceMatcher()), dfacts({ deviceId: OTHER_DEVICE }))).toBe(false);
    const re = spec(deviceMatcher({ cwd: { re: ".*" }, program: { re: ".*" }, requestLine: { re: ".*" } }));
    expect(matchDevice(re, dfacts({ deviceId: OTHER_DEVICE }))).toBe(false);
    expect(matchDevice(re, dfacts({ deviceId: DEVICE_ID.toLowerCase() }))).toBe(false);
    expect(matchDevice(re, dfacts({ deviceId: undefined }))).toBe(false);
  });

  it("recipientKey, sessionRef and digests are never read (changing them keeps the match)", () => {
    const s = spec(
      deviceMatcher({ cwd: { re: "/home/.*" }, conditions: [{ label: "git tree", re: "clean" }] }),
    );
    expect(matchDevice(s, guarded(dfacts()))).toBe(true);
    const changed = dfacts({
      recipientKey: "other",
      sessionRef: "sess-2",
      requestDigest: "c".repeat(64),
      displayDigest: "d".repeat(64),
      digestInput: "zzz",
      context: [{ ...gitCollected(), digestInput: "B".repeat(43) }],
    });
    expect(matchDevice(s, changed)).toBe(true);
    // a miss is a miss without reading them either
    expect(matchDevice(s, guarded(dfacts({ cwd: "/tmp" })))).toBe(false);
    const p = spec(providerMatcher({ release: { ref: { re: "cf-.*" } } }));
    expect(matchProvider(p, guarded(pfacts({ release: { ref: "cf-token" } })))).toBe(true);
  });

  it("eq fields compare exactly", () => {
    const s = spec(deviceMatcher());
    expect(matchDevice(s, dfacts({ cwd: "/home/v/repo/" }))).toBe(false);
    expect(matchDevice(s, dfacts({ cwd: "/home/v/Repo" }))).toBe(false);
    expect(matchDevice(s, dfacts({ program: "/usr/local/bin/wrangler2" }))).toBe(false);
    expect(matchDevice(s, dfacts({ requestLine: "wrangler deploy " }))).toBe(false);
    expect(matchDevice(s, dfacts({ requestLine: "wrangler  deploy" }))).toBe(false);
    expect(matchDevice(s, dfacts({ requestLine: "wrangler deploy --env prod" }))).toBe(false);
  });

  it("re fields match the whole field (implicitly anchored)", () => {
    const s = spec(deviceMatcher({ requestLine: { re: "wrangler deploy( --env [a-z]+)?" } }));
    expect(matchDevice(s, dfacts({ requestLine: "wrangler deploy --env staging" }))).toBe(true);
    expect(matchDevice(s, dfacts({ requestLine: "wrangler deploy --env staging; rm -rf /" }))).toBe(false);
    expect(matchDevice(s, dfacts({ requestLine: "x wrangler deploy" }))).toBe(false);
  });

  it("type confusion on a request fact is no match", () => {
    const eq = spec(deviceMatcher());
    const re = spec(deviceMatcher({ cwd: { re: ".*" }, program: { re: ".*" }, requestLine: { re: ".*" } }));
    for (const v of [undefined, null, 1, ["/home/v/repo"], { toString: () => "/home/v/repo" }, new String("/home/v/repo")]) {
      expect(matchDevice(eq, dfacts({ cwd: v })), String(v)).toBe(false);
      expect(matchDevice(re, dfacts({ cwd: v })), String(v)).toBe(false);
      expect(matchDevice(re, dfacts({ requestLine: v })), String(v)).toBe(false);
      expect(matchDevice(re, dfacts({ deviceId: v })), String(v)).toBe(false);
    }
    for (const env of [undefined, null, "x", {}, [null], [{ name: "CLOUDFLARE_API_TOKEN", ref: "cf-token", field: 1 }]]) {
      expect(matchDevice(eq, dfacts({ env })), JSON.stringify(env)).toBe(false);
    }
    for (const passEnv of [undefined, null, "x", [1]]) {
      expect(matchDevice(eq, dfacts({ passEnv })), JSON.stringify(passEnv)).toBe(false);
    }
    expect(matchDevice(eq, null as unknown as DeviceRequestFacts)).toBe(false);
    expect(matchDevice(eq, dfacts({ callerKind: "provider" }))).toBe(false);
    // a provider spec never matches a device request
    expect(matchDevice(spec(providerMatcher()), dfacts())).toBe(false);
    // a spec that was not parsed is no match
    expect(matchDevice(null as unknown as StandingSpec, dfacts())).toBe(false);
  });

  it("env set must be equal; unpinned version matches any", () => {
    const two = [
      { name: "A_TOKEN", ref: "a", field: "password" },
      { name: "B_TOKEN", ref: "b", field: "password" },
    ];
    const s = spec(deviceMatcher({ env: two }));
    expect(matchDevice(s, dfacts({ env: two }))).toBe(true);
    // order does not matter
    expect(matchDevice(s, dfacts({ env: [two[1], two[0]] }))).toBe(true);
    // subset, superset
    expect(matchDevice(s, dfacts({ env: [two[0]] }))).toBe(false);
    expect(matchDevice(s, dfacts({ env: [...two, { name: "C_TOKEN", ref: "c", field: "password" }] }))).toBe(false);
    // a duplicate name in the request (the same length as the spec)
    expect(matchDevice(s, dfacts({ env: [two[0], two[0]] }))).toBe(false);
    // the same names with another ref or field
    expect(matchDevice(s, dfacts({ env: [two[0], { ...two[1], ref: "other" }] }))).toBe(false);
    expect(matchDevice(s, dfacts({ env: [two[0], { ...two[1], field: "username" }] }))).toBe(false);
    // name-only, or another name for the same secret
    expect(matchDevice(s, dfacts({ env: [two[0], { ...two[1], name: "C_TOKEN" }] }))).toBe(false);
    // unpinned: any version, or none
    expect(matchDevice(s, dfacts({ env: [two[0], { ...two[1], version: "7" }] }))).toBe(true);
    // pinned: exactly that version; none or another is no match
    const pinned = spec(deviceMatcher({ env: [two[0], { ...two[1], version: "7" }] }));
    expect(matchDevice(pinned, dfacts({ env: [two[0], { ...two[1], version: "7" }] }))).toBe(true);
    expect(matchDevice(pinned, dfacts({ env: two }))).toBe(false);
    expect(matchDevice(pinned, dfacts({ env: [two[0], { ...two[1], version: "8" }] }))).toBe(false);
    expect(matchDevice(pinned, dfacts({ env: [two[0], { ...two[1], version: 7 }] }))).toBe(false);
    // an inherited (polluted) version is not the entry's own
    const proto = Object.create({ version: "7" }) as Raw;
    Object.assign(proto, two[1]);
    expect(matchDevice(pinned, dfacts({ env: [two[0], proto] }))).toBe(false);
  });

  it("passEnv set must be equal", () => {
    const s = spec(deviceMatcher({ passEnv: ["HOME_DIR", "TERM_X"] }));
    expect(matchDevice(s, dfacts({ passEnv: ["HOME_DIR", "TERM_X"] }))).toBe(true);
    expect(matchDevice(s, dfacts({ passEnv: ["TERM_X", "HOME_DIR"] }))).toBe(true);
    expect(matchDevice(s, dfacts({ passEnv: ["HOME_DIR"] }))).toBe(false);
    expect(matchDevice(s, dfacts({ passEnv: ["HOME_DIR", "TERM_X", "EXTRA"] }))).toBe(false);
    expect(matchDevice(s, dfacts({ passEnv: ["HOME_DIR", "HOME_DIR"] }))).toBe(false);
    expect(matchDevice(s, dfacts({ passEnv: [] }))).toBe(false);
    const none = spec(deviceMatcher());
    expect(matchDevice(none, dfacts({ passEnv: ["HOME_DIR"] }))).toBe(false);
  });

  it("condition on a missing or unavailable provider is no match", () => {
    const s = spec(deviceMatcher({ conditions: [{ label: "git tree", re: "clean" }] }));
    expect(matchDevice(s, dfacts())).toBe(true);
    // missing provider
    expect(matchDevice(s, dfacts({ context: [] }))).toBe(false);
    // unavailable provider
    expect(matchDevice(s, dfacts({ context: [{ name: "git", status: "unavailable", reason: "not a repository" }] }))).toBe(false);
    // collected, but the fact is not there
    expect(matchDevice(s, dfacts({ context: [gitCollected([["git commit", "abc"]])] }))).toBe(false);
    // the fact does not match
    expect(matchDevice(s, dfacts({ context: [gitCollected([["git tree", "dirty"]])] }))).toBe(false);
    expect(matchDevice(s, dfacts({ context: [gitCollected([["git tree", "clean "]])] }))).toBe(false);
    // the label held by another provider does not count
    expect(
      matchDevice(s, dfacts({ context: [{ name: "gitx", status: "collected", digestInput: "A", facts: [["git tree", "clean"]] }] })),
    ).toBe(false);
    // the label also present in a second provider: ambiguous, no match
    expect(
      matchDevice(
        s,
        dfacts({ context: [gitCollected([["git tree", "clean"]]), { name: "scm", status: "collected", digestInput: "A", facts: [["git tree", "clean"]] }] }),
      ),
    ).toBe(false);
    // the same label twice in the provider: no match
    expect(matchDevice(s, dfacts({ context: [gitCollected([["git tree", "clean"], ["git tree", "clean"]])] }))).toBe(false);
    // the provider listed twice: no match
    expect(matchDevice(s, dfacts({ context: [gitCollected(), gitCollected()] }))).toBe(false);
    expect(
      matchDevice(s, dfacts({ context: [gitCollected(), { name: "git", status: "unavailable", reason: "x" }] })),
    ).toBe(false);
    // malformed context
    for (const context of [undefined, null, "git", [null], [{ name: "git", status: "collected", facts: "x" }], [{ name: "git", status: "collected", facts: [["git tree"]] }], [{ name: "git", status: "collected", facts: [["git tree", 1]] }], [{ name: "git", status: "Collected", facts: [["git tree", "clean"]] }]]) {
      expect(matchDevice(s, dfacts({ context })), JSON.stringify(context)).toBe(false);
    }
    // every condition must hold
    const two = spec(
      deviceMatcher({
        conditions: [
          { label: "git tree", re: "clean" },
          { label: "git commit", re: "[0-9a-f]+" },
        ],
      }),
    );
    expect(matchDevice(two, dfacts())).toBe(true);
    expect(matchDevice(two, dfacts({ context: [gitCollected([["git tree", "clean"], ["git commit", "XYZ"]])] }))).toBe(false);
    // no conditions: the context is not consulted
    expect(matchDevice(spec(deviceMatcher()), dfacts({ context: [] }))).toBe(true);
  });

  it("tests exact fields before patterns and stops at the first miss (SA-R23)", () => {
    const s = spec(
      deviceMatcher({
        cwd: { re: "/home/.*" },
        program: { re: ".*/wrangler" },
        requestLine: { re: "wrangler .*" },
        conditions: [{ label: "git tree", re: "clean" }],
      }),
    );
    compileSpy.mockClear();
    // a deviceId miss compiles nothing
    expect(matchDevice(s, dfacts({ deviceId: OTHER_DEVICE }))).toBe(false);
    expect(compileSpy).not.toHaveBeenCalled();
    // an env, passEnv or eq miss compiles nothing
    expect(matchDevice(s, dfacts({ env: [] }))).toBe(false);
    expect(matchDevice(s, dfacts({ passEnv: ["EXTRA"] }))).toBe(false);
    const mixed = spec(deviceMatcher({ cwd: { re: "/home/.*" }, program: { eq: "/usr/local/bin/wrangler" } }));
    compileSpy.mockClear();
    expect(matchDevice(mixed, dfacts({ program: "/bin/sh" }))).toBe(false);
    expect(compileSpy).not.toHaveBeenCalled();
    // a missing condition provider compiles nothing either (the fact is looked up first)
    expect(matchDevice(s, dfacts({ context: [] }))).toBe(false);
    expect(compileSpy).not.toHaveBeenCalled();

    // the first pattern miss stops: one compile
    expect(matchDevice(s, dfacts({ cwd: "/tmp/x" }))).toBe(false);
    expect(compileSpy).toHaveBeenCalledTimes(1);
    // a full match compiles each pattern once, in turn, and keeps nothing: a second call compiles again
    compileSpy.mockClear();
    expect(matchDevice(s, dfacts())).toBe(true);
    expect(compileSpy).toHaveBeenCalledTimes(4);
    expect(compileSpy.mock.calls.map((c) => c[0])).toEqual(["/home/.*", ".*/wrangler", "wrangler .*", "clean"]);
    expect(matchDevice(s, dfacts())).toBe(true);
    expect(compileSpy).toHaveBeenCalledTimes(8);
    // each handle is matched once, right after its compile
    const handles = compileSpy.mock.results.map((r) => r.value as unknown);
    const matched = matchSpy.mock.calls.map((c) => c[0] as unknown);
    expect(new Set(handles).size).toBe(8);
    expect(matched.slice(-4)).toEqual(handles.slice(-4));
  });

  it("an engine fault is no match, never a throw (SA1)", () => {
    const s = spec(deviceMatcher({ cwd: { re: "/home/.*" } }));
    compileSpy.mockImplementationOnce(() => {
      throw new Error("engine down");
    });
    expect(matchDevice(s, dfacts())).toBe(false);
    matchSpy.mockImplementationOnce(() => {
      throw new Error("engine down");
    });
    expect(matchDevice(s, dfacts())).toBe(false);
    matchSpy.mockImplementationOnce(() => "yes" as unknown as boolean);
    expect(matchDevice(s, dfacts())).toBe(false);
  });
});

describe("matchProvider", () => {
  it("matches the request it was made from, on every field", () => {
    const s = spec(providerMatcher({ category: "email" }));
    expect(matchProvider(s, pfacts({ category: "email" }))).toBe(true);
    expect(matchProvider(s, pfacts({ category: "other" }))).toBe(false);
    expect(matchProvider(s, pfacts())).toBe(false);
    // category absent from the spec: any category, or none
    expect(matchProvider(spec(providerMatcher()), pfacts({ category: "email" }))).toBe(true);
    expect(matchProvider(spec(providerMatcher()), pfacts())).toBe(true);
    const base = spec(providerMatcher());
    expect(matchProvider(base, pfacts({ deployment: "other" }))).toBe(false);
    expect(matchProvider(base, pfacts({ principal: "eve@example.com" }))).toBe(false);
    expect(matchProvider(base, pfacts({ capability: "gmail.delete" }))).toBe(false);
    expect(matchProvider(base, pfacts({ targetKind: "label" }))).toBe(false);
    expect(matchProvider(base, pfacts({ targetValue: "eve@example.com" }))).toBe(false);
    expect(matchProvider(base, pfacts({ callerKind: "device" }))).toBe(false);
    expect(matchProvider(spec(deviceMatcher()), pfacts())).toBe(false);
    for (const v of [undefined, null, 1, ["codemode"]]) {
      expect(matchProvider(base, pfacts({ deployment: v })), String(v)).toBe(false);
      expect(matchProvider(base, pfacts({ targetValue: v })), String(v)).toBe(false);
    }
    const re = spec(providerMatcher({ capability: { re: "gmail\\.(send|draft)" }, targetValue: { re: ".*@example\\.com" } }));
    expect(matchProvider(re, pfacts({ capability: "gmail.draft" }))).toBe(true);
    expect(matchProvider(re, pfacts({ capability: "gmail.delete" }))).toBe(false);
    expect(matchProvider(re, pfacts({ targetValue: "x@example.com.evil" }))).toBe(false);
  });

  it("provider spec without release does not match a release request, and vice versa", () => {
    const none = spec(providerMatcher());
    expect(matchProvider(none, pfacts({ release: { ref: "cf-token" } }))).toBe(false);
    expect(matchProvider(none, pfacts({ release: null }))).toBe(false);
    expect(matchProvider(none, pfacts({ release: {} }))).toBe(false);
    const rel = spec(providerMatcher({ release: { ref: { eq: "cf-token" } } }));
    expect(matchProvider(rel, pfacts())).toBe(false);
    expect(matchProvider(rel, pfacts({ release: undefined }))).toBe(false);
    expect(matchProvider(rel, pfacts({ release: { ref: "cf-token" } }))).toBe(true);
    // unpinned: any version
    expect(matchProvider(rel, pfacts({ release: { ref: "cf-token", version: "3" } }))).toBe(true);
    expect(matchProvider(rel, pfacts({ release: { ref: "cf-token2" } }))).toBe(false);
    expect(matchProvider(rel, pfacts({ release: { ref: 1 } }))).toBe(false);
    expect(matchProvider(rel, pfacts({ release: "cf-token" }))).toBe(false);
    // pinned: exactly that version
    const pinned = spec(providerMatcher({ release: { ref: { eq: "cf-token" }, version: "3" } }));
    expect(matchProvider(pinned, pfacts({ release: { ref: "cf-token", version: "3" } }))).toBe(true);
    expect(matchProvider(pinned, pfacts({ release: { ref: "cf-token" } }))).toBe(false);
    expect(matchProvider(pinned, pfacts({ release: { ref: "cf-token", version: "4" } }))).toBe(false);
    expect(matchProvider(pinned, pfacts({ release: { ref: "cf-token", version: 3 } }))).toBe(false);
    // a regex ref
    const reRef = spec(providerMatcher({ release: { ref: { re: "cf-[a-z]+" } } }));
    expect(matchProvider(reRef, pfacts({ release: { ref: "cf-token" } }))).toBe(true);
    expect(matchProvider(reRef, pfacts({ release: { ref: "cf-token/x" } }))).toBe(false);
  });

  it("tests exact fields before patterns and stops at the first miss (SA-R23)", () => {
    const s = spec(providerMatcher({ capability: { re: "gmail\\..*" }, targetValue: { re: ".*" }, release: { ref: { re: "cf-.*" } } }));
    compileSpy.mockClear();
    for (const o of [{ deployment: "other" }, { principal: "eve" }, { targetKind: "label" }, { release: undefined }, { release: { ref: "cf-token", version: 1 } }]) {
      expect(matchProvider(s, pfacts({ release: { ref: "cf-token" }, ...o })), JSON.stringify(o)).toBe(false);
    }
    expect(compileSpy).not.toHaveBeenCalled();
    expect(matchProvider(s, pfacts({ release: { ref: "cf-token" } }))).toBe(true);
    expect(compileSpy).toHaveBeenCalledTimes(3);
  });
});

const SITE = "example.com";
const SET_SPEC: Raw[] = [
  { host: "a.example.com", ref: { eq: "cf:a" } },
  { host: "b.example.com", ref: { eq: "cf:b" }, version: "3" },
];
const SET_REQ: Raw[] = [
  { host: "a.example.com", ref: "cf:a", version: "1" },
  { host: "b.example.com", ref: "cf:b", version: "3" },
];

/** A site release set matcher (SR1). */
function setMatcher(releases: Raw[] = SET_SPEC, o: Raw = {}): Raw {
  return providerMatcher({ capability: { eq: "site.signin" }, targetKind: "site", targetValue: { eq: SITE }, releases, ...o });
}

/** A site release set request (SR3): `releases`, no `release`. */
function setFacts(releases: unknown = SET_REQ, o: Raw = {}): ProviderRequestFacts {
  return pfacts({ capability: "site.signin", targetKind: "site", targetValue: SITE, releases, ...o });
}

describe("matchProvider: site release sets (SR3)", () => {
  it("a spec without releases never matches a request with releases", () => {
    const none = spec(providerMatcher());
    const single = spec(providerMatcher({ release: { ref: { eq: "cf:a" } } }));
    for (const releases of [SET_REQ, [], null, "a.example.com", [SET_REQ[0]], {}]) {
      expect(matchProvider(none, pfacts({ releases })), JSON.stringify(releases)).toBe(false);
      expect(matchProvider(single, pfacts({ release: { ref: "cf:a" }, releases })), JSON.stringify(releases)).toBe(false);
    }
    // an own `releases: undefined` is absent: the request is the one the spec was made from
    expect(matchProvider(none, pfacts({ releases: undefined }))).toBe(true);
    expect(matchProvider(single, pfacts({ release: { ref: "cf:a" }, releases: undefined }))).toBe(true);
  });

  it("a spec with releases matches the exact set", () => {
    // eq refs, a pinned version and an unpinned one
    expect(matchProvider(spec(setMatcher()), setFacts())).toBe(true);
    // unpinned: a request entry with or without a version
    expect(matchProvider(spec(setMatcher()), setFacts([{ host: "a.example.com", ref: "cf:a" }, SET_REQ[1]]))).toBe(true);
    // re refs
    const re = spec(setMatcher([{ host: "a.example.com", ref: { re: "cf:[a-z]" } }, { host: "b.example.com", ref: { re: "cf:.*" }, version: "3" }]));
    expect(matchProvider(re, setFacts())).toBe(true);
    expect(matchProvider(re, setFacts([{ host: "a.example.com", ref: "cf:aa" }, SET_REQ[1]]))).toBe(false);
  });

  it("no match: a host added, removed, swapped for another, reordered (both orders of the same two entries), a ref changed, a pinned version changed or absent, a request entry with a non-string version, a request entry that is not a record, releases not an array", () => {
    const s = spec(setMatcher());
    const [a, b] = SET_REQ as [Raw, Raw];
    const cases: unknown[] = [
      [a, b, { host: "c.example.com", ref: "cf:c" }], // added
      [a], // removed
      [b],
      [a, { ...b, host: "c.example.com" }], // swapped for another host
      [b, a], // reordered
      [{ ...a, ref: "cf:b" }, { ...b, ref: "cf:a" }], // the refs in the other order
      [a, { ...b, ref: "cf:c" }], // a ref changed
      [a, { ...b, version: "4" }], // the pinned version changed
      [a, { host: "b.example.com", ref: "cf:b" }], // the pinned version absent
      [{ ...a, version: 1 }, b], // a non-string version, under an unpinned spec entry
      [{ ...a, version: null }, b],
      [a, { ...b, version: 3 }],
      [a, null],
      [a, "b.example.com"],
      [a, ["b.example.com", "cf:b", "3"]],
      [a, { ...b, ref: 1 }],
      [a, { ...b, host: "B.example.com" }],
      "a.example.com",
      { 0: a, 1: b, length: 2 },
      [],
      null,
    ];
    for (const releases of cases) expect(matchProvider(s, setFacts(releases)), JSON.stringify(releases)).toBe(false);
    // and the reverse order of the spec against the request's order: the spec's order is the only one that matches
    const ba = spec(setMatcher([{ host: "a.example.com", ref: { eq: "cf:b" } }, { host: "b.example.com", ref: { eq: "cf:a" } }]));
    expect(matchProvider(ba, setFacts())).toBe(false);
    expect(matchProvider(ba, setFacts([{ ...a, ref: "cf:b" }, { ...b, ref: "cf:a", version: undefined }]))).toBe(false); // own version undefined is not a string
    // the other fields still count
    expect(matchProvider(s, setFacts(SET_REQ, { targetValue: "example.org" }))).toBe(false);
    expect(matchProvider(s, setFacts(SET_REQ, { targetKind: "host" }))).toBe(false);
  });

  it("a spec with releases does not match a request without releases, or one that also has release", () => {
    const s = spec(setMatcher());
    expect(matchProvider(s, pfacts({ capability: "site.signin", targetKind: "site", targetValue: SITE, releases: undefined }))).toBe(false);
    const bare = pfacts({ capability: "site.signin", targetKind: "site", targetValue: SITE });
    expect(matchProvider(s, bare)).toBe(false);
    expect(matchProvider(s, setFacts(SET_REQ, { release: { ref: "cf:a" } }))).toBe(false);
    expect(matchProvider(s, setFacts(SET_REQ, { release: null }))).toBe(false);
    // own release: undefined is absent
    expect(matchProvider(s, setFacts(SET_REQ, { release: undefined }))).toBe(true);
  });

  it("eq before re: a host mismatch decides before any pattern is compiled", () => {
    const s = spec(
      setMatcher([{ host: "a.example.com", ref: { re: "cf:.*" } }, { host: "b.example.com", ref: { re: "cf:.*" }, version: "3" }], { capability: { re: "site\\..*" } }),
    );
    const [a, b] = SET_REQ as [Raw, Raw];
    const mixed = spec(setMatcher([{ host: "a.example.com", ref: { re: "cf:.*" } }, { host: "b.example.com", ref: { eq: "cf:b" } }], { capability: { re: "site\\..*" } }));
    compileSpy.mockClear();
    for (const releases of [[a, { ...b, host: "c.example.com" }], [{ ...a, host: "z.example.com" }, b], [a, { ...b, version: "4" }], [a, { ...b, version: 3 }], [a], [b, a], [a, null]]) {
      expect(matchProvider(s, setFacts(releases)), JSON.stringify(releases)).toBe(false);
    }
    // an eq miss on a later eq field is still found before any pattern
    expect(matchProvider(mixed, setFacts([a, { ...b, ref: "cf:x" }]))).toBe(false);
    expect(compileSpy).not.toHaveBeenCalled();
    expect(matchProvider(s, setFacts())).toBe(true);
    expect(compileSpy).toHaveBeenCalledTimes(3);
  });

  it("inherited members and accessors: releases read once as own members; an inherited releases is absent", () => {
    const s = spec(setMatcher());
    // an inherited releases is absent: a set spec misses, a spec without releases matches
    const proto = Object.create({ releases: SET_REQ }) as Raw;
    Object.assign(proto, pfacts({ capability: "site.signin", targetKind: "site", targetValue: SITE }));
    expect(matchProvider(s, proto as unknown as ProviderRequestFacts)).toBe(false);
    const plain = Object.create({ releases: SET_REQ }) as Raw;
    Object.assign(plain, pfacts());
    expect(matchProvider(spec(providerMatcher()), plain as unknown as ProviderRequestFacts)).toBe(true);
    // inherited entry members
    const inheritedEntry = Object.create(SET_REQ[1]!) as Raw;
    expect(matchProvider(s, setFacts([SET_REQ[0], inheritedEntry]))).toBe(false);
    const inheritedVersion = Object.assign(Object.create({ version: "3" }) as Raw, { host: "b.example.com", ref: "cf:b" });
    expect(matchProvider(s, setFacts([SET_REQ[0], inheritedVersion]))).toBe(false);
    // accessors: the list, each host, ref and version read once
    const reads: Record<string, number> = {};
    const counted = (k: string, values: unknown[]) => ({
      enumerable: true,
      get() {
        reads[k] = (reads[k] ?? 0) + 1;
        return values[Math.min(reads[k]! - 1, values.length - 1)];
      },
    });
    const entry = {} as Raw;
    Object.defineProperty(entry, "host", counted("host", ["b.example.com", "c.example.com"]));
    Object.defineProperty(entry, "ref", counted("ref", ["cf:b", "cf:x"]));
    Object.defineProperty(entry, "version", counted("version", ["3", "4"]));
    const req = pfacts({ capability: "site.signin", targetKind: "site", targetValue: SITE }) as unknown as Raw;
    Object.defineProperty(req, "releases", counted("releases", [[SET_REQ[0], entry], []]));
    const out = chooseRow(input([row(s)], { request: req as unknown as ProviderRequestFacts, policy: policy({ neverEntries: ["cf:x"] }) }));
    expect(out.chosen).not.toBeNull();
    expect(reads).toEqual({ releases: 1, host: 1, ref: 1, version: 1 });
  });
});

describe("chooseRow: site release sets (SR4)", () => {
  it("chooseRow neverEntries: a set with one listed ref is excluded; a set with none listed is chosen", () => {
    const r = row(spec(setMatcher()));
    const listed = chooseRow(input([r], { request: setFacts(), policy: policy({ neverEntries: ["cf:b"] }) }));
    expect(listed).toEqual({ chosen: null, excluded: { reason: "neverEntries", standingId: r.standingId }, limited: [], rowExcluded: [], fault: false });
    // the first entry counts as much as the last
    expect(chooseRow(input([r], { request: setFacts(), policy: policy({ neverEntries: ["cf:a"] }) })).excluded?.reason).toBe("neverEntries");
    const free = chooseRow(input([r], { request: setFacts(), policy: policy({ neverEntries: ["cf:c", "prod-root"] }) }));
    expect(free.chosen?.standingId).toBe(r.standingId);
    expect(free.excluded).toBeNull();
    // a listed set ref excludes even when no row matches it (no line, but nothing chosen)
    const other = row(spec(providerMatcher()));
    expect(chooseRow(input([other], { request: setFacts(), policy: policy({ neverEntries: ["cf:a"] }) })).excluded).toEqual({ reason: "neverEntries", standingId: null });
  });

  it("chooseRow: a request with both release and releases, or releases with a non-string ref, is unavailable (malformed-request path), never chosen", () => {
    const set = row(spec(setMatcher()));
    const single = row(spec(providerMatcher({ release: { ref: { eq: "cf:a" } } })));
    const none = row(spec(providerMatcher()));
    const [a, b] = SET_REQ as [Raw, Raw];
    const bad: ProviderRequestFacts[] = [
      setFacts(SET_REQ, { release: { ref: "cf:a" } }),
      pfacts({ release: { ref: "cf:a" }, releases: SET_REQ }),
      setFacts([a, { ...b, ref: 1 }]),
      setFacts([a, { host: "b.example.com" }]),
      setFacts([a, null]),
      setFacts("a.example.com"),
      setFacts(null),
      pfacts({ releases: {} }),
    ];
    for (const request of bad) {
      const out = chooseRow(input([set, single, none], { request }));
      expect(out.chosen, JSON.stringify(request)).toBeNull();
      expect(out.excluded?.reason, JSON.stringify(request)).toBe("unavailable");
      expect(out.fault, JSON.stringify(request)).toBe(false);
    }
  });
});

describe("chooseRow", () => {
  it("earliest-created match wins; over-rate matches are skipped", () => {
    const s = spec(deviceMatcher());
    const late = row(s, { createdAt: NOW - HOUR });
    const early = row(s, { createdAt: NOW - 2 * HOUR });
    const miss = row(spec(deviceMatcher({ requestLine: { eq: "other" } })), { createdAt: NOW - 3 * HOUR });
    const out = chooseRow(input([late, miss, early]));
    expect(out.fault).toBe(false);
    expect(out.chosen?.standingId).toBe(early.standingId);
    expect(out.chosen?.limits.usesPerHour).toBe(10);
    expect(out.limited).toEqual([]);

    // the earliest is over its rate: skipped, with its effective value; the next one decides
    const busy = row(s, { createdAt: NOW - 2 * HOUR, usesInLastHour: 10 });
    const out2 = chooseRow(input([late, busy]));
    expect(out2.chosen?.standingId).toBe(late.standingId);
    expect(out2.limited).toEqual([{ standingId: busy.standingId, limit: "usesPerHour", usesPerHour: 10, usesInLastHour: 10 }]);

    // the current ceiling is applied (S6, S12): row 10 per hour, policy 3
    const three = row(s, { usesInLastHour: 3 });
    const out3 = chooseRow(input([three], { policy: policy({ usesPerHour: 3 }) }));
    expect(out3.chosen).toBeNull();
    expect(out3.limited).toEqual([{ standingId: three.standingId, limit: "usesPerHour", usesPerHour: 3, usesInLastHour: 3 }]);

    // every match skipped: no decision (the request falls through to push)
    const out4 = chooseRow(input([busy]));
    expect(out4.chosen).toBeNull();
    expect(out4.excluded).toBeNull();

    // a tie on createdAt is broken by standingId
    const a = row(s, { standingId: "bbb", createdAt: NOW - HOUR });
    const b = row(s, { standingId: "aaa", createdAt: NOW - HOUR });
    expect(chooseRow(input([a, b])).chosen?.standingId).toBe("aaa");
  });

  it("reports each limit with its effective value", () => {
    const s = (limits: Raw) => spec(deviceMatcher(), limits);
    // maxUses
    const used = row(s({ maxUses: 5 }), { uses: 5 });
    expect(chooseRow(input([used])).limited).toEqual([{ standingId: used.standingId, limit: "maxUses", maxUses: 5, uses: 5 }]);
    expect(chooseRow(input([row(s({ maxUses: 5 }), { uses: 4 })])).chosen).not.toBeNull();
    // notBefore
    const later = row(s({ notBefore: NOW + MIN }));
    expect(chooseRow(input([later])).limited).toEqual([{ standingId: later.standingId, limit: "notBefore", notBefore: NOW + MIN }]);
    expect(chooseRow(input([row(s({ notBefore: NOW }))])).chosen).not.toBeNull();
    // window: the local time evaluated and the zone
    const w = row(s({ window: { start: "22:00", end: "06:00", tz: "Australia/Sydney" } }));
    expect(chooseRow(input([w])).limited).toEqual([
      { standingId: w.standingId, limit: "window", local: "2026-12-08T21:00", weekday: "Tue", tz: "Australia/Sydney" },
    ]);
    expect(chooseRow(input([row(s({ window: { start: "09:00", end: "11:00", tz: "UTC" } }))])).chosen).not.toBeNull();
    // minIntervalSeconds, from the last auto-approved use: when the next use is allowed
    const recent = row(s({ minIntervalSeconds: 600 }), { lastUsedAt: NOW - 60_000, uses: 1 });
    expect(chooseRow(input([recent])).limited).toEqual([
      { standingId: recent.standingId, limit: "minIntervalSeconds", minIntervalSeconds: 600, nextAllowedAt: NOW + 540_000 },
    ]);
    expect(chooseRow(input([row(s({ minIntervalSeconds: 600 }), { lastUsedAt: NOW - 600_000, uses: 1 })])).chosen).not.toBeNull();
    expect(chooseRow(input([row(s({ minIntervalSeconds: 600 }))])).chosen).not.toBeNull();
  });

  it("a row whose life exceeds the current maxDays is excluded at row level, and the next row decides", () => {
    const s = spec(deviceMatcher());
    const long = row(s, { createdAt: NOW - DAY });
    const short = row(timedSpec(deviceMatcher(), 240), { createdAt: NOW - HOUR });
    const out = chooseRow(input([long, short], { policy: policy({ maxDays: 2 }) }));
    expect(out.rowExcluded).toEqual([{ standingId: long.standingId, reason: "maxDays" }]);
    expect(out.chosen?.standingId).toBe(short.standingId);
  });

  it("a damaged row never matches and is surfaced as unavailable (SA-R12)", () => {
    const damaged = row(null, { createdAt: NOW - 2 * DAY });
    const good = row(spec(deviceMatcher()));
    const out = chooseRow(input([damaged, good]));
    expect(out.chosen?.standingId).toBe(good.standingId);
    expect(out.rowExcluded).toEqual([{ standingId: damaged.standingId, reason: "unavailable" }]);
    // a damaged row of the other caller kind is not this request's concern
    const otherKind = row(null, { callerKind: "provider" });
    expect(chooseRow(input([otherKind])).rowExcluded).toEqual([]);
    // a spec that parseStoredSpec did not return is damaged too
    const forged = row(JSON.parse(JSON.stringify(spec(deviceMatcher()))) as StandingSpec);
    const out2 = chooseRow(input([forged]));
    expect(out2.chosen).toBeNull();
    expect(out2.rowExcluded).toEqual([{ standingId: forged.standingId, reason: "unavailable" }]);
    // bad counts or times make the row unavailable, never unlimited
    for (const o of [
      { uses: Number.NaN },
      { usesInLastHour: -1 },
      { usesInLastHour: Number.NaN },
      { lastUsedAt: "1" },
      { createdAt: Number.NaN },
      { notAfter: Number.POSITIVE_INFINITY },
      { uses: undefined },
    ] as Partial<StandingRowInput>[]) {
      const r = row(spec(deviceMatcher(), { maxUses: 5, minIntervalSeconds: 60 }), o);
      const res = chooseRow(input([r]));
      expect(res.chosen, JSON.stringify(o)).toBeNull();
      expect(res.rowExcluded, JSON.stringify(o)).toEqual([{ standingId: r.standingId, reason: "unavailable" }]);
    }
  });

  it("an expired or other-kind row is ignored", () => {
    const s = spec(deviceMatcher());
    expect(chooseRow(input([row(s, { notAfter: NOW })])).chosen).toBeNull();
    expect(chooseRow(input([row(s, { callerKind: "provider" })])).chosen).toBeNull();
    const p = row(spec(providerMatcher()));
    expect(chooseRow(input([p], { request: pfacts() })).chosen?.standingId).toBe(p.standingId);
    expect(chooseRow(input([p])).chosen).toBeNull();
  });

  it("a request excluded by policy is matched but decides nothing, against the earliest-created matching row (SA-R4)", () => {
    const s = spec(deviceMatcher());
    const miss = row(spec(deviceMatcher({ requestLine: { eq: "other" } })), { createdAt: NOW - 3 * DAY + 1 });
    const early = row(s, { createdAt: NOW - 2 * DAY });
    const late = row(s, { createdAt: NOW - DAY });
    const cases: [Partial<ChooseInput>, string][] = [
      [{ policy: policy({ enabled: false }) }, "disabled"],
      [{ alwaysAsk: true }, "alwaysAsk"],
      [{ alwaysAsk: undefined }, "alwaysAsk"],
      [{ alwaysAsk: "false" }, "alwaysAsk"],
      [{ alwaysAsk: 0 }, "alwaysAsk"],
      [{ policy: policy({ neverEntries: ["cf-token"] }) }, "neverEntries"],
      [{ assurance: "software" }, "minAssurance"],
      [{ assurance: undefined }, "minAssurance"],
    ];
    for (const [o, reason] of cases) {
      const out = chooseRow(input([late, miss, early], o));
      expect(out.chosen, reason).toBeNull();
      expect(out.excluded, reason).toEqual({ reason, standingId: early.standingId });
      expect(out.limited).toEqual([]);
    }
    // excluded with no matching row: the reason, and no row to write it against
    expect(chooseRow(input([miss], { alwaysAsk: true })).excluded).toEqual({ reason: "alwaysAsk", standingId: null });
    // provider release ref listed in neverEntries
    const p = row(spec(providerMatcher({ release: { ref: { eq: "prod-root" } } })));
    const out = chooseRow(input([p], { request: pfacts({ release: { ref: "prod-root" } }), policy: policy({ neverEntries: ["prod-root"] }) }));
    expect(out.excluded).toEqual({ reason: "neverEntries", standingId: p.standingId });
    expect(out.chosen).toBeNull();
  });

  it("the exclusion is decided independently of matching: a matcher fault cannot turn it into a decision", () => {
    const s = spec(deviceMatcher({ cwd: { re: "/home/.*" } }));
    const r = row(s);
    compileSpy.mockImplementation(() => {
      throw new Error("engine down");
    });
    const out = chooseRow(input([r], { alwaysAsk: true }));
    expect(out.chosen).toBeNull();
    expect(out.excluded).toEqual({ reason: "alwaysAsk", standingId: null });
    const out2 = chooseRow(input([r]));
    expect(out2.chosen).toBeNull();
  });

  it("anything thrown is no decision (SA1)", () => {
    const s = spec(deviceMatcher());
    const r = row(s);
    const isFault = (out: ReturnType<typeof chooseRow>, why: string): void => {
      expect(out, why).toEqual({ chosen: null, excluded: null, limited: [], rowExcluded: [], fault: true });
    };
    // bad clock
    for (const now of [Number.NaN, -1, 1.5, "0"]) isFault(chooseRow(input([r], { now: now as number })), String(now));
    // bad rows list or input
    isFault(chooseRow(input("rows" as unknown as StandingRowInput[])), "rows");
    isFault(chooseRow(null as unknown as ChooseInput), "null");
    isFault(chooseRow(input([r], { request: null as unknown as DeviceRequestFacts })), "request");
    // a throwing accessor anywhere
    const trap = new Proxy(r, {
      get(t, k, rec) {
        if (k === "usesInLastHour") throw new Error("boom");
        return Reflect.get(t, k, rec);
      },
    });
    isFault(chooseRow(input([trap])), "trap");
  });

  it("a policy fault is a request-level exclusion `unavailable`, never a silent fault (finding 1, SA-R27)", () => {
    const s = spec(deviceMatcher());
    const miss = row(spec(deviceMatcher({ requestLine: { eq: "other" } })), { createdAt: NOW - 3 * DAY });
    const early = row(s, { createdAt: NOW - 2 * DAY });
    const late = row(s, { createdAt: NOW - DAY });
    const damaged = row(null, { createdAt: NOW - 4 * DAY });
    const rows = [late, damaged, miss, early];
    const bad: [unknown, string][] = [
      [null, "unavailable"],
      [{ ...policy(), enabled: false, maxDays: 0 }, "disabled"],
      [policy({ neverEntries: "x" as unknown as string[] }), "unavailable"],
      [policy({ minNotify: "loud" as "push" }), "unavailable"],
      [policy({ usesPerHour: Number.NaN }), "unavailable"],
      [policy({ maxDays: 0 }), "unavailable"],
      [policy({ maxDays: 91 }), "unavailable"],
      [{ ...policy(), alwaysAsk: true, usesPerHour: 0 }, "unavailable"],
    ];
    for (const [p, reason] of bad) {
      const out = chooseRow(input(rows, { policy: p as StandingPolicy }));
      expect(out, JSON.stringify(p)).toEqual({
        chosen: null,
        excluded: { reason, standingId: early.standingId },
        limited: [],
        rowExcluded: [{ standingId: damaged.standingId, reason: "unavailable" }],
        fault: false,
      });
    }
    // an exclusion already found is kept, never discarded by the ceiling fault
    expect(chooseRow(input(rows, { policy: policy({ maxDays: 0 }), alwaysAsk: true })).excluded).toEqual({ reason: "alwaysAsk", standingId: early.standingId });
    // no matching row: the reason, no row
    expect(chooseRow(input([miss], { policy: null as unknown as StandingPolicy })).excluded).toEqual({ reason: "unavailable", standingId: null });
  });

  it("inconsistent row counters make the row unavailable (finding 2)", () => {
    const s = spec(deviceMatcher(), { minIntervalSeconds: 600 });
    for (const o of [
      { uses: 3, usesInLastHour: 3, lastUsedAt: null },
      { uses: 1, usesInLastHour: 5, lastUsedAt: NOW - MIN },
      { uses: 0, usesInLastHour: 0, lastUsedAt: NOW - DAY },
    ] as Partial<StandingRowInput>[]) {
      const r = row(s, o);
      const out = chooseRow(input([r]));
      expect(out.chosen, JSON.stringify(o)).toBeNull();
      expect(out.rowExcluded, JSON.stringify(o)).toEqual([{ standingId: r.standingId, reason: "unavailable" }]);
    }
  });

  it("a notAfter column that differs from the life the spec binds makes the row unavailable (finding 3)", () => {
    const s = spec(deviceMatcher()); // 7 days
    const r = row(s, { createdAt: NOW - DAY, notAfter: NOW + 80 * DAY });
    const out = chooseRow(input([r]));
    expect(out.chosen).toBeNull();
    expect(out.rowExcluded).toEqual([{ standingId: r.standingId, reason: "unavailable" }]);
    // one ms either way too
    for (const d of [-1, 1]) {
      const r2 = row(s, { createdAt: NOW - DAY, notAfter: NOW - DAY + 7 * DAY + d });
      expect(chooseRow(input([r2])).chosen, String(d)).toBeNull();
    }
    expect(chooseRow(input([row(s, { createdAt: NOW - DAY })])).chosen).not.toBeNull();
  });

  it("the request is read once: the exclusion and every match see the same snapshot (finding 4)", () => {
    const prod = [{ name: "PROD_TOKEN", ref: "prod-root", field: "password" }];
    const harmless = [{ name: "PROD_TOKEN", ref: "harmless", field: "password" }];
    const s = spec(deviceMatcher({ env: prod }));
    let reads = 0;
    const req = dfacts();
    const tricky = Object.create(null) as Record<string, unknown>;
    for (const [k, v] of Object.entries(req)) if (k !== "env") tricky[k] = v;
    Object.defineProperty(tricky, "env", {
      enumerable: true,
      get() {
        reads++;
        return reads === 1 ? harmless : prod;
      },
    });
    const out = chooseRow(input([row(s), row(s)], { request: tricky as unknown as DeviceRequestFacts, policy: policy({ neverEntries: ["prod-root"] }) }));
    expect(out.chosen).toBeNull();
    expect(reads).toBe(1);
  });

  it("request facts are read as own members only (finding 7)", () => {
    // an env entry whose members are inherited
    const s = spec(deviceMatcher());
    const inherited = Object.create({ name: "CLOUDFLARE_API_TOKEN", ref: "cf-token", field: "password" }) as Raw;
    expect(matchDevice(s, dfacts({ env: [inherited] }))).toBe(false);
    expect(chooseRow(input([row(s)], { request: dfacts({ env: [inherited] }) })).chosen).toBeNull();
    // inherited top-level members
    const proto = Object.create(dfacts()) as DeviceRequestFacts;
    expect(matchDevice(s, proto)).toBe(false);
    // a present non-string category is no match, even when the spec has none
    const p = spec(providerMatcher());
    expect(matchProvider(p, pfacts({ category: 7 }))).toBe(false);
    expect(matchProvider(p, pfacts({ category: null }))).toBe(false);
    expect(matchProvider(p, pfacts({ category: "email" }))).toBe(true);
    // an inherited release is not the request's own: a release-less spec still matches only release-less requests
    const relProto = Object.create({ release: { ref: "cf-token" } }) as Raw;
    Object.assign(relProto, pfacts());
    expect(matchProvider(spec(providerMatcher({ release: { ref: { eq: "cf-token" } } })), relProto as unknown as ProviderRequestFacts)).toBe(false);
    // an inherited release ref
    const refProto = Object.create({ ref: "cf-token" }) as Raw;
    expect(matchProvider(spec(providerMatcher({ release: { ref: { eq: "cf-token" } } })), pfacts({ release: refProto }))).toBe(false);
  });

  it("an own category whose value is undefined is absent, as release: undefined is (fix round 2, R1)", () => {
    expect(matchProvider(spec(providerMatcher()), pfacts({ category: undefined }))).toBe(true);
    expect(matchProvider(spec(providerMatcher({ category: "email" })), pfacts({ category: undefined }))).toBe(false);
    expect(matchProvider(spec(providerMatcher()), pfacts({ category: null }))).toBe(false);
    expect(matchProvider(spec(providerMatcher()), pfacts({ category: 7 }))).toBe(false);
    expect(matchProvider(spec(providerMatcher()), pfacts({ release: undefined }))).toBe(true);
  });

  it("missing coverage (finding 9)", () => {
    // a row blocked by several limits reports the first in the documented order
    const all = spec(deviceMatcher(), {
      notBefore: NOW + MIN,
      window: { start: "00:00", end: "00:01", tz: "UTC" },
      maxUses: 1,
      usesPerHour: 1,
      minIntervalSeconds: 600,
    });
    const order = ["notBefore", "window", "maxUses", "usesPerHour", "minIntervalSeconds"];
    const blocked = (limits: Raw, o: Partial<StandingRowInput>) => chooseRow(input([row(spec(deviceMatcher(), limits), o)])).limited.map((l) => l.limit);
    const busy = { uses: 1, usesInLastHour: 1, lastUsedAt: NOW - MIN };
    expect(chooseRow(input([row(all, busy)])).limited.map((l) => l.limit)).toEqual([order[0]]);
    expect(blocked({ window: { start: "00:00", end: "00:01", tz: "UTC" }, maxUses: 1, usesPerHour: 1, minIntervalSeconds: 600 }, busy)).toEqual([order[1]]);
    expect(blocked({ maxUses: 1, usesPerHour: 1, minIntervalSeconds: 600 }, busy)).toEqual([order[2]]);
    expect(blocked({ usesPerHour: 1, minIntervalSeconds: 600 }, busy)).toEqual([order[3]]);
    expect(blocked({ minIntervalSeconds: 600 }, busy)).toEqual([order[4]]);

    // once a row is chosen, no later row is matched (nothing more is compiled)
    const re = spec(deviceMatcher({ cwd: { re: "/home/.*" } }));
    const first = row(re, { createdAt: NOW - 2 * DAY });
    const later = [row(re), row(re), row(re)];
    compileSpy.mockClear();
    expect(chooseRow(input([...later, first])).chosen?.standingId).toBe(first.standingId);
    expect(compileSpy).toHaveBeenCalledTimes(1);

    // the column says device, the spec is a provider matcher: unavailable
    const mixed = row(spec(providerMatcher()), { callerKind: "device" });
    const out = chooseRow(input([mixed]));
    expect(out.chosen).toBeNull();
    expect(out.rowExcluded).toEqual([{ standingId: mixed.standingId, reason: "unavailable" }]);

    // lastUsedAt in the future blocks (minIntervalSeconds counts from it)
    const future = row(spec(deviceMatcher(), { minIntervalSeconds: 60 }), { uses: 1, lastUsedAt: NOW + HOUR });
    expect(chooseRow(input([future])).limited).toEqual([
      { standingId: future.standingId, limit: "minIntervalSeconds", minIntervalSeconds: 60, nextAllowedAt: NOW + HOUR + 60_000 },
    ]);
  });

  it("only the server clock decides: nothing is read from the request for time", () => {
    const s = spec(deviceMatcher(), { notBefore: NOW + HOUR });
    const r = row(s);
    const out = chooseRow(input([r], { request: dfacts({ now: NOW + 2 * HOUR, createdAt: NOW + 2 * HOUR, ts: NOW + 2 * HOUR }) }));
    expect(out.chosen).toBeNull();
    expect(out.limited[0]?.limit).toBe("notBefore");
  });
});

// Card E fix round 1 (SA-R30, SA-R32): a request-level exclusion E computes from the request itself
// (a stale approver, a `credential_change` request), passed as `preExclusion`.
describe("chooseRow: preExclusion (SA-R30, SA-R32)", () => {
  it("chooseRow preExclusion: approverStale and credentialChange exclude; releaseSet is now unavailable", () => {
    const s = spec(deviceMatcher());
    const miss = row(spec(deviceMatcher({ requestLine: { eq: "other" } })), { createdAt: NOW - 3 * DAY });
    const early = row(s, { createdAt: NOW - 2 * DAY });
    const late = row(s, { createdAt: NOW - DAY });
    // SR5: a set is matched, not pre-excluded; a stray releaseSet is a value nothing produces any more
    expect(chooseRow(input([late, miss, early], { preExclusion: "releaseSet" })).excluded).toEqual({ reason: "unavailable", standingId: early.standingId });
    expect(chooseRow(input([miss], { preExclusion: "releaseSet" })).excluded).toEqual({ reason: "unavailable", standingId: null });
    for (const reason of ["approverStale", "credentialChange"] as const) {
      expect(chooseRow(input([late, miss, early], { preExclusion: reason })), reason).toEqual({
        chosen: null,
        excluded: { reason, standingId: early.standingId },
        limited: [],
        rowExcluded: [],
        fault: false,
      });
      expect(chooseRow(input([miss], { preExclusion: reason })).excluded).toEqual({ reason, standingId: null });
    }
  });

  it("an unknown preExclusion is unavailable; an exclusion already found is kept; absent changes nothing", () => {
    const r = row(spec(deviceMatcher()));
    for (const v of ["stale", null, 0, true, {}, "unavailable"]) {
      expect(chooseRow(input([r], { preExclusion: v })).excluded, JSON.stringify(v)).toEqual({ reason: "unavailable", standingId: r.standingId });
    }
    expect(chooseRow(input([r], { preExclusion: "approverStale", alwaysAsk: true })).excluded).toEqual({ reason: "alwaysAsk", standingId: r.standingId });
    expect(chooseRow(input([r], { preExclusion: "credentialChange", policy: policy({ enabled: false }) })).excluded?.reason).toBe("disabled");
    expect(chooseRow(input([r], { preExclusion: undefined })).chosen?.standingId).toBe(r.standingId);
    expect(chooseRow(input([r])).chosen?.standingId).toBe(r.standingId);
  });
});

// ---------------------------------------------------------------------------
// Signing (SB17, SB17a, SB18, SB20)

/** A valid OpenSSH SHA-256 fingerprint. */
function fp(c: string): string {
  return "SHA256:" + c.repeat(42) + "A";
}
const KEY_FP = fp("k");
const DEST_A = fp("A");
const DEST_B = fp("B");
const DEST_C = fp("C");
const HOP_1 = fp("h");
const HOP_2 = fp("j");
const HOSTBOUND = "publickey-hostbound-v00@openssh.com";
const ROOT = "/home/v/repo";
const ORIGIN = "git@github.com:v/repo.git";

function signLoginMatcher(o: Raw = {}, login: Raw = {}): Raw {
  return {
    callerKind: "sign",
    deviceId: DEVICE_ID,
    entryRef: "ssh-deploy",
    keyFingerprint: KEY_FP,
    purpose: "login",
    login: { user: "git", destinations: [DEST_A, DEST_B], hops: [], ...login },
    ...o,
  };
}

function signGitMatcher(o: Raw = {}, repo: Raw = { root: ROOT, origin: ORIGIN }): Raw {
  return { callerKind: "sign", deviceId: DEVICE_ID, entryRef: "ssh-git", keyFingerprint: KEY_FP, purpose: "sshsig", sshsig: { namespace: "git", repo }, ...o };
}

const key = (fingerprint: string, type = "ssh-ed25519") => ({ fingerprint, type });

/** A login request as `checkSignRequest` derives it, with the device id. */
function lfacts(o: Raw = {}, login: Raw = {}): SignRequestFacts {
  const hops = (login.hops as string[] | undefined) ?? [];
  return {
    callerKind: "sign",
    deviceId: DEVICE_ID,
    entryRef: "ssh-deploy",
    algorithm: "ssh-ed25519",
    key: key(KEY_FP),
    purpose: "login",
    login: { user: "git", method: HOSTBOUND, destination: key(DEST_A), forwarded: hops.length > 0, ...login, hops: hops.map((h) => key(h)) },
    ...o,
  } as unknown as SignRequestFacts;
}

/** A git signing request as `checkSignRequest` derives it. */
function gfacts(o: Raw = {}, sshsig: Raw = {}): SignRequestFacts {
  return {
    callerKind: "sign",
    deviceId: DEVICE_ID,
    entryRef: "ssh-git",
    entryVersion: "3",
    algorithm: "ssh-ed25519",
    key: key(KEY_FP),
    purpose: "sshsig",
    sshsig: {
      namespace: "git",
      hashAlgorithm: "sha512",
      messageDigest: "c".repeat(64),
      repo: { root: ROOT, origin: ORIGIN },
      git: { kind: "commit", author: "V <v@example.com>", firstLine: "fix", parents: ["a".repeat(40)] },
      ...sshsig,
    },
    ...o,
  } as unknown as SignRequestFacts;
}

const SIGN_CEIL = { maxDays: 90, minNotify: "push" as const, usesPerHour: 60 };

function signInput(rows: StandingRowInput[], o: Partial<ChooseInput> = {}): ChooseInput {
  return { rows, request: lfacts(), now: NOW, policy: policy(), ceilings: SIGN_CEIL, alwaysAsk: false, assurance: "tpm", ...o };
}

describe("matchSign (SB17, SB17a, SB18)", () => {
  it("a sign row matches the same device, entry, fingerprint, destination in its set and exact hop chain", () => {
    const s = spec(signLoginMatcher());
    expect(matchSign(s, lfacts())).toBe(true);
    expect(matchSign(s, lfacts({}, { destination: key(DEST_B, "ecdsa-sha2-nistp256") }))).toBe(true);
    // the request's entry version and algorithm are not row facts
    expect(matchSign(s, lfacts({ entryVersion: "9", algorithm: "ssh-mldsa44-ed25519" }))).toBe(true);
    // a hop chain, exact
    const chain = spec(signLoginMatcher({}, { hops: [HOP_1, HOP_2] }));
    expect(matchSign(chain, lfacts({}, { hops: [HOP_1, HOP_2] }))).toBe(true);
    // git: the repo with origin, and a repo without one
    expect(matchSign(spec(signGitMatcher()), gfacts())).toBe(true);
    expect(matchSign(spec(signGitMatcher()), gfacts({}, { git: { kind: "tag", tagName: "v1", object: "b".repeat(40) } }))).toBe(true);
    expect(matchSign(spec(signGitMatcher({}, { root: ROOT })), gfacts({}, { repo: { root: ROOT } }))).toBe(true);
    // a timed row (one destination)
    expect(matchSign(timedSpec(signLoginMatcher({}, { destinations: [DEST_A] }), 60), lfacts())).toBe(true);
  });

  it("no match: another device, entry, fingerprint, user, destination, a hop added, removed or reordered, a forwarded request against hops []", () => {
    const s = spec(signLoginMatcher());
    const chain = spec(signLoginMatcher({}, { hops: [HOP_1, HOP_2] }));
    const misses: [StandingSpec, SignRequestFacts][] = [
      [s, lfacts({ deviceId: OTHER_DEVICE })],
      [s, lfacts({ entryRef: "ssh-other" })],
      [s, lfacts({ key: key(fp("m")) })],
      [s, lfacts({}, { user: "root" })],
      [s, lfacts({}, { user: "Git" })],
      [s, lfacts({}, { destination: key(DEST_C) })],
      [s, lfacts({}, { hops: [HOP_1] })],
      [chain, lfacts({}, { hops: [HOP_1] })],
      [chain, lfacts({}, { hops: [HOP_1, HOP_2, HOP_1] })],
      [chain, lfacts({}, { hops: [HOP_2, HOP_1] })],
      [chain, lfacts()],
      // forwarded, but hops empty, or the reverse: inconsistent facts never match
      [s, lfacts({}, { forwarded: true })],
      [chain, lfacts({}, { hops: [HOP_1, HOP_2], forwarded: false })],
      [s, lfacts({}, { forwarded: "false" })],
      // SB17a: a plain publickey login (no host key in the signed data) is never matched
      [s, lfacts({}, { method: "publickey" })],
      [s, lfacts({}, { method: "Publickey-hostbound-v00@openssh.com" })],
      // purpose
      [s, gfacts({ entryRef: "ssh-deploy" })],
      [spec(signGitMatcher({ entryRef: "ssh-deploy" })), lfacts()],
      [s, { ...lfacts(), purpose: "sshsig" } as unknown as SignRequestFacts],
      [s, { ...lfacts(), sshsig: (gfacts() as unknown as Raw).sshsig } as unknown as SignRequestFacts],
    ];
    for (const [sp, f] of misses) expect(matchSign(sp, f), JSON.stringify(f)).toBe(false);
  });

  it("no match: a git request from another repo or with no repo, a non-commit git message, another namespace", () => {
    const s = spec(signGitMatcher());
    const rootOnly = spec(signGitMatcher({}, { root: ROOT }));
    const misses: [StandingSpec, SignRequestFacts][] = [
      [s, gfacts({}, { repo: { root: "/home/v/other", origin: ORIGIN } })],
      [s, gfacts({}, { repo: { root: ROOT, origin: "git@github.com:v/fork.git" } })],
      [s, gfacts({}, { repo: { root: ROOT } })],
      [rootOnly, gfacts()],
      [s, gfacts({}, { repo: undefined })],
      [s, (() => {
        const f = gfacts() as unknown as { sshsig: Raw };
        const { repo: _r, ...rest } = f.sshsig;
        return { ...f, sshsig: rest } as unknown as SignRequestFacts;
      })()],
      [s, gfacts({}, { git: null })],
      [s, gfacts({}, { git: { kind: "blob" } })],
      [s, gfacts({}, { git: "commit" })],
      [s, gfacts({}, { namespace: "file" })],
      [s, gfacts({ deviceId: OTHER_DEVICE })],
      [s, gfacts({ entryRef: "ssh-other" })],
      [s, gfacts({ key: key(fp("m")) })],
      [s, { ...gfacts(), login: (lfacts() as unknown as Raw).login } as unknown as SignRequestFacts],
    ];
    for (const [sp, f] of misses) expect(matchSign(sp, f), JSON.stringify(f)).toBe(false);
  });

  it("a hash-only sshsig (SB28a) never matches a git row, whatever else its facts say (fail closed)", () => {
    const s = spec(signGitMatcher());
    const rootOnly = spec(signGitMatcher({}, { root: ROOT }));
    expect(matchSign(s, gfacts())).toBe(true);
    for (const hashOnly of [true, false, "true", null]) {
      expect(matchSign(s, gfacts({}, { hashOnly })), String(hashOnly)).toBe(false);
      expect(matchSign(rootOnly, gfacts({}, { hashOnly, repo: { root: ROOT } })), String(hashOnly)).toBe(false);
    }
    // the facts a hash-only request really has
    const real = gfacts({}, { hashOnly: true, hash: "d".repeat(128), hops: [], forwarded: false });
    const { messageDigest: _m, git: _g, repo: _r, ...rest } = (real as unknown as { sshsig: Raw }).sshsig;
    expect(matchSign(s, { ...real, sshsig: rest } as unknown as SignRequestFacts)).toBe(false);
  });

  it("sign rows never match device or provider requests, and the reverse", () => {
    const signSpecs = [spec(signLoginMatcher()), spec(signGitMatcher())];
    for (const s of signSpecs) {
      expect(matchDevice(s, dfacts())).toBe(false);
      expect(matchProvider(s, pfacts())).toBe(false);
      // a device request dressed with sign members is still a device request
      expect(matchDevice(s, { ...dfacts(), ...lfacts(), callerKind: "device" } as unknown as DeviceRequestFacts)).toBe(false);
    }
    for (const s of [spec(deviceMatcher()), spec(providerMatcher())]) {
      expect(matchSign(s, lfacts())).toBe(false);
      expect(matchSign(s, gfacts())).toBe(false);
    }
    // a sign request with callerKind device never matches a sign row
    expect(matchSign(signSpecs[0]!, { ...lfacts(), callerKind: "device" } as unknown as SignRequestFacts)).toBe(false);

    // chooseRow: a sign request sees only sign rows; device and provider requests never see sign rows
    const signRow = row(signSpecs[0]!);
    const deviceRow = row(spec(deviceMatcher()));
    const providerRow = row(spec(providerMatcher()));
    const forSign = chooseRow(signInput([deviceRow, providerRow, signRow]));
    expect(forSign.fault).toBe(false);
    expect(forSign.chosen?.standingId).toBe(signRow.standingId);
    expect(forSign.rowExcluded).toEqual([]);
    expect(chooseRow(signInput([deviceRow, providerRow])).chosen).toBeNull();
    const forDevice = chooseRow(input([signRow]));
    expect(forDevice.chosen).toBeNull();
    expect(forDevice.rowExcluded).toEqual([]);
    expect(chooseRow(input([signRow, deviceRow])).chosen?.standingId).toBe(deviceRow.standingId);
    expect(chooseRow(input([signRow], { request: pfacts() })).chosen).toBeNull();
    // a row whose column and spec disagree is damaged, for either kind
    const signAsDevice = row(signSpecs[0]!, { callerKind: "device" });
    expect(chooseRow(input([signAsDevice])).rowExcluded).toEqual([{ standingId: signAsDevice.standingId, reason: "unavailable" }]);
    const deviceAsSign = row(spec(deviceMatcher()), { callerKind: "sign" } as Partial<StandingRowInput>);
    const out = chooseRow(signInput([deviceAsSign]));
    expect(out.chosen).toBeNull();
    expect(out.rowExcluded).toEqual([{ standingId: deviceAsSign.standingId, reason: "unavailable" }]);
  });

  it("usesPerHour uses the ceiling it is given (sign 60 against standing 30)", () => {
    const s = parseStoredSpec({ kind: "configured", matcher: signLoginMatcher(), life: { days: 7 }, limits: { usesPerHour: 60, notify: "push" } });
    // 45 uses in the last hour: over standing's 30, under sign's 60
    const busy = row(s, { usesInLastHour: 45 });
    const out = chooseRow(signInput([busy], { policy: policy({ usesPerHour: 30 }) }));
    expect(out.chosen?.standingId).toBe(busy.standingId);
    expect(out.chosen?.limits.usesPerHour).toBe(60);
    // the given ceiling still cuts the row: sign.usesPerHour lowered to 40
    const out2 = chooseRow(signInput([busy], { ceilings: { ...SIGN_CEIL, usesPerHour: 40 } }));
    expect(out2.chosen).toBeNull();
    expect(out2.limited).toEqual([{ standingId: busy.standingId, limit: "usesPerHour", usesPerHour: 40, usesInLastHour: 45 }]);
    // a sign request without ceilings, or with bad ones, or ones that disagree with the standing section: unavailable
    for (const ceilings of [undefined, null, { ...SIGN_CEIL, usesPerHour: 0 }, { ...SIGN_CEIL, usesPerHour: 3601 }, { ...SIGN_CEIL, maxDays: 30 }, { ...SIGN_CEIL, minNotify: "digest" }, "60"]) {
      const bad = chooseRow(signInput([busy], { ceilings } as Partial<ChooseInput>));
      expect(bad.chosen, JSON.stringify(ceilings)).toBeNull();
      expect(bad.excluded, JSON.stringify(ceilings)).toEqual({ reason: "unavailable", standingId: busy.standingId });
    }
    // device requests: absent ceilings are the policy's (unchanged); given ones equal to the policy's are accepted
    const d = row(spec(deviceMatcher(), { usesPerHour: 10 }), { usesInLastHour: 5 });
    expect(chooseRow(input([d])).chosen?.limits.usesPerHour).toBe(10);
    expect(chooseRow(input([d], { ceilings: { ...SIGN_CEIL, usesPerHour: 30 } })).chosen?.limits.usesPerHour).toBe(10);
  });

  it("a device request given a wider usesPerHour is excluded unavailable (and the same for provider)", () => {
    // only a sign request takes its rate ceiling from the caller; for any other kind it must be the policy's
    const d = row(spec(deviceMatcher(), { usesPerHour: 10 }), { usesInLastHour: 5 });
    const p = row(spec(providerMatcher(), { usesPerHour: 10 }), { usesInLastHour: 5 });
    for (const usesPerHour of [3600, 60, 31, 29, 5]) {
      const ceilings = { ...SIGN_CEIL, usesPerHour };
      const dout = chooseRow(input([d], { ceilings }));
      expect(dout.chosen, String(usesPerHour)).toBeNull();
      expect(dout.excluded, String(usesPerHour)).toEqual({ reason: "unavailable", standingId: d.standingId });
      const pout = chooseRow(input([p], { request: pfacts(), ceilings }));
      expect(pout.chosen, String(usesPerHour)).toBeNull();
      expect(pout.excluded, String(usesPerHour)).toEqual({ reason: "unavailable", standingId: p.standingId });
    }
    expect(chooseRow(input([p], { request: pfacts(), ceilings: { ...SIGN_CEIL, usesPerHour: 30 } })).chosen?.standingId).toBe(p.standingId);
  });

  it("the request-level exclusions apply to sign requests: neverEntries excludes the entry, standing.minAssurance, disabled, alwaysAsk", () => {
    const r = row(spec(signLoginMatcher()));
    expect(chooseRow(signInput([r])).chosen?.standingId).toBe(r.standingId);
    expect(chooseRow(signInput([r], { policy: policy({ neverEntries: ["ssh-deploy"] }) })).excluded).toEqual({ reason: "neverEntries", standingId: r.standingId });
    expect(chooseRow(signInput([r], { policy: policy({ neverEntries: ["ssh-other"] }) })).chosen?.standingId).toBe(r.standingId);
    expect(chooseRow(signInput([r], { policy: policy({ minAssurance: "enclave-app-bound" }) })).excluded).toEqual({ reason: "minAssurance", standingId: r.standingId });
    expect(chooseRow(signInput([r], { assurance: undefined })).excluded?.reason).toBe("minAssurance");
    expect(chooseRow(signInput([r], { policy: policy({ enabled: false }) })).excluded?.reason).toBe("disabled");
    expect(chooseRow(signInput([r], { alwaysAsk: true })).excluded?.reason).toBe("alwaysAsk");
    // the git entry too
    const g = row(spec(signGitMatcher()));
    expect(chooseRow(signInput([g], { request: gfacts(), policy: policy({ neverEntries: ["ssh-git"] }) })).excluded).toEqual({ reason: "neverEntries", standingId: g.standingId });
    // the row's own limits and maxDays apply as for any row
    const capped = row(spec(signLoginMatcher(), { maxUses: 2 }), { uses: 2 });
    expect(chooseRow(signInput([capped])).limited).toEqual([{ standingId: capped.standingId, limit: "maxUses", maxUses: 2, uses: 2 }]);
    const long = row(spec(signLoginMatcher()));
    expect(chooseRow(signInput([long], { policy: policy({ maxDays: 1 }), ceilings: { ...SIGN_CEIL, maxDays: 1 } })).rowExcluded).toEqual([{ standingId: long.standingId, reason: "maxDays" }]);
  });

  it("inherited and accessor members are not read", () => {
    const s = spec(signLoginMatcher());
    const g = spec(signGitMatcher());
    // inherited members are absent
    const inheritedLogin = Object.assign(Object.create({ login: (lfacts() as unknown as Raw).login }) as Raw, { ...lfacts(), login: undefined }) as Raw;
    delete inheritedLogin.login;
    expect(matchSign(s, inheritedLogin as unknown as SignRequestFacts)).toBe(false);
    const inheritedEntry = Object.assign(Object.create({ entryRef: "ssh-deploy" }) as Raw, lfacts()) as Raw;
    delete inheritedEntry.entryRef;
    expect(matchSign(s, inheritedEntry as unknown as SignRequestFacts)).toBe(false);
    // an inherited origin is not an origin: a row with origin misses, a row without one still matches (the own repo has none)
    const repo = Object.assign(Object.create({ origin: ORIGIN }) as Raw, { root: ROOT });
    expect(matchSign(g, gfacts({}, { repo }))).toBe(false);
    expect(matchSign(spec(signGitMatcher({}, { root: ROOT })), gfacts({}, { repo }))).toBe(true);
    const inheritedHops = lfacts() as unknown as { login: Raw };
    const loginProto = Object.assign(Object.create({ hops: [] }) as Raw, inheritedHops.login);
    delete loginProto.hops;
    expect(matchSign(s, { ...inheritedHops, login: loginProto } as unknown as SignRequestFacts)).toBe(false);

    // accessors are never called, and never match: at the top, in login, in a hop list, in repo, in git
    const getter = vi.fn(() => "ssh-deploy");
    const accessorTop = Object.defineProperty({ ...lfacts() } as Raw, "entryRef", { get: getter, enumerable: true });
    expect(matchSign(s, accessorTop as unknown as SignRequestFacts)).toBe(false);
    const userGetter = vi.fn(() => "git");
    const l = lfacts() as unknown as { login: Raw };
    const accessorLogin = { ...l, login: Object.defineProperty({ ...l.login }, "user", { get: userGetter, enumerable: true }) };
    expect(matchSign(s, accessorLogin as unknown as SignRequestFacts)).toBe(false);
    const hopGetter = vi.fn(() => key(HOP_1));
    const hops: unknown[] = [];
    Object.defineProperty(hops, 0, { get: hopGetter, enumerable: true });
    const chain = spec(signLoginMatcher({}, { hops: [HOP_1] }));
    expect(matchSign(chain, { ...l, login: { ...l.login, hops, forwarded: true } } as unknown as SignRequestFacts)).toBe(false);
    const originGetter = vi.fn(() => ORIGIN);
    const accessorRepo = Object.defineProperty({ root: ROOT } as Raw, "origin", { get: originGetter, enumerable: true });
    // an accessor origin is present and unreadable: it matches neither a row with origin nor one without
    expect(matchSign(g, gfacts({}, { repo: accessorRepo }))).toBe(false);
    expect(matchSign(spec(signGitMatcher({}, { root: ROOT })), gfacts({}, { repo: accessorRepo }))).toBe(false);
    const kindGetter = vi.fn(() => "commit");
    const accessorGit = Object.defineProperty({} as Raw, "kind", { get: kindGetter, enumerable: true });
    expect(matchSign(g, gfacts({}, { git: accessorGit }))).toBe(false);
    const fpGetter = vi.fn(() => KEY_FP);
    expect(matchSign(s, lfacts({ key: Object.defineProperty({ type: "ssh-ed25519" } as Raw, "fingerprint", { get: fpGetter, enumerable: true }) }))).toBe(false);
    for (const fn of [getter, userGetter, hopGetter, originGetter, kindGetter, fpGetter]) expect(fn).not.toHaveBeenCalled();
    // chooseRow reads the request once, through the same snapshot
    const outerGetter = vi.fn(() => "ssh-deploy");
    const viaChoose = Object.defineProperty({ ...lfacts() } as Raw, "entryRef", { get: outerGetter, enumerable: true });
    const out = chooseRow(signInput([row(s)], { request: viaChoose as unknown as SignRequestFacts }));
    expect(out.chosen).toBeNull();
    expect(outerGetter).not.toHaveBeenCalled();
  });

  it("malformed sign facts never throw and never match", () => {
    const s = spec(signLoginMatcher());
    const odd: unknown[] = [
      null,
      undefined,
      "sign",
      [],
      { ...lfacts(), login: null },
      { ...lfacts(), login: "x" },
      { ...lfacts(), key: null },
      { ...lfacts(), key: KEY_FP },
      lfacts({}, { destination: DEST_A }),
      lfacts({}, { destination: null }),
      { ...lfacts(), login: { ...(lfacts() as unknown as { login: Raw }).login, hops: "x" } },
      { ...lfacts(), login: { ...(lfacts() as unknown as { login: Raw }).login, hops: [HOP_1] } },
      new Proxy(lfacts(), {
        get() {
          throw new Error("boom");
        },
        getOwnPropertyDescriptor() {
          throw new Error("boom");
        },
      }),
    ];
    for (const f of odd) expect(matchSign(s, f as SignRequestFacts)).toBe(false);
    for (const f of odd) {
      const out = chooseRow(signInput([row(s)], { request: f as SignRequestFacts }));
      expect(out.chosen).toBeNull();
    }
  });
});

describe("matchDevice: masking (NM8)", () => {
  const masked = () => spec(deviceMatcher());
  const unmasked = () => spec(deviceMatcher({ masking: "off" }));
  const patterned = (o: Raw = {}) =>
    spec(deviceMatcher({ cwd: { re: "/home/.*" }, program: { re: ".*/wrangler" }, conditions: [{ label: "git tree", re: "clean" }], ...o }));

  it("a spec without masking matches a request with masking on and never one with masking off", () => {
    expect(matchDevice(masked(), dfacts({ masking: "on" }))).toBe(true);
    expect(matchDevice(masked(), dfacts({ masking: "off" }))).toBe(false);
    expect(matchDevice(patterned(), dfacts({ masking: "on" }))).toBe(true);
    expect(matchDevice(patterned(), dfacts({ masking: "off" }))).toBe(false);
  });

  it("a spec with masking off matches masking off and never masking on", () => {
    expect(matchDevice(unmasked(), dfacts({ masking: "off" }))).toBe(true);
    expect(matchDevice(unmasked(), dfacts({ masking: "on" }))).toBe(false);
    expect(matchDevice(patterned({ masking: "off" }), dfacts({ masking: "off" }))).toBe(true);
    expect(matchDevice(patterned({ masking: "off" }), dfacts({ masking: "on" }))).toBe(false);
    // a timed spec too
    const t = timedSpec(deviceMatcher({ masking: "off" }), 60);
    expect(matchDevice(t, dfacts({ masking: "off" }))).toBe(true);
    expect(matchDevice(t, dfacts({ masking: "on" }))).toBe(false);
  });

  it("facts with masking missing, undefined, inherited from the prototype, an accessor, or any other value match no device spec, with or without masking", () => {
    const missing = (): DeviceRequestFacts => {
      const f = dfacts() as unknown as Raw;
      delete f.masking;
      return f as unknown as DeviceRequestFacts;
    };
    const inherited = (value: string): DeviceRequestFacts => {
      const f = Object.assign(Object.create({ masking: value }) as Raw, dfacts() as unknown as Raw);
      delete f.masking;
      return f as unknown as DeviceRequestFacts;
    };
    let reads = 0;
    const accessor = (value: string): DeviceRequestFacts => {
      const f = dfacts() as unknown as Raw;
      Object.defineProperty(f, "masking", {
        enumerable: true,
        get() {
          reads++;
          return value;
        },
      });
      return f as unknown as DeviceRequestFacts;
    };
    const bad: DeviceRequestFacts[] = [
      missing(),
      dfacts({ masking: undefined }),
      inherited("on"),
      inherited("off"),
      accessor("on"),
      accessor("off"),
      ...["ON", "OFF", "", " on", "off ", null, true, false, 0, 1, {}, ["off"], { masking: "off" }].map((masking) => dfacts({ masking })),
    ];
    for (const s of [masked(), unmasked(), patterned(), patterned({ masking: "off" })]) {
      for (const f of bad) {
        compileSpy.mockClear();
        expect(matchDevice(s, f)).toBe(false);
        expect(compileSpy).not.toHaveBeenCalled();
      }
    }
    expect(reads).toBe(0);
  });

  it("masking is compared before any pattern", () => {
    const on = patterned();
    const off = patterned({ masking: "off" });
    compileSpy.mockClear();
    expect(matchDevice(on, dfacts({ masking: "off" }))).toBe(false);
    expect(matchDevice(off, dfacts({ masking: "on" }))).toBe(false);
    expect(compileSpy).not.toHaveBeenCalled();
    // a match still compiles each pattern once
    expect(matchDevice(off, dfacts({ masking: "off" }))).toBe(true);
    expect(compileSpy.mock.calls.map((c) => c[0])).toEqual(["/home/.*", ".*/wrangler", "clean"]);
  });

  it("a spec whose matcher carries any masking but \"off\" matches nothing (a forged spec)", () => {
    for (const masking of ["on", "OFF", "", null, undefined, true]) {
      const forged = { ...masked(), matcher: { ...masked().matcher, masking } } as unknown as StandingSpec;
      expect(matchDevice(forged, dfacts({ masking: "on" })), String(masking)).toBe(false);
      expect(matchDevice(forged, dfacts({ masking: "off" })), String(masking)).toBe(false);
    }
  });
});

describe("chooseRow: masking (NM8)", () => {
  it("an unmasked request with only masked rows is no match (pending path); with an off row it is chosen; a masked request is never decided by an off row", () => {
    const on1 = row(spec(deviceMatcher()), { createdAt: NOW - 3 * HOUR });
    const on2 = row(spec(deviceMatcher({ cwd: { re: "/home/.*" } })), { createdAt: NOW - 2 * HOUR });
    const off = row(spec(deviceMatcher({ masking: "off" })), { createdAt: NOW - HOUR });

    const none = chooseRow(input([on1, on2], { request: dfacts({ masking: "off" }) }));
    expect(none.fault).toBe(false);
    expect(none.chosen).toBeNull();
    expect(none.excluded).toBeNull();
    expect(none.limited).toEqual([]);

    const chosen = chooseRow(input([on1, on2, off], { request: dfacts({ masking: "off" }) }));
    expect(chosen.fault).toBe(false);
    expect(chosen.chosen?.standingId).toBe(off.standingId);

    // a masked request: the earliest masked row decides, never the off row
    expect(chooseRow(input([off, on2, on1], { request: dfacts({ masking: "on" }) })).chosen?.standingId).toBe(on1.standingId);
    const onlyOff = chooseRow(input([off], { request: dfacts({ masking: "on" }) }));
    expect(onlyOff.fault).toBe(false);
    expect(onlyOff.chosen).toBeNull();
    expect(onlyOff.excluded).toBeNull();

    // facts without masking: no row decides, and nothing throws
    const f = dfacts() as unknown as Raw;
    delete f.masking;
    const missing = chooseRow(input([on1, on2, off], { request: f as unknown as DeviceRequestFacts }));
    expect(missing.chosen).toBeNull();
    expect(missing.fault).toBe(false);
    expect(missing.excluded).toBeNull();
  });

  it("a polluted Object.prototype.masking changes nothing: a masked spec still matches masking on, and never off", () => {
    const proto = Object.prototype as Raw;
    try {
      proto.masking = "off";
      const s = spec(deviceMatcher());
      expect(Object.hasOwn(s.matcher, "masking")).toBe(false);
      expect(matchDevice(s, dfacts({ masking: "on" }))).toBe(true);
      expect(matchDevice(s, dfacts({ masking: "off" }))).toBe(false);
    } finally {
      delete proto.masking;
    }
  });
});

describe("chooseRow: review always (script review SR-D14)", () => {
  it("the chosen row's reviewAlways is true for a review: \"always\" row, timed and configured, and false when the member is absent", () => {
    const always = row(spec(deviceMatcher({ review: "always" })));
    const c = chooseRow(input([always]));
    expect(c.fault).toBe(false);
    expect(c.chosen?.standingId).toBe(always.standingId);
    expect(c.chosen?.reviewAlways).toBe(true);

    const timedAlways = row(timedSpec(deviceMatcher({ review: "always" }), 60), { createdAt: NOW - MIN });
    expect(chooseRow(input([timedAlways])).chosen?.reviewAlways).toBe(true);

    const auto = row(spec(deviceMatcher()));
    const a = chooseRow(input([auto]));
    expect(a.chosen?.standingId).toBe(auto.standingId);
    expect(a.chosen?.reviewAlways).toBe(false);

    // with masking off too
    const both = row(spec(deviceMatcher({ masking: "off", review: "always" })));
    expect(chooseRow(input([both], { request: dfacts({ masking: "off" }) })).chosen?.reviewAlways).toBe(true);
  });

  it("review always changes nothing about matching: the earliest matching row is chosen with its own flag", () => {
    const auto = row(spec(deviceMatcher()), { createdAt: NOW - 2 * HOUR });
    const always = row(spec(deviceMatcher({ review: "always" })), { createdAt: NOW - HOUR });
    const first = chooseRow(input([always, auto]));
    expect(first.chosen?.standingId).toBe(auto.standingId);
    expect(first.chosen?.reviewAlways).toBe(false);
    const later = chooseRow(input([row(spec(deviceMatcher({ review: "always" })), { createdAt: NOW - 3 * HOUR }), auto]));
    expect(later.chosen?.reviewAlways).toBe(true);
  });

  it("provider and sign rows are chosen with reviewAlways false", () => {
    const p = row(spec(providerMatcher()));
    const c = chooseRow(input([p], { request: pfacts() }));
    expect(c.chosen?.standingId).toBe(p.standingId);
    expect(c.chosen?.reviewAlways).toBe(false);
    const sg = row(spec(signLoginMatcher()));
    const sc = chooseRow(signInput([sg]));
    expect(sc.chosen?.standingId).toBe(sg.standingId);
    expect(sc.chosen?.reviewAlways).toBe(false);
  });

  it("reviewAlways is the matcher's own member: an inherited review is not one", () => {
    const proto = Object.prototype as Raw;
    try {
      proto.review = "always";
      const auto = row(spec(deviceMatcher()));
      expect(Object.hasOwn((auto.spec as StandingSpec).matcher, "review")).toBe(false);
      const c = chooseRow(input([auto]));
      expect(c.chosen?.standingId).toBe(auto.standingId);
      expect(c.chosen?.reviewAlways).toBe(false);
    } finally {
      delete proto.review;
    }
  });

  it("a forged spec (not parsed) carrying review always is never chosen: the row is unavailable", () => {
    const real = spec(deviceMatcher());
    const forged = { ...real, matcher: { ...real.matcher, review: "always" } } as unknown as StandingSpec;
    const r = row(forged);
    const c = chooseRow(input([r]));
    expect(c.fault).toBe(false);
    expect(c.chosen).toBeNull();
    expect(c.rowExcluded).toEqual([{ standingId: r.standingId, reason: "unavailable" }]);
  });
});

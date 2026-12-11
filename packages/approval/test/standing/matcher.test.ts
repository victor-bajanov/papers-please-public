// SPDX-License-Identifier: BUSL-1.1
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as engine from "../../src/standing/engine";
import {
  chooseRow,
  matchDevice,
  matchProvider,
  type ChooseInput,
  type DeviceRequestFacts,
  type ProviderRequestFacts,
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
    callerKind: (s?.matcher.callerKind ?? "device") as "device" | "provider",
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
  it("approverStale and credentialChange each exclude, naming the earliest matching row; nothing is chosen", () => {
    const s = spec(deviceMatcher());
    const miss = row(spec(deviceMatcher({ requestLine: { eq: "other" } })), { createdAt: NOW - 3 * DAY });
    const early = row(s, { createdAt: NOW - 2 * DAY });
    const late = row(s, { createdAt: NOW - DAY });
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

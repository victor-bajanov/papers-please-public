// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { DEFAULT_POLICY } from "../../src/tenant/policy";
import {
  DEFAULT_LIMITS,
  LIVE_HOSTS_DEFAULT,
  LIVE_HOSTS_MAX,
  checkCreate,
  checkLimits,
  checkHeld,
  nextDeadline,
  pushesPaused,
  recordCreate,
  recordDecided,
  recordDenied,
  recordExpired,
  tidy,
  type CreateKey,
} from "../../src/user/limits";
import { inUserDo } from "./support";

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

const KEY: CreateKey = {
  deployment: "gmail-test",
  sessionRef: "0123456789abcdef",
  capability: "gmail:delete",
  targetKey: "f".repeat(64),
};
const OTHER_SESSION = "fedcba9876543210";

const L = DEFAULT_LIMITS;

describe("limits: defaults", () => {
  it("match §5.5 and Q13", () => {
    expect(L).toEqual({
      openPerUser: 3,
      createdPer10Min: 10,
      createdPerDay: 60,
      createdPerDeploymentPer10Min: 6,
      denyCoolDownSeconds: 600,
      sessionLockAfterDenials: 3,
      sessionLockSeconds: 3600,
      expiredStreakPause: 3,
      expiredPauseSeconds: 900,
    });
  });
});

describe("limits: live released hosts constants (RS-03)", () => {
  it("DEFAULT_LIMITS and checkLimits are unchanged by the new key", async () => {
    expect(LIVE_HOSTS_DEFAULT).toBe(5);
    expect(LIVE_HOSTS_MAX).toBe(100);
    // the cap is not a creation limit: the key list the limits store checks is pinned without it
    expect(Object.keys(L)).toEqual([
      "openPerUser",
      "createdPer10Min",
      "createdPerDay",
      "createdPerDeploymentPer10Min",
      "denyCoolDownSeconds",
      "sessionLockAfterDenials",
      "sessionLockSeconds",
      "expiredStreakPause",
      "expiredPauseSeconds",
    ]);
    expect("liveReleasedHostsPerSession" in L).toBe(false);
    // a tenant policy's limits (which carry the cap) still pass checkLimits, and the cap's value is not read there
    expect(() => checkLimits(DEFAULT_POLICY.limits)).not.toThrow();
    expect(() => checkLimits({ ...L, liveReleasedHostsPerSession: 0 } as typeof L)).not.toThrow();
    await inUserDo((s) => {
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, DEFAULT_POLICY.limits, s.now())).toEqual({ ok: true });
    });
  });
});

describe("limits: creation rate", () => {
  it("4th open approval → rate_limited", async () => {
    await inUserDo((s) => {
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 2 }, L, s.now())).toEqual({ ok: true });
      const r = checkCreate(s.storage, { ...KEY, openApprovals: 3, openNextExpiresAt: s.now() + 90_500 }, L, s.now());
      expect(r).toEqual({ ok: false, status: "rate_limited", retryAfterSeconds: 91 });
      // without an expiry hint the retry is still positive
      const r2 = checkCreate(s.storage, { ...KEY, openApprovals: 3 }, L, s.now());
      expect(r2.ok === false && r2.retryAfterSeconds > 0).toBe(true);
    });
  });

  it("11th in 10 minutes → rate_limited with retryAfter to the window edge", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      for (let i = 0; i < 10; i++) {
        clock.set(t0 + i * 30_000);
        const k = { ...KEY, deployment: i % 2 === 0 ? "gmail-test" : "xero-test", openApprovals: 0 };
        expect(checkCreate(s.storage, k, L, s.now()).ok).toBe(true);
        recordCreate(s.storage, k, s.now());
      }
      clock.set(t0 + 5 * MIN);
      // the oldest creation (t0) leaves the window at t0 + 10 min
      expect(checkCreate(s.storage, { ...KEY, deployment: "third", openApprovals: 0 }, L, s.now())).toEqual({
        ok: false,
        status: "rate_limited",
        retryAfterSeconds: 300,
      });
      clock.set(t0 + 10 * MIN - 1);
      expect(checkCreate(s.storage, { ...KEY, deployment: "third", openApprovals: 0 }, L, s.now()).ok).toBe(false);
      clock.set(t0 + 10 * MIN);
      expect(checkCreate(s.storage, { ...KEY, deployment: "third", openApprovals: 0 }, L, s.now()).ok).toBe(true);
    });
  });

  it("61st in a day → rate_limited", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      for (let i = 0; i < 60; i++) {
        clock.set(t0 + i * 20 * MIN);
        const k = { ...KEY, openApprovals: 0 };
        expect(checkCreate(s.storage, k, L, s.now()).ok).toBe(true);
        recordCreate(s.storage, k, s.now());
      }
      clock.set(t0 + 60 * 20 * MIN); // 20 h after the first
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now())).toEqual({
        ok: false,
        status: "rate_limited",
        retryAfterSeconds: 4 * 3600,
      });
      clock.set(t0 + DAY);
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now()).ok).toBe(true);
    });
  });

  it("7th for one deployment in 10 minutes → rate_limited", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      for (let i = 0; i < 6; i++) {
        clock.set(t0 + i * MIN);
        recordCreate(s.storage, KEY, s.now());
      }
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now())).toEqual({
        ok: false,
        status: "rate_limited",
        retryAfterSeconds: 300,
      });
      expect(checkCreate(s.storage, { ...KEY, deployment: "xero-test", openApprovals: 0 }, L, s.now()).ok).toBe(true);
    });
  });
});

describe("limits: denials", () => {
  it("after a denial the same capability, target and session cools down 600 s; another target does not", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      recordDenied(s.storage, KEY, L, s.now());
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now())).toEqual({
        ok: false,
        status: "cooling_down",
        retryAfterSeconds: 600,
      });
      expect(checkCreate(s.storage, { ...KEY, targetKey: "e".repeat(64), openApprovals: 0 }, L, s.now()).ok).toBe(true);
      expect(checkCreate(s.storage, { ...KEY, capability: "gmail:send", openApprovals: 0 }, L, s.now()).ok).toBe(true);
      expect(checkCreate(s.storage, { ...KEY, sessionRef: OTHER_SESSION, openApprovals: 0 }, L, s.now()).ok).toBe(true);
      clock.set(t0 + 600_000 - 1);
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now()).ok).toBe(false);
      clock.set(t0 + 600_000);
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now()).ok).toBe(true);
    });
  });

  it("three denials lock the session for 3600 s; another session is not locked", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      recordDenied(s.storage, { ...KEY, targetKey: "1".repeat(64) }, L, s.now());
      recordDenied(s.storage, { ...KEY, targetKey: "2".repeat(64) }, L, s.now());
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now()).ok).toBe(true);
      clock.set(t0 + MIN);
      recordDenied(s.storage, { ...KEY, targetKey: "3".repeat(64) }, L, s.now());
      // the lock is checked first, before cool-down and every count
      expect(checkCreate(s.storage, { ...KEY, targetKey: "3".repeat(64), openApprovals: 9 }, L, s.now())).toEqual({
        ok: false,
        status: "session_locked",
        retryAfterSeconds: 3600,
      });
      expect(checkCreate(s.storage, { ...KEY, sessionRef: OTHER_SESSION, openApprovals: 0 }, L, s.now()).ok).toBe(true);
      clock.set(t0 + MIN + 3600_000 - 1);
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now())).toMatchObject({ status: "session_locked" });
      clock.set(t0 + MIN + 3600_000);
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now()).ok).toBe(true);
    });
  });

  it("denials in different sessions do not add up", async () => {
    await inUserDo((s) => {
      recordDenied(s.storage, KEY, L, s.now());
      recordDenied(s.storage, { ...KEY, sessionRef: OTHER_SESSION }, L, s.now());
      recordDenied(s.storage, { ...KEY, sessionRef: "1111111111111111" }, L, s.now());
      expect(checkCreate(s.storage, { ...KEY, targetKey: "e".repeat(64), openApprovals: 0 }, L, s.now()).ok).toBe(true);
    });
  });
});

describe("limits: expired streak", () => {
  it("three consecutive expiries pause pushes 900 s; a decision resets the streak", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      recordExpired(s.storage, L, s.now());
      recordExpired(s.storage, L, s.now());
      recordDecided(s.storage);
      recordExpired(s.storage, L, s.now());
      recordExpired(s.storage, L, s.now());
      expect(pushesPaused(s.storage, s.now())).toBe(false);
      recordExpired(s.storage, L, s.now());
      expect(pushesPaused(s.storage, s.now())).toBe(true);
      clock.set(t0 + 900_000 - 1);
      expect(pushesPaused(s.storage, s.now())).toBe(true);
      clock.set(t0 + 900_000);
      expect(pushesPaused(s.storage, s.now())).toBe(false);
    });
  });
});

describe("limits: tidy", () => {
  it("drops counters once they can no longer affect a decision", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      expect(nextDeadline(s.storage)).toBeNull();
      recordCreate(s.storage, KEY, s.now());
      recordDenied(s.storage, KEY, L, s.now());
      expect(nextDeadline(s.storage)).toBe(t0 + 600_000);
      clock.set(t0 + DAY);
      tidy(s.storage, s.now());
      expect(nextDeadline(s.storage)).toBeNull();
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now())).toEqual({ ok: true });
    });
  });
});

describe("limits: fix round 1", () => {
  it("a transaction that rolls back after the first record leaves limits usable", async () => {
    await inUserDo((s) => {
      expect(() =>
        s.storage.transactionSync(() => {
          recordDenied(s.storage, KEY, L, s.now());
          throw new Error("later step failed");
        }),
      ).toThrow("later step");
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now())).toEqual({ ok: true });
      recordDenied(s.storage, KEY, L, s.now());
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now())).toMatchObject({ status: "cooling_down" });
    });
  });

  it("an invalid limits policy is refused, never applied", async () => {
    await inUserDo((s) => {
      for (const bad of [Number.NaN, 0, -1, 1.5, Number.POSITIVE_INFINITY]) {
        for (const key of Object.keys(L) as (keyof typeof L)[]) {
          const p = { ...L, [key]: bad };
          expect(() => checkCreate(s.storage, { ...KEY, openApprovals: 0 }, p, s.now())).toThrow(
            "papers-please: invalid_request",
          );
          expect(() => recordDenied(s.storage, KEY, p, s.now())).toThrow("papers-please: invalid_request");
          expect(() => recordExpired(s.storage, p, s.now())).toThrow("papers-please: invalid_request");
        }
      }
      // nothing was recorded by the refused calls
      expect(nextDeadline(s.storage)).toBeNull();
      expect(pushesPaused(s.storage, s.now())).toBe(false);
    });
  });

  it("creations dated after now still count (clock moving backwards)", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      for (let i = 0; i < 10; i++) recordCreate(s.storage, { deployment: `d${i}` }, t0);
      clock.set(t0 - 1000);
      expect(checkCreate(s.storage, { ...KEY, openApprovals: 0 }, L, s.now())).toMatchObject({
        ok: false,
        status: "rate_limited",
      });
    });
  });
});

describe("limits: device approvals (P4B-22, D64)", () => {
  // a `pp` device picks a fresh recipientKey per run, so each of its requests is a new sessionRef (PROTOCOL §12)
  const DEV = "ppd_" + "A".repeat(43);
  const OTHER_DEV = "ppd_" + "B".repeat(43);
  const DKEY: CreateKey = { deployment: "pp-device", sessionRef: "1111111111111111", capability: "pp:run", targetKey: "d".repeat(64) };
  const run = (sessionRef: string, refs: string[], deviceId = DEV): CreateKey => ({ ...DKEY, sessionRef, device: { deviceId, refs } });
  const ask = (k: CreateKey, open = 0) => ({ ...k, openApprovals: open });

  it("a denial cools the device down for each denied ref, whatever the session: a new recipientKey does not escape it", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      recordDenied(s.storage, run("1111111111111111", ["cf-prod", "cf-acct"]), L, s.now());
      // a fresh session (a new run), the same refs: cooling_down for the full 600 s
      expect(checkCreate(s.storage, ask(run("2222222222222222", ["cf-prod", "cf-acct"])), L, s.now())).toEqual({
        ok: false,
        status: "cooling_down",
        retryAfterSeconds: 600,
      });
      // any request naming one denied ref is covered: a subset, a superset, renamed variables do not change the refs
      expect(checkCreate(s.storage, ask(run("3333333333333333", ["cf-acct"])), L, s.now())).toMatchObject({ status: "cooling_down" });
      expect(checkCreate(s.storage, ask(run("4444444444444444", ["other", "cf-prod"])), L, s.now())).toMatchObject({ status: "cooling_down" });
      // other refs of the same device, and the same refs on another device, go through
      expect(checkCreate(s.storage, ask(run("5555555555555555", ["other"])), L, s.now())).toEqual({ ok: true });
      expect(checkCreate(s.storage, ask(run("6666666666666666", ["cf-prod"], OTHER_DEV)), L, s.now())).toEqual({ ok: true });
      clock.set(t0 + 600_000 - 1);
      expect(checkCreate(s.storage, ask(run("7777777777777777", ["cf-prod"])), L, s.now())).toMatchObject({ status: "cooling_down", retryAfterSeconds: 1 });
      clock.set(t0 + 600_000);
      expect(checkCreate(s.storage, ask(run("7777777777777777", ["cf-prod"])), L, s.now())).toEqual({ ok: true });
    });
  });

  it("the retry hint is the latest cool-down among the asked refs", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      recordDenied(s.storage, run("1111111111111111", ["a"]), L, s.now());
      clock.set(t0 + 5 * MIN);
      recordDenied(s.storage, run("2222222222222222", ["b"]), L, s.now());
      expect(checkCreate(s.storage, ask(run("3333333333333333", ["a", "b"])), L, s.now())).toEqual({
        ok: false,
        status: "cooling_down",
        retryAfterSeconds: 600,
      });
    });
  });

  it("three denials of one device lock the whole device for 3600 s, whatever the sessions and refs; another device is not locked", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      recordDenied(s.storage, run("1111111111111111", ["a"]), L, s.now());
      recordDenied(s.storage, run("2222222222222222", ["b"]), L, s.now());
      expect(checkCreate(s.storage, ask(run("4444444444444444", ["c"])), L, s.now())).toEqual({ ok: true });
      clock.set(t0 + MIN);
      recordDenied(s.storage, run("3333333333333333", ["c"]), L, s.now());
      // locked before cool-down and every count, for refs never denied, in a session never seen
      expect(checkCreate(s.storage, ask(run("5555555555555555", ["never-asked"]), 9), L, s.now())).toEqual({
        ok: false,
        status: "session_locked",
        retryAfterSeconds: 3600,
      });
      expect(checkCreate(s.storage, ask(run("6666666666666666", ["a"])), L, s.now())).toMatchObject({ status: "session_locked" });
      expect(checkCreate(s.storage, ask(run("5555555555555555", ["never-asked"], OTHER_DEV)), L, s.now())).toEqual({ ok: true });
      clock.set(t0 + MIN + 3600_000 - 1);
      expect(checkCreate(s.storage, ask(run("5555555555555555", ["never-asked"])), L, s.now())).toMatchObject({ status: "session_locked" });
      clock.set(t0 + MIN + 3600_000);
      expect(checkCreate(s.storage, ask(run("5555555555555555", ["never-asked"])), L, s.now())).toEqual({ ok: true });
    });
  });

  it("a device's denials do not lock or cool a non-device caller, and a non-device denial writes no device row (review N5)", async () => {
    await inUserDo((s) => {
      // three device denials, all under the non-device caller's own session: the session scopes lock that session,
      // so the non-device check below uses another session, which only a device scope leaking into it could refuse
      for (const t of ["1", "2", "3"]) recordDenied(s.storage, { ...run(KEY.sessionRef, ["a"]), targetKey: t.repeat(64) }, L, s.now());
      expect(checkCreate(s.storage, { ...KEY, sessionRef: OTHER_SESSION, openApprovals: 0 }, L, s.now())).toEqual({ ok: true });
      const deviceRows = () => s.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM counter WHERE scope LIKE '["device-%'`).one().n;
      const before = deviceRows();
      expect(before).toBeGreaterThan(0);
      recordDenied(s.storage, { ...KEY, sessionRef: "9999999999999999" }, L, s.now());
      expect(deviceRows()).toBe(before);
    });
  });

  it("recordDenied says when the denial locks the device; a non-device denial never does (fix round 1, S1)", async () => {
    await inUserDo((s) => {
      expect(recordDenied(s.storage, run("1111111111111111", ["a"]), L, s.now())).toEqual({ deviceLocked: false });
      expect(recordDenied(s.storage, run("2222222222222222", ["b"]), L, s.now())).toEqual({ deviceLocked: false });
      expect(recordDenied(s.storage, run("3333333333333333", ["c"]), L, s.now())).toEqual({ deviceLocked: true });
      for (const t of ["1", "2", "3"]) expect(recordDenied(s.storage, { ...KEY, targetKey: t.repeat(64) }, L, s.now())).toEqual({ deviceLocked: false });
    });
  });

  it("a fourth denial in the day locks the device again from its own time (review N6)", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      for (const [i, sr] of ["1111111111111111", "2222222222222222", "3333333333333333"].entries()) recordDenied(s.storage, run(sr, [`r${i}`]), L, s.now());
      clock.set(t0 + 2 * HOUR);
      expect(checkCreate(s.storage, ask(run("4444444444444444", ["x"])), L, s.now())).toEqual({ ok: true });
      expect(recordDenied(s.storage, run("5555555555555555", ["y"]), L, s.now())).toEqual({ deviceLocked: true });
      expect(checkCreate(s.storage, ask(run("6666666666666666", ["x"])), L, s.now())).toEqual({ ok: false, status: "session_locked", retryAfterSeconds: 3600 });
    });
  });

  it("the session lock answers before the device lock (review N6)", async () => {
    await inUserDo((s, { clock }) => {
      const t0 = s.now();
      // the device is locked first; one session is locked later, so its lock ends later and its hint is told apart
      for (const sr of ["1111111111111111", "2222222222222222", "3333333333333333"]) recordDenied(s.storage, run(sr, ["a"]), L, s.now());
      clock.set(t0 + 10 * MIN);
      for (const t of ["1", "2", "3"]) recordDenied(s.storage, { ...KEY, sessionRef: "7777777777777777", targetKey: t.repeat(64) }, L, s.now());
      expect(checkCreate(s.storage, ask(run("7777777777777777", ["b"])), L, s.now())).toEqual({ ok: false, status: "session_locked", retryAfterSeconds: 3600 });
      expect(checkCreate(s.storage, ask(run("8888888888888888", ["b"])), L, s.now())).toEqual({ ok: false, status: "session_locked", retryAfterSeconds: 3000 });
    });
  });

  it("a row stored under the session scopes before the change still refuses that session's device request (no bypass)", async () => {
    await inUserDo((s) => {
      // what an older build recorded for a device denial: the session scopes only
      recordDenied(s.storage, DKEY, L, s.now());
      expect(checkCreate(s.storage, ask(run(DKEY.sessionRef, ["a"])), L, s.now())).toMatchObject({ status: "cooling_down" });
    });
  });

  it("a malformed device part is refused, never applied loosely", async () => {
    await inUserDo((s) => {
      const bad: unknown[] = [null, "x", {}, { deviceId: "", refs: ["a"] }, { deviceId: DEV }, { deviceId: DEV, refs: [] }, { deviceId: DEV, refs: [""] }, { deviceId: DEV, refs: "a" }, { deviceId: 7, refs: ["a"] }];
      for (const device of bad) {
        const k = { ...DKEY, device } as unknown as CreateKey;
        expect(() => checkCreate(s.storage, { ...k, openApprovals: 0 }, L, s.now()), JSON.stringify(device)).toThrow("papers-please: invalid_request");
        expect(() => recordDenied(s.storage, k, L, s.now()), JSON.stringify(device)).toThrow("papers-please: invalid_request");
      }
      expect(nextDeadline(s.storage)).toBeNull();
    });
  });
});

// Standing approvals Card E (SA-R15): the lock and cool-down checks, apart from the counters, so a standing
// decision runs only after them and never counts toward the human-facing limits (S12).
describe("limits: checkHeld (standing approvals, SA-R15)", () => {
  const DEV = "ppd_" + "C".repeat(43);
  const DKEY: CreateKey = { deployment: "pp-device", sessionRef: "2222222222222222", capability: "pp:run", targetKey: "e".repeat(64) };
  const dev = (sessionRef: string, refs: string[]): CreateKey => ({ ...DKEY, sessionRef, device: { deviceId: DEV, refs } });

  it("checkHeld answers lock and cool-down exactly as checkCreate did", async () => {
    await inUserDo((s, { clock }) => {
      const keys: CreateKey[] = [KEY, { ...KEY, sessionRef: OTHER_SESSION }, { ...KEY, targetKey: "a".repeat(64) }, dev("3333333333333333", ["r1"]), dev("4444444444444444", ["r2"]), dev("5555555555555555", ["r1", "r2"])];
      const compare = () => {
        for (const k of keys) {
          for (const open of [0, 3]) {
            const created = checkCreate(s.storage, { ...k, openApprovals: open }, L, s.now());
            const held = checkHeld(s.storage, k, s.now());
            if (!created.ok && (created.status === "session_locked" || created.status === "cooling_down")) expect(held, JSON.stringify(k)).toEqual(created);
            else expect(held, JSON.stringify([k, open, created])).toEqual({ ok: true });
          }
        }
      };
      compare();
      // a session cool-down, then a session lock
      recordDenied(s.storage, KEY, L, s.now());
      compare();
      clock.advance(MIN);
      recordDenied(s.storage, KEY, L, s.now());
      recordDenied(s.storage, KEY, L, s.now());
      compare();
      // a device cool-down on r1, then a device lock
      recordDenied(s.storage, dev("6666666666666666", ["r1"]), L, s.now());
      compare();
      recordDenied(s.storage, dev("7777777777777777", ["r9"]), L, s.now());
      recordDenied(s.storage, dev("8888888888888888", ["r9"]), L, s.now());
      compare();
      // rates fill: checkCreate refuses, checkHeld does not count them
      for (let i = 0; i < L.createdPer10Min; i++) recordCreate(s.storage, { deployment: "gmail-test" }, s.now());
      compare();
      expect(checkHeld(s.storage, { ...KEY, sessionRef: "9999999999999999", targetKey: "b".repeat(64) }, s.now())).toEqual({ ok: true });
      // everything ends: both answer ok again
      clock.advance(DAY);
      compare();
    });
  });

  it("checkHeld refuses a malformed key or device part, as checkCreate does", async () => {
    await inUserDo((s) => {
      for (const k of [{ ...KEY, sessionRef: "" }, { ...KEY, device: { deviceId: DEV, refs: [] } }, { ...KEY, device: null }]) {
        expect(() => checkHeld(s.storage, k as unknown as CreateKey, s.now())).toThrow("papers-please: invalid_request");
      }
    });
  });
});

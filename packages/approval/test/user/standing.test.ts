// SPDX-License-Identifier: BUSL-1.1
/**
 * Card D1: the standing approval store (`user/standing.ts`): create, the
 * 50-row cap, the damaged-row read, uses and the rolling hour, skips,
 * revocation, expiry, tidy, the audit lines (S14, §4.6) and SA8 (no matcher
 * contents in the tenant chain or a log line), and the RPC surface.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { appendAudit, readAudit } from "../../src/tenant/audit-chain";
import { canonicalSpec, effectiveLimits, notAfterOf, specDigest, specDigestSync, validateSpec, type StandingCeilings } from "../../src/standing/spec";
import { effects, publish } from "../../src/user/approvals";
import { flushOutbox, listHistory, outboxRows, tidy as tidyHistory } from "../../src/user/history";
import { ensureUserSchema } from "../../src/storage/migrate";
import { completeReviewInTx, insertReviewInTx, type ReviewOutcome } from "../../src/user/review-store";
import {
  MAX_LIVE_STANDING,
  ROLLING_HOUR_MS,
  EXCLUSION_REASONS,
  STANDING_ISSUER,
  STANDING_KEEP_MS,
  STANDING_USE_KEEP_MS,
  createStandingInTx,
  expireDue,
  liveRowsInTx,
  isDamaged,
  type DamagedRow,
  type LiveRow,
  type StandingRowView,
  nextDeadline,
  recordSkipInTx,
  recordUseInTx,
  revokeAllInTx,
  revokeForDeviceInTx,
  revokeInTx,
  standingRpc,
  tidy,
  usesInLastHour,
  usesSince,
  armStandingAlarm,
} from "../../src/user/standing";
import type { UserState } from "../../src/user/state";
import { isRefusal } from "../../src/util/errors";
import { newId } from "../../src/util/ids";
import { ref12 } from "../../src/util/lp";
import { clock, enrolled, fakePush, makeInput, newPending, recordingPort } from "./approval-fixtures";
import { createApproval } from "../../src/user/create-service";
import { SITE_TARGET_KIND, type SiteReleaseEntry } from "@papers-please/contract";
import { CEIL, CRED_REF, FAKE_DEVICE_ID, MARKERS, TEST_DEVICE, ensureTestDevice, insertDeviceRow, configuredRaw, deviceMatcher, makeRow, newDeviceKey, providerMatcher, timedRaw } from "./standing-fixtures";
import { revokeDevice } from "../../src/user/devices";
import { inUserDo, newHarnessStub } from "./support";
import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { inTenantDo } from "../tenant/support";

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

afterEach(() => vi.restoreAllMocks());

function captureLog(): string[] {
  const lines: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
  return lines;
}

function refusalOf(fn: () => unknown): string | null {
  try {
    fn();
  } catch (e) {
    return isRefusal(e) ? e.message.replace("papers-please: ", "") : "other";
  }
  return null;
}

type Row = Record<string, SqlStorageValue>;
const rowOf = (s: UserState, id: string): Row | undefined => s.storage.sql.exec<Row>("SELECT * FROM standing WHERE standingId = ?", id).toArray()[0];
const standingEvents = (s: UserState) => listHistory(s, 500).filter((h) => h.event.startsWith("standing."));

/** One use of `id` at the current clock, in its own transaction. */
function use(s: UserState, id: string, approvalId = newId(), port = recordingPort()) {
  const fx = effects();
  const r = s.storage.transactionSync(() => recordUseInTx(s, fx, { standingId: id, approvalId, now: s.now(), ceilings: CEIL }));
  publish(s, fx, { auditPort: port });
  return r;
}

/** The rows `liveRowsInTx` returned, split into those that may decide and the damaged ones. */
function split(rows: readonly StandingRowView[]): { live: LiveRow[]; damaged: DamagedRow[] } {
  return { live: rows.filter((x): x is LiveRow => !isDamaged(x)), damaged: rows.filter(isDamaged) };
}

function inTx<R>(s: UserState, fn: (fx: ReturnType<typeof effects>) => R, port = recordingPort()): R {
  const fx = effects();
  const r = s.storage.transactionSync(() => fn(fx));
  publish(s, fx, { auditPort: port });
  return r;
}

describe("create", () => {
  it("create stores the canonical spec and digest", async () => {
    await inUserDo(
      async (s) => {
        const made = await makeRow(s, configuredRaw());
        const r = rowOf(s, made.standingId)!;
        expect(r.spec).toBe(canonicalSpec(made.spec));
        expect(r.specDigest).toBe(await specDigest(made.spec));
        expect(specDigestSync(made.spec)).toBe(await specDigest(made.spec));
        expect(r.kind).toBe("configured");
        expect(r.callerKind).toBe("device");
        expect(r.createdAt).toBe(s.now());
        // SA-R25: notAfter derived from the spec and the same `now`, never supplied
        expect(r.notAfter).toBe(notAfterOf(made.spec, s.now()));
        expect(r.notAfter).toBe(s.now() + 7 * DAY);
        expect(r.label).toBe("MARKLABEL nightly");
        expect(r.credentialRef).toBe(CRED_REF);
        expect(r.policyVersion).toBe(3);
        expect(r.uses).toBe(0);
        expect(r.lastUsedAt).toBeNull();
        expect(r.revokedAt).toBeNull();
        expect(made.standingId).toMatch(/^[A-Za-z0-9_-]{22}$/);
      },
      { clock: clock() },
    );
  });

  it("a timed spec's notAfter counts from notBefore when set", async () => {
    await inUserDo(
      async (s) => {
        const nb = s.now() + 2 * HOUR;
        const made = await makeRow(s, timedRaw({ notBefore: nb }, 60));
        expect(rowOf(s, made.standingId)!.notAfter).toBe(nb + HOUR);
        expect(rowOf(s, made.standingId)!.label).toBeNull();
      },
      { clock: clock() },
    );
  });

  it("refuses a digest that is not the spec's, a spec over the ceilings at `now`, a label on a timed spec, and a bad credentialRef; nothing is stored", async () => {
    await inUserDo(
      async (s) => {
        const now = s.now();
        const spec = validateSpec(configuredRaw(), CEIL, now);
        const digest = await specDigest(spec);
        const base = { spec, specDigest: digest, ceilings: CEIL, now, credentialRef: CRED_REF, policyVersion: 1 };
        const fx = effects();
        const create = (o: Record<string, unknown>) => () => s.storage.transactionSync(() => createStandingInTx(s, fx, { ...base, ...o } as never));
        expect(refusalOf(create({ specDigest: "0".repeat(64) }))).toBe("invalid_request");
        // re-validated at `now` against the ceilings passed: usesPerHour 10 > ceiling 5
        expect(refusalOf(create({ ceilings: { ...CEIL, usesPerHour: 5 } }))).toBe("invalid_request");
        const timed = validateSpec(timedRaw(), CEIL, now);
        expect(refusalOf(create({ spec: timed, specDigest: await specDigest(timed), label: "x" }))).toBe("invalid_request");
        expect(refusalOf(create({ credentialRef: "nope" }))).toBe("invalid_request");
        expect(refusalOf(create({ label: "a‮b" }))).toBe("invalid_request");
        expect(refusalOf(create({ label: "x".repeat(61) }))).toBe("invalid_request");
        expect(refusalOf(create({ fromApprovalId: "short" }))).toBe("invalid_request");
        // a spec object that did not come from the B1 parser is never stored (SA-R23)
        expect(refusalOf(create({ spec: JSON.parse(JSON.stringify(spec)) }))).toBe("unavailable");
        ensureUserSchema(s.storage.sql);
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing").one().n).toBe(0);
        expect(standingEvents(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("the 50-row cap refuses the 51st live row and counts neither revoked nor expired", async () => {
    await inUserDo(
      async (s, t) => {
        expect(MAX_LIVE_STANDING).toBe(50);
        const ids: string[] = [];
        for (let i = 0; i < 50; i++) ids.push((await makeRow(s, configuredRaw(providerMatcher({ principal: `p${i}` })))).standingId);
        ensureTestDevice(s);
        const spec = validateSpec(configuredRaw(), CEIL, s.now());
        const input = { spec, specDigest: await specDigest(spec), ceilings: CEIL, now: s.now(), credentialRef: CRED_REF, policyVersion: 1 };
        expect(inTx(s, (fx) => createStandingInTx(s, fx, input))).toStrictEqual({ ok: false, reason: "too_many" });
        // a revoked row frees a place
        expect(inTx(s, (fx) => revokeInTx(s, fx, ids[0]!, "user", s.now()))).toBe(true);
        expect(inTx(s, (fx) => createStandingInTx(s, fx, input)).ok).toBe(true);
        expect(inTx(s, (fx) => createStandingInTx(s, fx, input))).toStrictEqual({ ok: false, reason: "too_many" });
        // an expired row frees a place too: a 1-day row, then the clock passes it
        const oneDay = validateSpec(configuredRaw(undefined, {}, { days: 1 }), CEIL, s.now());
        inTx(s, (fx) => revokeInTx(s, fx, ids[1]!, "user", s.now()));
        expect(inTx(s, (fx) => createStandingInTx(s, fx, { ...input, spec: oneDay, specDigest: specDigestSync(oneDay) })).ok).toBe(true);
        t.clock.advance(DAY);
        const later = validateSpec(configuredRaw(), CEIL, s.now());
        expect(inTx(s, (fx) => createStandingInTx(s, fx, { ...input, now: s.now(), spec: later, specDigest: specDigestSync(later) })).ok).toBe(true);
      },
      { clock: clock() },
    );
  });
});

describe("fix round 1 (rev-d1)", () => {
  const BAD_CEILINGS = [
    { ...CEIL, usesPerHour: 0 },
    null,
    { ...CEIL, minNotify: "loud" },
    { ...CEIL, maxDays: 0 },
  ] as unknown as StandingCeilings[];

  it("bad ceilings still return the rows (finding 1)", async () => {
    await inUserDo(
      async (s) => {
        const a = await makeRow(s, configuredRaw());
        for (const c of BAD_CEILINGS) {
          const rows = s.storage.transactionSync(() => liveRowsInTx(s.storage.sql, "device", s.now(), c));
          expect(rows.map((x) => x.standingId), JSON.stringify(c)).toStrictEqual([a.standingId]);
          expect(rows[0]).toMatchObject({ effective: null, withinMaxDays: false });
          expect(isDamaged(rows[0]!)).toBe(false);
        }
        // a bad clock or caller kind still throws
        expect(refusalOf(() => liveRowsInTx(s.storage.sql, "device", Number.NaN, CEIL))).toBe("unavailable");
        expect(refusalOf(() => liveRowsInTx(s.storage.sql, "tenant" as never, s.now(), CEIL))).toBe("invalid_request");
      },
      { clock: clock() },
    );
  });

  it("listStanding on bad ceilings lists every row with effective null and policyUnavailable (finding 5)", async () => {
    await inUserDo(
      async (s) => {
        const rpc = standingRpc(s, { auditPort: recordingPort() });
        const a = await makeRow(s, configuredRaw(deviceMatcher(), { maxUses: 1 }));
        use(s, a.standingId);
        const b = await makeRow(s, configuredRaw(providerMatcher()));
        await rpc.revokeStanding(b.standingId);
        for (const c of BAD_CEILINGS) {
          const list = await rpc.listStanding(c);
          expect(list.map((x) => x.standingId).sort()).toStrictEqual([a.standingId, b.standingId].sort());
          for (const x of list) expect(x).toMatchObject({ effective: null, policyUnavailable: true });
          expect(list.find((x) => x.standingId === a.standingId)!.state).toBe("exhausted");
          expect(list.find((x) => x.standingId === b.standingId)!.state).toBe("revoked");
        }
        expect((await rpc.listStanding(CEIL)).every((x) => x.policyUnavailable === false)).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("listStanding returns every live row and at most the 100 most recently ended (nit 13)", async () => {
    await inUserDo(
      async (s, t) => {
        const rpc = standingRpc(s, { auditPort: recordingPort() });
        const ended: string[] = [];
        for (let i = 0; i < 105; i++) {
          const r = await makeRow(s, configuredRaw(providerMatcher({ principal: `p${i}` })));
          await rpc.revokeStanding(r.standingId);
          ended.push(r.standingId);
          t.clock.advance(1);
        }
        const live = [await makeRow(s, configuredRaw()), await makeRow(s, configuredRaw(providerMatcher()))].map((r) => r.standingId);
        const list = await rpc.listStanding(CEIL);
        expect(list).toHaveLength(102);
        const ids = list.map((x) => x.standingId);
        for (const id of live) expect(ids).toContain(id);
        for (const id of ended.slice(0, 5)) expect(ids).not.toContain(id);
        for (const id of ended.slice(5)) expect(ids).toContain(id);
      },
      { clock: clock() },
    );
  });

  it("a device spec is created only for this user's active device (nit 7)", async () => {
    await inUserDo(
      async (s, t) => {
        const make = (deviceId: string) => {
          const spec = validateSpec(configuredRaw(deviceMatcher(deviceId)), CEIL, s.now());
          return () => inTx(s, (fx) => createStandingInTx(s, fx, { spec, specDigest: specDigestSync(spec), ceilings: CEIL, now: s.now(), credentialRef: CRED_REF, policyVersion: 1 }));
        };
        const none = await newDeviceKey();
        expect(refusalOf(make(none.deviceId))).toBe("invalid_request");
        const revoked = await newDeviceKey();
        insertDeviceRow(s, revoked);
        revokeDevice(s, revoked.deviceId);
        expect(refusalOf(make(revoked.deviceId))).toBe("invalid_request");
        const expiring = await newDeviceKey();
        insertDeviceRow(s, expiring, 30);
        expect(refusalOf(make(expiring.deviceId))).toBeNull();
        t.clock.advance(30 * DAY);
        expect(refusalOf(make(expiring.deviceId))).toBe("invalid_request");
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing").one().n).toBe(1);
      },
      { clock: clock() },
    );
  });

  it("the use backstop refuses a row longer than the current maxDays, and bad ceilings (nit 6)", async () => {
    await inUserDo(
      async (s) => {
        const { standingId: id } = await makeRow(s, configuredRaw());
        const tryUse = (ceilings: StandingCeilings) => () =>
          inTx(s, (fx) => recordUseInTx(s, fx, { standingId: id, approvalId: newId(), now: s.now(), ceilings }));
        expect(refusalOf(tryUse({ ...CEIL, maxDays: 3 }))).toBe("unavailable");
        for (const c of BAD_CEILINGS) expect(refusalOf(tryUse(c)), JSON.stringify(c)).toBe("unavailable");
        expect(rowOf(s, id)!.uses).toBe(0);
        expect(refusalOf(tryUse({ ...CEIL, maxDays: 7 }))).toBeNull();
      },
      { clock: clock() },
    );
  });

  it("after create (+ the helper) the alarm is set for notAfter (finding 2)", async () => {
    await inUserDo(
      async (s) => {
        const r = await makeRow(s, timedRaw({}, 15));
        expect(await s.storage.getAlarm()).toBeNull();
        await armStandingAlarm(s);
        expect(await s.storage.getAlarm()).toBe(r.notAfter);
        // a later deadline never moves an earlier alarm
        await s.storage.setAlarm(s.now() + 1000);
        await makeRow(s, configuredRaw());
        await armStandingAlarm(s);
        expect(await s.storage.getAlarm()).toBe(s.now() + 1000);
      },
      { clock: clock() },
    );
  });

  it("after revokeStanding the alarm is armed for the tidy/next deadline (finding 2)", async () => {
    await inUserDo(
      async (s, t) => {
        const r = await makeRow(s, configuredRaw(providerMatcher()));
        expect(await s.storage.getAlarm()).toBeNull();
        expect(await standingRpc(s, { auditPort: recordingPort() }).revokeStanding(r.standingId)).toBe(true);
        await t.settle();
        expect(await s.storage.getAlarm()).toBe(nextDeadline(s));
        expect(nextDeadline(s)).toBe(s.now() + STANDING_KEEP_MS);
      },
      { clock: clock() },
    );
  });

  it("a fault in the device sweep never rolls back the expiry lines (nit 10)", async () => {
    await inUserDo(
      async (s, t) => {
        const deps = { auditPort: recordingPort() };
        const dev = await makeRow(s, configuredRaw());
        const short = await makeRow(s, timedRaw({}, 15, TEST_DEVICE.deviceId));
        t.clock.advance(15 * MIN);
        // a device store that faults on every read
        const sql = new Proxy(s.storage.sql, {
          get(target, k) {
            if (k === "exec") {
              return (q: string, ...b: SqlStorageValue[]) => {
                if (/\bFROM device\b|TABLE IF NOT EXISTS device\b/.test(q)) throw new Error("device store fault");
                return target.exec(q, ...b);
              };
            }
            const v: unknown = Reflect.get(target, k, target);
            return typeof v === "function" ? (v as (...x: unknown[]) => unknown).bind(target) : v;
          },
        });
        const storage = new Proxy(s.storage, {
          get(target, k) {
            if (k === "sql") return sql;
            const v: unknown = Reflect.get(target, k, target);
            return typeof v === "function" ? (v as (...x: unknown[]) => unknown).bind(target) : v;
          },
        });
        const flaky: UserState = { ...s, storage };
        expect(() => expireDue(flaky, deps)).toThrow("device store fault");
        expect(standingEvents(s).filter((h) => h.event === "standing.expired").map((h) => h.entry.actor?.subject)).toStrictEqual([short.standingId]);
        expect(rowOf(s, short.standingId)!.expiredAt).toBe(s.now());
        expect(rowOf(s, dev.standingId)!.revokedAt).toBeNull();
      },
      { clock: clock() },
    );
  });
});

describe("live rows", () => {
  it("returns live rows of the asked caller kind, oldest first, with counters and effective limits; revoked, expired and other-kind rows are absent", async () => {
    await inUserDo(
      async (s, t) => {
        const a = await makeRow(s, configuredRaw());
        t.clock.advance(1000);
        const b = await makeRow(s, configuredRaw(deviceMatcher(), { usesPerHour: 20, maxUses: 5 }));
        t.clock.advance(1000);
        const p = await makeRow(s, configuredRaw(providerMatcher()));
        const gone = await makeRow(s, configuredRaw());
        inTx(s, (fx) => revokeInTx(s, fx, gone.standingId, "user", s.now()));
        const short = await makeRow(s, timedRaw({}, 15));
        t.clock.advance(15 * MIN);
        const ceil = { ...CEIL, usesPerHour: 12 };
        const r = split(s.storage.transactionSync(() => liveRowsInTx(s.storage.sql, "device", s.now(), ceil)));
        expect(r.damaged).toStrictEqual([]);
        expect(r.live.map((x) => x.standingId)).toStrictEqual([a.standingId, b.standingId]);
        expect(r.live.map((x) => x.standingId)).not.toContain(short.standingId);
        const lb = r.live[1]!;
        expect(lb.effective).toStrictEqual(effectiveLimits(b.spec, ceil));
        expect(lb.effective?.usesPerHour).toBe(12);
        expect(lb.uses).toBe(0);
        expect(lb.usesInLastHour).toBe(0);
        expect(lb.lastUsedAt).toBeNull();
        expect(lb.withinMaxDays).toBe(true);
        expect(lb.spec.kind).toBe("configured");
        expect(lb.specDigest).toBe(b.digest);
        expect(split(s.storage.transactionSync(() => liveRowsInTx(s.storage.sql, "provider", s.now(), ceil))).live.map((x) => x.standingId)).toStrictEqual([p.standingId]);
        // a lowered maxDays marks a longer row as outside it (S6), but still returns it for E's excluded line
        const tight = split(s.storage.transactionSync(() => liveRowsInTx(s.storage.sql, "device", s.now(), { ...CEIL, maxDays: 3 })));
        expect(tight.live.map((x) => x.withinMaxDays)).toStrictEqual([false, false]);
      },
      { clock: clock() },
    );
  });

  it("a damaged stored spec is returned as damaged, never as a matcher", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const make = async () => (await makeRow(s, configuredRaw())).standingId;
        const ok = await make();
        const cases: [string, (id: string) => void][] = [
          ["spec not JSON", (id) => sql.exec("UPDATE standing SET spec = '{' WHERE standingId = ?", id)],
          ["spec not a spec", (id) => sql.exec("UPDATE standing SET spec = '{\"kind\":\"timed\"}' WHERE standingId = ?", id)],
          [
            "spec widened, digest kept",
            (id) => {
              const r = rowOf(s, id)!;
              sql.exec("UPDATE standing SET spec = ? WHERE standingId = ?", (r.spec as string).replace('"usesPerHour":10', '"usesPerHour":3000'), id);
            },
          ],
          ["digest changed", (id) => sql.exec("UPDATE standing SET specDigest = ? WHERE standingId = ?", "f".repeat(64), id)],
          ["notAfter lengthened", (id) => sql.exec("UPDATE standing SET notAfter = notAfter + 86400000 WHERE standingId = ?", id)],
          ["notAfter not an integer", (id) => sql.exec("UPDATE standing SET notAfter = 'x' WHERE standingId = ?", id)],
          ["createdAt not an integer", (id) => sql.exec("UPDATE standing SET createdAt = 1.5 WHERE standingId = ?", id)],
          ["uses negative", (id) => sql.exec("UPDATE standing SET uses = -1 WHERE standingId = ?", id)],
          ["uses text", (id) => sql.exec("UPDATE standing SET uses = 'many' WHERE standingId = ?", id)],
          ["lastUsedAt text", (id) => sql.exec("UPDATE standing SET lastUsedAt = 'x' WHERE standingId = ?", id)],
          // SA-R27: lastUsedAt is NULL exactly when uses is 0; the rolling hour never counts more uses than the row has
          ["used, never last used", (id) => sql.exec("UPDATE standing SET uses = 1 WHERE standingId = ?", id)],
          ["last used, never used", (id) => sql.exec("UPDATE standing SET lastUsedAt = ? WHERE standingId = ?", s.now(), id)],
          [
            "more uses in the hour than in total",
            (id) => {
              sql.exec("UPDATE standing SET uses = 1, lastUsedAt = ? WHERE standingId = ?", s.now(), id);
              for (const n of ["u1", "u2"]) sql.exec("INSERT INTO standing_use (standingId, ts, approvalId) VALUES (?, ?, ?)", id, s.now(), n + id);
            },
          ],
          ["kind column disagrees", (id) => sql.exec("UPDATE standing SET kind = 'timed' WHERE standingId = ?", id)],
          ["deviceId column disagrees", (id) => sql.exec("UPDATE standing SET deviceId = ? WHERE standingId = ?", "ppd_" + "B".repeat(43), id)],
        ];
        const ids: string[] = [];
        for (const [, damage] of cases) {
          const id = await make();
          damage(id);
          ids.push(id);
        }
        // a provider row whose callerKind column says device is read with the device rows, and is damaged
        const p = (await makeRow(s, configuredRaw(providerMatcher()))).standingId;
        sql.exec("UPDATE standing SET callerKind = 'device' WHERE standingId = ?", p);
        ids.push(p);
        const rows = s.storage.transactionSync(() => liveRowsInTx(sql, "device", s.now(), CEIL));
        const r = split(rows);
        expect(r.live.map((x) => x.standingId)).toStrictEqual([ok]);
        expect(r.damaged.map((x) => x.standingId).sort()).toStrictEqual([...ids].sort());
        // the row shape B2's chooseRow reads (SA-R27): a damaged row carries `damaged: true`, no spec, and sane numbers
        for (const d of r.damaged) {
          expect(d).not.toHaveProperty("spec");
          expect(d.damaged).toBe(true);
          expect(d.callerKind).toBe("device");
          for (const k of ["createdAt", "notAfter", "uses", "usesInLastHour"] as const) expect(Number.isSafeInteger(d[k]) && d[k] >= 0, k).toBe(true);
          expect(d.lastUsedAt === null || Number.isSafeInteger(d.lastUsedAt)).toBe(true);
        }
        // the one list is in creation order, live and damaged together
        expect(rows.map((x) => x.standingId)).toStrictEqual(sql.exec<{ standingId: string }>("SELECT standingId FROM standing WHERE callerKind = 'device' ORDER BY createdAt, standingId").toArray().map((x) => x.standingId).filter((id) => id === ok || ids.includes(id)));
        // a damaged row can never be used either
        for (const id of ids) expect(refusalOf(() => use(s, id)), id).toBe("unavailable");
      },
      { clock: clock() },
    );
  });

  it("signing rows (SB17): stored as device with matcherKind sign, read only as sign rows; a kind column that disagrees with the spec is damaged", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const signMatcher = {
          callerKind: "sign",
          deviceId: FAKE_DEVICE_ID,
          entryRef: "ssh-key-ref",
          keyFingerprint: "SHA256:" + "A".repeat(43),
          purpose: "login",
          login: { user: "git", destinations: ["SHA256:" + "B".repeat(42) + "A"], hops: [] },
        };
        ensureTestDevice(s);
        const sign = (await makeRow(s, configuredRaw(signMatcher))).standingId;
        const device = (await makeRow(s, configuredRaw())).standingId;
        expect(rowOf(s, sign)).toMatchObject({ callerKind: "device", matcherKind: "sign", deviceId: FAKE_DEVICE_ID });
        expect(rowOf(s, device)).toMatchObject({ callerKind: "device", matcherKind: null });
        const read = (kind: "sign" | "device" | "provider") => split(s.storage.transactionSync(() => liveRowsInTx(sql, kind, s.now(), CEIL)));
        expect(read("sign").live.map((x) => [x.standingId, x.spec.matcher.callerKind])).toStrictEqual([[sign, "sign"]]);
        expect(read("device").live.map((x) => x.standingId)).toStrictEqual([device]);
        expect(read("provider").live).toStrictEqual([]);

        // a device row marked sign is read with the sign rows, damaged; a sign row unmarked is read with the device rows, damaged
        sql.exec("UPDATE standing SET matcherKind = 'sign' WHERE standingId = ?", device);
        sql.exec("UPDATE standing SET matcherKind = NULL WHERE standingId = ?", sign);
        expect(read("sign")).toMatchObject({ live: [], damaged: [{ standingId: device }] });
        expect(read("device")).toMatchObject({ live: [], damaged: [{ standingId: sign }] });
        // the column's CHECK admits only NULL or 'sign'
        expect(() => sql.exec("UPDATE standing SET matcherKind = 'device' WHERE standingId = ?", sign)).toThrow();
        // revoking the device ends a sign row by the existing cascade
        sql.exec("UPDATE standing SET matcherKind = 'sign' WHERE standingId = ?", sign);
        sql.exec("UPDATE standing SET matcherKind = NULL WHERE standingId = ?", device);
        expect(read("sign").live.map((x) => x.standingId)).toStrictEqual([sign]);
        s.storage.transactionSync(() => revokeForDeviceInTx(s, effects(), FAKE_DEVICE_ID, "device", s.now()));
        expect(rowOf(s, sign)).toMatchObject({ revokedBy: "device" });
        expect(read("sign").live).toStrictEqual([]);
      },
      { clock: clock() },
    );
  });
});

describe("uses and skips", () => {
  it("use counter and the per-hour counter", async () => {
    await inUserDo(
      async (s, t) => {
        const { standingId: id } = await makeRow(s, configuredRaw(deviceMatcher(), { usesPerHour: 3 }));
        const t0 = s.now();
        expect(use(s, id)).toStrictEqual({ useNumber: 1, usesInLastHour: 1, exhausted: false });
        t.clock.advance(10 * MIN);
        expect(use(s, id)).toStrictEqual({ useNumber: 2, usesInLastHour: 2, exhausted: false });
        expect(rowOf(s, id)!.lastUsedAt).toBe(s.now());
        // the per-hour backstop: a third use in the hour is fine, a fourth is refused by the store itself
        expect(use(s, id).usesInLastHour).toBe(3);
        expect(refusalOf(() => use(s, id))).toBe("unavailable");
        expect(rowOf(s, id)!.uses).toBe(3);
        // the hour is exact: at t0 + 60 min the first use has left the window
        t.clock.set(t0 + ROLLING_HOUR_MS - 1);
        expect(usesInLastHour(s.storage.sql, id, s.now())).toBe(3);
        t.clock.set(t0 + ROLLING_HOUR_MS);
        expect(usesInLastHour(s.storage.sql, id, s.now())).toBe(2);
        expect(use(s, id)).toStrictEqual({ useNumber: 4, usesInLastHour: 3, exhausted: false });
        expect(split(s.storage.transactionSync(() => liveRowsInTx(s.storage.sql, "device", s.now(), CEIL))).live[0]).toMatchObject({ uses: 4, usesInLastHour: 3, lastUsedAt: s.now() });
      },
      { clock: clock() },
    );
  });

  it("a retried use of the same approval is refused and counts once; a revoked, expired or unknown row is never used", async () => {
    await inUserDo(
      async (s, t) => {
        const { standingId: id } = await makeRow(s, configuredRaw());
        const approvalId = newId();
        use(s, id, approvalId);
        expect(refusalOf(() => use(s, id, approvalId))).toBe("invalid_request");
        expect(rowOf(s, id)!.uses).toBe(1);
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_use").one().n).toBe(1);
        expect(refusalOf(() => use(s, newId()))).toBe("unavailable");
        inTx(s, (fx) => revokeInTx(s, fx, id, "user", s.now()));
        expect(refusalOf(() => use(s, id))).toBe("unavailable");
        const { standingId: short } = await makeRow(s, timedRaw({}, 15));
        t.clock.advance(15 * MIN);
        expect(refusalOf(() => use(s, short))).toBe("unavailable");
      },
      { clock: clock() },
    );
  });

  it("the store refuses a use before notBefore, inside minIntervalSeconds (from the last auto-approved use), or past maxUses", async () => {
    await inUserDo(
      async (s, t) => {
        const { standingId: early } = await makeRow(s, configuredRaw(deviceMatcher(), { notBefore: s.now() + HOUR }));
        expect(refusalOf(() => use(s, early))).toBe("unavailable");
        t.clock.advance(HOUR);
        expect(use(s, early).useNumber).toBe(1);

        const { standingId: gap } = await makeRow(s, configuredRaw(deviceMatcher(), { minIntervalSeconds: 600 }));
        use(s, gap);
        t.clock.advance(599_000);
        expect(refusalOf(() => use(s, gap))).toBe("unavailable");
        // a skip does not reset the interval: one second later the use is allowed
        inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: gap, now: s.now(), policyVersion: 3, outcome: "limited", reason: "minIntervalSeconds", nextAllowedAt: s.now() + 1000 }));
        t.clock.advance(1000);
        expect(use(s, gap).useNumber).toBe(2);

        const { standingId: capped } = await makeRow(s, configuredRaw(deviceMatcher(), { maxUses: 2 }));
        expect(use(s, capped).exhausted).toBe(false);
        t.clock.advance(1000);
        expect(use(s, capped)).toStrictEqual({ useNumber: 2, usesInLastHour: 2, exhausted: true });
        t.clock.advance(1000);
        expect(refusalOf(() => use(s, capped))).toBe("unavailable");
      },
      { clock: clock() },
    );
  });

  it("skips write standing.limited / standing.excluded with their reason and never touch lastUsedAt or standing_use", async () => {
    await inUserDo(
      async (s) => {
        const { standingId: id } = await makeRow(s, configuredRaw(deviceMatcher(), { window: { start: "08:00", end: "18:00", tz: "Australia/Sydney" } }));
        const before = rowOf(s, id);
        const limits = ["usesPerHour", "maxUses", "notBefore", "window", "minIntervalSeconds"] as const;
        const exclusions = ["disabled", "alwaysAsk", "neverEntries", "minAssurance", "maxDays", "unavailable", "approverStale", "credentialChange"] as const;
        for (const reason of limits) expect(inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, outcome: "limited", reason }))).toBe(true);
        for (const reason of exclusions) expect(inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, outcome: "excluded", reason }))).toBe(true);
        expect(rowOf(s, id)).toStrictEqual(before);
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_use").one().n).toBe(0);
        const ev = standingEvents(s).reverse();
        expect(ev.filter((h) => h.event === "standing.limited").map((h) => h.entry.state)).toStrictEqual([...limits]);
        expect(ev.filter((h) => h.event === "standing.excluded").map((h) => h.entry.state)).toStrictEqual([...exclusions]);
        for (const h of ev.filter((x) => x.event !== "standing.created")) expect(h.entry.policyVersion).toBe(4);
        // window and interval details are carried, typed; anything else is refused (no tier 3 line, SA-R2)
        expect(inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, outcome: "limited", reason: "window", localTime: "23:15", tz: "Australia/Sydney" }))).toBe(true);
        expect(standingEvents(s)[0]!.entry.displaySnapshot).toMatchObject({ limit: "window", localTime: "23:15", tz: "Australia/Sydney" });
        const bad = [
          { outcome: "excluded", reason: "tier3" },
          { outcome: "limited", reason: "disabled" },
          { outcome: "limited", reason: "window", localTime: "MARKREQLINE", tz: "UTC" },
          { outcome: "limited", reason: "window", localTime: "10:00", tz: "MARK CWD/../x" },
          { outcome: "limited", reason: "usesPerHour", value: Number.NaN },
        ];
        for (const b of bad) expect(refusalOf(() => inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, ...b } as never))), JSON.stringify(b)).toBe("invalid_request");
        // an unknown id writes nothing
        expect(inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: newId(), now: s.now(), policyVersion: 4, outcome: "limited", reason: "maxUses" }))).toBe(false);
      },
      { clock: clock() },
    );
  });

  it("EXCLUSION_REASONS no longer holds releaseSet: recordSkipInTx refuses it", async () => {
    // SR5: nothing produces the reason any more, so the store writes no new line with it
    expect(EXCLUSION_REASONS).not.toContain("releaseSet");
    await inUserDo(
      async (s) => {
        const { standingId: id } = await makeRow(s, configuredRaw(deviceMatcher()));
        for (const outcome of ["excluded", "limited"]) {
          expect(refusalOf(() => inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, outcome, reason: "releaseSet" } as never))), outcome).toBe("invalid_request");
        }
        expect(standingEvents(s).filter((h) => h.event === "standing.excluded")).toHaveLength(0);
        // the other pre-exclusions are still written
        expect(inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, outcome: "excluded", reason: "credentialChange" }))).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("the review gate states (SR-D14) are exclusion reasons: recordSkipInTx writes each as a standing.excluded line, never as a limit; an unknown review state is refused", async () => {
    const review = ["reviewMismatch", "reviewDangerous", "reviewUnavailable", "reviewMissing"] as const;
    for (const r of review) expect(EXCLUSION_REASONS).toContain(r);
    await inUserDo(
      async (s) => {
        const { standingId: id } = await makeRow(s, configuredRaw(deviceMatcher()));
        const before = rowOf(s, id);
        for (const reason of review) expect(inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, outcome: "excluded", reason })), reason).toBe(true);
        expect(rowOf(s, id)).toStrictEqual(before);
        const ev = standingEvents(s).reverse().filter((h) => h.event === "standing.excluded");
        expect(ev.map((h) => h.entry.state)).toStrictEqual([...review]);
        expect(ev.map((h) => h.entry.displaySnapshot)).toStrictEqual(review.map((reason) => ({ reason })));
        for (const reason of review) {
          expect(refusalOf(() => inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, outcome: "limited", reason } as never))), reason).toBe("invalid_request");
        }
        for (const reason of ["reviewed", "reviewTimeout", "ReviewMismatch", "review", "not-reviewed", "matches"]) {
          expect(refusalOf(() => inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, outcome: "excluded", reason } as never))), reason).toBe("invalid_request");
        }
      },
      { clock: clock() },
    );
  });

  it("reviewUnavailable carries its why (SR-D14) on the history row and the AUDIT line; a why on any other reason, or outside REVIEW_WHY, is refused", async () => {
    await inUserDo(
      async (s) => {
        const lines = captureLog();
        const { standingId: id } = await makeRow(s, configuredRaw(deviceMatcher()));
        const fx = effects();
        expect(s.storage.transactionSync(() => recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, outcome: "excluded", reason: "reviewUnavailable", why: "timeout" }))).toBe(true);
        publish(s, fx, { auditPort: recordingPort() });
        const ev = standingEvents(s).filter((h) => h.event === "standing.excluded");
        expect(ev[0]!.entry.displaySnapshot).toStrictEqual({ reason: "reviewUnavailable", why: "timeout" });
        await new Promise((r) => setTimeout(r, 0));
        const line = lines.find((l) => l.includes('"standing.excluded"'));
        expect(line).toContain('"why":"timeout"');
        for (const b of [
          { reason: "reviewMismatch", why: "timeout" },
          { reason: "reviewUnavailable", why: "MARKWHY" },
          { reason: "reviewUnavailable", why: 1 },
        ]) {
          expect(refusalOf(() => inTx(s, (f) => recordSkipInTx(s, f, { standingId: id, now: s.now(), policyVersion: 4, outcome: "excluded", ...b } as never))), JSON.stringify(b)).toBe("invalid_request");
        }
      },
      { clock: clock() },
    );
  });

  it("a window skip with a zone that is not the row's own is written without tz and localTime, and the caller's transaction stands (fix round 2, R1)", async () => {
    await inUserDo(
      async (s) => {
        const lines = captureLog();
        const port = recordingPort();
        const { standingId: id } = await makeRow(s, configuredRaw(deviceMatcher(), { window: { start: "08:00", end: "18:00", tz: "Australia/Sydney" } }));
        s.storage.sql.exec("CREATE TABLE IF NOT EXISTS fr2_probe (n INTEGER)");
        for (const tz of ["home/v/secret", "Europe/Paris"]) {
          const fx = effects();
          const r = s.storage.transactionSync(() => {
            // the caller's own write in the same transaction
            s.storage.sql.exec("INSERT INTO fr2_probe (n) VALUES (1)");
            return recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, outcome: "limited", reason: "window", localTime: "10:07", tz });
          });
          publish(s, fx, { auditPort: port });
          expect(r, tz).toBe(true);
        }
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM fr2_probe").one().n).toBe(2);
        const skips = standingEvents(s).filter((h) => h.event === "standing.limited");
        expect(skips).toHaveLength(2);
        for (const h of skips) {
          expect(h.entry.state).toBe("window");
          expect(h.entry.displaySnapshot).toStrictEqual({ limit: "window" });
          expect(h.entry.standing).toStrictEqual({ standingId: id, label: "MARKLABEL nightly", limit: "window" });
        }
        await flushOutbox(s, port);
        const tenant = port.rows.filter((r) => r.event === "standing.limited");
        expect(tenant).toHaveLength(2);
        await new Promise((r) => setTimeout(r, 0));
        const audit = lines.filter((l) => l.startsWith("AUDIT ") && l.includes('"event":"standing.limited"'));
        expect(audit).toHaveLength(2);
        for (const text of [JSON.stringify(skips), JSON.stringify(tenant), audit.join("\n")]) {
          for (const needle of ["home/v/secret", "Europe/Paris", "10:07", "localTime", '"tz"']) expect(text).not.toContain(needle);
        }
      },
      { clock: clock() },
    );
  });

  it("a past-deadline alarm armed on the default (past) clock does not break isolated storage (fix round 2, R6)", async () => {
    const stub = newHarnessStub();
    await inUserDo(
      async (s) => {
        await makeRow(s, timedRaw({}, 15));
        // notAfter is in the real past: the alarm is due at once on the harness object
        await armStandingAlarm(s);
        expect(await s.storage.getAlarm()).not.toBeNull();
      },
      { stub },
    );
    // the harness object handles the alarm (a no-op) instead of failing
    await runDurableObjectAlarm(stub);
    expect(await runInDurableObject(stub, (_i, ctx) => ctx.storage.getAlarm())).toBeNull();
  });

  it("a skip's history copy carries the standing id, label and the skip detail only; a revoked or expired row writes nothing (nit 8)", async () => {
    await inUserDo(
      async (s, t) => {
        const { standingId: id } = await makeRow(s, configuredRaw());
        inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, outcome: "limited", reason: "usesPerHour", value: 10 }));
        const [skip] = standingEvents(s);
        expect(skip!.entry.standing).toStrictEqual({ standingId: id, label: "MARKLABEL nightly", limit: "usesPerHour", value: 10 });
        // the creation line keeps the full row
        expect(JSON.stringify(standingEvents(s).find((h) => h.event === "standing.created")!.entry.standing)).toContain("MARKCWD");
        const n = standingEvents(s).length;
        inTx(s, (fx) => revokeInTx(s, fx, id, "user", s.now()));
        expect(inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: id, now: s.now(), policyVersion: 4, outcome: "excluded", reason: "disabled" }))).toBe(false);
        const short = await makeRow(s, timedRaw({}, 15));
        t.clock.advance(15 * MIN);
        expect(inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: short.standingId, now: s.now(), policyVersion: 4, outcome: "limited", reason: "maxUses" }))).toBe(false);
        expect(standingEvents(s).filter((h) => h.event === "standing.limited" || h.event === "standing.excluded")).toHaveLength(1);
        expect(standingEvents(s).length).toBe(n + 2);
      },
      { clock: clock() },
    );
  });
});

describe("revocation, expiry, tidy", () => {
  it("revoke by the owner; a foreign id is false", async () => {
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        const rpc = standingRpc(s, { auditPort: port });
        const { standingId: id } = await makeRow(s, configuredRaw());
        // a foreign, unknown or malformed id: the same false, nothing written
        for (const other of [newId(), "x", "", 7 as unknown as string]) expect(await rpc.revokeStanding(other)).toBe(false);
        expect(await rpc.revokeStanding(id)).toBe(true);
        expect(rowOf(s, id)).toMatchObject({ revokedAt: s.now(), revokedBy: "user" });
        expect(await rpc.revokeStanding(id)).toBe(false);
        expect(standingEvents(s).filter((h) => h.event === "standing.revoked")).toHaveLength(1);
      },
      { clock: clock() },
    );
    // another user's object does not hold the row: false there too
    const made = await inUserDo(async (s) => (await makeRow(s, configuredRaw())).standingId, { clock: clock() });
    await inUserDo(async (s) => expect(await standingRpc(s, { auditPort: recordingPort() }).revokeStanding(made)).toBe(false), { clock: clock() });
  });

  it("revoke-all", async () => {
    await inUserDo(
      async (s) => {
        const rpc = standingRpc(s, { auditPort: recordingPort() });
        const a = await makeRow(s, configuredRaw());
        const b = await makeRow(s, configuredRaw(providerMatcher()));
        const c = await makeRow(s, configuredRaw());
        await rpc.revokeStanding(c.standingId);
        expect(await rpc.revokeAllStanding()).toBe(2);
        expect(rowOf(s, a.standingId)).toMatchObject({ revokedBy: "admin" });
        expect(rowOf(s, b.standingId)).toMatchObject({ revokedBy: "admin" });
        expect(rowOf(s, c.standingId)).toMatchObject({ revokedBy: "user" });
        expect(await rpc.revokeAllStanding()).toBe(0);
        expect(standingEvents(s).filter((h) => h.event === "standing.revoked").map((h) => h.entry.state).sort()).toStrictEqual(["admin", "admin", "user"]);
      },
      { clock: clock() },
    );
  });

  it("create, revoke (each revokedBy), exhaustion and expiry each write exactly one line to history and the tenant chain", async () => {
    await inUserDo(
      async (s, t) => {
        const port = recordingPort();
        const deps = { auditPort: port };
        const lines = captureLog();
        const created = await makeRow(s, configuredRaw(deviceMatcher(), { maxUses: 1 }), {}, deps);
        const byWho = ["user", "admin", "device", "device-expired", "deprovisioned", "recovered"] as const;
        const revoked: string[] = [];
        for (const who of byWho) {
          const r = await makeRow(s, configuredRaw(), {}, deps);
          expect(inTx(s, (fx) => revokeInTx(s, fx, r.standingId, who, s.now()), port)).toBe(true);
          expect(inTx(s, (fx) => revokeInTx(s, fx, r.standingId, who, s.now()), port)).toBe(false);
          revoked.push(r.standingId);
        }
        // exhaustion: the use that reaches maxUses
        const fx = effects();
        s.storage.transactionSync(() => recordUseInTx(s, fx, { standingId: created.standingId, approvalId: newId(), now: s.now(), ceilings: CEIL }));
        publish(s, fx, deps);
        // expiry: written once, by the expiry step
        const short = await makeRow(s, timedRaw({}, 15), {}, deps);
        t.clock.advance(15 * MIN);
        expect(expireDue(s, deps)).toBe(1);
        expect(expireDue(s, deps)).toBe(0);
        await flushOutbox(s, port);
        const hist = standingEvents(s);
        const count = (event: string, id: string) => hist.filter((h) => h.event === event && h.entry.actor?.subject === id).length;
        expect(count("standing.created", created.standingId)).toBe(1);
        expect(count("standing.exhausted", created.standingId)).toBe(1);
        for (const id of revoked) expect(count("standing.revoked", id)).toBe(1);
        expect(hist.filter((h) => h.event === "standing.revoked").map((h) => h.entry.state).sort()).toStrictEqual([...byWho].sort());
        expect(count("standing.expired", short.standingId)).toBe(1);
        expect(count("standing.revoked", short.standingId)).toBe(0);
        // the tenant chain got exactly the same lines (one per history row), with the standing actor
        const tenant = port.rows.filter((r) => r.event.startsWith("standing."));
        expect(tenant).toHaveLength(hist.length);
        for (const r of tenant) expect(r.actor?.issuer).toBe(STANDING_ISSUER);
        // and one AUDIT line each
        await new Promise((r) => setTimeout(r, 0));
        const audit = lines.filter((l) => l.startsWith("AUDIT ") && l.includes('"event":"standing.'));
        expect(audit).toHaveLength(hist.length);
        const shortRef = await ref12(short.standingId);
        expect(audit.filter((l) => l.includes(`"standingRef":"${shortRef}"`))).toHaveLength(2);
      },
      { clock: clock() },
    );
  });

  it("the tenant line has specDigest and summaries but no cwd, requestLine, pattern or ref", async () => {
    await inUserDo(
      async (s, t) => {
        const port = recordingPort();
        const deps = { auditPort: port };
        const lines = captureLog();
        const fromApprovalId = newId();
        const dev = await makeRow(s, configuredRaw(deviceMatcher(), { maxUses: 1, window: { start: "08:00", end: "18:00", tz: "Australia/Sydney" } }), { fromApprovalId }, deps);
        const prov = await makeRow(s, configuredRaw(providerMatcher()), {}, deps);
        use(s, dev.standingId, newId(), port);
        inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: prov.standingId, now: s.now(), policyVersion: 3, outcome: "limited", reason: "usesPerHour", value: 10 }), port);
        inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: prov.standingId, now: s.now(), policyVersion: 3, outcome: "excluded", reason: "neverEntries" }), port);
        inTx(s, (fx) => revokeInTx(s, fx, prov.standingId, "user", s.now()), port);
        const timed = await makeRow(s, timedRaw({}, 15), {}, deps);
        t.clock.advance(15 * MIN);
        expireDue(s, deps);
        await flushOutbox(s, port);
        await new Promise((r) => setTimeout(r, 0));
        const tenant = port.rows.filter((r) => r.event.startsWith("standing."));
        expect(tenant.map((r) => r.event).sort()).toStrictEqual(
          ["standing.created", "standing.created", "standing.created", "standing.exhausted", "standing.limited", "standing.excluded", "standing.revoked", "standing.expired"].sort(),
        );
        const text = JSON.stringify(tenant);
        for (const m of MARKERS) expect(text, m).not.toContain(m);
        expect(text).not.toContain(dev.spec.matcher.callerKind === "device" ? dev.spec.matcher.deviceId : "");
        expect(text).not.toContain(fromApprovalId);
        // the summary of a creation: §4.6 fields only
        const created = tenant.find((r) => r.event === "standing.created" && r.actor?.subject === dev.standingId)!;
        expect(created).toMatchObject({ actor: { issuer: STANDING_ISSUER, subject: dev.standingId }, policyVersion: 3, state: "configured" });
        expect(Object.keys(created.displaySnapshot as object).sort()).toStrictEqual(
          ["callerKind", "credentialRef", "deviceRef", "effective", "fromApprovalRef", "kind", "life", "notAfter", "specDigest"].sort(),
        );
        expect(created.displaySnapshot).toMatchObject({ specDigest: dev.digest, credentialRef: CRED_REF, fromApprovalRef: await ref12(fromApprovalId), deviceRef: await ref12(dev.spec.matcher.callerKind === "device" ? dev.spec.matcher.deviceId : ""), notAfter: dev.notAfter, life: { days: 7 } });
        const pc = tenant.find((r) => r.event === "standing.created" && r.actor?.subject === prov.standingId)!;
        expect(pc.deployment).toBe("codemode");
        expect(pc.displaySnapshot).not.toHaveProperty("deviceRef");
        // no row carries user-only fields
        for (const r of tenant) for (const k of ["standing", "approvalId", "detail", "grantRef", "reason"]) expect(r, k).not.toHaveProperty(k);
        // the owner's own history keeps the full row (spec and label) in the user-only field
        const own = standingEvents(s).find((h) => h.event === "standing.created" && h.entry.actor?.subject === dev.standingId)!;
        expect(JSON.stringify(own.entry.standing)).toContain("MARKCWD");
        expect(JSON.stringify(own.entry.standing)).toContain("MARKLABEL");
        // the AUDIT lines are refs only
        const audit = lines.filter((l) => l.includes('"event":"standing.')).join("\n");
        expect(audit.length).toBeGreaterThan(0);
        for (const m of MARKERS) expect(audit, m).not.toContain(m);
        expect(audit).not.toContain(dev.standingId);
        expect(audit).not.toContain(timed.digest);
      },
      { clock: clock() },
    );
  });

  it("every tenant line is accepted by the tenant audit chain, which stores no matcher contents", async () => {
    const rows = await inUserDo(
      async (s) => {
        const port = recordingPort();
        const dev = await makeRow(s, configuredRaw(), {}, { auditPort: port });
        inTx(s, (fx) => recordSkipInTx(s, fx, { standingId: dev.standingId, now: s.now(), policyVersion: 3, outcome: "excluded", reason: "unavailable" }), port);
        inTx(s, (fx) => revokeInTx(s, fx, dev.standingId, "user", s.now()), port);
        await flushOutbox(s, port);
        return port.rows;
      },
      { clock: clock() },
    );
    await inTenantDo((ts) => {
      for (const r of rows) appendAudit(ts, r);
      const stored = readAudit(ts, { after: 0, limit: 100, redactForAdmin: false }).rows;
      expect(stored.filter((r) => r.event.startsWith("standing."))).toHaveLength(3);
      const text = JSON.stringify(stored);
      for (const m of MARKERS) expect(text, m).not.toContain(m);
    });
  });

  it("a failing audit write rolls the row change back (no partial state)", async () => {
    await inUserDo(
      async (s) => {
        // maxUses 1: the use writes standing.exhausted, so it records a line too
        const { standingId: id } = await makeRow(s, configuredRaw(deviceMatcher(), { maxUses: 1 }));
        ensureUserSchema(s.storage.sql);
        s.storage.sql.exec("DROP TABLE audit_outbox");
        expect(() => inTx(s, (fx) => revokeInTx(s, fx, id, "user", s.now()))).toThrow();
        expect(rowOf(s, id)!.revokedAt).toBeNull();
        expect(() => use(s, id)).toThrow();
        expect(rowOf(s, id)!.uses).toBe(0);
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_use").one().n).toBe(0);
        const spec = validateSpec(configuredRaw(), CEIL, s.now());
        expect(() => inTx(s, (fx) => createStandingInTx(s, fx, { spec, specDigest: specDigestSync(spec), ceilings: CEIL, now: s.now(), credentialRef: CRED_REF, policyVersion: 1 }))).toThrow();
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing").one().n).toBe(1);
      },
      { clock: clock() },
    );
  });

  it("tidy deletes rows 30 days after notAfter or revocation", async () => {
    await inUserDo(
      async (s, t) => {
        const sql = s.storage.sql;
        expect(STANDING_KEEP_MS).toBe(30 * DAY);
        expect(STANDING_USE_KEEP_MS).toBe(25 * HOUR);
        const live = await makeRow(s, configuredRaw(deviceMatcher(), {}, { days: 90 }));
        const revoked = await makeRow(s, configuredRaw());
        const expiring = await makeRow(s, timedRaw({}, 15));
        use(s, live.standingId);
        inTx(s, (fx) => revokeInTx(s, fx, revoked.standingId, "user", s.now()));
        const t0 = s.now();
        sql.exec("INSERT INTO standing_begin (nonce, approvalId, spec, specDigest, expiresAt) VALUES ('n1', NULL, '{}', ?, ?)", "0".repeat(64), t0 + MIN);
        t.clock.advance(15 * MIN);
        expireDue(s, { auditPort: recordingPort() });
        // before the 30 days: only the expired staging row goes
        t.clock.set(t0 + 30 * DAY - 1);
        tidy(s.storage, s.now());
        expect(rowOf(s, revoked.standingId)).toBeDefined();
        expect(rowOf(s, expiring.standingId)).toBeDefined();
        expect(sql.exec("SELECT * FROM standing_begin").toArray()).toHaveLength(0);
        // the use row went after 25 h; the live row keeps its counters
        expect(sql.exec("SELECT * FROM standing_use").toArray()).toHaveLength(0);
        expect(rowOf(s, live.standingId)!.uses).toBe(1);
        t.clock.set(t0 + 30 * DAY);
        tidy(s.storage, s.now());
        expect(rowOf(s, revoked.standingId)).toBeUndefined();
        expect(rowOf(s, expiring.standingId)).toBeDefined();
        t.clock.set(t0 + 15 * MIN + 30 * DAY);
        tidy(s.storage, s.now());
        expect(rowOf(s, expiring.standingId)).toBeUndefined();
        // a live row is never tidied, however old
        t.clock.set(t0 + 89 * DAY);
        tidy(s.storage, s.now());
        expect(rowOf(s, live.standingId)).toBeDefined();
      },
      { clock: clock() },
    );
  });

  it("a row whose notAfter is not a sane time is expired at once with one line, then tidied 30 days after that line (SA-R27, rev-b2 nit 11)", async () => {
    await inUserDo(
      async (s, t) => {
        const deps = { auditPort: recordingPort() };
        const sql = s.storage.sql;
        const bad = await makeRow(s, configuredRaw());
        const neg = await makeRow(s, configuredRaw(providerMatcher()));
        sql.exec("UPDATE standing SET notAfter = 'never' WHERE standingId = ?", bad.standingId);
        sql.exec("UPDATE standing SET notAfter = -5 WHERE standingId = ?", neg.standingId);
        // the alarm is wanted now, and the expiry step ends both with one standing.expired each
        expect(nextDeadline(s)).toBe(s.now());
        expect(expireDue(s, deps)).toBe(2);
        const lines = standingEvents(s).filter((h) => h.event === "standing.expired");
        expect(lines.map((h) => h.entry.actor?.subject).sort()).toStrictEqual([bad.standingId, neg.standingId].sort());
        expect(lines.find((h) => h.entry.actor?.subject === bad.standingId)!.entry.displaySnapshot).toMatchObject({ notAfter: null });
        expect(expireDue(s, deps)).toBe(0);
        // never live again, and gone 30 days after the expiry line
        expect(s.storage.transactionSync(() => liveRowsInTx(sql, "device", s.now(), CEIL)).map((x) => x.standingId)).not.toContain(bad.standingId);
        const at = s.now();
        t.clock.set(at + 30 * DAY - 1);
        tidy(s.storage, s.now());
        expect(rowOf(s, bad.standingId)).toBeDefined();
        expect(rowOf(s, neg.standingId)).toBeDefined();
        t.clock.set(at + 30 * DAY);
        tidy(s.storage, s.now());
        expect(rowOf(s, bad.standingId)).toBeUndefined();
        expect(rowOf(s, neg.standingId)).toBeUndefined();
      },
      { clock: clock() },
    );
  });

  it("tidy never deletes an unrevoked row whose expiry line was not written", async () => {
    await inUserDo(
      async (s, t) => {
        const r = await makeRow(s, timedRaw({}, 15));
        t.clock.advance(40 * DAY);
        tidy(s.storage, s.now());
        expect(rowOf(s, r.standingId)).toBeDefined();
        expireDue(s, { auditPort: recordingPort() });
        expect(standingEvents(s).filter((h) => h.event === "standing.expired")).toHaveLength(1);
        // kept 30 days from the expiry line (its write time), then tidied
        tidy(s.storage, s.now());
        expect(rowOf(s, r.standingId)).toBeDefined();
        t.clock.advance(30 * DAY);
        tidy(s.storage, s.now());
        expect(rowOf(s, r.standingId)).toBeUndefined();
      },
      { clock: clock() },
    );
  });

  it("the expiry step revokes the rows of a revoked or missing device (`device`), and asks for the alarm at once until it has", async () => {
    await inUserDo(
      async (s) => {
        const deps = { auditPort: recordingPort() };
        const mine = await makeRow(s, configuredRaw());
        const ghost = await newDeviceKey();
        insertDeviceRow(s, ghost);
        const orphan = await makeRow(s, configuredRaw(deviceMatcher(ghost.deviceId)));
        s.storage.sql.exec("DELETE FROM device WHERE deviceId = ?", ghost.deviceId);
        const prov = await makeRow(s, configuredRaw(providerMatcher()));
        // the orphan's device is not in this object: the alarm is wanted now
        expect(nextDeadline(s)).toBe(s.now());
        expireDue(s, deps);
        expect(rowOf(s, orphan.standingId)).toMatchObject({ revokedBy: "device" });
        expect(rowOf(s, mine.standingId)!.revokedAt).toBeNull();
        expect(nextDeadline(s)).toBeGreaterThan(s.now());
        // a device revoked outside the cascade (a fault): the next expiry step ends its rows
        revokeDevice(s, TEST_DEVICE.deviceId);
        expect(nextDeadline(s)).toBe(s.now());
        expireDue(s, deps);
        expect(rowOf(s, mine.standingId)).toMatchObject({ revokedBy: "device" });
        expect(rowOf(s, prov.standingId)!.revokedAt).toBeNull();
        expect(standingEvents(s).filter((h) => h.event === "standing.revoked")).toHaveLength(2);
        expect(nextDeadline(s)).toBeGreaterThan(s.now());
      },
      { clock: clock() },
    );
  });

  it("the audit line survives the row's tidy", async () => {
    await inUserDo(
      async (s, t) => {
        const port = recordingPort();
        const r = await makeRow(s, configuredRaw(), {}, { auditPort: port });
        inTx(s, (fx) => revokeInTx(s, fx, r.standingId, "user", s.now()));
        t.clock.advance(31 * DAY);
        tidy(s.storage, s.now());
        tidyHistory(s.storage, s.now());
        expect(rowOf(s, r.standingId)).toBeUndefined();
        const own = standingEvents(s).filter((h) => h.entry.actor?.subject === r.standingId).map((h) => h.event);
        expect(own.sort()).toStrictEqual(["standing.created", "standing.revoked"]);
        expect(outboxRows(s.storage.sql).length + port.rows.length).toBeGreaterThanOrEqual(2);
      },
      { clock: clock() },
    );
  });

  it("nextDeadline: the earliest unexpired notAfter, the tidy deadlines; a past deadline makes progress", async () => {
    await inUserDo(
      async (s, t) => {
        expect(nextDeadline(s)).toBeNull();
        const t0 = s.now();
        await makeRow(s, configuredRaw());
        expect(nextDeadline(s)).toBe(t0 + 7 * DAY);
        const short = await makeRow(s, timedRaw({}, 15));
        expect(nextDeadline(s)).toBe(t0 + 15 * MIN);
        const u = await makeRow(s, configuredRaw(providerMatcher()));
        use(s, u.standingId);
        // the use row's tidy (25 h) is later than the short row's expiry
        expect(nextDeadline(s)).toBe(t0 + 15 * MIN);
        t.clock.advance(20 * MIN);
        // past and not yet written: still the deadline (the alarm runs at once) until the expiry is written
        expect(nextDeadline(s)).toBe(t0 + 15 * MIN);
        expireDue(s, { auditPort: recordingPort() });
        expect(nextDeadline(s)).toBe(t0 + 25 * HOUR);
        tidy(s.storage, t0 + 25 * HOUR);
        // then the expired row's tidy (its expiry + 30 d) is later than the 7-day row
        expect(nextDeadline(s)).toBe(t0 + 7 * DAY);
        expect(rowOf(s, short.standingId)).toBeDefined();
      },
      { clock: clock() },
    );
  });

  it("usesSince counts auto-approved uses per row since a time (for the digest)", async () => {
    await inUserDo(
      async (s, t) => {
        const a = await makeRow(s, configuredRaw());
        const b = await makeRow(s, configuredRaw(providerMatcher()));
        const t0 = s.now();
        use(s, a.standingId);
        t.clock.advance(MIN);
        use(s, a.standingId);
        use(s, b.standingId);
        expect(usesSince(s.storage.sql, t0)).toStrictEqual(
          [
            { standingId: a.standingId, uses: 2 },
            { standingId: b.standingId, uses: 1 },
          ].sort((x, y) => (x.standingId < y.standingId ? -1 : 1)),
        );
        expect(usesSince(s.storage.sql, t0 + 1)).toStrictEqual(
          [
            { standingId: a.standingId, uses: 1 },
            { standingId: b.standingId, uses: 1 },
          ].sort((x, y) => (x.standingId < y.standingId ? -1 : 1)),
        );
      },
      { clock: clock() },
    );
  });
});

describe("RPC surface", () => {
  it("list shows effective limits after policy, uses in the last hour and total uses", async () => {
    await inUserDo(
      async (s, t) => {
        const rpc = standingRpc(s, { auditPort: recordingPort() });
        const active = await makeRow(s, configuredRaw(deviceMatcher(), { usesPerHour: 20, maxUses: 100, notify: "digest" }));
        t.clock.advance(1);
        const later = await makeRow(s, configuredRaw(providerMatcher(), { notBefore: s.now() + 2 * HOUR }));
        t.clock.advance(1);
        const exhausted = await makeRow(s, configuredRaw(deviceMatcher(), { maxUses: 1 }));
        t.clock.advance(1);
        const revoked = await makeRow(s, configuredRaw());
        t.clock.advance(1);
        const expired = await makeRow(s, timedRaw({}, 15));
        t.clock.advance(1);
        const damaged = await makeRow(s, configuredRaw());
        s.storage.sql.exec("UPDATE standing SET specDigest = ? WHERE standingId = ?", "e".repeat(64), damaged.standingId);
        use(s, exhausted.standingId);
        await rpc.revokeStanding(revoked.standingId);
        t.clock.advance(2 * MIN);
        use(s, active.standingId);
        t.clock.advance(MIN);
        use(s, active.standingId);
        t.clock.advance(HOUR - MIN);
        use(s, active.standingId);
        const list = await rpc.listStanding({ ...CEIL, usesPerHour: 15, minNotify: "push" });
        const by = (id: string) => list.find((x) => x.standingId === id)!;
        expect(list.map((x) => x.standingId)).toStrictEqual([active, later, exhausted, revoked, expired, damaged].map((x) => x.standingId));
        expect(by(active.standingId)).toMatchObject({
          state: "active",
          kind: "configured",
          callerKind: "device",
          label: "MARKLABEL nightly",
          uses: 3,
          usesInLastHour: 2,
          effective: { usesPerHour: 15, maxUses: 100, notify: "push", minIntervalSeconds: null },
        });
        expect(by(active.standingId).spec).toStrictEqual(JSON.parse(canonicalSpec(active.spec)));
        expect(by(later.standingId).state).toBe("not-yet-active");
        expect(by(exhausted.standingId).state).toBe("exhausted");
        expect(by(revoked.standingId)).toMatchObject({ state: "revoked", revokedBy: "user" });
        expect(by(expired.standingId).state).toBe("expired");
        expect(by(damaged.standingId)).toMatchObject({ state: "damaged", spec: null, effective: null });
        // a structured-clone round trip, as Workers RPC does
        expect(structuredClone(list)).toStrictEqual(list);
      },
      { clock: clock() },
    );
  });

  it("standingOffer is null unless it is this user's pending approval; a provider approval reports its fields", async () => {
    await inUserDo(
      async (s) => {
        const rpc = standingRpc(s, { auditPort: recordingPort() });
        const id = await newPending(s, { release: { ref: "ppdevitem00000000000000001", version: "7" } });
        expect(await rpc.standingOffer(id)).toStrictEqual({
          callerKind: "provider",
          assurance: null,
          entryRefs: [],
          releaseRef: "ppdevitem00000000000000001",
          releaseSet: false,
          gitCollected: false,
          fieldsFit: true,
        });
        for (const other of [newId(), "bad", 5 as unknown as string]) expect(await rpc.standingOffer(other)).toBeNull();
        s.storage.sql.exec("UPDATE approval SET state = 'approved' WHERE approvalId = ?", id);
        expect(await rpc.standingOffer(id)).toBeNull();
        const plain = await newPending(s, { sessionRef: "fedcba9876543210" });
        expect(await rpc.standingOffer(plain)).toMatchObject({ callerKind: "provider", releaseRef: null, fieldsFit: true });
      },
      { clock: clock() },
    );
  });

  it("standingOffer for a set approval: releaseSet true, entryRefs every ref, releaseRef null, fieldsFit", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const rpc = standingRpc(s, { auditPort: recordingPort() });
        const entries: SiteReleaseEntry[] = [
          { host: "example.com", ref: "ppdevitem00000000000000001" },
          { host: "login.example.com", ref: "ppdevitem00000000000000002", version: "3" },
          { host: "www.example.com", ref: "ppdevitem00000000000000003" },
        ];
        const base = await makeInput({ sessionRef: "0123456789abcdee" });
        const r = await createApproval(
          s,
          { ...base, request: { ...base.request, target: { kind: SITE_TARGET_KIND, value: "example.com" }, display: { headline: "Sign in", facts: {}, items: entries.map((e) => e.host) }, releases: entries } },
          { fetch: fakePush().fetch, auditPort: recordingPort() },
        );
        if (r.status !== "pending") throw new Error(r.status);
        expect(await rpc.standingOffer(r.approvalId)).toStrictEqual({
          callerKind: "provider",
          assurance: null,
          entryRefs: entries.map((e) => e.ref),
          releaseRef: null,
          releaseSet: true,
          gitCollected: false,
          fieldsFit: true,
        });
        // a plain provider approval is not a set
        const plain = await newPending(s, { sessionRef: "fedcba9876543210" });
        expect(await rpc.standingOffer(plain)).toMatchObject({ releaseSet: false, entryRefs: [] });
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// allowUnusedSecrets (script review: the amber caution box)

/** A finished review of `approvalId` with `outcome` (a provider review row, no files). */
function storeReview(s: UserState, approvalId: string, outcome: ReviewOutcome | null): void {
  const sql = s.storage.sql;
  ensureUserSchema(sql);
  s.storage.transactionSync(() => {
    insertReviewInTx(sql, {
      approvalId,
      kind: "provider",
      state: "reviewing",
      intentDigest: null,
      files: [],
      inline: [],
      unresolved: [],
      remote: [],
      contents: [],
      inputBytes: 0,
      deviceId: null,
      standingHold: null,
      deadline: s.now() + MIN,
      createdAt: s.now(),
    });
    if (outcome !== null) completeReviewInTx(sql, approvalId, outcome, s.now());
  });
}

const REVIEWED = { status: "reviewed", description: "Lists the releases", accuracy: "matches", dangerous: false, reasons: [], remoteSeen: [], model: "m", promptVersion: "rv4", cacheHit: false } as const;
const UNUSED = { code: "unused-secret", text: "GH_TOKEN is released but nothing reads it" } as const;
const CAUTION: ReviewOutcome = { ...REVIEWED, reasons: [UNUSED] };

describe("allowUnusedSecrets", () => {
  it("a timed row made from an approval whose finished review matched with an unused-secret note allows unused secrets; every other row does not", async () => {
    await inUserDo(
      async (s, t) => {
        const cases: [string, ReviewOutcome | null | "none", "timed" | "configured" | "timed-no-from", number][] = [
          ["caution", CAUTION, "timed", 1],
          ["green", REVIEWED, "timed", 0],
          ["incomplete with the note", { ...REVIEWED, accuracy: "incomplete", reasons: [UNUSED, { code: "undisclosed-action", text: "x" }] }, "timed", 0],
          ["contradicts with the note", { ...REVIEWED, accuracy: "contradicts", reasons: [UNUSED] }, "timed", 0],
          ["dangerous with the note", { ...REVIEWED, dangerous: true, reasons: [UNUSED, { code: "persistence", text: "x" }] }, "timed", 0],
          ["not reviewed", { status: "not-reviewed", why: "timeout" }, "timed", 0],
          ["still reviewing", null, "timed", 0],
          ["no review row", "none", "timed", 0],
          ["a timed row with no approval", CAUTION, "timed-no-from", 0],
          ["a configured row from a caution approval", CAUTION, "configured", 0],
        ];
        for (const [what, outcome, kind, want] of cases) {
          t.clock.advance(1000);
          const fromApprovalId = newId();
          if (outcome !== "none") storeReview(s, fromApprovalId, outcome);
          const raw = kind === "configured" ? configuredRaw(providerMatcher()) : timedRaw({}, 15);
          const made = await makeRow(s, raw, kind === "timed-no-from" ? {} : { fromApprovalId });
          expect(rowOf(s, made.standingId)!.allowUnusedSecrets, what).toBe(want);
        }
      },
      { clock: clock() },
    );
  });

  it("a review table that cannot be read allows nothing (fail closed), and the row is still made", async () => {
    await inUserDo(
      async (s) => {
        const fromApprovalId = newId();
        storeReview(s, fromApprovalId, CAUTION);
        s.storage.sql.exec("ALTER TABLE review RENAME TO review_gone");
        const made = await makeRow(s, timedRaw({}, 15), { fromApprovalId });
        expect(rowOf(s, made.standingId)!.allowUnusedSecrets).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("live rows and the /grants list carry the flag; the creation line's summary says so only when it is on", async () => {
    await inUserDo(
      async (s, t) => {
        const port = recordingPort();
        const caution = newId();
        storeReview(s, caution, CAUTION);
        const on = await makeRow(s, timedRaw({}, 60), { fromApprovalId: caution }, { auditPort: port });
        t.clock.advance(1000);
        const off = await makeRow(s, timedRaw({}, 60), {}, { auditPort: port });
        const live = split(s.storage.transactionSync(() => liveRowsInTx(s.storage.sql, "device", s.now(), CEIL))).live;
        expect(live.map((x) => [x.standingId, x.allowUnusedSecrets])).toStrictEqual([
          [on.standingId, true],
          [off.standingId, false],
        ]);
        const list = await standingRpc(s, { auditPort: port }).listStanding(CEIL);
        expect(list.map((x) => [x.standingId, x.allowUnusedSecrets])).toStrictEqual([
          [on.standingId, true],
          [off.standingId, false],
        ]);
        await flushOutbox(s, port);
        await new Promise((r) => setTimeout(r, 0));
        const created = port.rows.filter((r) => r.event === "standing.created");
        expect(created.find((r) => r.actor?.subject === on.standingId)!.displaySnapshot).toMatchObject({ allowUnusedSecrets: true });
        expect(created.find((r) => r.actor?.subject === off.standingId)!.displaySnapshot).not.toHaveProperty("allowUnusedSecrets");
      },
      { clock: clock() },
    );
  });
});

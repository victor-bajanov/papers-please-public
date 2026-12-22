// SPDX-License-Identifier: BUSL-1.1
/** The approval record and its state machine (§5.1 `approval`, §5.2; Y8, G6). */
import { SITE_TARGET_KIND, type SiteReleaseEntry } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import {
  cancel,
  deviceColumnsOf,
  effects,
  expireDue,
  failAll,
  getForCaller,
  getForOwner,
  insertApproval,
  listPending,
  nextDeadline,
  pendingDeviceApprovalIds,
  recordApprovalEvent,
  rowById,
  snapshotOf,
  tidy,
  toView,
  transition,
  TERMINAL_STATES,
  writeDeviceColumns,
  type DeviceColumns,
  type StoredApproval,
} from "../../src/user/approvals";
import { approvalRetentionMs, MIN_RETENTION_DAYS } from "../../src/config/retention";
import { MAX_REUSE_SECONDS } from "../../src/user/grants";
import { listHistory, OUTBOX_RETRY_MS, outboxRows } from "../../src/user/history";
import { isRefusal } from "../../src/util/errors";
import { newApprovalId } from "../../src/util/ids";
import { ref12 } from "../../src/util/lp";
import type { UserState } from "../../src/user/state";
import { clock, newPending, PRINCIPAL, recordingPort, SESSION } from "./approval-fixtures";
import { inUserDo } from "./support";

const binding = (approvalId: string, o: { deployment?: string; principal?: string; sessionRef?: string } = {}) => ({
  deployment: o.deployment ?? "gmail-test",
  principal: o.principal ?? PRINCIPAL,
  sessionRef: o.sessionRef ?? SESSION,
  approvalId,
});

const stateOf = (s: { storage: DurableObjectStorage }, id: string) =>
  s.storage.sql.exec<{ state: string }>("SELECT state FROM approval WHERE approvalId = ?", id).one().state;

/** Empties history and the chain outbox, so a test reads only the rows it writes. */
const clearEvents = (sql: SqlStorage) => {
  sql.exec("DELETE FROM history");
  sql.exec("DELETE FROM audit_outbox");
};

/** The history row and the outbox (tenant chain) row of each event recorded for `approvalId`, oldest first. */
function eventsOf(sql: SqlStorage, approvalId: string): { history: Record<string, unknown> & { event: string; displaySnapshot?: unknown }; outbox: Record<string, unknown> }[] {
  const h = sql.exec<{ entry: string }>("SELECT entry FROM history WHERE approvalId = ? ORDER BY seq", approvalId).toArray();
  const o = sql.exec<{ entry: string }>("SELECT entry FROM audit_outbox ORDER BY seq").toArray().map((r) => JSON.parse(r.entry) as Record<string, unknown>).filter((e) => e.approvalId === approvalId);
  expect(o).toHaveLength(h.length);
  return h.map((r, i) => ({ history: JSON.parse(r.entry) as Record<string, unknown> & { event: string }, outbox: o[i]! }));
}

const snapshotOfRow = (a: StoredApproval) => snapshotOf(a);

describe("approval state machine (s5.2)", () => {
  it("pending -> approved, denied, expired, cancelled, failed are the only transitions", async () => {
    await inUserDo(
      async (s) => {
        for (const to of TERMINAL_STATES) {
          const id = await newPending(s, { targetValue: `t-${to}` });
          expect(transition(s.storage.sql, id, to, s.now()), `pending → ${to}`).toBe(true);
          expect(stateOf(s, id)).toBe(to);
          for (const again of [...TERMINAL_STATES, "pending"] as const) {
            if (again === "pending") {
              expect(() => transition(s.storage.sql, id, again as never, s.now())).toThrow("papers-please: invalid_request");
            } else {
              expect(transition(s.storage.sql, id, again, s.now()), `${to} → ${again}`).toBe(false);
            }
            expect(stateOf(s, id)).toBe(to);
          }
        }
        expect(TERMINAL_STATES).toEqual(["approved", "denied", "expired", "cancelled", "failed"]);
      },
      { clock: clock() },
    );
  });

  it("a decided approval cannot be decided again", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        expect(transition(s.storage.sql, id, "denied", s.now())).toBe(true);
        expect(transition(s.storage.sql, id, "approved", s.now())).toBe(false);
        expect(getForOwner(s, id)?.state).toBe("denied");
      },
      { clock: clock() },
    );
  });

  it("a read after expiresAt returns expired even with no alarm (Y8)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        const id = await newPending(s, { ttlSeconds: 60 });
        c.advance(59_999);
        expect(getForCaller(s, binding(id), { auditPort: port })?.state).toBe("pending");
        c.advance(1);
        const rec = getForCaller(s, binding(id), { auditPort: port });
        expect(rec?.state).toBe("expired");
        expect(rec?.decidedAt).toBe(c.now());
        // the move is committed, with its history row
        expect(stateOf(s, id)).toBe("expired");
        const ev = listHistory(s, 10).map((h) => h.event);
        expect(ev).toContain("approval.expired");
        // the owner's view sees the same
        expect(getForOwner(s, id)?.state).toBe("expired");
      },
      { clock: c },
    );
  });

  it("caller reads filter by deployment, principal and session (not_found otherwise)", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        expect(getForCaller(s, binding(id))?.approvalId).toBe(id);
        expect(getForCaller(s, binding(id, { deployment: "xero-test" }))).toBeNull();
        expect(getForCaller(s, binding(id, { principal: "gmail:mallory@example.com" }))).toBeNull();
        expect(getForCaller(s, binding(id, { sessionRef: "fedcba9876543210" }))).toBeNull();
        expect(getForCaller(s, binding("AAAAAAAAAAAAAAAAAAAAAB"))).toBeNull();
        expect(getForCaller(s, binding("not an id"))).toBeNull();
        // the owner's site view filters by nothing else
        expect(getForOwner(s, id)?.approvalId).toBe(id);
        expect(getForOwner(s, "AAAAAAAAAAAAAAAAAAAAAB")).toBeNull();
      },
      { clock: clock() },
    );
  });

  it("the record keeps the s5.1 fields, the approver and an approvalRef equal to ref12(approvalId)", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        const rec = getForOwner(s, id)!;
        expect(rec).toMatchObject({
          approvalId: id,
          approverUserId: s.who.userId,
          approvalRef: await ref12(id),
          deployment: "gmail-test",
          provider: "gmail",
          capability: "gmail.messages.delete",
          category: "destructive",
          targetKind: "message",
          targetValue: "msg-1",
          sessionRef: SESSION,
          principal: PRINCIPAL,
          clientLabel: "Claude",
          action: "Delete the message from alice@example.com",
          reason: "The user asked me to.",
          tier: 2,
          minTier: 1,
          policyVersion: 1,
          grantSpec: { mode: "once" },
          channel: "push",
          state: "pending",
          createdAt: s.now(),
          expiresAt: s.now() + 120_000,
          decidedAt: null,
          decidedBy: null,
        });
        expect(rec.targetKey).toMatch(/^[0-9a-f]{64}$/);
        expect(rec.displaySnapshotDigest).toMatch(/^[0-9a-f]{64}$/);
        expect(rec.display.headline).toBe("Delete one message");
      },
      { clock: clock() },
    );
  });

  it("cancel works for the creator session only and only from pending", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        expect(cancel(s, binding(id, { sessionRef: "fedcba9876543210" }))).toEqual({ status: "not_found" });
        expect(cancel(s, binding(id, { principal: "gmail:bob@example.com" }))).toEqual({ status: "not_found" });
        expect(stateOf(s, id)).toBe("pending");
        expect(cancel(s, binding(id))).toEqual({ status: "cancelled" });
        expect(cancel(s, binding(id))).toEqual({ status: "cancelled" });
        const other = await newPending(s, { targetValue: "m2" });
        transition(s.storage.sql, other, "denied", s.now());
        expect(cancel(s, binding(other))).toEqual({ status: "denied" });
        expect(listHistory(s, 10).map((h) => h.event)).toContain("approval.cancelled");
      },
      { clock: clock() },
    );
  });

  it("listPending lists only open approvals, expiring due ones first", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const a = await newPending(s, { ttlSeconds: 60 });
        const b = await newPending(s, { ttlSeconds: 300, targetValue: "m2" });
        const d = await newPending(s, { targetValue: "m3" });
        transition(s.storage.sql, d, "denied", s.now());
        expect(listPending(s).map((r) => r.approvalId).sort()).toEqual([a, b].sort());
        c.advance(60_000);
        expect(listPending(s).map((r) => r.approvalId)).toEqual([b]);
        expect(stateOf(s, a)).toBe("expired");
      },
      { clock: c },
    );
  });

  it("failAll fails every pending approval and nothing else", async () => {
    await inUserDo(
      async (s) => {
        const a = await newPending(s);
        const b = await newPending(s, { targetValue: "m2" });
        transition(s.storage.sql, b, "approved", s.now());
        expect(failAll(s, "deprovisioned")).toBe(1);
        expect(stateOf(s, a)).toBe("failed");
        expect(stateOf(s, b)).toBe("approved");
        expect(failAll(s, "deprovisioned")).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("expireDue moves every due pending approval and counts towards the expired streak", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const a = await newPending(s, { ttlSeconds: 30 });
        const b = await newPending(s, { ttlSeconds: 30, targetValue: "m2" });
        const keep = await newPending(s, { ttlSeconds: 600, targetValue: "m3" });
        c.advance(30_000);
        expect(expireDue(s)).toBe(2);
        expect([stateOf(s, a), stateOf(s, b), stateOf(s, keep)]).toEqual(["expired", "expired", "pending"]);
        expect(s.storage.sql.exec<{ count: number }>(`SELECT count FROM counter WHERE scope = '["expired-streak"]'`).one().count).toBe(2);
      },
      { clock: c },
    );
  });

  it("tidy deletes terminal rows after the configured retention (APPROVAL_RETENTION_DAYS); nextDeadline names the earliest", async () => {
    const c = clock();
    const DAY = 86_400_000;
    await inUserDo(
      async (s) => {
        const retention = approvalRetentionMs(s.env);
        expect(retention).toBe(90 * DAY); // the harness sets "90"
        expect(nextDeadline(s.storage.sql, retention)).toBeNull();
        const a = await newPending(s, { ttlSeconds: 120 });
        expect(nextDeadline(s.storage.sql, retention)).toBe(s.now() + 120_000);
        transition(s.storage.sql, a, "denied", s.now());
        expect(nextDeadline(s.storage.sql, retention)).toBe(s.now() + retention);
        // with the retention unknown (config failure) only pending expiries are deadlines
        expect(nextDeadline(s.storage.sql, null)).toBeNull();
        c.advance(retention - 1);
        expect(tidy(s.storage.sql, s.now(), retention)).toEqual([]);
        // a shorter configured retention applies as configured
        expect(tidy(s.storage.sql, s.now(), 2 * DAY)).toEqual([a]);
        expect(getForOwner(s, a)).toBeNull();
      },
      { clock: c },
    );
  });

  it("tidy refuses a retention below the longest reusable grant plus one day (no deletion)", async () => {
    await inUserDo(
      async (s) => {
        const a = await newPending(s);
        transition(s.storage.sql, a, "denied", s.now() - 400 * 86_400_000);
        const floor = MAX_REUSE_SECONDS * 1000 + 86_400_000;
        for (const bad of [1, 1000, 86_400_000, floor - 1]) {
          expect(() => tidy(s.storage.sql, s.now(), bad), String(bad)).toThrow("papers-please: registry_mismatch");
        }
        expect(getForOwner(s, a)?.state).toBe("denied");
        expect(tidy(s.storage.sql, s.now(), floor)).toEqual([a]);
      },
      { clock: clock() },
    );
  });

  it("tidy refuses a retention that is not a positive whole number of milliseconds (no deletion)", async () => {
    await inUserDo(
      async (s) => {
        const a = await newPending(s);
        transition(s.storage.sql, a, "denied", s.now() - 400 * 86_400_000);
        for (const bad of [0, -1, Number.NaN, 1.5, Number.POSITIVE_INFINITY, undefined as unknown as number]) {
          expect(() => tidy(s.storage.sql, s.now(), bad), String(bad)).toThrow("papers-please: registry_mismatch");
        }
        expect(getForOwner(s, a)?.state).toBe("denied");
      },
      { clock: clock() },
    );
  });

  it("a rolled-back first call leaves the store usable (no schema memo)", async () => {
    await inUserDo(
      async (s) => {
        expect(() =>
          s.storage.transactionSync(() => {
            listPending(s);
            throw new Error("abort");
          }),
        ).toThrow("abort");
        expect(listPending(s)).toEqual([]);
        await newPending(s);
        expect(listPending(s)).toHaveLength(1);
      },
      { clock: clock() },
    );
  });
});

describe("retention invariant", () => {
  it("the shortest retention the config parser accepts outlives the longest grant by a day", () => {
    expect(MIN_RETENTION_DAYS * 86_400_000).toBeGreaterThanOrEqual(MAX_REUSE_SECONDS * 1000 + 86_400_000);
  });
});

describe("post-commit outbox path (simplify A2)", () => {
  it("a cancel whose forward fails keeps the outbox row and arms the alarm for the retry, as a redeem does", async () => {
    await inUserDo(
      async (s, t) => {
        const port = recordingPort();
        const id = await newPending(s, {}, { auditPort: port });
        await t.settle();
        await s.storage.deleteAlarm();
        expect(outboxRows(s.storage.sql)).toEqual([]);
        port.fail = true;
        expect(cancel(s, binding(id), { auditPort: port })).toEqual({ status: "cancelled" });
        await t.settle();
        expect(outboxRows(s.storage.sql)).toHaveLength(1);
        expect(await s.storage.getAlarm()).toBe(s.now() + OUTBOX_RETRY_MS);
      },
      { clock: clock() },
    );
  });
});

describe("the D35 device columns on the approval row (S1-b, moved from create-service)", () => {
  const DEVICE = `ppd_${"A".repeat(42)}A`;
  const OTHER = `ppd_${"B".repeat(42)}A`;
  const COLS: DeviceColumns = {
    deviceId: DEVICE,
    entries: [{ name: "TOKEN", ref: "cf-ref", field: "credential" }],
    recipientKey: "rk",
    contextState: "bound",
    scriptState: "none",
    masking: "on",
  };
  const asDevice = (sql: SqlStorage, id: string, deviceId = DEVICE, masking: DeviceColumns["masking"] = "on") => {
    sql.exec("UPDATE approval SET deployment = 'pp-device' WHERE approvalId = ?", id);
    writeDeviceColumns(sql, id, { ...COLS, deviceId, masking });
  };
  const maskingCol = (sql: SqlStorage, id: string) => sql.exec<{ masking: string | null }>("SELECT masking FROM approval WHERE approvalId = ?", id).one().masking;

  it("writeDeviceColumns stores 'off' for masking off and NULL for on; deviceColumnsOf reads masking on/off", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const on = await newPending(s, { targetValue: "t-on" });
        const off = await newPending(s, { targetValue: "t-off" });
        asDevice(sql, on);
        asDevice(sql, off, DEVICE, "off");
        expect(maskingCol(sql, on)).toBeNull();
        expect(maskingCol(sql, off)).toBe("off");
        expect(deviceColumnsOf(sql, on)).toStrictEqual(COLS);
        expect(deviceColumnsOf(sql, off)).toStrictEqual({ ...COLS, masking: "off" });
        // written back to on: NULL again
        asDevice(sql, off);
        expect(maskingCol(sql, off)).toBeNull();
        // anything but "on" or "off" is never written
        expect(() => writeDeviceColumns(sql, on, { ...COLS, masking: "OFF" as never })).toThrow("papers-please: invalid_request");
        expect(() => writeDeviceColumns(sql, on, { ...COLS, masking: undefined as never })).toThrow("papers-please: invalid_request");
        expect(maskingCol(sql, on)).toBeNull();
      },
      { clock: clock() },
    );
  });

  it("a row with masking 'off' and no device part (a provider approval) reads as a plain approval with no device columns, and recordApprovalEvent records no masking for it", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const id = await newPending(s);
        sql.exec("UPDATE approval SET masking = 'off' WHERE approvalId = ?", id);
        expect(deviceColumnsOf(sql, id)).toBeNull();
        clearEvents(sql);
        const a = rowById(sql, id)!;
        recordApprovalEvent(sql, s.who, a, "cancelled", s.now(), effects());
        recordApprovalEvent(sql, s.who, a, "pending", s.now(), effects(), { withContent: true });
        const [cancelled, created] = eventsOf(sql, id);
        expect(cancelled!.history).not.toHaveProperty("displaySnapshot");
        expect(cancelled!.outbox).not.toHaveProperty("displaySnapshot");
        // the provider create row keeps its Display snapshot, with no masking key
        expect(created!.history.displaySnapshot).toStrictEqual(snapshotOfRow(a));
        expect(created!.outbox.displaySnapshot).toStrictEqual(snapshotOfRow(a));
        expect(created!.history.displaySnapshot).not.toHaveProperty("masking");
      },
      { clock: clock() },
    );
  });

  it("recordApprovalEvent of a provider approval (not pp-device) issues no masking query: no read of the approval row, so no per-row SQL in expireDueInTx (CR finding 2)", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const id = await newPending(s);
        const off = await newPending(s, { targetValue: "t-off" });
        asDevice(sql, off, DEVICE, "off");
        clearEvents(sql);
        const seen: string[] = [];
        const counting = new Proxy(sql, {
          get(target, prop) {
            if (prop === "exec") {
              return (query: string, ...binds: unknown[]) => {
                seen.push(query);
                return target.exec(query, ...(binds as never[]));
              };
            }
            const v = Reflect.get(target, prop, target) as unknown;
            return typeof v === "function" ? (v as (...x: unknown[]) => unknown).bind(target) : v;
          },
        });
        const readsApproval = () => seen.filter((q) => /\bFROM\s+approval\b/i.test(q));
        for (const st of ["pending", ...TERMINAL_STATES] as const) recordApprovalEvent(counting, s.who, { ...rowById(sql, id)!, state: st }, st, s.now(), effects());
        expect(readsApproval()).toEqual([]);
        // the device row still reads its stored flag (the predicate gates the query, not the result)
        recordApprovalEvent(counting, s.who, rowById(sql, off)!, "cancelled", s.now(), effects());
        expect(readsApproval()).toHaveLength(1);
        expect(eventsOf(sql, off)[0]!.history.displaySnapshot).toStrictEqual({ masking: "off" });
      },
      { clock: clock() },
    );
  });

  it('recordApprovalEvent of a device approval with masking off writes displaySnapshot { masking: "off" } on the history and chain rows for every event; a masked device approval\'s rows have none; a provider create row keeps its Display', async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const off = await newPending(s, { targetValue: "t-off" });
        const on = await newPending(s, { targetValue: "t-on" });
        const plain = await newPending(s, { targetValue: "t-plain" });
        asDevice(sql, off, DEVICE, "off");
        asDevice(sql, on);
        const states = ["pending", ...TERMINAL_STATES] as const;
        expect([...states].sort()).toEqual(["approved", "cancelled", "denied", "expired", "failed", "pending"]);
        for (const id of [off, on]) {
          clearEvents(sql);
          // a device approval's create row carries no content (B7): withContent false, as createApprovalFor passes
          for (const st of states) recordApprovalEvent(sql, s.who, { ...rowById(sql, id)!, state: st }, st, s.now(), effects());
          const rows = eventsOf(sql, id);
          expect(rows).toHaveLength(states.length);
          for (const r of rows) {
            if (id === off) {
              expect(r.history.displaySnapshot, r.history.event).toStrictEqual({ masking: "off" });
              expect(r.outbox.displaySnapshot, r.history.event).toStrictEqual({ masking: "off" });
            } else {
              expect(r.history, r.history.event).not.toHaveProperty("displaySnapshot");
              expect(r.outbox, r.history.event).not.toHaveProperty("displaySnapshot");
            }
            expect(r.outbox).toStrictEqual(r.history);
          }
        }
        clearEvents(sql);
        const a = rowById(sql, plain)!;
        recordApprovalEvent(sql, s.who, a, "pending", s.now(), effects(), { withContent: true });
        expect(eventsOf(sql, plain)[0]!.history.displaySnapshot).toStrictEqual(snapshotOfRow(a));
      },
      { clock: clock() },
    );
  });

  it("a plain row reads null; a written device row reads back; a half-set one is unavailable", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const id = await newPending(s);
        expect(deviceColumnsOf(sql, id)).toBeNull();
        expect(deviceColumnsOf(sql, "nope")).toBeNull();
        asDevice(sql, id);
        expect(deviceColumnsOf(sql, id)).toStrictEqual(COLS);
        sql.exec("UPDATE approval SET recipientKey = NULL WHERE approvalId = ?", id);
        expect(() => deviceColumnsOf(sql, id)).toThrow("papers-please: unavailable");
      },
      { clock: clock() },
    );
  });

  it("a full device row under another deployment is unavailable (D47, M1-approval N2)", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const id = await newPending(s);
        asDevice(sql, id);
        expect(deviceColumnsOf(sql, id)).toStrictEqual(COLS);
        sql.exec("UPDATE approval SET deployment = 'gmail-test' WHERE approvalId = ?", id);
        expect(() => deviceColumnsOf(sql, id)).toThrow("papers-please: unavailable");
      },
      { clock: clock() },
    );
  });

  it("pendingDeviceApprovalIds lists the device's pending pp-device asks except the given one", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const ids: string[] = [];
        for (let i = 0; i < 5; i++) ids.push(await newPending(s, { sessionRef: `${i}`.repeat(16), limits: { openPerUser: 10 } }));
        const [keep, other, plain, otherDevice, decided] = ids as [string, string, string, string, string];
        asDevice(sql, keep);
        asDevice(sql, other);
        // a deviceId on a non-pp-device row is not listed
        sql.exec("UPDATE approval SET deviceId = ? WHERE approvalId = ?", DEVICE, plain);
        asDevice(sql, otherDevice, OTHER);
        asDevice(sql, decided);
        sql.exec("UPDATE approval SET state = 'denied' WHERE approvalId = ?", decided);
        expect(pendingDeviceApprovalIds(sql, DEVICE, keep)).toEqual([other]);
        expect(pendingDeviceApprovalIds(sql, DEVICE, other)).toEqual([keep]);
        expect(pendingDeviceApprovalIds(sql, OTHER, keep)).toEqual([otherDevice]);
      },
      { clock: clock() },
    );
  });
});

describe("site release set entries on the approval row (RS-04, RS22, RS29)", () => {
  const RELEASE = { ref: "ppdevitem00000000000000001", version: "7" };
  const SITE = "example.com";
  /** Room for the several open approvals one test makes. */
  const ROOMY = { openPerUser: 20 };
  const ENTRIES: SiteReleaseEntry[] = [
    { host: "accounts.example.com", ref: "ppdevitem00000000000000002", version: "3" },
    { host: "example.com", ref: "ppdevitem00000000000000003" },
    { host: "mail.example.com", ref: "ppdevitem00000000000000004" },
  ];
  const refusedWith = (fn: () => unknown): unknown => {
    try {
      fn();
    } catch (e) {
      return e;
    }
    return undefined;
  };

  /** A stored set approval built from a real pending release row: target `site`, the set entries, no single entry. */
  async function siteRow(s: UserState, over: Partial<StoredApproval> = {}): Promise<StoredApproval> {
    const base = rowById(s.storage.sql, await newPending(s, { release: RELEASE, limits: ROOMY }))!;
    const { releaseEntry: _single, ...rest } = base;
    return { ...rest, approvalId: newApprovalId(), targetKind: SITE_TARGET_KIND, targetValue: SITE, siteEntries: ENTRIES, ...over };
  }

  it("siteEntries round-trips", async () => {
    await inUserDo(
      async (s) => {
        const row = await siteRow(s);
        insertApproval(s.storage.sql, row);
        const back = rowById(s.storage.sql, row.approvalId)!;
        expect(back.siteEntries).toEqual(ENTRIES);
        expect(back.release).toEqual(row.release);
        expect("releaseEntry" in back).toBe(false);
        // stored as JSON of the sorted entries, in order
        expect(s.storage.sql.exec<{ e: string }>("SELECT siteEntries AS e FROM approval WHERE approvalId = ?", row.approvalId).one().e).toBe(JSON.stringify(ENTRIES));
        // a plain and a single release approval carry no siteEntries
        const single = rowById(s.storage.sql, await newPending(s, { release: RELEASE, targetValue: "other.example.test", limits: ROOMY }))!;
        expect("siteEntries" in single).toBe(false);
        expect(single.releaseEntry).toEqual(RELEASE);
        const plain = rowById(s.storage.sql, await newPending(s, { targetValue: "plain.example.test", limits: ROOMY }))!;
        expect("siteEntries" in plain).toBe(false);
      },
      { clock: clock() },
    );
  });

  it("toView gives siteRelease with every entry", async () => {
    await inUserDo(
      async (s) => {
        const row = await siteRow(s);
        insertApproval(s.storage.sql, row);
        const view = toView(rowById(s.storage.sql, row.approvalId)!);
        expect(view.siteRelease).toEqual({ site: SITE, entries: ENTRIES, windowSeconds: row.release!.windowMs / 1000 });
        expect("siteEntries" in view).toBe(false);
        // a single release view has no siteRelease
        const single = toView(rowById(s.storage.sql, await newPending(s, { release: RELEASE, targetValue: "other.example.test", limits: ROOMY }))!);
        expect(single.siteRelease).toBeUndefined();
        expect(single.release).toMatchObject({ ref: RELEASE.ref, version: RELEASE.version });
      },
      { clock: clock() },
    );
  });

  it("a row with both releaseEntry and siteEntries is refused", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const row = await siteRow(s);
        // on write: invalid_request, nothing stored
        const both = { ...row, releaseEntry: { ref: RELEASE.ref } };
        expect(isRefusal(refusedWith(() => insertApproval(sql, both)), "invalid_request")).toBe(true);
        expect(rowById(sql, row.approvalId)).toBeNull();
        // on read: a stored row with both is damaged (unavailable)
        insertApproval(sql, row);
        sql.exec("UPDATE approval SET releaseEntryRef = ? WHERE approvalId = ?", RELEASE.ref, row.approvalId);
        expect(isRefusal(refusedWith(() => rowById(sql, row.approvalId)), "unavailable")).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("insertApproval refuses set entries without a release, on another target kind, or that fail the set rules", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const row = await siteRow(s);
        const { release: _r, ...noRelease } = row;
        const bads: [string, StoredApproval][] = [
          ["no release", noRelease as StoredApproval],
          ["host target", { ...row, targetKind: "host" }],
          ["one entry", { ...row, siteEntries: ENTRIES.slice(0, 1) }],
          ["unsorted", { ...row, siteEntries: [ENTRIES[1]!, ENTRIES[0]!, ENTRIES[2]!] }],
          ["duplicate", { ...row, siteEntries: [ENTRIES[0]!, ENTRIES[0]!] }],
          ["outside the site", { ...row, siteEntries: [ENTRIES[0]!, { host: "example.org", ref: RELEASE.ref }] }],
          ["unknown key", { ...row, siteEntries: [ENTRIES[0]!, { ...ENTRIES[1]!, field: "password" } as never] }],
          ["empty version", { ...row, siteEntries: [ENTRIES[0]!, { ...ENTRIES[1]!, version: "" }] }],
          ["not an array", { ...row, siteEntries: "x" as never }],
        ];
        for (const [what, bad] of bads) {
          const id = newApprovalId();
          expect(isRefusal(refusedWith(() => insertApproval(sql, { ...bad, approvalId: id })), "invalid_request"), what).toBe(true);
          expect(rowById(sql, id), what).toBeNull();
        }
      },
      { clock: clock() },
    );
  });

  it("a stored siteEntries that does not read back as a valid set is damaged (unavailable)", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const row = await siteRow(s);
        insertApproval(sql, row);
        const damaged: [string, string, SqlStorageValue][] = [
          ["not json", "siteEntries", "not json"],
          ["an object", "siteEntries", "{}"],
          ["one entry", "siteEntries", JSON.stringify(ENTRIES.slice(0, 1))],
          ["unsorted", "siteEntries", JSON.stringify([ENTRIES[1], ENTRIES[0]])],
          ["unknown key", "siteEntries", JSON.stringify([ENTRIES[0], { ...ENTRIES[1], field: "x" }])],
          ["null version", "siteEntries", JSON.stringify([ENTRIES[0], { ...ENTRIES[1], version: null }])],
          ["outside the site", "siteEntries", JSON.stringify([ENTRIES[0], { host: "example.org", ref: RELEASE.ref }])],
          ["host target", "targetKind", "host"],
          ["no release", "releaseRef", null],
          // a site row without its entries (damaged or partly written) is not a single release with no entry (CR-PP 5)
          ["no entries", "siteEntries", null],
        ];
        for (const [what, column, value] of damaged) {
          const id = newApprovalId();
          insertApproval(sql, { ...row, approvalId: id });
          sql.exec(`UPDATE approval SET ${column} = ? WHERE approvalId = ?`, value, id);
          expect(isRefusal(refusedWith(() => rowById(sql, id)), "unavailable"), what).toBe(true);
        }
        // the untouched row still reads
        expect(rowById(sql, row.approvalId)?.siteEntries).toEqual(ENTRIES);
      },
      { clock: clock() },
    );
  });
});

describe("rows the sweeps cannot stop on (SEC-PP finding 1)", () => {
  /** A plain pending approval as the build before step 6 stored it on target kind `site` (no release columns). */
  async function legacySitePending(s: UserState, o: { ttlSeconds?: number; targetValue: string }): Promise<string> {
    const id = await newPending(s, { targetValue: o.targetValue, ...(o.ttlSeconds !== undefined ? { ttlSeconds: o.ttlSeconds } : {}), limits: { openPerUser: 20 } });
    s.storage.sql.exec("UPDATE approval SET targetKind = ? WHERE approvalId = ?", SITE_TARGET_KIND, id);
    return id;
  }

  it("a plain approval stored on target kind site before step 6 still lists, expires and fails", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const due = await legacySitePending(s, { ttlSeconds: 30, targetValue: "cms-1" });
        const open = await legacySitePending(s, { ttlSeconds: 600, targetValue: "cms-2" });
        // it reads as the plain approval it is: no release, no set entries
        const back = getForOwner(s, open)!;
        expect(back.targetKind).toBe(SITE_TARGET_KIND);
        expect(back.release).toBeUndefined();
        expect("siteEntries" in back).toBe(false);
        expect(toView(back).siteRelease).toBeUndefined();
        expect(listPending(s).map((a) => a.approvalId).sort()).toEqual([due, open].sort());
        expect(getForCaller(s, binding(open))?.state).toBe("pending");
        // once due, the alarm expires it, and a later approval for the user can still be created
        c.advance(30_000);
        expect(expireDue(s)).toBe(1);
        expect(stateOf(s, due)).toBe("expired");
        const next = await newPending(s, { targetValue: "m-after", limits: { openPerUser: 20 } });
        expect(stateOf(s, next)).toBe("pending");
        // deprovisioning fails it with the others
        expect(failAll(s, "deprovisioned")).toBe(2);
        expect([stateOf(s, open), stateOf(s, next)]).toEqual(["failed", "failed"]);
        // a site row that does carry a release binding but no entries is still damaged (CR-PP finding 5)
        const bound = await newPending(s, { targetValue: "cms-3", release: { ref: "ppdevitem00000000000000001" }, limits: { openPerUser: 20 } });
        s.storage.sql.exec("UPDATE approval SET targetKind = ?, releaseEntryRef = NULL, releaseEntryVersion = NULL WHERE approvalId = ?", SITE_TARGET_KIND, bound);
        expect(() => rowById(s.storage.sql, bound)).toThrow("papers-please: unavailable");
      },
      { clock: c },
    );
  });

  it("an unreadable due row does not stop expiry of the others", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const a = await newPending(s, { ttlSeconds: 30, targetValue: "m1" });
        const bad = await newPending(s, { ttlSeconds: 30, targetValue: "m2" });
        const b = await newPending(s, { ttlSeconds: 30, targetValue: "m3" });
        sql.exec("UPDATE approval SET display = 'not json' WHERE approvalId = ?", bad);
        expect(() => rowById(sql, bad)).toThrow();
        c.advance(30_000);
        expect(expireDue(s)).toBe(3);
        expect([stateOf(s, a), stateOf(s, bad), stateOf(s, b)]).toEqual(["expired", "expired", "expired"]);
        // the unreadable row is expired by id with its own history line, marked as unreadable
        const lines = listHistory(s, 100).filter((h) => h.approvalId === bad && h.event === "approval.expired");
        expect(lines).toHaveLength(1);
        expect(lines[0]!.entry).toMatchObject({ state: "expired", detail: "unreadable", approvalRef: expect.any(String) });
        // a later approval for the user can still be created
        expect(stateOf(s, await newPending(s, { targetValue: "m4" }))).toBe("pending");
      },
      { clock: c },
    );
  });

  it("an unreadable pending row does not stop failAll", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const a = await newPending(s, { targetValue: "m1" });
        const bad = await newPending(s, { targetValue: "m2" });
        sql.exec("UPDATE approval SET grantSpec = 'not json' WHERE approvalId = ?", bad);
        expect(failAll(s, "deprovisioned")).toBe(2);
        expect([stateOf(s, a), stateOf(s, bad)]).toEqual(["failed", "failed"]);
        const lines = listHistory(s, 100).filter((h) => h.approvalId === bad && h.event === "approval.failed");
        expect(lines).toHaveLength(1);
        expect(lines[0]!.entry).toMatchObject({ state: "failed", detail: "deprovisioned" });
      },
      { clock: clock() },
    );
  });
});

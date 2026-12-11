// SPDX-License-Identifier: BUSL-1.1
/** The approval record and its state machine (§5.1 `approval`, §5.2; Y8, G6). */
import { describe, expect, it } from "vitest";
import {
  cancel,
  deviceColumnsOf,
  expireDue,
  failAll,
  getForCaller,
  getForOwner,
  listPending,
  nextDeadline,
  pendingDeviceApprovalIds,
  tidy,
  transition,
  TERMINAL_STATES,
  writeDeviceColumns,
  type DeviceColumns,
} from "../../src/user/approvals";
import { approvalRetentionMs, MIN_RETENTION_DAYS } from "../../src/config/retention";
import { MAX_REUSE_SECONDS } from "../../src/user/grants";
import { listHistory, OUTBOX_RETRY_MS, outboxRows } from "../../src/user/history";
import { ref12 } from "../../src/util/lp";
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
  };
  const asDevice = (sql: SqlStorage, id: string, deviceId = DEVICE) => {
    sql.exec("UPDATE approval SET deployment = 'pp-device' WHERE approvalId = ?", id);
    writeDeviceColumns(sql, id, { ...COLS, deviceId });
  };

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

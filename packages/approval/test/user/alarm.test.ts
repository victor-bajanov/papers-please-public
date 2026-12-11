// SPDX-License-Identifier: BUSL-1.1
/** The UserDO alarm (§5.2: at least once, catches everything, always reschedules; Q17). */
import { runInDurableObject } from "cloudflare:test";
import { b64urlEncode, deviceIdOf, validateBinding, type Binding } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import type { Env } from "../../src/env";
import { getForOwner } from "../../src/user/approvals";
import { bindWho } from "../../src/user/meta";
import { ApprovalUser } from "../../src/user/user-do";
import { nextUserDeadline, rescheduleAlarm, runUserAlarm } from "../../src/user/alarm";
import { OUTBOX_RETRY_MS, outboxRows } from "../../src/user/history";
import { mint } from "../../src/user/nonces";
import { waitForChange } from "../../src/user/waiters";
import { appendAudit, verifyChain } from "../../src/tenant/audit-chain";
import { clock, newPending, recordingPort } from "./approval-fixtures";
import { inTenantDo } from "../tenant/support";
import { inUserDo, newHarnessStub, testClock, testEnv } from "./support";
import { storeDeviceBinding } from "../../src/device/binding-state";
import { getDevice, insertDevice } from "../../src/user/devices";
import { listHistory } from "../../src/user/history";
import { STANDING_ISSUER } from "../../src/user/standing";
import { configuredRaw, deviceMatcher, makeRow, timedRaw } from "./standing-fixtures";
import { digestPendingSince, notifyStandingUse } from "../../src/user/standing-notify";
import { enrolled, fakePush } from "./approval-fixtures";

describe("runUserAlarm", () => {
  it("alarm expires due approvals and reschedules for the next deadline", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        const a = await newPending(s, { ttlSeconds: 30 }, { auditPort: port });
        const b = await newPending(s, { ttlSeconds: 300, targetValue: "m2" }, { auditPort: port });
        expect(await s.storage.getAlarm()).toBe(c.now() + 30_000);
        const waiter = waitForChange(s, a, 20_000);
        c.advance(30_000);
        await runUserAlarm(s, { auditPort: port });
        expect(await waiter).toBe("changed");
        expect(getForOwner(s, a)?.state).toBe("expired");
        expect(getForOwner(s, b)?.state).toBe("pending");
        expect(await s.storage.getAlarm()).toBe(getForOwner(s, b)!.expiresAt);
        expect(port.rows.map((r) => r.event)).toContain("approval.expired");
      },
      { clock: c },
    );
  });

  it("with nothing outstanding the alarm is cleared", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await s.storage.setAlarm(c.now() + 1000);
        await runUserAlarm(s, { auditPort: recordingPort() });
        expect(await s.storage.getAlarm()).toBeNull();
        expect(nextUserDeadline(s)).toBeNull();
      },
      { clock: c },
    );
  });

  it("an error in one tidy step still reschedules", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        const a = await newPending(s, { ttlSeconds: 30 }, { auditPort: port });
        const b = await newPending(s, { ttlSeconds: 300, targetValue: "m2" }, { auditPort: port });
        // break the grant table: its tidy and nextDeadline now throw
        s.storage.sql.exec(`DROP TABLE IF EXISTS "grant"`);
        s.storage.sql.exec(`CREATE TABLE "grant" (junk TEXT)`);
        mint(s.storage.sql, { approvalId: b, identityRef: "1".repeat(64), bindingDigest: "2".repeat(64) }, s.now());
        c.advance(60_000);
        await expect(runUserAlarm(s, { auditPort: port })).resolves.toBeUndefined();
        // the other steps still ran
        expect(getForOwner(s, a)?.state).toBe("expired");
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM nonce").one().n).toBe(0);
        // and the next deadline is still scheduled
        expect(await s.storage.getAlarm()).toBe(getForOwner(s, b)!.expiresAt);
      },
      { clock: c },
    );
  });

  it("outbox rows are delivered and deleted; a failing tenant call leaves them for the next alarm", async () => {
    const c = clock();
    await inUserDo(
      async (s, t) => {
        const port = recordingPort();
        port.fail = true;
        await newPending(s, { ttlSeconds: 300 }, { auditPort: port });
        await t.settle();
        const left = outboxRows(s.storage.sql);
        expect(left.length).toBeGreaterThan(0);
        await runUserAlarm(s, { auditPort: port });
        expect(outboxRows(s.storage.sql)).toHaveLength(left.length);
        // the leftover rows bring the alarm forward to a retry
        expect(await s.storage.getAlarm()).toBe(c.now() + OUTBOX_RETRY_MS);
        port.fail = false;
        await runUserAlarm(s, { auditPort: port });
        expect(outboxRows(s.storage.sql)).toHaveLength(0);
        expect(port.rows.map((r) => r.sourceSeq)).toEqual(left.map((r) => r.seq));
        expect(port.rows.every((r) => r.userId === s.who.userId)).toBe(true);
      },
      { clock: c },
    );
  });

  it("forwarded rows are accepted by the tenant audit chain, idempotently (Q17)", async () => {
    const port = recordingPort();
    await inUserDo(
      async (s) => {
        await newPending(s, { ttlSeconds: 300 }, { auditPort: port });
        await runUserAlarm(s, { auditPort: port });
      },
      { clock: clock() },
    );
    expect(port.rows.length).toBeGreaterThan(0);
    await inTenantDo(async (ts) => {
      for (const row of port.rows) expect(appendAudit(ts, row).duplicate).toBe(false);
      for (const row of port.rows) expect(appendAudit(ts, row).duplicate).toBe(true);
      expect(verifyChain(ts)).toEqual({ ok: true, count: port.rows.length });
    });
  });

  it("rescheduleAlarm picks the earliest deadline across approvals, grants, nonces, limits and history", async () => {
    const c = clock();
    await inUserDo(
      async (s, t) => {
        const a = await newPending(s, { ttlSeconds: 300 });
        await t.settle();
        mint(s.storage.sql, { approvalId: a, identityRef: "1".repeat(64), bindingDigest: "2".repeat(64) }, s.now());
        await rescheduleAlarm(s);
        expect(await s.storage.getAlarm()).toBe(c.now() + 60_000);
      },
      { clock: c },
    );
  });

  it("an overdue deadline that does not clear backs off, doubling to 5 minutes (N4)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        // an overdue nonce whose tidy never runs keeps nextDeadline in the past
        mint(s.storage.sql, { approvalId: "AAAAAAAAAAAAAAAAAAAAAB", identityRef: "1".repeat(64), bindingDigest: "2".repeat(64) }, s.now() - 120_000);
        const gaps: number[] = [];
        for (let i = 0; i < 12; i++) {
          await rescheduleAlarm(s);
          gaps.push((await s.storage.getAlarm())! - c.now());
        }
        expect(gaps.slice(0, 4)).toEqual([1000, 2000, 4000, 8000]);
        expect(Math.max(...gaps)).toBe(300_000);
        expect(gaps.at(-1)).toBe(300_000);
        // once nothing is overdue the backoff starts again
        s.storage.sql.exec("DELETE FROM nonce");
        await newPending(s, { ttlSeconds: 300 }, { auditPort: recordingPort() });
        mint(s.storage.sql, { approvalId: "AAAAAAAAAAAAAAAAAAAAAB", identityRef: "1".repeat(64), bindingDigest: "2".repeat(64) }, s.now() - 120_000);
        await rescheduleAlarm(s);
        expect((await s.storage.getAlarm())! - c.now()).toBe(1000);
      },
      { clock: c },
    );
  });

  it("a retention config failure makes tidy delete nothing and the alarm not spin on it", async () => {
    const c = clock();
    const DAY = 86_400_000;
    await inUserDo(
      async (s, t) => {
        const port = recordingPort();
        const old = await newPending(s, { ttlSeconds: 30 }, { auditPort: port });
        s.storage.sql.exec("UPDATE approval SET state = 'denied', decidedAt = ? WHERE approvalId = ?", c.now(), old);
        await t.settle();
        c.advance(400 * DAY);
        const open = await newPending(s, { ttlSeconds: 300, targetValue: "m2" }, { auditPort: port });
        await t.settle();
        await runUserAlarm(s, { auditPort: port });
        // fail closed: nothing deleted, no fallback retention
        expect(getForOwner(s, old)?.state).toBe("denied");
        // the overdue tidy is not a deadline while the retention is unknown: the alarm waits for the open approval
        expect(await s.storage.getAlarm()).toBe(getForOwner(s, open)!.expiresAt);
      },
      { clock: c, env: testEnv({ APPROVAL_RETENTION_DAYS: "1" }) },
    );
    // the same state with a valid retention is tidied
    await inUserDo(
      async (s) => {
        const old = await newPending(s, { ttlSeconds: 30 });
        s.storage.sql.exec("UPDATE approval SET state = 'denied', decidedAt = ? WHERE approvalId = ?", c.now() - 400 * DAY, old);
        await runUserAlarm(s, { auditPort: recordingPort() });
        expect(getForOwner(s, old)).toBeNull();
      },
      { clock: c },
    );
  });
});

describe("UserDO alarm under a refused config (decision 103)", () => {
  // Alarms are exempt from the config gate on purpose: expiry, audit forwarding and retention deletes are
  // fail-safe housekeeping, and stopping them under a bad config would keep data longer than allowed.
  // The same holds for a bad TENANTS or PROVIDERS.
  it("an alarm under a malformed VERIFIERS still expires due approvals", async () => {
    const bad = testEnv({ VERIFIERS: "{" }) as Env;
    // created a minute ago with a 30 s TTL, so it is due by the real clock the object's alarm reads
    const c = testClock(Date.now() - 60_000);
    const stub = newHarnessStub();
    const a = await inUserDo(
      async (s) => {
        bindWho(s);
        const id = await newPending(s, { ttlSeconds: 30 }, { auditPort: recordingPort() });
        await s.storage.deleteAlarm();
        expect(getForOwner(s, id)?.state).toBe("pending");
        return id;
      },
      { clock: c, env: bad, stub },
    );
    await runInDurableObject(stub, (_o, ctx) => new ApprovalUser(ctx as never, bad).alarm());
    expect(await inUserDo((s) => getForOwner(s, a)?.state, { clock: c, env: bad, stub })).toBe("expired");
  });
});

describe("release columns go with their approval rows (simplify A9b; P3-17, were side tables)", () => {
  const RELEASE = { ref: "invoices" };
  const releaseIds = (s: { storage: DurableObjectStorage }) =>
    s.storage.sql.exec<{ approvalId: string }>("SELECT approvalId FROM approval WHERE releaseRef IS NOT NULL ORDER BY approvalId").toArray();

  it("the alarm's approval tidy drops the release row of each approval it deletes, and only those", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        const old = await newPending(s, { release: RELEASE }, { auditPort: port });
        s.storage.sql.exec("UPDATE approval SET state = 'cancelled', decidedAt = ? WHERE approvalId = ?", c.now(), old);
        c.advance(89 * 86_400_000);
        const kept = await newPending(s, { release: RELEASE, targetValue: "m2" }, { auditPort: port });
        s.storage.sql.exec("UPDATE approval SET state = 'cancelled', decidedAt = ? WHERE approvalId = ?", c.now(), kept);
        expect(releaseIds(s)).toHaveLength(2);
        c.advance(86_400_000);
        await runUserAlarm(s, { auditPort: port });
        expect(getForOwner(s, old)).toBeNull();
        expect(releaseIds(s)).toEqual([{ approvalId: kept }]);
      },
      { clock: c },
    );
  });
});

describe("stored device bindings go with their approvals (P4B-09 fix round 1, item 4)", () => {
  async function binding(): Promise<Binding> {
    const point = async (): Promise<Uint8Array> => {
      const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
      return new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
    };
    const r = validateBinding({
      deviceId: await deviceIdOf(await point()),
      recipientKey: b64urlEncode(await point()),
      cwd: "/home/u/app",
      program: "/usr/bin/wrangler",
      argv: ["wrangler", "deploy"],
      env: [{ name: "TOKEN", ref: "cf-prod", field: "credential" }],
      passEnv: [],
      context: [],
    });
    if (!r.ok) throw new Error(r.code);
    return r.binding;
  }
  const bindingIds = (s: { storage: DurableObjectStorage }) =>
    s.storage.sql.exec<{ approvalId: string }>("SELECT approvalId FROM device_binding ORDER BY approvalId").toArray().map((r) => r.approvalId);

  it("a denied, expired or approved-but-unreleased approval's stored binding is gone once the alarm runs, with no further approvals call", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        const ids: string[] = [];
        for (const [i, state] of (["denied", "expired", "approved"] as const).entries()) {
          const id = await newPending(s, { targetValue: `m${i}` }, { auditPort: port });
          s.storage.sql.exec("UPDATE approval SET state = ?, decidedAt = ? WHERE approvalId = ?", state, c.now(), id);
          storeDeviceBinding(s.storage.sql, id, await binding());
          ids.push(id);
        }
        expect(bindingIds(s)).toHaveLength(3);
        c.advance(91 * 86_400_000);
        await runUserAlarm(s, { auditPort: port });
        for (const id of ids) expect(getForOwner(s, id)).toBeNull();
        expect(bindingIds(s)).toStrictEqual([]);
      },
      { clock: c },
    );
  });

  it("the alarm creates no binding store in an object that never had one", async () => {
    await inUserDo(async (s) => {
      await runUserAlarm(s, { auditPort: recordingPort() });
      expect(s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'device_binding'").toArray()).toHaveLength(0);
    });
  });
});

describe("standing approvals in the alarm (Card D1, S14, SA-R10)", () => {
  const MIN = 60_000;
  const DAY = 86_400_000;

  async function deviceKey(): Promise<{ deviceId: string; publicKey: string }> {
    const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
    return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point) };
  }

  const standingLines = (s: Parameters<typeof listHistory>[0], event: string) => listHistory(s, 500).filter((h) => h.event === event);

  it("the alarm writes `standing.expired` for a row whose `notAfter` passed with no request, and re-arms for the next `notAfter`", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        const t0 = c.now();
        const short = await makeRow(s, timedRaw({}, 15), {}, { auditPort: port });
        const long = await makeRow(s, timedRaw({}, 60), {}, { auditPort: port });
        await rescheduleAlarm(s);
        expect(await s.storage.getAlarm()).toBe(t0 + 15 * MIN);
        c.set(t0 + 15 * MIN);
        await runUserAlarm(s, { auditPort: port });
        const lines = standingLines(s, "standing.expired");
        expect(lines).toHaveLength(1);
        expect(lines[0]!.entry.actor).toStrictEqual({ issuer: STANDING_ISSUER, subject: short.standingId });
        expect(await s.storage.getAlarm()).toBe(t0 + 60 * MIN);
        // a second run writes nothing more for the first row
        await runUserAlarm(s, { auditPort: port });
        expect(standingLines(s, "standing.expired")).toHaveLength(1);
        c.set(t0 + 60 * MIN);
        await runUserAlarm(s, { auditPort: port });
        expect(standingLines(s, "standing.expired").map((h) => h.entry.actor?.subject).sort()).toStrictEqual([short.standingId, long.standingId].sort());
        expect(port.rows.filter((r) => r.event === "standing.expired")).toHaveLength(2);
      },
      { clock: c },
    );
  });

  it("a late alarm writes `ts` after `notAfter`, and both are in the line", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        const r = await makeRow(s, timedRaw({}, 15), {}, { auditPort: port });
        c.advance(15 * MIN + 7 * MIN);
        await runUserAlarm(s, { auditPort: port });
        const [line] = standingLines(s, "standing.expired");
        expect(line!.ts).toBe(c.now());
        expect(line!.entry.ts).toBe(c.now());
        expect(line!.entry.displaySnapshot).toMatchObject({ notAfter: r.notAfter, uses: 0 });
        expect(line!.ts - r.notAfter).toBe(7 * MIN);
        const tenant = port.rows.find((x) => x.event === "standing.expired")!;
        expect(tenant.ts).toBe(c.now());
        expect(tenant.displaySnapshot).toMatchObject({ notAfter: r.notAfter });
      },
      { clock: c },
    );
  });

  it("the alarm revokes the rows of an expired device (`device-expired`)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        const k = await deviceKey();
        const other = await deviceKey();
        for (const key of [k, other]) {
          const ins = insertDevice(s, { deviceId: key.deviceId, publicKey: key.publicKey, name: "laptop", assurance: "tpm", platform: "linux", assertionRef: "Y3JlZC0x", expiryDays: key === k ? 30 : null, allowedRefs: [] });
          if (!ins.ok) throw new Error(ins.code);
        }
        const mine = await makeRow(s, configuredRaw(deviceMatcher(k.deviceId), {}, { days: 90 }), {}, { auditPort: port });
        const theirs = await makeRow(s, configuredRaw(deviceMatcher(other.deviceId), {}, { days: 90 }), {}, { auditPort: port });
        const expiresAt = getDevice(s, k.deviceId)!.expiresAt!;
        // the alarm's deadline includes the device's expiry while it has live rows
        expect(nextUserDeadline(s)).toBe(expiresAt);
        c.set(expiresAt);
        await runUserAlarm(s, { auditPort: port });
        const rows = s.storage.sql.exec<{ standingId: string; revokedBy: string | null }>("SELECT standingId, revokedBy FROM standing ORDER BY createdAt").toArray();
        expect(rows.find((r) => r.standingId === mine.standingId)!.revokedBy).toBe("device-expired");
        expect(rows.find((r) => r.standingId === theirs.standingId)!.revokedBy).toBeNull();
        const revoked = standingLines(s, "standing.revoked");
        expect(revoked).toHaveLength(1);
        expect(revoked[0]!.entry).toMatchObject({ state: "device-expired", actor: { subject: mine.standingId } });
        // no busy loop: the deadline moves on to the other row's expiry or tidy
        expect(nextUserDeadline(s)).toBeGreaterThan(c.now());
        await runUserAlarm(s, { auditPort: port });
        expect(standingLines(s, "standing.revoked")).toHaveLength(1);
      },
      { clock: c },
    );
  });
});

describe("the standing digest in the alarm (Card H, S7)", () => {
  const DAY = 86_400_000;
  const ID = "AbCdEfGhIjKlMnOpQrStUv";

  it("the alarm's deadline includes the next digest only when uses are waiting", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const push = fakePush();
        const d = { fetch: push.fetch, auditPort: recordingPort() };
        // nothing waiting: no digest deadline, and a push or history use adds none
        expect(nextUserDeadline(s)).toBeNull();
        await notifyStandingUse(s, { approvalId: ID, notify: "history" }, "approve-acme.example.test", d);
        await notifyStandingUse(s, { approvalId: ID, notify: "push" }, "approve-acme.example.test", d);
        expect(nextUserDeadline(s)).toBeNull();
        // a digest-level use: the deadline is a day after it
        const t0 = c.now();
        await notifyStandingUse(s, { approvalId: ID, notify: "digest" }, "approve-acme.example.test", d);
        expect(nextUserDeadline(s)).toBe(t0 + DAY);
        // a later digest use does not move it
        c.advance(3_600_000);
        await notifyStandingUse(s, { approvalId: ID, notify: "digest" }, "approve-acme.example.test", d);
        expect(nextUserDeadline(s)).toBe(t0 + DAY);
        await rescheduleAlarm(s);
        expect(await s.storage.getAlarm()).toBe(t0 + DAY);
        // an early alarm sends nothing and keeps the deadline
        await runUserAlarm(s, d);
        expect(await s.storage.getAlarm()).toBe(t0 + DAY);
        c.set(t0 + DAY);
        await runUserAlarm(s, d);
        expect(push.requests).toHaveLength(2);
        // sent: no deadline is left, so no busy loop
        expect(nextUserDeadline(s)).toBeNull();
        expect(await s.storage.getAlarm()).toBeNull();
      },
      { clock: c },
    );
  });

  it("a digest whose send fails never blocks expiry or the outbox", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const port = recordingPort();
        const a = await newPending(s, { ttlSeconds: 30 }, { auditPort: port });
        await notifyStandingUse(s, { approvalId: ID, notify: "digest" }, "approve-acme.example.test", { auditPort: port });
        // the precondition: a digest is waiting, and the alarm will try to send it
        expect(digestPendingSince(s.storage.sql)).toBe(c.now());
        c.advance(DAY);
        port.rows.length = 0;
        let calls = 0;
        const fetch = async (): Promise<Response> => {
          calls++;
          throw new Error("network down");
        };
        await runUserAlarm(s, { fetch, auditPort: port });
        expect(calls).toBeGreaterThanOrEqual(1);
        expect(getForOwner(s, a)?.state).toBe("expired");
        expect(port.rows.map((r) => r.event)).toContain("approval.expired");
        expect(digestPendingSince(s.storage.sql)).toBeNull();
      },
      { clock: c },
    );
  });
});

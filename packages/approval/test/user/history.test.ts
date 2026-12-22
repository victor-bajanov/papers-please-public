// SPDX-License-Identifier: BUSL-1.1
/** The user's history and the audit outbox (§5.1 `history`, §5.9, Q17, G9). */
import { describe, expect, it, vi } from "vitest";
import {
  grantUseEvent,
  flushAndRearm,
  flushOutbox,
  GRANT_USES_SHOWN_MAX,
  HISTORY_KEEP_MS,
  listGrantUses,
  listHistory,
  listHomeHistory,
  nextDeadline,
  OUTBOX_RETRY_MS,
  outboxRows,
  parkedRows,
  recordEvent,
  tidy,
  type GrantUseRow,
} from "../../src/user/history";
import { refusal } from "../../src/util/errors";
import { ref12 } from "../../src/util/lp";
import { clock, newPending, recordingPort } from "./approval-fixtures";
import { inUserDo, testEnv } from "./support";

describe("history and outbox", () => {
  it("recordEvent writes a history row and an outbox row inside the caller's transaction", async () => {
    await inUserDo(
      async (s) => {
        const ev = { event: "approval.cancelled" as const, ts: s.now(), approvalRef: "abcdefabcdef", state: "cancelled" };
        expect(() =>
          s.storage.transactionSync(() => {
            recordEvent(s.storage.sql, ev);
            throw new Error("abort");
          }),
        ).toThrow("abort");
        expect(listHistory(s, 10)).toEqual([]);
        expect(outboxRows(s.storage.sql)).toEqual([]);
        const seq = s.storage.transactionSync(() => recordEvent(s.storage.sql, ev));
        const h = listHistory(s, 10);
        expect(h).toHaveLength(1);
        expect(h[0]).toMatchObject({ seq, ts: s.now(), event: "approval.cancelled", entry: ev });
        expect(outboxRows(s.storage.sql)).toEqual([{ seq, entry: ev }]);
      },
      { clock: clock() },
    );
  });

  it("the user-only standing field is never forwarded", async () => {
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        const standing = { standingId: "SSSSSSSSSSSSSSSSSSSSSS", label: "MARKLABEL", spec: '{"matcher":{"cwd":{"eq":"/MARKCWD"}}}' };
        const ev = {
          event: "standing.revoked" as const,
          ts: s.now(),
          actor: { issuer: "papers-please:standing", subject: standing.standingId },
          state: "user",
          displaySnapshot: { specDigest: "0".repeat(64) },
          standing,
        };
        s.storage.transactionSync(() => recordEvent(s.storage.sql, ev));
        // kept in the owner's own history
        expect(listHistory(s, 10)[0]!.entry.standing).toEqual(standing);
        await flushOutbox(s, port);
        expect(port.rows).toHaveLength(1);
        expect(port.rows[0]).not.toHaveProperty("standing");
        expect(JSON.stringify(port.rows[0])).not.toContain("MARK");
        expect(port.rows[0]).toMatchObject({ event: "standing.revoked", state: "user", actor: ev.actor, displaySnapshot: ev.displaySnapshot });
      },
      { clock: clock() },
    );
  });

  it("seqs are never reused after rows are deleted", async () => {
    await inUserDo(
      async (s) => {
        const ev = { event: "approval.failed" as const, ts: s.now() };
        const a = recordEvent(s.storage.sql, ev);
        await flushOutbox(s, recordingPort());
        s.storage.sql.exec("DELETE FROM history");
        const b = recordEvent(s.storage.sql, ev);
        expect(b).toBeGreaterThan(a);
      },
      { clock: clock() },
    );
  });

  it("flushOutbox sends in seq order, stops at the first failure and keeps the rest", async () => {
    await inUserDo(
      async (s) => {
        for (let i = 0; i < 3; i++) recordEvent(s.storage.sql, { event: "approval.failed", ts: s.now() + i });
        const seqs = outboxRows(s.storage.sql).map((r) => r.seq);
        let calls = 0;
        const port = {
          async appendAudit(row: { sourceSeq?: number }) {
            calls++;
            if (calls === 2) throw new Error("tenant unreachable");
            return { seq: row.sourceSeq ?? 0, duplicate: false };
          },
        };
        expect(await flushOutbox(s, port)).toEqual({ sent: 1, left: 2 });
        expect(outboxRows(s.storage.sql).map((r) => r.seq)).toEqual(seqs.slice(1));
        const rec = recordingPort();
        expect(await flushOutbox(s, rec)).toEqual({ sent: 2, left: 0 });
        expect(rec.rows.map((r) => r.sourceSeq)).toEqual(seqs.slice(1));
      },
      { clock: clock() },
    );
  });

  it("concurrent flushes are serialised: each row is forwarded once", async () => {
    await inUserDo(
      async (s) => {
        for (let i = 0; i < 4; i++) recordEvent(s.storage.sql, { event: "approval.failed", ts: s.now() + i });
        const rec = recordingPort();
        const slow = {
          async appendAudit(row: Parameters<typeof rec.appendAudit>[0]) {
            await new Promise((r) => setTimeout(r, 2));
            return rec.appendAudit(row);
          },
        };
        await Promise.all([flushOutbox(s, slow), flushOutbox(s, slow), flushOutbox(s, slow)]);
        expect(rec.rows.map((r) => r.sourceSeq)).toEqual([...new Set(rec.rows.map((r) => r.sourceSeq))]);
        expect(outboxRows(s.storage.sql)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("a row the tenant refuses with a fixed refusal is parked with an AUDIT line; the queue keeps flowing (B1)", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(globalThis.console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    try {
      await inUserDo(
        async (s, t) => {
          for (let i = 0; i < 3; i++) recordEvent(s.storage.sql, { event: "approval.failed", ts: s.now() + i });
          const seqs = outboxRows(s.storage.sql).map((r) => r.seq);
          const rec = recordingPort();
          const port = {
            async appendAudit(row: Parameters<typeof rec.appendAudit>[0]) {
              if (row.sourceSeq === seqs[1]) throw refusal("invalid_request");
              return rec.appendAudit(row);
            },
          };
          expect(await flushOutbox(s, port)).toEqual({ sent: 2, left: 0 });
          await t.settle();
          expect(rec.rows.map((r) => r.sourceSeq)).toEqual([seqs[0], seqs[2]]);
          expect(outboxRows(s.storage.sql)).toHaveLength(0);
          expect(parkedRows(s.storage.sql).map((r) => r.seq)).toEqual([seqs[1]]);
          // a transport failure is not a refusal: it still stops the queue and keeps the row
          recordEvent(s.storage.sql, { event: "approval.failed", ts: s.now() });
          expect(await flushOutbox(s, { appendAudit: async () => Promise.reject(new Error("network")) })).toEqual({ sent: 0, left: 1 });
          expect(parkedRows(s.storage.sql)).toHaveLength(1);
        },
        { clock: clock() },
      );
    } finally {
      spy.mockRestore();
    }
    expect(lines.filter((l) => l.startsWith("AUDIT ") && l.includes('"audit.forward-refused"'))).toHaveLength(1);
  });

  it("a rolled-back first call leaves the history stores usable (no schema memo)", async () => {
    await inUserDo(
      async (s) => {
        for (const first of [() => listHistory(s, 5), () => outboxRows(s.storage.sql), () => recordEvent(s.storage.sql, { event: "approval.failed", ts: s.now() })]) {
          expect(() =>
            s.storage.transactionSync(() => {
              first();
              throw new Error("abort");
            }),
          ).toThrow("abort");
          expect(listHistory(s, 5)).toEqual([]);
          expect(outboxRows(s.storage.sql)).toEqual([]);
          // back to a fresh object: the stores and their schema version (P3-17)
          for (const t of ["history", "audit_outbox", "grant_use_summary", "schema_meta"]) s.storage.sql.exec(`DROP TABLE IF EXISTS ${t}`);
        }
        recordEvent(s.storage.sql, { event: "approval.failed", ts: s.now() });
        expect(listHistory(s, 5)).toHaveLength(1);
      },
      { clock: clock() },
    );
  });

  it("the default port addresses this user's tenant object and passes the tenant slug with each row (Q17, P1-13)", async () => {
    const calls: { name: string; args: unknown[] }[] = [];
    const ns = {
      idFromName: (name: string) => name,
      get: (name: string) => ({
        appendAudit: async (...args: unknown[]) => {
          calls.push({ name, args });
          return { seq: calls.length, duplicate: false };
        },
      }),
    };
    await inUserDo(
      async (s) => {
        recordEvent(s.storage.sql, { event: "approval.failed", ts: s.now() });
        expect(await flushOutbox(s)).toEqual({ sent: 1, left: 0 });
      },
      { clock: clock(), env: testEnv({ TENANT_DO: ns as unknown as DurableObjectNamespace }) },
    );
    expect(calls).toHaveLength(1);
    expect(calls[0]!.name).toBe("t:acme");
    expect(calls[0]!.args).toHaveLength(2);
    expect(calls[0]!.args[0]).toBe("acme");
    expect(calls[0]!.args[1]).toMatchObject({ event: "approval.failed", userId: "AAAAAAAAAAAAAAAAAAAAAA" });
  });

  it("history is kept 400 days", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        expect(HISTORY_KEEP_MS).toBe(400 * 86_400_000);
        expect(nextDeadline(s.storage.sql)).toBeNull();
        recordEvent(s.storage.sql, { event: "approval.failed", ts: s.now() });
        expect(nextDeadline(s.storage.sql)).toBe(s.now() + HISTORY_KEEP_MS);
        c.advance(HISTORY_KEEP_MS - 1);
        expect(tidy(s.storage, s.now())).toBe(0);
        c.advance(1);
        expect(tidy(s.storage, s.now())).toBe(1);
      },
      { clock: c },
    );
  });

  it("AUDIT lines of a flow carry digests only, never the display, reason, target or principal (G9)", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(globalThis.console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    try {
      await inUserDo(
        async (s, t) => {
          await newPending(s, { reason: "SECRET-REASON" });
          await t.settle();
        },
        { clock: clock() },
      );
    } finally {
      spy.mockRestore();
    }
    const audit = lines.filter((l) => l.startsWith("AUDIT "));
    expect(audit.some((l) => l.includes('"approval.created"'))).toBe(true);
    for (const l of audit) {
      for (const secret of ["SECRET-REASON", "alice@example.com", "Delete one message", "msg-1", "gmail:alice"]) expect(l).not.toContain(secret);
    }
  });
});

describe("history: grant uses kept apart from other events (review M1)", () => {
  const use = (event: "grant.redeemed" | "grant.verified-for-release", grantRef: string, ts: number, capability = "gmail:delete") => ({
    event,
    ts,
    grantRef,
    capability,
    deployment: "gmail-test",
    targetKey: "f".repeat(64),
    sessionRef: "0123456789abcdef",
  });

  it("listHistory can leave grant uses out, so uses never push other events off a page", async () => {
    await inUserDo((s) => {
      const t = s.now();
      recordEvent(s.storage.sql, { event: "approval.approved", ts: t, approvalRef: "abcdefabcdef", state: "approved" });
      for (let i = 0; i < 30; i++) recordEvent(s.storage.sql, use("grant.redeemed", "0a1b2c3d4e5f", t + i + 1));
      expect(listHistory(s, 20, { grantUses: false }).map((h) => h.event)).toEqual(["approval.approved"]);
      // the default is unchanged: every event
      expect(listHistory(s, 20)).toHaveLength(20);
    });
  });

  it("listGrantUses groups by grantRef: counts, last use, newest grant first, capped", async () => {
    await inUserDo((s) => {
      const t = s.now();
      for (let i = 0; i < 25; i++) recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t + i));
      recordEvent(s.storage.sql, use("grant.redeemed", "bbbbbbbbbbbb", t + 100, "vault:release"));
      recordEvent(s.storage.sql, use("grant.verified-for-release", "bbbbbbbbbbbb", t + 101, "vault:release"));
      recordEvent(s.storage.sql, use("grant.verified-for-release", "bbbbbbbbbbbb", t + 102, "vault:release"));
      recordEvent(s.storage.sql, { event: "approval.approved", ts: t + 200, approvalRef: "abcdefabcdef", state: "approved" });
      expect(listGrantUses(s, 20)).toEqual([
        { grantRef: "bbbbbbbbbbbb", capability: "vault:release", uses: 1, releases: 2, lastUsedAt: t + 102 },
        { grantRef: "aaaaaaaaaaaa", capability: "gmail:delete", uses: 25, releases: 0, lastUsedAt: t + 24 },
      ]);
      expect(listGrantUses(s, 1)).toHaveLength(1);
      for (let i = 0; i < GRANT_USES_SHOWN_MAX + 5; i++) recordEvent(s.storage.sql, use("grant.redeemed", i.toString(16).padStart(12, "0"), t + 300 + i));
      expect(listGrantUses(s, 1000)).toHaveLength(GRANT_USES_SHOWN_MAX);
    });
  });
});

describe("history: grant-use summary (P3-15 part B, item 107)", () => {
  const use = (event: "grant.redeemed" | "grant.verified-for-release", grantRef: string, ts: number, capability = "gmail:delete") => ({
    event,
    ts,
    grantRef,
    capability,
    deployment: "gmail-test",
    targetKey: "f".repeat(64),
    sessionRef: "0123456789abcdef",
  });

  /** Runs `fn` and returns the SQLite rows its statements read (cursor `rowsRead`). */
  function rowsReadBy<T>(sql: SqlStorage, fn: () => T): { value: T; rowsRead: number } {
    const cursors: { rowsRead: number }[] = [];
    const exec = sql.exec.bind(sql);
    const spy = vi.spyOn(sql, "exec").mockImplementation(((q: string, ...b: unknown[]) => {
      const c = exec(q, ...(b as never[]));
      cursors.push(c);
      return c;
    }) as typeof sql.exec);
    try {
      const value = fn();
      return { value, rowsRead: cursors.reduce((n, c) => n + c.rowsRead, 0) };
    } finally {
      spy.mockRestore();
    }
  }

  /** The grouping `listGrantUses` did before the summary table: the reference the summary must match. */
  function fromHistory(sql: SqlStorage) {
    return sql
      .exec<{ grantRef: string; capability: string; uses: number; releases: number; lastUsedAt: number }>(
        `SELECT json_extract(entry, '$.grantRef') AS grantRef,
                MAX(CASE WHEN json_type(entry, '$.capability') = 'text' THEN json_extract(entry, '$.capability') END) AS capability,
                SUM(event = 'grant.redeemed') AS uses, SUM(event = 'grant.verified-for-release') AS releases, MAX(ts) AS lastUsedAt
         FROM history WHERE event IN ('grant.redeemed', 'grant.verified-for-release') AND json_type(entry, '$.grantRef') = 'text'
         GROUP BY grantRef ORDER BY lastUsedAt DESC, grantRef`,
      )
      .toArray();
  }

  it("1000 redeems: listGrantUses returns one line with uses=1000 and reads the summary, not the 1000 use rows", async () => {
    await inUserDo((s) => {
      const t = s.now();
      s.storage.transactionSync(() => {
        for (let i = 0; i < 1000; i++) recordEvent(s.storage.sql, use("grant.redeemed", "0a1b2c3d4e5f", t + i));
      });
      const { value, rowsRead } = rowsReadBy(s.storage.sql, () => listGrantUses(s, 20));
      expect(value).toEqual([{ grantRef: "0a1b2c3d4e5f", capability: "gmail:delete", uses: 1000, releases: 0, lastUsedAt: t + 999 }]);
      expect(rowsRead).toBeLessThan(20);
      expect(s.storage.sql.exec("SELECT uses, releases, lastAt FROM grant_use_summary WHERE grantRef = ?", "0a1b2c3d4e5f").toArray()).toEqual([
        { uses: 1000, releases: 0, lastAt: t + 999 },
      ]);
    });
  });

  it("the non-use history list stays correct and does not scan the use rows", async () => {
    await inUserDo((s) => {
      const t = s.now();
      s.storage.transactionSync(() => {
        recordEvent(s.storage.sql, { event: "approval.approved", ts: t, approvalRef: "abcdefabcdef", state: "approved" });
        for (let i = 0; i < 1000; i++) recordEvent(s.storage.sql, use("grant.redeemed", "0a1b2c3d4e5f", t + i + 1));
        recordEvent(s.storage.sql, { event: "approval.denied", ts: t + 2000, approvalRef: "abcdefabcdee", state: "denied" });
      });
      const { value, rowsRead } = rowsReadBy(s.storage.sql, () => listHistory(s, 20, { grantUses: false }));
      expect(value.map((h) => h.event)).toEqual(["approval.denied", "approval.approved"]);
      expect(rowsRead).toBeLessThan(20);
      // the default list is unchanged
      expect(listHistory(s, 20).map((h) => h.event).slice(0, 2)).toEqual(["approval.denied", "grant.redeemed"]);
    });
  });

  it("standing lines never push approvals out of the home history; other readers and the outbox keep them (CR-1)", async () => {
    await inUserDo((s) => {
      const t = s.now();
      const standingEvents = ["standing.excluded", "standing.limited", "standing.notice-undelivered"] as const;
      s.storage.transactionSync(() => {
        for (let i = 0; i < 5; i++) recordEvent(s.storage.sql, { event: "approval.approved", ts: t + i, approvalRef: `abcdefabcde${i}`, state: "approved" });
        for (let i = 0; i < 60; i++) {
          recordEvent(s.storage.sql, { event: standingEvents[i % 3]!, ts: t + 10 + i, actor: { issuer: "papers-please:standing", subject: "S".repeat(22) }, state: "unavailable" });
        }
      });
      const home = listHomeHistory(s, 50).history;
      expect(home.map((h) => h.event)).toEqual(Array(5).fill("approval.approved"));
      // what is recorded is unchanged: the owner's full history and the outbox still hold every standing line
      expect(listHistory(s, 500).filter((h) => h.event.startsWith("standing.")).length).toBe(60);
      expect(listHistory(s, 500, { grantUses: false }).filter((h) => h.event.startsWith("standing.")).length).toBe(60);
      expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM audit_outbox").one().n).toBe(65);
    });
  });

  it("review.completed lines never push an older decision out of the home history; other readers keep them (SR-D53)", async () => {
    await inUserDo((s) => {
      const t = s.now();
      s.storage.transactionSync(() => {
        recordEvent(s.storage.sql, { event: "approval.denied", ts: t, approvalRef: "abcdefabcdef", state: "denied" });
        for (let i = 0; i < 25; i++) {
          recordEvent(s.storage.sql, { event: "review.completed", ts: t + 1 + i, approvalRef: `abcdefabc${String(i).padStart(3, "0")}`, state: "matches" });
        }
      });
      const home = listHomeHistory(s, 20).history;
      expect(home.map((h) => h.event)).toEqual(["approval.denied"]);
      expect(listHistory(s, 500).filter((h) => h.event === "review.completed").length).toBe(25);
    });
  });

  it("the summary is written in the recording transaction: a rollback leaves none", async () => {
    await inUserDo((s) => {
      expect(() =>
        s.storage.transactionSync(() => {
          recordEvent(s.storage.sql, use("grant.redeemed", "0a1b2c3d4e5f", s.now()));
          throw new Error("abort");
        }),
      ).toThrow("abort");
      expect(listGrantUses(s)).toEqual([]);
    });
  });

  it("uses and releases count apart; a use row without a text grantRef is not summarised", async () => {
    await inUserDo((s) => {
      const t = s.now();
      recordEvent(s.storage.sql, use("grant.redeemed", "bbbbbbbbbbbb", t, "vault:release"));
      recordEvent(s.storage.sql, use("grant.verified-for-release", "bbbbbbbbbbbb", t + 1, "vault:release"));
      recordEvent(s.storage.sql, { ...use("grant.redeemed", "x", t + 2), grantRef: 7 } as never);
      expect(listGrantUses(s)).toEqual([{ grantRef: "bbbbbbbbbbbb", capability: "vault:release", uses: 1, releases: 1, lastUsedAt: t + 1 }]);
    });
  });

  it("retention: tidy takes the deleted use rows out of the summary and drops a summary with no rows left", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const t0 = s.now();
        const DAY = 86_400_000;
        recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t0));
        recordEvent(s.storage.sql, use("grant.verified-for-release", "aaaaaaaaaaaa", t0 + 1));
        recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t0 + 10 * DAY));
        recordEvent(s.storage.sql, use("grant.redeemed", "bbbbbbbbbbbb", t0 + 2));
        c.set(t0 + HISTORY_KEEP_MS + 2);
        expect(tidy(s.storage, s.now())).toBe(3);
        expect(listGrantUses(s)).toEqual([{ grantRef: "aaaaaaaaaaaa", capability: "gmail:delete", uses: 1, releases: 0, lastUsedAt: t0 + 10 * DAY }]);
        expect(listGrantUses(s)).toEqual(fromHistory(s.storage.sql));
        c.set(t0 + 10 * DAY + HISTORY_KEEP_MS);
        expect(tidy(s.storage, s.now())).toBe(1);
        expect(listGrantUses(s)).toEqual([]);
        expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM grant_use_summary").one().n).toBe(0);
      },
      { clock: c },
    );
  });

  it("retention runs in one transaction: a failing history delete leaves the summary and history unchanged (Mythos P315 L1)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const t0 = s.now();
        recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t0));
        recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t0 + 1));
        recordEvent(s.storage.sql, use("grant.verified-for-release", "aaaaaaaaaaaa", t0 + 10 * 86_400_000));
        const before = listGrantUses(s);
        c.set(t0 + HISTORY_KEEP_MS + 2);
        const exec = s.storage.sql.exec.bind(s.storage.sql);
        const spy = vi.spyOn(s.storage.sql, "exec").mockImplementation(((q: string, ...b: unknown[]) => {
          if (/^\s*DELETE FROM history\b/.test(q)) throw new Error("storage failed");
          return exec(q, ...(b as never[]));
        }) as typeof s.storage.sql.exec);
        try {
          expect(() => tidy(s.storage, s.now())).toThrow("storage failed");
        } finally {
          spy.mockRestore();
        }
        expect(listGrantUses(s)).toEqual(before);
        expect(listHistory(s, 10)).toHaveLength(3);
        // the retry then does it exactly once
        expect(tidy(s.storage, s.now())).toBe(2);
        expect(listGrantUses(s)).toEqual(fromHistory(s.storage.sql));
        expect(listGrantUses(s)[0]).toMatchObject({ uses: 0, releases: 1 });
      },
      { clock: c },
    );
  });

  it("a summary that drifted from its rows (e.g. rows written by a rolled-back build) is recounted when tidy touches its grant, never negative (Mythos P315 L4)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const t0 = s.now();
        const DAY = 86_400_000;
        for (const [ref, ts] of [["aaaaaaaaaaaa", t0], ["aaaaaaaaaaaa", t0 + 1], ["aaaaaaaaaaaa", t0 + 10 * DAY], ["bbbbbbbbbbbb", t0 + 2], ["bbbbbbbbbbbb", t0 + 20 * DAY]] as const) {
          recordEvent(s.storage.sql, use("grant.redeemed", ref, ts));
        }
        // drift: a undercounted (its uses were written without a summary), b's row lost entirely
        s.storage.sql.exec("UPDATE grant_use_summary SET uses = 1 WHERE grantRef = 'aaaaaaaaaaaa'");
        s.storage.sql.exec("DELETE FROM grant_use_summary WHERE grantRef = 'bbbbbbbbbbbb'");
        c.set(t0 + HISTORY_KEEP_MS + 2);
        expect(tidy(s.storage, s.now())).toBe(3);
        const after = listGrantUses(s);
        expect(after).toEqual(fromHistory(s.storage.sql));
        expect(after.map((g) => [g.grantRef, g.uses])).toEqual([
          ["bbbbbbbbbbbb", 1],
          ["aaaaaaaaaaaa", 1],
        ]);
        for (const g of after) expect(g.uses >= 0 && g.releases >= 0).toBe(true);
      },
      { clock: c },
    );
  });

  it("tidy recounts only the grants it touches, through the per-grant index, not every use row (Mythos P315 L4)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const t0 = s.now();
        recordEvent(s.storage.sql, use("grant.redeemed", "bbbbbbbbbbbb", t0));
        recordEvent(s.storage.sql, use("grant.redeemed", "bbbbbbbbbbbb", t0 + 5 * 86_400_000));
        s.storage.transactionSync(() => {
          for (let i = 0; i < 1000; i++) recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t0 + 10 * 86_400_000 + i));
        });
        c.set(t0 + HISTORY_KEEP_MS + 1);
        const { value, rowsRead } = rowsReadBy(s.storage.sql, () => tidy(s.storage, s.now()));
        expect(value).toBe(1);
        expect(rowsRead).toBeLessThan(100);
        expect(listGrantUses(s)).toEqual(fromHistory(s.storage.sql));
      },
      { clock: c },
    );
  });

  it("each sweep costs O(deleted rows) even when the touched grant keeps many rows: decrement, no recount (Mythos P315 re-check N1)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const t0 = s.now();
        recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t0));
        recordEvent(s.storage.sql, use("grant.verified-for-release", "aaaaaaaaaaaa", t0 + 1));
        s.storage.transactionSync(() => {
          for (let i = 0; i < 2000; i++) recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t0 + 10 + i));
        });
        for (const [at, deleted] of [[t0 + HISTORY_KEEP_MS, 1], [t0 + HISTORY_KEEP_MS + 1, 1], [t0 + HISTORY_KEEP_MS + 10, 1]] as const) {
          c.set(at);
          const { value, rowsRead } = rowsReadBy(s.storage.sql, () => tidy(s.storage, s.now()));
          expect(value).toBe(deleted);
          expect(rowsRead).toBeLessThan(50);
        }
        expect(listGrantUses(s)).toEqual(fromHistory(s.storage.sql));
        expect(listGrantUses(s)[0]).toMatchObject({ uses: 1999, releases: 0, lastUsedAt: t0 + 2009 });
      },
      { clock: c },
    );
  });

  it("a drifted summary at zero while its grant still has rows is recounted (Mythos P315 re-check N1)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        const t0 = s.now();
        recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t0));
        recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t0 + 86_400_000));
        recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t0 + 2 * 86_400_000));
        s.storage.sql.exec("UPDATE grant_use_summary SET uses = 1");
        c.set(t0 + HISTORY_KEEP_MS);
        expect(tidy(s.storage, s.now())).toBe(1);
        expect(listGrantUses(s)).toEqual(fromHistory(s.storage.sql));
        expect(listGrantUses(s)[0]).toMatchObject({ uses: 2 });
      },
      { clock: c },
    );
  });

  it("the backfill, the recount and the live upsert pick capability the same way (text only) (Mythos P315 I3)", async () => {
    await inUserDo((s) => {
      const t = s.now();
      recordEvent(s.storage.sql, { ...use("grant.redeemed", "aaaaaaaaaaaa", t), capability: 7 } as never);
      recordEvent(s.storage.sql, use("grant.redeemed", "bbbbbbbbbbbb", t + 1, "b:cap"));
      recordEvent(s.storage.sql, use("grant.redeemed", "bbbbbbbbbbbb", t + 2, "a:cap"));
      const live = listGrantUses(s);
      expect(live).toEqual(fromHistory(s.storage.sql));
      expect(live.map((g) => g.capability)).toEqual(["b:cap", null]);
      // as an object from before the summary (P3-17: no schema version, so USER_SCHEMA step 1 backfills it)
      s.storage.sql.exec("DROP TABLE grant_use_summary");
      s.storage.sql.exec("DROP TABLE schema_meta");
      expect(listGrantUses(s)).toEqual(live);
    });
  });

  it("an object whose history predates the summary table is backfilled once, when the table is created", async () => {
    await inUserDo((s) => {
      const t = s.now();
      for (let i = 0; i < 5; i++) recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t + i));
      recordEvent(s.storage.sql, use("grant.verified-for-release", "bbbbbbbbbbbb", t + 10, "vault:release"));
      const expected = fromHistory(s.storage.sql);
      // as an object written before the summary existed (neither the table nor the schema version that marks its backfill, P3-17)
      s.storage.sql.exec("DROP TABLE grant_use_summary");
      s.storage.sql.exec("DROP TABLE schema_meta");
      expect(listGrantUses(s)).toEqual(expected);
      // the next use adds to the backfilled row; nothing is counted twice
      recordEvent(s.storage.sql, use("grant.redeemed", "aaaaaaaaaaaa", t + 20));
      expect(listGrantUses(s)).toEqual(fromHistory(s.storage.sql));
      expect(listGrantUses(s)[0]).toMatchObject({ grantRef: "aaaaaaaaaaaa", uses: 6 });
    });
  });
});

describe("flushAndRearm (review M2)", () => {
  it("rows left after a failed forward bring the alarm to now + OUTBOX_RETRY_MS, never later than an earlier alarm; nothing left, alarm untouched", async () => {
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        port.fail = true;
        const retry = s.now() + OUTBOX_RETRY_MS;
        recordEvent(s.storage.sql, { event: "approval.cancelled", ts: s.now(), approvalRef: "abcdefabcdef", state: "cancelled" });
        await s.storage.setAlarm(retry + 3_600_000);
        await flushAndRearm(s, port);
        expect(await s.storage.getAlarm()).toBe(retry);
        await s.storage.setAlarm(retry - 30_000);
        await flushAndRearm(s, port);
        expect(await s.storage.getAlarm()).toBe(retry - 30_000);
        port.fail = false;
        await s.storage.setAlarm(retry + 3_600_000);
        await flushAndRearm(s, port);
        expect(port.rows).toHaveLength(1);
        expect(await s.storage.getAlarm()).toBe(retry + 3_600_000);
      },
      { clock: clock() },
    );
  });
});

describe("grantUseEvent (simplify A3: one builder for redeem and verify-for-release rows)", () => {
  const row: GrantUseRow = { approvalRef: "0123456789ab", deployment: "gmail-test", capability: "gmail.send", targetKey: "k".repeat(64), sessionRef: "0123456789abcdef" };
  it("builds the use row from the stored columns, with grantRef = ref12(grantId) and the event's own fields last", async () => {
    const e = grantUseEvent(row, "grant.verified-for-release", "grant-id-1", 1000, { state: "released", actor: { issuer: "i", subject: "s" } });
    expect(e).toEqual({
      event: "grant.verified-for-release",
      ts: 1000,
      approvalRef: "0123456789ab",
      grantRef: await ref12("grant-id-1"),
      deployment: "gmail-test",
      capability: "gmail.send",
      targetKey: "k".repeat(64),
      sessionRef: "0123456789abcdef",
      state: "released",
      actor: { issuer: "i", subject: "s" },
    });
    expect(Object.keys(e)).toEqual(["event", "ts", "approvalRef", "grantRef", "deployment", "capability", "targetKey", "sessionRef", "state", "actor"]);
  });
  it("leaves approvalRef out when the grant has none, and reads only the use columns of the row", () => {
    const e = grantUseEvent({ ...row, approvalRef: null, principal: "p", grantId: "g" } as GrantUseRow, "grant.redeemed", "g", 5, { state: "once" });
    expect("approvalRef" in e).toBe(false);
    expect("principal" in e).toBe(false);
    expect("grantId" in e).toBe(false);
    expect(e).toMatchObject({ event: "grant.redeemed", ts: 5, state: "once" });
  });
});

// SPDX-License-Identifier: BUSL-1.1
// The D13 wrong-guess counter shared by link codes and pp enrolments (S4-a,
// reuse-2): blocked at the limit and not below it, a window that rolls over
// at windowStart + W, separate user and tenant scopes, and a tidy that drops
// only spent windows.
import { describe, expect, it } from "vitest";
import { missCounter } from "../../src/tenant/miss-counter";
import { inTenantDo } from "./support";

const W = 10 * 60_000;
const T0 = 1_000_000;

function makeTable(sql: SqlStorage, table: "link_code_miss" | "device_enrolment_miss"): void {
  sql.exec(`CREATE TABLE IF NOT EXISTS ${table} (scope TEXT PRIMARY KEY, windowStart INTEGER NOT NULL, count INTEGER NOT NULL)`);
}

function rows(sql: SqlStorage, table: string): { scope: string; windowStart: number; count: number }[] {
  return sql.exec<{ scope: string; windowStart: number; count: number }>(`SELECT scope, windowStart, count FROM ${table} ORDER BY scope`).toArray();
}

for (const table of ["link_code_miss", "device_enrolment_miss"] as const) {
  describe(`missCounter on ${table}`, () => {
    const counter = missCounter({ table, perUser: 3, perTenant: 5, windowMs: W });

    it("is not blocked just below the user limit and is blocked at it", async () => {
      await inTenantDo((s) => {
        const sql = s.storage.sql;
        makeTable(sql, table);
        expect(counter.blocked(sql, "alice", T0)).toBe(false);
        counter.record(sql, "alice", T0);
        counter.record(sql, "alice", T0 + 1);
        expect(counter.blocked(sql, "alice", T0 + 2)).toBe(false);
        counter.record(sql, "alice", T0 + 2);
        expect(counter.blocked(sql, "alice", T0 + 3)).toBe(true);
        expect(rows(sql, table)).toEqual([
          { scope: "tenant", windowStart: T0, count: 3 },
          { scope: "user:alice", windowStart: T0, count: 3 },
        ]);
      });
    });

    it("the window rolls over at windowStart + W", async () => {
      await inTenantDo((s) => {
        const sql = s.storage.sql;
        makeTable(sql, table);
        for (let i = 0; i < 3; i++) counter.record(sql, "alice", T0);
        expect(counter.blocked(sql, "alice", T0 + W - 1)).toBe(true);
        expect(counter.blocked(sql, "alice", T0 + W)).toBe(false);
        // a miss inside the window adds to it; one at windowStart + W starts a new window
        counter.record(sql, "alice", T0 + W);
        expect(rows(sql, table)).toEqual([
          { scope: "tenant", windowStart: T0 + W, count: 1 },
          { scope: "user:alice", windowStart: T0 + W, count: 1 },
        ]);
      });
    });

    it("user and tenant scopes are separate: other users fill the tenant's limit", async () => {
      await inTenantDo((s) => {
        const sql = s.storage.sql;
        makeTable(sql, table);
        counter.record(sql, "alice", T0);
        counter.record(sql, "alice", T0);
        counter.record(sql, "bob", T0);
        counter.record(sql, "bob", T0);
        // tenant at 4 of 5, each user at 2 of 3
        expect(counter.blocked(sql, "alice", T0)).toBe(false);
        expect(counter.blocked(sql, "carol", T0)).toBe(false);
        counter.record(sql, "carol", T0);
        // tenant at 5: everyone is blocked, carol (1 of 3) included
        expect(counter.blocked(sql, "carol", T0)).toBe(true);
        expect(counter.blocked(sql, "dave", T0)).toBe(true);
        expect(rows(sql, table)).toEqual([
          { scope: "tenant", windowStart: T0, count: 5 },
          { scope: "user:alice", windowStart: T0, count: 2 },
          { scope: "user:bob", windowStart: T0, count: 2 },
          { scope: "user:carol", windowStart: T0, count: 1 },
        ]);
      });
    });

    it("tidy deletes only spent windows", async () => {
      await inTenantDo((s) => {
        const sql = s.storage.sql;
        makeTable(sql, table);
        counter.record(sql, "old", T0);
        counter.record(sql, "edge", T0 + 10);
        counter.record(sql, "fresh", T0 + W);
        // at T0 + W + 10: the windows that started at T0 and T0 + 10 are spent (windowStart + W <= now); the tenant row restarted at T0 + W
        counter.tidy(sql, T0 + W + 10);
        expect(rows(sql, table)).toEqual([
          { scope: "tenant", windowStart: T0 + W, count: 1 },
          { scope: "user:fresh", windowStart: T0 + W, count: 1 },
        ]);
        counter.tidy(sql, T0 + 2 * W - 1);
        expect(rows(sql, table)).toHaveLength(2);
        counter.tidy(sql, T0 + 2 * W);
        expect(rows(sql, table)).toEqual([]);
      });
    });
  });
}

describe("missCounter tables", () => {
  it("the two counters use their own table and leave the other alone", async () => {
    await inTenantDo((s) => {
      const sql = s.storage.sql;
      makeTable(sql, "link_code_miss");
      makeTable(sql, "device_enrolment_miss");
      const link = missCounter({ table: "link_code_miss", perUser: 1, perTenant: 9, windowMs: W });
      const device = missCounter({ table: "device_enrolment_miss", perUser: 1, perTenant: 9, windowMs: W });
      link.record(sql, "alice", T0);
      expect(link.blocked(sql, "alice", T0)).toBe(true);
      expect(device.blocked(sql, "alice", T0)).toBe(false);
      expect(rows(sql, "device_enrolment_miss")).toEqual([]);
    });
  });
});

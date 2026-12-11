// SPDX-License-Identifier: BUSL-1.1
/** Simplify A9a: the unused `history_by_event` index is dropped; the history reads still walk the right index. */
import { describe, expect, it } from "vitest";
import { listHistory, recordEvent, summariesSql, tidy, TIDY_SQL } from "../../src/user/history";
import { inUserDo } from "./support";

const indexes = (sql: SqlStorage): string[] =>
  sql
    .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'history' AND name NOT LIKE 'sqlite_%' ORDER BY name")
    .toArray()
    .map((r) => r.name);

describe("history indexes (simplify A9a)", () => {
  it("a new object never has history_by_event; an existing one loses it on the next call", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      recordEvent(sql, { event: "approval.created", ts: s.now(), state: "pending" });
      expect(indexes(sql)).not.toContain("history_by_event");
      // as an object built by an unreleased phase-3 build: the index, and no schema version (P3-17)
      sql.exec("CREATE INDEX history_by_event ON history (event, seq)");
      sql.exec("DROP TABLE schema_meta");
      listHistory(s, 5);
      expect(indexes(sql)).not.toContain("history_by_event");
      expect(indexes(sql)).toEqual(["history_by_ts", "history_non_use", "history_use_by_grant"]);
      expect(tidy(s.storage, s.now())).toBe(0);
    });
  });
});

describe("history query plans (simplify A9a)", () => {
  const planOf = (sql: SqlStorage, q: string, ...b: SqlStorageValue[]): string[] =>
    sql
      .exec<{ detail: string }>(`EXPLAIN QUERY PLAN ${q}`, ...b)
      .toArray()
      .map((r) => r.detail);

  it("tidy reads deleted use rows by time, a grant's kept rows and its recount through history_use_by_grant, and / through history_non_use", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      recordEvent(sql, { event: "approval.created", ts: s.now(), state: "pending" });
      expect(planOf(sql, TIDY_SQL.GONE, 1)).toEqual(["SEARCH history USING INDEX history_by_ts (ts<?)", "USE TEMP B-TREE FOR GROUP BY"]);
      expect(planOf(sql, TIDY_SQL.KEPT, "g")).toEqual(["SEARCH history USING INDEX history_use_by_grant (<expr>=?)"]);
      expect(planOf(sql, summariesSql(TIDY_SQL.RECOUNT), "[]")[0]).toBe("SEARCH history USING INDEX history_use_by_grant (<expr>=?)");
      expect(planOf(sql, "SELECT seq FROM history WHERE event NOT IN ('grant.redeemed', 'grant.verified-for-release') ORDER BY seq DESC LIMIT 1")).toEqual([
        "SCAN history USING INDEX history_non_use",
      ]);
    });
  });
});

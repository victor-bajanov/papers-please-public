// SPDX-License-Identifier: BUSL-1.1
/**
 * P3-17 re-check of item 109's query plans after the release window moved
 * from `grant_release_window` into `grant.releaseNotAfter`: `/grants` still
 * walks `grant_by_expiry` (its `now - LISTED_SLACK_MS` bound), with no side
 * table joined, and `verifyForRelease` updates by primary key (its P3-16
 * tier-floor `EXISTS` finds the approval row by primary key too).
 */
import { describe, expect, it } from "vitest";
import { ensureUserSchema } from "../../src/storage/migrate";
import { GRANT_TIDY_AFTER_MS, LIST_OWN_SQL, TIDY_GRANTS_SQL } from "../../src/user/grants";
import { VERIFY_RELEASE_SQL } from "../../src/user/release";
import { inUserDo } from "./support";

const planOf = (sql: SqlStorage, q: string, ...b: SqlStorageValue[]): string[] =>
  sql
    .exec<{ detail: string }>(`EXPLAIN QUERY PLAN ${q}`, ...b)
    .toArray()
    .map((r) => r.detail);

describe("grant query plans (item 109, P3-17)", () => {
  it("listOwn searches grant_by_expiry and joins only the approval row by primary key", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      const plan = planOf(sql, LIST_OWN_SQL, 1, 2, 3);
      expect(plan[0]).toBe("SEARCH g USING INDEX grant_by_expiry (expiresAt>?)");
      expect(plan).toContain("SEARCH a USING INDEX sqlite_autoindex_approval_1 (approvalId=?) LEFT-JOIN");
      expect(plan.join("\n")).not.toMatch(/release_window|SCAN g/);
    });
  });

  it("verifyForRelease's UPDATE finds the grant by primary key, and its approval (P3-16 tier floor) by primary key", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      const plan = planOf(sql, VERIFY_RELEASE_SQL, 1, "g", "d", "p", "s", "c", "t", "r", 2);
      expect(plan).toEqual([
        "SEARCH grant USING INDEX sqlite_autoindex_grant_1 (grantId=?)",
        "CORRELATED SCALAR SUBQUERY 1",
        "SEARCH a USING INDEX sqlite_autoindex_approval_1 (approvalId=?)",
      ]);
    });
  });

  it("tidy's DELETE walks grant_by_expiry with the cutoff bound once (S1-b eff-2)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      expect(TIDY_GRANTS_SQL).not.toMatch(/RETURNING/i);
      expect(planOf(sql, TIDY_GRANTS_SQL, 1_000_000 - GRANT_TIDY_AFTER_MS)).toEqual(["SEARCH grant USING INDEX grant_by_expiry (expiresAt<?)"]);
    });
  });
});

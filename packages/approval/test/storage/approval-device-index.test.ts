// SPDX-License-Identifier: BUSL-1.1
/**
 * S2-e (Q3): the unversioned, idempotent `approval.deviceId` index, created
 * after the USER_SCHEMA migration by the two readers that filter on deviceId.
 */
import { describe, expect, it } from "vitest";
import { APPROVAL_DEVICE_INDEX, ensureApprovalDeviceIndex, migrate, schemaVersion, USER_SCHEMA } from "../../src/storage/migrate";
import { pendingDeviceApprovalIds } from "../../src/user/approvals";
import { PHASE1_USER_DDL } from "../user/phase1-schema.fixture";
import { inUserDo } from "../user/support";

const CASCADE_SELECT = "SELECT approvalId FROM approval WHERE deviceId = ? AND deployment = 'pp-device'";
const D64_SELECT = "SELECT approvalId FROM approval WHERE deviceId = ? AND deployment = 'pp-device' AND state = 'pending' AND approvalId != ?";

const indexes = (sql: SqlStorage): string[] =>
  sql
    .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'approval' AND name NOT LIKE 'sqlite_%' ORDER BY name")
    .toArray()
    .map((r) => r.name);

const plan = (sql: SqlStorage, q: string, ...b: string[]): string[] =>
  sql
    .exec<{ detail: string }>(`EXPLAIN QUERY PLAN ${q}`, ...b)
    .toArray()
    .map((r) => r.detail);

function insertApproval(sql: SqlStorage, id: string, deviceId: string | null, state: string, deployment = "pp-device"): void {
  sql.exec(
    `INSERT INTO approval (approvalId, approvalRef, approverUserId, idempotencyKey, deployment, provider, capability, targetKind,
       targetValue, targetKey, sessionRef, principal, display, action, requestDigest, displayDigest, tier, minTier, policyVersion,
       grantSpec, policy, channel, state, createdAt, expiresAt, displaySnapshotDigest, deviceId)
     VALUES (?, 'ref', 'u1', ?, ?, 'pp', 'pp:release', 'item', 'x', 'tk', 'sess', 'p',
       '{}', 'act', 'rd', 'dd', 2, 2, 1, '{}', '{}', 'push', ?, 1, 2, 'dsd', ?)`,
    id,
    `idem-${id}`,
    deployment,
    state,
    deviceId,
  );
}

describe("the approval.deviceId index (S2-e, Q3)", () => {
  it("the statement is the frozen, non-unique definition under a new name", () => {
    expect(APPROVAL_DEVICE_INDEX).toBe("CREATE INDEX IF NOT EXISTS approval_by_device ON approval (deviceId)");
  });

  it("after the helper the index exists; a second call is a no-op; the schema version and step count are unchanged", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureApprovalDeviceIndex(sql);
      expect(indexes(sql)).toContain("approval_by_device");
      const before = indexes(sql);
      ensureApprovalDeviceIndex(sql);
      expect(indexes(sql)).toEqual(before);
      expect(USER_SCHEMA).toHaveLength(13);
      expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
    });
  });

  it("the cascade SELECT uses approval_by_device; the D64 pending query is a SEARCH, never a full SCAN of approval", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureApprovalDeviceIndex(sql);
      expect(plan(sql, CASCADE_SELECT, "d1").join(" | ")).toContain("approval_by_device");
      const d64 = plan(sql, D64_SELECT, "d1", "x");
      expect(d64.some((d) => d.startsWith("SEARCH approval"))).toBe(true);
      expect(d64.some((d) => d.startsWith("SCAN approval"))).toBe(false);
    });
  });

  it("on an object at step 1 (version 2) the helper migrates first, then creates the index", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      expect(migrate(sql, USER_SCHEMA.slice(0, 2))).toBe(2);
      expect(() => ensureApprovalDeviceIndex(sql)).not.toThrow();
      expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
      expect(indexes(sql)).toContain("approval_by_device");
    });
  });

  it("the D64 reader on a phase-1-shaped object (no deviceId column yet) migrates, creates the index and answers", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      for (const ddl of PHASE1_USER_DDL) sql.exec(ddl);
      const ids = s.storage.transactionSync(() => pendingDeviceApprovalIds(sql, "d1", "x"));
      expect(ids).toEqual([]);
      expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
      expect(indexes(sql)).toContain("approval_by_device");
    });
  });

  it("rollback safety: with the index dropped by hand both queries give the same rows as with it", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureApprovalDeviceIndex(sql);
      insertApproval(sql, "a1", "d1", "pending");
      insertApproval(sql, "a2", "d1", "approved");
      insertApproval(sql, "a3", "d2", "pending");
      insertApproval(sql, "a4", "d1", "pending");
      insertApproval(sql, "a5", null, "pending", "gmail-test");
      const rows = () => ({
        cascade: sql.exec<{ approvalId: string }>(CASCADE_SELECT, "d1").toArray().map((r) => r.approvalId).sort(),
        d64: pendingDeviceApprovalIds(sql, "d1", "a4").sort(),
      });
      const withIndex = rows();
      expect(withIndex).toEqual({ cascade: ["a1", "a2", "a4"], d64: ["a1"] });
      sql.exec("DROP INDEX approval_by_device");
      expect(indexes(sql)).not.toContain("approval_by_device");
      const cascadeWithout = sql.exec<{ approvalId: string }>(CASCADE_SELECT, "d1").toArray().map((r) => r.approvalId).sort();
      const d64Without = sql.exec<{ approvalId: string }>(D64_SELECT, "d1", "a4").toArray().map((r) => r.approvalId).sort();
      expect({ cascade: cascadeWithout, d64: d64Without }).toEqual(withIndex);
    });
  });
});

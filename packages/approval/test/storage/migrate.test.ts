// SPDX-License-Identifier: BUSL-1.1
/**
 * P3-17: the schema-version helper (`migrate`) and the Durable Object SQLite
 * capabilities it relies on, checked in the workerd pool.
 */
import { describe, expect, it } from "vitest";
import { addColumn, ensureTenantDeviceSchema, ensureUserSchema, migrate, schemaVersion, TENANT_SCHEMA, TENANT_SCHEMA_META, USER_SCHEMA, type SchemaStep } from "../../src/storage/migrate";
import { inUserDo } from "../user/support";
import { PHASE1_USER_DDL } from "../user/phase1-schema.fixture";

const columns = (sql: SqlStorage, table: string): string[] =>
  sql
    .exec<{ name: string }>(`PRAGMA table_info("${table}")`)
    .toArray()
    .map((r) => r.name);

const tables = (sql: SqlStorage): string[] =>
  sql
    .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY name")
    .toArray()
    .map((r) => r.name);

describe("DO SQLite capabilities the helper relies on (workerd)", () => {
  it("ALTER TABLE ADD COLUMN works, the new column reads NULL on old rows, and PRAGMA table_info lists it", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      sql.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT NOT NULL)");
      sql.exec("INSERT INTO t (id, a) VALUES (1, 'x')");
      sql.exec("ALTER TABLE t ADD COLUMN b INTEGER");
      expect(columns(sql, "t")).toEqual(["id", "a", "b"]);
      expect(sql.exec("SELECT id, a, b FROM t").toArray()).toEqual([{ id: 1, a: "x", b: null }]);
      // the same column twice is an error: why `addColumn` checks table_info first
      expect(() => sql.exec("ALTER TABLE t ADD COLUMN b INTEGER")).toThrow();
    });
  });

  it("DDL inside transactionSync rolls back with the transaction", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      sql.exec("CREATE TABLE t (id INTEGER PRIMARY KEY)");
      expect(() =>
        s.storage.transactionSync(() => {
          sql.exec("ALTER TABLE t ADD COLUMN b INTEGER");
          sql.exec("CREATE TABLE u (id INTEGER PRIMARY KEY)");
          throw new Error("boom");
        }),
      ).toThrow("boom");
      expect(columns(sql, "t")).toEqual(["id"]);
      expect(tables(sql)).not.toContain("u");
    });
  });

  it("PRAGMA user_version is not available to a Durable Object, so the version lives in a schema_meta row", async () => {
    await inUserDo((s) => {
      expect(() => s.storage.sql.exec("PRAGMA user_version").toArray()).toThrow();
    });
  });
});

/** Two steps that record what ran; `failAt` makes that step throw after its DDL. */
function steps(log: string[], failAt = -1): SchemaStep[] {
  return [
    {
      name: "base",
      up: (sql) => {
        log.push("base");
        sql.exec("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY)");
        if (failAt === 0) throw new Error("step 0 failed");
      },
    },
    {
      name: "add b",
      up: (sql) => {
        log.push("add b");
        addColumn(sql, "t", "b", "INTEGER");
        if (failAt === 1) throw new Error("step 1 failed");
      },
    },
  ];
}

describe("migrate (P3-17)", () => {
  it("a fresh object runs every step in order and records the version", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const log: string[] = [];
      expect(schemaVersion(sql)).toBe(0);
      expect(migrate(sql, steps(log))).toBe(2);
      expect(log).toEqual(["base", "add b"]);
      expect(schemaVersion(sql)).toBe(2);
      expect(columns(sql, "t")).toEqual(["id", "b"]);
      expect(sql.exec("SELECT version FROM schema_meta").toArray()).toEqual([{ version: 2 }]);
    });
  });

  it("an object at an older version runs only the steps it is behind", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const log: string[] = [];
      migrate(sql, steps(log).slice(0, 1));
      expect(schemaVersion(sql)).toBe(1);
      sql.exec("INSERT INTO t (id) VALUES (7)");
      log.length = 0;
      expect(migrate(sql, steps(log))).toBe(2);
      expect(log).toEqual(["add b"]);
      expect(sql.exec("SELECT id, b FROM t").toArray()).toEqual([{ id: 7, b: null }]);
    });
  });

  it("a re-run at the current version runs no step (one read of the version row)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const log: string[] = [];
      migrate(sql, steps(log));
      log.length = 0;
      expect(migrate(sql, steps(log))).toBe(2);
      expect(migrate(sql, steps(log))).toBe(2);
      expect(log).toEqual([]);
    });
  });

  it("a failing step inside the caller's transaction rolls back and leaves the version unchanged", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      migrate(sql, steps([]).slice(0, 1));
      expect(() => s.storage.transactionSync(() => migrate(sql, steps([], 1)))).toThrow("step 1 failed");
      expect(schemaVersion(sql)).toBe(1);
      expect(columns(sql, "t")).toEqual(["id"]);
      // and the next call, with the step fixed, completes
      expect(migrate(sql, steps([]))).toBe(2);
      expect(columns(sql, "t")).toEqual(["id", "b"]);
    });
  });

  it("a fresh object whose first step fails inside a transaction is left with no schema at all", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      expect(() => s.storage.transactionSync(() => migrate(sql, steps([], 0)))).toThrow("step 0 failed");
      expect(schemaVersion(sql)).toBe(0);
      expect(tables(sql)).toEqual([]);
    });
  });

  it("a step that failed outside a transaction keeps the version and converges on the next call (idempotent steps)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      migrate(sql, steps([]).slice(0, 1));
      expect(() => migrate(sql, steps([], 1))).toThrow("step 1 failed");
      expect(schemaVersion(sql)).toBe(1);
      expect(migrate(sql, steps([]))).toBe(2);
      expect(columns(sql, "t")).toEqual(["id", "b"]);
    });
  });

  it("a version ahead of this build's steps is refused (unavailable), never run backwards", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      migrate(sql, steps([]));
      expect(() => migrate(sql, steps([]).slice(0, 1))).toThrow("papers-please: unavailable");
      expect(schemaVersion(sql)).toBe(2);
    });
  });

  it("at the current version the UserDO schema costs one statement, the version-row read (no DDL)", async () => {
    await inUserDo((s) => {
      ensureUserSchema(s.storage.sql);
      const seen: string[] = [];
      const counting = new Proxy(s.storage.sql, {
        get(target, prop) {
          if (prop === "exec") {
            return (q: string, ...b: SqlStorageValue[]) => {
              seen.push(q);
              return target.exec(q, ...b);
            };
          }
          return Reflect.get(target, prop, target) as unknown;
        },
      });
      ensureUserSchema(counting);
      expect(seen).toEqual(["SELECT version FROM schema_meta WHERE id = 0"]);
    });
  });

  it("only a missing schema_meta table reads as version 0; any other read error is thrown, and no step runs (Mythos P317 I1)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      // the workerd message the narrowed catch matches
      expect(() => sql.exec("SELECT version FROM schema_meta WHERE id = 0")).toThrow(/no such table: schema_meta/);
      expect(schemaVersion(sql)).toBe(0);
      // a storage fault on the version read
      const fault = new Error("SQLITE_IOERR: disk I/O error");
      const faulty = new Proxy(sql, {
        get(target, prop) {
          if (prop === "exec") {
            return (q: string, ...b: SqlStorageValue[]) => {
              if (q.startsWith("SELECT version FROM schema_meta")) throw fault;
              return target.exec(q, ...b);
            };
          }
          return Reflect.get(target, prop, target) as unknown;
        },
      });
      expect(() => schemaVersion(faulty)).toThrow(fault);
      expect(() => ensureUserSchema(faulty)).toThrow(fault);
      expect(tables(sql)).toEqual([]);
      // a schema_meta table that exists but cannot be read as expected is not "nothing has run"
      sql.exec("CREATE TABLE schema_meta (id INTEGER PRIMARY KEY)");
      expect(() => schemaVersion(sql)).toThrow(/no such column/);
      expect(() => ensureUserSchema(sql)).toThrow();
      expect(tables(sql)).toEqual(["schema_meta"]);
    });
  });

  it("addColumn adds a missing column once and is a no-op when the column exists", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      sql.exec("CREATE TABLE t (id INTEGER PRIMARY KEY)");
      addColumn(sql, "t", "b", "TEXT");
      addColumn(sql, "t", "b", "TEXT");
      expect(columns(sql, "t")).toEqual(["id", "b"]);
    });
  });
});

describe("USER_SCHEMA step 2: the device approval columns (P4B-03, D35)", () => {
  const DEVICE_COLUMNS = ["deviceId", "deviceEntries", "recipientKey", "contextState"];

  /** One approval and one grant row as an object at step 1 (version 2) holds them. */
  function seedAtStep1(sql: SqlStorage): void {
    expect(migrate(sql, USER_SCHEMA.slice(0, 2))).toBe(2);
    sql.exec(
      `INSERT INTO approval (approvalId, approvalRef, approverUserId, idempotencyKey, deployment, provider, capability, targetKind,
         targetValue, targetKey, sessionRef, principal, display, action, requestDigest, displayDigest, tier, minTier, policyVersion,
         grantSpec, policy, channel, state, createdAt, expiresAt, displaySnapshotDigest, releaseRef, releaseWindowMs)
       VALUES ('a1', 'ref', 'u1', 'idem', 'gmail-test', 'gmail', 'gmail:send', 'email', 'x@example.test', 'tk', 'sess', 'p',
         '{}', 'act', 'rd', 'dd', 2, 2, 1, '{}', '{}', 'push', 'approved', 1, 2, 'dsd', 'rr', 600000)`,
    );
    sql.exec(
      `INSERT INTO "grant" (grantId, approvalId, deployment, principal, capability, targetKey, sessionRef, mode, createdAt, expiresAt, releaseNotAfter)
       VALUES ('g1', 'a1', 'gmail-test', 'p', 'gmail:send', 'tk', 'sess', 'once', 1, 2, 3)`,
    );
  }

  const rows = (sql: SqlStorage) => ({
    approval: sql.exec("SELECT * FROM approval").toArray(),
    grant: sql.exec('SELECT * FROM "grant"').toArray(),
  });

  it("step 2 adds the four columns to an object at step 1 with rows intact; re-run is one statement", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      seedAtStep1(sql);
      const before = rows(sql);
      for (const c of DEVICE_COLUMNS) expect(columns(sql, "approval")).not.toContain(c);

      migrate(sql, USER_SCHEMA.slice(0, 3));
      expect(schemaVersion(sql)).toBe(3);
      expect(columns(sql, "approval")).toEqual([...columns(sql, "approval").filter((c) => !DEVICE_COLUMNS.includes(c)), ...DEVICE_COLUMNS]);
      // the rows are intact; the new columns read NULL on them; the grant table is untouched
      const after = rows(sql);
      expect(after.grant).toEqual(before.grant);
      expect(after.approval).toEqual(before.approval.map((r) => ({ ...r, deviceId: null, deviceEntries: null, recipientKey: null, contextState: null })));
      expect(columns(sql, "grant")).not.toContain("deviceId");

      // re-run at the current version: exactly one statement, the version-row read
      const seen: string[] = [];
      const counting = new Proxy(sql, {
        get(target, prop) {
          if (prop === "exec") {
            return (q: string, ...b: SqlStorageValue[]) => {
              seen.push(q);
              return target.exec(q, ...b);
            };
          }
          return Reflect.get(target, prop, target) as unknown;
        },
      });
      migrate(counting, USER_SCHEMA.slice(0, 3));
      expect(seen).toEqual(["SELECT version FROM schema_meta WHERE id = 0"]);
    });
  });

  it("step 2 is idempotent when its columns already exist (a half-run step converges)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      seedAtStep1(sql);
      USER_SCHEMA[2]!.up(sql);
      // the version is still 2 (as if the step ran outside a transaction and the version write was lost)
      expect(schemaVersion(sql)).toBe(2);
      expect(migrate(sql, USER_SCHEMA.slice(0, 3))).toBe(3);
      expect(schemaVersion(sql)).toBe(3);
      expect(columns(sql, "approval").filter((c) => DEVICE_COLUMNS.includes(c))).toEqual(DEVICE_COLUMNS);
    });
  });

  it("contextState takes only the D32 states (or NULL)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      seedAtStep1(sql);
      ensureUserSchema(sql);
      for (const v of ["none", "bound", "unbound-size", "unbound-special", "unavailable", null]) {
        sql.exec("UPDATE approval SET contextState = ? WHERE approvalId = 'a1'", v);
      }
      expect(() => sql.exec("UPDATE approval SET contextState = 'unbound' WHERE approvalId = 'a1'")).toThrow(/CHECK constraint/);
    });
  });
});

describe("USER_SCHEMA step 3: the script state column (D65)", () => {
  function seedAtStep2(sql: SqlStorage): void {
    expect(migrate(sql, USER_SCHEMA.slice(0, 3))).toBe(3);
    sql.exec(
      `INSERT INTO approval (approvalId, approvalRef, approverUserId, idempotencyKey, deployment, provider, capability, targetKind,
         targetValue, targetKey, sessionRef, principal, display, action, requestDigest, displayDigest, tier, minTier, policyVersion,
         grantSpec, policy, channel, state, createdAt, expiresAt, displaySnapshotDigest)
       VALUES ('a1', 'ref', 'u1', 'idem', 'gmail-test', 'gmail', 'gmail:send', 'email', 'x@example.test', 'tk', 'sess', 'p',
         '{}', 'act', 'rd', 'dd', 2, 2, 1, '{}', '{}', 'push', 'approved', 1, 2, 'dsd')`,
    );
  }

  it("adds scriptState after the device columns, NULL on existing rows; re-run is one statement", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      seedAtStep2(sql);
      const before = sql.exec("SELECT * FROM approval").toArray();
      expect(columns(sql, "approval")).not.toContain("scriptState");
      ensureUserSchema(sql);
      expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
      expect(USER_SCHEMA.length).toBeGreaterThanOrEqual(5);
      expect(columns(sql, "approval").at(-1)).toBe("scriptState");
      expect(sql.exec("SELECT * FROM approval").toArray()).toEqual(before.map((r) => ({ ...r, scriptState: null })));
      const seen: string[] = [];
      const counting = new Proxy(sql, {
        get(target, prop) {
          if (prop === "exec") {
            return (q: string, ...b: SqlStorageValue[]) => {
              seen.push(q);
              return target.exec(q, ...b);
            };
          }
          return Reflect.get(target, prop, target) as unknown;
        },
      });
      ensureUserSchema(counting);
      expect(seen).toEqual(["SELECT version FROM schema_meta WHERE id = 0"]);
    });
  });

  it("is idempotent when the column already exists", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      seedAtStep2(sql);
      USER_SCHEMA[3]!.up(sql);
      expect(schemaVersion(sql)).toBe(3);
      ensureUserSchema(sql);
      expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
      expect(columns(sql, "approval").filter((c) => c === "scriptState")).toHaveLength(1);
    });
  });

  it("scriptState takes only none, bound and unbound-<k> (or NULL)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      seedAtStep2(sql);
      ensureUserSchema(sql);
      for (const v of ["none", "bound", "unbound-1", "unbound-42", "unbound-123456789", null]) {
        sql.exec("UPDATE approval SET scriptState = ? WHERE approvalId = 'a1'", v);
      }
      for (const v of ["unbound", "unbound-0", "unbound-01", "unbound-1x", "unbound-1234567890", "unbound-size", "Bound", ""]) {
        expect(() => sql.exec("UPDATE approval SET scriptState = ? WHERE approvalId = 'a1'", v), v).toThrow(/CHECK constraint/);
      }
    });
  });
});

describe("USER_SCHEMA step 4: the entry label table (approval redesign card C)", () => {
  /** An object at step 3 (version 4) with one device approval row. */
  function seedAtStep3(sql: SqlStorage): void {
    expect(migrate(sql, USER_SCHEMA.slice(0, 4))).toBe(4);
    sql.exec(
      `INSERT INTO approval (approvalId, approvalRef, approverUserId, idempotencyKey, deployment, provider, capability, targetKind,
         targetValue, targetKey, sessionRef, principal, display, action, requestDigest, displayDigest, tier, minTier, policyVersion,
         grantSpec, policy, channel, state, createdAt, expiresAt, displaySnapshotDigest)
       VALUES ('a1', 'ref', 'u1', 'idem', 'gmail-test', 'gmail', 'gmail:send', 'email', 'x@example.test', 'tk', 'sess', 'p',
         '{}', 'act', 'rd', 'dd', 2, 2, 1, '{}', '{}', 'push', 'approved', 1, 2, 'dsd')`,
    );
  }

  it("migrates from the previous version: adds entry_label (ref primary key, label and updatedAt not null), keeps every approval row", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      seedAtStep3(sql);
      const before = sql.exec("SELECT * FROM approval").toArray();
      expect(tables(sql)).not.toContain("entry_label");
      ensureUserSchema(sql);
      expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
      expect(USER_SCHEMA.length).toBeGreaterThanOrEqual(5);
      expect(USER_SCHEMA[4]!.name).toBe("entry labels");
      expect(columns(sql, "entry_label")).toEqual(["ref", "label", "updatedAt"]);
      expect(sql.exec("SELECT * FROM approval").toArray()).toEqual(before);
      expect(sql.exec("SELECT COUNT(*) AS n FROM entry_label").one()).toEqual({ n: 0 });
      sql.exec("INSERT INTO entry_label (ref, label, updatedAt) VALUES ('r', 'L', 1)");
      expect(() => sql.exec("INSERT INTO entry_label (ref, label, updatedAt) VALUES ('r', 'M', 2)")).toThrow(/UNIQUE|PRIMARY KEY/);
      expect(() => sql.exec("INSERT INTO entry_label (ref, label, updatedAt) VALUES ('s', NULL, 2)")).toThrow(/NOT NULL/);
      expect(() => sql.exec("INSERT INTO entry_label (ref, label, updatedAt) VALUES ('t', 'L', NULL)")).toThrow(/NOT NULL/);
    });
  });

  it("is idempotent: a step that ran without its version write converges, rows kept; a re-run at the current version is one statement", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      seedAtStep3(sql);
      USER_SCHEMA[4]!.up(sql);
      sql.exec("INSERT INTO entry_label (ref, label, updatedAt) VALUES ('r', 'L', 1)");
      expect(schemaVersion(sql)).toBe(4);
      ensureUserSchema(sql);
      expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
      expect(sql.exec("SELECT ref, label, updatedAt FROM entry_label").toArray()).toEqual([{ ref: "r", label: "L", updatedAt: 1 }]);
      const seen: string[] = [];
      const counting = new Proxy(sql, {
        get(target, prop) {
          if (prop === "exec") {
            return (q: string, ...b: SqlStorageValue[]) => {
              seen.push(q);
              return target.exec(q, ...b);
            };
          }
          return Reflect.get(target, prop, target) as unknown;
        },
      });
      ensureUserSchema(counting);
      expect(seen).toEqual(["SELECT version FROM schema_meta WHERE id = 0"]);
    });
  });
});

describe("USER_SCHEMA step 5: standing approvals (Card D1, SA9)", () => {
  const STANDING_TABLES = ["standing", "standing_begin", "standing_meta", "standing_use"];

  /** A phase-1-shaped object (commit 1e94974's DDL) with rows, taken to step 4 (version 5) and given more rows there. */
  function seedAtStep4(sql: SqlStorage): void {
    for (const ddl of PHASE1_USER_DDL) sql.exec(ddl);
    sql.exec(
      `INSERT INTO approval (approvalId, approvalRef, approverUserId, idempotencyKey, deployment, provider, capability, targetKind,
         targetValue, targetKey, sessionRef, principal, display, action, requestDigest, displayDigest, tier, minTier, policyVersion,
         grantSpec, policy, channel, state, createdAt, expiresAt, displaySnapshotDigest)
       VALUES ('a1', 'ref', 'u1', 'idem', 'gmail-test', 'gmail', 'gmail:send', 'email', 'x@example.test', 'tk', 'sess', 'p',
         '{}', 'act', 'rd', 'dd', 2, 2, 1, '{}', '{}', 'push', 'approved', 1, 2, 'dsd')`,
    );
    sql.exec(
      `INSERT INTO "grant" (grantId, approvalId, deployment, principal, capability, targetKey, sessionRef, mode, createdAt, expiresAt)
       VALUES ('g1', 'a1', 'gmail-test', 'p', 'gmail:send', 'tk', 'sess', 'once', 1, 2)`,
    );
    sql.exec(`INSERT INTO history (ts, event, approvalId, entry) VALUES (1, 'approval.approved', 'a1', '{"event":"approval.approved","ts":1}')`);
    sql.exec(`INSERT INTO audit_outbox (seq, entry) VALUES (1, '{"event":"approval.approved","ts":1}')`);
    expect(migrate(sql, USER_SCHEMA.slice(0, 5))).toBe(5);
    sql.exec("UPDATE approval SET deviceId = 'd', deviceEntries = '[]', recipientKey = 'k', contextState = 'none', scriptState = 'none' WHERE approvalId = 'a1'");
    sql.exec("INSERT INTO entry_label (ref, label, updatedAt) VALUES ('r', 'L', 1)");
  }

  const dumpAll = (sql: SqlStorage) => Object.fromEntries(tables(sql).map((t) => [t, sql.exec(`SELECT * FROM "${t}" ORDER BY rowid`).toArray()]));

  it("the migration is additive (phase-1 fixture)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      seedAtStep4(sql);
      const before = dumpAll(sql);
      for (const t of STANDING_TABLES) expect(tables(sql)).not.toContain(t);
      ensureUserSchema(sql);
      expect(USER_SCHEMA).toHaveLength(6);
      expect(USER_SCHEMA[5]!.name).toBe("standing approvals");
      expect(schemaVersion(sql)).toBe(6);
      // every table and row that was there is exactly as it was; only the new tables were added
      const after = dumpAll(sql);
      for (const [t, rows] of Object.entries(before)) {
        if (t === "schema_meta") continue;
        expect(after[t], t).toEqual(rows);
      }
      expect(tables(sql).filter((t) => !(t in before)).sort()).toEqual([...STANDING_TABLES].sort());
      for (const t of STANDING_TABLES) expect(after[t], t).toEqual([]);
      expect(columns(sql, "standing")).toEqual([
        "standingId",
        "kind",
        "callerKind",
        "deviceId",
        "deployment",
        "label",
        "spec",
        "specDigest",
        "createdAt",
        "notAfter",
        "fromApprovalId",
        "credentialRef",
        "policyVersion",
        "uses",
        "lastUsedAt",
        "revokedAt",
        "revokedBy",
        "expiredAt",
      ]);
      expect(columns(sql, "standing_use")).toEqual(["standingId", "ts", "approvalId"]);
      expect(columns(sql, "standing_begin")).toEqual(["nonce", "approvalId", "spec", "specDigest", "expiresAt"]);
      expect(columns(sql, "standing_meta")).toEqual(["id", "digestWatermark"]);
    });
  });

  it("step 5 is idempotent (a half-run step converges)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      seedAtStep4(sql);
      USER_SCHEMA[5]!.up(sql);
      sql.exec(
        `INSERT INTO standing (standingId, kind, callerKind, spec, specDigest, createdAt, notAfter, credentialRef, policyVersion)
         VALUES ('s1', 'configured', 'provider', '{}', ?, 1, 2, 'abcdef012345', 1)`,
        "0".repeat(64),
      );
      // the version write was lost (the step ran outside a transaction): the next call re-runs it and keeps the row
      expect(schemaVersion(sql)).toBe(5);
      USER_SCHEMA[5]!.up(sql);
      ensureUserSchema(sql);
      expect(schemaVersion(sql)).toBe(6);
      expect(sql.exec("SELECT standingId, uses FROM standing").toArray()).toEqual([{ standingId: "s1", uses: 0 }]);
    });
  });

  it("the columns refuse an unknown kind, caller kind or revokedBy, and a second use of one approval", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      const insert = (kind: string, callerKind: string, revokedBy: string | null) =>
        sql.exec(
          `INSERT INTO standing (standingId, kind, callerKind, spec, specDigest, createdAt, notAfter, credentialRef, policyVersion, revokedBy)
           VALUES (?, ?, ?, '{}', ?, 1, 2, 'abcdef012345', 1, ?)`,
          `id-${kind}-${callerKind}-${revokedBy}`,
          kind,
          callerKind,
          "0".repeat(64),
          revokedBy,
        );
      for (const by of ["user", "admin", "device", "device-expired", "deprovisioned", "recovered", null]) insert("timed", "device", by);
      expect(() => insert("forever", "device", null)).toThrow(/CHECK constraint/);
      expect(() => insert("timed", "tenant", null)).toThrow(/CHECK constraint/);
      expect(() => insert("timed", "device", "someone")).toThrow(/CHECK constraint/);
      sql.exec("INSERT INTO standing_use (standingId, ts, approvalId) VALUES ('s', 1, 'a')");
      expect(() => sql.exec("INSERT INTO standing_use (standingId, ts, approvalId) VALUES ('t', 2, 'a')")).toThrow(/UNIQUE/);
      sql.exec("INSERT INTO standing_meta (id, digestWatermark) VALUES (0, 1)");
      expect(() => sql.exec("INSERT INTO standing_meta (id, digestWatermark) VALUES (1, 1)")).toThrow(/CHECK constraint/);
    });
  });
});

describe("TENANT_SCHEMA: the TenantDO's device directory (D35, D58)", () => {
  it("keeps its version in its own meta table, so it and USER_SCHEMA migrate one storage in either order", async () => {
    for (const order of [["user", "tenant"], ["tenant", "user"]] as const) {
      await inUserDo((s) => {
        const sql = s.storage.sql;
        for (const which of order) (which === "user" ? ensureUserSchema : ensureTenantDeviceSchema)(sql);
        expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
        expect(schemaVersion(sql, TENANT_SCHEMA_META)).toBe(TENANT_SCHEMA.length);
        expect(columns(sql, "approval")).toContain("contextState");
        expect(columns(sql, "device_enrolment")).toContain("sourceHash");
        // both again: nothing to do
        ensureUserSchema(sql);
        ensureTenantDeviceSchema(sql);
        expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
        expect(schemaVersion(sql, TENANT_SCHEMA_META)).toBe(TENANT_SCHEMA.length);
      });
    }
  });

  it("at the current version the device directory schema costs one statement, the version-row read (no DDL)", async () => {
    await inUserDo((s) => {
      ensureTenantDeviceSchema(s.storage.sql);
      const seen: string[] = [];
      const counting = new Proxy(s.storage.sql, {
        get(target, prop) {
          if (prop === "exec") {
            return (q: string, ...b: SqlStorageValue[]) => {
              seen.push(q);
              return target.exec(q, ...b);
            };
          }
          return Reflect.get(target, prop, target) as unknown;
        },
      });
      ensureTenantDeviceSchema(counting);
      expect(seen).toEqual([`SELECT version FROM ${TENANT_SCHEMA_META} WHERE id = 0`]);
    });
  });

  it("step 1 adds sourceHash to a device_enrolment at step 0 with its rows intact; a half-run step converges", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      migrate(sql, TENANT_SCHEMA.slice(0, 1), TENANT_SCHEMA_META);
      expect(columns(sql, "device_enrolment")).not.toContain("sourceHash");
      sql.exec("INSERT INTO device_enrolment (deviceId, publicKey, name, assurance, platform, codeHash, createdAt, expiresAt) VALUES ('d1', 'k', 'n', 'software', 'linux', 'h', 1, 2)");
      // the column already there (a step that ran but did not record its version) is not an error
      addColumn(sql, "device_enrolment", "sourceHash", "TEXT");
      ensureTenantDeviceSchema(sql);
      expect(schemaVersion(sql, TENANT_SCHEMA_META)).toBe(2);
      expect(sql.exec("SELECT deviceId, sourceHash FROM device_enrolment").toArray()).toEqual([{ deviceId: "d1", sourceHash: null }]);
    });
  });

  it("a meta table name that is not a plain identifier is refused", async () => {
    await inUserDo((s) => {
      expect(() => schemaVersion(s.storage.sql, "x; DROP TABLE y")).toThrow("papers-please: invalid_request");
      expect(() => migrate(s.storage.sql, TENANT_SCHEMA, "a b")).toThrow("papers-please: invalid_request");
    });
  });
});

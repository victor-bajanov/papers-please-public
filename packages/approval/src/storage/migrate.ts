// SPDX-License-Identifier: BUSL-1.1
/**
 * Schema versions for Durable Object SQLite storage (P3-17, plan item 112).
 *
 * `CREATE TABLE IF NOT EXISTS` can create a table but never change one, so
 * a column added to a table that already exists in a live object needs an
 * `ALTER TABLE … ADD COLUMN`. `migrate(sql, steps, meta)` keeps one
 * `version` row in the list's meta table (`schema_meta` for the UserDO,
 * `tenant_schema_meta` for the TenantDO) and runs the steps the object is
 * behind, in order, recording the version after each.
 *
 * - **Every call, never memoised.** The fast path is one read of the version
 *   row; the DDL runs only when the version is behind. A memo would outlive
 *   a transaction that rolls back the DDL it remembers.
 * - **In the caller's transaction.** `migrate` takes only `sql` and opens no
 *   transaction of its own (`exec` cannot, and DO SQLite refuses `BEGIN` and
 *   `SAVEPOINT`). Inside a `transactionSync` a failing step rolls back with
 *   the caller's work and the version stays where it was. Outside one, a
 *   step may be left half done, so every step is idempotent
 *   (`CREATE … IF NOT EXISTS`, `addColumn`, which checks `PRAGMA
 *   table_info` first): the next call re-runs it and converges.
 * - **Never backwards.** A version above this build's steps (a newer build
 *   wrote it) is refused with `unavailable` (fail closed); nothing runs.
 *
 * Checked in workerd (test/storage/migrate.test.ts): `ALTER TABLE ADD
 * COLUMN` and `PRAGMA table_info` work and DDL rolls back with
 * `transactionSync`; `PRAGMA user_version` is not available, hence the row.
 *
 * One step list per Durable Object kind, here. The UserDO's is
 * `USER_SCHEMA`, for its approval, grant and history stores (the release
 * data lives in their columns). The TenantDO's is `TENANT_SCHEMA`, for its
 * `pp` device directory (phase 4b D58 added the first column to a TenantDO
 * table); the TenantDO's other stores (directory, policy, audit chain, link
 * codes, tickets, nonces) are unchanged and keep their `CREATE TABLE IF NOT
 * EXISTS` setup. The UserDO's other small stores (credentials, nonces,
 * counters, subscriptions, binding) are unchanged since phase 1 and keep
 * theirs too.
 */
import { GRANT_REF, insertSummariesFromHistory, USE_LIST } from "../user/history-sql";
import { refusal } from "../util/errors";

/** One schema step: idempotent DDL (see the module comment). */
export interface SchemaStep {
  readonly name: string;
  readonly up: (sql: SqlStorage) => void;
}

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** The meta table of `USER_SCHEMA` (the default of `schemaVersion` and `migrate`). */
export const USER_SCHEMA_META = "schema_meta";
/**
 * The meta table of `TENANT_SCHEMA`: each list keeps its version in its own
 * table, so two lists never read each other's version even where their
 * tables share one storage (tests run the device directory over a UserDO's).
 */
export const TENANT_SCHEMA_META = "tenant_schema_meta";

function metaArg(meta: string): string {
  if (!IDENT.test(meta)) throw refusal("invalid_request");
  return meta;
}

/** workerd's message for the version read on an object with no `meta` table (pinned by a test). */
function isNoMetaTable(e: unknown, meta: string): boolean {
  return e instanceof Error && new RegExp(`\\bno such table: ${meta}\\b`).test(e.message);
}

/**
 * The recorded schema version in `meta` (default `schema_meta`): 0 when no
 * step has ever run (no such table yet). Any other read error is thrown,
 * not taken as version 0, so a storage fault never re-runs the steps
 * (Mythos P317 I1).
 */
export function schemaVersion(sql: SqlStorage, meta: string = USER_SCHEMA_META): number {
  metaArg(meta);
  let rows: { version: number }[];
  try {
    rows = sql.exec<{ version: number }>(`SELECT version FROM ${meta} WHERE id = 0`).toArray();
  } catch (e) {
    if (isNoMetaTable(e, meta)) return 0;
    throw e;
  }
  return rows[0]?.version ?? 0;
}

/**
 * Brings the schema up to `steps.length` (see the module comment), keeping
 * the version in `meta` (default `schema_meta`); returns the version it is
 * now at. Throws what a step throws, or `unavailable` for a version ahead
 * of `steps`.
 */
export function migrate(sql: SqlStorage, steps: readonly SchemaStep[], meta: string = USER_SCHEMA_META): number {
  metaArg(meta);
  const target = steps.length;
  const current = schemaVersion(sql, meta);
  if (current === target) return current;
  if (!Number.isSafeInteger(current) || current < 0 || current > target) throw refusal("unavailable");
  sql.exec(`CREATE TABLE IF NOT EXISTS ${meta} (id INTEGER PRIMARY KEY CHECK (id = 0), version INTEGER NOT NULL)`);
  for (let v = current; v < target; v++) {
    steps[v]!.up(sql);
    sql.exec(`INSERT INTO ${meta} (id, version) VALUES (0, ?) ON CONFLICT (id) DO UPDATE SET version = excluded.version`, v + 1);
  }
  return target;
}

/**
 * `ALTER TABLE table ADD COLUMN column decl`, unless the column is already
 * there (`PRAGMA table_info`), so a step that adds columns can be re-run.
 * `table` and `column` are fixed identifiers from this code, never input.
 */
export function addColumn(sql: SqlStorage, table: string, column: string, decl: string): void {
  if (!IDENT.test(table) || !IDENT.test(column)) throw refusal("invalid_request");
  const has = sql
    .exec<{ name: string }>(`PRAGMA table_info("${table}")`)
    .toArray()
    .some((c) => c.name === column);
  if (!has) sql.exec(`ALTER TABLE "${table}" ADD COLUMN ${column} ${decl}`);
}

// ---------------------------------------------------------------------------
// UserDO

/**
 * The UserDO schema of the approval, grant and history stores. Append only:
 * a deployed step never changes, a change is a new step.
 *
 * 0. Phase 1, exactly as commit 1e94974 created it (approvals-dev runs it):
 *    `CREATE … IF NOT EXISTS`, so an object already at that schema takes
 *    this step as a no-op and only records the version.
 * 1. Phase 3 (P3-17, plan item 112): the release columns on `approval`
 *    (`releaseRef`, `releaseWindowMs` and the plain entry `releaseEntryRef`,
 *    `releaseEntryVersion`, item 110, all NULL on a plain approval) and on
 *    `grant` (`releaseNotAfter`, the release window end, CR#1); the
 *    grant-use summary and the history partial indexes (item 107), with the
 *    one-time backfill of the summary from the use rows already in history
 *    (this step's version replaces item 107's `history_meta` marker).
 *    `history_by_event` never deployed; it is dropped for an object built
 *    by an unreleased phase-3 build, and so are that build's side tables
 *    (`approval_release`, `approval_release_entry`, `grant_release_window`,
 *    `history_meta`): dropped, not copied, so a plain entry ref they hold
 *    cannot outlive retention (Mythos P317 L2). A release approval or grant
 *    such a build left keeps NULL release columns, so it reads as plain and
 *    never releases (fail closed).
 * 2. Phase 4b (P4B-03, D35): the device columns on `approval`, all NULL on
 *    every approval that is not a `pp` device request: `deviceId` (the
 *    requesting device), `deviceEntries` (the bound release set, JSON of
 *    `[{name, ref, version?, field}]` sorted by name, D8), `recipientKey`
 *    (the run's HPKE recipient point, base64url) and `contextState` (D32,
 *    one of `none | bound | unbound-size | unbound-special | unavailable`).
 *    An approval row an older build wrote reads NULL here, so it is never a
 *    device approval and never releases to a device (fail closed).
 * 3. Phase 4b follow-up (D65): `scriptState` on `approval`, the script-binding
 *    state of a device approval (`none | bound | unbound-<k>`, PROTOCOL
 *    §10.3), NULL on every other approval. A device approval written before
 *    this step reads NULL here, so its device part is half set and it is
 *    damaged (`unavailable`, fail closed); none was deployed (the 4b dev
 *    upgrade had not run when this step was added).
 * 4. Approval redesign (card C, §2.1 #2): `entry_label`, the vault entry title
 *    the vault last reported for each released vault ref (`ref` primary
 *    key, `label`, `updatedAt`), written by `noteEntryLabels` and read only
 *    to render the owner's approval page. Display-only: nothing that
 *    decides or verifies reads it (C8). A new table, so every existing row
 *    is untouched and an older build never names it.
 * 5. Standing approvals (plan 2026-12-08 §3.1, Card D1, SA9): `standing`
 *    (one row per standing approval: its canonical spec and digest, the
 *    derived `notAfter`, counters, revocation, and `expiredAt`, when its
 *    `standing.expired` line was written), `standing_use` (each
 *    auto-approved use, one per approval), `standing_begin` (a begun
 *    creation's staged spec, Card D2) and `standing_meta` (the digest
 *    watermark, Card H). New tables only: every existing row is untouched
 *    and an older build never names them.
 */
export const USER_SCHEMA: readonly SchemaStep[] = [
  {
    name: "phase-1",
    up: (sql) => {
      sql.exec(`CREATE TABLE IF NOT EXISTS approval (
    approvalId TEXT PRIMARY KEY,
    approvalRef TEXT NOT NULL,
    approverUserId TEXT NOT NULL,
    idempotencyKey TEXT NOT NULL,
    deployment TEXT NOT NULL,
    provider TEXT NOT NULL,
    capability TEXT NOT NULL,
    category TEXT,
    targetKind TEXT NOT NULL,
    targetValue TEXT NOT NULL,
    targetKey TEXT NOT NULL,
    sessionRef TEXT NOT NULL,
    principal TEXT NOT NULL,
    clientLabel TEXT,
    display TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT,
    requestDigest TEXT NOT NULL,
    displayDigest TEXT NOT NULL,
    tier INTEGER NOT NULL CHECK (tier IN (1, 2, 3)),
    minTier INTEGER NOT NULL CHECK (minTier IN (1, 2)),
    policyVersion INTEGER NOT NULL,
    grantSpec TEXT NOT NULL,
    policy TEXT NOT NULL,
    channel TEXT NOT NULL CHECK (channel = 'push'),
    state TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'expired', 'cancelled', 'failed')),
    createdAt INTEGER NOT NULL,
    expiresAt INTEGER NOT NULL,
    decidedAt INTEGER,
    decidedBy TEXT,
    coApproval TEXT,
    displaySnapshotDigest TEXT NOT NULL,
    notified INTEGER NOT NULL DEFAULT 0
  )`);
      sql.exec(`CREATE INDEX IF NOT EXISTS approval_by_state ON approval (state, expiresAt)`);
      sql.exec(`CREATE INDEX IF NOT EXISTS approval_by_idem ON approval (idempotencyKey, state)`);
      sql.exec(`CREATE TABLE IF NOT EXISTS "grant" (
    grantId TEXT PRIMARY KEY,
    approvalId TEXT NOT NULL UNIQUE,
    approvalRef TEXT,
    deployment TEXT NOT NULL,
    principal TEXT NOT NULL,
    capability TEXT NOT NULL,
    targetKey TEXT NOT NULL,
    sessionRef TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('once', 'reusable')),
    requestDigest TEXT,
    displayDigest TEXT,
    releaseRef TEXT,
    releasedAt INTEGER,
    createdAt INTEGER NOT NULL,
    expiresAt INTEGER NOT NULL,
    consumedAt INTEGER,
    revokedAt INTEGER,
    revokedBy TEXT,
    lastCheckedAt INTEGER,
    outcome TEXT,
    upstreamStatus INTEGER
  )`);
      sql.exec(`CREATE INDEX IF NOT EXISTS grant_by_binding ON "grant" (deployment, principal, sessionRef, capability, targetKey)`);
      sql.exec(`CREATE INDEX IF NOT EXISTS grant_by_expiry ON "grant" (expiresAt)`);
      sql.exec(`CREATE TABLE IF NOT EXISTS history (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    event TEXT NOT NULL,
    approvalId TEXT,
    entry TEXT NOT NULL
  )`);
      sql.exec(`CREATE INDEX IF NOT EXISTS history_by_ts ON history (ts)`);
      sql.exec(`CREATE TABLE IF NOT EXISTS audit_outbox (
    seq INTEGER PRIMARY KEY,
    entry TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    parkedAt INTEGER
  )`);
    },
  },
  {
    name: "phase-3 release columns, grant-use summary",
    up: (sql) => {
      addColumn(sql, "approval", "releaseRef", "TEXT");
      addColumn(sql, "approval", "releaseWindowMs", "INTEGER");
      addColumn(sql, "approval", "releaseEntryRef", "TEXT");
      addColumn(sql, "approval", "releaseEntryVersion", "TEXT");
      addColumn(sql, "grant", "releaseNotAfter", "INTEGER");
      sql.exec(`DROP INDEX IF EXISTS history_by_event`);
      // the side tables an unreleased phase-3 build may have created (never deployed); dropped, not copied, so a
      // plain entry ref they hold cannot outlive retention now that nothing sweeps them (Mythos P317 L2)
      for (const t of ["approval_release", "approval_release_entry", "grant_release_window", "history_meta"]) sql.exec(`DROP TABLE IF EXISTS ${t}`);
      // the `/` list without grant uses walks this index, never the use rows (item 107; the WHERE must match listHistory's)
      sql.exec(`CREATE INDEX IF NOT EXISTS history_non_use ON history (seq) WHERE event NOT IN (${USE_LIST})`);
      // tidy's recount reads only the touched grants' use rows through this (Mythos P315 L4)
      sql.exec(`CREATE INDEX IF NOT EXISTS history_use_by_grant ON history (${GRANT_REF}) WHERE event IN (${USE_LIST})`);
      sql.exec(`CREATE TABLE IF NOT EXISTS grant_use_summary (
    grantRef TEXT PRIMARY KEY,
    capability TEXT,
    uses INTEGER NOT NULL,
    releases INTEGER NOT NULL,
    lastAt INTEGER NOT NULL
  )`);
      sql.exec(`CREATE INDEX IF NOT EXISTS grant_use_summary_by_last ON grant_use_summary (lastAt DESC, grantRef)`);
      // one-time backfill from the use rows already in history; re-running it rebuilds the same rows
      sql.exec(`DELETE FROM grant_use_summary`);
      insertSummariesFromHistory(sql, "");
    },
  },
  {
    name: "phase-4b device approval columns",
    up: (sql) => {
      addColumn(sql, "approval", "deviceId", "TEXT");
      addColumn(sql, "approval", "deviceEntries", "TEXT");
      addColumn(sql, "approval", "recipientKey", "TEXT");
      addColumn(sql, "approval", "contextState", "TEXT CHECK (contextState IN ('none', 'bound', 'unbound-size', 'unbound-special', 'unavailable'))");
    },
  },
  {
    name: "phase-4b script state column",
    up: (sql) => {
      addColumn(
        sql,
        "approval",
        "scriptState",
        `TEXT CHECK (scriptState IN ('none', 'bound') OR (scriptState GLOB 'unbound-[1-9]*' AND substr(scriptState, 9) NOT GLOB '*[^0-9]*' AND length(scriptState) <= 17))`,
      );
    },
  },
  {
    name: "entry labels",
    up: (sql) => {
      sql.exec(`CREATE TABLE IF NOT EXISTS entry_label (
    ref TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    updatedAt INTEGER NOT NULL
  )`);
    },
  },
  {
    name: "standing approvals",
    up: (sql) => {
      // one row per standing approval (plan §3.1); `deviceId` / `deployment` mirror the spec's for the cascades and
      // the tenant line, and a row whose columns disagree with its spec is damaged (user/standing.ts)
      sql.exec(`CREATE TABLE IF NOT EXISTS standing (
    standingId TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('timed', 'configured')),
    callerKind TEXT NOT NULL CHECK (callerKind IN ('device', 'provider')),
    deviceId TEXT,
    deployment TEXT,
    label TEXT,
    spec TEXT NOT NULL,
    specDigest TEXT NOT NULL,
    createdAt INTEGER NOT NULL,
    notAfter INTEGER NOT NULL,
    fromApprovalId TEXT,
    credentialRef TEXT NOT NULL,
    policyVersion INTEGER NOT NULL,
    uses INTEGER NOT NULL DEFAULT 0,
    lastUsedAt INTEGER,
    revokedAt INTEGER,
    revokedBy TEXT CHECK (revokedBy IS NULL OR revokedBy IN ('user', 'admin', 'device', 'device-expired', 'deprovisioned', 'recovered')),
    expiredAt INTEGER
  )`);
      sql.exec(`CREATE INDEX IF NOT EXISTS standing_by_caller ON standing (callerKind, createdAt)`);
      sql.exec(`CREATE INDEX IF NOT EXISTS standing_by_device ON standing (deviceId)`);
      // each auto-approved use: the rolling hour, minIntervalSeconds and the digest; one use per approval
      sql.exec(`CREATE TABLE IF NOT EXISTS standing_use (
    standingId TEXT NOT NULL,
    ts INTEGER NOT NULL,
    approvalId TEXT NOT NULL
  )`);
      sql.exec(`CREATE INDEX IF NOT EXISTS standing_use_by_row ON standing_use (standingId, ts)`);
      sql.exec(`CREATE INDEX IF NOT EXISTS standing_use_by_ts ON standing_use (ts)`);
      sql.exec(`CREATE UNIQUE INDEX IF NOT EXISTS standing_use_by_approval ON standing_use (approvalId)`);
      // a begun creation's spec, keyed by its passkey nonce (Card D2's staging, SA-R7)
      sql.exec(`CREATE TABLE IF NOT EXISTS standing_begin (
    nonce TEXT PRIMARY KEY,
    approvalId TEXT,
    spec TEXT NOT NULL,
    specDigest TEXT NOT NULL,
    expiresAt INTEGER NOT NULL
  )`);
      // one row: the digest watermark (Card H)
      sql.exec(`CREATE TABLE IF NOT EXISTS standing_meta (
    id INTEGER PRIMARY KEY CHECK (id = 0),
    digestWatermark INTEGER NOT NULL
  )`);
    },
  },
];

/** Brings the UserDO's approval, grant and history tables to `USER_SCHEMA` (every call; one row read when current). */
export function ensureUserSchema(sql: SqlStorage): void {
  migrate(sql, USER_SCHEMA);
}

/**
 * The index for the two readers that filter approvals by `deviceId` (the
 * D33 revoke cascade and D64's pending lookup). It is the documented
 * exception to "every schema change is a step" (Q3): unversioned and
 * idempotent, outside `USER_SCHEMA`, so the schema version does not change
 * and an older build (which never names it) keeps working on an object that
 * has it; SQLite maintains it either way. `IF NOT EXISTS` matches the name
 * only, so this definition is frozen under this name: a different
 * definition needs a new name. Never `INDEXED BY` it in a query (an object
 * without it would then fail rather than plan a scan).
 */
export const APPROVAL_DEVICE_INDEX = "CREATE INDEX IF NOT EXISTS approval_by_device ON approval (deviceId)";

/**
 * `ensureUserSchema`, then `APPROVAL_DEVICE_INDEX` (the `deviceId` column
 * exists only once the object is at version 3, after the D35 step). Called by the
 * deviceId readers inside their transaction, not from `ensureUserSchema`,
 * whose fast path stays one row read.
 */
export function ensureApprovalDeviceIndex(sql: SqlStorage): void {
  ensureUserSchema(sql);
  sql.exec(APPROVAL_DEVICE_INDEX);
}

// ---------------------------------------------------------------------------
// TenantDO

/**
 * The TenantDO schema of the `pp` device directory (`tenant/device-directory.ts`),
 * versioned in `TENANT_SCHEMA_META`. Append only: a deployed step never
 * changes, a change is a new step.
 *
 * 0. Phase 4b (P4B-06, D13, D35), exactly as that build created the tables
 *    in `device-directory.ts`: `CREATE … IF NOT EXISTS`, so an object
 *    already at that schema takes this step as a no-op and only records the
 *    version.
 * 1. Phase 4b (D58, code-review gate F1): `device_enrolment.sourceHash`, the
 *    SHA-256 of the client key that started the pending enrolment (never
 *    the address), with an index for the per-source cap. A row an older
 *    build wrote reads NULL: it counts for the tenant's cap and for no
 *    source's.
 */
export const TENANT_SCHEMA: readonly SchemaStep[] = [
  {
    name: "phase-4b device directory",
    up: (sql) => {
      sql.exec(`CREATE TABLE IF NOT EXISTS device_enrolment (
    deviceId TEXT PRIMARY KEY,
    publicKey TEXT NOT NULL,
    name TEXT NOT NULL,
    assurance TEXT NOT NULL,
    platform TEXT NOT NULL,
    codeHash TEXT NOT NULL UNIQUE,
    createdAt INTEGER NOT NULL,
    expiresAt INTEGER NOT NULL,
    lookups INTEGER NOT NULL DEFAULT 0,
    claimedBy TEXT
  )`);
      sql.exec("CREATE INDEX IF NOT EXISTS device_enrolment_expires ON device_enrolment (expiresAt)");
      sql.exec("CREATE INDEX IF NOT EXISTS device_enrolment_claimed ON device_enrolment (claimedBy)");
      sql.exec("CREATE TABLE IF NOT EXISTS device_enrolment_miss (scope TEXT PRIMARY KEY, windowStart INTEGER NOT NULL, count INTEGER NOT NULL)");
      sql.exec(`CREATE TABLE IF NOT EXISTS device_index (
    deviceId TEXT PRIMARY KEY,
    userId TEXT NOT NULL,
    publicKey TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending-claim', 'active', 'revoked')),
    expiresAt INTEGER,
    activatedAt INTEGER
  )`);
      sql.exec("CREATE INDEX IF NOT EXISTS device_index_user ON device_index (userId)");
    },
  },
  {
    name: "phase-4b pending enrolment source",
    up: (sql) => {
      addColumn(sql, "device_enrolment", "sourceHash", "TEXT");
      sql.exec("CREATE INDEX IF NOT EXISTS device_enrolment_source ON device_enrolment (sourceHash, expiresAt)");
    },
  },
];

/** Brings the TenantDO's device directory tables to `TENANT_SCHEMA` (every call; one row read when current). */
export function ensureTenantDeviceSchema(sql: SqlStorage): void {
  migrate(sql, TENANT_SCHEMA, TENANT_SCHEMA_META);
}

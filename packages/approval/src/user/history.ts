// SPDX-License-Identifier: BUSL-1.1
/**
 * The user's own history and the audit outbox (§5.1 `history`, §5.9, Q17).
 *
 * A transition calls `recordEvent(sql, event)` inside its own
 * `transactionSync`: one `history` row (the user's copy, kept 400 days) and
 * one `audit_outbox` row with the same `seq`. After the commit the outbox is
 * forwarded to `TenantDO.appendAudit` with `sourceSeq = seq` (idempotent on
 * `(userId, sourceSeq)`), and each row is deleted once the tenant accepted
 * it; the alarm retries leftovers. A transition never waits for, or depends
 * on, the tenant object.
 *
 * Seqs come from AUTOINCREMENT, so a seq is never reused after its rows are
 * deleted (the tenant would otherwise take a new event for a duplicate).
 * Forwarding is serialised per object (one flush at a time, in seq order,
 * stopping at the first transport failure) so the tenant chain receives this
 * user's events in order. A row the tenant refuses with a fixed refusal
 * (`invalid_request`, which no retry can change) is parked, not retried, and
 * an `audit.forward-refused` line names its seq, so one bad row cannot
 * stall the queue and hide every later event (review B1).
 *
 * Entries hold full content (display snapshot, reason) for the tenant chain
 * and the user's own history page; the `AUDIT` log line is written
 * separately by the transition and carries digests only (G9).
 *
 * Grant uses (plan item 107, part B): every use is its own history row
 * (item 105, kept unbounded until a retention phase), so `/` must never
 * scan them. `recordEvent` also keeps `grant_use_summary`, one row per
 * grant (uses, releases, last use), in the same transaction, and
 * `listGrantUses` reads only that table. The non-use list reads through a
 * partial index that holds no use rows. `tidy` decrements each touched
 * summary by the rows it deletes (one transaction), recounting a grant from
 * its kept rows only when its summary has visibly drifted. An
 * object whose history predates the table is backfilled from history once,
 * by the schema step that creates it (`USER_SCHEMA`, P3-17: the schema
 * version is the marker).
 */
import type { AuditChainRpc, AuditRowInput } from "../tenant/audit-chain";
import { tenantStub } from "../naming";
import { isRefusal, refusal } from "../util/errors";
import { auditLine } from "../audit/log-line";
import { ref12Sync } from "../util/lp";
import { ensureUserSchema } from "../storage/migrate";
import { readReview, reviewFactsOf, type ReviewFacts, type ReviewReason, type StoredReviewFile } from "./review-store";
import { GRANT_REF, GRANT_USE_EVENTS, insertSummariesFromHistory, USE_LIST } from "./history-sql";
import type { UserState } from "./state";

export { GRANT_USE_EVENTS, summariesSql } from "./history-sql";

/** History rows are kept 400 days (§5.1). */
export const HISTORY_KEEP_MS = 400 * 86_400_000;
/** How soon leftover outbox rows are retried (the alarm's outbox deadline, alarm.ts). */
export const OUTBOX_RETRY_MS = 60_000;
const FLUSH_BATCH = 100;
const FLUSH_KEY = "history.flushing";

/** An event as the transition records it; `userId` and `sourceSeq` are added when forwarded. */
export type HistoryEvent = Omit<AuditRowInput, "userId" | "sourceSeq" | "ts"> & {
  ts: number;
  /** The approval's id, kept in the user's own history only (the tenant gets `approvalRef`). */
  approvalId?: string;
  /** A short machine reason for the user's own history (e.g. why an approval failed); never forwarded. */
  detail?: string;
  /** A grant use's `ref12(grantId)`, kept in the user's own history only (the tenant chain links the grant by `approvalRef`). */
  grantRef?: string;
  /**
   * A standing approval's full row (its spec, label and matcher included),
   * kept in the user's own history only (SA-R5, SA8): the tenant chain gets
   * the standing actor, the reason and the §4.6 summary, never this.
   */
  standing?: Readonly<Record<string, unknown>>;
};

/** The stored columns of a used grant row that its use event records (never the caller's strings, review L1). */
export interface GrantUseRow {
  approvalRef: string | null;
  deployment: string;
  capability: string;
  targetKey: string;
  sessionRef: string;
}

/**
 * The history event of one use of a grant (plan item 105): `grant.redeemed`
 * or `grant.verified-for-release`. Digests and refs only: no principal,
 * grant id, request/display digest or releaseRef. `row` is the matched
 * grant row's stored values, read in the use's own transaction; `grantRef`
 * is `ref12Sync(grantId)` (the transaction is synchronous). `extra` adds the
 * event's own fields (`state`, `actor`).
 */
export function grantUseEvent(
  row: GrantUseRow,
  event: (typeof GRANT_USE_EVENTS)[number],
  grantId: string,
  now: number,
  extra: Pick<HistoryEvent, "state" | "actor"> = {},
): HistoryEvent {
  return {
    event,
    ts: now,
    ...(row.approvalRef !== null ? { approvalRef: row.approvalRef } : {}),
    grantRef: ref12Sync(grantId),
    deployment: row.deployment,
    capability: row.capability,
    targetKey: row.targetKey,
    sessionRef: row.sessionRef,
    ...extra,
  };
}

/**
 * The statements `tidy` runs over `history` (exported for the query-plan
 * test). Without statistics the planner would walk every use row through
 * `history_use_by_grant` for `GONE`, so it names `history_by_ts`; `KEPT`
 * and the recount (`summariesSql(RECOUNT)`) reach `history_use_by_grant`
 * unaided (Mythos P315 L4).
 */
export const TIDY_SQL = {
  GONE: `SELECT ${GRANT_REF} AS g, SUM(event = 'grant.redeemed') AS u, SUM(event = 'grant.verified-for-release') AS r
         FROM history INDEXED BY history_by_ts
         WHERE ts <= ? AND event IN (${USE_LIST}) AND json_type(entry, '$.grantRef') = 'text'
         GROUP BY g`,
  KEPT: `SELECT 1 FROM history WHERE event IN (${USE_LIST}) AND ${GRANT_REF} = ? LIMIT 1`,
  RECOUNT: `AND ${GRANT_REF} IN (SELECT value FROM json_each(?))`,
} as const;
/** At most this many grants are listed by `listGrantUses`. */
export const GRANT_USES_SHOWN_MAX = 20;

/** One grant's uses, from the user's own history. */
export interface GrantUseSummary {
  grantRef: string;
  capability: string | null;
  /** `grant.redeemed` rows. */
  uses: number;
  /** `grant.verified-for-release` rows. */
  releases: number;
  lastUsedAt: number;
}

export interface HistoryRow {
  seq: number;
  ts: number;
  event: string;
  approvalId: string | null;
  entry: HistoryEvent;
  /**
   * Script review (SR-D20, spec §7 owner history): the approval's review,
   * joined at read time on `approvalId` (the history row itself holds no
   * review text, B7): the chain facts always; the intent (the approval's
   * `reason`), the description, the reasons and the file list while
   * retained (null, and paths null, once purged). Absent without a review.
   */
  review?: HistoryReview;
}

/** The owner's history view of one approval's review (see `HistoryRow.review`). */
export interface HistoryReview {
  facts: ReviewFacts["review"];
  intent: string | null;
  description: string | null;
  reasons: ReviewReason[] | null;
  files: StoredReviewFile[];
}

/** The review join of one approval, or null (none, or unreadable: a history read never fails for it). */
function historyReviewOf(sql: SqlStorage, approvalId: string): HistoryReview | null {
  try {
    const row = readReview(sql, approvalId);
    if (row === null) return null;
    const a = sql.exec<{ reason: string | null }>("SELECT reason FROM approval WHERE approvalId = ?", approvalId).toArray()[0];
    return { facts: reviewFactsOf(row).review, intent: a?.reason ?? null, description: row.description, reasons: row.reasons, files: row.files };
  } catch {
    return null;
  }
}

/** Where outbox rows go: the tenant object's `appendAudit` (a fake in tests). */
export type AuditPort = Pick<AuditChainRpc, "appendAudit">;

/**
 * Brings the history tables to the current schema (`USER_SCHEMA`): one
 * version-row read when current. Run on every call, never memoised: a memo
 * set inside a transaction that later rolls back would outlive the tables.
 */
function ensureSchema(sql: SqlStorage): void {
  ensureUserSchema(sql);
}

/**
 * Records `event` in history and the outbox; returns its seq. Call inside
 * the transition's `transactionSync`, so both rows commit or roll back with
 * the transition.
 */
export function recordEvent(sql: SqlStorage, event: HistoryEvent): number {
  ensureSchema(sql);
  if (!Number.isSafeInteger(event.ts)) throw refusal("invalid_request");
  const json = JSON.stringify(event);
  const seq = sql
    .exec<{ seq: number }>(
      "INSERT INTO history (ts, event, approvalId, entry) VALUES (?, ?, ?, ?) RETURNING seq",
      event.ts,
      event.event,
      event.approvalId ?? null,
      json,
    )
    .one().seq;
  sql.exec("INSERT INTO audit_outbox (seq, entry) VALUES (?, ?)", seq, json);
  const grantRef = event.grantRef;
  if ((GRANT_USE_EVENTS as readonly string[]).includes(event.event) && typeof grantRef === "string") {
    const capability = typeof event.capability === "string" ? event.capability : null;
    const released = event.event === "grant.verified-for-release" ? 1 : 0;
    sql.exec(
      `INSERT INTO grant_use_summary (grantRef, capability, uses, releases, lastAt) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (grantRef) DO UPDATE SET
         capability = CASE WHEN grant_use_summary.capability IS NULL THEN excluded.capability
                           WHEN excluded.capability IS NULL THEN grant_use_summary.capability
                           ELSE MAX(grant_use_summary.capability, excluded.capability) END,
         uses = uses + excluded.uses,
         releases = releases + excluded.releases,
         lastAt = MAX(lastAt, excluded.lastAt)`,
      grantRef,
      capability,
      1 - released,
      released,
      event.ts,
    );
  }
  return seq;
}

/**
 * The user's own history, newest first. `{ grantUses: false }` leaves out
 * the grant-use events (shown grouped by `listGrantUses` instead);
 * `{ standing: false }` leaves out the `standing.*` lines (the home page
 * shows none of them, so they must not take its rows, CR-1);
 * `{ reviewCompleted: false }` leaves out the `review.completed` lines for
 * the same reason (SR-D53).
 */
export function listHistory(
  state: UserState,
  limit = 50,
  opts: { grantUses?: boolean; standing?: boolean; reviewCompleted?: boolean } = {},
): HistoryRow[] {
  const sql = state.storage.sql;
  ensureSchema(sql);
  const n = Number.isSafeInteger(limit) && limit > 0 ? Math.min(limit, 500) : 50;
  // the same term as the partial index `history_non_use`, so the planner walks it (item 107)
  const terms = [
    ...(opts?.grantUses === false ? [`event NOT IN (${USE_LIST})`] : []),
    ...(opts?.standing === false ? ["event NOT LIKE 'standing.%'"] : []),
    ...(opts?.reviewCompleted === false ? ["event <> 'review.completed'"] : []),
  ];
  const where = terms.length > 0 ? `WHERE ${terms.join(" AND ")}` : "";
  // the review join (SR-D20), read once per approval
  const joined = new Map<string, HistoryReview | null>();
  return sql
    .exec<{ seq: number; ts: number; event: string; approvalId: string | null; entry: string }>(
      `SELECT seq, ts, event, approvalId, entry FROM history ${where} ORDER BY seq DESC LIMIT ?`,
      n,
    )
    .toArray()
    .map((r) => {
      const row: HistoryRow = { seq: r.seq, ts: r.ts, event: r.event, approvalId: r.approvalId, entry: JSON.parse(r.entry) as HistoryEvent };
      if (r.approvalId !== null) {
        if (!joined.has(r.approvalId)) joined.set(r.approvalId, historyReviewOf(sql, r.approvalId));
        const review = joined.get(r.approvalId);
        if (review !== null && review !== undefined) row.review = review;
      }
      return row;
    });
}

/**
 * The user's grant uses grouped by `grantRef`: one summary per grant, the
 * most recently used first, at most `GRANT_USES_SHOWN_MAX`. Reads
 * `grant_use_summary` only (at most `n` rows through its index), never the
 * use rows (item 107).
 */
export function listGrantUses(state: UserState, limit = GRANT_USES_SHOWN_MAX): GrantUseSummary[] {
  const sql = state.storage.sql;
  ensureSchema(sql);
  const n = Number.isSafeInteger(limit) && limit > 0 ? Math.min(limit, GRANT_USES_SHOWN_MAX) : GRANT_USES_SHOWN_MAX;
  return sql
    .exec<{ grantRef: string; capability: string | null; uses: number; releases: number; lastUsedAt: number }>(
      `SELECT grantRef, capability, uses, releases, lastAt AS lastUsedAt
       FROM grant_use_summary
       ORDER BY lastAt DESC, grantRef
       LIMIT ?`,
      n,
    )
    .toArray()
    .map((r) => ({
      grantRef: r.grantRef,
      capability: typeof r.capability === "string" ? r.capability : null,
      uses: r.uses,
      releases: r.releases,
      lastUsedAt: r.lastUsedAt,
    }));
}

/** What the home page `/` shows of the history: the newest non-use events and the per-grant use summaries. */
export interface HomeHistory {
  history: HistoryRow[];
  grantUses: GrantUseSummary[];
}

/**
 * The home page's one history read (one RPC, not two): `listHistory`
 * without grant uses, `standing.*` or `review.completed` lines, at most
 * `limit` rows, and `listGrantUses`.
 */
export function listHomeHistory(state: UserState, limit = 50): HomeHistory {
  return { history: listHistory(state, limit, { grantUses: false, standing: false, reviewCompleted: false }), grantUses: listGrantUses(state) };
}

/** Outbox rows not yet accepted by the tenant, oldest first. */
export function outboxRows(sql: SqlStorage, limit = FLUSH_BATCH): { seq: number; entry: HistoryEvent }[] {
  ensureSchema(sql);
  return sql
    .exec<{ seq: number; entry: string }>("SELECT seq, entry FROM audit_outbox WHERE parkedAt IS NULL ORDER BY seq LIMIT ?", limit)
    .toArray()
    .map((r) => ({ seq: r.seq, entry: JSON.parse(r.entry) as HistoryEvent }));
}

/** Rows the tenant refused deterministically (kept for the operator, never retried), oldest first. */
export function parkedRows(sql: SqlStorage): { seq: number; entry: HistoryEvent; parkedAt: number }[] {
  ensureSchema(sql);
  return sql
    .exec<{ seq: number; entry: string; parkedAt: number }>("SELECT seq, entry, parkedAt FROM audit_outbox WHERE parkedAt IS NOT NULL ORDER BY seq")
    .toArray()
    .map((r) => ({ seq: r.seq, entry: JSON.parse(r.entry) as HistoryEvent, parkedAt: r.parkedAt }));
}

/** Rows still waiting to be forwarded (parked rows excluded). */
export function outboxCount(sql: SqlStorage): number {
  ensureSchema(sql);
  return sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM audit_outbox WHERE parkedAt IS NULL").one().n;
}

/**
 * The tenant row for an outbox entry: user-only fields dropped (`approvalId`, `standing`,
 * `detail`, and `grantRef`, which the tenant chain does not store), `userId`
 * and `sourceSeq` added.
 */
function tenantRow(state: UserState, seq: number, entry: HistoryEvent): AuditRowInput {
  const { approvalId: _id, detail: _detail, grantRef: _grantRef, standing: _standing, ...row } = entry;
  return { ...row, userId: state.who.userId, sourceSeq: seq };
}

/**
 * The tenant object of this user's tenant (server-derived `who`, G1). Every
 * TenantDO RPC takes the tenant slug first (Q18, P1-13), so the row is sent
 * as `appendAudit(tenant, row)`.
 */
export function tenantAuditPort(state: UserState): AuditPort {
  const tenant = state.who.tenant;
  const stub = tenantStub(state.env, tenant) as unknown as {
    appendAudit(tenant: string, row: AuditRowInput): Promise<{ seq: number; duplicate: boolean }>;
  };
  return { appendAudit: (row) => stub.appendAudit(tenant, row) };
}

async function flushOnce(state: UserState, port: AuditPort): Promise<{ sent: number; left: number }> {
  const sql = state.storage.sql;
  let sent = 0;
  for (;;) {
    const rows = outboxRows(sql);
    if (rows.length === 0) break;
    for (const r of rows) {
      try {
        await port.appendAudit(tenantRow(state, r.seq, r.entry));
      } catch (e) {
        sql.exec("UPDATE audit_outbox SET attempts = attempts + 1 WHERE seq = ?", r.seq);
        if (!isRefusal(e, "invalid_request")) return { sent, left: outboxCount(sql) };
        // A fixed refusal is deterministic: retrying can never succeed, and stopping here
        // would hide every later event from the tenant chain. Park the row (kept, visible
        // to the operator through the AUDIT line) and carry on with the next one.
        sql.exec("UPDATE audit_outbox SET parkedAt = ? WHERE seq = ?", state.now(), r.seq);
        state.waitUntil(
          auditLine(state.env, { event: "audit.forward-refused", tenant: state.who.tenant, userId: state.who.userId, count: r.seq, code: "invalid_request" }, state.now()).catch(() => {}),
        );
        continue;
      }
      sql.exec("DELETE FROM audit_outbox WHERE seq = ?", r.seq);
      sent++;
    }
  }
  return { sent, left: 0 };
}

/**
 * Forwards the outbox to the tenant (Q17), in seq order, deleting each row
 * the tenant accepted; parks a row the tenant refuses outright; stops at the
 * first transport failure and leaves the rest for
 * the alarm. One flush runs at a time per object; a call made while one is
 * running waits for it and then flushes again. Never rejects.
 */
export async function flushOutbox(state: UserState, port: AuditPort = tenantAuditPort(state)): Promise<{ sent: number; left: number }> {
  const prev = state.memory.get(FLUSH_KEY) as Promise<unknown> | undefined;
  const run = (async () => {
    if (prev !== undefined) await prev.catch(() => {});
    try {
      return await flushOnce(state, port);
    } catch {
      let left = 0;
      try {
        left = outboxCount(state.storage.sql);
      } catch {
        // the count itself failed; report nothing sent
      }
      return { sent: 0, left };
    }
  })();
  state.memory.set(FLUSH_KEY, run);
  try {
    return await run;
  } finally {
    if (state.memory.get(FLUSH_KEY) === run) state.memory.delete(FLUSH_KEY);
  }
}

/**
 * The one post-commit outbox step of every transition that recorded history
 * (`publish` in approvals.ts, redeem, verify-for-release): forward the
 * outbox and, when rows are left (the tenant was unreachable), make sure the
 * alarm fires within `OUTBOX_RETRY_MS`, the same outbox deadline
 * `nextUserDeadline` uses (review M2). An earlier alarm is kept, never moved
 * later; the alarm handler then reschedules for every store. Done here, not
 * through `rescheduleAlarm`: alarm.ts imports approvals.ts and grants.ts,
 * so calling it from their post-commit path would be an import cycle.
 * Never rejects.
 */
export async function flushAndRearm(state: UserState, port?: AuditPort): Promise<void> {
  try {
    const r = await flushOutbox(state, port);
    if (r.left === 0) return;
    const at = state.now() + OUTBOX_RETRY_MS;
    const current = await state.storage.getAlarm();
    if (current === null || current > at) await state.storage.setAlarm(at);
  } catch {
    // the next transition or alarm retries
  }
}

/** When `tidy` next has work: 400 days after the oldest history row, or null. */
export function nextDeadline(sql: SqlStorage): number | null {
  ensureSchema(sql);
  const m = sql.exec<{ m: number | null }>("SELECT MIN(ts) AS m FROM history").one().m;
  return m === null ? null : m + HISTORY_KEEP_MS;
}

/**
 * Deletes history rows older than 400 days; returns how many. Outbox rows
 * are never tidied away. Each grant that loses use rows has its summary
 * decremented by the rows deleted (uses and releases apart), so a sweep
 * costs O(deleted rows) however many rows the grant keeps (Mythos P315
 * re-check N1); `lastAt` stays, since the deleted rows are the oldest. A
 * summary that is missing, would go negative, or reaches zero while the
 * grant still has a kept use row has drifted (rows written by a rolled-back
 * build, an earlier failure): it is recounted from the kept rows (L4), and
 * a summary at zero with no kept row is dropped. One `transactionSync`: the
 * delete and the summary changes commit or roll back together (L1).
 */
export function tidy(storage: DurableObjectStorage, now: number): number {
  const sql = storage.sql;
  // `ts <= cutoff` (not `ts + keep <= now`) so both statements walk history_by_ts
  const cutoff = now - HISTORY_KEEP_MS;
  return storage.transactionSync(() => {
    ensureSchema(sql);
    const gone = sql.exec<{ g: string; u: number; r: number }>(TIDY_SQL.GONE, cutoff).toArray();
    const deleted = sql.exec("DELETE FROM history WHERE ts <= ? RETURNING seq", cutoff).toArray().length;
    const recount: string[] = [];
    for (const d of gone) {
      const left = sql
        .exec<{ uses: number; releases: number }>(
          "UPDATE grant_use_summary SET uses = uses - ?, releases = releases - ? WHERE grantRef = ? RETURNING uses, releases",
          d.u,
          d.r,
          d.g,
        )
        .toArray()[0];
      if (left === undefined || left.uses < 0 || left.releases < 0) {
        recount.push(d.g);
      } else if (left.uses === 0 && left.releases === 0) {
        const kept = sql.exec(TIDY_SQL.KEPT, d.g).toArray().length;
        if (kept > 0) recount.push(d.g);
        else sql.exec("DELETE FROM grant_use_summary WHERE grantRef = ?", d.g);
      }
    }
    if (recount.length > 0) {
      const refs = JSON.stringify(recount);
      sql.exec("DELETE FROM grant_use_summary WHERE grantRef IN (SELECT value FROM json_each(?))", refs);
      insertSummariesFromHistory(sql, TIDY_SQL.RECOUNT, refs);
    }
    return deleted;
  });
}

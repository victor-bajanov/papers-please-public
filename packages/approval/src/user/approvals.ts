// SPDX-License-Identifier: BUSL-1.1
/**
 * Approval records and their state machine (§5.1 `approval`, §5.2).
 *
 *   pending ─► approved | denied | expired | cancelled | failed
 *
 * Every transition is one synchronous SQLite transaction (`UPDATE … WHERE
 * state = 'pending'`), so on the single-threaded object the first valid
 * transition wins and every later one finds a terminal state. Expiry is
 * checked against the clock on every read and every decision: a read after
 * `expiresAt` moves `pending → expired` in that read's own transaction (Y8);
 * the alarm only tidies up and wakes waiters.
 *
 * Reads for a caller (RPC) are filtered by `(deployment, principal,
 * sessionRef)` so another deployment's, principal's or session's approval
 * is indistinguishable from an unknown id (G6); the owner's site view is
 * filtered by nothing else, because every row in this object is the
 * owner's own.
 *
 * Columns beyond §5.1: `approverUserId`, `approvalRef` (= ref12(approvalId),
 * the key logs join on, §5.9), `idempotencyKey` (Q10's stored key),
 * `action`, `minTier`, `notified`, and `policy`, a snapshot of the tenant
 * limits and T1 session age taken at create (so expiry and decisions use
 * the terms the approval was created under, and never need the tenant
 * object). `coApproval` is kept for §5.1 fidelity and unused (Q12).
 *
 * A release approval (§5.10, Q30) also keeps, in nullable columns added by
 * `USER_SCHEMA` step 1 (P3-17, plan item 112): `releaseRef` and
 * `releaseWindowMs`, read by the decide transition; and the plain vault
 * entry `releaseEntryRef`/`releaseEntryVersion`, read only for the owner's
 * approval page (item 110), never by decide or verify, never logged or
 * forwarded. All four are NULL on a plain approval and on a phase-1 row.
 */
import {
  isDeviceId,
  isReleaseRef,
  isReleaseVersion,
  PP_DEPLOYMENT,
  type ApprovalRecord,
  type ApprovalState,
  type DeviceReleaseEntry,
  type GetApprovalResult,
  type GrantSpec,
} from "@papers-please/contract";
import { auditLine, type AuditEntry } from "../audit/log-line";
import { CONTEXT_STATES, isScriptState, type ContextState, type ScriptState } from "../device/states";
import { canonicalJson } from "../util/canonical-json";
import { ensureApprovalDeviceIndex, ensureUserSchema } from "../storage/migrate";
import { refusal } from "../util/errors";
import { isId } from "../util/ids";
import { lp, opt, sha256Hex } from "../util/lp";
import { isReleaseRow, MAX_REUSE_SECONDS, onceLifeMsOf } from "./grant-terms";
import { flushAndRearm, recordEvent, type AuditPort, type HistoryEvent } from "./history";
import * as limits from "./limits";
import type { UserState } from "./state";
import { clampWait, notifyChange, waitForChange } from "./waiters";

/*
 * Retention of terminal rows is the deployment's `APPROVAL_RETENTION_DAYS`
 * (`approvalRetentionMs(env)`, P1-02), passed in by the alarm. Invariant: it
 * must outlive every grant an approval can mint (the longest reusable grant,
 * `MAX_REUSE_SECONDS`) plus a day, so a live grant's approval row is never
 * tidied away first. The config parser enforces it (its floor,
 * `MIN_RETENTION_DAYS`, is that bound); a missing or invalid value is a
 * config failure, and then nothing is tidied (fail closed, no default).
 */

export const TERMINAL_STATES = ["approved", "denied", "expired", "cancelled", "failed"] as const;
export type TerminalState = (typeof TERMINAL_STATES)[number];

export const SNAPSHOT_DOMAIN = "papers-please-snapshot-v1";
export const IDEMPOTENCY_DOMAIN = "papers-please-idem-v1";

/** The policy terms an approval keeps from its creation. */
export interface ApprovalPolicySnapshot {
  limits: limits.LimitsPolicy;
  /**
   * The tenant's once-grant life at create (item 107), used when the
   * approval is approved. Absent on an approval created before item 107:
   * the grant then gets `onceLifeMsOf(undefined, release window)`. Kept here, not in `grantSpec`,
   * because `GrantSpec` and the Q10 snapshot digest over it are contract.
   */
  onceGrantSeconds?: number;
}

/** A release approval's binding (Q30): the `releaseRef` digest and the window resolved at create. */
export interface ApprovalRelease {
  releaseRef: string;
  windowMs: number;
}

/** The vault entry a release approval names, as the request carried it (shown on the approval page only). */
export interface ReleaseEntry {
  ref: string;
  version?: string;
}

export interface StoredApproval extends ApprovalRecord {
  approverUserId: string;
  approvalRef: string;
  idempotencyKey: string;
  notified: number;
  policy: ApprovalPolicySnapshot;
  /** Present only for a release approval (columns `releaseRef`, `releaseWindowMs`). */
  release?: ApprovalRelease;
  /**
   * The plain vault entry, for the approval page only (Mythos final I1,
   * columns `releaseEntryRef`, `releaseEntryVersion`). Nothing that decides
   * or verifies reads it. Set only with `release`.
   */
  releaseEntry?: ReleaseEntry;
}

/** The owner's view of an approval (pages): the record without internal keys. */
export type ApprovalView = ApprovalRecord & {
  approverUserId: string;
  approvalRef: string;
  notified: number;
  /** The redeem/check life a `once` grant from this approval gets (item 107, `onceLifeMsOf`). */
  onceGrantSeconds: number;
  /**
   * Present only for a release approval (Mythos final I1): the vault entry
   * the request named (null on an approval stored before the entry was
   * kept) and the release window in seconds after approval.
   */
  release?: ReleaseViewPart;
};

/** What the approval page states about a release. */
export interface ReleaseViewPart {
  ref: string | null;
  version: string | null;
  windowSeconds: number;
}

/** The caller's binding (§4.2 `Caller` plus the server-derived deployment). */
export interface CallerBinding {
  deployment: string;
  principal: string;
  sessionRef: string;
}

/** Test and wiring seams; production passes nothing. */
export interface ServiceDeps {
  /** Where outbox rows go; the tenant object by default. */
  auditPort?: AuditPort;
  /** The push transport; global `fetch` by default. */
  fetch?: (r: Request) => Promise<Response>;
}

// ---------------------------------------------------------------------------
// Schema and rows

/**
 * Brings the table to the current schema (`USER_SCHEMA`, P3-17): one
 * version-row read when current. Run on every call, never memoised: a memo
 * set inside a transaction that later rolls back would outlive the table.
 */
function ensureSchema(sql: SqlStorage): void {
  ensureUserSchema(sql);
}

interface SqlRow extends Record<string, SqlStorageValue> {
  approvalId: string;
  approvalRef: string;
  approverUserId: string;
  idempotencyKey: string;
  deployment: string;
  provider: string;
  capability: string;
  category: string | null;
  targetKind: string;
  targetValue: string;
  targetKey: string;
  sessionRef: string;
  principal: string;
  clientLabel: string | null;
  display: string;
  action: string;
  reason: string | null;
  requestDigest: string;
  displayDigest: string;
  tier: number;
  minTier: number;
  policyVersion: number;
  grantSpec: string;
  policy: string;
  channel: string;
  state: string;
  createdAt: number;
  expiresAt: number;
  decidedAt: number | null;
  decidedBy: string | null;
  displaySnapshotDigest: string;
  notified: number;
  releaseRef: string | null;
  releaseWindowMs: number | null;
  releaseEntryRef: string | null;
  releaseEntryVersion: string | null;
}

function fromSql(r: SqlRow): StoredApproval {
  const out: StoredApproval = {
    approvalId: r.approvalId,
    approvalRef: r.approvalRef,
    approverUserId: r.approverUserId,
    idempotencyKey: r.idempotencyKey,
    deployment: r.deployment,
    provider: r.provider,
    capability: r.capability,
    category: r.category,
    targetKind: r.targetKind,
    targetValue: r.targetValue,
    targetKey: r.targetKey,
    sessionRef: r.sessionRef,
    principal: r.principal,
    clientLabel: r.clientLabel,
    display: JSON.parse(r.display) as ApprovalRecord["display"],
    action: r.action,
    reason: r.reason,
    requestDigest: r.requestDigest,
    displayDigest: r.displayDigest,
    tier: r.tier as ApprovalRecord["tier"],
    minTier: r.minTier as ApprovalRecord["minTier"],
    policyVersion: r.policyVersion,
    grantSpec: JSON.parse(r.grantSpec) as GrantSpec,
    policy: JSON.parse(r.policy) as ApprovalPolicySnapshot,
    channel: "push",
    state: r.state as ApprovalState,
    createdAt: r.createdAt,
    expiresAt: r.expiresAt,
    decidedAt: r.decidedAt,
    decidedBy: r.decidedBy === null ? null : (JSON.parse(r.decidedBy) as ApprovalRecord["decidedBy"]),
    displaySnapshotDigest: r.displaySnapshotDigest,
    notified: r.notified,
  };
  // `insertApproval` writes both binding columns or neither, and an entry only with them; any other mix is a
  // damaged row and fails closed rather than reading as a plain approval (Mythos P317 L1)
  if (r.releaseEntryRef === null && r.releaseEntryVersion !== null) throw refusal("unavailable");
  if (r.releaseRef !== null && r.releaseWindowMs !== null) {
    out.release = { releaseRef: r.releaseRef, windowMs: r.releaseWindowMs };
    if (r.releaseEntryRef !== null) out.releaseEntry = r.releaseEntryVersion === null ? { ref: r.releaseEntryRef } : { ref: r.releaseEntryRef, version: r.releaseEntryVersion };
  } else if (r.releaseRef !== null || r.releaseWindowMs !== null || r.releaseEntryRef !== null) {
    throw refusal("unavailable");
  }
  return out;
}

/**
 * The release columns of `a`, checked: all NULL for a plain approval; for a
 * release approval a `releaseRef` digest and a window within the tenant
 * policy's bounds (`isReleaseRow`), and, when given, an entry within
 * `VAULT_LIMITS`. Anything else throws `invalid_request`.
 */
function releaseColumns(a: StoredApproval): [string | null, number | null, string | null, string | null] {
  const { release, releaseEntry } = a;
  if (release === undefined) {
    if (releaseEntry !== undefined) throw refusal("invalid_request");
    return [null, null, null, null];
  }
  if (!isReleaseRow(release)) throw refusal("invalid_request");
  if (releaseEntry === undefined) return [release.releaseRef, release.windowMs, null, null];
  if (typeof releaseEntry !== "object" || releaseEntry === null) throw refusal("invalid_request");
  const { ref, version } = releaseEntry;
  if (!isReleaseRef(ref) || (version !== undefined && !isReleaseVersion(version))) throw refusal("invalid_request");
  return [release.releaseRef, release.windowMs, ref, version ?? null];
}

/** SQLite's message for a second row with an existing `approvalId` (the primary key). */
const DUPLICATE_ID = /\bUNIQUE constraint failed: approval\.approvalId\b/;

/**
 * Inserts a new pending record (create service, battery), with its release
 * columns (`releaseColumns`: a bad release or entry throws
 * `invalid_request`). A duplicate id throws `invalid_request` too; any other
 * insert failure (a storage fault) throws `unavailable`.
 */
export function insertApproval(sql: SqlStorage, a: StoredApproval): void {
  ensureSchema(sql);
  if (a.state !== "pending" || !isId(a.approvalId)) throw refusal("invalid_request");
  const release = releaseColumns(a);
  try {
      sql.exec(
      `INSERT INTO approval (approvalId, approvalRef, approverUserId, idempotencyKey, deployment, provider, capability, category,
         targetKind, targetValue, targetKey, sessionRef, principal, clientLabel, display, action, reason, requestDigest,
         displayDigest, tier, minTier, policyVersion, grantSpec, policy, channel, state, createdAt, expiresAt, decidedAt,
         decidedBy, coApproval, displaySnapshotDigest, notified, releaseRef, releaseWindowMs, releaseEntryRef, releaseEntryVersion)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'push', 'pending', ?, ?, NULL, NULL, NULL, ?, ?, ?, ?, ?, ?)`,
      a.approvalId,
      a.approvalRef,
      a.approverUserId,
      a.idempotencyKey,
      a.deployment,
      a.provider,
      a.capability,
      a.category,
      a.targetKind,
      a.targetValue,
      a.targetKey,
      a.sessionRef,
      a.principal,
      a.clientLabel,
      JSON.stringify(a.display),
      a.action,
      a.reason,
      a.requestDigest,
      a.displayDigest,
      a.tier,
      a.minTier,
      a.policyVersion,
      JSON.stringify(a.grantSpec),
      JSON.stringify(a.policy),
      a.createdAt,
      a.expiresAt,
      a.displaySnapshotDigest,
      a.notified,
      ...release,
    );
  } catch (e) {
    // a duplicate id is the caller's error; anything else is a storage fault, surfaced as retryable `unavailable`
    // (Mythos P317 I2). Never a raw SQLite message either way.
    throw refusal(e instanceof Error && DUPLICATE_ID.test(e.message) ? "invalid_request" : "unavailable");
  }
}

/** The raw row (no expiry check): for code already inside a transaction. */
export function rowById(sql: SqlStorage, approvalId: string): StoredApproval | null {
  ensureSchema(sql);
  if (!isId(approvalId)) return null;
  const r = sql.exec<SqlRow>("SELECT * FROM approval WHERE approvalId = ?", approvalId).toArray()[0];
  return r === undefined ? null : fromSql(r);
}

/**
 * Moves `approvalId` from pending to `to` (with `decidedAt = now`); returns
 * whether it moved. A terminal row never moves again; `pending` is not a
 * target. Synchronous: call inside the transition's transaction.
 */
export function transition(
  sql: SqlStorage,
  approvalId: string,
  to: TerminalState,
  now: number,
  decidedBy: ApprovalRecord["decidedBy"] = null,
): boolean {
  ensureSchema(sql);
  if (!(TERMINAL_STATES as readonly string[]).includes(to)) throw refusal("invalid_request");
  return (
    sql
      .exec(
        "UPDATE approval SET state = ?, decidedAt = ?, decidedBy = ? WHERE approvalId = ? AND state = 'pending' RETURNING approvalId",
        to,
        now,
        decidedBy === null ? null : JSON.stringify(decidedBy),
        approvalId,
      )
      .toArray().length === 1
  );
}

/** Records the push count of a new approval. */
export function setNotified(sql: SqlStorage, approvalId: string, notified: number): void {
  ensureSchema(sql);
  sql.exec("UPDATE approval SET notified = ? WHERE approvalId = ?", Math.max(0, Math.floor(notified)), approvalId);
}

// ---------------------------------------------------------------------------
// Events: history/outbox in the transaction, log lines and wake-ups after it

/** What a committed transaction still has to do: wake waiters, write log lines, forward the outbox. */
export interface Effects {
  changed: string[];
  lines: AuditEntry[];
  recorded: number;
}

export function effects(): Effects {
  return { changed: [], lines: [], recorded: 0 };
}

/** The canonical-JSON-able snapshot of what the approver is shown (tenant audit, own history). */
export function snapshotOf(a: StoredApproval): Record<string, unknown> {
  return {
    action: a.action,
    display: a.display,
    deployment: a.deployment,
    provider: a.provider,
    capability: a.capability,
    category: a.category,
    target: { kind: a.targetKind, value: a.targetValue },
    sessionRef: a.sessionRef,
    principal: a.principal,
    clientLabel: a.clientLabel,
    tier: a.tier,
    grantSpec: a.grantSpec,
    createdAt: a.createdAt,
    expiresAt: a.expiresAt,
    displaySnapshotDigest: a.displaySnapshotDigest,
  };
}

const EVENT_OF: Record<TerminalState | "pending", HistoryEvent["event"]> = {
  pending: "approval.created",
  approved: "approval.approved",
  denied: "approval.denied",
  expired: "approval.expired",
  cancelled: "approval.cancelled",
  failed: "approval.failed",
};

export interface EventExtras {
  actor?: HistoryEvent["actor"];
  detail?: string;
  /** Include the display snapshot and the reason (create only). */
  withContent?: boolean;
  outcome?: AuditEntry["outcome"];
}

/**
 * Records the event for `a` now being in `state` (history + outbox, in the
 * caller's transaction) and queues its `AUDIT` line, which carries digests
 * only (G9).
 */
export function recordApprovalEvent(
  sql: SqlStorage,
  who: UserState["who"],
  a: StoredApproval,
  state: TerminalState | "pending",
  now: number,
  fx: Effects,
  extras: EventExtras = {},
): void {
  const event = EVENT_OF[state];
  const entry: HistoryEvent = {
    event,
    ts: now,
    approvalId: a.approvalId,
    approvalRef: a.approvalRef,
    deployment: a.deployment,
    capability: a.capability,
    targetKey: a.targetKey,
    sessionRef: a.sessionRef,
    tier: a.tier,
    policyVersion: a.policyVersion,
    state,
    ...(extras.actor !== undefined ? { actor: extras.actor } : {}),
    ...(extras.detail !== undefined ? { detail: extras.detail } : {}),
    ...(extras.withContent ? { displaySnapshot: snapshotOf(a), ...(a.reason !== null ? { reason: a.reason } : {}) } : {}),
  };
  recordEvent(sql, entry);
  fx.recorded++;
  fx.changed.push(a.approvalId);
  fx.lines.push({
    event,
    tenant: who.tenant,
    userId: who.userId,
    provider: a.provider,
    caller: a.deployment,
    capability: a.capability,
    state,
    channel: "push",
    tier: a.tier,
    policyVersion: a.policyVersion,
    approvalId: a.approvalId,
    sessionRef: a.sessionRef,
    targetKey: a.targetKey,
    ...(extras.outcome !== undefined ? { outcome: extras.outcome } : {}),
  });
}

/**
 * After the commit: wake waiters, write the log lines, forward the outbox
 * (arming the alarm for the retry when the forward fails, `flushAndRearm`).
 * Never throws.
 */
export function publish(state: UserState, fx: Effects, deps: ServiceDeps = {}): void {
  for (const id of new Set(fx.changed)) notifyChange(state, id);
  const now = state.now();
  for (const line of fx.lines) state.waitUntil(auditLine(state.env, line, now).catch(() => {}));
  if (fx.recorded > 0) state.waitUntil(flushAndRearm(state, deps.auditPort));
  fx.changed = [];
  fx.lines = [];
  fx.recorded = 0;
}

// ---------------------------------------------------------------------------
// Expiry

/** Inside a transaction: if `a` is pending and due, expire it. Returns the row as it now is. */
export function expireIfDueInTx(state: UserState, a: StoredApproval, now: number, fx: Effects): StoredApproval {
  if (a.state !== "pending" || now < a.expiresAt) return a;
  const sql = state.storage.sql;
  if (!transition(sql, a.approvalId, "expired", now)) return rowById(sql, a.approvalId) ?? a;
  // Only an approval that reached a device counts towards the expired streak: one
  // never pushed (pushes paused, stale user, every push failed) could not have been
  // ignored, and counting it would keep extending the pause forever (code review 1).
  if (a.notified > 0) limits.recordExpired(state.storage, a.policy.limits, now);
  const moved: StoredApproval = { ...a, state: "expired", decidedAt: now };
  recordApprovalEvent(sql, state.who, moved, "expired", now, fx);
  return moved;
}

/** Inside a transaction: expires every due pending approval; returns how many. */
export function expireDueInTx(state: UserState, now: number, fx: Effects): number {
  const sql = state.storage.sql;
  ensureSchema(sql);
  const due = sql
    .exec<SqlRow>("SELECT * FROM approval WHERE state = 'pending' AND expiresAt <= ? ORDER BY expiresAt, approvalId", now)
    .toArray()
    .map(fromSql);
  let n = 0;
  for (const a of due) if (expireIfDueInTx(state, a, now, fx).state === "expired") n++;
  return n;
}

/** Expires every due pending approval (the alarm); returns how many. */
export function expireDue(state: UserState, deps: ServiceDeps = {}): number {
  const fx = effects();
  const n = state.storage.transactionSync(() => expireDueInTx(state, state.now(), fx));
  publish(state, fx, deps);
  return n;
}

/** Reads one row by `find` in a transaction that expires it when due. */
function readExpiring(state: UserState, find: (sql: SqlStorage) => StoredApproval | null, deps: ServiceDeps): StoredApproval | null {
  const fx = effects();
  const now = state.now();
  const rec = state.storage.transactionSync(() => {
    const a = find(state.storage.sql);
    return a === null ? null : expireIfDueInTx(state, a, now, fx);
  });
  publish(state, fx, deps);
  return rec;
}

function byCaller(sql: SqlStorage, b: CallerBinding & { approvalId: string }): StoredApproval | null {
  ensureSchema(sql);
  if (!isId(b?.approvalId)) return null;
  for (const v of [b.deployment, b.principal, b.sessionRef]) if (typeof v !== "string" || v.length === 0) return null;
  const r = sql
    .exec<SqlRow>(
      "SELECT * FROM approval WHERE approvalId = ? AND deployment = ? AND principal = ? AND sessionRef = ?",
      b.approvalId,
      b.deployment,
      b.principal,
      b.sessionRef,
    )
    .toArray()[0];
  return r === undefined ? null : fromSql(r);
}

// ---------------------------------------------------------------------------
// Reads

/** The owner's view of one of their approvals (site), expiring it when due; null when unknown. */
export function getForOwner(state: UserState, approvalId: string, deps: ServiceDeps = {}): StoredApproval | null {
  return readExpiring(state, (sql) => rowById(sql, approvalId), deps);
}

/** A caller's read: null unless the approval belongs to this deployment, principal and session (G6). */
export function getForCaller(state: UserState, b: CallerBinding & { approvalId: string }, deps: ServiceDeps = {}): StoredApproval | null {
  return readExpiring(state, (sql) => byCaller(sql, b), deps);
}

/** Open approvals of the owner, oldest first (due ones are expired first). */
export function listPending(state: UserState, deps: ServiceDeps = {}): StoredApproval[] {
  const fx = effects();
  const now = state.now();
  const rows = state.storage.transactionSync(() => {
    expireDueInTx(state, now, fx);
    return state.storage.sql
      .exec<SqlRow>("SELECT * FROM approval WHERE state = 'pending' ORDER BY createdAt, approvalId")
      .toArray()
      .map(fromSql);
  });
  publish(state, fx, deps);
  return rows;
}

const MAX_WAIT_ROUNDS = 8;

/**
 * `getApproval` (§4.2): the caller's approval state, long-polling up to
 * `waitMs` (≤ 25 s) while it is pending. Every answer comes from a fresh
 * read with the expiry check; the wait only decides when to read.
 */
export async function getApproval(
  state: UserState,
  a: CallerBinding & { approvalId: string; waitMs?: number },
  deps: ServiceDeps = {},
): Promise<GetApprovalResult> {
  let rec = getForCaller(state, a, deps);
  if (rec === null) return { status: "not_found" };
  const deadline = state.now() + clampWait(a.waitMs);
  for (let round = 0; rec.state === "pending" && round < MAX_WAIT_ROUNDS; round++) {
    const left = deadline - state.now();
    if (left <= 0) break;
    const end = await waitForChange(state, rec.approvalId, left, rec.expiresAt);
    rec = getForCaller(state, a, deps);
    if (rec === null) return { status: "not_found" };
    if (end === "timeout") break;
  }
  return { status: rec.state, expiresAt: new Date(rec.expiresAt).toISOString() };
}

/** Open approvals and the earliest expiry among them (for the limits check). */
export function openStats(sql: SqlStorage, now: number): { count: number; nextExpiresAt: number | null } {
  ensureSchema(sql);
  const r = sql
    .exec<{ n: number; m: number | null }>("SELECT COUNT(*) AS n, MIN(expiresAt) AS m FROM approval WHERE state = 'pending' AND expiresAt > ?", now)
    .one();
  return { count: r.n, nextExpiresAt: r.m };
}

/** The open (pending, unexpired) approval with this stored idempotency key, if any. */
export function findOpenByIdempotency(sql: SqlStorage, key: string, now: number): StoredApproval | null {
  ensureSchema(sql);
  const r = sql
    .exec<SqlRow>(
      "SELECT * FROM approval WHERE idempotencyKey = ? AND state = 'pending' AND expiresAt > ? ORDER BY createdAt LIMIT 1",
      key,
      now,
    )
    .toArray()[0];
  return r === undefined ? null : fromSql(r);
}

// ---------------------------------------------------------------------------
// Caller and owner transitions

/** `cancelApproval` (§4.2): the creator session only, pending only; answers the state after the call. */
export function cancel(
  state: UserState,
  b: CallerBinding & { approvalId: string },
  deps: ServiceDeps = {},
): { status: ApprovalState | "not_found" } {
  const fx = effects();
  const now = state.now();
  const status = state.storage.transactionSync((): ApprovalState | "not_found" => {
    const sql = state.storage.sql;
    const found = byCaller(sql, b);
    if (found === null) return "not_found";
    const a = expireIfDueInTx(state, found, now, fx);
    if (a.state !== "pending") return a.state;
    if (!transition(sql, a.approvalId, "cancelled", now)) return rowById(sql, a.approvalId)?.state ?? "not_found";
    recordApprovalEvent(sql, state.who, { ...a, state: "cancelled", decidedAt: now }, "cancelled", now, fx);
    return "cancelled";
  });
  publish(state, fx, deps);
  return { status };
}

const FAIL_REASON = /^[a-z][a-z0-9_-]{0,63}$/;

/**
 * Fails every pending approval (deprovision, policy removed, provider
 * unregistered, §5.2); a due one is expired instead. Returns how many failed.
 */
export function failAll(state: UserState, reason: string, deps: ServiceDeps = {}): number {
  if (typeof reason !== "string" || !FAIL_REASON.test(reason)) throw refusal("invalid_request");
  const fx = effects();
  const now = state.now();
  const n = state.storage.transactionSync(() => {
    const sql = state.storage.sql;
    ensureSchema(sql);
    expireDueInTx(state, now, fx);
    const open = sql.exec<SqlRow>("SELECT * FROM approval WHERE state = 'pending' ORDER BY createdAt").toArray().map(fromSql);
    let failed = 0;
    for (const a of open) {
      if (!transition(sql, a.approvalId, "failed", now)) continue;
      recordApprovalEvent(sql, state.who, { ...a, state: "failed", decidedAt: now }, "failed", now, fx, { detail: reason });
      failed++;
    }
    return failed;
  });
  publish(state, fx, deps);
  return n;
}

// ---------------------------------------------------------------------------
// Alarm support

/**
 * The next time approvals need the alarm: the earliest pending expiry, or
 * the earliest terminal row's tidy time under `retentionMs`. With the
 * retention unknown (`null`, a config failure) only pending expiries count,
 * so an untidyable row never pulls the alarm forward.
 */
export function nextDeadline(sql: SqlStorage, retentionMs: number | null): number | null {
  ensureSchema(sql);
  const r = sql
    .exec<{ p: number | null; t: number | null }>(
      `SELECT (SELECT MIN(expiresAt) FROM approval WHERE state = 'pending') AS p,
              (SELECT MIN(decidedAt) FROM approval WHERE state <> 'pending') AS t`,
    )
    .one();
  const tidyAt = r.t !== null && validRetention(retentionMs) ? r.t + retentionMs : null;
  const xs = [r.p, tidyAt].filter((x): x is number => x !== null);
  return xs.length === 0 ? null : Math.min(...xs);
}

function validRetention(ms: unknown): ms is number {
  return Number.isSafeInteger(ms) && (ms as number) > 0;
}

/** The shortest retention `tidy` accepts: the longest reusable grant plus one day (defence in depth; the parser enforces it too). */
const MIN_TIDY_RETENTION_MS = MAX_REUSE_SECONDS * 1000 + 86_400_000;

/**
 * Deletes terminal rows `retentionMs` after their transition, release
 * columns and all; returns their ids. A retention that is not a whole number of milliseconds at least
 * `MIN_TIDY_RETENTION_MS` deletes nothing and throws `registry_mismatch` (a
 * config failure), so no approval row is removed while a grant it issued can
 * still be redeemed.
 */
export function tidy(sql: SqlStorage, now: number, retentionMs: number): string[] {
  if (!validRetention(retentionMs) || retentionMs < MIN_TIDY_RETENTION_MS) throw refusal("registry_mismatch");
  ensureSchema(sql);
  return sql
    .exec<{ approvalId: string }>(
      "DELETE FROM approval WHERE state <> 'pending' AND decidedAt IS NOT NULL AND decidedAt + ? <= ? RETURNING approvalId",
      retentionMs,
      now,
    )
    .toArray()
    .map((r) => r.approvalId);
}

// ---------------------------------------------------------------------------
// Views and canonical digests (Q10)

/**
 * The owner's view: the record without the stored idempotency key, policy
 * snapshot and release columns. `onceGrantSeconds` is the life a `once`
 * grant from it gets (`onceLifeMsOf`, as the decide transition mints it),
 * so a legacy release approval whose window is under 300 s shows that
 * window. A release approval's view carries `release`: its window and its
 * plain vault entry (null on an approval stored without one), for the page.
 */
export function toView(a: StoredApproval): ApprovalView {
  const { idempotencyKey: _k, policy, release, releaseEntry, ...view } = a;
  const out: ApprovalView = { ...view, onceGrantSeconds: onceLifeMsOf(policy.onceGrantSeconds, release?.windowMs) / 1000 };
  if (release !== undefined) {
    out.release = { ref: releaseEntry?.ref ?? null, version: releaseEntry?.version ?? null, windowSeconds: release.windowMs / 1000 };
  }
  return out;
}

/** Q10: hex(SHA-256(LP("papers-please-idem-v1") ‖ LP(deployment) ‖ LP(principal) ‖ LP(requestDigest) ‖ LP(displayDigest) ‖ LP(sessionRef))). */
export function idempotencyKeyOf(p: {
  deployment: string;
  principal: string;
  requestDigest: string;
  displayDigest: string;
  sessionRef: string;
}): Promise<string> {
  return sha256Hex(lp(IDEMPOTENCY_DOMAIN), lp(p.deployment), lp(p.principal), lp(p.requestDigest), lp(p.displayDigest), lp(p.sessionRef));
}

/**
 * Q10's `displaySnapshotDigest`: SHA-256 over LP("papers-please-snapshot-v1")
 * ‖ LP(displayDigest) ‖ LP(tenant) ‖ LP(deployment) ‖ LP(provider) ‖
 * LP(capability) ‖ LP(targetKind) ‖ LP(targetValue) ‖ LP(sessionRef) ‖
 * OPT(clientLabel) ‖ OPT(reason) ‖ LP(tier) ‖ LP(grantSpecJson) ‖
 * LP(createdAt) ‖ LP(expiresAt). `tier`, `createdAt` and `expiresAt` (ms) are
 * decimal strings; `grantSpecJson` is the canonical JSON of the stored
 * `GrantSpec` (`{"mode":"once"}` or `{"mode":"reusable","reuseSeconds":n}`).
 */
export function displaySnapshotDigestOf(p: {
  displayDigest: string;
  tenant: string;
  deployment: string;
  provider: string;
  capability: string;
  targetKind: string;
  targetValue: string;
  sessionRef: string;
  clientLabel: string | null;
  reason: string | null;
  tier: number;
  grantSpec: GrantSpec;
  createdAt: number;
  expiresAt: number;
}): Promise<string> {
  return sha256Hex(
    lp(SNAPSHOT_DOMAIN),
    lp(p.displayDigest),
    lp(p.tenant),
    lp(p.deployment),
    lp(p.provider),
    lp(p.capability),
    lp(p.targetKind),
    lp(p.targetValue),
    lp(p.sessionRef),
    opt(p.clientLabel ?? undefined),
    opt(p.reason ?? undefined),
    lp(String(p.tier)),
    lp(canonicalJson(p.grantSpec)),
    lp(String(p.createdAt)),
    lp(String(p.expiresAt)),
  );
}

// ---------------------------------------------------------------------------
// The D35 device columns (D35, D47, D64)

/** The D35 columns of a device approval, as read back. */
export interface DeviceColumns {
  deviceId: string;
  /** In name byte order, each `{ name, ref, version?, field }` (D8). */
  entries: DeviceReleaseEntry[];
  recipientKey: string;
  contextState: ContextState;
  /** D65; a device row without it is damaged. */
  scriptState: ScriptState;
}

interface DeviceColumnRow extends Record<string, SqlStorageValue> {
  deployment: string;
  deviceId: string | null;
  deviceEntries: string | null;
  recipientKey: string | null;
  contextState: string | null;
  scriptState: string | null;
}

/**
 * The D35 columns of `approvalId` when it is a device approval (D47:
 * `deviceId IS NOT NULL` and `deployment = "pp-device"`), else null. A row
 * with a half-set or unreadable device part, or a `deviceId` under another
 * deployment, is damaged and throws `unavailable` (fail closed).
 * Synchronous: usable inside a transaction.
 */
export function deviceColumnsOf(sql: SqlStorage, approvalId: string): DeviceColumns | null {
  ensureUserSchema(sql);
  const r = sql
    .exec<DeviceColumnRow>("SELECT deployment, deviceId, deviceEntries, recipientKey, contextState, scriptState FROM approval WHERE approvalId = ?", approvalId)
    .toArray()[0];
  if (r === undefined) return null;
  const set = [r.deviceId, r.deviceEntries, r.recipientKey, r.contextState, r.scriptState].filter((x) => x !== null).length;
  if (set === 0) return null;
  if (set !== 5 || r.deployment !== PP_DEPLOYMENT || typeof r.deviceId !== "string" || !isDeviceId(r.deviceId)) throw refusal("unavailable");
  if (!(CONTEXT_STATES as readonly string[]).includes(r.contextState as string)) throw refusal("unavailable");
  if (!isScriptState(r.scriptState)) throw refusal("unavailable");
  let entries: unknown;
  try {
    entries = JSON.parse(r.deviceEntries as string);
  } catch {
    throw refusal("unavailable");
  }
  if (!Array.isArray(entries) || entries.length === 0) throw refusal("unavailable");
  // each entry an object with a non-empty string ref: the limits key on it (D64, review N2)
  for (const e of entries) {
    if (typeof e !== "object" || e === null || typeof (e as { ref?: unknown }).ref !== "string" || (e as { ref: string }).ref.length === 0) throw refusal("unavailable");
  }
  return { deviceId: r.deviceId as string, entries: entries as DeviceReleaseEntry[], recipientKey: r.recipientKey as string, contextState: r.contextState as ContextState, scriptState: r.scriptState };
}

/**
 * Writes the D35 columns of a just-inserted device approval. Synchronous:
 * `createApprovalFor` calls it inside the create transaction, after
 * `insertApproval` and before `storeDeviceBinding`.
 */
export function writeDeviceColumns(sql: SqlStorage, approvalId: string, cols: DeviceColumns): void {
  sql.exec(
    "UPDATE approval SET deviceId = ?, deviceEntries = ?, recipientKey = ?, contextState = ?, scriptState = ? WHERE approvalId = ?",
    cols.deviceId,
    JSON.stringify(cols.entries),
    cols.recipientKey,
    cols.contextState,
    cols.scriptState,
    approvalId,
  );
}

/** The other pending `pp-device` approvals of `deviceId`, leaving out `exceptId` (D64). Synchronous. */
export function pendingDeviceApprovalIds(sql: SqlStorage, deviceId: string, exceptId: string): string[] {
  ensureApprovalDeviceIndex(sql);
  return sql
    .exec<{ approvalId: string }>("SELECT approvalId FROM approval WHERE deviceId = ? AND deployment = 'pp-device' AND state = 'pending' AND approvalId != ?", deviceId, exceptId)
    .toArray()
    .map((r) => r.approvalId);
}

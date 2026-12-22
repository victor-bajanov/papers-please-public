// SPDX-License-Identifier: BUSL-1.1
/**
 * The tenant audit chain (§5.9 sink 2, Q16, Q17). `TenantDO.audit` is an
 * append-only table; each row's `prevHash` is
 *
 *   hex(SHA-256(LP(previous row's prevHash, or AUDIT_GENESIS) ‖ LP(canonicalJson(row content))))
 *
 * where the content is every stored column except `prevHash` (seq included),
 * so deleting, editing, renumbering or reordering a row inside the object
 * breaks the chain at that row or the next (`verifyChain`). Truncating the
 * tail is not detectable from inside the object; that is inherent to a chain
 * with no external anchor.
 *
 * Appending is synchronous (`sha256HexSync` in util/lp.ts; WebCrypto has no
 * synchronous digest) so that other tenant stores can append their event in
 * the same `transactionSync` as the change it records. Rows forwarded from a
 * UserDO outbox carry `userId` and `sourceSeq`; `(source = "user:<userId>",
 * sourceSeq)` is unique, so a retried forward stores one row (Q17).
 *
 * The tenant column comes from the object's own state, never from the row.
 */
import { AUDIT_EVENTS, auditLine, type AuditEvent } from "../audit/log-line";
import { concatBytes, utf8 } from "../util/bytes";
import { refusal } from "../util/errors";
import { isId } from "../util/ids";
import { lp, sha256HexSync } from "../util/lp";
import type { TenantState } from "./state";

/** The `prevHash` input of the first row. */
export const AUDIT_GENESIS = "papers-please-audit-v1";

/** Default and maximum page size of `readAudit`. */
export const AUDIT_PAGE_DEFAULT = 100;
export const AUDIT_PAGE_MAX = 500;

/** Upper bound on a stored text field (UTF-16 units); longer input is refused. */
const TEXT_MAX = 1024;
/** Upper bound on a stored display snapshot (canonical JSON, UTF-16 units). */
const SNAPSHOT_MAX = 64 * 1024;
/** Reason bound (§4.2: ≤500). */
const REASON_MAX = 500;

export interface AuditActor {
  issuer?: string;
  subject?: string;
  email?: string;
  credentialRef?: string;
  /** Client address cut to /64 (IPv6) or /32 (IPv4) by the caller. */
  ip?: string;
}

/** What a caller appends. Absent fields are stored as NULL. */
export interface AuditRowInput {
  event: AuditEvent;
  /** Milliseconds since the epoch; defaults to `state.now()`. */
  ts?: number;
  userId?: string;
  actor?: AuditActor;
  approvalRef?: string;
  deployment?: string;
  capability?: string;
  targetKey?: string;
  sessionRef?: string;
  tier?: number;
  policyVersion?: number;
  state?: string;
  /** Stored as canonical JSON. */
  displaySnapshot?: unknown;
  reason?: string;
  /** The UserDO outbox seq (Q17); requires `userId`. */
  sourceSeq?: number;
}

export interface AuditRow {
  seq: number;
  ts: number;
  tenant: string;
  userId: string | null;
  actor: AuditActor | null;
  event: string;
  approvalRef: string | null;
  deployment: string | null;
  capability: string | null;
  targetKey: string | null;
  sessionRef: string | null;
  tier: number | null;
  policyVersion: number | null;
  state: string | null;
  /** Canonical JSON text. Absent from an admin read (Q16). */
  displaySnapshot?: string | null;
  /** Absent from an admin read (Q16). */
  reason?: string | null;
  /**
   * Admin read only: the one fact derived from `displaySnapshot`, whether its top-level `masking` is `"off"` (an
   * unmasked pp release or standing use, SEC L1). A fixed flag, never snapshot text. Absent from the full read.
   */
  unmasked?: boolean;
  /** `"tenant"` for rows written by the tenant object, `"user:<userId>"` for forwarded rows. */
  source: string;
  sourceSeq: number | null;
  prevHash: string;
}

export interface ReadAuditArgs {
  /** Return rows with `seq > after`. */
  after: number;
  limit: number;
  redactForAdmin: boolean;
}

export interface AuditPage {
  rows: AuditRow[];
  /** Pass as `after` for the next page; null when this page is the last. */
  next: number | null;
}

export type VerifyResult = { ok: true; count: number } | { ok: false; atSeq: number };

export interface AuditChainRpc {
  appendAudit(row: AuditRowInput): Promise<{ seq: number; duplicate: boolean }>;
  readAudit(args: ReadAuditArgs): Promise<AuditPage>;
  verifyChain(): Promise<VerifyResult>;
  verifyChainPage(args?: { after?: ChainCheckpoint; limit?: number }): Promise<VerifyPageResult>;
}

// ---------------------------------------------------------------------------
// Canonical JSON: object keys sorted (by UTF-16 code units) at every depth,
// `undefined` members dropped, non-finite numbers and non-plain values
// refused, and nesting deeper than CANONICAL_JSON_MAX_DEPTH refused before
// it can exhaust the stack.

export const CANONICAL_JSON_MAX_DEPTH = 32;

export function canonicalJson(value: unknown): string {
  const enc = (v: unknown, depth: number): string => {
    if (v === null) return "null";
    switch (typeof v) {
      case "string":
      case "boolean":
        return JSON.stringify(v);
      case "number":
        if (!Number.isFinite(v)) throw refusal("invalid_request");
        return JSON.stringify(v);
      case "object": {
        if (depth >= CANONICAL_JSON_MAX_DEPTH) throw refusal("invalid_request");
        if (Array.isArray(v)) return `[${v.map((x) => (x === undefined ? "null" : enc(x, depth + 1))).join(",")}]`;
        const proto = Object.getPrototypeOf(v);
        if (proto !== Object.prototype && proto !== null) throw refusal("invalid_request");
        const keys = Object.keys(v as object)
          .filter((k) => (v as Record<string, unknown>)[k] !== undefined)
          .sort();
        return `{${keys.map((k) => `${JSON.stringify(k)}:${enc((v as Record<string, unknown>)[k], depth + 1)}`).join(",")}}`;
      }
      default:
        throw refusal("invalid_request");
    }
  };
  return enc(value, 0);
}

// ---------------------------------------------------------------------------

function ensureSchema(storage: DurableObjectStorage): void {
  storage.sql.exec(`CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    tenant TEXT NOT NULL,
    userId TEXT,
    actor TEXT,
    event TEXT NOT NULL,
    approvalRef TEXT,
    deployment TEXT,
    capability TEXT,
    targetKey TEXT,
    sessionRef TEXT,
    tier INTEGER,
    policyVersion INTEGER,
    state TEXT,
    displaySnapshot TEXT,
    reason TEXT,
    source TEXT NOT NULL,
    sourceSeq INTEGER,
    prevHash TEXT NOT NULL
  )`);
  storage.sql.exec("CREATE UNIQUE INDEX IF NOT EXISTS audit_source ON audit (source, sourceSeq)");
}

const EVENTS: ReadonlySet<string> = new Set(AUDIT_EVENTS);

/** Lone surrogates: SQLite would store them as U+FFFD while the hash saw the escape, breaking the chain. */
const LONE_SURROGATE = /\p{Cs}/u;

function optText(v: unknown, max = TEXT_MAX): string | null {
  if (v === undefined || v === null) return null;
  if (typeof v !== "string" || v.length > max || LONE_SURROGATE.test(v)) throw refusal("invalid_request");
  return v;
}

function optInt(v: unknown): number | null {
  if (v === undefined || v === null) return null;
  if (!Number.isSafeInteger(v) || (v as number) < 0) throw refusal("invalid_request");
  return v as number;
}

const ACTOR_KEYS = ["issuer", "subject", "email", "credentialRef", "ip"] as const;

function normaliseActor(v: unknown): AuditActor | null {
  if (v === undefined || v === null) return null;
  if (typeof v !== "object" || Array.isArray(v)) throw refusal("invalid_request");
  const out: AuditActor = {};
  for (const k of ACTOR_KEYS) {
    const x = optText((v as Record<string, unknown>)[k]);
    if (x !== null) out[k] = x;
  }
  return out;
}

type RowContent = Omit<AuditRow, "prevHash">;

/** Validates and normalises `input` into the stored content (seq and source filled by the caller). */
function contentOf(state: TenantState, input: AuditRowInput): Omit<RowContent, "seq"> {
  if (input === null || typeof input !== "object") throw refusal("invalid_request");
  if (typeof input.event !== "string" || !EVENTS.has(input.event)) throw refusal("invalid_request");
  const userId = optText(input.userId);
  if (userId !== null && !isId(userId)) throw refusal("invalid_request");
  const sourceSeq = optInt(input.sourceSeq);
  if (sourceSeq !== null && userId === null) throw refusal("invalid_request");
  const ts = input.ts === undefined ? state.now() : optInt(input.ts);
  if (ts === null) throw refusal("invalid_request");
  let displaySnapshot: string | null = null;
  if (input.displaySnapshot !== undefined && input.displaySnapshot !== null) {
    displaySnapshot = canonicalJson(input.displaySnapshot);
    if (displaySnapshot.length > SNAPSHOT_MAX) throw refusal("invalid_request");
  }
  return {
    ts,
    tenant: state.tenant,
    userId,
    actor: normaliseActor(input.actor),
    event: input.event,
    approvalRef: optText(input.approvalRef),
    deployment: optText(input.deployment),
    capability: optText(input.capability),
    targetKey: optText(input.targetKey),
    sessionRef: optText(input.sessionRef),
    tier: optInt(input.tier),
    policyVersion: optInt(input.policyVersion),
    state: optText(input.state),
    displaySnapshot,
    reason: optText(input.reason, REASON_MAX),
    source: sourceSeq === null ? "tenant" : `user:${userId}`,
    sourceSeq,
  };
}

function chainHash(prev: string, content: RowContent): string {
  return sha256HexSync(concatBytes(lp(prev), lp(utf8(canonicalJson(content)))));
}

/**
 * Appends one row, synchronously; safe to call inside the caller's
 * `transactionSync`. A repeated `(userId, sourceSeq)` returns the stored
 * row's seq with `duplicate: true` and writes nothing. Also writes the
 * row's `AUDIT` log line (sink 1) through `waitUntil` once per new row,
 * unless the caller says it already wrote it (Q17: the UserDO writes the
 * line at the transition). The line carries `chainRef = ref12(prevHash)` of
 * the new row, so the log stream anchors the chain (truncation or a rewrite
 * inside the object no longer matches the logged refs).
 */
export function appendAudit(
  state: TenantState,
  input: AuditRowInput,
  opts: { logLine?: boolean } = {},
): { seq: number; duplicate: boolean } {
  ensureSchema(state.storage);
  const content = contentOf(state, input);
  const sql = state.storage.sql;
  const result = state.storage.transactionSync((): { seq: number; duplicate: boolean; prevHash: string | null } => {
    if (content.sourceSeq !== null) {
      const dup = sql
        .exec<{ seq: number }>("SELECT seq FROM audit WHERE source = ? AND sourceSeq = ?", content.source, content.sourceSeq)
        .toArray()[0];
      if (dup) return { seq: dup.seq, duplicate: true, prevHash: null };
    }
    const tail = sql.exec<{ seq: number; prevHash: string }>("SELECT seq, prevHash FROM audit ORDER BY seq DESC LIMIT 1").toArray()[0];
    const seq = (tail?.seq ?? 0) + 1;
    const row: RowContent = { seq, ...content };
    const prevHash = chainHash(tail?.prevHash ?? AUDIT_GENESIS, row);
    sql.exec(
      `INSERT INTO audit (seq, ts, tenant, userId, actor, event, approvalRef, deployment, capability, targetKey, sessionRef,
        tier, policyVersion, state, displaySnapshot, reason, source, sourceSeq, prevHash)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      seq,
      row.ts,
      row.tenant,
      row.userId,
      row.actor === null ? null : canonicalJson(row.actor),
      row.event,
      row.approvalRef,
      row.deployment,
      row.capability,
      row.targetKey,
      row.sessionRef,
      row.tier,
      row.policyVersion,
      row.state,
      row.displaySnapshot ?? null,
      row.reason ?? null,
      row.source,
      row.sourceSeq,
      prevHash,
    );
    return { seq, duplicate: false, prevHash };
  });
  if (!result.duplicate && opts.logLine !== false && content.sourceSeq === null) {
    // the log line carries digests only (log-line.ts allow-list); never the snapshot, reason or actor
    state.waitUntil(
      auditLine(
        state.env,
        {
          event: input.event,
          tenant: state.tenant,
          ...(content.userId !== null ? { userId: content.userId } : {}),
          ...(content.capability !== null ? { capability: content.capability } : {}),
          ...(content.sessionRef !== null ? { sessionRef: content.sessionRef } : {}),
          ...(content.policyVersion !== null ? { policyVersion: content.policyVersion } : {}),
          ...(result.prevHash !== null ? { chainHash: result.prevHash } : {}),
        },
        content.ts,
      ),
    );
  }
  return { seq: result.seq, duplicate: result.duplicate };
}

/** A stored row as the redacted read returns it: every column but `displaySnapshot` and `reason`, plus the derived `unmasked`. */
interface RedactedStoredRow {
  seq: number;
  ts: number;
  tenant: string;
  userId: string | null;
  actor: string | null;
  event: string;
  approvalRef: string | null;
  deployment: string | null;
  capability: string | null;
  targetKey: string | null;
  sessionRef: string | null;
  tier: number | null;
  policyVersion: number | null;
  state: string | null;
  source: string;
  sourceSeq: number | null;
  prevHash: string;
  [k: string]: SqlStorageValue;
}

interface UnmaskedFlag {
  /** 1 when the snapshot's top-level `masking` is `"off"`, else 0 (see `AUDIT_UNMASKED_SQL`). */
  unmasked: number;
}

interface StoredRow extends RedactedStoredRow {
  displaySnapshot: string | null;
  reason: string | null;
}

/** The full page read of `readAudit` (`redactForAdmin: false`): every column. */
export const READ_AUDIT_SQL = "SELECT * FROM audit WHERE seq > ? ORDER BY seq LIMIT ?";

/**
 * The one value the admin read derives from `displaySnapshot` (SEC L1): 1 when it is JSON whose top-level `masking` is
 * exactly `"off"`, else 0. Only the server writes that member (an unmasked pp decision or standing use); request
 * content sits under other keys, and no snapshot text leaves the statement.
 */
export const AUDIT_UNMASKED_SQL = "CASE WHEN json_valid(displaySnapshot) THEN json_extract(displaySnapshot, '$.masking') IS 'off' ELSE 0 END AS unmasked";

/**
 * The admin page read (Q16): every `audit` column except `displaySnapshot` and `reason`, so the redacted text is never
 * returned, plus the derived `unmasked` flag. A fixed list; a new column must be added here by hand (the test compares
 * it with the table).
 */
export const READ_AUDIT_REDACTED_SQL = `SELECT seq, ts, tenant, userId, actor, event, approvalRef, deployment, capability, targetKey, sessionRef, tier, policyVersion, state, source, sourceSeq, prevHash, ${AUDIT_UNMASKED_SQL} FROM audit WHERE seq > ? ORDER BY seq LIMIT ?`;

/** The API row of `r`; with `redact`, `displaySnapshot` and `reason` are left out (not set to null) and `unmasked` is set. */
function rowOf(r: StoredRow): AuditRow;
function rowOf(r: RedactedStoredRow & UnmaskedFlag, redact: true): AuditRow;
function rowOf(r: StoredRow | (RedactedStoredRow & UnmaskedFlag), redact = false): AuditRow {
  const text = redact
    ? { unmasked: (r as RedactedStoredRow & UnmaskedFlag).unmasked === 1 }
    : { displaySnapshot: (r as StoredRow).displaySnapshot, reason: (r as StoredRow).reason };
  return {
    seq: r.seq,
    ts: r.ts,
    tenant: r.tenant,
    userId: r.userId,
    actor: r.actor === null ? null : (JSON.parse(r.actor) as AuditActor),
    event: r.event,
    approvalRef: r.approvalRef,
    deployment: r.deployment,
    capability: r.capability,
    targetKey: r.targetKey,
    sessionRef: r.sessionRef,
    tier: r.tier,
    policyVersion: r.policyVersion,
    state: r.state,
    ...text,
    source: r.source,
    sourceSeq: r.sourceSeq,
    prevHash: r.prevHash,
  };
}

/** Rows with `seq > after`, oldest first. An admin read omits `displaySnapshot` and `reason` (Q16). */
export function readAudit(state: TenantState, args: ReadAuditArgs): AuditPage {
  ensureSchema(state.storage);
  const after = Number.isSafeInteger(args?.after) && args.after > 0 ? args.after : 0;
  const limit = Number.isSafeInteger(args?.limit) && args.limit > 0 ? Math.min(args.limit, AUDIT_PAGE_MAX) : AUDIT_PAGE_DEFAULT;
  const redact = args?.redactForAdmin !== false;
  const stored = redact
    ? state.storage.sql.exec<RedactedStoredRow & UnmaskedFlag>(READ_AUDIT_REDACTED_SQL, after, limit + 1).toArray()
    : state.storage.sql.exec<StoredRow>(READ_AUDIT_SQL, after, limit + 1).toArray();
  const more = stored.length > limit;
  const rows = stored.slice(0, limit).map((r) => (redact ? rowOf(r as RedactedStoredRow & UnmaskedFlag, true) : rowOf(r as StoredRow)));
  return { rows, next: more ? rows[rows.length - 1]!.seq : null };
}

export interface ChainCheckpoint {
  seq: number;
  prevHash: string;
}

export type VerifyPageResult = { ok: true; checked: number; checkpoint: ChainCheckpoint; done: boolean } | { ok: false; atSeq: number };

/** Default and maximum rows per `verifyChainPage` call (rows may carry 64 KiB snapshots). */
export const VERIFY_PAGE_DEFAULT = 200;
export const VERIFY_PAGE_MAX = 1000;

/**
 * Verifies up to `limit` rows after `after` (default: the genesis, seq 0).
 * Pass the returned `checkpoint` to continue. A forged checkpoint fails at
 * the next row. seq must continue `after.seq + 1, + 2, ...`.
 */
export function verifyChainPage(state: TenantState, args: { after?: ChainCheckpoint; limit?: number } = {}): VerifyPageResult {
  ensureSchema(state.storage);
  const start = args.after ?? { seq: 0, prevHash: AUDIT_GENESIS };
  if (!Number.isSafeInteger(start.seq) || start.seq < 0 || typeof start.prevHash !== "string") throw refusal("invalid_request");
  const want = args.limit;
  const limit = want !== undefined && Number.isSafeInteger(want) && want > 0 ? Math.min(want, VERIFY_PAGE_MAX) : VERIFY_PAGE_DEFAULT;
  const stored = state.storage.sql
    .exec<StoredRow>("SELECT * FROM audit WHERE seq > ? ORDER BY seq LIMIT ?", start.seq, limit + 1)
    .toArray();
  let prev = start.prevHash;
  let expected = start.seq + 1;
  let checked = 0;
  for (const r of stored.slice(0, limit)) {
    const { prevHash, ...content } = rowOf(r);
    if (r.seq !== expected || chainHash(prev, content) !== prevHash) return { ok: false, atSeq: r.seq };
    prev = prevHash;
    expected++;
    checked++;
  }
  return { ok: true, checked, checkpoint: { seq: expected - 1, prevHash: prev }, done: stored.length <= limit };
}

/** Recomputes the whole chain, page by page; seq must run 1, 2, 3, ... (local use; RPC callers page). */
export function verifyChain(state: TenantState): VerifyResult {
  let after: ChainCheckpoint | undefined;
  let count = 0;
  for (;;) {
    const page = verifyChainPage(state, after === undefined ? {} : { after });
    if (!page.ok) return page;
    count += page.checked;
    if (page.done) return { ok: true, count };
    after = page.checkpoint;
  }
}

export function auditChainRpc(state: TenantState): AuditChainRpc {
  return {
    // forwarded UserDO rows: the UserDO wrote the AUDIT line at the transition (Q17)
    appendAudit: async (row) => appendAudit(state, row, { logLine: false }),
    readAudit: async (args) => readAudit(state, args),
    verifyChain: async () => verifyChain(state),
    verifyChainPage: async (args) => verifyChainPage(state, args ?? {}),
  };
}

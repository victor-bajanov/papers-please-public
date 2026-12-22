// SPDX-License-Identifier: BUSL-1.1
/**
 * The UserDO's script review store (SR-D20, SR-D21, SR-D34; spec §5.7, §7).
 *
 * One `review` row per approval that is being reviewed, was reviewed, or was
 * out of the review's scope (SR-D28), and one `review_content` row per sent
 * file (its content, keyed by the file's index in the row's file list). The
 * intent itself is the approval's `reason` (SR-D2); the row keeps only its
 * `intentDigest`.
 *
 * What is kept, and for how long:
 * - **Facts** (kind, state, status, why, accuracy, dangerous, reason codes,
 *   model, prompt version, cache hit, `intentDigest`, the file list with
 *   paths, roles, kinds and hashes, the inline argv indices, input bytes,
 *   device, standing hold, times): kept with the row.
 * - **Text** (the model's `description`, reasons and `remoteSeen`; the
 *   request's unresolved and remote lists, SR-D34; every file content; the
 *   approval's `reason`): purged by `purgeReviewContent` at
 *   `contentExpiresAt` (created + 30 days) once the approval is no longer
 *   pending. A pending approval is never touched.
 *
 * None of the text is ever put in an error, a log or an audit line here:
 * every refusal is a fixed code (`invalid_request`), and `reviewFactsOf`
 * builds the chain object from fixed vocabularies, refs and digests only
 * (invariant 5, I12).
 *
 * The `…InTx` writers run in the caller's transaction and open none.
 */
import { REVIEW_REASON_CODES, validateReviewResult, type ReviewReasonCode } from "@papers-please/contract";
import { type ReviewLineResult, type ReviewWhy } from "../audit/log-line";
import { ensureUserSchema } from "../storage/migrate";
import { refusal } from "../util/errors";

/** How long the review text and file contents are kept after the review row is created (SR-D20). */
export const REVIEW_RETENTION_MS = 30 * 86_400_000;

/** Most reviews one `purgeReviewContent` call purges (SR-D39). */
export const REVIEW_PURGE_BATCH = 200;

/** The danger and finding codes of spec §5.4 (C2's list): the only values a stored or chained reason code takes. */
export { REVIEW_REASON_CODES };
export type { ReviewReasonCode };

/** How a reviewed request was decided (spec §7, SR-D21): the `path` of the chain facts. */
export const REVIEW_PATHS = [
  "standing-decided",
  "standing-fell-back",
  "human-approved",
  "human-approved-red",
  "human-approved-dangerous",
  "human-declined",
] as const;
export type ReviewPath = (typeof REVIEW_PATHS)[number];

export type ReviewKind = "device" | "provider";
export type ReviewRowState = "reviewing" | "done" | "out-of-scope";
export type ReviewAccuracy = "matches" | "incomplete" | "contradicts";

/** A file record of the `review` wire member without its content (SR-D7): paths base64url, size a decimal string. */
export interface ReviewFileFact {
  path: string;
  real: string;
  role: "program" | "argument" | "import";
  size: string;
  x: boolean;
  kind: "text" | "binary";
  binding: "content" | "over" | "unreadable";
  /** Hex SHA-256, present iff `binding` is `content`. */
  sha256?: string;
}

/** A file record as stored: `path` and `real` read null once purged (SR-D39); role, kind, binding, size and hash stay. */
export type StoredReviewFile = Omit<ReviewFileFact, "path" | "real"> & { path: string | null; real: string | null };

/** An unresolved entry (SR-D7): the path base64url, `why` from SR-D6. Request content (SR-D34). */
export interface ReviewUnresolved {
  path: string;
  why: string;
}

/** A remote fetch finding (SR-D7): `file` base64url. Request content (SR-D34). */
export interface ReviewRemote {
  file: string;
  line: number;
  kind: string;
  target: string;
}

/** A sent file's content: `idx` is its index in `files`, which must be a `text` file bound by content. */
export interface ReviewContent {
  idx: number;
  content: Uint8Array;
}

/** What `insertReviewInTx` stores for a new review row. */
export interface NewReview {
  approvalId: string;
  kind: ReviewKind;
  /** `reviewing` (a review is due, with `deadline`) or `out-of-scope` (SR-D28: no review, no deadline). */
  state: "reviewing" | "out-of-scope";
  /** Hex SHA-256 of the intent's UTF-8 (`intentDigestOf`), or null when the request carried none. */
  intentDigest: string | null;
  files: readonly ReviewFileFact[];
  /** The argv indices of inline programs (SR-D7). */
  inline: readonly number[];
  unresolved: readonly ReviewUnresolved[];
  remote: readonly ReviewRemote[];
  contents: readonly ReviewContent[];
  /** The review's input size, counted by the byte budget (SR-D18). */
  inputBytes: number;
  deviceId: string | null;
  /** The standing row held back until the review completes (SR-D15), or null. */
  standingHold: string | null;
  /** When the alarm completes the review as `timeout` (SR-D15); null exactly when out of scope. */
  deadline: number | null;
  createdAt: number;
}

/** A model finding (spec §5.1). */
export interface ReviewReason {
  code: ReviewReasonCode;
  text: string;
}

/** A remote target the model saw (spec §5.1, SR-D37). */
export interface ReviewRemoteSeen {
  kind: string;
  target: string;
}

/** A review's result as `completeReviewInTx` takes it (spec §5.1 `ReviewResult`, SR-D9, SR-D12). */
export type ReviewOutcome =
  | {
      status: "reviewed";
      description: string;
      accuracy: ReviewAccuracy;
      dangerous: boolean;
      reasons: readonly ReviewReason[];
      remoteSeen: readonly ReviewRemoteSeen[];
      model: string;
      promptVersion: string;
      cacheHit: boolean;
    }
  | { status: "not-reviewed"; why: ReviewWhy };

/** A stored review, as `readReview` gives it. The text fields read null once purged. */
export interface ReviewRow {
  approvalId: string;
  kind: ReviewKind;
  state: ReviewRowState;
  status: "reviewed" | "not-reviewed" | null;
  why: ReviewWhy | null;
  accuracy: ReviewAccuracy | null;
  dangerous: boolean | null;
  reasonCodes: ReviewReasonCode[];
  description: string | null;
  reasons: ReviewReason[] | null;
  remoteSeen: ReviewRemoteSeen[] | null;
  model: string | null;
  promptVersion: string | null;
  cacheHit: boolean | null;
  /** The UserDO called the reviewer for this row (SR-D39): what the budget counts. */
  called: boolean;
  intentDigest: string | null;
  files: StoredReviewFile[];
  inline: number[];
  unresolved: ReviewUnresolved[] | null;
  remote: ReviewRemote[] | null;
  inputBytes: number;
  deviceId: string | null;
  standingHold: string | null;
  deadline: number | null;
  createdAt: number;
  completedAt: number | null;
  contentExpiresAt: number;
  purgedAt: number | null;
}

/** The chain facts of an approval's review (SR-D21): fixed vocabularies, codes, configured names and a digest. */
export interface ReviewFacts {
  review: {
    result: ReviewLineResult;
    dangerous: boolean;
    reasonCodes: ReviewReasonCode[];
    path?: ReviewPath;
    model?: string;
    promptVersion?: string;
    intentDigest?: string;
  };
}

// ---------------------------------------------------------------------------
// limits (SR-D7, spec §5.1)

const MAX_FILES = 288;
const MAX_INLINE = 16;
const MAX_UNRESOLVED = 64;
const MAX_REMOTE = 64;
const MAX_CONTENT_BYTES = 1_048_576;
/** The most `inputBytes` a row may record (SR-D37 caps the review input at 1 MiB; this is the storage bound, MINOR-1). */
export const MAX_REVIEW_INPUT_BYTES = 67_108_864;
/** The last millisecond a `Date` holds: a time past it could never be purged or leave a budget window (MINOR-4). */
const MAX_TIME = 8.64e15;
/** 4096 path bytes as unpadded base64url. */
const MAX_PATH_B64 = 5462;
const MAX_TARGET = 512;

const HEX64 = /^[0-9a-f]{64}$/;
const B64URL = /^[A-Za-z0-9_-]*$/;
const DECIMAL = /^(0|[1-9][0-9]{0,19})$/;
/** A configured model or prompt version name: it reaches the chain, so plain ASCII only. */
const NAME = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/;

const ROLES: ReadonlySet<string> = new Set(["program", "argument", "import"]);
const KINDS: ReadonlySet<string> = new Set(["text", "binary"]);
const BINDINGS: ReadonlySet<string> = new Set(["content", "over", "unreadable"]);
const ACCURACIES: ReadonlySet<string> = new Set(["matches", "incomplete", "contradicts"]);
const PATHS: ReadonlySet<string> = new Set(REVIEW_PATHS);

const bad = (): never => {
  throw refusal("invalid_request");
};

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isTime = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const isCount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const own = (o: Record<string, unknown>, k: string): unknown => (Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);

function list(v: unknown, max: number): unknown[] {
  if (!Array.isArray(v) || v.length > max) bad();
  return Array.from(v as unknown[]);
}

function b64(v: unknown): string {
  if (typeof v !== "string" || v.length > MAX_PATH_B64 || !B64URL.test(v)) bad();
  return v as string;
}

function fileFact(v: unknown): ReviewFileFact {
  if (!isRecord(v)) bad();
  const o = v as Record<string, unknown>;
  const role = own(o, "role");
  const kind = own(o, "kind");
  const binding = own(o, "binding");
  const size = own(o, "size");
  const x = own(o, "x");
  const sha256 = own(o, "sha256");
  if (typeof role !== "string" || !ROLES.has(role)) bad();
  if (typeof kind !== "string" || !KINDS.has(kind)) bad();
  if (typeof binding !== "string" || !BINDINGS.has(binding)) bad();
  if (typeof size !== "string" || !DECIMAL.test(size)) bad();
  if (typeof x !== "boolean") bad();
  const f: ReviewFileFact = {
    path: b64(own(o, "path")),
    real: b64(own(o, "real")),
    role: role as ReviewFileFact["role"],
    size: size as string,
    x: x as boolean,
    kind: kind as ReviewFileFact["kind"],
    binding: binding as ReviewFileFact["binding"],
  };
  if (binding === "content") {
    if (typeof sha256 !== "string" || !HEX64.test(sha256)) bad();
    f.sha256 = sha256 as string;
  } else if (sha256 !== undefined) bad();
  return f;
}

function unresolvedOf(v: unknown): ReviewUnresolved {
  if (!isRecord(v)) bad();
  const o = v as Record<string, unknown>;
  const why = own(o, "why");
  if (typeof why !== "string" || why.length === 0 || why.length > 16) bad();
  return { path: b64(own(o, "path")), why: why as string };
}

function remoteOf(v: unknown): ReviewRemote {
  if (!isRecord(v)) bad();
  const o = v as Record<string, unknown>;
  const line = own(o, "line");
  const kind = own(o, "kind");
  const target = own(o, "target");
  if (!isCount(line)) bad();
  if (typeof kind !== "string" || kind.length === 0 || kind.length > 32) bad();
  if (typeof target !== "string" || target.length > MAX_TARGET) bad();
  return { file: b64(own(o, "file")), line: line as number, kind: kind as string, target: target as string };
}

/** A fresh, checked copy of `r`, or throws `invalid_request`. */
function checkNew(r: NewReview): NewReview & { contents: ReviewContent[] } {
  if (!isRecord(r)) bad();
  const { approvalId, kind, state, intentDigest, deviceId, standingHold, deadline, createdAt, inputBytes } = r;
  if (typeof approvalId !== "string" || approvalId.length === 0 || approvalId.length > 128) bad();
  if (kind !== "device" && kind !== "provider") bad();
  if (state !== "reviewing" && state !== "out-of-scope") bad();
  if (intentDigest !== null && (typeof intentDigest !== "string" || !HEX64.test(intentDigest))) bad();
  if (deviceId !== null && (typeof deviceId !== "string" || deviceId.length === 0 || deviceId.length > 128)) bad();
  if (standingHold !== null && (typeof standingHold !== "string" || standingHold.length === 0 || standingHold.length > 128)) bad();
  // a device row always names its device (its per-device budget), a provider row never does (MINOR-3)
  if ((kind === "device") !== (deviceId !== null)) bad();
  if (!isTime(createdAt) || createdAt > MAX_TIME - REVIEW_RETENTION_MS) bad();
  if (!isCount(inputBytes) || inputBytes > MAX_REVIEW_INPUT_BYTES) bad();
  if (state === "reviewing" ? !isTime(deadline) || deadline > MAX_TIME : deadline !== null) bad();
  const files = list(r.files, MAX_FILES).map(fileFact);
  const inline = list(r.inline, MAX_INLINE).map((i) => {
    if (typeof i !== "number" || !Number.isSafeInteger(i) || i < 1) bad();
    return i as number;
  });
  const unresolved = list(r.unresolved, MAX_UNRESOLVED).map(unresolvedOf);
  const remote = list(r.remote, MAX_REMOTE).map(remoteOf);
  const seen = new Set<number>();
  let total = 0;
  const contents = list(r.contents, MAX_FILES).map((c) => {
    if (!isRecord(c)) bad();
    const idx = own(c as Record<string, unknown>, "idx");
    const content = own(c as Record<string, unknown>, "content");
    if (typeof idx !== "number" || !Number.isSafeInteger(idx) || idx < 0 || idx >= files.length || seen.has(idx)) bad();
    const f = files[idx as number]!;
    if (f.kind !== "text" || f.binding !== "content") bad();
    if (!(content instanceof Uint8Array)) bad();
    // the content is exactly the bound file (MINOR-10)
    if ((content as Uint8Array).byteLength !== Number(f.size)) bad();
    seen.add(idx as number);
    total += (content as Uint8Array).byteLength;
    if (total > MAX_CONTENT_BYTES) bad();
    return { idx: idx as number, content: content as Uint8Array };
  });
  return { approvalId, kind, state, intentDigest, files, inline, unresolved, remote, contents, inputBytes, deviceId, standingHold, deadline, createdAt };
}

/** Hex SHA-256 of `intent`'s UTF-8: the chain's `intentDigest` (SR-D21). */
export async function intentDigestOf(intent: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(intent));
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Inserts the review row of `r.approvalId` and its file contents, in the
 * caller's transaction. Everything is checked before anything is written; a
 * malformed record, or a second row for one approval, throws
 * `invalid_request` (a fixed code: nothing of the record is in it).
 */
export function insertReviewInTx(sql: SqlStorage, r: NewReview): void {
  ensureUserSchema(sql);
  const c = checkNew(r);
  if (sql.exec("SELECT 1 FROM review WHERE approvalId = ?", c.approvalId).toArray().length > 0) bad();
  sql.exec(
    `INSERT INTO review (approvalId, kind, state, intentDigest, filesJson, inlineJson, unresolvedJson, remoteJson, inputBytes,
       deviceId, standingHold, deadline, createdAt, contentExpiresAt)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    c.approvalId,
    c.kind,
    c.state,
    c.intentDigest,
    JSON.stringify(c.files),
    JSON.stringify(c.inline),
    JSON.stringify(c.unresolved),
    JSON.stringify(c.remote),
    c.inputBytes,
    c.deviceId,
    c.standingHold,
    c.deadline,
    c.createdAt,
    c.createdAt + REVIEW_RETENTION_MS,
  );
  for (const { idx, content } of c.contents) {
    // a fresh copy of exactly the view's bytes, whatever the view's class or its place in a larger buffer (MINOR-10)
    sql.exec("INSERT INTO review_content (approvalId, idx, content) VALUES (?, ?, ?)", c.approvalId, idx, new Uint8Array(content).buffer);
  }
}

type Stored =
  | { status: "reviewed"; accuracy: ReviewAccuracy; dangerous: boolean; codes: ReviewReasonCode[]; description: string; reasons: ReviewReason[]; remoteSeen: ReviewRemoteSeen[]; model: string; promptVersion: string; cacheHit: boolean }
  | { status: "not-reviewed"; why: ReviewWhy };

const MALFORMED: Stored = { status: "not-reviewed", why: "malformed" };

/** The distinct codes of `reasons`, in `REVIEW_REASON_CODES` order (MINOR-7): the chain carries each code once. */
const distinctCodes = (codes: Iterable<string>): ReviewReasonCode[] => {
  const set = new Set(codes);
  return REVIEW_REASON_CODES.filter((c) => set.has(c));
};

/**
 * The stored form of `o`, through C2's `validateReviewResult` (SR-D37 as
 * amended): anything it refuses is `malformed`. Never throws.
 */
function storedOutcome(o: unknown): Stored {
  try {
    const check = validateReviewResult(o);
    if (!check.ok) return MALFORMED;
    const r = check.result;
    if (r.status === "not-reviewed") return { status: "not-reviewed", why: r.why };
    return {
      status: "reviewed",
      accuracy: r.accuracy,
      dangerous: r.dangerous,
      codes: distinctCodes(r.reasons.map((x) => x.code)),
      description: r.description,
      reasons: r.reasons.map((x) => ({ code: x.code, text: x.text })),
      remoteSeen: r.remoteSeen.map((x) => ({ kind: x.kind, target: x.target })),
      model: r.model,
      promptVersion: r.promptVersion,
      cacheHit: r.cacheHit,
    };
  } catch {
    return MALFORMED;
  }
}

/**
 * Stores `outcome` as the result of `approvalId`'s review, in the caller's
 * transaction, and answers whether it did: only a `reviewing` row is
 * completed, so a second completion (the Worker's answer after the alarm's
 * timeout, or the other way round) is ignored and answers false, as is one
 * for an out-of-scope or unknown row. An outcome outside spec §5.1's shapes
 * and vocabularies, or that C2's validator would refuse (SR-D37), is stored
 * as `not-reviewed` / `malformed`; this never throws for the outcome
 * (invariant 4). A row already purged keeps no text. Reason codes are
 * stored once each, in `REVIEW_REASON_CODES` order.
 */
export function completeReviewInTx(sql: SqlStorage, approvalId: string, outcome: ReviewOutcome, now: number): boolean {
  if (typeof approvalId !== "string") return false;
  ensureUserSchema(sql);
  const s = storedOutcome(outcome);
  const r =
    s.status === "reviewed"
      ? {
          status: s.status,
          why: null,
          accuracy: s.accuracy,
          dangerous: s.dangerous ? 1 : 0,
          reasonCodes: JSON.stringify(s.codes),
          description: s.description,
          reasonsJson: JSON.stringify(s.reasons),
          remoteSeenJson: JSON.stringify(s.remoteSeen),
          model: s.model,
          promptVersion: s.promptVersion,
          cacheHit: s.cacheHit ? 1 : 0,
        }
      : { status: s.status, why: s.why, accuracy: null, dangerous: 0, reasonCodes: "[]", description: null, reasonsJson: null, remoteSeenJson: null, model: null, promptVersion: null, cacheHit: null };
  const done = sql
    .exec(
      `UPDATE review SET state = 'done', status = ?, why = ?, accuracy = ?, dangerous = ?, reasonCodes = ?,
         description = CASE WHEN purgedAt IS NULL THEN ? END, reasonsJson = CASE WHEN purgedAt IS NULL THEN ? END,
         remoteSeenJson = CASE WHEN purgedAt IS NULL THEN ? END, model = ?, promptVersion = ?, cacheHit = ?, completedAt = ?
       WHERE approvalId = ? AND state = 'reviewing' RETURNING approvalId`,
      r.status,
      r.why,
      r.accuracy,
      r.dangerous,
      r.reasonCodes,
      r.description,
      r.reasonsJson,
      r.remoteSeenJson,
      r.model,
      r.promptVersion,
      r.cacheHit,
      isTime(now) ? now : null,
      approvalId,
    )
    .toArray();
  return done.length > 0;
}

/**
 * Records that the UserDO is calling the reviewer for `approvalId` (SR-D39):
 * the budget counts rows by this, never by the `why` that comes back. Only
 * a `reviewing` row is marked; answers whether it was. S3 calls it in the
 * transaction that decides to call `REVIEW`, before the call.
 */
export function markReviewCalledInTx(sql: SqlStorage, approvalId: string): boolean {
  if (typeof approvalId !== "string") return false;
  ensureUserSchema(sql);
  return sql.exec("UPDATE review SET called = 1 WHERE approvalId = ? AND state = 'reviewing' RETURNING approvalId", approvalId).toArray().length > 0;
}

interface SqlReviewRow extends Record<string, SqlStorageValue> {
  approvalId: string;
  kind: string;
  state: string;
  status: string | null;
  why: string | null;
  accuracy: string | null;
  dangerous: number | null;
  reasonCodes: string | null;
  description: string | null;
  reasonsJson: string | null;
  remoteSeenJson: string | null;
  model: string | null;
  promptVersion: string | null;
  cacheHit: number | null;
  called: number;
  intentDigest: string | null;
  filesJson: string;
  inlineJson: string | null;
  unresolvedJson: string | null;
  remoteJson: string | null;
  inputBytes: number;
  deviceId: string | null;
  standingHold: string | null;
  deadline: number | null;
  createdAt: number;
  completedAt: number | null;
  contentExpiresAt: number;
  purgedAt: number | null;
}

/** JSON `s` parsed, or `fallback` when null or unreadable (a damaged column reads as absent, never throws). */
function parsed<T>(s: string | null, fallback: T): T {
  if (s === null) return fallback;
  try {
    return JSON.parse(s) as T;
  } catch {
    return fallback;
  }
}

const bool = (v: number | null): boolean | null => (v === null ? null : v === 1);

/**
 * Deletes the review rows and stored file contents of `approvalIds`, in the
 * caller's transaction (SR-D52): `approvals.tidy` calls it for the approval
 * rows it deletes, so a review row never outlives its approval.
 */
export function deleteReviewsInTx(sql: SqlStorage, approvalIds: readonly string[]): void {
  if (approvalIds.length === 0) return;
  ensureUserSchema(sql);
  // in chunks, so one large tidy never binds a value past the storage's limit
  for (let i = 0; i < approvalIds.length; i += REVIEW_DELETE_CHUNK) {
    const ids = JSON.stringify(approvalIds.slice(i, i + REVIEW_DELETE_CHUNK));
    sql.exec("DELETE FROM review_content WHERE approvalId IN (SELECT value FROM json_each(?))", ids);
    sql.exec("DELETE FROM review WHERE approvalId IN (SELECT value FROM json_each(?))", ids);
  }
}

/** Approval ids bound per statement by `deleteReviewsInTx`. */
const REVIEW_DELETE_CHUNK = 500;

/** The review of `approvalId`, or null when it has none. */
export function readReview(sql: SqlStorage, approvalId: string): ReviewRow | null {
  ensureUserSchema(sql);
  const r = sql.exec<SqlReviewRow>("SELECT * FROM review WHERE approvalId = ?", approvalId).toArray()[0];
  if (r === undefined) return null;
  const codes = parsed<unknown>(r.reasonCodes, []);
  return {
    approvalId: r.approvalId,
    kind: r.kind as ReviewKind,
    state: r.state as ReviewRowState,
    status: r.status as ReviewRow["status"],
    why: r.why as ReviewWhy | null,
    accuracy: r.accuracy as ReviewAccuracy | null,
    dangerous: bool(r.dangerous),
    reasonCodes: Array.isArray(codes) ? distinctCodes(codes.filter((c): c is string => typeof c === "string")) : [],
    description: r.description,
    reasons: parsed<ReviewReason[] | null>(r.reasonsJson, null),
    remoteSeen: parsed<ReviewRemoteSeen[] | null>(r.remoteSeenJson, null),
    model: r.model,
    promptVersion: r.promptVersion,
    cacheHit: bool(r.cacheHit),
    called: r.called === 1,
    intentDigest: r.intentDigest,
    files: parsed<StoredReviewFile[]>(r.filesJson, []),
    inline: parsed<number[]>(r.inlineJson, []),
    unresolved: parsed<ReviewUnresolved[] | null>(r.unresolvedJson, null),
    remote: parsed<ReviewRemote[] | null>(r.remoteJson, null),
    inputBytes: r.inputBytes,
    deviceId: r.deviceId,
    standingHold: r.standingHold,
    deadline: r.deadline,
    createdAt: r.createdAt,
    completedAt: r.completedAt,
    contentExpiresAt: r.contentExpiresAt,
    purgedAt: r.purgedAt,
  };
}

/** The stored file contents of `approvalId`'s review, by index; empty once purged. */
export function readReviewContent(sql: SqlStorage, approvalId: string): ReviewContent[] {
  ensureUserSchema(sql);
  return sql
    .exec<{ idx: number; content: ArrayBuffer }>("SELECT idx, content FROM review_content WHERE approvalId = ? ORDER BY idx", approvalId)
    .toArray()
    .map((r) => ({ idx: r.idx, content: new Uint8Array(r.content) }));
}

/** The approvals whose review is still `reviewing` at or past its deadline (the alarm completes them as `timeout`, SR-D15), earliest first. */
export function dueReviews(sql: SqlStorage, now: number): string[] {
  ensureUserSchema(sql);
  return sql
    .exec<{ approvalId: string }>("SELECT approvalId FROM review WHERE state = 'reviewing' AND deadline <= ? ORDER BY deadline, approvalId", now)
    .toArray()
    .map((r) => r.approvalId);
}

/** The earliest deadline of a review still `reviewing`, or null: for the alarm schedule. */
export function nextReviewDeadline(sql: SqlStorage): number | null {
  ensureUserSchema(sql);
  return sql.exec<{ d: number | null }>("SELECT MIN(deadline) AS d FROM review WHERE state = 'reviewing'").one().d;
}

/**
 * The 30-day purge (SR-D20, SR-D34, SR-D39): for each review past its
 * `contentExpiresAt` and not yet purged whose approval is not pending (ended,
 * or already removed by `tidy`), deletes its file contents, nulls its
 * `description`, `reasonsJson`, `remoteSeenJson`, `unresolvedJson` and
 * `remoteJson` and the `path` and `real` of each file record, stamps
 * `purgedAt`, and nulls the approval's `reason` (the intent). The facts
 * (roles, kinds, sizes, hashes, codes) and `intentDigest` stay. A pending
 * approval is never touched. At most `REVIEW_PURGE_BATCH` rows per call:
 * `full` says the batch was full, so the caller runs again (S3 re-arms its
 * alarm). In the caller's transaction.
 */
export function purgeReviewContent(sql: SqlStorage, now: number): { purged: string[]; full: boolean } {
  ensureUserSchema(sql);
  if (!isTime(now)) return { purged: [], full: false };
  const rows = sql
    .exec<{ approvalId: string; filesJson: string }>(
      `SELECT r.approvalId, r.filesJson FROM review r
        WHERE r.purgedAt IS NULL AND r.contentExpiresAt <= ?
          AND NOT EXISTS (SELECT 1 FROM approval a WHERE a.approvalId = r.approvalId AND a.state = 'pending')
        ORDER BY r.contentExpiresAt, r.approvalId
        LIMIT ?`,
      now,
      REVIEW_PURGE_BATCH,
    )
    .toArray();
  for (const { approvalId: id, filesJson } of rows) {
    const files = parsed<unknown>(filesJson, []);
    // keep each record's facts, drop its paths; a damaged list is dropped whole
    const facts = Array.isArray(files) ? files.map((f) => (isRecord(f) ? { ...f, path: null, real: null } : null)) : [];
    sql.exec("DELETE FROM review_content WHERE approvalId = ?", id);
    sql.exec(
      `UPDATE review SET description = NULL, reasonsJson = NULL, remoteSeenJson = NULL, unresolvedJson = NULL, remoteJson = NULL,
         filesJson = ?, purgedAt = ?
        WHERE approvalId = ?`,
      JSON.stringify(facts),
      now,
      id,
    );
    sql.exec("UPDATE approval SET reason = NULL WHERE approvalId = ? AND state <> 'pending'", id);
  }
  return { purged: rows.map((r) => r.approvalId), full: rows.length === REVIEW_PURGE_BATCH };
}

/**
 * The SR-D21 chain object of `row`, for `displaySnapshot`: `result` (the
 * accuracy when reviewed, `out-of-scope`, else `not-reviewed`, a review
 * still running included), `dangerous`, the reason codes, `path` when given
 * and one of `REVIEW_PATHS`, the model and prompt version of a reviewed
 * row, and `intentDigest` when the request had an intent. Nothing else: no
 * text, path or file of the request or of the model's answer.
 */
export function reviewFactsOf(row: ReviewRow, path?: ReviewPath): ReviewFacts {
  const reviewed = row.state === "done" && row.status === "reviewed" && row.accuracy !== null && ACCURACIES.has(row.accuracy);
  const result: ReviewLineResult = row.state === "out-of-scope" ? "out-of-scope" : reviewed ? row.accuracy! : "not-reviewed";
  const out: ReviewFacts["review"] = {
    result,
    dangerous: reviewed && row.dangerous === true,
    reasonCodes: reviewed ? distinctCodes(row.reasonCodes) : [],
  };
  if (path !== undefined && PATHS.has(path)) out.path = path;
  if (reviewed && row.model !== null && NAME.test(row.model)) out.model = row.model;
  if (reviewed && row.promptVersion !== null && NAME.test(row.promptVersion)) out.promptVersion = row.promptVersion;
  if (row.intentDigest !== null && HEX64.test(row.intentDigest)) out.intentDigest = row.intentDigest;
  return { review: out };
}

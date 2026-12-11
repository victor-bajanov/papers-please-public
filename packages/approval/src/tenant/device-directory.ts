// SPDX-License-Identifier: BUSL-1.1
/**
 * The tenant's `pp` device directory (phase 4b D12, D13, D16, D40, D47;
 * PROTOCOL §13.3, §13.4; B5, B6, B7): pending enrolments by user code and
 * the device index. Modelled on `link-codes.ts`. Tables, in the TenantDO's
 * SQLite, built by `TENANT_SCHEMA` (`storage/migrate.ts`; D35, B11, D58):
 *
 *   device_enrolment(deviceId PK, publicKey, name, assurance, platform,
 *                    codeHash UNIQUE, createdAt, expiresAt, lookups, claimedBy NULL,
 *                    sourceHash NULL)
 *   device_enrolment_miss(scope PK, windowStart, count)
 *   device_index(deviceId PK, userId, publicKey, status, expiresAt NULL,
 *                activatedAt NULL)
 *
 * - **Enrolment** (`startEnrolment`): the body's key must be a valid
 *   uncompressed point whose device id is the signed `keyid` (proof of
 *   possession was the caller's signature check). In one `transactionSync`,
 *   in D40's order: a key in the index (active, expired or revoked) is
 *   `refused`/`policy` (a revoked key never re-enrols; rotating means a new
 *   key); a key with no live pending row meets the per-source cap of
 *   `PENDING_ENROLMENTS_PER_SOURCE_MAX` live pending rows started from the
 *   same client key (D58), then the tenant's cap of `PENDING_ENROLMENTS_MAX`
 *   (both `rate_limited` with the same status, shape and audit line; only
 *   `retryAfterSeconds`, each cap's own oldest expiry, which the device
 *   handler clamps to 1..60 on the wire, can differ, D60(c), D61); then the
 *   nonce (`recordNonce`, per-key limit
 *   `ENROLMENT_NONCE_PER_KEY`); then the write, which replaces any earlier
 *   row of the key, so its old code (and any claim on it) is dead. A
 *   refusal records no nonce. The row keeps only `sha256(client key)` as
 *   `sourceHash` (never the address, B7); a repeated `enrol` for a live
 *   pending key is not a new slot and keeps the row's source.
 * - **User codes** come from `newUserCode()` and are returned once, by
 *   `startEnrolment`. The row keeps only `sha256(code)`; lookups hash the
 *   offered code and find the row by that digest (B6). No other method
 *   returns the code, and no line carries it (B7).
 * - **Guessing** is bounded as for link codes (D13): every miss (unknown,
 *   malformed, expired or exhausted code) counts against the signed-in user
 *   and the tenant; once either reaches its limit inside a 10-minute window,
 *   every lookup and claim from that scope is refused, even with the right
 *   code, and a refused attempt neither counts nor burns the code. A code
 *   may be looked up 5 times; the sixth lookup kills it. A killed or expired
 *   code's row is not deleted: its `codeHash` becomes a random digest and
 *   its `expiresAt` at most now, so `enrol/status` answers `expired` (not
 *   `unknown`) until `purge` removes it.
 * - **Claim** (`claimEnrolment`) is single use: it marks `claimedBy` and
 *   returns the record's public fields; a second claim, by anyone, fails.
 *   `activateDevice` then needs that claim (same user, same key, not
 *   expired), writes the index row `active` and deletes the pending row.
 * - **Status** (`enrolmentStatus`) records the poll's nonce too, unless the
 *   key is unknown (no key, so no verified signature, so nothing to record):
 *   under `ENROLMENT_NONCE_PER_KEY` for a pending or expired row and for an
 *   `enrolled` answer within `ENROLLED_FRESH_MS` of activation (the rows a
 *   client recorded while pending are still live then), and under
 *   `ENROLLED_NONCE_PER_KEY` for an `enrolled` answer after that (D49, as
 *   amended). Worst case for the store (10 000 live rows), by keys that
 *   can record:
 *     - live pending: at most `PENDING_ENROLMENTS_MAX` (100) × 32;
 *     - retained expired: about 100 more × 32 (every row created in one
 *       TTL is live at its end, and a purge runs on the next enrol), so
 *       200 × 32 = 6 400 for an unauthenticated attacker;
 *     - recently activated: × 32 each, but each needs a signed-in user's
 *       claim and passkey assertion inside the last 122 s;
 *     - long enrolled: × 4 each (about 900 such keys to fill the rest).
 *   Residual (accepted, review finding 8): a code killed by lookups keeps
 *   its row (expired) but frees its cap slot, so ten or more colluding
 *   signed-in users (each kill costs a miss: 10 per user, 100 per tenant
 *   window) can raise the recording keys past 200, up to about 300 (399
 *   across a window boundary). The same users can already block every
 *   lookup and claim in the tenant (D13); the unauthenticated bound holds.
 * - **Revocation** marks active index rows `revoked`. A claimed enrolment
 *   that was never activated is deleted instead (no `revoked` row naming a
 *   user who never owned the key; its owner may enrol again).
 *   `markRemoved` (`directory.ts`) runs the same statements
 *   (`revokeUserDeviceRows`) in its own transaction (P4B-21a).
 * - **Retention.** `startEnrolment` purges (bounded) pending rows expired
 *   more than `ENROLMENT_RETAIN_MS` ago and spent miss windows.
 * - **The index** answers "who owns `keyid`, with which key" without a
 *   fan-out (D12). `lookupDevice` reports a key that is only pending as
 *   `pending-claim` (from the pending row, so the handler can verify
 *   `enrol/status` with it). The stored key travels as canonical base64url
 *   text (decode with `b64urlDecode`); a structured-clone-safe string.
 *
 * Time is `state.now()` only (never a caller's clock): TTLs and the nonce
 * window cannot be stretched by an argument. Nonce outcomes other than
 * `recorded` are returned as `{ status: "nonce", reason }`, never thrown:
 * `replayed` and `full` answer 401 `invalid_signature`, `stale` 401 `stale`.
 * A malformed argument the HTTP handler controls (ids, nonce, `created`,
 * `userId`) is a caller bug and throws `invalid_request`; a malformed body
 * member of `enrol` is the client's and answers `refused`/`invalid_request`.
 */
import {
  ASSURANCES,
  PLATFORMS,
  b64urlDecode,
  deviceIdOf,
  hex,
  isDeviceId,
  isDeviceName,
  isP256Point,
  type Assurance,
  type Platform,
} from "@papers-please/contract";
import { auditLine, type DeviceAuditEntry } from "../audit/log-line";
import { NONCE, recordNonce } from "../device/nonce-store";
import { utf8 } from "../util/bytes";
import { refusal } from "../util/errors";
import { isUserCode, newUserCode } from "../util/ids";
import { sha256Hex } from "../util/lp";
import { ensureTenantDeviceSchema } from "../storage/migrate";
import { userIdArg } from "./directory";
import { missCounter } from "./miss-counter";
import type { TenantState } from "./state";

/** How long a pending enrolment (and its code) lives (D13). */
export const ENROLMENT_TTL_MS = 10 * 60_000;
/** Lookups of one code; the next kills it (D13; the row is kept, expired, see `killCode`). */
export const ENROLMENT_MAX_LOOKUPS = 5;
/** Wrong guesses allowed per user, and per tenant, inside one window (D13). */
export const ENROLMENT_MISSES_PER_USER = 10;
export const ENROLMENT_MISSES_PER_TENANT = 100;
export const ENROLMENT_MISS_WINDOW_MS = 10 * 60_000;
/** Live pending enrolments a tenant holds at most (D13); see the module comment for the nonce arithmetic (D49). */
export const PENDING_ENROLMENTS_MAX = 100;
/** Live pending enrolments one source (client key) holds at most (D58): one address cannot fill the tenant's cap. */
export const PENDING_ENROLMENTS_PER_SOURCE_MAX = 5;
/** A client key is at most this long (`clientKey` gives at most 28 characters). */
const SOURCE_MAX = 128;
/** `pollAfterSeconds` of a `pending` answer (D13; at least 2 so a poll burst stays under the per-key nonce limit). */
export const ENROLMENT_POLL_AFTER_SECONDS = 5;
/** How long an expired pending row is kept, so `enrol/status` can answer `expired` (PROTOCOL §13.4). */
export const ENROLMENT_RETAIN_MS = 10 * 60_000;
/**
 * Live nonce rows a key with a pending (or retained expired) enrolment holds
 * at most (D49, refines D47): at most 100 live and about 100 retained keys
 * can record, and 200 × 32 = 6 400 < the store's 10 000. A 5 s poll uses
 * about 25 per 121 s.
 */
export const ENROLMENT_NONCE_PER_KEY = 32;
/**
 * Live nonce rows an enrolled key holds at most here, for `enrol/status`
 * polls answered `enrolled` from `ENROLLED_FRESH_MS` after activation on
 * (D49): its other calls record in its owner's UserDO.
 */
export const ENROLLED_NONCE_PER_KEY = 4;
/**
 * How long after activation an `enrolled` poll still gets the pending limit
 * (D49, amended): a row lives at most 61 s (plus the clock window), so by
 * then every nonce the client recorded while pending has left the count.
 */
export const ENROLLED_FRESH_MS = 122_000;
/** Purgeable rows deleted at most per `startEnrolment`. */
const PURGE_BATCH = 100;

const POINT_BYTES = 65;

export type NonceRefusal = "replayed" | "full" | "stale";
export type DeviceIndexStatus = "pending-claim" | "active" | "revoked";

export interface StartEnrolmentArgs {
  /** `deviceId(publicKey)`, as the handler derived it. */
  deviceId: string;
  /** Base64url of the 65-byte point, from the `enrol` body. */
  publicKey: string;
  name: string;
  assurance: Assurance;
  platform: Platform;
  /** The verified request's `keyid`; must equal `deviceId`. */
  keyid: string;
  /** The verified request's `nonce` and `created` (Unix seconds). */
  nonce: string;
  created: number;
  /**
   * The request's client key (`clientKey(req)`, the rate-limit key's address
   * part; a request without an address is the shared `unknown` key). Stored
   * only as its SHA-256 (D58).
   */
  source: string;
}

export type StartEnrolmentResult =
  | { status: "pending"; userCode: string; expiresAt: number; pollAfterSeconds: number }
  | { status: "rate_limited"; retryAfterSeconds: number }
  | { status: "refused"; code: "invalid_request" | "policy" }
  | { status: "nonce"; reason: NonceRefusal };

export interface EnrolmentStatusArgs {
  /** The verified request's `keyid`. */
  deviceId: string;
  nonce: string;
  created: number;
}

export type EnrolmentStatusResult =
  | { status: "pending" }
  | { status: "enrolled" }
  | { status: "expired" }
  | { status: "unknown" }
  | { status: "nonce"; reason: NonceRefusal };

/** A pending enrolment's public fields (never the code). */
export interface EnrolmentInfo {
  deviceId: string;
  publicKey: string;
  name: string;
  assurance: Assurance;
  platform: Platform;
  expiresAt: number;
}

export interface CodeArgs {
  code: string;
  /** The signed-in user, from the directory; never from the request. */
  userId: string;
}

export type ClaimEnrolmentResult = ({ ok: true } & EnrolmentInfo) | { ok: false; reason: "invalid_code" | "too_many_attempts" };

export interface ActivateDeviceArgs {
  deviceId: string;
  userId: string;
  publicKey: string;
  /** The device's expiry in ms, or null for none. */
  expiresAt: number | null;
}

export type ActivateDeviceResult = { ok: true } | { ok: false; reason: "not_claimed" };

/** What the handler needs to verify a request from `deviceId`, and whether to accept it. */
export interface DeviceLookup {
  status: DeviceIndexStatus;
  /** The owner; for `pending-claim`, the claimer or null. */
  userId: string | null;
  /** Canonical base64url of the 65-byte point. */
  publicKey: string;
  /** Device expiry (or, for `pending-claim`, the enrolment's), in ms; null for none. */
  expiresAt: number | null;
  /** `expiresAt` has passed by this object's clock. */
  expired: boolean;
}

export interface DeviceDirectoryRpc {
  startEnrolment(args: StartEnrolmentArgs): Promise<StartEnrolmentResult>;
  enrolmentStatus(args: EnrolmentStatusArgs): Promise<EnrolmentStatusResult>;
  lookupEnrolment(args: CodeArgs): Promise<EnrolmentInfo | null>;
  claimEnrolment(args: CodeArgs): Promise<ClaimEnrolmentResult>;
  activateDevice(args: ActivateDeviceArgs): Promise<ActivateDeviceResult>;
  revokeDevice(args: { deviceId: string; userId: string }): Promise<{ revoked: boolean }>;
  lookupDevice(deviceId: string): Promise<DeviceLookup | null>;
  revokeUserDevices(userId: string): Promise<{ revoked: number }>;
}

// ---------------------------------------------------------------------------

function ensureSchema(storage: DurableObjectStorage): void {
  ensureTenantDeviceSchema(storage.sql);
}

interface PendingRow {
  deviceId: string;
  publicKey: string;
  name: string;
  assurance: string;
  platform: string;
  codeHash: string;
  createdAt: number;
  expiresAt: number;
  lookups: number;
  claimedBy: string | null;
  sourceHash: string | null;
  [k: string]: SqlStorageValue;
}

interface IndexRow {
  deviceId: string;
  userId: string;
  publicKey: string;
  status: string;
  expiresAt: number | null;
  activatedAt: number | null;
  [k: string]: SqlStorageValue;
}

function deviceIdArg(x: unknown): string {
  if (typeof x !== "string" || !isDeviceId(x)) throw refusal("invalid_request");
  return x;
}

function nonceArg(x: unknown): string {
  if (typeof x !== "string" || !NONCE.test(x)) throw refusal("invalid_request");
  return x;
}

function sourceArg(x: unknown): string {
  if (typeof x !== "string" || x.length === 0 || x.length > SOURCE_MAX) throw refusal("invalid_request");
  return x;
}

function createdArg(x: unknown): number {
  if (typeof x !== "number" || !Number.isSafeInteger(x) || x < 0) throw refusal("invalid_request");
  return x;
}

/** The body's key, if it is canonical base64url of a valid uncompressed point whose device id is `deviceId`. */
async function checkedKey(publicKey: unknown, deviceId: string): Promise<string | null> {
  if (typeof publicKey !== "string") return null;
  const point = b64urlDecode(publicKey);
  if (point === null || point.length !== POINT_BYTES || !isP256Point(point)) return null;
  return (await deviceIdOf(point)) === deviceId ? publicKey : null;
}

function isAssurance(x: unknown): x is Assurance {
  return typeof x === "string" && (ASSURANCES as readonly string[]).includes(x);
}

function isPlatform(x: unknown): x is Platform {
  return typeof x === "string" && (PLATFORMS as readonly string[]).includes(x);
}

function infoOf(row: PendingRow): EnrolmentInfo {
  return {
    deviceId: row.deviceId,
    publicKey: row.publicKey,
    name: row.name,
    assurance: row.assurance as Assurance,
    platform: row.platform as Platform,
    expiresAt: row.expiresAt,
  };
}

function codeHash(code: string): Promise<string> {
  return sha256Hex(utf8(code));
}

function indexRow(sql: SqlStorage, deviceId: string): IndexRow | undefined {
  return sql.exec<IndexRow>("SELECT * FROM device_index WHERE deviceId = ?", deviceId).toArray()[0];
}

function pendingRow(sql: SqlStorage, deviceId: string): PendingRow | undefined {
  return sql.exec<PendingRow>("SELECT * FROM device_enrolment WHERE deviceId = ?", deviceId).toArray()[0];
}

/** Writes one device line (refs only, B7) after the response. */
function deviceLine(state: TenantState, entry: Omit<DeviceAuditEntry, "tenant">, now: number): void {
  const line: DeviceAuditEntry = { ...entry, tenant: state.tenant };
  state.waitUntil(auditLine(state.env, line, now).catch(() => undefined));
}

/** The enrolment miss counter (D13): `ENROLMENT_MISSES_PER_USER` and `ENROLMENT_MISSES_PER_TENANT` per `ENROLMENT_MISS_WINDOW_MS`. */
const misses = missCounter({
  table: "device_enrolment_miss",
  perUser: ENROLMENT_MISSES_PER_USER,
  perTenant: ENROLMENT_MISSES_PER_TENANT,
  windowMs: ENROLMENT_MISS_WINDOW_MS,
});

/**
 * Makes `row`'s code unusable without deleting the row: a random digest
 * (never the SHA-256 of a code anyone holds) replaces `codeHash`, and the
 * row expires now if it has not already, so `enrol/status` answers
 * `expired` until `purge` removes it. Call inside the transaction.
 */
function killCode(sql: SqlStorage, row: PendingRow, now: number): void {
  sql.exec(
    "UPDATE device_enrolment SET codeHash = ?, expiresAt = MIN(expiresAt, ?) WHERE deviceId = ?",
    hex(crypto.getRandomValues(new Uint8Array(32))),
    now,
    row.deviceId,
  );
}

/** Deletes pending rows kept past `ENROLMENT_RETAIN_MS` after expiry, and spent miss windows (bounded per call). */
function purge(sql: SqlStorage, now: number): void {
  sql.exec(
    "DELETE FROM device_enrolment WHERE rowid IN (SELECT rowid FROM device_enrolment WHERE expiresAt <= ? ORDER BY expiresAt LIMIT ?)",
    now - ENROLMENT_RETAIN_MS,
    PURGE_BATCH,
  );
  misses.tidy(sql, now);
}

// ---------------------------------------------------------------------------

/** `enrol` (PROTOCOL §13.3) for a request whose signature the caller verified with `publicKey`. */
export async function startEnrolment(state: TenantState, args: StartEnrolmentArgs): Promise<StartEnrolmentResult> {
  ensureSchema(state.storage);
  const a = (args ?? {}) as Partial<Record<keyof StartEnrolmentArgs, unknown>>;
  const deviceId = deviceIdArg(a.deviceId);
  if (a.keyid !== deviceId) throw refusal("invalid_request");
  const nonce = nonceArg(a.nonce);
  const created = createdArg(a.created);
  const sourceHash = await sha256Hex(utf8(sourceArg(a.source)));
  const publicKey = await checkedKey(a.publicKey, deviceId);
  const { name, assurance, platform } = a;
  if (publicKey === null || typeof name !== "string" || !isDeviceName(name) || !isAssurance(assurance) || !isPlatform(platform)) {
    return { status: "refused", code: "invalid_request" };
  }
  const sql = state.storage.sql;

  for (;;) {
    const userCode = newUserCode();
    const hash = await codeHash(userCode);
    const result = state.storage.transactionSync((): StartEnrolmentResult | null => {
      const now = state.now();
      // a colliding code is drawn again before anything is recorded
      if (sql.exec("SELECT 1 FROM device_enrolment WHERE codeHash = ?", hash).toArray().length > 0) return null;
      purge(sql, now);
      // D40 (1): a key in the index never enrols again
      if (indexRow(sql, deviceId) !== undefined) return { status: "refused", code: "policy" };
      // D40 (2): the caps, for a key with no live pending row; a repeat keeps its row's source (it is not a new slot)
      const live = sql.exec<{ sourceHash: string | null }>("SELECT sourceHash FROM device_enrolment WHERE deviceId = ? AND expiresAt > ?", deviceId, now).toArray()[0];
      if (live === undefined) {
        // D58: the source's cap first, then the tenant's; the same answer for either
        const own = sql
          .exec<{ n: number; oldest: number | null }>(
            "SELECT COUNT(*) AS n, MIN(expiresAt) AS oldest FROM device_enrolment WHERE sourceHash = ? AND expiresAt > ?",
            sourceHash,
            now,
          )
          .one();
        if (own.n >= PENDING_ENROLMENTS_PER_SOURCE_MAX) {
          return { status: "rate_limited", retryAfterSeconds: Math.max(1, Math.ceil(((own.oldest ?? now) - now) / 1000)) };
        }
        const all = sql
          .exec<{ n: number; oldest: number | null }>("SELECT COUNT(*) AS n, MIN(expiresAt) AS oldest FROM device_enrolment WHERE expiresAt > ?", now)
          .one();
        if (all.n >= PENDING_ENROLMENTS_MAX) {
          return { status: "rate_limited", retryAfterSeconds: Math.max(1, Math.ceil(((all.oldest ?? now) - now) / 1000)) };
        }
      }
      // D40 (3): the nonce, in this transaction (D16, D47)
      const outcome = recordNonce(sql, deviceId, nonce, created, now, ENROLMENT_NONCE_PER_KEY);
      if (outcome !== "recorded") return { status: "nonce", reason: outcome };
      // D40 (4): the write, replacing the key's earlier code and any claim on it
      const expiresAt = now + ENROLMENT_TTL_MS;
      sql.exec("DELETE FROM device_enrolment WHERE deviceId = ?", deviceId);
      sql.exec(
        `INSERT INTO device_enrolment (deviceId, publicKey, name, assurance, platform, codeHash, createdAt, expiresAt, lookups, claimedBy, sourceHash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)`,
        deviceId,
        publicKey,
        name,
        assurance,
        platform,
        hash,
        now,
        expiresAt,
        live === undefined ? sourceHash : live.sourceHash,
      );
      return { status: "pending", userCode, expiresAt, pollAfterSeconds: ENROLMENT_POLL_AFTER_SECONDS };
    });
    if (result === null) continue;
    if (result.status === "pending") deviceLine(state, { event: "device.enrolment-started", deviceId }, state.now());
    else if (result.status === "refused") deviceLine(state, { event: "device.refused", deviceId, code: "policy" }, state.now());
    else if (result.status === "rate_limited") deviceLine(state, { event: "device.refused", deviceId, code: "rate_limited" }, state.now());
    return result;
  }
}

/** `enrol/status` (PROTOCOL §13.4) for a request whose signature the caller verified with the key `lookupDevice` gave. */
export async function enrolmentStatus(state: TenantState, args: EnrolmentStatusArgs): Promise<EnrolmentStatusResult> {
  ensureSchema(state.storage);
  const a = (args ?? {}) as Partial<Record<keyof EnrolmentStatusArgs, unknown>>;
  const deviceId = deviceIdArg(a.deviceId);
  const nonce = nonceArg(a.nonce);
  const created = createdArg(a.created);
  const sql = state.storage.sql;
  return state.storage.transactionSync((): EnrolmentStatusResult => {
    const now = state.now();
    let answer: "pending" | "enrolled" | "expired" | "unknown" = "unknown";
    let fresh = false;
    const idx = indexRow(sql, deviceId);
    if (idx !== undefined) {
      if (idx.status === "active" && (idx.expiresAt === null || idx.expiresAt > now)) answer = "enrolled";
      fresh = idx.activatedAt !== null && now < idx.activatedAt + ENROLLED_FRESH_MS;
    } else {
      const row = pendingRow(sql, deviceId);
      if (row !== undefined) answer = row.expiresAt > now ? "pending" : "expired";
    }
    // no row at all: nothing verified, nothing recorded
    if (answer === "unknown") return { status: "unknown" };
    const perKey = answer === "enrolled" && !fresh ? ENROLLED_NONCE_PER_KEY : ENROLMENT_NONCE_PER_KEY;
    const outcome = recordNonce(sql, deviceId, nonce, created, now, perKey);
    if (outcome !== "recorded") return { status: "nonce", reason: outcome };
    return { status: answer };
  });
}

/**
 * A pending enrolment's public fields for the `/devices` confirmation, or
 * null (unknown, malformed, expired, out of lookups, claimed by someone
 * else, or the caller is out of guesses). Every lookup of an existing code
 * counts; the sixth kills it (`killCode`).
 */
export async function lookupEnrolment(state: TenantState, args: CodeArgs): Promise<EnrolmentInfo | null> {
  ensureSchema(state.storage);
  const { code, userId } = (args ?? {}) as Partial<CodeArgs>;
  const uid = userIdArg(userId);
  const hash = isUserCode(code) ? await codeHash(code) : null;
  const sql = state.storage.sql;
  return state.storage.transactionSync((): EnrolmentInfo | null => {
    const now = state.now();
    if (misses.blocked(sql, uid, now)) return null;
    const row = hash === null ? undefined : sql.exec<PendingRow>("SELECT * FROM device_enrolment WHERE codeHash = ?", hash).toArray()[0];
    if (!row) {
      misses.record(sql, uid, now);
      return null;
    }
    const lookups = row.lookups + 1;
    if (row.expiresAt <= now || lookups > ENROLMENT_MAX_LOOKUPS) {
      killCode(sql, row, now);
      misses.record(sql, uid, now);
      return null;
    }
    sql.exec("UPDATE device_enrolment SET lookups = ? WHERE deviceId = ?", lookups, row.deviceId);
    if (row.claimedBy !== null && row.claimedBy !== uid) return null;
    return infoOf(row);
  });
}

/**
 * Claims the code's enrolment for `userId` (single use): its public fields,
 * or `invalid_code` (unknown, malformed, expired, exhausted, already
 * claimed) or `too_many_attempts`.
 */
export async function claimEnrolment(state: TenantState, args: CodeArgs): Promise<ClaimEnrolmentResult> {
  ensureSchema(state.storage);
  const { code, userId } = (args ?? {}) as Partial<CodeArgs>;
  const uid = userIdArg(userId);
  const hash = isUserCode(code) ? await codeHash(code) : null;
  const sql = state.storage.sql;
  return state.storage.transactionSync((): ClaimEnrolmentResult => {
    const now = state.now();
    if (misses.blocked(sql, uid, now)) return { ok: false, reason: "too_many_attempts" };
    const row = hash === null ? undefined : sql.exec<PendingRow>("SELECT * FROM device_enrolment WHERE codeHash = ?", hash).toArray()[0];
    if (!row) {
      misses.record(sql, uid, now);
      return { ok: false, reason: "invalid_code" };
    }
    if (row.expiresAt <= now || row.lookups > ENROLMENT_MAX_LOOKUPS) {
      killCode(sql, row, now);
      misses.record(sql, uid, now);
      return { ok: false, reason: "invalid_code" };
    }
    if (row.claimedBy !== null || indexRow(sql, row.deviceId) !== undefined) return { ok: false, reason: "invalid_code" };
    sql.exec("UPDATE device_enrolment SET claimedBy = ? WHERE deviceId = ?", uid, row.deviceId);
    return { ok: true, ...infoOf(row) };
  });
}

/**
 * Writes the index row `active` for an enrolment `userId` claimed with
 * `publicKey`, and deletes the pending row (D18). A repeat by the same user
 * for the same key is `ok`; anything else is `not_claimed`.
 */
export async function activateDevice(state: TenantState, args: ActivateDeviceArgs): Promise<ActivateDeviceResult> {
  ensureSchema(state.storage);
  const a = (args ?? {}) as Partial<Record<keyof ActivateDeviceArgs, unknown>>;
  const deviceId = deviceIdArg(a.deviceId);
  const userId = userIdArg(a.userId);
  const publicKey = a.publicKey;
  if (typeof publicKey !== "string") throw refusal("invalid_request");
  const expiresAt = a.expiresAt;
  if (expiresAt !== null && (typeof expiresAt !== "number" || !Number.isSafeInteger(expiresAt) || expiresAt <= 0)) throw refusal("invalid_request");
  const sql = state.storage.sql;
  return state.storage.transactionSync((): ActivateDeviceResult => {
    const now = state.now();
    if (expiresAt !== null && expiresAt <= now) throw refusal("invalid_request");
    const idx = indexRow(sql, deviceId);
    if (idx !== undefined) {
      return idx.status === "active" && idx.userId === userId && idx.publicKey === publicKey ? { ok: true } : { ok: false, reason: "not_claimed" };
    }
    const row = pendingRow(sql, deviceId);
    if (!row || row.claimedBy !== userId || row.publicKey !== publicKey || row.expiresAt <= now) return { ok: false, reason: "not_claimed" };
    sql.exec(
      "INSERT INTO device_index (deviceId, userId, publicKey, status, expiresAt, activatedAt) VALUES (?, ?, ?, 'active', ?, ?)",
      deviceId,
      userId,
      publicKey,
      expiresAt,
      now,
    );
    sql.exec("DELETE FROM device_enrolment WHERE deviceId = ?", deviceId);
    return { ok: true };
  });
}

/**
 * Revokes one device of `userId`: marks its index row `revoked`, or deletes
 * an enrolment it claimed but never activated (no `revoked` row for a key
 * it never owned). Another user's device is left alone (`revoked: false`).
 */
export async function revokeDevice(state: TenantState, args: { deviceId: string; userId: string }): Promise<{ revoked: boolean }> {
  ensureSchema(state.storage);
  const a = (args ?? {}) as Partial<{ deviceId: unknown; userId: unknown }>;
  const deviceId = deviceIdArg(a.deviceId);
  const userId = userIdArg(a.userId);
  const sql = state.storage.sql;
  return state.storage.transactionSync(() => {
    const n = sql.exec("UPDATE device_index SET status = 'revoked' WHERE deviceId = ? AND userId = ? AND status <> 'revoked'", deviceId, userId).rowsWritten;
    const dropped = sql.exec("DELETE FROM device_enrolment WHERE deviceId = ? AND claimedBy = ?", deviceId, userId).rowsWritten;
    return { revoked: n > 0 || dropped > 0 };
  });
}

/**
 * Marks `userId`'s index rows `revoked` and deletes the enrolments it claimed but never activated; returns how many rows
 * changed. No schema step and no transaction of its own: `revokeUserDevices` and `markRemoved` (`directory.ts`, P4B-21a)
 * each call it inside theirs.
 */
export function revokeUserDeviceRows(sql: SqlStorage, userId: string): number {
  const n = sql.exec("UPDATE device_index SET status = 'revoked' WHERE userId = ? AND status <> 'revoked'", userId).rowsWritten;
  const dropped = sql.exec("DELETE FROM device_enrolment WHERE claimedBy = ?", userId).rowsWritten;
  return n + dropped;
}

/** Revokes every device of `userId` (deprovision, D33): marks its index rows `revoked` and deletes the enrolments it claimed; returns how many. */
export async function revokeUserDevices(state: TenantState, userId: string): Promise<{ revoked: number }> {
  ensureSchema(state.storage);
  userIdArg(userId);
  const sql = state.storage.sql;
  return state.storage.transactionSync(() => ({ revoked: revokeUserDeviceRows(sql, userId) }));
}

/** The index entry of `deviceId`, else its pending enrolment as `pending-claim`, else null (also for a malformed id). */
export async function lookupDevice(state: TenantState, deviceId: string): Promise<DeviceLookup | null> {
  ensureSchema(state.storage);
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return null;
  const sql = state.storage.sql;
  return state.storage.transactionSync((): DeviceLookup | null => {
    const now = state.now();
    const idx = indexRow(sql, deviceId);
    if (idx !== undefined) {
      return {
        status: idx.status as DeviceIndexStatus,
        userId: idx.userId,
        publicKey: idx.publicKey,
        expiresAt: idx.expiresAt,
        expired: idx.expiresAt !== null && idx.expiresAt <= now,
      };
    }
    const row = pendingRow(sql, deviceId);
    if (!row) return null;
    return { status: "pending-claim", userId: row.claimedBy, publicKey: row.publicKey, expiresAt: row.expiresAt, expired: row.expiresAt <= now };
  });
}

export function deviceDirectoryRpc(state: TenantState): DeviceDirectoryRpc {
  return {
    startEnrolment: (args) => startEnrolment(state, args),
    enrolmentStatus: (args) => enrolmentStatus(state, args),
    lookupEnrolment: (args) => lookupEnrolment(state, args),
    claimEnrolment: (args) => claimEnrolment(state, args),
    activateDevice: (args) => activateDevice(state, args),
    revokeDevice: (args) => revokeDevice(state, args),
    lookupDevice: (deviceId) => lookupDevice(state, deviceId),
    revokeUserDevices: (userId) => revokeUserDevices(state, userId),
  };
}

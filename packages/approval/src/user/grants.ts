// SPDX-License-Identifier: BUSL-1.1
/**
 * Grants (§4.5, §5.1 `grant`, Q13). A grant is written by the decide
 * transition and redeemed by the caller at replay.
 *
 * - `once`: bound to deployment, principal, session, capability, target and
 *   both digests; consumed atomically by the first matching redeem; expires
 *   the tenant's `onceGrantSeconds` (default 5 minutes, item 107) after
 *   approval whether used or not. Once consumed, `check`
 *   stays valid until that same expiry unless revoked.
 * - `reusable`: bound to deployment, principal, session, capability and
 *   target; digests are not compared; valid until `approvedAt + reuseSeconds`.
 *   A reusable *release* grant is the exception: it is redeemed only by a
 *   request whose `requestDigest` equals its own, since that digest covers
 *   the entry's ref and version (§4.5, a caller obligation). So a plain
 *   request, or a release request for another entry or version, never picks
 *   it (review L1). A matching release grant is preferred over any plain
 *   reusable grant on the binding, whatever their expiry (review R1). Accepted residual: a release request may still redeem a
 *   plain reusable grant on the same binding; `verifyForRelease` then
 *   refuses it on the missing `releaseRef` (fail closed, availability only).
 *
 * Any mismatch is `{ ok: false }` / `{ valid: false }` with nothing else
 * (G6). All comparisons are exact (SQLite BINARY collation). Time is always
 * passed in.
 *
 * A release grant (§5.10, Q29, Q30) also stores `releaseRef`, the digest of
 * the vault entry `(ref, version)` the approval named. A release does not
 * lengthen a grant's redeem/check life (CR#1): a `once` release grant still
 * expires `onceGrantSeconds` after approval for `redeem` and `check`. The end of its
 * release window (`approvedAt + windowMs`; for a reusable grant, its own
 * expiry) is kept apart in the nullable column `releaseNotAfter` (added by
 * `USER_SCHEMA` step 1, P3-17) and enforced only by `verifyForRelease`
 * (src/user/release.ts), which also sets `releasedAt`. A grant with no
 * `releaseNotAfter` (a plain grant, or one from phase 1) never verifies.
 */
import { compareUtf8, normaliseHost, RELEASE_SET_LIMITS } from "@papers-please/contract";
import { ensureUserSchema } from "../storage/migrate";
import { refusal } from "../util/errors";
import { isId, newGrantId } from "../util/ids";
import { isReleaseRow, MAX_REUSE_SECONDS, ONCE_GRANT_MAX_MS, ONCE_GRANT_MIN_MS, onceLifeMsOf, RELEASE_WINDOW_MAX_MS } from "./grant-terms";
import { flushAndRearm, grantUseEvent, recordEvent, type AuditPort, type GrantUseRow } from "./history";
import { bindWho } from "./meta";
import type { UserState } from "./state";

/** The grant-life terms are defined in `grant-terms.ts`; re-exported for the grant store's callers and tests. */
export {
  MAX_REUSE_SECONDS,
  ONCE_GRANT_MAX_MS,
  ONCE_GRANT_MIN_MS,
  ONCE_GRANT_TTL_MS,
  onceLifeMsOf,
  RELEASE_WINDOW_MAX_MS,
  RELEASE_WINDOW_MIN_MS,
} from "./grant-terms";

export const LEASE_SECONDS = 15;
export const GRANT_TIDY_AFTER_MS = 24 * 3_600_000;
const REVOKED_BY_MAX = 64;

export type GrantSpec = "once" | { reuseSeconds: number };
export type GrantMode = "once" | "reusable";
export type GrantOutcome = "executed" | "failed";

export interface GrantBinding {
  deployment: string;
  principal: string;
  sessionRef: string;
}

export interface WriteGrantInput extends GrantBinding {
  approvalId: string;
  /** The 12-hex audit ref of the approval, when the caller has it (precomputed outside the transaction). */
  approvalRef?: string;
  capability: string;
  targetKey: string;
  requestDigest: string;
  displayDigest: string;
  /** The resolved spec (Q13): `once`, or reuse for `min(entry.maxReuseSeconds, rule.reuseSeconds)`. */
  grant: GrantSpec;
  approvedAt: number;
  /**
   * A `once` grant's redeem/check life (the approval's resolved
   * `onceGrantSeconds` x 1000, item 107); absent means `onceLifeMsOf(undefined,
   * release window)`. A once release grant whose life exceeds its window is
   * refused. Checked for every grant, reusable ones included (fail closed),
   * though only a `once` grant's expiry uses it.
   */
  onceLifeMs?: number;
  /**
   * Set for an approval that asked for a vault release (Q30): the stored
   * `releaseRef` and the window resolved at create. It does not change the
   * grant's expiry: a `once` grant keeps its own redeem/check life
   * (`onceLifeMs`). The window end (`approvedAt + windowMs` for a
   * `once` grant) is stored in `releaseNotAfter` and enforced only by
   * `verifyForRelease` (CR#1).
   *
   * `hosts` (RS-04, RS14) are the hosts the release would sign in to, read
   * by the live-hosts cap: `[target value]` for a single release, the entry
   * hosts of a site release set. When present: 1..16 `normaliseHost`-stable
   * hosts in strictly ascending byte order (`isReleaseHosts`), stored as JSON
   * in `releaseHosts`; absent stores NULL (a device approval, whose grant
   * sits on the `pp-device` deployment the provider cap never queries).
   */
  release?: { releaseRef: string; windowMs: number; hosts?: string[] };
}

export interface RedeemInput extends GrantBinding {
  capability: string;
  targetKey: string;
  requestDigest: string;
  displayDigest: string;
}

export type RedeemResult =
  | { ok: true; grantId: string; mode: GrantMode; expiresAt: string; leaseSeconds: number }
  | { ok: false };

export interface CheckInput extends GrantBinding {
  grantId: string;
}

export interface ReleaseInput extends GrantBinding {
  grantIds?: string[];
}

export interface OutcomeInput extends GrantBinding {
  grantId: string;
  outcome: GrantOutcome;
  upstreamStatus?: number;
}

export interface GrantRow {
  grantId: string;
  approvalId: string;
  deployment: string;
  principal: string;
  capability: string;
  targetKey: string;
  sessionRef: string;
  mode: GrantMode;
  createdAt: number;
  expiresAt: number;
  consumedAt: number | null;
  lastCheckedAt: number | null;
  outcome: GrantOutcome | null;
  upstreamStatus: number | null;
  /** From the grant's approval (joined, not stored on the grant); null once that row is gone. */
  targetKind: string | null;
  targetValue: string | null;
}

/**
 * Brings the table to the current schema (`USER_SCHEMA`, P3-17): one
 * version-row read when current. Not memoised: a memo set inside a
 * transaction that later rolls back would outlive the table. Exported for
 * `release.ts`, which updates the same table.
 */
export function ensureSchema(storage: DurableObjectStorage): void {
  ensureUserSchema(storage.sql);
}

/** Runs an UPDATE/DELETE and returns how many grant rows it touched (RETURNING, not `rowsWritten`, which also counts index writes). */
function mutate(storage: DurableObjectStorage, query: string, ...bindings: SqlStorageValue[]): number {
  return storage.sql.exec(`${query} RETURNING grantId`, ...bindings).toArray().length;
}

const isStr = (x: unknown): x is string => typeof x === "string" && x.length > 0;

function bindingOk(b: GrantBinding): boolean {
  return isStr(b.deployment) && isStr(b.principal) && isStr(b.sessionRef);
}

/**
 * Writes the grant for an approval. Synchronous so the decide transition can
 * call it inside its own `transactionSync`. Throws `invalid_request` on a bad
 * spec; a second grant for the same approval violates the UNIQUE constraint.
 */
export function writeGrant(
  storage: DurableObjectStorage,
  input: WriteGrantInput,
): { grantId: string; mode: GrantMode; expiresAt: number } {
  ensureSchema(storage);
  const fields = [
    input.approvalId,
    input.deployment,
    input.principal,
    input.sessionRef,
    input.capability,
    input.targetKey,
    input.requestDigest,
    input.displayDigest,
  ];
  if (!fields.every(isStr) || !Number.isSafeInteger(input.approvedAt)) throw refusal("invalid_request");
  if (input.approvalRef !== undefined && !isStr(input.approvalRef)) throw refusal("invalid_request");
  const release = input.release;
  if (release !== undefined && !isReleaseRow(release)) throw refusal("invalid_request");
  // own-property read: an inherited `hosts` is never taken as the release's hosts
  const hosts: unknown = release !== undefined && Object.hasOwn(release, "hosts") ? release.hosts : undefined;
  if (hosts !== undefined && !isReleaseHosts(hosts)) throw refusal("invalid_request");
  // serialised once; the stored text itself must read back as a host list (what is checked is what is stored)
  const releaseHosts = hosts === undefined ? null : JSON.stringify(hosts);
  if (releaseHosts !== null && releaseHostsOf(releaseHosts) === null) throw refusal("invalid_request");
  const onceLifeMs = input.onceLifeMs ?? onceLifeMsOf(undefined, release?.windowMs);
  if (!Number.isSafeInteger(onceLifeMs) || onceLifeMs < ONCE_GRANT_MIN_MS || onceLifeMs > ONCE_GRANT_MAX_MS) throw refusal("invalid_request");
  // fail closed: a once release grant never outlives its release window (item 107, Mythos P315 L3)
  if (input.grant === "once" && release !== undefined && onceLifeMs > release.windowMs) throw refusal("invalid_request");
  let mode: GrantMode;
  let expiresAt: number;
  if (input.grant === "once") {
    mode = "once";
    // a release never lengthens the redeem/check life (CR#1); its window is kept apart
    expiresAt = input.approvedAt + onceLifeMs;
  } else if (
    typeof input.grant === "object" &&
    input.grant !== null &&
    Number.isSafeInteger(input.grant.reuseSeconds) &&
    input.grant.reuseSeconds > 0 &&
    input.grant.reuseSeconds <= MAX_REUSE_SECONDS
  ) {
    mode = "reusable";
    expiresAt = input.approvedAt + input.grant.reuseSeconds * 1000;
  } else {
    throw refusal("invalid_request");
  }
  const grantId = newGrantId();
  // the release's own limit: the window end (once) or the grant's expiry (reusable), CR#1
  const releaseNotAfter = release === undefined ? null : mode === "once" ? input.approvedAt + release.windowMs : expiresAt;
  try {
    storage.sql.exec(
      `INSERT INTO "grant" (grantId, approvalId, approvalRef, deployment, principal, capability, targetKey,
         sessionRef, mode, requestDigest, displayDigest, releaseRef, releaseNotAfter, releaseHosts, createdAt, expiresAt)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      grantId,
      input.approvalId,
      input.approvalRef ?? null,
      input.deployment,
      input.principal,
      input.capability,
      input.targetKey,
      input.sessionRef,
      mode,
      // a reusable release grant keeps its requestDigest: `redeem` binds it to that request (review L1)
      mode === "once" || release !== undefined ? input.requestDigest : null,
      mode === "once" || release !== undefined ? input.displayDigest : null,
      release === undefined ? null : release.releaseRef,
      releaseNotAfter,
      releaseHosts,
      input.approvedAt,
      expiresAt,
    );
  } catch {
    // e.g. a second grant for the same approval (UNIQUE); never a raw SQLite message
    throw refusal("invalid_request");
  }
  return { grantId, mode, expiresAt };
}

// ---------------------------------------------------------------------------
// Release hosts and the live-hosts cap (RS-04, RS13, RS14)

/** A non-empty `normaliseHost`-stable host. */
export const isHost = (h: unknown): h is string => typeof h === "string" && h !== "" && normaliseHost(h) === h;

/**
 * Whether `x` is a release grant's host list (RS14): an array of 1..16
 * (`RELEASE_SET_LIMITS.maxEntries`) `normaliseHost`-stable hosts in strictly
 * ascending UTF-8 byte order, so with no duplicate. The length is checked
 * before any element is read.
 */
export function isReleaseHosts(x: unknown): x is string[] {
  if (!Array.isArray(x) || x.length < 1 || x.length > RELEASE_SET_LIMITS.maxEntries) return false;
  for (let i = 0; i < x.length; i++) {
    if (!Object.hasOwn(x, i) || !isHost(x[i])) return false;
    if (i > 0 && compareUtf8(x[i - 1] as string, x[i] as string) >= 0) return false;
  }
  return true;
}

/**
 * A stored `releaseHosts` value read back: the host list, or null for NULL
 * (a grant written before `USER_SCHEMA` step 6, or a device grant) and for
 * anything that is not a valid list (`isReleaseHosts`). Callers count a null
 * as one host of its own (fail closed).
 */
export function releaseHostsOf(value: unknown): string[] | null {
  if (typeof value !== "string") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    return null;
  }
  return isReleaseHosts(parsed) ? parsed : null;
}

/** What `liveHostsOf` found on a binding. */
export interface LiveHosts {
  /** The distinct hosts of the live grants with a readable host list. */
  hosts: Set<string>;
  /** Live grants without a readable host list (NULL or damaged): each counts as one host of its own. */
  legacy: number;
  /** The earliest lease end among the live grants (ms); absent when none is live. */
  earliestEndMs?: number;
}

/**
 * The live released hosts of a provider session (RS13): grants on
 * `binding` (deployment, principal, sessionRef) other than `excludeGrantId`
 * with `releasedAt` set, `revokedAt` NULL and a lease end
 * `MAX(expiresAt, releaseNotAfter, releasedAt + LEASE_SECONDS * 1000)` after
 * `now`. `releaseNotAfter` is the `notAfter` the release verify answers to
 * the vault (a once grant's window end, which outlasts its own expiry; a
 * reusable grant's expiry), so a released grant counts until the latest
 * moment its consumer may still hold the value (cross-note B, amending
 * RS13); a NULL `releaseNotAfter` falls back to `expiresAt` (SQLite's `MAX`
 * would otherwise be NULL and drop the row). Revocation ends it at once. An
 * approved but unreleased grant has `releasedAt` NULL and never counts.
 * Synchronous, so the release verify can call it inside its transaction
 * (RS15). A malformed binding throws `invalid_request` rather than count
 * nothing.
 */
export function liveHostsOf(sql: SqlStorage, binding: GrantBinding, excludeGrantId: string, now: number): LiveHosts {
  const out: LiveHosts = { hosts: new Set(), legacy: 0 };
  for (const r of liveLeasesOf(sql, binding, excludeGrantId, now)) {
    if (r.hosts === null) out.legacy++;
    else for (const h of r.hosts) out.hosts.add(h);
    if (out.earliestEndMs === undefined || r.endMs < out.earliestEndMs) out.earliestEndMs = r.endMs;
  }
  return out;
}

/** One live released grant of a provider session, as `liveLeasesOf` reads it. */
export interface LiveLease {
  /** Its host list (`releaseHostsOf`): null for a NULL or damaged value, which counts as one host of its own. */
  hosts: string[] | null;
  /** Its lease end (ms): `MAX(expiresAt, releaseNotAfter, releasedAt + LEASE_SECONDS * 1000)`. */
  endMs: number;
}

/**
 * The live released grants of a provider session one by one (the rows `liveHostsOf` aggregates, same rule and
 * same refusals), so the release verify can tell when enough of them have ended for a grant to fit (RS16).
 */
export function liveLeasesOf(sql: SqlStorage, binding: GrantBinding, excludeGrantId: string, now: number): LiveLease[] {
  ensureUserSchema(sql);
  if (!bindingOk(binding) || typeof excludeGrantId !== "string" || !Number.isSafeInteger(now)) throw refusal("invalid_request");
  const rows = sql
    .exec<{ releaseHosts: string | null; endMs: number }>(
      `SELECT releaseHosts, MAX(expiresAt, COALESCE(releaseNotAfter, expiresAt), releasedAt + ?) AS endMs FROM "grant"
       WHERE deployment = ? AND principal = ? AND sessionRef = ?
         AND releasedAt IS NOT NULL AND revokedAt IS NULL AND grantId != ?
         AND MAX(expiresAt, COALESCE(releaseNotAfter, expiresAt), releasedAt + ?) > ?`,
      LEASE_SECONDS * 1000,
      binding.deployment,
      binding.principal,
      binding.sessionRef,
      excludeGrantId,
      LEASE_SECONDS * 1000,
      now,
    )
    .toArray();
  return rows.map((r) => ({ hosts: releaseHostsOf(r.releaseHosts), endMs: r.endMs }));
}

/**
 * Redeems a grant (Q13): a live once-grant matching both digests first
 * (consumed in the same transaction), else a live reusable grant for the
 * binding. Anything else, malformed input included, is `{ ok: false }`.
 * The one exception is a `now` that is not a safe integer (only a broken
 * clock): the history write refuses it with `invalid_request` and the whole
 * redeem rolls back (fail closed).
 *
 * Every successful redeem, `once` and `reusable` alike, writes one
 * `grant.redeemed` history and outbox row in the same transaction (plan
 * item 105: every use of a grant is in the user's history and the tenant
 * chain). A failed redeem writes nothing.
 */
export function redeem(storage: DurableObjectStorage, a: RedeemInput, now: number): RedeemResult {
  ensureSchema(storage);
  if (
    !bindingOk(a) ||
    !isStr(a.capability) ||
    !isStr(a.targetKey) ||
    !isStr(a.requestDigest) ||
    !isStr(a.displayDigest)
  ) {
    return { ok: false };
  }
  return storage.transactionSync((): RedeemResult => {
    const once = storage.sql
      .exec<{ grantId: string; expiresAt: number }>(
        `SELECT grantId, expiresAt FROM "grant"
         WHERE mode = 'once' AND deployment = ? AND principal = ? AND sessionRef = ?
           AND capability = ? AND targetKey = ? AND requestDigest = ? AND displayDigest = ?
           AND consumedAt IS NULL AND revokedAt IS NULL AND expiresAt > ?
         ORDER BY createdAt, grantId LIMIT 1`,
        a.deployment,
        a.principal,
        a.sessionRef,
        a.capability,
        a.targetKey,
        a.requestDigest,
        a.displayDigest,
        now,
      )
      .toArray()[0];
    if (once !== undefined) {
      const done = storage.sql
        .exec<GrantUseRow & Record<string, SqlStorageValue>>(
          `UPDATE "grant" SET consumedAt = ?, lastCheckedAt = ? WHERE grantId = ? AND consumedAt IS NULL
           RETURNING ${USE_COLUMNS}`,
          now,
          now,
          once.grantId,
        )
        .toArray();
      if (done.length !== 1) return { ok: false };
      recordRedeem(storage, done[0]!, once.grantId, "once", now);
      return ok(once.grantId, "once", once.expiresAt);
    }
    const reusable = storage.sql
      .exec<{ grantId: string; expiresAt: number } & GrantUseRow & Record<string, SqlStorageValue>>(
        `SELECT grantId, expiresAt, ${USE_COLUMNS} FROM "grant"
         WHERE mode = 'reusable' AND deployment = ? AND principal = ? AND sessionRef = ?
           AND capability = ? AND targetKey = ? AND revokedAt IS NULL AND expiresAt > ?
           AND (releaseRef IS NULL OR requestDigest = ?)
         ORDER BY (releaseRef IS NOT NULL) DESC, expiresAt DESC, grantId LIMIT 1`,
        a.deployment,
        a.principal,
        a.sessionRef,
        a.capability,
        a.targetKey,
        now,
        a.requestDigest,
      )
      .toArray()[0];
    if (reusable === undefined) return { ok: false };
    storage.sql.exec(`UPDATE "grant" SET lastCheckedAt = ? WHERE grantId = ?`, now, reusable.grantId);
    recordRedeem(storage, reusable, reusable.grantId, "reusable", now);
    return ok(reusable.grantId, "reusable", reusable.expiresAt);
  });
}

/** The stored grant columns a use event records (`GrantUseRow`). */
const USE_COLUMNS = "approvalRef, deployment, capability, targetKey, sessionRef";

/**
 * Inside the redeem transaction: the `grant.redeemed` history and outbox row
 * (`grantUseEvent`, the same shape as `grant.verified-for-release`). `row`
 * holds the matched grant row's stored values, read in this transaction by
 * the redeem's own statements (RETURNING of the once UPDATE, or the
 * reusable SELECT), never the caller's strings (review L1). The user's
 * history keeps `grantRef`; it is stripped before forwarding (the tenant
 * chain links the grant by `approvalRef`). The mode goes in `state`.
 */
function recordRedeem(storage: DurableObjectStorage, row: GrantUseRow, grantId: string, mode: GrantMode, now: number): void {
  recordEvent(storage.sql, grantUseEvent(row, "grant.redeemed", grantId, now, { state: mode }));
}

function ok(grantId: string, mode: GrantMode, expiresAt: number): RedeemResult {
  return { ok: true, grantId, mode, expiresAt: new Date(expiresAt).toISOString(), leaseSeconds: LEASE_SECONDS };
}

/**
 * `checkGrant`: valid only for this binding's own grant, not revoked, not
 * expired, and (for a once-grant) already redeemed.
 *
 * A liveness check, not a use of the grant: callers poll it often during
 * an operation, so it writes no history or outbox row (plan item 105). The
 * use is recorded once, at `redeem`.
 */
export function check(storage: DurableObjectStorage, a: CheckInput, now: number): { valid: boolean; leaseSeconds: number } {
  ensureSchema(storage);
  const invalid = { valid: false, leaseSeconds: LEASE_SECONDS };
  if (!bindingOk(a) || !isId(a.grantId)) return invalid;
  const res = mutate(
    storage,
    `UPDATE "grant" SET lastCheckedAt = ?
     WHERE grantId = ? AND deployment = ? AND principal = ? AND sessionRef = ?
       AND revokedAt IS NULL AND expiresAt > ? AND (mode = 'reusable' OR consumedAt IS NOT NULL)`,
    now,
    a.grantId,
    a.deployment,
    a.principal,
    a.sessionRef,
    now,
  );
  return res === 1 ? { valid: true, leaseSeconds: LEASE_SECONDS } : invalid;
}

/**
 * `releaseGrants` (session end): revokes this binding's live grants, or only
 * those of `grantIds` that belong to it. Returns how many were revoked.
 */
export function releaseSession(storage: DurableObjectStorage, a: ReleaseInput, now: number): number {
  ensureSchema(storage);
  if (!bindingOk(a)) return 0;
  const base = `UPDATE "grant" SET revokedAt = ?, revokedBy = 'session-end'
     WHERE deployment = ? AND principal = ? AND sessionRef = ? AND revokedAt IS NULL`;
  if (a.grantIds === undefined) {
    return mutate(storage, base, now, a.deployment, a.principal, a.sessionRef);
  }
  if (!Array.isArray(a.grantIds)) return 0;
  const ids = [...new Set(a.grantIds.filter(isId))];
  return storage.transactionSync(() => {
    let n = 0;
    for (const id of ids) {
      n += mutate(storage, `${base} AND grantId = ?`, now, a.deployment, a.principal, a.sessionRef, id);
    }
    return n;
  });
}

/**
 * Records the caller's outcome on its own redeemed-once or reusable grant;
 * the first outcome is kept. A grant of another binding, an unredeemed once
 * grant, or an unknown id changes nothing. Returns whether a row was updated.
 */
export function reportOutcome(storage: DurableObjectStorage, a: OutcomeInput): boolean {
  ensureSchema(storage);
  if (a.outcome !== "executed" && a.outcome !== "failed") throw refusal("invalid_request");
  const status = a.upstreamStatus;
  if (status !== undefined && !(Number.isInteger(status) && status >= 100 && status <= 599)) {
    throw refusal("invalid_request");
  }
  if (!bindingOk(a) || !isId(a.grantId)) return false;
  const res = mutate(
    storage,
    `UPDATE "grant" SET outcome = ?, upstreamStatus = ?
     WHERE grantId = ? AND deployment = ? AND principal = ? AND sessionRef = ?
       AND (mode = 'reusable' OR consumedAt IS NOT NULL) AND outcome IS NULL`,
    a.outcome,
    status ?? null,
    a.grantId,
    a.deployment,
    a.principal,
    a.sessionRef,
  );
  return res === 1;
}

/**
 * A redeemed, unreleased once grant that may still release (its window can
 * outlast the once-grant expiry). An unredeemed one can be redeemed only
 * until its own `expiresAt`, so it is live only until then (Mythos final I2).
 */
const RELEASABLE_ONCE = `(g.mode = 'once' AND g.consumedAt IS NOT NULL AND g.releasedAt IS NULL AND g.releaseNotAfter IS NOT NULL)`;
/**
 * How far a once grant's release window can outlast its expiry: the window
 * is at most `RELEASE_WINDOW_MAX_MS` and the life at least
 * `ONCE_GRANT_MIN_MS` after the same approval time. So every grant
 * `listOwn` shows has `expiresAt > now - LISTED_SLACK_MS`, a bound
 * `grant_by_expiry` can serve.
 */
const LISTED_SLACK_MS = RELEASE_WINDOW_MAX_MS - ONCE_GRANT_MIN_MS;

/**
 * The SELECT of `listOwn`, bound `(now - LISTED_SLACK_MS, now, now)`
 * (exported for the query-plan test). The first bound lets
 * `grant_by_expiry` serve it (simplify, item 109).
 */
export const LIST_OWN_SQL = `SELECT g.grantId AS grantId, g.approvalId AS approvalId, g.deployment AS deployment, g.principal AS principal,
         g.capability AS capability, g.targetKey AS targetKey, g.sessionRef AS sessionRef, g.mode AS mode,
         g.createdAt AS createdAt,
         CASE WHEN ${RELEASABLE_ONCE} AND g.releaseNotAfter > g.expiresAt THEN g.releaseNotAfter ELSE g.expiresAt END AS expiresAt,
         g.consumedAt AS consumedAt,
         g.lastCheckedAt AS lastCheckedAt, g.outcome AS outcome, g.upstreamStatus AS upstreamStatus,
         a.targetKind AS targetKind, a.targetValue AS targetValue
  FROM "grant" g LEFT JOIN approval a ON a.approvalId = g.approvalId
  WHERE g.expiresAt > ? AND g.revokedAt IS NULL AND (g.expiresAt > ? OR (${RELEASABLE_ONCE} AND g.releaseNotAfter > ?))
  ORDER BY g.createdAt DESC, g.grantId`;

/**
 * The user's live grants (not revoked, not expired), newest first, for the
 * /grants page. A redeemed, unreleased once release grant is listed until
 * its release window end (and shows that end); an unredeemed one only until
 * its own expiry (Mythos final I2). The plain-text target is looked up from
 * the approval record by a LEFT JOIN rather than stored on the grant; it is
 * null when the approval row has been tidied (the page then shows the
 * targetKey digest). Both tables exist together (`USER_SCHEMA`).
 */
export function listOwn(storage: DurableObjectStorage, now: number): GrantRow[] {
  ensureSchema(storage);
  return storage.sql
    .exec<GrantRow & Record<string, SqlStorageValue>>(LIST_OWN_SQL, now - LISTED_SLACK_MS, now, now)
    .toArray()
    .map((r) => ({ ...r }));
}

function checkBy(by: unknown): string {
  if (typeof by !== "string" || by.length === 0 || by.length > REVOKED_BY_MAX) throw refusal("invalid_request");
  return by;
}

/** Revokes one grant of this user. Returns whether it was live-unrevoked. */
export function revoke(storage: DurableObjectStorage, grantId: string, by: string, now: number): boolean {
  ensureSchema(storage);
  const who = checkBy(by);
  if (!isId(grantId)) return false;
  return (
    mutate(storage, `UPDATE "grant" SET revokedAt = ?, revokedBy = ? WHERE grantId = ? AND revokedAt IS NULL`, now, who, grantId) ===
    1
  );
}

/** Revokes every unrevoked grant (deprovisioning, admin). Returns the count. */
export function revokeAll(storage: DurableObjectStorage, reason: string, now: number): number {
  ensureSchema(storage);
  const why = checkBy(reason);
  return mutate(storage, `UPDATE "grant" SET revokedAt = ?, revokedBy = ? WHERE revokedAt IS NULL`, now, why);
}

/** When `tidy` next has work: 24 h after the earliest expiry, or null. */
export function nextDeadline(storage: DurableObjectStorage): number | null {
  ensureSchema(storage);
  const row = storage.sql.exec<{ m: number | null }>(`SELECT MIN(expiresAt) AS m FROM "grant"`).one();
  return row.m === null ? null : row.m + GRANT_TIDY_AFTER_MS;
}

/** `tidy`'s statement, bound to `now - GRANT_TIDY_AFTER_MS` so it walks `grant_by_expiry`; `mutate` appends the RETURNING. */
export const TIDY_GRANTS_SQL = `DELETE FROM "grant" WHERE expiresAt <= ?`;

/** Deletes grants 24 h after their expiry (release columns and all). Returns how many. */
export function tidy(storage: DurableObjectStorage, now: number): number {
  ensureSchema(storage);
  return mutate(storage, TIDY_GRANTS_SQL, now - GRANT_TIDY_AFTER_MS);
}

/** The grant methods the UserDO exposes (P1-13 delegates one line each). */
export interface GrantsRpc {
  redeemGrant(a: RedeemInput): Promise<RedeemResult>;
  checkGrant(a: CheckInput): Promise<{ valid: boolean; leaseSeconds: number }>;
  releaseGrants(a: ReleaseInput): Promise<number>;
  reportGrantOutcome(a: OutcomeInput): Promise<boolean>;
  listGrants(): Promise<GrantRow[]>;
  revokeGrant(grantId: string, by: string): Promise<boolean>;
  revokeAllGrants(reason: string): Promise<number>;
}

/**
 * Every method checks the object binding (Q18) before touching a grant. A
 * successful redeem forwards its outbox row to the tenant after the commit
 * and, if the forward fails, arms the alarm to retry it (review M2).
 */
export function grantsRpc(state: UserState, deps: { auditPort?: AuditPort } = {}): GrantsRpc {
  const s = state.storage;
  const guard = <R>(fn: () => R): Promise<R> => {
    try {
      bindWho(state);
      return Promise.resolve(fn());
    } catch (e) {
      return Promise.reject(e);
    }
  };
  return {
    redeemGrant: (a) =>
      guard(() => {
        const r = redeem(s, a, state.now());
        if (r.ok) state.waitUntil(flushAndRearm(state, deps.auditPort));
        return r;
      }),
    checkGrant: (a) => guard(() => check(s, a, state.now())),
    releaseGrants: (a) => guard(() => releaseSession(s, a, state.now())),
    reportGrantOutcome: (a) => guard(() => reportOutcome(s, a)),
    listGrants: () => guard(() => listOwn(s, state.now())),
    revokeGrant: (grantId, by) => guard(() => revoke(s, grantId, by, state.now())),
    revokeAllGrants: (reason) => guard(() => revokeAll(s, reason, state.now())),
  };
}

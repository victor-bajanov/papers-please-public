// SPDX-License-Identifier: BUSL-1.1
/**
 * The device nonce store (PROTOCOL §9.3 step 9; phase 4b D16, D47, B5). One
 * module for every owning object: the TenantDO records the pairs of
 * `enrol` and `enrol/status` (pending keys), the owner's UserDO those of
 * every enrolled-device call. Table, in the owning object's SQLite:
 *
 *   device_nonce(keyid, nonce, expiresAt, PRIMARY KEY (keyid, nonce))
 *
 * - **Recorded only by the caller, after the signature verified**, inside
 *   the same `transactionSync` as the operation it authorises: `recordNonce`
 *   is synchronous and opens no transaction, so a failing operation rolls
 *   the pair back with it and an unauthenticated request never burns one.
 * - **Stale is answered, not recorded.** A `created` more than 60 s from the
 *   object's own `now` (step 5; a request the Worker verified at second
 *   `created + 60` and the object sees a second later) is `"stale"`: nothing
 *   is read or written, and the caller answers 401 `stale`.
 * - **Live while it can pass step 5.** `expiresAt = (created + 61) × 1000`
 *   ms: the pair is live while `floor(now / 1000) ≤ created + 60`. Only live
 *   rows count against the limits.
 * - **Replayed while its row exists.** Any row for the pair, live or not, is
 *   `"replayed"`, whatever `created` the replay carries.
 * - **Deleted only `NONCE_PRUNE_SLACK_MS` (121 s) after expiry.** Each call
 *   deletes at most `NONCE_PRUNE_BATCH` such rows (oldest first) and the
 *   pair's own. A clock that steps forward and back by up to the slack
 *   therefore never frees a pair that can still pass step 5 (review finding
 *   1). Under a steady clock a row exists at most 242 s and the table holds
 *   at most about twice the live set. Residual: a forward step of more than
 *   the slack beyond a row's expiry, followed by a step back into its window,
 *   frees the rows it prunes (up to 200 per call made during the step).
 * - **No high-water mark.** Each row's expiry comes from its own `created`,
 *   which is within 60 s of the `now` that wrote it, so one far-future clock
 *   step costs only the rows written during it, each until its own expiry.
 * - **Capped per keyid and per store, fail closed.** At `perKeyCap` live
 *   rows of its keyid, or `cap` live rows in all, a new pair is `"full"`
 *   (the caller answers it as `replayed_nonce`); nothing is evicted, so no
 *   live pair can be pushed out and replayed. The per-keyid limit is checked
 *   first, so one key's flood fills only its own share (D47): callers pass
 *   `TENANT_NONCE_PER_KEY` (100 pending enrolments × 64 < 10 000) or
 *   `USER_NONCE_PER_KEY` (20 devices × 256 < 10 000).
 *
 * Malformed arguments are a caller bug and throw `invalid_request` before
 * anything is read or written.
 */
import { isDeviceId } from "@papers-please/contract";
import { refusal } from "../util/errors";

/** Live rows a store holds at most (D16). */
export const NONCE_STORE_CAP = 10_000;
/** Live rows one pending key holds at most in a TenantDO store (D47). */
export const TENANT_NONCE_PER_KEY = 64;
/** Live rows one enrolled device holds at most in its owner's UserDO store (D47). */
export const USER_NONCE_PER_KEY = 256;
/** Deletable rows removed at most per call (D16). */
export const NONCE_PRUNE_BATCH = 200;
/** How long after its expiry a row is kept (review finding 1). */
export const NONCE_PRUNE_SLACK_MS = 121_000;
/** PROTOCOL §9.3 step 5: `|now − created| ≤ 60`, in seconds. */
const CLOCK_WINDOW_SECONDS = 60;
/** A pair is live until `created + 61` s (PROTOCOL §9.3: "until `now > created + 60`"). */
const KEEP_SECONDS = CLOCK_WINDOW_SECONDS + 1;

/** The §9.1 `nonce`: base64url of 16 random bytes, 22 characters, the last canonical. */
export const NONCE = /^[A-Za-z0-9_-]{21}[AQgw]$/;

export type NonceOutcome = "recorded" | "replayed" | "full" | "stale";

/** Creates the table and its expiry index when missing. Run on every call, never memoised (a rolled-back transaction would outlive a memo). */
export function ensureNonceTable(sql: SqlStorage): void {
  sql.exec(`CREATE TABLE IF NOT EXISTS device_nonce (
    keyid TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expiresAt INTEGER NOT NULL,
    PRIMARY KEY (keyid, nonce)
  )`);
  sql.exec("CREATE INDEX IF NOT EXISTS device_nonce_expires ON device_nonce (expiresAt)");
}

function isCount(x: unknown): x is number {
  return typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
}

/**
 * Records `(keyid, nonce)` of a request whose signature verified, signed at
 * `created` (Unix seconds) and received at `now` (ms): `"recorded"`;
 * `"stale"` when `created` is outside the step-5 window of `now`;
 * `"replayed"` when the pair's row exists; `"full"` when the keyid holds
 * `perKeyCap` live pairs or the store `cap`. Synchronous; call it inside the
 * `transactionSync` of the operation the request authorises.
 */
export function recordNonce(
  sql: SqlStorage,
  keyid: string,
  nonce: string,
  created: number,
  now: number,
  perKeyCap: number,
  cap: number = NONCE_STORE_CAP,
): NonceOutcome {
  if (typeof keyid !== "string" || !isDeviceId(keyid) || typeof nonce !== "string" || !NONCE.test(nonce)) throw refusal("invalid_request");
  if (!isCount(created) || !isCount(now) || !isCount(perKeyCap) || perKeyCap < 1 || !isCount(cap) || cap < 1) throw refusal("invalid_request");
  // step 5 again, on the object's clock: no stored row is live beyond now + 121 s
  if (Math.abs(Math.floor(now / 1000) - created) > CLOCK_WINDOW_SECONDS) return "stale";
  ensureNonceTable(sql);
  const deletable = now - NONCE_PRUNE_SLACK_MS;
  sql.exec(
    "DELETE FROM device_nonce WHERE rowid IN (SELECT rowid FROM device_nonce WHERE expiresAt <= ? ORDER BY expiresAt LIMIT ?)",
    deletable,
    NONCE_PRUNE_BATCH,
  );
  sql.exec("DELETE FROM device_nonce WHERE keyid = ? AND nonce = ? AND expiresAt <= ?", keyid, nonce, deletable);
  if (sql.exec("SELECT 1 FROM device_nonce WHERE keyid = ? AND nonce = ?", keyid, nonce).toArray().length > 0) return "replayed";
  const ownLive = sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM device_nonce WHERE keyid = ? AND expiresAt > ?", keyid, now).one().n;
  if (ownLive >= perKeyCap) return "full";
  const live = sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM device_nonce WHERE expiresAt > ?", now).one().n;
  if (live >= cap) return "full";
  sql.exec("INSERT INTO device_nonce (keyid, nonce, expiresAt) VALUES (?, ?, ?)", keyid, nonce, (created + KEEP_SECONDS) * 1000);
  return "recorded";
}

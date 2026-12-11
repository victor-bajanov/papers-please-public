// SPDX-License-Identifier: BUSL-1.1
/**
 * Ceremony nonces (§5.1 `nonce`, §5.4 step 1, Q10). A nonce is 32 random
 * bytes, lives 60 seconds, and is bound to exactly one approval or one
 * purpose, to the Access identity it was issued to (`identityRef`) and to a
 * `bindingDigest` (for an approval, its `displaySnapshotDigest`; for a
 * purpose, the digest of what the action does). It is single use: consuming
 * it deletes the row (§5.1 "deleted when used"), so a replay finds nothing
 * (Y1); a nonce presented for another approval (Y2), identity (Y3), purpose
 * or binding is refused and stays unused.
 *
 * `checkUnused` is a pure read for the pre-verification step; `consumeInTx`
 * runs inside the caller's `transactionSync` (P1-08 `sideEffects`), so a
 * later failure in that transaction leaves the nonce unused.
 *
 * Schema (this module owns it):
 *   nonce(nonce TEXT PK, approvalId TEXT NULL, purpose TEXT NULL,
 *         identityRef TEXT, bindingDigest TEXT, expiresAt INTEGER)
 * exactly one of approvalId / purpose is set. §5.1's `usedAt` is not stored
 * because a used nonce is deleted at once.
 *
 * Card D2: the purpose `standing-create` (configured standing approval on
 * `/grants`) carries the spec digest as its `bindingDigest`, and
 * `challengeFor` answers `standingChallenge` for it. The staged spec itself
 * lives in `standing_begin` (`standing/staging.ts`), keyed by the nonce.
 */
import { isDigestHex, isPurpose, purposeChallenge, standingChallenge, type Purpose } from "../passkeys/challenge";
import { refusal } from "../util/errors";
import { isId, isToken, newNonce } from "../util/ids";
import type { UserState } from "./state";

export const NONCE_TTL_MS = 60_000;

export type NonceBinding = ({ approvalId: string; purpose?: never } | { purpose: Purpose; approvalId?: never }) & {
  /** hex(SHA-256(LP(issuer) ‖ LP(subject))) of the identity the nonce is issued to (Q10). */
  identityRef: string;
  bindingDigest: string;
};

interface NonceRow extends Record<string, SqlStorageValue> {
  approvalId: string | null;
  purpose: string | null;
  identityRef: string;
  bindingDigest: string;
  expiresAt: number;
}

/**
 * Creates the table when missing. Run on every call, never memoised: a memo
 * set inside a transaction that later rolls back would outlive the table.
 */
function ensureSchema(sql: SqlStorage): void {
  sql.exec(
    `CREATE TABLE IF NOT EXISTS nonce (
       nonce TEXT PRIMARY KEY,
       approvalId TEXT,
       purpose TEXT,
       identityRef TEXT NOT NULL,
       bindingDigest TEXT NOT NULL,
       expiresAt INTEGER NOT NULL,
       CHECK ((approvalId IS NULL) <> (purpose IS NULL))
     )`,
  );
  sql.exec("CREATE INDEX IF NOT EXISTS nonce_expires ON nonce (expiresAt)");
}

/** The binding's scope as columns, or null when it is malformed. */
function scopeOf(b: unknown): { approvalId: string | null; purpose: string | null; identityRef: string; bindingDigest: string } | null {
  if (typeof b !== "object" || b === null) return null;
  const { approvalId, purpose, identityRef, bindingDigest } = b as Record<string, unknown>;
  if (!isDigestHex(identityRef) || !isDigestHex(bindingDigest)) return null;
  if (approvalId !== undefined && purpose === undefined && isId(approvalId)) {
    return { approvalId, purpose: null, identityRef, bindingDigest };
  }
  if (purpose !== undefined && approvalId === undefined && isPurpose(purpose)) {
    return { approvalId: null, purpose, identityRef, bindingDigest };
  }
  return null;
}

/**
 * Mints a nonce for `binding`, valid for 60 s from `now`; it replaces any
 * earlier nonce for the same approval or purpose and identity, and (for an
 * assertion ceremony: an approval or any purpose but `enrol`) makes it this
 * user's one current passkey ceremony.
 */
export function mint(sql: SqlStorage, binding: NonceBinding, now: number): string {
  const s = scopeOf(binding);
  if (s === null || !Number.isSafeInteger(now)) throw refusal("invalid_request");
  ensureSchema(sql);
  // At most one live ceremony per (approval | purpose, identity): a new mint
  // replaces any earlier nonce for the same pair (§5.4; bounds the table).
  if (s.approvalId !== null) {
    sql.exec("DELETE FROM nonce WHERE approvalId = ? AND identityRef = ?", s.approvalId, s.identityRef);
  } else {
    sql.exec("DELETE FROM nonce WHERE purpose = ? AND identityRef = ?", s.purpose, s.identityRef);
  }
  const nonce = newNonce();
  sql.exec(
    "INSERT INTO nonce (nonce, approvalId, purpose, identityRef, bindingDigest, expiresAt) VALUES (?, ?, ?, ?, ?, ?)",
    nonce,
    s.approvalId,
    s.purpose,
    s.identityRef,
    s.bindingDigest,
    now + NONCE_TTL_MS,
  );
  if (claimsCeremony(s)) claimPasskeyCeremony(sql, nonce, now);
  return nonce;
}

// ---------------------------------------------------------------------------
// One passkey ceremony at a time per user (moved here from P1-10's
// approve-service, P1-10 review S1). A passkey's counter only grows, and a
// counter that fails the §5.8 rule suspends it. If two assertion ceremonies
// of one user were live at once, the second assertion (higher counter)
// could commit first and the first would then look like a clone. So each
// user object holds one current ceremony (`passkey_ceremony`, a single row):
// minting an assertion nonce (an approval, or any purpose but `enrol`, the
// registration nonce) claims it and supersedes the previous one;
// `verifyUserAssertion` refuses a nonce that is not current as `replay`
// before looking at its signature or counter; `commitAssertionInTx` ends it
// inside the decision's transaction. A claim expires with its nonce
// (`NONCE_TTL_MS`), so a stale claim never locks the user out, and a new
// mint always replaces it. Every ceremony joins by construction.

/** Whether a nonce for this binding is for an assertion ceremony (claims the slot). */
function claimsCeremony(s: { approvalId: string | null; purpose: string | null }): boolean {
  return s.approvalId !== null || s.purpose !== "enrol";
}

function ensureCeremonyTable(sql: SqlStorage): void {
  sql.exec(
    `CREATE TABLE IF NOT EXISTS passkey_ceremony (
       slot INTEGER PRIMARY KEY CHECK (slot = 1),
       nonce TEXT NOT NULL,
       expiresAt INTEGER NOT NULL
     )`,
  );
}

/** Makes `nonce` (minted at `now`) this user's one current ceremony. Called by `mint`. */
function claimPasskeyCeremony(sql: SqlStorage, nonce: string, now: number): void {
  ensureCeremonyTable(sql);
  sql.exec("INSERT OR REPLACE INTO passkey_ceremony (slot, nonce, expiresAt) VALUES (1, ?, ?)", nonce, now + NONCE_TTL_MS);
}

/** Whether `nonce` is this user's current, unexpired passkey ceremony. Pure read. */
export function isCurrentPasskeyCeremony(sql: SqlStorage, nonce: unknown, now: number): boolean {
  if (!isToken(nonce)) return false;
  ensureCeremonyTable(sql);
  const row = sql.exec<{ nonce: string; expiresAt: number }>("SELECT nonce, expiresAt FROM passkey_ceremony WHERE slot = 1").toArray()[0];
  return row !== undefined && row.nonce === nonce && now < row.expiresAt;
}

/**
 * Inside the commit's `transactionSync`: requires `nonce` to be the current
 * ceremony (else throws `invalid_request`, aborting the commit) and ends it.
 * `commitAssertionInTx` calls it; services do not need to.
 */
export function endPasskeyCeremonyInTx(sql: SqlStorage, nonce: string, now: number): void {
  if (!isCurrentPasskeyCeremony(sql, nonce, now)) throw refusal("invalid_request");
  sql.exec("DELETE FROM passkey_ceremony WHERE slot = 1");
}

/** Whether `nonce` exists, is unexpired and was minted for exactly `expect`. */
function matches(sql: SqlStorage, nonce: unknown, expect: unknown, now: number): boolean {
  const want = scopeOf(expect);
  if (want === null || !isToken(nonce)) return false;
  ensureSchema(sql);
  const row = sql
    .exec<NonceRow>("SELECT approvalId, purpose, identityRef, bindingDigest, expiresAt FROM nonce WHERE nonce = ?", nonce)
    .toArray()[0];
  return (
    row !== undefined &&
    now < row.expiresAt &&
    row.approvalId === want.approvalId &&
    row.purpose === want.purpose &&
    row.identityRef === want.identityRef &&
    row.bindingDigest === want.bindingDigest
  );
}

/** Pure read: true when `nonce` could be consumed for `expect` at `now`. */
export function checkUnused(sql: SqlStorage, nonce: string, expect: NonceBinding, now: number): boolean {
  return matches(sql, nonce, expect, now);
}

/**
 * Consumes `nonce` for `expect`: call inside the decision's
 * `transactionSync`. Throws `invalid_request` (and changes nothing) when the
 * nonce is unknown, used, expired, or minted for another approval, purpose,
 * identity or binding.
 */
export function consumeInTx(sql: SqlStorage, nonce: string, expect: NonceBinding, now: number): void {
  if (!matches(sql, nonce, expect, now)) throw refusal("invalid_request");
  sql.exec("DELETE FROM nonce WHERE nonce = ?", nonce);
}

/** Deletes expired nonces; returns how many. */
export function tidy(sql: SqlStorage, now: number): number {
  ensureSchema(sql);
  return sql.exec("DELETE FROM nonce WHERE expiresAt <= ? RETURNING nonce", now).toArray().length;
}

/** The earliest expiry among stored nonces (when `tidy` has work), or null. */
export function nextDeadline(sql: SqlStorage): number | null {
  ensureSchema(sql);
  const row = sql.exec<{ t: number | null }>("SELECT MIN(expiresAt) AS t FROM nonce").one();
  return row.t ?? null;
}

/** The methods the user object exposes for nonces (P1-13 delegates to these). */
export interface NoncesRpc {
  mintNonce(binding: NonceBinding): Promise<string>;
}

export function noncesRpc(state: UserState): NoncesRpc {
  return {
    mintNonce: async (binding) => mint(state.storage.sql, binding, state.now()),
  };
}

/**
 * The challenge (as base64url and bytes) for `nonce` minted for purpose
 * binding `b` in this object: the standing challenge over the binding digest
 * (the spec digest) for `standing-create` (Card D2, §4.3), else the purpose
 * challenge. An approval binding has neither (`invalid_request`).
 */
export function challengeFor(state: UserState, b: NonceBinding, nonce: string) {
  if (b.purpose === "standing-create") return standingChallenge(nonce, state.who.tenant, state.who.userId, b.bindingDigest);
  return purposeChallenge(b.purpose as Purpose, nonce, state.who.tenant, state.who.userId, b.bindingDigest);
}

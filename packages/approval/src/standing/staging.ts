// SPDX-License-Identifier: BUSL-1.1
/**
 * Ceremony staging of a standing spec (Card D2, S5, §4.2, §4.3, SA-R7).
 *
 * A creating ceremony is begun (`/begin` on the approval page, or
 * `/standing/begin` on `/grants`) with a spec the server has validated; the
 * spec is staged here under the ceremony's nonce, and the passkey challenge
 * binds its digest (`approvalChallenge`'s `standingSpecDigest`, or
 * `standingChallenge`). When the assertion comes back, the finishing step
 * takes the staged spec, naming the digest it verified, in the same
 * transaction that consumes the nonce and creates the row, so what is
 * created is exactly what was signed.
 *
 * Table `standing_begin` (D1's `USER_SCHEMA` step; this module adds no DDL,
 * SA9): nonce PK, approvalId NULL (the approval a timed spec rides on; NULL
 * for a configured creation), spec (B1's canonical JSON), specDigest (B1's
 * `specDigest`), expiresAt (ms).
 *
 * The slot fixes the kind: a `timed` spec is staged only on an approval
 * (the approval page, §4.2), a `configured` one only on none (`/grants`,
 * §4.3). A stored row that breaks the rule is damaged.
 *
 *   stageSpecInTx(sql, nonce, approvalId | null, spec, digest, now): void
 *     Call in the same transaction as, and after, the `mint` of `nonce`,
 *     with the same `now`; the row expires at `now + STAGE_TTL_MS`, with the
 *     nonce. `spec` must be one B1 parsed (`validateSpec` / `parseStoredSpec`),
 *     else throws `unavailable`. `invalid_request` unless: `nonce` is a
 *     token that is live in the nonce table, `approvalId` null or an id and
 *     matching the kind, `now` a safe integer, `digest` the spec's digest,
 *     the nonce not already staged, and fewer than `STAGE_MAX_LIVE` rows left
 *     after the sweep. The sweep deletes rows that are expired, have a
 *     damaged expiry (not an integer, or beyond `now + STAGE_TTL_MS`), or
 *     whose nonce is gone (superseded by a later mint, used or tidied).
 *     Nothing is replaced. A refusal throws, so the caller's transaction
 *     rolls the `mint` back.
 *   stagedDigest(sql, nonce, approvalId | null, now): string | null
 *     Pure read (deletes nothing) with exactly `take`'s checks: the staged
 *     digest, or null for a malformed argument, an unknown nonce, an expired
 *     row, a row staged for another approval or none, or a damaged row.
 *   takeStagedSpecInTx(sql, nonce, approvalId | null, expectDigest, now): { spec, specDigest } | null
 *     Single use: the row is deleted when taken, in the caller's
 *     transaction (a rollback keeps it). Null for a malformed argument
 *     (`expectDigest` must be 64 lower-case hex), an unknown nonce, an
 *     expired row (`expiresAt <= now`, deleted), a row staged for another
 *     approval or none (strict: null and an id never match; the row stays
 *     for its own caller), a damaged row: one that no longer re-reads
 *     (`parseStoredSpec`), is not canonical, breaks the kind rule, or does
 *     not hash to its stored digest (deleted: a tampered row is never created
 *     from), and a row whose digest is not `expectDigest` (the row stays).
 *     `spec` is freshly parsed by B1; `specDigest` is its digest.
 *
 * `now` is the caller's server clock; nothing here reads a client time.
 *
 * Caller duties (F1, G1). Before the async assertion check, read the digest
 * with `stagedDigest` and compute the challenge over it (F1: `""` when it
 * is null; G1: it must equal the `standing-create` nonce's
 * `bindingDigest`). Inside the decision's transaction, take with that same
 * digest. A null take after a non-null read must abort the ceremony (throw),
 * never fall back to an ordinary approval. Then validate the spec again
 * against current policy (`createStandingInTx`) and `armStandingAlarm`
 * after the commit.
 */
import { NONCE_TTL_MS } from "../user/nonces";
import { ensureUserSchema } from "../storage/migrate";
import { refusal } from "../util/errors";
import { isId, isToken } from "../util/ids";
import { isDigestHex } from "../passkeys/challenge";
import { canonicalSpec, parseStoredSpec, specDigestSync, type StandingSpec } from "./spec";
import { isTime } from "./time";

/** A staged spec lives no longer than the nonce it is staged under. */
export const STAGE_TTL_MS = NONCE_TTL_MS;

/** At most this many unexpired staged specs per user (bounds the table). */
export const STAGE_MAX_LIVE = 16;

export interface StagedSpec {
  spec: StandingSpec;
  specDigest: string;
}

interface StagedRow extends Record<string, SqlStorageValue> {
  approvalId: string | null;
  spec: string;
  specDigest: string;
  expiresAt: number;
}

function isApprovalArg(x: unknown): x is string | null {
  return x === null || isId(x);
}

/** A timed spec rides on an approval; a configured one on none. */
function kindFitsSlot(spec: StandingSpec, approvalId: string | null): boolean {
  return (approvalId === null) === (spec.kind === "configured");
}

/** Whether `nonce` is live (`expiresAt > now`) in the nonce table (user/nonces.ts). */
function nonceIsLive(sql: SqlStorage, nonce: string, now: number): boolean {
  if (sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nonce'").toArray().length === 0) return false;
  return sql.exec("SELECT 1 FROM nonce WHERE nonce = ? AND expiresAt > ?", nonce, now).toArray().length > 0;
}

/** Stages `spec` (one B1 parsed) under `nonce`, minted at `now` in this transaction; see the module comment. */
export function stageSpecInTx(sql: SqlStorage, nonce: string, approvalId: string | null, spec: StandingSpec, digest: string, now: number): void {
  if (!isToken(nonce) || !isApprovalArg(approvalId) || !isTime(now)) throw refusal("invalid_request");
  const canonical = canonicalSpec(spec); // throws `unavailable` for anything B1 did not parse
  if (!kindFitsSlot(spec, approvalId)) throw refusal("invalid_request");
  if (typeof digest !== "string" || specDigestSync(spec) !== digest) throw refusal("invalid_request");
  ensureUserSchema(sql);
  if (!nonceIsLive(sql, nonce, now)) throw refusal("invalid_request");
  sql.exec(
    "DELETE FROM standing_begin WHERE typeof(expiresAt) <> 'integer' OR expiresAt <= ?1 OR expiresAt > ?1 + ?2",
    now,
    STAGE_TTL_MS,
  );
  sql.exec("DELETE FROM standing_begin WHERE nonce NOT IN (SELECT nonce FROM nonce)");
  if (sql.exec("SELECT 1 FROM standing_begin WHERE nonce = ?", nonce).toArray().length > 0) throw refusal("invalid_request");
  const live = sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_begin").one().n;
  if (live >= STAGE_MAX_LIVE) throw refusal("invalid_request");
  sql.exec(
    "INSERT INTO standing_begin (nonce, approvalId, spec, specDigest, expiresAt) VALUES (?, ?, ?, ?, ?)",
    nonce,
    approvalId,
    canonical,
    digest,
    now + STAGE_TTL_MS,
  );
}

/** The spec re-read from a stored row, or null when it is damaged (SA1). */
function reread(row: StagedRow): StagedSpec | null {
  try {
    if (typeof row.spec !== "string" || typeof row.specDigest !== "string") return null;
    const spec = parseStoredSpec(JSON.parse(row.spec) as unknown);
    if (canonicalSpec(spec) !== row.spec || specDigestSync(spec) !== row.specDigest) return null;
    if (!kindFitsSlot(spec, row.approvalId)) return null;
    return { spec, specDigest: row.specDigest };
  } catch {
    return null;
  }
}

type Lookup = { kind: "none" } | { kind: "drop" } | { kind: "keep" } | { kind: "ok"; staged: StagedSpec };

/** The checks `stagedDigest` and `take` share: what to answer for this row, and whether it is to be deleted. */
function lookup(sql: SqlStorage, nonce: unknown, approvalId: unknown, now: unknown): Lookup {
  if (!isToken(nonce) || !isApprovalArg(approvalId) || !isTime(now)) return { kind: "none" };
  ensureUserSchema(sql);
  const row = sql
    .exec<StagedRow>("SELECT approvalId, spec, specDigest, expiresAt FROM standing_begin WHERE nonce = ?", nonce)
    .toArray()[0];
  if (row === undefined) return { kind: "none" };
  if (!isTime(row.expiresAt) || row.expiresAt <= now) return { kind: "drop" };
  if (row.approvalId !== approvalId) return { kind: "keep" };
  const staged = reread(row);
  return staged === null ? { kind: "drop" } : { kind: "ok", staged };
}

/** Pure read: the digest staged under `nonce` for `approvalId`, or null; see the module comment. */
export function stagedDigest(sql: SqlStorage, nonce: string, approvalId: string | null, now: number): string | null {
  const l = lookup(sql, nonce, approvalId, now);
  return l.kind === "ok" ? l.staged.specDigest : null;
}

/** Takes the spec staged under `nonce` for `approvalId` under `expectDigest` (single use); see the module comment. */
export function takeStagedSpecInTx(
  sql: SqlStorage,
  nonce: string,
  approvalId: string | null,
  expectDigest: string,
  now: number,
): StagedSpec | null {
  if (!isDigestHex(expectDigest)) return null;
  const l = lookup(sql, nonce, approvalId, now);
  if (l.kind === "drop") sql.exec("DELETE FROM standing_begin WHERE nonce = ?", nonce);
  if (l.kind !== "ok" || l.staged.specDigest !== expectDigest) return null;
  sql.exec("DELETE FROM standing_begin WHERE nonce = ?", nonce);
  return l.staged;
}

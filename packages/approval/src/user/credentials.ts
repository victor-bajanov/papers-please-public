// SPDX-License-Identifier: BUSL-1.1
/**
 * The user's passkeys (§5.1 `credential`, §3.2 step 3, §5.8). A credential
 * row lives in exactly one UserDO, so a credential of another user (I2) or
 * of the same person in another tenant (I4) is unknown here.
 *
 * Schema (this module owns it):
 *   credential(credentialId TEXT PK, publicKey BLOB, signCount INTEGER,
 *     transports TEXT (JSON array), aaguid TEXT, backupEligible INTEGER,
 *     backupState INTEGER, label TEXT, createdAt INTEGER,
 *     lastUsedAt INTEGER NULL, enrolledVia TEXT, suspendedAt INTEGER NULL)
 * `suspendedAt` is the addition over §5.1: a credential whose sign counter
 * failed the §5.8 rule is kept (the user sees it on /devices) but can never
 * verify again; removing it is the only way out.
 *
 * Use from an approve or enrol service: mint a nonce (`nonces.ts`), then
 * `verifyUserAssertion` outside the transaction (it awaits crypto), then
 * `commitAssertionInTx` inside the decision's `transactionSync`, which
 * consumes the nonce first and re-checks the counter at commit time.
 */
import { isClean } from "../util/clean-text";
import { refusal } from "../util/errors";
import {
  counterAcceptable,
  isCredentialId,
  isRpHost,
  verifyAssertion,
  type RefusalReason,
  type RegisteredCredential,
  type Result,
} from "../passkeys/webauthn";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { checkUnused, consumeInTx, endPasskeyCeremonyInTx, isCurrentPasskeyCeremony, type NonceBinding } from "./nonces";
import type { UserState } from "./state";

export const ENROLLED_VIA = ["enrol", "recover", "add-passkey"] as const;
export type EnrolledVia = (typeof ENROLLED_VIA)[number];

/** Most code points in a credential label. */
export const MAX_LABEL_CODE_POINTS = 64;
const MAX_PUBLIC_KEY_BYTES = 2048;
const MAX_TRANSPORTS = 8;
const TRANSPORT_RE = /^[a-z-]{1,32}$/;
const AAGUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MAX_COUNTER = 0xffffffff;

export interface NewCredential {
  credentialId: string;
  /** COSE public key. */
  publicKey: Uint8Array;
  signCount: number;
  transports: string[];
  aaguid: string;
  backupEligible: boolean;
  backupState: boolean;
  label: string;
  enrolledVia: EnrolledVia;
}

export interface CredentialRow extends NewCredential {
  createdAt: number;
  lastUsedAt: number | null;
  suspendedAt: number | null;
}

/** A credential without key material, for pages. */
export type CredentialView = Omit<CredentialRow, "publicKey">;

interface SqlRow extends Record<string, SqlStorageValue> {
  credentialId: string;
  publicKey: ArrayBuffer;
  signCount: number;
  transports: string;
  aaguid: string;
  backupEligible: number;
  backupState: number;
  label: string;
  createdAt: number;
  lastUsedAt: number | null;
  enrolledVia: string;
  suspendedAt: number | null;
}

/**
 * Creates the table when missing. Run on every call, never memoised: a memo
 * set inside a transaction that later rolls back would outlive the table.
 */
function ensureSchema(sql: SqlStorage): void {
  sql.exec(
    `CREATE TABLE IF NOT EXISTS credential (
       credentialId TEXT PRIMARY KEY,
       publicKey BLOB NOT NULL,
       signCount INTEGER NOT NULL,
       transports TEXT NOT NULL,
       aaguid TEXT NOT NULL,
       backupEligible INTEGER NOT NULL,
       backupState INTEGER NOT NULL,
       label TEXT NOT NULL,
       createdAt INTEGER NOT NULL,
       lastUsedAt INTEGER,
       enrolledVia TEXT NOT NULL,
       suspendedAt INTEGER
     )`,
  );
}

function sqlOf(state: UserState): SqlStorage {
  ensureSchema(state.storage.sql);
  return state.storage.sql;
}

function fromSql(r: SqlRow): CredentialRow {
  return {
    credentialId: r.credentialId,
    publicKey: new Uint8Array(r.publicKey),
    signCount: r.signCount,
    transports: JSON.parse(r.transports) as string[],
    aaguid: r.aaguid,
    backupEligible: r.backupEligible === 1,
    backupState: r.backupState === 1,
    label: r.label,
    createdAt: r.createdAt,
    lastUsedAt: r.lastUsedAt,
    enrolledVia: r.enrolledVia as EnrolledVia,
    suspendedAt: r.suspendedAt,
  };
}

function isCounter(n: unknown): n is number {
  return Number.isSafeInteger(n) && (n as number) >= 0 && (n as number) <= MAX_COUNTER;
}

function isLabel(x: unknown): x is string {
  if (typeof x !== "string" || x.length === 0 || !isClean(x) || x.trim() !== x) return false;
  return Array.from(x).length <= MAX_LABEL_CODE_POINTS;
}

function validNew(c: NewCredential): boolean {
  return (
    typeof c === "object" &&
    c !== null &&
    isCredentialId(c.credentialId) &&
    c.publicKey instanceof Uint8Array &&
    c.publicKey.length > 0 &&
    c.publicKey.length <= MAX_PUBLIC_KEY_BYTES &&
    isCounter(c.signCount) &&
    Array.isArray(c.transports) &&
    c.transports.length <= MAX_TRANSPORTS &&
    c.transports.every((t) => typeof t === "string" && TRANSPORT_RE.test(t)) &&
    typeof c.aaguid === "string" &&
    AAGUID_RE.test(c.aaguid) &&
    typeof c.backupEligible === "boolean" &&
    typeof c.backupState === "boolean" &&
    isLabel(c.label) &&
    (ENROLLED_VIA as readonly string[]).includes(c.enrolledVia)
  );
}

/** The store's input from a verified registration (P1-06 `verifyRegistration`). */
export function newCredentialFrom(
  reg: RegisteredCredential,
  meta: { label: string; enrolledVia: EnrolledVia },
): NewCredential {
  return {
    credentialId: reg.id,
    publicKey: reg.publicKey,
    signCount: reg.counter,
    transports: [...reg.transports],
    aaguid: reg.aaguid,
    backupEligible: reg.backupEligible,
    backupState: reg.backupState,
    label: meta.label,
    enrolledVia: meta.enrolledVia,
  };
}

/** Stores a verified credential; a malformed one or a duplicate id is `invalid_request`. */
export function add(state: UserState, c: NewCredential): void {
  if (!validNew(c)) throw refusal("invalid_request");
  const sql = sqlOf(state);
  const exists = sql.exec("SELECT 1 FROM credential WHERE credentialId = ?", c.credentialId).toArray().length > 0;
  if (exists) throw refusal("invalid_request");
  sql.exec(
    `INSERT INTO credential (credentialId, publicKey, signCount, transports, aaguid, backupEligible, backupState,
       label, createdAt, lastUsedAt, enrolledVia, suspendedAt)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL)`,
    c.credentialId,
    c.publicKey,
    c.signCount,
    JSON.stringify(c.transports),
    c.aaguid,
    c.backupEligible ? 1 : 0,
    c.backupState ? 1 : 0,
    c.label,
    state.now(),
    c.enrolledVia,
  );
}

export function list(state: UserState): CredentialRow[] {
  return sqlOf(state)
    .exec<SqlRow>("SELECT * FROM credential ORDER BY createdAt, credentialId")
    .toArray()
    .map(fromSql);
}

/** The ids of the credentials not suspended, in `list` order (built on `list`, so a damaged row still throws). */
export function usableCredentialIds(state: UserState): string[] {
  return list(state)
    .filter((c) => c.suspendedAt === null)
    .map((c) => c.credentialId);
}

function getBySql(sql: SqlStorage, id: unknown): CredentialRow | null {
  if (!isCredentialId(id)) return null;
  const r = sql.exec<SqlRow>("SELECT * FROM credential WHERE credentialId = ?", id).toArray()[0];
  return r === undefined ? null : fromSql(r);
}

export function get(state: UserState, id: string): CredentialRow | null {
  return getBySql(sqlOf(state), id);
}

/** Deletes one credential; true when it existed. */
export function remove(state: UserState, id: string): boolean {
  if (!isCredentialId(id)) return false;
  return sqlOf(state).exec("DELETE FROM credential WHERE credentialId = ? RETURNING credentialId", id).toArray().length > 0;
}

/** Every stored credential, suspended ones included. */
export function count(state: UserState): number {
  return sqlOf(state).exec<{ n: number }>("SELECT COUNT(*) AS n FROM credential").one().n;
}

/** Whether a usable (not suspended) credential with `backupEligible = false` exists (§5.7). */
export function hasDeviceBound(state: UserState): boolean {
  return (
    sqlOf(state).exec("SELECT 1 FROM credential WHERE backupEligible = 0 AND suspendedAt IS NULL LIMIT 1").toArray().length > 0
  );
}

/** Deletes every credential (recovery, deprovision); returns how many. */
export function deleteAll(state: UserState): number {
  return sqlOf(state).exec("DELETE FROM credential RETURNING credentialId").toArray().length;
}

function suspendBySql(sql: SqlStorage, id: string, now: number): void {
  sql.exec("UPDATE credential SET suspendedAt = ? WHERE credentialId = ? AND suspendedAt IS NULL", now, id);
}

/**
 * Commits a verified assertion inside the decision's `transactionSync`
 * (P1-08 `sideEffects`): first ends the user's current passkey ceremony
 * (`endPasskeyCeremonyInTx`; a superseded ceremony is refused), then
 * consumes the ceremony nonce (`consumeInTx`),
 * then requires the credential to exist, not be suspended, and `newCounter`
 * to pass `counterAcceptable` against the row as it is now, and writes
 * `signCount` and `lastUsedAt`. Any failure throws `invalid_request`, which
 * aborts the caller's transaction (the nonce stays unused).
 *
 * A counter failure here is never a suspension: both ceremonies passed
 * `verifyUserAssertion` against committed state with live nonces, so the
 * loser of a race between two nonce-bound ceremonies is refused, not treated
 * as a clone (S1). Suspension happens only in `verifyUserAssertion`.
 * Synchronous and queues nothing, so it behaves the same in any transaction.
 */
export function commitAssertionInTx(
  sql: SqlStorage,
  p: { nonce: string; expect: NonceBinding; credentialId: string; newCounter: number; now: number },
): void {
  endPasskeyCeremonyInTx(sql, p.nonce, p.now);
  consumeInTx(sql, p.nonce, p.expect, p.now);
  ensureSchema(sql);
  const row = getBySql(sql, p.credentialId);
  if (row === null || row.suspendedAt !== null || !isCounter(p.newCounter)) throw refusal("invalid_request");
  if (!counterAcceptable(row.signCount, p.newCounter)) throw refusal("invalid_request");
  sql.exec("UPDATE credential SET signCount = ?, lastUsedAt = ? WHERE credentialId = ?", p.newCounter, p.now, p.credentialId);
}

export type AssertionRefusal = RefusalReason | "unknown_credential" | "suspended" | "replay";

/**
 * Verifies a passkey assertion against this user's own credentials (§3.2
 * step 3, §5.4 step 3, §5.8) for a live ceremony: the nonce must be this
 * user's current passkey ceremony, unused, unexpired and minted for
 * `expect` (else `replay`); the credential must be
 * a row in this object and not suspended; `userHandle` must be this
 * object's userId; UP and UV are required; the origin must be exactly
 * `https://<rpID>` and the RP ID hash must match.
 *
 * A validly signed assertion whose counter fails the §5.8 rule suspends the
 * credential and is refused with `counter`, but only when the nonce is
 * still live after the signature check (re-checked synchronously after the
 * await, with no await between that check and the write). A
 * replay of an accepted assertion therefore finds its nonce spent and is a
 * `replay`, never a suspension (S1).
 *
 * Does not consume the nonce or store the counter: the caller does both
 * with `commitAssertionInTx` in the decision's transaction. Any failure is a
 * fixed code; an `origin` that is not `https://<rpID>` is a caller bug and
 * throws `invalid_request`.
 */
export async function verifyUserAssertion(
  state: UserState,
  p: {
    response: AuthenticationResponseJSON;
    challenge: string;
    origin: string;
    rpID: string;
    nonce: string;
    expect: NonceBinding;
  },
): Promise<Result<{ credentialId: string; newCounter: number; userVerified: boolean }, AssertionRefusal>> {
  if (!isRpHost(p.rpID) || p.origin !== `https://${p.rpID}`) throw refusal("invalid_request");
  const sql = sqlOf(state);
  // The nonce must be this user's current ceremony (nonces.ts) and unused.
  // Checked before anything else and again after the await, synchronously
  // before any suspension write.
  const live = () => isCurrentPasskeyCeremony(sql, p.nonce, state.now()) && checkUnused(sql, p.nonce, p.expect, state.now());
  if (!live()) return { ok: false, reason: "replay" };
  const response: unknown = p.response;
  if (typeof response !== "object" || response === null) return { ok: false, reason: "malformed" };
  const id = (response as { id?: unknown }).id;
  if (!isCredentialId(id)) return { ok: false, reason: "malformed" };
  const row = get(state, id);
  if (row === null) return { ok: false, reason: "unknown_credential" };
  if (row.suspendedAt !== null) return { ok: false, reason: "suspended" };
  const v = await verifyAssertion({
    response: p.response,
    expectedChallenge: p.challenge,
    origin: p.origin,
    rpID: p.rpID,
    credential: { id: row.credentialId, publicKey: row.publicKey, counter: row.signCount },
    userId: state.who.userId,
  });
  // Re-checked after the await: another request may have spent the nonce meanwhile.
  if (!live()) return { ok: false, reason: "replay" };
  if (!v.ok) {
    // Stored counters only grow, so a counter that failed against the row
    // read before the await still fails against the row now.
    if (v.reason === "counter") suspendBySql(sql, row.credentialId, state.now());
    return { ok: false, reason: v.reason };
  }
  return { ok: true, credentialId: row.credentialId, newCounter: v.newCounter, userVerified: v.userVerified };
}

/** Credentials that can still verify (not suspended), e.g. for "keep at least one passkey" (P1-11). */
export function countUsable(state: UserState): number {
  return sqlOf(state).exec<{ n: number }>("SELECT COUNT(*) AS n FROM credential WHERE suspendedAt IS NULL").one().n;
}

/** The methods the user object exposes for credentials (P1-13 delegates to these). */
export interface CredentialsRpc {
  listCredentials(): Promise<CredentialView[]>;
  countCredentials(): Promise<number>;
  hasDeviceBoundCredential(): Promise<boolean>;
}

export function credentialsRpc(state: UserState): CredentialsRpc {
  return {
    listCredentials: async () => list(state).map(({ publicKey: _key, ...view }) => view),
    countCredentials: async () => count(state),
    hasDeviceBoundCredential: async () => hasDeviceBound(state),
  };
}

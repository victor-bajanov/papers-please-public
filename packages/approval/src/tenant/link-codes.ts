// SPDX-License-Identifier: BUSL-1.1
/**
 * Self-service principal linking with a user code (§3.3): the device
 * authorisation pattern. A code is 8 characters from the Q10 alphabet,
 * stored only as `sha256(code)`, single use, valid for 10 minutes, and may
 * be looked up at most 5 times; the sixth lookup deletes it. Redeeming links
 * `(deployment, principal)` to the signed-in user (never to someone else's
 * principal) and deletes the code in the same transaction.
 *
 * The 5-lookup limit only stops re-reading a known code; it does nothing
 * against guessing, since a wrong guess finds no row. Guessing is bounded
 * separately: every miss (unknown, malformed, expired or exhausted code, by
 * lookup or by redeem) counts against the caller's server-derived userId and
 * against the tenant, in the same transaction, and once either reaches its
 * limit inside a 10-minute window every further lookup and redeem from that
 * scope is refused, even with the right code (a refused attempt neither
 * counts nor burns the code).
 *
 * A repeated request for the same `(deployment, principal, sessionRef)`
 * while its code is live returns that same code (a retried tool call must
 * not delete the code the user is typing). The store never holds the code:
 * each row has a random `salt`, and the code is
 * `alphabet(HMAC(APPROVAL_STATE_KEY, LP(domain) ‖ LP(salt) ‖ LP(deployment) ‖ LP(principal) ‖ LP(sessionRef) ‖ U32(block)))`,
 * so it can be rederived only with the Worker's key; the row keeps
 * `sha256(code)` for lookups, and a rederived code that no longer hashes to
 * it (rotated key) is replaced. A deployment may hold at most
 * `LINK_CODES_PER_DEPLOYMENT` live codes; beyond that `createLinkCode`
 * returns `rate_limited` with the seconds until its oldest live code expires.
 *
 * Hashing is WebCrypto (async) and happens before the synchronous
 * transaction, so each read-check-write runs without an interleaving await.
 */
import { LIMITS } from "@papers-please/contract";
import { b64url, concatBytes, utf8 } from "../util/bytes";
import { isClean } from "../util/clean-text";
import { refusal } from "../util/errors";
import { USER_CODE_ALPHABET, USER_CODE_LENGTH, isUserCode } from "../util/ids";
import { hmacSha256, importStateKey, lp, sha256Hex, u32 } from "../util/lp";
import type { AuditActor } from "./audit-chain";
import { deploymentArg, linkPrincipal, principalArg, userIdArg } from "./directory";
import { missCounter } from "./miss-counter";
import type { TenantState } from "./state";

export const LINK_CODE_TTL_MS = 10 * 60_000;
export const LINK_CODE_MAX_LOOKUPS = 5;
/** Live (unexpired) codes one deployment may hold at once. */
export const LINK_CODES_PER_DEPLOYMENT = 50;
const CODE_DOMAIN = "papers-please-link-code-v1";

/** Wrong guesses allowed per user, and per tenant, inside one window. */
export const LINK_MISSES_PER_USER = 10;
export const LINK_MISSES_PER_TENANT = 100;
export const LINK_MISS_WINDOW_MS = 10 * 60_000;
/** Control, format (bidi, zero-width), separator and lone-surrogate characters; `isClean` already refuses most, this is explicit. */
const LABEL_UNSAFE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
const SESSION_REF = new RegExp(`^[0-9a-f]{${LIMITS.sessionRefHex}}$`);

export interface LinkCodeRequest {
  deployment: string;
  principal: string;
  sessionRef: string;
  /** The MCP client's label (contract `Caller.clientLabel`), shown on /link (Q25). */
  clientLabel?: string;
}

export interface LinkCodeInfo extends LinkCodeRequest {
  expiresAt: number;
}

export type CreateLinkCodeResult =
  | { ok: true; code: string; expiresAt: number }
  | { ok: false; reason: "rate_limited"; retryAfterSeconds: number };

export type RedeemLinkResult =
  | { ok: true; deployment: string; principal: string; sessionRef: string }
  | { ok: false; reason: "invalid_code" | "user_inactive" | "principal_taken" | "too_many_attempts" };

export interface LinkCodesRpc {
  createLinkCode(req: LinkCodeRequest): Promise<CreateLinkCodeResult>;
  lookupLinkCode(code: string, userId: string): Promise<LinkCodeInfo | null>;
  redeemLinkCode(code: string, userId: string, actor?: AuditActor): Promise<RedeemLinkResult>;
}

function ensureSchema(storage: DurableObjectStorage): void {
  storage.sql.exec(`CREATE TABLE IF NOT EXISTS link_code (
    codeHash TEXT PRIMARY KEY,
    deployment TEXT NOT NULL,
    principal TEXT NOT NULL,
    sessionRef TEXT NOT NULL,
    salt TEXT NOT NULL,
    clientLabel TEXT,
    createdAt INTEGER NOT NULL,
    expiresAt INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
  )`);
  storage.sql.exec("CREATE INDEX IF NOT EXISTS link_code_principal ON link_code (deployment, principal)");
  storage.sql.exec(
    "CREATE TABLE IF NOT EXISTS link_code_miss (scope TEXT PRIMARY KEY, windowStart INTEGER NOT NULL, count INTEGER NOT NULL)",
  );
}

interface StoredCode {
  codeHash: string;
  deployment: string;
  principal: string;
  sessionRef: string;
  salt: string;
  clientLabel: string | null;
  createdAt: number;
  expiresAt: number;
  attempts: number;
  [k: string]: SqlStorageValue;
}

function checkRequest(req: LinkCodeRequest): LinkCodeRequest {
  const { deployment, principal, sessionRef } = req ?? ({} as LinkCodeRequest);
  deploymentArg(deployment);
  principalArg(principal);
  if (typeof sessionRef !== "string" || !SESSION_REF.test(sessionRef)) throw refusal("invalid_request");
  const clientLabel = req.clientLabel;
  if (clientLabel === undefined) return { deployment, principal, sessionRef };
  if (
    typeof clientLabel !== "string" ||
    clientLabel.length === 0 ||
    clientLabel.length > LIMITS.clientLabel ||
    !isClean(clientLabel) ||
    LABEL_UNSAFE.test(clientLabel)
  ) {
    throw refusal("invalid_request");
  }
  return { deployment, principal, sessionRef, clientLabel };
}

/** The link-code miss counter (D13): `LINK_MISSES_PER_USER` and `LINK_MISSES_PER_TENANT` per `LINK_MISS_WINDOW_MS`. */
const misses = missCounter({
  table: "link_code_miss",
  perUser: LINK_MISSES_PER_USER,
  perTenant: LINK_MISSES_PER_TENANT,
  windowMs: LINK_MISS_WINDOW_MS,
});

function codeHash(code: string): Promise<string> {
  return sha256Hex(utf8(code));
}

/** The HMAC key from APPROVAL_STATE_KEY (standard base64, at least 32 bytes); anything else is `unavailable`. */
async function stateKey(env: TenantState["env"]): Promise<CryptoKey> {
  const k = await importStateKey(env.APPROVAL_STATE_KEY);
  if (k === null) throw refusal("unavailable");
  return k;
}

/** The code for `salt` and the request: HMAC output mapped onto the alphabet by rejection sampling (no modulo bias). */
async function deriveCode(key: CryptoKey, salt: string, r: LinkCodeRequest): Promise<string> {
  const n = USER_CODE_ALPHABET.length;
  const limit = 256 - (256 % n);
  let out = "";
  for (let block = 0; out.length < USER_CODE_LENGTH; block++) {
    const mac = await hmacSha256(key, concatBytes(lp(CODE_DOMAIN), lp(salt), lp(r.deployment), lp(r.principal), lp(r.sessionRef), u32(block)));
    for (const b of mac) {
      if (b >= limit) continue;
      out += USER_CODE_ALPHABET[b % n];
      if (out.length === USER_CODE_LENGTH) break;
    }
  }
  return out;
}

/**
 * A code for `(deployment, principal, sessionRef)`: the live one if this
 * session already has one, else a new one (replacing any other code for the
 * same deployment and principal), unless the deployment already holds
 * `LINK_CODES_PER_DEPLOYMENT` live codes for other principals.
 */
export async function createLinkCode(state: TenantState, req: LinkCodeRequest): Promise<CreateLinkCodeResult> {
  ensureSchema(state.storage);
  const r = checkRequest(req);
  const key = await stateKey(state.env);
  const sql = state.storage.sql;

  const live = sql
    .exec<StoredCode>(
      "SELECT * FROM link_code WHERE deployment = ? AND principal = ? AND sessionRef = ? AND expiresAt > ?",
      r.deployment,
      r.principal,
      r.sessionRef,
      state.now(),
    )
    .toArray()[0];
  if (live) {
    const code = await deriveCode(key, live.salt, r);
    const hash = await codeHash(code);
    const still = state.storage.transactionSync(
      () => sql.exec("SELECT 1 FROM link_code WHERE codeHash = ? AND expiresAt > ?", hash, state.now()).toArray().length > 0,
    );
    if (hash === live.codeHash && still) return { ok: true, code, expiresAt: live.expiresAt };
  }

  for (;;) {
    const salt = b64url(crypto.getRandomValues(new Uint8Array(16)));
    const code = await deriveCode(key, salt, r);
    const hash = await codeHash(code);
    const result = state.storage.transactionSync((): CreateLinkCodeResult | null => {
      const now = state.now();
      if (sql.exec("SELECT 1 FROM link_code WHERE codeHash = ?", hash).toArray().length > 0) return null;
      const others = sql
        .exec<{ n: number; oldest: number | null }>(
          "SELECT COUNT(*) AS n, MIN(expiresAt) AS oldest FROM link_code WHERE deployment = ? AND principal <> ? AND expiresAt > ?",
          r.deployment,
          r.principal,
          now,
        )
        .one();
      if (others.n >= LINK_CODES_PER_DEPLOYMENT) {
        return { ok: false, reason: "rate_limited", retryAfterSeconds: Math.max(1, Math.ceil(((others.oldest ?? now) - now) / 1000)) };
      }
      const expiresAt = now + LINK_CODE_TTL_MS;
      sql.exec("DELETE FROM link_code WHERE deployment = ? AND principal = ?", r.deployment, r.principal);
      sql.exec(
        "INSERT INTO link_code (codeHash, deployment, principal, sessionRef, salt, clientLabel, createdAt, expiresAt, attempts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
        hash,
        r.deployment,
        r.principal,
        r.sessionRef,
        salt,
        r.clientLabel ?? null,
        now,
        expiresAt,
      );
      return { ok: true, code, expiresAt };
    });
    if (result !== null) return result;
  }
}

/**
 * What a code links, for the confirmation page, or null (unknown, malformed,
 * expired or out of lookups, or the caller is out of guesses). `userId` is
 * the signed-in user from the directory, never from the request. Every
 * lookup of an existing code counts; the sixth refuses and deletes the code.
 */
export async function lookupLinkCode(state: TenantState, code: string, userId: string): Promise<LinkCodeInfo | null> {
  ensureSchema(state.storage);
  userIdArg(userId);
  const hash = isUserCode(code) ? await codeHash(code) : null;
  return state.storage.transactionSync((): LinkCodeInfo | null => {
    const sql = state.storage.sql;
    const now = state.now();
    if (misses.blocked(sql, userId, now)) return null;
    const row = hash === null ? undefined : sql.exec<StoredCode>("SELECT * FROM link_code WHERE codeHash = ?", hash).toArray()[0];
    if (!row) {
      misses.record(sql, userId, now);
      return null;
    }
    const attempts = row.attempts + 1;
    if (row.expiresAt <= now || attempts > LINK_CODE_MAX_LOOKUPS) {
      sql.exec("DELETE FROM link_code WHERE codeHash = ?", row.codeHash);
      misses.record(sql, userId, now);
      return null;
    }
    sql.exec("UPDATE link_code SET attempts = ? WHERE codeHash = ?", attempts, row.codeHash);
    return {
      deployment: row.deployment,
      principal: row.principal,
      sessionRef: row.sessionRef,
      ...(row.clientLabel !== null ? { clientLabel: row.clientLabel } : {}),
      expiresAt: row.expiresAt,
    };
  });
}

/**
 * Links the code's principal to `userId` (the signed-in user, from the
 * directory) and deletes the code, in one transaction. Refuses a caller out
 * of guesses (`too_many_attempts`), an unknown, expired or exhausted code
 * (`invalid_code`, counted as a miss), an inactive user, and a principal
 * already linked to another user (the code is then kept, so the refusal
 * changes nothing).
 */
export async function redeemLinkCode(state: TenantState, code: string, userId: string, actor?: AuditActor): Promise<RedeemLinkResult> {
  ensureSchema(state.storage);
  userIdArg(userId);
  const hash = isUserCode(code) ? await codeHash(code) : null;
  return state.storage.transactionSync((): RedeemLinkResult => {
    const sql = state.storage.sql;
    const now = state.now();
    if (misses.blocked(sql, userId, now)) return { ok: false, reason: "too_many_attempts" };
    const row = hash === null ? undefined : sql.exec<StoredCode>("SELECT * FROM link_code WHERE codeHash = ?", hash).toArray()[0];
    if (!row) {
      misses.record(sql, userId, now);
      return { ok: false, reason: "invalid_code" };
    }
    if (row.expiresAt <= now || row.attempts > LINK_CODE_MAX_LOOKUPS) {
      sql.exec("DELETE FROM link_code WHERE codeHash = ?", row.codeHash);
      misses.record(sql, userId, now);
      return { ok: false, reason: "invalid_code" };
    }
    const linked = linkPrincipal(
      state,
      { deployment: row.deployment, principal: row.principal, userId, via: "user_code", sessionRef: row.sessionRef },
      actor,
    );
    if (!linked.ok) {
      if (linked.reason === "principal_taken" || linked.reason === "user_inactive") return { ok: false, reason: linked.reason };
      return { ok: false, reason: "invalid_code" };
    }
    sql.exec("DELETE FROM link_code WHERE codeHash = ?", row.codeHash);
    return { ok: true, deployment: row.deployment, principal: row.principal, sessionRef: row.sessionRef };
  });
}

/** The earliest code expiry, for the tenant alarm; null when there is none. */
export function nextLinkCodeDeadline(state: TenantState): number | null {
  ensureSchema(state.storage);
  return state.storage.sql.exec<{ t: number | null }>("SELECT MIN(expiresAt) AS t FROM link_code").one().t;
}

/** Deletes expired codes (returns how many) and miss counters whose window has passed. */
export function tidyLinkCodes(state: TenantState): number {
  ensureSchema(state.storage);
  const now = state.now();
  misses.tidy(state.storage.sql, now);
  return state.storage.sql.exec("DELETE FROM link_code WHERE expiresAt <= ?", now).rowsWritten;
}

export function linkCodesRpc(state: TenantState): LinkCodesRpc {
  return {
    createLinkCode: (req) => createLinkCode(state, req),
    lookupLinkCode: (code, userId) => lookupLinkCode(state, code, userId),
    redeemLinkCode: (code, userId, actor) => redeemLinkCode(state, code, userId, actor),
  };
}

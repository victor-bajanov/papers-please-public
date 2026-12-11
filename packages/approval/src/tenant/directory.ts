// SPDX-License-Identifier: BUSL-1.1
/**
 * The tenant directory (§3.2, §3.3, §3.6, §5.1): users, identity links and
 * principal links. This is where the three identities of §3.2 meet:
 *
 *   identity_link  (issuer, subject)       → userId   unique
 *   principal_link (deployment, principal) → userId   unique
 *
 * A user holds at most one identity link per issuer (a second issuer is
 * allowed during a migration). Email is stored for display and for the one
 * Q14 first-link check in tickets.ts; it is never a lookup key here.
 *
 * A removed user keeps their row (status `removed`) but loses every link, so
 * neither an identity nor a principal resolves to them again, and no link
 * can be added for them.
 *
 * The row type is wider than the contract's `DirectoryUser` (it carries
 * `identityLastSeen`, `enrolled` and `credentialCount`); `toDirectoryUser`
 * narrows it for a `DecisionChannel`.
 */
import { LIMITS, type DirectoryRole, type DirectoryStatus, type DirectoryUser } from "@papers-please/contract";
import { isClean } from "../util/clean-text";
import { refusal } from "../util/errors";
import { isId, newUserId } from "../util/ids";
import { appendAudit, type AuditActor } from "./audit-chain";
import { revokeUserDeviceRows } from "./device-directory";
import { currentPolicyReadonly, type TenantPolicy } from "./policy";
import type { TenantState } from "./state";

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const EMAIL_MAX = 254;
const ISSUER_MAX = 512;
const SUBJECT_MAX = 512;
const DEPLOYMENT_MAX = 64;
const EMAIL_LABEL_MAX = 254;

export interface DirectoryRow {
  userId: string;
  email: string;
  role: DirectoryRole;
  status: DirectoryStatus;
  createdAt: number;
  lastSeenAt: number | null;
  identityLastSeen: number | null;
  enrolled: boolean;
  credentialCount: number;
}

/** Whether a directory row is an active tenant admin: `role === "tenant_admin" && status === "active"`. */
export function isActiveAdmin(row: Pick<DirectoryRow, "role" | "status">): boolean {
  return row.role === "tenant_admin" && row.status === "active";
}

export interface ResolvedUser extends DirectoryRow {
  stale: boolean;
}

/** The active user a principal resolves to, or null; a malformed row is a fault, never an address. */
export function activeUser(u: ResolvedUser | null): ResolvedUser | null {
  if (u === null || u === undefined) return null;
  if (typeof u !== "object" || u.status !== "active") return null;
  if (!isId(u.userId)) throw refusal("unavailable");
  return u;
}

export interface ResolvedIdentity {
  userId: string;
  role: DirectoryRole;
  status: DirectoryStatus;
  /** Whether the user was stale on arrival (before this sign-in refreshed `identityLastSeen`). */
  stale: boolean;
}

export interface IdentityClaim {
  issuer: string;
  subject: string;
  email?: string;
}

export type IdentityLinkVia = "admin" | "enrol_ticket" | "bootstrap";
export type PrincipalLinkVia = "admin" | "user_code";

export type LinkResult =
  | { ok: true }
  | { ok: false; reason: "user_inactive" | "identity_taken" | "issuer_linked" | "principal_taken" };

export type BootstrapResult =
  | { ok: true; userId: string; created: boolean }
  | { ok: false; reason: "already_bootstrapped" | "email_required" };

export interface PrincipalLinkInput {
  deployment: string;
  principal: string;
  userId: string;
  via: PrincipalLinkVia;
  emailLabel?: string;
  /** For the audit row only. */
  sessionRef?: string;
}

export interface UserLinks {
  identities: { issuer: string; subject: string; linkedAt: number; linkedVia: string }[];
  principals: { deployment: string; principal: string; linkedAt: number; linkedVia: string; emailLabel: string | null }[];
}

// ---------------------------------------------------------------------------

function ensureSchema(storage: DurableObjectStorage): void {
  const sql = storage.sql;
  sql.exec(`CREATE TABLE IF NOT EXISTS user (
    userId TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    emailKey TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'tenant_admin')),
    status TEXT NOT NULL CHECK (status IN ('active', 'removed')),
    createdAt INTEGER NOT NULL,
    lastSeenAt INTEGER,
    identityLastSeen INTEGER,
    enrolled INTEGER NOT NULL DEFAULT 0,
    credentialCount INTEGER NOT NULL DEFAULT 0
  )`);
  sql.exec("CREATE UNIQUE INDEX IF NOT EXISTS user_active_email ON user (emailKey) WHERE status = 'active'");
  sql.exec(`CREATE TABLE IF NOT EXISTS identity_link (
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    userId TEXT NOT NULL,
    email TEXT,
    linkedAt INTEGER NOT NULL,
    linkedVia TEXT NOT NULL,
    PRIMARY KEY (issuer, subject)
  )`);
  sql.exec("CREATE UNIQUE INDEX IF NOT EXISTS identity_link_user_issuer ON identity_link (userId, issuer)");
  sql.exec(`CREATE TABLE IF NOT EXISTS principal_link (
    deployment TEXT NOT NULL,
    principal TEXT NOT NULL,
    userId TEXT NOT NULL,
    linkedAt INTEGER NOT NULL,
    linkedVia TEXT NOT NULL,
    emailLabel TEXT,
    PRIMARY KEY (deployment, principal)
  )`);
  sql.exec("CREATE INDEX IF NOT EXISTS principal_link_user ON principal_link (userId)");
}

/** Creates the directory tables if absent; for modules that join against them. */
export function ensureDirectorySchema(state: TenantState): void {
  ensureSchema(state.storage);
}

// ---------------------------------------------------------------------------
// Input checks

/**
 * The uniqueness key of a directory email: NFC, then lower-case. Used only
 * for `user.emailKey` (no two active users share one); the Q14 match is
 * `emailsMatch`, which is stricter.
 */
export function normaliseEmail(email: string): string {
  return email.normalize("NFC").toLowerCase();
}

/**
 * Control, format (bidi embeddings, overrides and isolates U+202A-202E and
 * U+2066-2069, zero-width, soft hyphen), separator and lone-surrogate
 * characters. None may appear in an email we store or compare.
 */
const EMAIL_UNSAFE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;

/**
 * A plausible, clean email: one or more `@`-free, non-space characters each
 * side of an `@`, at most 254 UTF-16 units, no control, bidi, format,
 * separator or lone-surrogate character, and already in NFC (so NFC folds
 * such as KELVIN SIGN to K, ANGSTROM SIGN, OHM SIGN or a decomposed accent
 * never make two different strings equal).
 */
export function isEmail(x: unknown): x is string {
  return (
    typeof x === "string" &&
    x.length <= EMAIL_MAX &&
    !EMAIL_UNSAFE.test(x) &&
    isClean(x) &&
    x.normalize("NFC") === x &&
    /^[^\s@]+@[^\s@]+$/u.test(x)
  );
}

/**
 * The Q14 first-link email comparison. Both sides must pass `isEmail` (so
 * neither has a control, bidi or format character, and NFC would change
 * neither), and then they must be equal after `toLowerCase()`. No trimming
 * and no compatibility folding (NFKC would make fullwidth or ligature
 * look-alikes equal to plain letters). Stricter than "NFC, case-insensitive"
 * in Q14: an input that NFC would change is refused rather than folded.
 */
export function emailsMatch(a: unknown, b: unknown): boolean {
  return isEmail(a) && isEmail(b) && a.toLowerCase() === b.toLowerCase();
}

function text(x: unknown, max: number): string {
  if (typeof x !== "string" || x.length === 0 || x.length > max || !isClean(x) || /[\s\p{Cs}]/u.test(x)) {
    throw refusal("invalid_request");
  }
  return x;
}

/** A deployment name argument: clean, non-empty, at most 64, no whitespace or lone surrogate; anything else throws `invalid_request`. */
export function deploymentArg(x: unknown): string {
  return text(x, DEPLOYMENT_MAX);
}

/** The principal may contain spaces in principle; it must be clean and bounded (§4.2). Anything else throws `invalid_request`. */
export function principalArg(x: unknown): string {
  if (typeof x !== "string" || x.length === 0 || x.length > LIMITS.principal || !isClean(x) || /\p{Cs}/u.test(x)) {
    throw refusal("invalid_request");
  }
  return x;
}

/** A directory userId argument; anything else throws `invalid_request`. */
export function userIdArg(x: unknown): string {
  if (!isId(x)) throw refusal("invalid_request");
  return x;
}

/** Validates an identity claim (issuer and subject clean, non-empty, no whitespace or lone surrogate, bounded); throws `invalid_request`. */
export function checkIdentityClaim(x: unknown): IdentityClaim {
  if (x === null || typeof x !== "object") throw refusal("invalid_request");
  const o = x as Record<string, unknown>;
  const out: IdentityClaim = { issuer: text(o.issuer, ISSUER_MAX), subject: text(o.subject, SUBJECT_MAX) };
  if (typeof o.email === "string") out.email = o.email;
  return out;
}

// ---------------------------------------------------------------------------
// Rows

interface StoredUser {
  userId: string;
  email: string;
  emailKey: string;
  role: string;
  status: string;
  createdAt: number;
  lastSeenAt: number | null;
  identityLastSeen: number | null;
  enrolled: number;
  credentialCount: number;
  [k: string]: SqlStorageValue;
}

function rowOf(r: StoredUser): DirectoryRow {
  return {
    userId: r.userId,
    email: r.email,
    role: r.role as DirectoryRole,
    status: r.status as DirectoryStatus,
    createdAt: r.createdAt,
    lastSeenAt: r.lastSeenAt,
    identityLastSeen: r.identityLastSeen,
    enrolled: r.enrolled === 1,
    credentialCount: r.credentialCount,
  };
}

/** The contract's narrower shape, for a `DecisionChannel`. */
export function toDirectoryUser(row: DirectoryRow): DirectoryUser {
  return { userId: row.userId, email: row.email, role: row.role, status: row.status, createdAt: row.createdAt, lastSeenAt: row.lastSeenAt };
}

function storedUser(state: TenantState, userId: string): StoredUser | undefined {
  return state.storage.sql.exec<StoredUser>("SELECT * FROM user WHERE userId = ?", userId).toArray()[0];
}

/** Whether `user` has not been seen at its identity for `staleAfterDays` (§3.6); a user never seen counts from creation. */
export function isStale(user: Pick<DirectoryRow, "status" | "createdAt" | "identityLastSeen">, policy: Pick<TenantPolicy, "staleAfterDays">, now: number): boolean {
  if (user.status !== "active") return false;
  return now - (user.identityLastSeen ?? user.createdAt) >= policy.staleAfterDays * DAY_MS;
}

// ---------------------------------------------------------------------------
// Users

/** Creates an active user with no links. Refuses a malformed email or role, or an email another active user holds. */
export function createUser(state: TenantState, input: { email: string; role: DirectoryRole }): { userId: string } {
  ensureSchema(state.storage);
  const email = input?.email;
  const role = input?.role;
  if (!isEmail(email) || (role !== "user" && role !== "tenant_admin")) throw refusal("invalid_request");
  const key = normaliseEmail(email);
  return state.storage.transactionSync(() => {
    const taken = state.storage.sql.exec("SELECT 1 FROM user WHERE emailKey = ? AND status = 'active'", key).toArray().length > 0;
    if (taken) throw refusal("invalid_request");
    const userId = newUserId();
    state.storage.sql.exec(
      "INSERT INTO user (userId, email, emailKey, role, status, createdAt) VALUES (?, ?, ?, ?, 'active', ?)",
      userId,
      email,
      key,
      role,
      state.now(),
    );
    return { userId };
  });
}

export function getUser(state: TenantState, userId: string): DirectoryRow | null {
  ensureSchema(state.storage);
  if (!isId(userId)) return null;
  const r = storedUser(state, userId);
  return r ? rowOf(r) : null;
}

export function listUsers(state: TenantState): DirectoryRow[] {
  ensureSchema(state.storage);
  return state.storage.sql.exec<StoredUser>("SELECT * FROM user ORDER BY createdAt, userId").toArray().map(rowOf);
}

export function markEnrolled(state: TenantState, userId: string): boolean {
  ensureSchema(state.storage);
  userIdArg(userId);
  return state.storage.sql.exec("UPDATE user SET enrolled = 1 WHERE userId = ? AND status = 'active'", userId).rowsWritten > 0;
}

export function setCredentialCount(state: TenantState, userId: string, count: number): boolean {
  ensureSchema(state.storage);
  userIdArg(userId);
  if (!Number.isSafeInteger(count) || count < 0) throw refusal("invalid_request");
  return state.storage.sql.exec("UPDATE user SET credentialCount = ? WHERE userId = ?", count, userId).rowsWritten > 0;
}

/**
 * Whether removing or demoting `u` would leave no other active
 * `tenant_admin` who holds a passkey (`credentialCount > 0`). Every `/admin`
 * action needs a fresh assertion from an admin, and bootstrap is shut once
 * anyone has enrolled, so admins without a credential (never enrolled, or
 * `enrolled = 1` without a stored credential) do not count. The one guard
 * `markRemoved` and `setRole` share. Call inside the transaction that makes
 * the change.
 */
function isLastActiveAdmin(state: TenantState, u: StoredUser | undefined): boolean {
  if (!u || u.status !== "active" || u.role !== "tenant_admin") return false;
  const others = state.storage.sql
    .exec<{ n: number }>(
      "SELECT COUNT(*) AS n FROM user WHERE role = 'tenant_admin' AND status = 'active' AND credentialCount > 0 AND userId <> ?",
      u.userId,
    )
    .one().n;
  return others === 0;
}

export type RemoveResult = { ok: true; changed: boolean } | { ok: false; reason: "last_admin" };

/** Whether this object's SQLite holds the table `name` (another module's, which may not be built yet). */
function hasTable(state: TenantState, name: string): boolean {
  return state.storage.sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", name).toArray().length > 0;
}

/**
 * Marks the user removed, drops every identity and principal link and
 * deletes their unused tickets, in one transaction (§3.6). In the same
 * transaction it revokes the user's `pp` devices as `revokeUserDevices`
 * does (P4B-21a): every index row of theirs becomes `revoked` and every
 * enrolment they claimed but never activated is deleted, so a device call
 * (`release` included) is refused from here on, before the user object's
 * half of a deprovision has run. Refuses to remove
 * the last active `tenant_admin`, which would leave nobody able to manage the
 * tenant and bootstrap shut (it is refused once anyone has enrolled).
 */
export function markRemoved(state: TenantState, userId: string, actor?: AuditActor): RemoveResult {
  ensureSchema(state.storage);
  userIdArg(userId);
  return state.storage.transactionSync((): RemoveResult => {
    const sql = state.storage.sql;
    if (isLastActiveAdmin(state, storedUser(state, userId))) return { ok: false, reason: "last_admin" };
    const changed = sql.exec("UPDATE user SET status = 'removed' WHERE userId = ? AND status = 'active'", userId).rowsWritten > 0;
    sql.exec("DELETE FROM identity_link WHERE userId = ?", userId);
    sql.exec("DELETE FROM principal_link WHERE userId = ?", userId);
    // the ticket table belongs to tickets.ts and may not exist yet
    if (hasTable(state, "ticket")) {
      sql.exec("DELETE FROM ticket WHERE userId = ? AND usedAt IS NULL", userId);
    }
    // the user's pp devices, by the statements `revokeUserDevices` runs (P4B-21a): no device call is
    // served between this and the user object's half of a deprovision. The device tables belong to
    // TENANT_SCHEMA (storage/migrate.ts), whose step 0 creates device_index and device_enrolment
    // together, so one guard covers both; neither exists in an object that never served pp.
    if (hasTable(state, "device_index") && hasTable(state, "device_enrolment")) {
      revokeUserDeviceRows(sql, userId);
    }
    if (changed) appendAudit(state, { event: "user.deprovisioned", userId, ...(actor ? { actor } : {}) });
    return { ok: true, changed };
  });
}

export type SetRoleResult = { ok: true; changed: boolean } | { ok: false; reason: "last_admin" | "user_inactive" };

/**
 * Sets an active user's role, in one transaction. Refuses a removed or
 * unknown user, and demoting the last active `tenant_admin`. Setting the role
 * a user already has changes nothing and writes no audit row; a change
 * appends `user.role-changed` with the new role in `state` (ids only, G9).
 */
export function setRole(state: TenantState, userId: string, role: DirectoryRole, actor?: AuditActor): SetRoleResult {
  ensureSchema(state.storage);
  userIdArg(userId);
  if (role !== "user" && role !== "tenant_admin") throw refusal("invalid_request");
  return state.storage.transactionSync((): SetRoleResult => {
    const u = storedUser(state, userId);
    if (!u || u.status !== "active") return { ok: false, reason: "user_inactive" };
    if (u.role === role) return { ok: true, changed: false };
    if (role === "user" && isLastActiveAdmin(state, u)) return { ok: false, reason: "last_admin" };
    state.storage.sql.exec("UPDATE user SET role = ? WHERE userId = ?", role, userId);
    appendAudit(state, { event: "user.role-changed", userId, state: role, ...(actor ? { actor } : {}) });
    return { ok: true, changed: true };
  });
}

// ---------------------------------------------------------------------------
// Identity links

/**
 * The user behind `(issuer, subject)`, or null (unknown, or not active).
 * Refreshes `lastSeenAt` and `identityLastSeen` at most once an hour.
 */
export function resolveIdentity(state: TenantState, issuer: string, subject: string): ResolvedIdentity | null {
  ensureSchema(state.storage);
  if (typeof issuer !== "string" || typeof subject !== "string") return null;
  const r = state.storage.sql
    .exec<StoredUser>(
      "SELECT u.* FROM identity_link l JOIN user u ON u.userId = l.userId WHERE l.issuer = ? AND l.subject = ? AND u.status = 'active'",
      issuer,
      subject,
    )
    .toArray()[0];
  if (!r) return null;
  const now = state.now();
  const row = rowOf(r);
  const stale = isStale(row, currentPolicyReadonly(state), now);
  if (row.identityLastSeen === null || row.lastSeenAt === null || now - row.identityLastSeen >= HOUR_MS || now - row.lastSeenAt >= HOUR_MS) {
    state.storage.sql.exec("UPDATE user SET lastSeenAt = ?, identityLastSeen = ? WHERE userId = ?", now, now, row.userId);
  }
  return { userId: row.userId, role: row.role, status: row.status, stale };
}

/**
 * Links `(issuer, subject)` to an active user. Refuses an identity linked to
 * anyone (`identity_taken`, including this user under another subject is
 * `issuer_linked`). Safe to call inside the caller's transaction.
 */
export function addIdentityLink(state: TenantState, userId: string, identity: IdentityClaim, via: IdentityLinkVia, actor?: AuditActor): LinkResult {
  ensureSchema(state.storage);
  userIdArg(userId);
  const id = checkIdentityClaim(identity);
  if (via !== "admin" && via !== "enrol_ticket" && via !== "bootstrap") throw refusal("invalid_request");
  const sql = state.storage.sql;
  return state.storage.transactionSync((): LinkResult => {
    const u = storedUser(state, userId);
    if (!u || u.status !== "active") return { ok: false, reason: "user_inactive" };
    const existing = sql.exec<{ userId: string }>("SELECT userId FROM identity_link WHERE issuer = ? AND subject = ?", id.issuer, id.subject).toArray()[0];
    if (existing) return existing.userId === userId ? { ok: true } : { ok: false, reason: "identity_taken" };
    if (sql.exec("SELECT 1 FROM identity_link WHERE userId = ? AND issuer = ?", userId, id.issuer).toArray().length > 0) {
      return { ok: false, reason: "issuer_linked" };
    }
    sql.exec(
      "INSERT INTO identity_link (issuer, subject, userId, email, linkedAt, linkedVia) VALUES (?, ?, ?, ?, ?, ?)",
      id.issuer,
      id.subject,
      userId,
      isEmail(id.email) ? id.email : null,
      state.now(),
      via,
    );
    appendAudit(state, { event: "link.created", userId, ...(actor ? { actor } : {}) });
    return { ok: true };
  });
}

/** Removes the user's link at `issuer` (an admin relink after the subject changed, §3.2). */
export function unlinkIdentity(state: TenantState, userId: string, issuer: string, actor?: AuditActor): boolean {
  ensureSchema(state.storage);
  userIdArg(userId);
  if (typeof issuer !== "string") throw refusal("invalid_request");
  return state.storage.transactionSync(() => {
    const removed = state.storage.sql.exec("DELETE FROM identity_link WHERE userId = ? AND issuer = ?", userId, issuer).rowsWritten > 0;
    if (removed) appendAudit(state, { event: "link.removed", userId, ...(actor ? { actor } : {}) });
    return removed;
  });
}

/** Whether the user has an identity link at `issuer`. */
export function hasIdentityLinkAt(state: TenantState, userId: string, issuer: string): boolean {
  ensureSchema(state.storage);
  return state.storage.sql.exec("SELECT 1 FROM identity_link WHERE userId = ? AND issuer = ?", userId, issuer).toArray().length > 0;
}

/** The userId `(issuer, subject)` is linked to, whatever the user's status; null when unlinked. */
export function identityOwner(state: TenantState, issuer: string, subject: string): string | null {
  ensureSchema(state.storage);
  const r = state.storage.sql.exec<{ userId: string }>("SELECT userId FROM identity_link WHERE issuer = ? AND subject = ?", issuer, subject).toArray()[0];
  return r?.userId ?? null;
}

// ---------------------------------------------------------------------------
// Principal links

/** The active user `(deployment, principal)` is linked to, with the §3.6 stale flag; null otherwise. */
export function resolvePrincipal(state: TenantState, deployment: string, principal: string): ResolvedUser | null {
  ensureSchema(state.storage);
  if (typeof deployment !== "string" || typeof principal !== "string") return null;
  const r = state.storage.sql
    .exec<StoredUser>(
      "SELECT u.* FROM principal_link l JOIN user u ON u.userId = l.userId WHERE l.deployment = ? AND l.principal = ? AND u.status = 'active'",
      deployment,
      principal,
    )
    .toArray()[0];
  if (!r) return null;
  const row = rowOf(r);
  return { ...row, stale: isStale(row, currentPolicyReadonly(state), state.now()) };
}

/**
 * Links `(deployment, principal)` to an active user. Refuses a principal
 * linked to another user (`principal_taken`); relinking to the same user is
 * a no-op. Safe to call inside the caller's transaction.
 */
export function linkPrincipal(state: TenantState, input: PrincipalLinkInput, actor?: AuditActor): LinkResult {
  ensureSchema(state.storage);
  const deployment = text(input?.deployment, DEPLOYMENT_MAX);
  const principal = principalArg(input.principal);
  const userId = userIdArg(input.userId);
  if (input.via !== "admin" && input.via !== "user_code") throw refusal("invalid_request");
  const emailLabel = input.emailLabel === undefined ? null : text(input.emailLabel, EMAIL_LABEL_MAX);
  const sessionRef = input.sessionRef === undefined ? undefined : text(input.sessionRef, 64);
  const sql = state.storage.sql;
  return state.storage.transactionSync((): LinkResult => {
    const u = storedUser(state, userId);
    if (!u || u.status !== "active") return { ok: false, reason: "user_inactive" };
    const existing = sql.exec<{ userId: string }>("SELECT userId FROM principal_link WHERE deployment = ? AND principal = ?", deployment, principal).toArray()[0];
    if (existing) return existing.userId === userId ? { ok: true } : { ok: false, reason: "principal_taken" };
    sql.exec(
      "INSERT INTO principal_link (deployment, principal, userId, linkedAt, linkedVia, emailLabel) VALUES (?, ?, ?, ?, ?, ?)",
      deployment,
      principal,
      userId,
      state.now(),
      input.via,
      emailLabel,
    );
    appendAudit(state, { event: "link.created", userId, deployment, ...(sessionRef ? { sessionRef } : {}), ...(actor ? { actor } : {}) });
    return { ok: true };
  });
}

export function unlinkPrincipal(state: TenantState, deployment: string, principal: string, actor?: AuditActor): boolean {
  ensureSchema(state.storage);
  if (typeof deployment !== "string" || typeof principal !== "string") throw refusal("invalid_request");
  return state.storage.transactionSync(() => {
    const r = state.storage.sql
      .exec<{ userId: string }>("SELECT userId FROM principal_link WHERE deployment = ? AND principal = ?", deployment, principal)
      .toArray()[0];
    if (!r) return false;
    state.storage.sql.exec("DELETE FROM principal_link WHERE deployment = ? AND principal = ?", deployment, principal);
    appendAudit(state, { event: "link.removed", userId: r.userId, deployment, ...(actor ? { actor } : {}) });
    return true;
  });
}

export function listLinks(state: TenantState, userId: string): UserLinks {
  ensureSchema(state.storage);
  userIdArg(userId);
  const sql = state.storage.sql;
  return {
    identities: sql
      .exec<{ issuer: string; subject: string; linkedAt: number; linkedVia: string }>(
        "SELECT issuer, subject, linkedAt, linkedVia FROM identity_link WHERE userId = ? ORDER BY linkedAt",
        userId,
      )
      .toArray()
      .map((r) => ({ issuer: r.issuer, subject: r.subject, linkedAt: r.linkedAt, linkedVia: r.linkedVia })),
    principals: sql
      .exec<{ deployment: string; principal: string; linkedAt: number; linkedVia: string; emailLabel: string | null }>(
        "SELECT deployment, principal, linkedAt, linkedVia, emailLabel FROM principal_link WHERE userId = ? ORDER BY linkedAt",
        userId,
      )
      .toArray()
      .map((r) => ({ deployment: r.deployment, principal: r.principal, linkedAt: r.linkedAt, linkedVia: r.linkedVia, emailLabel: r.emailLabel })),
  };
}

// ---------------------------------------------------------------------------
// Bootstrap (Q15)

/**
 * The first admin of a tenant, bound to the identity that presented the
 * bootstrap key. Refused once any user is enrolled or holds a credential.
 * While the first admin is still unenrolled, the same identity gets the same
 * user back (`created: false`); any other identity is refused, as is an
 * identity linked to a user who is not that unenrolled admin.
 */
export function bootstrapAdmin(state: TenantState, identity: IdentityClaim, now: number): BootstrapResult {
  ensureSchema(state.storage);
  const id = checkIdentityClaim(identity);
  if (!isEmail(id.email)) return { ok: false, reason: "email_required" };
  const email = id.email;
  const sql = state.storage.sql;
  return state.storage.transactionSync((): BootstrapResult => {
    const done = sql.exec("SELECT 1 FROM user WHERE enrolled = 1 OR credentialCount > 0 LIMIT 1").toArray().length > 0;
    if (done) return { ok: false, reason: "already_bootstrapped" };
    const linked = sql
      .exec<StoredUser>("SELECT u.* FROM identity_link l JOIN user u ON u.userId = l.userId WHERE l.issuer = ? AND l.subject = ?", id.issuer, id.subject)
      .toArray()[0];
    if (linked) {
      const ok = linked.role === "tenant_admin" && linked.status === "active" && linked.enrolled === 0;
      return ok ? { ok: true, userId: linked.userId, created: false } : { ok: false, reason: "already_bootstrapped" };
    }
    if (sql.exec("SELECT 1 FROM user WHERE status = 'active' LIMIT 1").toArray().length > 0) {
      return { ok: false, reason: "already_bootstrapped" };
    }
    const userId = newUserId();
    sql.exec(
      "INSERT INTO user (userId, email, emailKey, role, status, createdAt) VALUES (?, ?, ?, 'tenant_admin', 'active', ?)",
      userId,
      email,
      normaliseEmail(email),
      now,
    );
    sql.exec(
      "INSERT INTO identity_link (issuer, subject, userId, email, linkedAt, linkedVia) VALUES (?, ?, ?, ?, ?, 'bootstrap')",
      id.issuer,
      id.subject,
      userId,
      email,
      now,
    );
    appendAudit(state, { event: "link.created", userId, ts: now, actor: { issuer: id.issuer, subject: id.subject } });
    return { ok: true, userId, created: true };
  });
}

// ---------------------------------------------------------------------------

export interface DirectoryRpc {
  createUser(input: { email: string; role: DirectoryRole }): Promise<{ userId: string }>;
  getUser(userId: string): Promise<DirectoryRow | null>;
  listUsers(): Promise<DirectoryRow[]>;
  listLinks(userId: string): Promise<UserLinks>;
  resolveIdentity(issuer: string, subject: string): Promise<ResolvedIdentity | null>;
  resolvePrincipal(deployment: string, principal: string): Promise<ResolvedUser | null>;
  addIdentityLink(userId: string, identity: IdentityClaim, via: IdentityLinkVia, actor?: AuditActor): Promise<LinkResult>;
  unlinkIdentity(userId: string, issuer: string, actor?: AuditActor): Promise<boolean>;
  linkPrincipal(input: PrincipalLinkInput, actor?: AuditActor): Promise<LinkResult>;
  unlinkPrincipal(deployment: string, principal: string, actor?: AuditActor): Promise<boolean>;
  markEnrolled(userId: string): Promise<boolean>;
  setCredentialCount(userId: string, count: number): Promise<boolean>;
  markRemoved(userId: string, actor?: AuditActor): Promise<RemoveResult>;
  setRole(userId: string, role: DirectoryRole, actor?: AuditActor): Promise<SetRoleResult>;
  bootstrapAdmin(identity: IdentityClaim): Promise<BootstrapResult>;
}

export function directoryRpc(state: TenantState): DirectoryRpc {
  return {
    createUser: async (input) => createUser(state, input),
    getUser: async (userId) => getUser(state, userId),
    listUsers: async () => listUsers(state),
    listLinks: async (userId) => listLinks(state, userId),
    resolveIdentity: async (issuer, subject) => resolveIdentity(state, issuer, subject),
    resolvePrincipal: async (deployment, principal) => resolvePrincipal(state, deployment, principal),
    addIdentityLink: async (userId, identity, via, actor) => addIdentityLink(state, userId, identity, via, actor),
    unlinkIdentity: async (userId, issuer, actor) => unlinkIdentity(state, userId, issuer, actor),
    linkPrincipal: async (input, actor) => linkPrincipal(state, input, actor),
    unlinkPrincipal: async (deployment, principal, actor) => unlinkPrincipal(state, deployment, principal, actor),
    markEnrolled: async (userId) => markEnrolled(state, userId),
    setCredentialCount: async (userId, count) => setCredentialCount(state, userId, count),
    markRemoved: async (userId, actor) => markRemoved(state, userId, actor),
    setRole: async (userId, role, actor) => setRole(state, userId, role, actor),
    bootstrapAdmin: async (identity) => bootstrapAdmin(state, identity, state.now()),
  };
}

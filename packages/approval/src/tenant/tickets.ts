// SPDX-License-Identifier: BUSL-1.1
/**
 * Enrolment and recovery tickets (§5.7, Q14). A ticket is 32 random bytes,
 * shown once to the admin and stored only as `sha256(secret)`.
 *
 *   enrol    valid from issue to +15 min; only for a user not yet enrolled
 *   recover  valid from +1 h to +25 h
 *
 * `consumeTicket` runs every check and its writes in one transaction:
 * unused, inside its window, user active, and the signed-in identity
 * resolves to the ticket's user. The one way a ticket creates an identity
 * link is Q14: an **enrol** ticket, for a user with **no link at the
 * identity's issuer**, presented by an identity **linked to nobody**, whose
 * verified email equals the directory email (`emailsMatch`: case-insensitive,
 * both sides already NFC, no control/bidi/format character). If the
 * user already has a link at that issuer, the identity must be that link and
 * email is not consulted. Recovery tickets never create links. A refusal
 * writes nothing, so it does not use the ticket up.
 *
 * Enrol tickets are refused for an enrolled user: adding a passkey to an
 * enrolled account must go through an existing passkey or through recovery,
 * whose delay and notification an immediate enrol ticket would skip.
 */
import { utf8 } from "../util/bytes";
import { refusal } from "../util/errors";
import { isId, isToken, newTicket } from "../util/ids";
import { sha256Hex } from "../util/lp";
import { appendAudit, type AuditActor } from "./audit-chain";
import { addIdentityLink, checkIdentityClaim, emailsMatch, ensureDirectorySchema, getUser, hasIdentityLinkAt, identityOwner, markEnrolled, type IdentityClaim } from "./directory";
import type { TenantState } from "./state";

const MIN_MS = 60_000;
const HOUR_MS = 60 * MIN_MS;
export const ENROL_TICKET_TTL_MS = 15 * MIN_MS;
export const RECOVER_NOT_BEFORE_MS = HOUR_MS;
export const RECOVER_EXPIRES_MS = 25 * HOUR_MS;

export type TicketKind = "enrol" | "recover";

export interface IssueTicketInput {
  userId: string;
  kind: TicketKind;
  /** The issuing admin's userId (or "bootstrap"). */
  issuedBy: string;
}

export interface IssuedTicket {
  /** Shown once (in a URL fragment); never stored. */
  secret: string;
  notBefore: number;
  expiresAt: number;
}

export type ConsumeResult =
  | { ok: true; userId: string; kind: TicketKind; /** Whether this redemption wrote the user's first link at the issuer (Q14). */ linked: boolean }
  | { ok: false; reason: "not_found" | "used" | "not_yet_valid" | "expired" | "user_inactive" | "already_enrolled" | "identity_mismatch" };

/** `lookupTicket`'s answer: what `consumeTicket` would decide now, without `linked`. */
export type LookupTicketResult = { ok: true; userId: string; kind: TicketKind } | Extract<ConsumeResult, { ok: false }>;

export interface TicketsRpc {
  issueTicket(input: IssueTicketInput, actor?: AuditActor): Promise<IssuedTicket>;
  consumeTicket(secret: string, identity: IdentityClaim, actor?: AuditActor): Promise<ConsumeResult>;
  lookupTicket(secret: string, identity: IdentityClaim): Promise<LookupTicketResult>;
}

function ensureSchema(state: TenantState): void {
  ensureDirectorySchema(state);
  state.storage.sql.exec(`CREATE TABLE IF NOT EXISTS ticket (
    ticketHash TEXT PRIMARY KEY,
    userId TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('enrol', 'recover')),
    issuedBy TEXT NOT NULL,
    createdAt INTEGER NOT NULL,
    notBefore INTEGER NOT NULL,
    expiresAt INTEGER NOT NULL,
    usedAt INTEGER
  )`);
  state.storage.sql.exec("CREATE INDEX IF NOT EXISTS ticket_user ON ticket (userId, kind)");
}

interface StoredTicket {
  ticketHash: string;
  userId: string;
  kind: TicketKind;
  issuedBy: string;
  createdAt: number;
  notBefore: number;
  expiresAt: number;
  usedAt: number | null;
  [k: string]: SqlStorageValue;
}

/**
 * Issues a ticket for an active user, replacing any unused ticket of the
 * same kind for that user. Enrol tickets are refused for an enrolled user.
 */
export async function issueTicket(state: TenantState, input: IssueTicketInput, actor?: AuditActor): Promise<IssuedTicket> {
  ensureSchema(state);
  const { userId, kind, issuedBy } = input ?? ({} as IssueTicketInput);
  if (!isId(userId) || (kind !== "enrol" && kind !== "recover") || typeof issuedBy !== "string" || issuedBy.length === 0 || issuedBy.length > 64) {
    throw refusal("invalid_request");
  }
  const secret = newTicket();
  const hash = await sha256Hex(utf8(secret));
  return state.storage.transactionSync(() => {
    const user = getUser(state, userId);
    if (!user || user.status !== "active") throw refusal("invalid_request");
    if (kind === "enrol" && user.enrolled) throw refusal("invalid_request");
    const now = state.now();
    const notBefore = kind === "enrol" ? now : now + RECOVER_NOT_BEFORE_MS;
    const expiresAt = kind === "enrol" ? now + ENROL_TICKET_TTL_MS : now + RECOVER_EXPIRES_MS;
    const sql = state.storage.sql;
    sql.exec("DELETE FROM ticket WHERE userId = ? AND kind = ? AND usedAt IS NULL", userId, kind);
    sql.exec(
      "INSERT INTO ticket (ticketHash, userId, kind, issuedBy, createdAt, notBefore, expiresAt) VALUES (?, ?, ?, ?, ?, ?, ?)",
      hash,
      userId,
      kind,
      issuedBy,
      now,
      notBefore,
      expiresAt,
    );
    appendAudit(state, { event: "ticket.issued", userId, state: kind, ...(actor ? { actor } : {}) });
    return { secret, notBefore, expiresAt };
  });
}

type Refusal = Extract<ConsumeResult, { ok: false }>;

/** The decision `consumeTicket` acts on and `lookupTicket` reports. Read-only. */
type Decision = Refusal | { ok: true; ticket: StoredTicket; firstLink: { issuer: string; subject: string; email: string } | null };

/** Validates the inputs shared by lookup and consume; returns the ticket hash, or null for a secret that cannot exist. */
async function prepare(secret: unknown, identity: unknown): Promise<{ hash: string | null; identity: IdentityClaim }> {
  const id = checkIdentityClaim(identity);
  return { hash: isToken(secret) ? await sha256Hex(utf8(secret)) : null, identity: id };
}

/**
 * Every check of a redemption, at `now`, with no writes: unused, inside the
 * window, user active, enrol only for an unenrolled user, and the identity
 * either linked to the ticket's user or (enrol only, Q14) linked to nobody,
 * with the user unlinked at that issuer and `emailsMatch` on the email.
 * Call inside a transaction so the consume that follows acts on what was read.
 */
function decide(state: TenantState, hash: string | null, identity: IdentityClaim, now: number): Decision {
  if (hash === null) return { ok: false, reason: "not_found" };
  const t = state.storage.sql.exec<StoredTicket>("SELECT * FROM ticket WHERE ticketHash = ?", hash).toArray()[0];
  if (!t) return { ok: false, reason: "not_found" };
  if (t.usedAt !== null) return { ok: false, reason: "used" };
  if (now < t.notBefore) return { ok: false, reason: "not_yet_valid" };
  if (now >= t.expiresAt) return { ok: false, reason: "expired" };
  const user = getUser(state, t.userId);
  if (!user || user.status !== "active") return { ok: false, reason: "user_inactive" };
  if (t.kind === "enrol" && user.enrolled) return { ok: false, reason: "already_enrolled" };

  const owner = identityOwner(state, identity.issuer, identity.subject);
  if (owner !== null) {
    // the identity is linked: it must be linked to this user; email is irrelevant
    return owner === t.userId ? { ok: true, ticket: t, firstLink: null } : { ok: false, reason: "identity_mismatch" };
  }
  // Q14: the only path that writes a link from a ticket
  if (t.kind !== "enrol") return { ok: false, reason: "identity_mismatch" };
  if (hasIdentityLinkAt(state, t.userId, identity.issuer)) return { ok: false, reason: "identity_mismatch" };
  const email = identity.email;
  if (typeof email !== "string" || !emailsMatch(email, user.email)) return { ok: false, reason: "identity_mismatch" };
  return { ok: true, ticket: t, firstLink: { issuer: identity.issuer, subject: identity.subject, email } };
}

/** Redeems a ticket for the signed-in `identity` (from the verified browser identity, never from a request body). */
export async function consumeTicket(state: TenantState, secret: string, identity: IdentityClaim, actor?: AuditActor): Promise<ConsumeResult> {
  ensureSchema(state);
  const p = await prepare(secret, identity);
  return state.storage.transactionSync((): ConsumeResult => {
    const now = state.now();
    const d = decide(state, p.hash, p.identity, now);
    if (!d.ok) return d;
    const t = d.ticket;
    if (d.firstLink !== null) {
      const r = addIdentityLink(state, t.userId, d.firstLink, "enrol_ticket", actor);
      if (!r.ok) return { ok: false, reason: "identity_mismatch" };
    }
    const sql = state.storage.sql;
    sql.exec("UPDATE ticket SET usedAt = ? WHERE ticketHash = ?", now, t.ticketHash);
    // decide() refused an inactive user in this transaction, so markEnrolled's `status = 'active'` filter excludes nothing here; its result is not acted on
    markEnrolled(state, t.userId);
    appendAudit(state, { event: "ticket.redeemed", userId: t.userId, state: t.kind, ...(actor ? { actor } : {}) });
    return { ok: true, userId: t.userId, kind: t.kind, linked: d.firstLink !== null };
  });
}

/**
 * What `consumeTicket(secret, identity)` would decide now, without writing
 * anything (no link, no `usedAt`, no `enrolled`, no audit row): for a page
 * that checks a ticket before starting registration (P1-11 `/enrol/begin`).
 * It shares `decide` with `consumeTicket`, so the two cannot drift; the
 * answer can still change before the consume (time passes, another tab
 * redeems), and only the consume counts. A lookup is not counted against any
 * attempt limit: a ticket is a 256-bit secret, so guessing is hopeless, and
 * a counter here would only let someone lock a user out.
 */
export async function lookupTicket(state: TenantState, secret: string, identity: IdentityClaim): Promise<LookupTicketResult> {
  ensureSchema(state);
  const p = await prepare(secret, identity);
  const d = decide(state, p.hash, p.identity, state.now());
  return d.ok ? { ok: true, userId: d.ticket.userId, kind: d.ticket.kind } : d;
}

/** The earliest ticket expiry, for the tenant alarm; null when there is none. */
export function nextTicketDeadline(state: TenantState): number | null {
  ensureSchema(state);
  return state.storage.sql.exec<{ t: number | null }>("SELECT MIN(expiresAt) AS t FROM ticket").one().t;
}

/** Deletes expired tickets (used or not); returns how many. */
export function tidyTickets(state: TenantState): number {
  ensureSchema(state);
  return state.storage.sql.exec("DELETE FROM ticket WHERE expiresAt <= ?", state.now()).rowsWritten;
}

export function ticketsRpc(state: TenantState): TicketsRpc {
  return {
    issueTicket: (input, actor) => issueTicket(state, input, actor),
    consumeTicket: (secret, identity, actor) => consumeTicket(state, secret, identity, actor),
    lookupTicket: (secret, identity) => lookupTicket(state, secret, identity),
  };
}

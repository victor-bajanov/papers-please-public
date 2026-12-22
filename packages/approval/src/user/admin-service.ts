// SPDX-License-Identifier: BUSL-1.1
/**
 * The user-object half of the admin site (§3.5, §5.7, Q10):
 *
 * - The admin's own fresh assertion for an `/admin` action. A nonce bound
 *   to purpose "admin", the signed-in identity (`identityRef`) and the
 *   `bindingDigest` of the action body; the challenge is the Q10 purpose
 *   challenge over it, this object's tenant and userId. The assertion is
 *   verified outside any transaction (it awaits crypto); the nonce is spent
 *   and the counter stored by `commitAssertionInTx` inside one
 *   `transactionSync`. A replay finds its nonce spent and is `replay`, never
 *   a suspension (decision 30); only `verifyUserAssertion` ever suspends, on
 *   a validly signed counter regression with a live nonce (§5.8).
 * - The recovery notice: when an admin issues a recovery ticket, the fixed
 *   recovery payload (G8) goes to every remaining subscription of this
 *   user; a `gone` answer deletes the subscription (Q20 table).
 * - An admin's read of a flagged review (card ADM, SR-D22, spec D30): the
 *   route has checked the admin, the tenant policy and the directory; this
 *   object finds the approval by its chain `approvalRef`, answers its text
 *   only when its review is done and flagged (not `matches`, or dangerous)
 *   and not yet purged, and in the same transaction records one
 *   `review.admin-read` event (history and outbox, so exactly one chain row)
 *   with the admin actor and the SR-D21 facts only. After the commit it
 *   sends the user the fixed `review-read` push. A fault before the commit
 *   answers nothing, records nothing and sends nothing.
 *
 * Every method checks the object binding first (Q18).
 */
import type { AuthenticationResponseJSON, PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { isDigestHex } from "../passkeys/challenge";
import { createNotifier } from "../push/vapid";
import type { Notifier, NotifyResult } from "../push/webpush";
import { authenticationOptions } from "../passkeys/webauthn";
import type { ReviewAuditEntry, ReviewLineResult } from "../audit/log-line";
import type { AuditActor } from "../tenant/audit-chain";
import { isRefusal, refusal } from "../util/errors";
import { isRecord } from "../util/record";
import { ensureUserSchema } from "../storage/migrate";
import { effects, publish, type Effects, type ServiceDeps } from "./approvals";
import { recordEvent } from "./history";
import { readReview, reviewFactsOf, type ReviewReason } from "./review-store";
import { commitAssertionInTx, countUsable, usableCredentialIds, verifyUserAssertion, type AssertionRefusal } from "./credentials";
import { bindWho } from "./meta";
import { challengeFor, mint, type NonceBinding } from "./nonces";
import type { UserState } from "./state";
import { applyPushOutcomesInTx, listSubscriptions, toPushSubscription, type StoredSubscription } from "./subscriptions";

/** How long the recovery push may wait at the push service: the ticket's 1 h delay. */
export const RECOVERY_PUSH_TTL_SECONDS = 3600;
/** How long the `review-read` notice may wait at the push service. */
export const REVIEW_READ_PUSH_TTL_SECONDS = 86_400;

export interface AdminCeremony {
  nonce: string;
  options: PublicKeyCredentialRequestOptionsJSON;
}

export interface AdminAssertionInput {
  identityRef: string;
  rpID: string;
  origin: string;
  nonce: string;
  /** hex(SHA-256(canonical JSON of { action, body })), recomputed by the Worker from the finish body. */
  bindingDigest: string;
  assertion: AuthenticationResponseJSON;
}

export type AdminAssertionResult =
  | { ok: true; credentialId: string }
  | { ok: false; reason: Exclude<AssertionRefusal, "counter"> | "rejected" }
  | { ok: false; reason: "counter"; usable: number; credentialId: string };

export interface AdminServiceRpc {
  /** Null when this user has no usable passkey. */
  beginAdminAssertion(p: { identityRef: string; rpID: string; bindingDigest: string }): Promise<AdminCeremony | null>;
  finishAdminAssertion(p: AdminAssertionInput): Promise<AdminAssertionResult>;
  /** `sent`: subscriptions tried; `notified`: accepted by their push service. */
  sendRecoveryNotice(p: { host: string }): Promise<{ sent: number; notified: number }>;
  /** Card ADM: the text of a flagged review, read by an admin (the route checked the admin, policy and directory). */
  readReviewForAdmin(p: AdminReviewReadInput): Promise<AdminReviewRead>;
}

/** Which review, for which host's push, read by whom (`actorOf` the admin's identity). */
export interface AdminReviewReadInput {
  /** The approval's chain ref (`ref12(approvalId)`, 12 lower-case hex). */
  approvalRef: string;
  host: string;
  actor: AuditActor;
}

/**
 * What an admin may see of a review: the intent, the description and the
 * reasons (never a file, a path, a remote target or an unresolved entry),
 * or why not.
 */
export type AdminReviewRead =
  | {
      kind: "read";
      intent: string | null;
      description: string | null;
      reasons: ReviewReason[];
      result: ReviewLineResult;
      dangerous: boolean;
      /** Subscriptions whose push service accepted the `review-read` notice (0: none, or none reached; sec-ADM MINOR-5). */
      notified: number;
    }
  /** No approval has that ref (or more than one does), or it has no review. */
  | { kind: "not-found" }
  /** Still reviewing, out of scope, or `matches` and not dangerous (SR-D22). */
  | { kind: "not-flagged" }
  /** Its text was deleted at the 30-day retention (SR-D20), or is past it on an ended approval and only awaits the purge. */
  | { kind: "purged" };

export interface AdminServiceDeps extends ServiceDeps {
  /** A ready notifier (tests); built from the VAPID configuration by default. */
  notifier?: Notifier;
}

function adminBinding(identityRef: string, bindingDigest: string): NonceBinding {
  if (!isDigestHex(identityRef) || !isDigestHex(bindingDigest)) throw refusal("invalid_request");
  return { purpose: "admin", identityRef, bindingDigest };
}

export async function beginAdminAssertion(state: UserState, p: { identityRef: string; rpID: string; bindingDigest: string }): Promise<AdminCeremony | null> {
  const b = adminBinding(p?.identityRef, p?.bindingDigest);
  const usable = usableCredentialIds(state);
  if (usable.length === 0) return null;
  const nonce = mint(state.storage.sql, b, state.now());
  const c = await challengeFor(state, b, nonce);
  return { nonce, options: await authenticationOptions({ rpID: p.rpID, challenge: c.bytes, allowCredentialIds: usable }) };
}

export async function finishAdminAssertion(state: UserState, p: AdminAssertionInput): Promise<AdminAssertionResult> {
  const b = adminBinding(p?.identityRef, p?.bindingDigest);
  const c = await challengeFor(state, b, p.nonce);
  const v = await verifyUserAssertion(state, { response: p.assertion, challenge: c.b64url, origin: p.origin, rpID: p.rpID, nonce: p.nonce, expect: b });
  if (!v.ok) {
    if (v.reason === "counter") {
      const id = typeof p.assertion === "object" && p.assertion !== null ? (p.assertion as { id?: unknown }).id : undefined;
      return { ok: false, reason: "counter", usable: countUsable(state), credentialId: typeof id === "string" ? id : "" };
    }
    return { ok: false, reason: v.reason };
  }
  try {
    state.storage.transactionSync(() => {
      commitAssertionInTx(state.storage.sql, { nonce: p.nonce, expect: b, credentialId: v.credentialId, newCounter: v.newCounter, now: state.now() });
    });
  } catch (e) {
    if (isRefusal(e)) return { ok: false, reason: "rejected" };
    throw e;
  }
  return { ok: true, credentialId: v.credentialId };
}

async function notifyOne(n: Notifier, s: StoredSubscription, ttlSeconds: number): Promise<NotifyResult> {
  try {
    return await n.notify(toPushSubscription(s), { ttlSeconds });
  } catch {
    return { outcome: "retry", status: null };
  }
}

/** One fixed `payload` to every subscription of this user; the push services' answers are applied (Q20). */
async function notifyAll(
  state: UserState,
  host: string,
  payload: "recovery" | "review-read",
  ttlSeconds: number,
  deps: AdminServiceDeps,
): Promise<{ sent: number; notified: number }> {
  const subs = listSubscriptions(state);
  if (subs.length === 0) return { sent: 0, notified: 0 };
  const notifier = deps.notifier ?? (await createNotifier(state.env, { host, payload, now: () => state.now(), ...(deps.fetch ? { fetch: deps.fetch } : {}) }));
  const results = await Promise.all(subs.map((s) => notifyOne(notifier, s, ttlSeconds)));
  const fx = effects();
  state.storage.transactionSync(() => applyPushOutcomesInTx(state, subs.map((s, i) => [s, results[i]!] as const), fx, { configFault: true }));
  publish(state, fx, deps);
  return { sent: subs.length, notified: results.filter((r) => r.outcome === "ok").length };
}

export async function sendRecoveryNotice(state: UserState, p: { host: string }, deps: AdminServiceDeps = {}): Promise<{ sent: number; notified: number }> {
  return notifyAll(state, p?.host, "recovery", RECOVERY_PUSH_TTL_SECONDS, deps);
}

const APPROVAL_REF = /^[0-9a-f]{12}$/;
const ACTOR_TEXT_MAX = 512;

/** A lone surrogate: the tenant chain refuses such text (`optText`), so a row carrying it would never land. */
const LONE_SURROGATE = /\p{Cs}/u;

/**
 * The admin actor as the chain stores it: `issuer` and `subject` only, each
 * a non-empty short string the chain accepts (no lone surrogate, sec-ADM
 * MINOR-4); anything else is refused before anything is read, so a read can
 * never commit with a row the chain would refuse.
 */
function adminActorOf(v: unknown): AuditActor {
  if (!isRecord(v)) throw refusal("invalid_request");
  const { issuer, subject } = v as Record<string, unknown>;
  for (const x of [issuer, subject]) {
    if (typeof x !== "string" || x.length === 0 || x.length > ACTOR_TEXT_MAX || LONE_SURROGATE.test(x)) throw refusal("invalid_request");
  }
  return { issuer: issuer as string, subject: subject as string };
}

/**
 * Inside a transaction: the read itself. Finds the approval by `approvalRef`
 * (exactly one), its review, decides whether its text may be read, and when
 * it may, records the `review.admin-read` event. Throws on any fault, so
 * the transaction rolls back and nothing is recorded.
 */
type ReadInTx = Exclude<AdminReviewRead, { kind: "read" }> | (Omit<Extract<AdminReviewRead, { kind: "read" }>, "notified">);

function readReviewInTx(state: UserState, approvalRef: string, actor: AuditActor, fx: Effects): ReadInTx {
  const sql = state.storage.sql;
  // a user who never had an approval has no tables yet: that is not-found, not a fault (sec-ADM MINOR-6)
  ensureUserSchema(sql);
  const hits = sql
    .exec<{ approvalId: string; reason: string | null; state: string }>("SELECT approvalId, reason, state FROM approval WHERE approvalRef = ? LIMIT 2", approvalRef)
    .toArray();
  if (hits.length !== 1) return { kind: "not-found" };
  const { approvalId, reason, state: approvalState } = hits[0]!;
  const row = readReview(sql, approvalId);
  if (row === null) return { kind: "not-found" };
  // the facts survive the purge, so flagged-or-not is decided the same way before and after it
  if (row.state !== "done") return { kind: "not-flagged" };
  const facts = reviewFactsOf(row);
  if (facts.review.result === "matches" && !facts.review.dangerous) return { kind: "not-flagged" };
  const now = state.now();
  // purged, or due for it (the purge's own condition: past contentExpiresAt and not pending) while the alarm has not run (sec-ADM MINOR-3)
  if (row.purgedAt !== null || (row.contentExpiresAt <= now && approvalState !== "pending")) return { kind: "purged" };
  // SR-D21, SR-D34, SR-D39: refs, the admin actor and the fixed facts; never the intent, description, reasons or a path
  recordEvent(sql, {
    event: "review.admin-read",
    ts: now,
    approvalId,
    approvalRef,
    actor,
    state: facts.review.result,
    displaySnapshot: facts,
  });
  fx.recorded++;
  const line: ReviewAuditEntry = {
    event: "review.admin-read",
    tenant: state.who.tenant,
    userId: state.who.userId,
    approvalId,
    result: facts.review.result,
    dangerous: facts.review.dangerous,
  };
  fx.lines.push(line);
  return {
    kind: "read",
    intent: typeof reason === "string" ? reason : null,
    description: row.description,
    reasons: (row.reasons ?? []).map((r) => ({ code: r.code, text: r.text })),
    result: facts.review.result,
    dangerous: facts.review.dangerous,
  };
}

export async function readReviewForAdmin(state: UserState, p: AdminReviewReadInput, deps: AdminServiceDeps = {}): Promise<AdminReviewRead> {
  if (!isRecord(p) || typeof p.approvalRef !== "string" || !APPROVAL_REF.test(p.approvalRef) || typeof p.host !== "string") throw refusal("invalid_request");
  const actor = adminActorOf(p.actor);
  const fx = effects();
  const out = state.storage.transactionSync(() => readReviewInTx(state, p.approvalRef, actor, fx));
  if (out.kind !== "read") return out;
  publish(state, fx, deps);
  // the read and its row are committed: a failed notice never undoes them, and the answer says whether one reached the user
  let notified = 0;
  try {
    notified = (await notifyAll(state, p.host, "review-read", REVIEW_READ_PUSH_TTL_SECONDS, deps)).notified;
  } catch {
    // applyPushOutcomesInTx or the notifier's construction failed; the push is best effort after the commit
  }
  return { ...out, notified };
}

/** The methods the user object exposes for the admin site (P1-13 delegates one line each). */
export function adminServiceRpc(state: UserState, deps: AdminServiceDeps = {}): AdminServiceRpc {
  return {
    beginAdminAssertion: async (p) => {
      bindWho(state);
      return beginAdminAssertion(state, p);
    },
    finishAdminAssertion: async (p) => {
      bindWho(state);
      return finishAdminAssertion(state, p);
    },
    sendRecoveryNotice: async (p) => {
      bindWho(state);
      return sendRecoveryNotice(state, p, deps);
    },
    readReviewForAdmin: async (p) => {
      bindWho(state);
      return readReviewForAdmin(state, p, deps);
    },
  };
}

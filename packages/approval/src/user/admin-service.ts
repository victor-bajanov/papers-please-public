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
 *
 * Every method checks the object binding first (Q18).
 */
import type { AuthenticationResponseJSON, PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { isDigestHex } from "../passkeys/challenge";
import { createNotifier } from "../push/vapid";
import type { Notifier, NotifyResult } from "../push/webpush";
import { authenticationOptions } from "../passkeys/webauthn";
import { isRefusal, refusal } from "../util/errors";
import { effects, publish, type ServiceDeps } from "./approvals";
import { commitAssertionInTx, countUsable, usableCredentialIds, verifyUserAssertion, type AssertionRefusal } from "./credentials";
import { bindWho } from "./meta";
import { challengeFor, mint, type NonceBinding } from "./nonces";
import type { UserState } from "./state";
import { applyPushOutcomesInTx, listSubscriptions, toPushSubscription, type StoredSubscription } from "./subscriptions";

/** How long the recovery push may wait at the push service: the ticket's 1 h delay. */
export const RECOVERY_PUSH_TTL_SECONDS = 3600;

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
}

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

async function notifyOne(n: Notifier, s: StoredSubscription): Promise<NotifyResult> {
  try {
    return await n.notify(toPushSubscription(s), { ttlSeconds: RECOVERY_PUSH_TTL_SECONDS });
  } catch {
    return { outcome: "retry", status: null };
  }
}

export async function sendRecoveryNotice(state: UserState, p: { host: string }, deps: AdminServiceDeps = {}): Promise<{ sent: number; notified: number }> {
  const subs = listSubscriptions(state);
  if (subs.length === 0) return { sent: 0, notified: 0 };
  const notifier =
    deps.notifier ??
    (await createNotifier(state.env, { host: p?.host, payload: "recovery", now: () => state.now(), ...(deps.fetch ? { fetch: deps.fetch } : {}) }));
  const results = await Promise.all(subs.map((s) => notifyOne(notifier, s)));
  const fx = effects();
  state.storage.transactionSync(() => applyPushOutcomesInTx(state, subs.map((s, i) => [s, results[i]!] as const), fx, { configFault: true }));
  publish(state, fx, deps);
  return { sent: subs.length, notified: results.filter((r) => r.outcome === "ok").length };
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
  };
}

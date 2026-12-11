// SPDX-License-Identifier: BUSL-1.1
/**
 * Passkey ceremonies of the user object for enrolment, recovery, adding and
 * removing a passkey and confirming a link (§5.7, §5.8, §3.3, E1).
 *
 * Rule (§5.7): adding a passkey always needs something the browser session
 * alone does not have: a ticket (checked by the TenantDO, whose hash binds
 * the registration nonce here) or an assertion from an existing usable
 * passkey of this same user.
 *
 * Every ceremony has a nonce (`nonces.ts`) bound to a purpose, the signed-in
 * identity (`identityRef`) and a `bindingDigest` of what the action does:
 *
 *   ticket registration  purpose "enrol"          {action:"enrol", ticketHash}
 *   add-passkey assert   purpose "add-passkey"    {action:"add-passkey"}
 *   add-passkey register purpose "enrol"          {action:"add-passkey-register", assertNonceHash}
 *   remove               purpose "remove-passkey" {action:"remove-passkey", credentialId}
 *   link                 purpose "link"           {action:"link", codeHash, deployment, principal}
 *
 * and the WebAuthn challenge is the Q10 purpose challenge over that nonce,
 * this object's tenant and userId and the binding. Verification happens
 * outside the transaction (it awaits crypto); every write happens inside one
 * `transactionSync` that first spends the nonce(s), so a refusal anywhere
 * leaves the nonces unused and nothing stored.
 *
 * Ticket registrations are two calls on purpose (decision 26): the Worker
 * runs `checkRegistration` (verify, no writes), then consumes the ticket in
 * the TenantDO, then `commitRegistration` (which verifies again and stores).
 * Nothing verified crosses the RPC boundary back into this object.
 */
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { bindingDigestOf, type Purpose } from "../passkeys/challenge";
import { authenticationOptions, registrationOptions, verifyRegistration, type RefusalReason, type RegisteredCredential } from "../passkeys/webauthn";
import { utf8 } from "../util/bytes";
import { cleanDialogText } from "../util/clean-text";
import { isRefusal, refusal } from "../util/errors";
import { sha256Hex } from "../util/lp";
import {
  add,
  commitAssertionInTx,
  countUsable,
  deleteAll,
  get,
  list,
  newCredentialFrom,
  remove,
  usableCredentialIds,
  verifyUserAssertion,
  type AssertionRefusal,
  type EnrolledVia,
  MAX_LABEL_CODE_POINTS,
} from "./credentials";
import { effects, publish, type ServiceDeps } from "./approvals";
import { revokeAll } from "./grants";
import { bindWho } from "./meta";
import { challengeFor, checkUnused, consumeInTx, mint, NONCE_TTL_MS, type NonceBinding } from "./nonces";
import { armStandingAlarm, revokeAllInTx as revokeAllStandingInTx } from "./standing";
import type { UserState } from "./state";

/** The RP name shown by authenticators. */
export const ENROL_RP_NAME = "Papers Please approvals";
/** The label stored when the page sends none. */
export const DEFAULT_LABEL = "Passkey";
/** `revokedBy` on grants revoked by a recovery (§5.7). */
export const RECOVERY_REVOKE_REASON = "recovery";

export type EnrolRefusal = AssertionRefusal | "rejected";
/**
 * A ceremony's answer. A `counter` refusal (§5.8: the credential has just
 * been suspended) also carries the suspended credential and the usable
 * count left, so the Worker can update the tenant count and audit it (S1).
 */
export type EnrolResult<T extends object = object> =
  | ({ ok: true } & T)
  | { ok: false; reason: Exclude<EnrolRefusal, "counter"> }
  | { ok: false; reason: "counter"; usable: number; credentialId: string };

/** Why a begin that mints an `enrol`-purpose nonce was refused. */
export type BeginRefusal = { ok: false; reason: "in_progress" };

export interface BeginRegistrationInput {
  identityRef: string;
  /** hex(SHA-256(ticket)) of the ticket the TenantDO accepted for this identity. */
  ticketHash: string;
  rpID: string;
  userName: string;
}

export interface RegistrationInput {
  identityRef: string;
  ticketHash: string;
  /** The ticket's kind, from the TenantDO (never from the request). */
  kind: "enrol" | "recover";
  nonce: string;
  response: RegistrationResponseJSON;
  rpID: string;
  origin: string;
  label: unknown;
}

export interface AddPasskeyBegun {
  assertNonce: string;
  assertion: PublicKeyCredentialRequestOptionsJSON;
  registerNonce: string;
  registration: PublicKeyCredentialCreationOptionsJSON;
}

export interface AddPasskeyInput {
  identityRef: string;
  rpID: string;
  origin: string;
  assertNonce: string;
  assertion: AuthenticationResponseJSON;
  registerNonce: string;
  registration: RegistrationResponseJSON;
  label: unknown;
}

export interface LinkBinding {
  codeHash: string;
  deployment: string;
  principal: string;
}

export interface Ceremony {
  nonce: string;
  options: PublicKeyCredentialRequestOptionsJSON;
}

export interface EnrolServiceRpc {
  /** `in_progress` while a checked ticket registration of this identity awaits its commit (S2). */
  beginRegistration(p: BeginRegistrationInput): Promise<({ ok: true; nonce: string; options: PublicKeyCredentialCreationOptionsJSON }) | BeginRefusal>;
  checkRegistration(p: RegistrationInput): Promise<EnrolResult>;
  commitRegistration(p: RegistrationInput): Promise<EnrolResult<{ usable: number; credentialId: string }>>;
  /** `no_passkey` when the user has no usable passkey (they need a recovery ticket); `in_progress` as for `beginRegistration`. */
  beginAddPasskey(p: { identityRef: string; rpID: string; userName: string }): Promise<({ ok: true } & AddPasskeyBegun) | BeginRefusal | { ok: false; reason: "no_passkey" }>;
  finishAddPasskey(p: AddPasskeyInput): Promise<EnrolResult<{ usable: number; credentialId: string }>>;
  /** Null when the credential is unknown or is the last usable one. */
  beginRemovePasskey(p: { identityRef: string; rpID: string; credentialId: string }): Promise<Ceremony | null>;
  finishRemovePasskey(p: {
    identityRef: string;
    rpID: string;
    origin: string;
    credentialId: string;
    nonce: string;
    assertion: AuthenticationResponseJSON;
  }): Promise<EnrolResult<{ usable: number }>>;
  /** Null when the user has no usable passkey. */
  beginLinkAssertion(p: { identityRef: string; rpID: string } & LinkBinding): Promise<Ceremony | null>;
  /** Verifies the assertion and spends its nonce; the Worker then redeems the code. */
  finishLinkAssertion(p: { identityRef: string; rpID: string; origin: string; nonce: string; assertion: AuthenticationResponseJSON } & LinkBinding): Promise<EnrolResult>;
}

// ---------------------------------------------------------------------------

/** A label the credential store accepts: cleaned, trimmed, ≤ 64 code points; else the default. */
export function credentialLabel(x: unknown): string {
  if (typeof x !== "string") return DEFAULT_LABEL;
  const cut = [...cleanDialogText(x).trim()].slice(0, MAX_LABEL_CODE_POINTS).join("").trim();
  return cut.length > 0 ? cut : DEFAULT_LABEL;
}

async function binding(purpose: Purpose, identityRef: string, action: Record<string, string>): Promise<NonceBinding> {
  return { purpose, identityRef, bindingDigest: await bindingDigestOf(action) } as NonceBinding;
}

function ticketBinding(identityRef: string, ticketHash: string): Promise<NonceBinding> {
  return binding("enrol", identityRef, { action: "enrol", ticketHash });
}

async function addRegisterBinding(identityRef: string, assertNonce: string): Promise<NonceBinding> {
  return binding("enrol", identityRef, { action: "add-passkey-register", assertNonceHash: await sha256Hex(utf8(assertNonce)) });
}

function addAssertBinding(identityRef: string): Promise<NonceBinding> {
  return binding("add-passkey", identityRef, { action: "add-passkey" });
}

function removeBinding(identityRef: string, credentialId: string): Promise<NonceBinding> {
  return binding("remove-passkey", identityRef, { action: "remove-passkey", credentialId });
}

function linkBinding(identityRef: string, b: LinkBinding): Promise<NonceBinding> {
  return binding("link", identityRef, { action: "link", codeHash: b.codeHash, deployment: b.deployment, principal: b.principal });
}

async function regOptions(state: UserState, rpID: string, userName: string, b: NonceBinding, nonce: string) {
  const c = await challengeFor(state, b, nonce);
  return registrationOptions({
    rpID,
    rpName: ENROL_RP_NAME,
    userId: state.who.userId,
    userName: typeof userName === "string" && userName.length > 0 ? userName.slice(0, 64) : "approver",
    challenge: c.bytes,
    excludeCredentialIds: list(state).map((x) => x.credentialId),
  });
}

async function assertOptions(state: UserState, rpID: string, b: NonceBinding, nonce: string): Promise<PublicKeyCredentialRequestOptionsJSON> {
  const c = await challengeFor(state, b, nonce);
  return authenticationOptions({ rpID, challenge: c.bytes, allowCredentialIds: usableCredentialIds(state) });
}

/** Verifies a registration for a live nonce; no writes. */
async function verifyReg(
  state: UserState,
  p: { response: RegistrationResponseJSON; rpID: string; origin: string; nonce: string; expect: NonceBinding },
): Promise<{ ok: true; credential: RegisteredCredential } | { ok: false; reason: RefusalReason | "replay" }> {
  const sql = state.storage.sql;
  if (!checkUnused(sql, p.nonce, p.expect, state.now())) return { ok: false, reason: "replay" };
  const c = await challengeFor(state, p.expect, p.nonce);
  const v = await verifyRegistration({ response: p.response, expectedChallenge: c.b64url, origin: p.origin, rpID: p.rpID });
  if (!v.ok) return v;
  if (!checkUnused(sql, p.nonce, p.expect, state.now())) return { ok: false, reason: "replay" };
  return v;
}

/**
 * S2: both a ticket registration and an add-passkey registration mint an
 * `enrol`-purpose nonce, and `mint` replaces the identity's earlier one. If
 * that happened between `checkRegistration` and `commitRegistration`, the
 * ticket would be spent (consumed in between) and the commit would find no
 * nonce. So a successful check records "checked until <nonce expiry>" for
 * the identity, and every begin that would mint an `enrol` nonce for it is
 * refused (`in_progress`) until the commit clears the mark or it lapses.
 * Table owned by this module; created on every call (no schema memo).
 */
function ensureCheckedTable(sql: SqlStorage): void {
  sql.exec("CREATE TABLE IF NOT EXISTS enrol_checked (identityRef TEXT PRIMARY KEY, until INTEGER NOT NULL)");
}

function checkedLive(state: UserState, identityRef: string): boolean {
  const sql = state.storage.sql;
  ensureCheckedTable(sql);
  const r = sql.exec<{ until: number }>("SELECT until FROM enrol_checked WHERE identityRef = ?", identityRef).toArray()[0];
  return r !== undefined && state.now() < r.until;
}

function markChecked(state: UserState, identityRef: string): void {
  const sql = state.storage.sql;
  ensureCheckedTable(sql);
  sql.exec("INSERT OR REPLACE INTO enrol_checked (identityRef, until) VALUES (?, ?)", identityRef, state.now() + NONCE_TTL_MS);
}

function clearChecked(state: UserState, identityRef: string): void {
  const sql = state.storage.sql;
  ensureCheckedTable(sql);
  sql.exec("DELETE FROM enrol_checked WHERE identityRef = ?", identityRef);
}

/** The refusal for an assertion that failed; a counter fault carries what the Worker needs (S1). */
function assertionRefusal(state: UserState, reason: AssertionRefusal, response: unknown): EnrolResult<never> {
  if (reason === "counter") {
    const id = typeof response === "object" && response !== null ? (response as { id?: unknown }).id : undefined;
    return { ok: false, reason: "counter", usable: countUsable(state), credentialId: typeof id === "string" ? id : "" };
  }
  return { ok: false, reason };
}

/** Runs `fn` in one transaction; a refusal thrown inside (rolled back) becomes `rejected`. */
function inTx<T extends object>(state: UserState, fn: () => T): EnrolResult<T> {
  try {
    return { ok: true, ...state.storage.transactionSync(fn) };
  } catch (e) {
    if (isRefusal(e)) return { ok: false, reason: "rejected" };
    throw e;
  }
}

// ---------------------------------------------------------------------------

async function beginRegistration(state: UserState, p: BeginRegistrationInput) {
  if (checkedLive(state, p.identityRef)) return { ok: false as const, reason: "in_progress" as const };
  const b = await ticketBinding(p.identityRef, p.ticketHash);
  const nonce = mint(state.storage.sql, b, state.now());
  return { ok: true as const, nonce, options: await regOptions(state, p.rpID, p.userName, b, nonce) };
}

/** A registration refusal as an `EnrolResult` (a registration never reports `counter`). */
function regRefusal(reason: RefusalReason | "replay"): EnrolResult<never> {
  return { ok: false, reason: reason === "counter" ? "not_verified" : reason };
}

async function checkRegistration(state: UserState, p: RegistrationInput): Promise<EnrolResult> {
  const expect = await ticketBinding(p.identityRef, p.ticketHash);
  const v = await verifyReg(state, { ...p, expect });
  if (!v.ok) return regRefusal(v.reason);
  markChecked(state, p.identityRef);
  return { ok: true };
}

async function commitRegistration(state: UserState, p: RegistrationInput, deps: ServiceDeps = {}): Promise<EnrolResult<{ usable: number; credentialId: string }>> {
  const expect = await ticketBinding(p.identityRef, p.ticketHash);
  const v = await verifyReg(state, { ...p, expect });
  if (!v.ok) return regRefusal(v.reason);
  const via: EnrolledVia = p.kind === "recover" ? "recover" : "enrol";
  const label = credentialLabel(p.label);
  const fx = effects();
  const out = inTx(state, () => {
    const now = state.now();
    consumeInTx(state.storage.sql, p.nonce, expect, now);
    if (p.kind === "recover") {
      // §5.7: redeeming a recovery ticket deletes all old credentials and revokes all grants
      deleteAll(state);
      revokeAll(state.storage, RECOVERY_REVOKE_REASON, now);
      // and ends every standing approval the old credentials made, with every staged creation (SA-R29, Card E fix round 1)
      revokeAllStandingInTx(state, fx, "recovered", now);
      state.storage.sql.exec("DELETE FROM standing_begin");
    }
    add(state, newCredentialFrom(v.credential, { label, enrolledVia: via }));
    clearChecked(state, p.identityRef);
    return { usable: countUsable(state), credentialId: v.credential.id };
  });
  if (out.ok && p.kind === "recover") {
    publish(state, fx, deps);
    await armStandingAlarm(state);
  }
  return out;
}

async function beginAddPasskey(state: UserState, p: { identityRef: string; rpID: string; userName: string }): Promise<({ ok: true } & AddPasskeyBegun) | BeginRefusal | { ok: false; reason: "no_passkey" }> {
  if (countUsable(state) === 0) return { ok: false, reason: "no_passkey" };
  if (checkedLive(state, p.identityRef)) return { ok: false, reason: "in_progress" };
  const sql = state.storage.sql;
  const a = await addAssertBinding(p.identityRef);
  const assertNonce = mint(sql, a, state.now());
  const r = await addRegisterBinding(p.identityRef, assertNonce);
  const registerNonce = mint(sql, r, state.now());
  return {
    ok: true,
    assertNonce,
    assertion: await assertOptions(state, p.rpID, a, assertNonce),
    registerNonce,
    registration: await regOptions(state, p.rpID, p.userName, r, registerNonce),
  };
}

async function finishAddPasskey(state: UserState, p: AddPasskeyInput): Promise<EnrolResult<{ usable: number; credentialId: string }>> {
  const a = await addAssertBinding(p.identityRef);
  const r = await addRegisterBinding(p.identityRef, p.assertNonce);
  const ac = await challengeFor(state, a, p.assertNonce);
  const asserted = await verifyUserAssertion(state, {
    response: p.assertion,
    challenge: ac.b64url,
    origin: p.origin,
    rpID: p.rpID,
    nonce: p.assertNonce,
    expect: a,
  });
  if (!asserted.ok) return assertionRefusal(state, asserted.reason, p.assertion);
  const reg = await verifyReg(state, { response: p.registration, rpID: p.rpID, origin: p.origin, nonce: p.registerNonce, expect: r });
  if (!reg.ok) return regRefusal(reg.reason);
  const label = credentialLabel(p.label);
  return inTx(state, () => {
    const now = state.now();
    const sql = state.storage.sql;
    // E1: both nonces are spent in the transaction that stores the new key
    commitAssertionInTx(sql, { nonce: p.assertNonce, expect: a, credentialId: asserted.credentialId, newCounter: asserted.newCounter, now });
    consumeInTx(sql, p.registerNonce, r, now);
    add(state, newCredentialFrom(reg.credential, { label, enrolledVia: "add-passkey" }));
    return { usable: countUsable(state), credentialId: reg.credential.id };
  });
}

/** Whether removing `credentialId` leaves at least one usable passkey. */
function removable(state: UserState, credentialId: string): boolean {
  const row = get(state, credentialId);
  if (row === null) return false;
  return row.suspendedAt !== null || countUsable(state) > 1;
}

async function beginRemovePasskey(state: UserState, p: { identityRef: string; rpID: string; credentialId: string }): Promise<Ceremony | null> {
  if (!removable(state, p.credentialId)) return null;
  const b = await removeBinding(p.identityRef, p.credentialId);
  const nonce = mint(state.storage.sql, b, state.now());
  return { nonce, options: await assertOptions(state, p.rpID, b, nonce) };
}

async function finishRemovePasskey(
  state: UserState,
  p: { identityRef: string; rpID: string; origin: string; credentialId: string; nonce: string; assertion: AuthenticationResponseJSON },
): Promise<EnrolResult<{ usable: number }>> {
  const b = await removeBinding(p.identityRef, String(p.credentialId));
  const c = await challengeFor(state, b, p.nonce);
  const asserted = await verifyUserAssertion(state, { response: p.assertion, challenge: c.b64url, origin: p.origin, rpID: p.rpID, nonce: p.nonce, expect: b });
  if (!asserted.ok) return assertionRefusal(state, asserted.reason, p.assertion);
  return inTx(state, () => {
    const now = state.now();
    commitAssertionInTx(state.storage.sql, { nonce: p.nonce, expect: b, credentialId: asserted.credentialId, newCounter: asserted.newCounter, now });
    // re-checked inside the transaction: the last usable passkey is never removed
    if (!removable(state, p.credentialId) || !remove(state, p.credentialId)) throw refusal("invalid_request");
    return { usable: countUsable(state) };
  });
}

async function beginLinkAssertion(state: UserState, p: { identityRef: string; rpID: string } & LinkBinding): Promise<Ceremony | null> {
  if (countUsable(state) === 0) return null;
  const b = await linkBinding(p.identityRef, p);
  const nonce = mint(state.storage.sql, b, state.now());
  return { nonce, options: await assertOptions(state, p.rpID, b, nonce) };
}

async function finishLinkAssertion(
  state: UserState,
  p: { identityRef: string; rpID: string; origin: string; nonce: string; assertion: AuthenticationResponseJSON } & LinkBinding,
): Promise<EnrolResult> {
  const b = await linkBinding(p.identityRef, p);
  const c = await challengeFor(state, b, p.nonce);
  const asserted = await verifyUserAssertion(state, { response: p.assertion, challenge: c.b64url, origin: p.origin, rpID: p.rpID, nonce: p.nonce, expect: b });
  if (!asserted.ok) return assertionRefusal(state, asserted.reason, p.assertion);
  return inTx(state, () => {
    commitAssertionInTx(state.storage.sql, { nonce: p.nonce, expect: b, credentialId: asserted.credentialId, newCounter: asserted.newCounter, now: state.now() });
    return {};
  });
}

/** The methods the user object exposes for these ceremonies (P1-13 delegates one line each). Each checks the object binding first (Q18). */
/** `deps` reaches only the recovery's standing cascade (its `standing.revoked` lines); production passes nothing. */
export function enrolServiceRpc(state: UserState, deps: ServiceDeps = {}): EnrolServiceRpc {
  const bound =
    <A extends unknown[], R>(fn: (s: UserState, ...a: A) => Promise<R>) =>
    async (...a: A): Promise<R> => {
      bindWho(state);
      return fn(state, ...a);
    };
  return {
    beginRegistration: bound(beginRegistration),
    checkRegistration: bound(checkRegistration),
    commitRegistration: (p) => {
      bindWho(state);
      return commitRegistration(state, p, deps);
    },
    beginAddPasskey: bound(beginAddPasskey),
    finishAddPasskey: bound(finishAddPasskey),
    beginRemovePasskey: bound(beginRemovePasskey),
    finishRemovePasskey: bound(finishRemovePasskey),
    beginLinkAssertion: bound(beginLinkAssertion),
    finishLinkAssertion: bound(finishLinkAssertion),
  };
}

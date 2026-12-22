// SPDX-License-Identifier: BUSL-1.1
/**
 * The decision transition (§5.2, §5.12; G2, G4). Whatever channel produced
 * the `Decision`, this one function checks the actor against the approver,
 * checks the assurance against the tier, and performs the single
 * transition that writes the grant. It takes a `Decision`, never a WebAuthn
 * assertion: the passkey route verifies its assertion first and passes the
 * commit (nonce consumption, counter update) as `sideEffects`.
 *
 * Everything happens in one `transactionSync`, so on the single-threaded
 * object the first valid decision wins (Y9), and any exception (from
 * `sideEffects`, the grant write or the history write) rolls back every
 * change: no state change and no grant (G2).
 *
 * An approval that asked for a vault release (its `releaseRef` and window
 * columns, Q30) gets a grant carrying its `releaseRef`. A `once` release
 * grant keeps the redeem/check life of every once grant (the tenant's
 * `onceGrantSeconds`, kept with the approval at create, item 107); the end
 * of its release window (Q29) is kept apart in `grant.releaseNotAfter` and
 * enforced only by `verifyForRelease` (CR#1). The approval's plain entry
 * columns are never read here.
 * The grant also carries the release hosts the live-hosts cap counts
 * (RS14, `grantReleaseHostsOf`): a site release set's entry hosts, a
 * single release's normalised `host` target, none otherwise.
 *
 * Rules, all checked before anything is written:
 * - the approval exists and is pending; once `expiresAt` has passed it is
 *   moved to `expired` (and the decision loses), alarm or no alarm (Y8);
 * - `actorUserId` (the Decision's actor resolved through identity_link by
 *   the caller) equals the record's approver and this object's user (C9);
 * - an approval needs assurance meeting the tier: T1 `session` or `passkey`
 *   with `authTime` (whole seconds) within the T1 session age (and not in
 *   the future); T2 `passkey` with `userVerified` and an `authTime` no older
 *   than the nonce lifetime plus skew; T3 never (Q12). A denial needs only the
 *   right actor: declining is always allowed to the approver.
 */
import { SITE_TARGET_KIND, type ApprovalState, type Decision } from "@papers-please/contract";
import { isWellFormedText } from "../identity/text";
import { refusal } from "../util/errors";
import { isId } from "../util/ids";
import { deleteDeviceBinding } from "../device/binding-state";
import {
  deviceColumnsOf,
  effects,
  expireIfDueInTx,
  pendingDeviceApprovalIds,
  publish,
  recordApprovalEvent,
  rowById,
  signDeviceOf,
  transition,
  type Effects,
  type ServiceDeps,
  type StoredApproval,
} from "./approvals";
import { isHost, onceLifeMsOf, writeGrant, type WriteGrantInput } from "./grants";
import { recordDecided, recordDenied } from "./limits";
import { NONCE_TTL_MS } from "./nonces";
import type { UserState } from "./state";
import { rescheduleAlarm } from "./alarm";

/** Clock skew tolerated for an `authTime` ahead of the object's clock. */
export const AUTH_TIME_SKEW_SECONDS = 60;
const ACTOR_FIELD_MAX = 512;
const CREDENTIAL_REF = /^[0-9a-f]{12}$/;

export interface ApplyDecisionInput {
  approvalId: string;
  decision: Decision;
  /** The userId the Decision's actor resolves to through identity_link (resolved by the caller, never from a request). */
  actorUserId: string;
  /**
   * Runs inside the decision's transaction before the transition (passkey:
   * `commitAssertionInTx`), with the locked record being decided. Throwing
   * aborts the whole decision. A channel must bind its commit to `rec`: the
   * passkey commit derives its nonce binding as `{ approvalId:
   * rec.approvalId, bindingDigest: rec.displaySnapshotDigest, identityRef }`
   * from `rec`, never from its own copy, so a ceremony for approval A can
   * never approve approval B (review S1).
   */
  sideEffects?: (sql: SqlStorage, rec: Readonly<StoredApproval>) => void;
}

export type DecisionRefusal = "not_found" | "malformed" | "actor" | "assurance" | "side_effects";

export type ApplyDecisionResult =
  | { ok: true; state: "approved" | "denied"; decidedAt: number; grantId: string | null }
  | { ok: false; refused: DecisionRefusal }
  | { ok: false; conflict: { state: ApprovalState; decidedAt: number } };

/** Non-empty, bounded and well-formed (a lone surrogate would be refused by the tenant audit chain, review B1). */
const isText = (x: unknown): x is string => isWellFormedText(x, ACTOR_FIELD_MAX);

/** A Decision of the §5.12 shape, or null. Only the fields read below are trusted. */
function checkedDecision(d: unknown): Decision | null {
  if (typeof d !== "object" || d === null) return null;
  const { outcome, actor, assurance } = d as Partial<Decision>;
  if (outcome !== "approved" && outcome !== "denied") return null;
  if (typeof actor !== "object" || actor === null || !isText(actor.issuer) || !isText(actor.subject)) return null;
  if (typeof assurance !== "object" || assurance === null) return null;
  return d as Decision;
}

/** How old a T2 `authTime` may be: the ceremony nonce's lifetime plus the skew (review S2). */
export const T2_MAX_AUTH_AGE_SECONDS = NONCE_TTL_MS / 1000 + AUTH_TIME_SKEW_SECONDS;

/** `t` is whole seconds since the epoch, no older than `maxAge` and not ahead by more than the skew. */
function freshSeconds(t: unknown, maxAge: number, now: number): boolean {
  if (!Number.isSafeInteger(t) || (t as number) < 0 || !Number.isSafeInteger(maxAge) || maxAge <= 0) return false;
  const nowS = Math.floor(now / 1000);
  return (t as number) >= nowS - maxAge && (t as number) <= nowS + AUTH_TIME_SKEW_SECONDS;
}

/** `t` is whole seconds since the epoch and not ahead of now by more than the skew. */
function pastSeconds(t: unknown, now: number): boolean {
  return Number.isSafeInteger(t) && (t as number) >= 0 && (t as number) <= Math.floor(now / 1000) + AUTH_TIME_SKEW_SECONDS;
}

/**
 * Whether `a` is enough to approve at the record's tier. `authTime` is whole
 * seconds (`Math.floor(Date.now() / 1000)`); milliseconds or fractions fail.
 */
export function assuranceMeetsTier(rec: Pick<StoredApproval, "tier">, a: Decision["assurance"], now: number): boolean {
  if (rec.tier === 2) return a.method === "passkey" && a.userVerified === true && freshSeconds(a.authTime, T2_MAX_AUTH_AGE_SECONDS, now);
  if (rec.tier !== 1) return false; // T3 is never approved in phase 1 (Q12)
  if (a.method !== "session" && a.method !== "passkey") return false;
  // T1 rests on the verified identity-source session alone (R7): the adapter
  // already checked signature, audience and expiry. With Access, authTime is
  // the app token's issue time, which Access refreshes silently (D25), so it
  // says nothing about sign-in freshness; it must only be a sane past time.
  return pastSeconds(a.authTime, now);
}

function credentialRefOf(evidence: unknown): string | null {
  if (typeof evidence !== "object" || evidence === null) return null;
  const ref = (evidence as { credentialRef?: unknown }).credentialRef;
  return typeof ref === "string" && CREDENTIAL_REF.test(ref) ? ref : null;
}

const SIDE_EFFECT_FAILED = Symbol("side-effect-failed");

/**
 * The release hosts a release approval's grant carries for the live-hosts
 * cap (RS14, `writeGrant`'s `release.hosts`): a site release set's entry
 * hosts (already normalised and in strict byte order; a site approval
 * without them throws `unavailable`, so its decision fails closed); for a single release
 * on a `host` target, `[targetValue]` only when that value is
 * `normaliseHost`-stable; otherwise none. No hosts stores NULL, which the cap
 * counts as one host of its own (fail closed), so a host target stored
 * before targets were normalised still decides rather than failing
 * `writeGrant`. A device approval (its own target kind, on the `pp-device`
 * deployment) and an approval without a release get none.
 */
export function grantReleaseHostsOf(rec: Pick<StoredApproval, "release" | "targetKind" | "targetValue" | "siteEntries">): string[] | undefined {
  if (rec.release === undefined) return undefined;
  if (rec.targetKind === SITE_TARGET_KIND) {
    // a site grant without its entries would count as one host while releasing up to 16 (rev-rs08 F2): never written
    const entries = rec.siteEntries;
    if (!Array.isArray(entries) || entries.length === 0) throw refusal("unavailable");
    return entries.map((e) => e.host);
  }
  if (rec.targetKind !== "host" || rec.siteEntries !== undefined) return undefined;
  return isHost(rec.targetValue) ? [rec.targetValue] : undefined;
}

/**
 * The `release` a release approval's grant is written with (`writeGrant`): the stored ref digest and window and,
 * when there are any, the hosts of `grantReleaseHostsOf` (which throws `unavailable` for a site approval without
 * its entries); undefined for an approval without a release. Both grant writers use it (`applyDecision` and the
 * standing auto-approval in create-service.ts), so the two grants are the same.
 */
export function grantReleaseOf(rec: Pick<StoredApproval, "release" | "targetKind" | "targetValue" | "siteEntries">): WriteGrantInput["release"] {
  const release = rec.release;
  if (release === undefined) return undefined;
  const hosts = grantReleaseHostsOf(rec);
  return { releaseRef: release.releaseRef, windowMs: release.windowMs, ...(hosts !== undefined ? { hosts } : {}) };
}

/** The `detail` of a device ask cancelled because another ask of its device was declined, or the decline locked the device (D64). */
export const DEVICE_DECLINED_DETAIL = "device-declined";
export const DEVICE_LOCKED_DETAIL = "device-locked";

/**
 * The device part of a `pp-device` approval for the limits (D64): its device
 * and the refs it named. A `pp run` approval names its release set's refs; a
 * signing approval (pp ssh-agent build SB16) names its one key entry, so its
 * denial cools that entry down on that device and counts towards the device's
 * lock as any device ask does (D10). Null for any other approval.
 */
function devicePartOf(sql: SqlStorage, rec: StoredApproval): { deviceId: string; refs: string[] } | null {
  const cols = deviceColumnsOf(sql, rec.approvalId);
  if (cols !== null) return { deviceId: cols.deviceId, refs: cols.entries.map((e) => e.ref) };
  if (rec.signRequest === undefined) return null;
  const deviceId = signDeviceOf(sql, rec.approvalId);
  // a signing row always has its device (written in the create transaction): without one it is damaged
  if (deviceId === null) throw refusal("unavailable");
  return { deviceId, refs: [rec.signRequest.entryRef] };
}

/**
 * Inside the decline's transaction (D64, fix round 1 S1): cancels the other
 * pending asks of `deviceId` that name any of `refs`, or all of them when
 * `refs` is null (the decline locked the device). A due one is expired
 * instead. Each ends as any cancel does: the terminal state, its history and
 * audit event, its stored binding dropped; no grant exists for it, so nothing
 * can be released.
 */
function cancelDeviceAsksInTx(state: UserState, declinedId: string, deviceId: string, refs: ReadonlySet<string> | null, now: number, fx: Effects): void {
  const sql = state.storage.sql;
  for (const id of pendingDeviceApprovalIds(sql, deviceId, declinedId)) {
    const rec = rowById(sql, id);
    if (rec === null || rec.state !== "pending") continue;
    if (refs !== null) {
      const part = devicePartOf(sql, rec);
      if (part === null || !part.refs.some((r) => refs.has(r))) continue;
    }
    const a = expireIfDueInTx(state, rec, now, fx);
    if (a.state === "pending" && transition(sql, id, "cancelled", now)) {
      recordApprovalEvent(sql, state.who, { ...a, state: "cancelled", decidedAt: now }, "cancelled", now, fx, { detail: refs === null ? DEVICE_LOCKED_DETAIL : DEVICE_DECLINED_DETAIL });
      deleteDeviceBinding(sql, id);
    }
  }
}

/**
 * Applies `input.decision` to the approval (see the module comment).
 * Returns the outcome; a failure of anything after the side effects throws
 * `unavailable` with every change rolled back.
 */
export function applyDecision(state: UserState, input: ApplyDecisionInput, deps: ServiceDeps = {}): ApplyDecisionResult {
  const fx = effects();
  const now = state.now();
  const sql = state.storage.sql;
  let result: ApplyDecisionResult;
  try {
    result = state.storage.transactionSync((): ApplyDecisionResult => {
      if (!isId(input?.approvalId)) return { ok: false, refused: "not_found" };
      // shape and actor first: a non-approver learns nothing about the state and moves nothing (review N1)
      const decision = checkedDecision(input.decision);
      if (decision === null) return { ok: false, refused: "malformed" };
      const rec = rowById(sql, input.approvalId);
      if (rec === null) return { ok: false, refused: "not_found" };
      const actorOk =
        isId(input.actorUserId) && input.actorUserId === rec.approverUserId && rec.approverUserId === state.who.userId;
      if (!actorOk) return { ok: false, refused: "actor" };
      if (rec.state !== "pending") return { ok: false, conflict: { state: rec.state, decidedAt: rec.decidedAt ?? rec.createdAt } };
      if (now >= rec.expiresAt) {
        // the read moves it (Y8); this transaction commits that move and nothing else
        const moved = expireIfDueInTx(state, rec, now, fx);
        return { ok: false, conflict: { state: moved.state, decidedAt: moved.decidedAt ?? now } };
      }
      if (decision.outcome === "approved" && !assuranceMeetsTier(rec, decision.assurance, now)) return { ok: false, refused: "assurance" };

      if (input.sideEffects !== undefined) {
        try {
          input.sideEffects(sql, Object.freeze({ ...rec }));
        } catch {
          throw SIDE_EFFECT_FAILED;
        }
      }

      const to = decision.outcome;
      const decidedBy = { issuer: decision.actor.issuer, subject: decision.actor.subject, credentialRef: credentialRefOf(decision.evidence) };
      if (!transition(sql, rec.approvalId, to, now, decidedBy)) throw refusal("unavailable");
      let grantId: string | null = null;
      if (to === "approved") {
        // a release approval's ref digest and window, from the row read in this transaction (Q30); never its entry
        const release = grantReleaseOf(rec);
        grantId = writeGrant(state.storage, {
          approvalId: rec.approvalId,
          approvalRef: rec.approvalRef,
          deployment: rec.deployment,
          principal: rec.principal,
          sessionRef: rec.sessionRef,
          capability: rec.capability,
          targetKey: rec.targetKey,
          requestDigest: rec.requestDigest,
          displayDigest: rec.displayDigest,
          grant: rec.grantSpec.mode === "reusable" ? { reuseSeconds: rec.grantSpec.reuseSeconds } : "once",
          approvedAt: now,
          // the once life the approval was created under (item 107); an older approval's legacy rule and a
          // malformed value (refused by writeGrant) both come from onceLifeMsOf
          onceLifeMs: onceLifeMsOf(rec.policy.onceGrantSeconds, release?.windowMs),
          ...(release !== undefined ? { release } : {}),
        }).grantId;
      } else {
        // a device approval's denial (pp run or signing) also cools down its refs and counts towards its device's lock (D64)
        const device = devicePartOf(sql, rec);
        const refs = device?.refs ?? [];
        const { deviceLocked } = recordDenied(
          state.storage,
          {
            capability: rec.capability,
            targetKey: rec.targetKey,
            sessionRef: rec.sessionRef,
            ...(device !== null ? { device: { deviceId: device.deviceId, refs } } : {}),
          },
          rec.policy.limits,
          now,
        );
        // asks of the device staged before this decline are held back too (fix round 1, S1)
        if (device !== null) cancelDeviceAsksInTx(state, rec.approvalId, device.deviceId, deviceLocked ? null : new Set(refs), now, fx);
      }
      recordDecided(state.storage);
      const actor = { issuer: decidedBy.issuer, subject: decidedBy.subject, ...(decidedBy.credentialRef !== null ? { credentialRef: decidedBy.credentialRef } : {}) };
      recordApprovalEvent(sql, state.who, { ...rec, state: to, decidedAt: now, decidedBy }, to, now, fx, { actor, outcome: to });
      return { ok: true, state: to, decidedAt: now, grantId };
    });
  } catch (e) {
    if (e === SIDE_EFFECT_FAILED) return { ok: false, refused: "side_effects" };
    // G2: everything was rolled back; no detail leaves the object
    throw refusal("unavailable");
  }
  publish(state, fx, deps);
  if (result.ok) state.waitUntil(rescheduleAlarm(state).catch(() => {}));
  return result;
}

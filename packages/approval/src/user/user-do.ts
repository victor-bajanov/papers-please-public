// SPDX-License-Identifier: BUSL-1.1
/**
 * `ApprovalUser`, the `UserDO` class (§2.1, §3.4): one user in one tenant.
 * Every method is one line of delegation to a store or service factory
 * (§6), after `bindWho` (Q18).
 *
 * Where `who` comes from (Q18). Every RPC takes `who = { tenant, userId }`
 * as its first argument, built by the Worker from server-derived values only
 * (`TENANTS`/`PROVIDERS` and a directory lookup, G1) and sent to the object
 * that `userStub(env, tenant, userId)` addressed with the same values; the
 * callers go through `userObject` below, which addresses the stub and fixes
 * `who` from one value.
 * `bindWho` records it on first use and refuses any other (`wrong_object`).
 * As a second belt, when the runtime exposes the object's own name
 * (`ctx.id.name`, `u:<tenant>:<userId>`), a `who` that disagrees with it is
 * refused too. Some workerd builds (the test pool's) do not expose the name
 * inside the object, so the argument is the primary carrier.
 *
 * Nothing runs in the constructor: no schema is created or memoised there
 * (every store creates its tables on each call, decision 27). The in-memory
 * map (`state.memory`: long-poll waiters, the alarm back-off) lives as long
 * as this instance.
 *
 * Helpers are `#private`: Workers RPC exposes every public prototype method,
 * and a TypeScript `private` is not a runtime boundary.
 */
import { DurableObject } from "cloudflare:workers";
import type { Env } from "../env";
import { isTenantSlug, isUserId, userStub } from "../naming";
import { refusal } from "../util/errors";
import { adminServiceRpc, type AdminServiceRpc } from "./admin-service";
import { runUserAlarm } from "./alarm";
import { approveServiceRpc, type ApproveServiceRpc } from "./approve-service";
import { approvalsRpc, type ApprovalsRpc } from "./create-service";
import { credentialsRpc, type CredentialsRpc } from "./credentials";
import { deprovisionRpc, type DeprovisionRpc } from "./deprovision-service";
import { deviceServiceRpc, type DeviceServiceRpc } from "./device-service";
import { enrolServiceRpc, type EnrolServiceRpc } from "./enrol-service";
import { grantsRpc, type GrantsRpc } from "./grants";
import { bindWho, boundWho } from "./meta";
import { noncesRpc, type NoncesRpc } from "./nonces";
import { releaseRpc, type ReleaseRpc } from "./release";
import { signServiceRpc, type SignServiceRpc } from "./sign-service";
import { standingRpc, type StandingRpc } from "./standing";
import { standingCeremonyRpc, type StandingCeremonyRpc } from "./standing-ceremony";
import { userState, type UserState, type Who } from "./state";
import { subscriptionsRpc, type SubscriptionsRpc } from "./subscriptions";

/** Every user `Rpc` interface (the alarm is the object's own `alarm()`, not an RPC). */
export type UserApi = ApprovalsRpc &
  GrantsRpc &
  ReleaseRpc &
  CredentialsRpc &
  NoncesRpc &
  SubscriptionsRpc &
  ApproveServiceRpc &
  EnrolServiceRpc &
  AdminServiceRpc &
  DeprovisionRpc &
  DeviceServiceRpc &
  SignServiceRpc &
  StandingRpc &
  StandingCeremonyRpc;

type A<K extends keyof UserApi> = Parameters<UserApi[K]>;
type R<K extends keyof UserApi> = ReturnType<UserApi[K]>;

/** `who` from an object name `u:<tenant>:<userId>`, or null when the name is not one. */
export function whoFromName(name: unknown): Who | null {
  if (typeof name !== "string") return null;
  const parts = name.split(":");
  if (parts.length !== 3 || parts[0] !== "u") return null;
  const [, tenant, userId] = parts;
  return isTenantSlug(tenant) && isUserId(userId) ? { tenant, userId } : null;
}

/** A copy of the `who` argument holding only its two checked fields. */
function whoArg(x: unknown): Who {
  if (typeof x !== "object" || x === null) throw refusal("invalid_request");
  const { tenant, userId } = x as Record<string, unknown>;
  if (!isTenantSlug(tenant) || !isUserId(userId)) throw refusal("invalid_request");
  return { tenant, userId };
}

/** `T` with `who` prepended to every method: the object's RPC surface. */
export type WithWho<T> = { [K in keyof T]: T[K] extends (...a: infer P) => infer Q ? (who: Who, ...a: P) => Q : never };

/** `methods` of the object behind `stub`, each sending `who` first. Module-private: see `userObject`. */
function userApi<K extends keyof UserApi>(stub: unknown, who: Who, methods: readonly K[]): Pick<UserApi, K> {
  const target = stub as Record<K, (who: Who, ...a: unknown[]) => Promise<unknown>>;
  const fixed = Object.freeze({ tenant: who.tenant, userId: who.userId });
  const out = {} as Record<K, (...a: unknown[]) => Promise<unknown>>;
  for (const m of methods) out[m] = (...a: unknown[]) => target[m](fixed, ...a);
  return out as unknown as Pick<UserApi, K>;
}

/**
 * The user object of `who` with only `methods` (the one way production code
 * reaches a user object). The stub is addressed with the same `who` it then
 * sends, so the name and the argument cannot diverge (review S2).
 */
export function userObject<K extends keyof UserApi>(env: Pick<Env, "USER_DO">, who: Who, methods: readonly K[]): Pick<UserApi, K> {
  const fixed = whoArg(who);
  return userApi(userStub(env, fixed.tenant, fixed.userId), fixed, methods);
}

export class ApprovalUser extends DurableObject<Env> implements WithWho<UserApi> {
  readonly #memory = new Map<string, unknown>();

  #stateFor(who: Who): UserState {
    return userState({ ctx: this.ctx, env: this.env, who, now: () => Date.now(), memory: this.#memory });
  }

  /** This object's state for `who`, bound (Q18); throws `invalid_request`/`wrong_object` otherwise. */
  #s(arg: Who): UserState {
    const who = whoArg(arg);
    const named = whoFromName(this.ctx.id.name);
    if (named !== null && (named.tenant !== who.tenant || named.userId !== who.userId)) throw refusal("wrong_object");
    const state = this.#stateFor(who);
    bindWho(state);
    return state;
  }

  override async alarm(): Promise<void> {
    const named = whoFromName(this.ctx.id.name);
    const who = named ?? boundWho(this.ctx.storage);
    if (who === null) {
      await this.ctx.storage.deleteAlarm();
      return;
    }
    const state = this.#stateFor(who);
    bindWho(state);
    await runUserAlarm(state);
  }

  // ApprovalsRpc (P1-08)
  async createApproval(who: Who, ...a: A<"createApproval">): R<"createApproval"> { return approvalsRpc(this.#s(who)).createApproval(...a); }
  async getApproval(who: Who, ...a: A<"getApproval">): R<"getApproval"> { return approvalsRpc(this.#s(who)).getApproval(...a); }
  async cancelApproval(who: Who, ...a: A<"cancelApproval">): R<"cancelApproval"> { return approvalsRpc(this.#s(who)).cancelApproval(...a); }
  async listPending(who: Who, ...a: A<"listPending">): R<"listPending"> { return approvalsRpc(this.#s(who)).listPending(...a); }
  async viewApproval(who: Who, ...a: A<"viewApproval">): R<"viewApproval"> { return approvalsRpc(this.#s(who)).viewApproval(...a); }
  async listHistory(who: Who, ...a: A<"listHistory">): R<"listHistory"> { return approvalsRpc(this.#s(who)).listHistory(...a); }
  async listGrantUses(who: Who, ...a: A<"listGrantUses">): R<"listGrantUses"> { return approvalsRpc(this.#s(who)).listGrantUses(...a); }
  async listHomeHistory(who: Who, ...a: A<"listHomeHistory">): R<"listHomeHistory"> { return approvalsRpc(this.#s(who)).listHomeHistory(...a); }
  async recordTierRefusal(who: Who, ...a: A<"recordTierRefusal">): R<"recordTierRefusal"> { return approvalsRpc(this.#s(who)).recordTierRefusal(...a); }

  // GrantsRpc (P1-04)
  async redeemGrant(who: Who, ...a: A<"redeemGrant">): R<"redeemGrant"> { return grantsRpc(this.#s(who)).redeemGrant(...a); }
  async checkGrant(who: Who, ...a: A<"checkGrant">): R<"checkGrant"> { return grantsRpc(this.#s(who)).checkGrant(...a); }
  async releaseGrants(who: Who, ...a: A<"releaseGrants">): R<"releaseGrants"> { return grantsRpc(this.#s(who)).releaseGrants(...a); }
  async reportGrantOutcome(who: Who, ...a: A<"reportGrantOutcome">): R<"reportGrantOutcome"> { return grantsRpc(this.#s(who)).reportGrantOutcome(...a); }
  async listGrants(who: Who, ...a: A<"listGrants">): R<"listGrants"> { return grantsRpc(this.#s(who)).listGrants(...a); }
  async revokeGrant(who: Who, ...a: A<"revokeGrant">): R<"revokeGrant"> { return grantsRpc(this.#s(who)).revokeGrant(...a); }
  async revokeAllGrants(who: Who, ...a: A<"revokeAllGrants">): R<"revokeAllGrants"> { return grantsRpc(this.#s(who)).revokeAllGrants(...a); }

  // ReleaseRpc (P3-02): GrantVerifierApi's one user method (P3-03)
  async verifyForRelease(who: Who, ...a: A<"verifyForRelease">): R<"verifyForRelease"> { return releaseRpc(this.#s(who)).verifyForRelease(...a); }

  // CredentialsRpc, NoncesRpc (P1-06)
  async listCredentials(who: Who, ...a: A<"listCredentials">): R<"listCredentials"> { return credentialsRpc(this.#s(who)).listCredentials(...a); }
  async countCredentials(who: Who, ...a: A<"countCredentials">): R<"countCredentials"> { return credentialsRpc(this.#s(who)).countCredentials(...a); }
  async hasDeviceBoundCredential(who: Who, ...a: A<"hasDeviceBoundCredential">): R<"hasDeviceBoundCredential"> { return credentialsRpc(this.#s(who)).hasDeviceBoundCredential(...a); }
  async mintNonce(who: Who, ...a: A<"mintNonce">): R<"mintNonce"> { return noncesRpc(this.#s(who)).mintNonce(...a); }

  // SubscriptionsRpc (P1-07)
  async addSubscription(who: Who, ...a: A<"addSubscription">): R<"addSubscription"> { return subscriptionsRpc(this.#s(who)).addSubscription(...a); }
  async removeSubscription(who: Who, ...a: A<"removeSubscription">): R<"removeSubscription"> { return subscriptionsRpc(this.#s(who)).removeSubscription(...a); }
  async listSubscriptions(who: Who, ...a: A<"listSubscriptions">): R<"listSubscriptions"> { return subscriptionsRpc(this.#s(who)).listSubscriptions(...a); }
  async deleteAllSubscriptions(who: Who, ...a: A<"deleteAllSubscriptions">): R<"deleteAllSubscriptions"> { return subscriptionsRpc(this.#s(who)).deleteAllSubscriptions(...a); }

  // ApproveServiceRpc (P1-10): approve and decline are bound like every other method (decision 38).
  async beginApproval(who: Who, ...a: A<"beginApproval">): R<"beginApproval"> { return approveServiceRpc(this.#s(who)).beginApproval(...a); }
  async approveWithAssertion(who: Who, ...a: A<"approveWithAssertion">): R<"approveWithAssertion"> { return approveServiceRpc(this.#s(who)).approveWithAssertion(...a); }
  async approveWithSession(who: Who, ...a: A<"approveWithSession">): R<"approveWithSession"> { return approveServiceRpc(this.#s(who)).approveWithSession(...a); }
  async declineApproval(who: Who, ...a: A<"declineApproval">): R<"declineApproval"> { return approveServiceRpc(this.#s(who)).declineApproval(...a); }
  async notifySuspension(who: Who, ...a: A<"notifySuspension">): R<"notifySuspension"> { return approveServiceRpc(this.#s(who)).notifySuspension(...a); }

  // EnrolServiceRpc (P1-11)
  async beginRegistration(who: Who, ...a: A<"beginRegistration">): R<"beginRegistration"> { return enrolServiceRpc(this.#s(who)).beginRegistration(...a); }
  async checkRegistration(who: Who, ...a: A<"checkRegistration">): R<"checkRegistration"> { return enrolServiceRpc(this.#s(who)).checkRegistration(...a); }
  async commitRegistration(who: Who, ...a: A<"commitRegistration">): R<"commitRegistration"> { return enrolServiceRpc(this.#s(who)).commitRegistration(...a); }
  async beginAddPasskey(who: Who, ...a: A<"beginAddPasskey">): R<"beginAddPasskey"> { return enrolServiceRpc(this.#s(who)).beginAddPasskey(...a); }
  async finishAddPasskey(who: Who, ...a: A<"finishAddPasskey">): R<"finishAddPasskey"> { return enrolServiceRpc(this.#s(who)).finishAddPasskey(...a); }
  async beginRemovePasskey(who: Who, ...a: A<"beginRemovePasskey">): R<"beginRemovePasskey"> { return enrolServiceRpc(this.#s(who)).beginRemovePasskey(...a); }
  async finishRemovePasskey(who: Who, ...a: A<"finishRemovePasskey">): R<"finishRemovePasskey"> { return enrolServiceRpc(this.#s(who)).finishRemovePasskey(...a); }
  async beginLinkAssertion(who: Who, ...a: A<"beginLinkAssertion">): R<"beginLinkAssertion"> { return enrolServiceRpc(this.#s(who)).beginLinkAssertion(...a); }
  async finishLinkAssertion(who: Who, ...a: A<"finishLinkAssertion">): R<"finishLinkAssertion"> { return enrolServiceRpc(this.#s(who)).finishLinkAssertion(...a); }

  // AdminServiceRpc, DeprovisionRpc (P1-12)
  async beginAdminAssertion(who: Who, ...a: A<"beginAdminAssertion">): R<"beginAdminAssertion"> { return adminServiceRpc(this.#s(who)).beginAdminAssertion(...a); }
  async finishAdminAssertion(who: Who, ...a: A<"finishAdminAssertion">): R<"finishAdminAssertion"> { return adminServiceRpc(this.#s(who)).finishAdminAssertion(...a); }
  async sendRecoveryNotice(who: Who, ...a: A<"sendRecoveryNotice">): R<"sendRecoveryNotice"> { return adminServiceRpc(this.#s(who)).sendRecoveryNotice(...a); }
  async readReviewForAdmin(who: Who, ...a: A<"readReviewForAdmin">): R<"readReviewForAdmin"> { return adminServiceRpc(this.#s(who)).readReviewForAdmin(...a); }
  async deprovision(who: Who, ...a: A<"deprovision">): R<"deprovision"> { return deprovisionRpc(this.#s(who)).deprovision(...a); }

  // DeviceServiceRpc (P4B-09): the pp device API's user half and /devices' pp section
  async createDeviceApproval(who: Who, ...a: A<"createDeviceApproval">): R<"createDeviceApproval"> { return deviceServiceRpc(this.#s(who)).createDeviceApproval(...a); }
  async deviceGetApproval(who: Who, ...a: A<"deviceGetApproval">): R<"deviceGetApproval"> { return deviceServiceRpc(this.#s(who)).deviceGetApproval(...a); }
  async deviceCancelApproval(who: Who, ...a: A<"deviceCancelApproval">): R<"deviceCancelApproval"> { return deviceServiceRpc(this.#s(who)).deviceCancelApproval(...a); }
  async deviceRelease(who: Who, ...a: A<"deviceRelease">): R<"deviceRelease"> { return deviceServiceRpc(this.#s(who)).deviceRelease(...a); }
  async enrolDeviceBegin(who: Who, ...a: A<"enrolDeviceBegin">): R<"enrolDeviceBegin"> { return deviceServiceRpc(this.#s(who)).enrolDeviceBegin(...a); }
  async enrolDeviceFinish(who: Who, ...a: A<"enrolDeviceFinish">): R<"enrolDeviceFinish"> { return deviceServiceRpc(this.#s(who)).enrolDeviceFinish(...a); }
  async allowDeviceBegin(who: Who, ...a: A<"allowDeviceBegin">): R<"allowDeviceBegin"> { return deviceServiceRpc(this.#s(who)).allowDeviceBegin(...a); }
  async allowDeviceFinish(who: Who, ...a: A<"allowDeviceFinish">): R<"allowDeviceFinish"> { return deviceServiceRpc(this.#s(who)).allowDeviceFinish(...a); }
  async listOwnDevices(who: Who, ...a: A<"listOwnDevices">): R<"listOwnDevices"> { return deviceServiceRpc(this.#s(who)).listOwnDevices(...a); }
  async revokeOwnDevice(who: Who, ...a: A<"revokeOwnDevice">): R<"revokeOwnDevice"> { return deviceServiceRpc(this.#s(who)).revokeOwnDevice(...a); }
  async noteEntryLabels(who: Who, ...a: A<"noteEntryLabels">): R<"noteEntryLabels"> { return deviceServiceRpc(this.#s(who)).noteEntryLabels(...a); }

  // SignServiceRpc (plan P6): approvals/sign, verifyDeviceSign's user half and the vault's sign key title (ssh key title)
  async createSignApproval(who: Who, ...a: A<"createSignApproval">): R<"createSignApproval"> { return signServiceRpc(this.#s(who)).createSignApproval(...a); }
  async deviceSign(who: Who, ...a: A<"deviceSign">): R<"deviceSign"> { return signServiceRpc(this.#s(who)).deviceSign(...a); }
  async noteSignKeyLabel(who: Who, ...a: A<"noteSignKeyLabel">): R<"noteSignKeyLabel"> { return signServiceRpc(this.#s(who)).noteSignKeyLabel(...a); }

  // StandingRpc (standing approvals, Card D1): the owner's list, revoke and offer; the admin's revoke-all
  async listStanding(who: Who, ...a: A<"listStanding">): R<"listStanding"> { return standingRpc(this.#s(who)).listStanding(...a); }
  async revokeStanding(who: Who, ...a: A<"revokeStanding">): R<"revokeStanding"> { return standingRpc(this.#s(who)).revokeStanding(...a); }
  async revokeAllStanding(who: Who, ...a: A<"revokeAllStanding">): R<"revokeAllStanding"> { return standingRpc(this.#s(who)).revokeAllStanding(...a); }
  async standingOffer(who: Who, ...a: A<"standingOffer">): R<"standingOffer"> { return standingRpc(this.#s(who)).standingOffer(...a); }
  async standingNoticeUndelivered(who: Who, ...a: A<"standingNoticeUndelivered">): R<"standingNoticeUndelivered"> { return standingRpc(this.#s(who)).standingNoticeUndelivered(...a); }

  // StandingCeremonyRpc (Card G1): the /grants configured ceremony and the ?from= prefill, the owner's own object only
  async beginStandingCreate(who: Who, ...a: A<"beginStandingCreate">): R<"beginStandingCreate"> { return standingCeremonyRpc(this.#s(who)).beginStandingCreate(...a); }
  async finishStandingCreate(who: Who, ...a: A<"finishStandingCreate">): R<"finishStandingCreate"> { return standingCeremonyRpc(this.#s(who)).finishStandingCreate(...a); }
  async standingPrefill(who: Who, ...a: A<"standingPrefill">): R<"standingPrefill"> { return standingCeremonyRpc(this.#s(who)).standingPrefill(...a); }
}

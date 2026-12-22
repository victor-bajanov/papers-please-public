// SPDX-License-Identifier: BUSL-1.1
/**
 * Deprovisioning a user (§3.6 offboarding, O1).
 *
 * Two halves, in this order (`deprovisionUser`, run by the Worker):
 *
 *   1. `TenantDO.markRemoved(userId)`: the user becomes `removed` and loses
 *      every identity and principal link and unused ticket, so no new sign-in
 *      or provider call resolves to them; in the same transaction their `pp`
 *      devices' index rows become `revoked` and their claimed enrolments are
 *      deleted (P4B-21a), so no device call (`release` included) is served
 *      either. Refused for the last active tenant admin (`last_admin`,
 *      decision 33); nothing else happens then.
 *   2. The user object's `deprovision()`: first every `pp` device (phase 4b
 *      D33: this object's rows, then the tenant's `revokeUserDevices`, so
 *      no device call is answered once the grants are revoked; a tenant
 *      failure there is one `rpc.refused` line and does not stop the rest),
 *      then every pending approval is failed (audited through the outbox,
 *      Q17), every grant revoked, every credential and push subscription
 *      deleted, every stored device binding dropped and every stored entry
 *      label (approval redesign card C) and sign key title (plan
 *      2026-12-18 ssh key title) deleted. Before all of that, every
 *      standing approval is revoked (`deprovisioned`, one `standing.revoked`
 *      line each) and every staged creation deleted (plan 2026-12-08 §4.5),
 *      and again in the last transaction, with the credentials, for a row
 *      created during the awaits. A fault in the standing store does not stop
 *      the rest; it is thrown at the end.
 *
 * Then the tenant's credential count is set to 0. Re-running is a no-op
 * (`changed: false`, zero counts), and it finishes the user object's half
 * if an earlier run stopped after the directory half: step 1 already made
 * the user unreachable, so step 2 is safe to retry.
 */
import { auditLine } from "../audit/log-line";
import type { AuditActor } from "../tenant/audit-chain";
import type { DirectoryRpc } from "../tenant/directory";
import type { Env } from "../env";
import { deleteAllDeviceBindings } from "../device/binding-state";
import { ensureUserSchema } from "../storage/migrate";
import { effects, failAll, publish } from "./approvals";
import { revokeEveryDevice, type DeviceServiceDeps } from "./device-service";
import { deleteAll as deleteAllCredentials } from "./credentials";
import { deleteAllEntryLabels, deleteAllSignKeyLabels } from "./entry-labels";
import { revokeAll } from "./grants";
import { bindWho } from "./meta";
import type { UserState } from "./state";
import { armStandingAlarm, revokeAllInTx as revokeAllStandingInTx } from "./standing";
import { deleteAllSubscriptions } from "./subscriptions";

/** `failAll` reason and `revokedBy` on a deprovision. */
export const DEPROVISION_REASON = "deprovisioned";

export interface DeprovisionCounts {
  failed: number;
  revoked: number;
  credentials: number;
  subscriptions: number;
}

export interface DeprovisionRpc {
  deprovision(): Promise<DeprovisionCounts>;
}

/**
 * The user object's half. Devices first (D33), then approvals fail in their
 * own transaction (with outbox rows); the rest in one more.
 */
export async function deprovision(state: UserState, deps: DeviceServiceDeps = {}): Promise<DeprovisionCounts> {
  // standing approvals first (plan 2026-12-08 §4.5, Card D1): every live row ends as `deprovisioned`, one line
  // each, and no staged creation survives the user. Isolated (rev-d1 finding 4): a fault here never stops the
  // rest; it is thrown at the end, so the call reports failure and a re-run converges.
  let standingFault: { error: unknown } | null = null;
  try {
    const fx = effects();
    state.storage.transactionSync(() => endStandingInTx(state, fx));
    publish(state, fx, deps);
  } catch (error) {
    standingFault = { error };
  }
  // with the standing store failing, devices are still revoked; the final sweep below ends their rows
  await revokeEveryDevice(state, deps, { standingCascade: standingFault === null });
  const failed = failAll(state, DEPROVISION_REASON, deps);
  const now = state.now();
  const finalTx = (withStanding: boolean, fx: ReturnType<typeof effects>) =>
    state.storage.transactionSync(() => {
      const counts = {
        failed,
        revoked: revokeAll(state.storage, DEPROVISION_REASON, now),
        credentials: deleteAllCredentials(state),
        subscriptions: deleteAllSubscriptions(state),
      };
      deleteAllDeviceBindings(state.storage.sql);
      // the vault's display-only entry labels (approval redesign card C) and sign key titles (ssh key title)
      ensureUserSchema(state.storage.sql);
      deleteAllEntryLabels(state.storage.sql);
      deleteAllSignKeyLabels(state.storage.sql);
      // again, with the credentials (rev-d1 finding 3): a row a ceremony committed during the awaits above ends here
      if (withStanding) endStandingInTx(state, fx);
      return counts;
    });
  let fx = effects();
  let counts: DeprovisionCounts;
  try {
    counts = finalTx(true, fx);
  } catch (error) {
    standingFault ??= { error };
    fx = effects();
    counts = finalTx(false, fx);
  }
  publish(state, fx, deps);
  await armStandingAlarm(state);
  if (standingFault !== null) throw standingFault.error;
  return counts;
}

/** Every live standing row revoked as `deprovisioned` (one line each) and every staged creation deleted. */
function endStandingInTx(state: UserState, fx: ReturnType<typeof effects>): void {
  revokeAllStandingInTx(state, fx, "deprovisioned", state.now());
  state.storage.sql.exec("DELETE FROM standing_begin");
  // a waiting standing digest goes with the user (Card H, SA-R40); recovery keeps it (enrol-service.ts)
  state.storage.sql.exec("DELETE FROM standing_meta");
}

export function deprovisionRpc(state: UserState, deps: DeviceServiceDeps = {}): DeprovisionRpc {
  return {
    deprovision: async () => {
      bindWho(state);
      return deprovision(state, deps);
    },
  };
}

export type DeprovisionUserResult = ({ ok: true; changed: boolean } & DeprovisionCounts) | { ok: false; reason: "last_admin" };

/**
 * Both halves for `userId`, which the caller took from a directory lookup
 * (G1); `user` is that user's object.
 */
export async function deprovisionUser(p: {
  tenantDo: Pick<DirectoryRpc, "markRemoved" | "setCredentialCount">;
  user: DeprovisionRpc;
  userId: string;
  actor: AuditActor;
  env: Pick<Env, "DEPLOYMENT_NAME" | "ALLOW_PII_IN_LOGS">;
  tenant: string;
  now: number;
}): Promise<DeprovisionUserResult> {
  const removed = await p.tenantDo.markRemoved(p.userId, p.actor);
  if (!removed.ok) return removed;
  const counts = await p.user.deprovision();
  try {
    await p.tenantDo.setCredentialCount(p.userId, 0);
  } catch {
    // the count is informational; the user is already removed
  }
  if (!removed.changed && counts.failed + counts.revoked + counts.credentials + counts.subscriptions > 0) {
    // an earlier run stopped after the directory half (whose row wrote the line); record the completion
    await auditLine(p.env, { event: "user.deprovisioned", tenant: p.tenant, userId: p.userId, count: counts.revoked }, p.now);
  }
  return { ok: true, changed: removed.changed, ...counts };
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * The UserDO alarm (§5.2). An object has one alarm, delivered at least once
 * and retried a few times before it is dropped, so the handler catches
 * everything, always reschedules for the earliest outstanding deadline, and
 * nothing depends on it firing: expiry is also checked on every read and
 * decision, and the outbox is also flushed after every transition.
 *
 * Steps, each isolated so one failure never stops the others: expire due
 * approvals (waking waiters), expire due standing approvals and revoke those
 * of an expired device, send the standing digest when one is due (Card H),
 * forward the audit outbox (Q17), tidy grants,
 * nonces, approvals, history, limit counters and standing approvals; then
 * reschedule. Each
 * module is imported as a namespace because they share `tidy` and
 * `nextDeadline` names.
 */
import { approvalRetentionMs } from "../config/retention";
import { sweepDeviceBindings } from "../device/binding-state";
import * as approvals from "./approvals";
import * as grants from "./grants";
import * as history from "./history";
import * as limits from "./limits";
import * as nonces from "./nonces";
import * as standing from "./standing";
import * as standingNotify from "./standing-notify";
import type { UserState } from "./state";

/** When rescheduling itself fails, try again after this long. */
export const FALLBACK_RETRY_MS = 5 * 60_000;
/**
 * An overdue deadline (a step that keeps failing leaves its own deadline in
 * the past) is retried with exponential backoff: 1 s, doubling to 5 min.
 * The current gap lives in `state.memory` and resets once nothing is
 * overdue (review N4).
 */
const MIN_GAP_MS = 1000;
const MAX_GAP_MS = 5 * 60_000;
const BACKOFF_KEY = "alarm.overdue-gap";

/** The configured approval retention, or null on a config failure. */
function retentionOrNull(state: UserState): number | null {
  try {
    return approvalRetentionMs(state.env);
  } catch {
    return null;
  }
}

function safe(fn: () => number | null): number | null {
  try {
    const v = fn();
    return typeof v === "number" && Number.isFinite(v) ? v : null;
  } catch {
    return null;
  }
}

/** The earliest deadline across this object's stores (a store that fails to answer is skipped), or null. */
export function nextUserDeadline(state: UserState): number | null {
  const { storage } = state;
  const sql = storage.sql;
  const all = [
    safe(() => approvals.nextDeadline(sql, retentionOrNull(state))),
    safe(() => grants.nextDeadline(storage)),
    safe(() => nonces.nextDeadline(sql)),
    safe(() => limits.nextDeadline(storage)),
    safe(() => history.nextDeadline(sql)),
    safe(() => standing.nextDeadline(state)),
    // only while a digest-level standing use is waiting (Card H): no digest, no deadline
    safe(() => standingNotify.nextDigestDeadline(sql)),
    safe(() => (history.outboxCount(sql) > 0 ? state.now() + history.OUTBOX_RETRY_MS : null)),
  ].filter((x): x is number => x !== null);
  return all.length === 0 ? null : Math.min(...all);
}

/** Sets the alarm for the earliest deadline (or clears it when there is none); returns what was set. */
export async function rescheduleAlarm(state: UserState): Promise<number | null> {
  const next = nextUserDeadline(state);
  if (next === null) {
    state.memory.delete(BACKOFF_KEY);
    await state.storage.deleteAlarm();
    return null;
  }
  const now = state.now();
  let at = next;
  if (next <= now) {
    const prev = state.memory.get(BACKOFF_KEY);
    const gap = typeof prev === "number" && prev >= MIN_GAP_MS ? prev : MIN_GAP_MS;
    state.memory.set(BACKOFF_KEY, Math.min(gap * 2, MAX_GAP_MS));
    at = now + gap;
  } else {
    state.memory.delete(BACKOFF_KEY);
  }
  await state.storage.setAlarm(at);
  return at;
}

/** `alarm()` of the UserDO. Never throws. */
export async function runUserAlarm(state: UserState, deps: approvals.ServiceDeps = {}): Promise<void> {
  const { storage } = state;
  const sql = storage.sql;
  const steps: (() => unknown)[] = [
    () => approvals.expireDue(state, deps),
    // standing approvals whose notAfter passed, and the rows of an expired device (plan 2026-12-08 §4.6, SA-R10)
    () => standing.expireDue(state, deps),
    // the daily standing digest, when one is due (plan 2026-12-08 §4.4, Card H); after expiry, before the outbox
    () => standingNotify.runDigest(state, deps),
    () => history.flushOutbox(state, deps.auditPort),
    () => grants.tidy(storage, state.now()),
    () => nonces.tidy(sql, state.now()),
    // a retention config failure throws here: nothing is deleted, no default is used
    () => approvals.tidy(sql, state.now(), approvalRetentionMs(state.env)),
    // stored device bindings (argv, cwd, refs) of approvals that ended, aged out or were tidied (P4B-09)
    () => sweepDeviceBindings(sql, state.now()),
    () => history.tidy(storage, state.now()),
    () => limits.tidy(storage, state.now()),
    () => standing.tidy(storage, state.now()),
  ];
  for (const step of steps) {
    try {
      await step();
    } catch {
      // isolated: the remaining steps and the reschedule still run
    }
  }
  try {
    await rescheduleAlarm(state);
  } catch {
    try {
      await storage.setAlarm(state.now() + FALLBACK_RETRY_MS);
    } catch {
      // nothing more can be done; the next read or create reschedules
    }
  }
}

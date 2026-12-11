// SPDX-License-Identifier: BUSL-1.1
/**
 * The TenantDO alarm: deletes expired link codes (and spent miss counters)
 * and expired tickets, then sets the alarm for the earliest expiry left.
 * Nothing depends on it firing: both stores refuse an expired row on every
 * read, so the alarm only tidies. Each step is isolated so one failure
 * never stops the others; a deadline that is already due (a step that keeps
 * failing) is retried after `OVERDUE_RETRY_MS`, never in a hot loop.
 */
import { nextLinkCodeDeadline, tidyLinkCodes } from "./link-codes";
import type { TenantState } from "./state";
import { nextTicketDeadline, tidyTickets } from "./tickets";

export const OVERDUE_RETRY_MS = 60_000;

function safe<T>(fn: () => T): T | null {
  try {
    return fn();
  } catch {
    return null;
  }
}

/** The earliest expiry across the tenant's expiring stores, or null. */
export function nextTenantDeadline(state: TenantState): number | null {
  const all = [safe(() => nextLinkCodeDeadline(state)), safe(() => nextTicketDeadline(state))].filter(
    (x): x is number => typeof x === "number" && Number.isFinite(x),
  );
  return all.length === 0 ? null : Math.min(...all);
}

/** Sets (or clears) the alarm for the earliest expiry; returns what was set. */
export async function rescheduleTenantAlarm(state: TenantState): Promise<number | null> {
  const next = nextTenantDeadline(state);
  if (next === null) {
    await state.storage.deleteAlarm();
    return null;
  }
  const now = state.now();
  const at = next <= now ? now + OVERDUE_RETRY_MS : next;
  await state.storage.setAlarm(at);
  return at;
}

/** The object's `alarm()`. */
export async function runTenantAlarm(state: TenantState): Promise<void> {
  safe(() => tidyLinkCodes(state));
  safe(() => tidyTickets(state));
  await rescheduleTenantAlarm(state);
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * Long-poll waiters for `getApproval` (§5.1 "memory only", §4.2 `waitMs`).
 * A waiter is a resolver kept in `state.memory`, keyed by approval id. Every
 * committed transition calls `notifyChange`; a waiter also ends at the
 * approval's `expiresAt` or at its own timeout, whichever is first.
 *
 * Nothing security-relevant lives here: a waiter only says "look again".
 * The caller always re-reads the record (with its expiry check) after a
 * wait, so a lost, early or spurious wake-up changes nothing but latency.
 */
import type { UserState } from "./state";

/** Longest single wait (§4.2: `waitMs ≤ 25000`). */
export const MAX_WAIT_MS = 25_000;

const KEY = "approval.waiters";

export type WaitEnd = "changed" | "expiry" | "timeout";

type Waiters = Map<string, Set<(end: WaitEnd) => void>>;

function waiters(state: UserState): Waiters {
  let w = state.memory.get(KEY) as Waiters | undefined;
  if (!(w instanceof Map)) {
    w = new Map();
    state.memory.set(KEY, w);
  }
  return w;
}

/** `waitMs` as a whole number of milliseconds in 0..MAX_WAIT_MS (anything else is 0). */
export function clampWait(waitMs: unknown): number {
  if (typeof waitMs !== "number" || !Number.isFinite(waitMs) || waitMs <= 0) return 0;
  return Math.min(MAX_WAIT_MS, Math.floor(waitMs));
}

/**
 * Resolves when approval `approvalId` changes, when `expiresAt` (ms, on the
 * state's clock) is reached, or after `waitMs` (clamped to 25 s). Never
 * rejects.
 */
export function waitForChange(state: UserState, approvalId: string, waitMs: number, expiresAt?: number): Promise<WaitEnd> {
  const timeout = clampWait(waitMs);
  const untilExpiry = typeof expiresAt === "number" && Number.isFinite(expiresAt) ? Math.max(0, expiresAt - state.now()) : Number.POSITIVE_INFINITY;
  const byExpiry = untilExpiry <= timeout;
  const ms = byExpiry ? untilExpiry : timeout;
  if (ms <= 0) return Promise.resolve(byExpiry ? "expiry" : "timeout");
  const all = waiters(state);
  return new Promise<WaitEnd>((resolve) => {
    let set = all.get(approvalId);
    if (set === undefined) {
      set = new Set();
      all.set(approvalId, set);
    }
    const mine = set;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const done = (end: WaitEnd) => {
      if (timer !== undefined) clearTimeout(timer);
      mine.delete(done);
      if (mine.size === 0 && all.get(approvalId) === mine) all.delete(approvalId);
      resolve(end);
    };
    mine.add(done);
    timer = setTimeout(() => done(byExpiry ? "expiry" : "timeout"), ms);
  });
}

/** Wakes every waiter of `approvalId` (call after the transition has committed). */
export function notifyChange(state: UserState, approvalId: string): void {
  const set = waiters(state).get(approvalId);
  if (set === undefined) return;
  for (const done of [...set]) done("changed");
}

/** How many waiters `approvalId` has (tests and diagnostics). */
export function waiterCount(state: UserState, approvalId: string): number {
  return waiters(state).get(approvalId)?.size ?? 0;
}

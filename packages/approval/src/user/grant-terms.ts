// SPDX-License-Identifier: BUSL-1.1
/**
 * The grant-life terms (Q13, Q29, item 107): the one definition of the
 * reuse cap, the once-grant life bounds and default, and the release-window
 * bounds, read by the grant store, the tenant policy, the create service,
 * the retention parser and the release store. A leaf: it imports nothing,
 * so no module that reads it can be part of a load-order cycle (the old
 * `alarm -> config/retention -> grants` cycle left `MAX_REUSE_SECONDS`
 * undefined at load).
 */

/** Longest reuse a grant may carry (one day); also the floor of the approval retention. */
export const MAX_REUSE_SECONDS = 86_400;

/**
 * A `once` grant's redeem/check life (the tenant policy's `onceGrantSeconds`,
 * item 107). The default keeps the phase-1 five minutes; the floor of 60 s
 * leaves a caller time to replay after approval (polling, the 15 s lease)
 * and equals the release-window floor, so "never above the window" can
 * always be met; the ceiling is the release-window and approval-TTL ceiling.
 */
export const ONCE_GRANT_DEFAULT_SECONDS = 300;
export const ONCE_GRANT_MIN_SECONDS = 60;
export const ONCE_GRANT_MAX_SECONDS = 900;

/** A release grant's window (the tenant policy's `releaseWindowSeconds`, Q29). */
export const RELEASE_WINDOW_DEFAULT_SECONDS = 600;
export const RELEASE_WINDOW_MIN_SECONDS = 60;
export const RELEASE_WINDOW_MAX_SECONDS = 900;

/** The once-grant life used when the approval carries no `onceGrantSeconds` (one created before item 107). */
export const ONCE_GRANT_TTL_MS = ONCE_GRANT_DEFAULT_SECONDS * 1000;
export const ONCE_GRANT_MIN_MS = ONCE_GRANT_MIN_SECONDS * 1000;
export const ONCE_GRANT_MAX_MS = ONCE_GRANT_MAX_SECONDS * 1000;
export const RELEASE_WINDOW_MIN_MS = RELEASE_WINDOW_MIN_SECONDS * 1000;
export const RELEASE_WINDOW_MAX_MS = RELEASE_WINDOW_MAX_SECONDS * 1000;

/**
 * The once-grant life in ms for an approval's snapshot `onceGrantSeconds`
 * (item 107). Absent (an approval created before item 107): the 5-minute
 * default, cut to the release window when there is one, so `checkGrant`
 * never outlives it (Mythos P315 L3). Anything but whole seconds gives NaN,
 * which `writeGrant` refuses (fail closed). Used at mint, by the
 * idempotent-retry comparison and by the owner's view, so all three see the
 * life the grant gets.
 */
export function onceLifeMsOf(snapshotSeconds: unknown, releaseWindowMs?: number): number {
  if (snapshotSeconds === undefined) return releaseWindowMs === undefined ? ONCE_GRANT_TTL_MS : Math.min(ONCE_GRANT_TTL_MS, releaseWindowMs);
  return Number.isSafeInteger(snapshotSeconds) ? (snapshotSeconds as number) * 1000 : Number.NaN;
}

const HEX64 = /^[0-9a-f]{64}$/;

/** A `releaseRef` digest: 64 lower-case hex characters (Q30). */
export function isReleaseDigest(x: unknown): x is string {
  return typeof x === "string" && HEX64.test(x);
}

/**
 * A release binding as the create and decide transitions store it: a
 * `releaseRef` digest and a window of whole milliseconds within the
 * tenant policy's bounds. The one check `writeGrant` and `insertApproval`
 * both apply.
 */
export function isReleaseRow(x: unknown): x is { releaseRef: string; windowMs: number } {
  if (typeof x !== "object" || x === null) return false;
  const { releaseRef, windowMs } = x as { releaseRef?: unknown; windowMs?: unknown };
  return isReleaseDigest(releaseRef) && Number.isSafeInteger(windowMs) && (windowMs as number) >= RELEASE_WINDOW_MIN_MS && (windowMs as number) <= RELEASE_WINDOW_MAX_MS;
}

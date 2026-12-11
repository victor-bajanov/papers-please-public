// SPDX-License-Identifier: BUSL-1.1
/**
 * The one time limit of both release paths (Q32; C7, R7; S6 alt-1): the
 * consumer path's adapter window, verify and ready limits, and the device
 * route's verify and adapter calls. The route's callbacks ignore `Limit`;
 * its C7 cold-retry gate is its own (`device/release-route.ts`).
 */

/** The rejection of a call that ran past its window. */
export const TIMED_OUT: unique symbol = Symbol("timed out");

/** What `within` gives `fn`: a pause that ends early, with `false`, when the window closes, and the time left in it. */
export interface Limit {
  /** Resolves `true` after `ms`, or `false` as soon as the window has closed (its timer cleared). */
  pause(ms: number): Promise<boolean>;
  /** The milliseconds of the window left now, on `within`'s clock. */
  remaining(): number;
}

/**
 * The result of `fn` (called on a later microtask, so a synchronous throw is a
 * rejection), or a rejection with `TIMED_OUT` after `ms`. The abandoned
 * promise is handed to `waitUntil` with its outcome swallowed, so a late
 * rejection is never an unhandled one (whose text the runtime would log).
 * When the race settles, any pause `fn` is in is cut short and its timer
 * cleared, so nothing `fn` would do after it runs past the window. `now` is
 * the clock `remaining()` reads (default `Date.now`).
 */
export function within<T>(fn: (limit: Limit) => T | Promise<T>, ms: number, waitUntil: (p: Promise<unknown>) => void, now: () => number = Date.now): Promise<T> {
  const end = now() + ms;
  let closed = false;
  let pauseTimer: ReturnType<typeof setTimeout> | undefined;
  let endPause: ((v: boolean) => void) | undefined;
  const limit: Limit = {
    pause: (pauseMs) =>
      closed
        ? Promise.resolve(false)
        : new Promise<boolean>((resolve) => {
            endPause = resolve;
            pauseTimer = setTimeout(() => {
              endPause = undefined;
              resolve(!closed);
            }, pauseMs);
          }),
    remaining: () => end - now(),
  };
  const p = Promise.resolve().then(() => fn(limit));
  let timer: ReturnType<typeof setTimeout> | undefined;
  const settled = p.then(
    () => undefined,
    () => undefined,
  );
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(TIMED_OUT), ms);
  });
  return Promise.race([p, timeout]).finally(() => {
    closed = true;
    clearTimeout(timer);
    clearTimeout(pauseTimer);
    endPause?.(false);
    try {
      waitUntil(settled);
    } catch {
      // no request context to extend: the swallowed promise is enough
    }
  });
}

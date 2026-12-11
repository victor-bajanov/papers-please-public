// SPDX-License-Identifier: BUSL-1.1
/**
 * The D32 context states and the D65 script states of a device request:
 * their vocabulary and guards. A leaf: it imports nothing, so the approval
 * page can read them without the storage layer.
 */

/** D32: the untracked-content state of a request, from the `git` entry's `git untracked` fact. */
export const CONTEXT_STATES = Object.freeze(["none", "bound", "unbound-size", "unbound-special", "unavailable"] as const);
export type ContextState = (typeof CONTEXT_STATES)[number];

/**
 * D65: the script-binding state of a request, from the `script` entry's
 * `script files` fact (PROTOCOL §10.3): `none` (no `script` entry: a client
 * older than §10.3), `bound` (every file the command names is bound by
 * content), or `unbound-<k>` (k ≥ 1 files bound by size only; k a decimal
 * of at most 9 digits, no leading zero).
 */
export type ScriptState = "none" | "bound" | `unbound-${number}`;

const SCRIPT_STATE = /^(?:none|bound|unbound-[1-9][0-9]{0,8})$/;

/** Whether `x` is a `ScriptState` exactly (D65). */
export function isScriptState(x: unknown): x is ScriptState {
  return typeof x === "string" && SCRIPT_STATE.test(x);
}

/** How many files a `ScriptState` says are bound by size only (0 for `none` and `bound`). */
export function scriptUnboundCount(s: ScriptState): number {
  return s.startsWith("unbound-") ? Number(s.slice("unbound-".length)) : 0;
}

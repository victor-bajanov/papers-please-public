// SPDX-License-Identifier: BUSL-1.1
/**
 * Text checks the vault Worker's two release paths share (S6 reuse-3,
 * reuse-4). Every regex here is built without the `g` or `y` flag, so one
 * shared object answers `.test` the same however often it is asked.
 * (`audit/log-line.ts` keeps its own `g` replace pattern.)
 */
import { cleanDialogText } from "./clean-label";

/** An unpaired UTF-16 surrogate half: `\p{Cs}` under `u` matches only a lone one. */
const LONE_SURROGATE = /\p{Cs}/u;

/** C0 and C1 controls and DEL: CR, LF and NUL among them (MYTHOS L2). */
export const C0_C1_CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

/** Whether `s` holds a high or low surrogate that is not part of a valid pair. */
export function hasLoneSurrogate(s: string): boolean {
  return LONE_SURROGATE.test(s);
}

/** Non-empty text of at most `max` code units, with no lone surrogate, that dialog cleaning would not change (the approvals Worker's rule). */
export function isCleanText(x: unknown, max: number): x is string {
  return typeof x === "string" && x !== "" && x.length <= max && !hasLoneSurrogate(x) && cleanDialogText(x) === x;
}

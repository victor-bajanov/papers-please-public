// SPDX-License-Identifier: Apache-2.0
/**
 * The stated intent of a `pp run` request (clients/pp/PROTOCOL.md §6.1,
 * protocol revision 3; script-review plan SR-D1, SR-D30, SR-D31, SR-D36).
 *
 * The server's rule: a string of 1 to `INTENT_MAX` UTF-16 code units,
 * well-formed, unchanged by the display text cleaner (no Cc, Cf, Zl or Zp
 * character; whitespace only as single U+0020; at most 4 combining marks in a
 * row), with no private-use character (SR-D30), no default-ignorable code
 * point and no noncharacter (SR-D36), not starting or ending with U+0020, and
 * not visibly blank (kept as the last check; since SR-D36 no string reaches
 * it). Unassigned code points (Cn) are accepted: Unicode tables differ by
 * version across ports. `intentProblem` answers the first failing check as a
 * fixed reason, in that order (V1's order, normative for every port).
 *
 * The cleaner is a copy of the approval package's `cleanDialogText` (itself a
 * reproduction of codemode-mcp's), kept here so this Apache-2.0 package needs
 * nothing from the BUSL one. The private-use rule is the intent's own: the
 * cleaner keeps those characters.
 */
import { LIMITS } from "../limits.js";
import { isWellFormed } from "./bytes.js";

/** The intent's limit in UTF-16 code units: the existing `reason` limit. */
export const INTENT_MAX: number = LIMITS.reason;

/** Every refusal reason, in check order. `intent: <reason>` is how a binding's refusal is described. */
export const INTENT_REFUSAL_REASONS = Object.freeze([
  "not a string",
  "not a well-formed string",
  "empty",
  "over 500 UTF-16 units",
  "not clean text",
  "private-use character",
  "invisible character",
  "leading or trailing space",
  "visibly blank",
] as const);
export type IntentRefusalReason = (typeof INTENT_REFUSAL_REASONS)[number];

// The display text cleaner (pkg/src/util/clean-text.ts): Cc, Cf, Zl and Zp become a space,
// whitespace runs (with the invisible letter-class fillers) collapse to one space, a run of
// combining marks is cut at 4. Global regexes are used only through `replace`, which resets them.
const DIALOG_UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;
const WHITESPACE_RUN = /[\s\p{Zs}\u115f\u1160\u180e\u2800\u3164\uffa0]+/gu;
const COMBINING_OVERRUN = /(\p{M}{4})\p{M}+/gu;
const INVISIBLE = /[\p{White_Space}\p{Default_Ignorable_Code_Point}\u2800]/gu;
/** The private-use areas (Co): U+E000–U+F8FF and planes 15 and 16 (SR-D30). */
const PRIVATE_USE = /[\ue000-\uf8ff\u{f0000}-\u{ffffd}\u{100000}-\u{10fffd}]/u;

/** SR-D36: variation selectors, U+034F, U+180B…, U+17B4… (Default_Ignorable_Code_Point) and the 66 noncharacters. */
const INVISIBLE_CODE_POINT = /[\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]/u;

function cleanDialogText(s: string): string {
  return s.replace(DIALOG_UNSAFE, " ").replace(WHITESPACE_RUN, " ").replace(COMBINING_OVERRUN, "$1");
}

/** Why `s` is not a valid intent (a fixed reason), or `null` when it is one. Never throws. */
export function intentProblem(s: unknown): IntentRefusalReason | null {
  if (typeof s !== "string") return "not a string";
  if (!isWellFormed(s)) return "not a well-formed string";
  if (s.length === 0) return "empty";
  if (s.length > INTENT_MAX) return "over 500 UTF-16 units";
  if (cleanDialogText(s) !== s) return "not clean text";
  if (PRIVATE_USE.test(s)) return "private-use character";
  if (INVISIBLE_CODE_POINT.test(s)) return "invisible character";
  if (s.startsWith(" ") || s.endsWith(" ")) return "leading or trailing space";
  if (s.replace(INVISIBLE, "") === "") return "visibly blank";
  return null;
}

/** Whether `s` is a valid intent (SR-D1, SR-D30, SR-D36). */
export function checkIntent(s: unknown): s is string {
  return intentProblem(s) === null;
}

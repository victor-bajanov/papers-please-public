// SPDX-License-Identifier: BUSL-1.1
/**
 * Reproduces codemode-mcp `packages/scaffold/src/elicit.ts` `cleanDialogText`
 * and `sanitiseDialogText` (§4.8, §5.3), so the approvals Worker can check on
 * arrival that every shown string is already clean (G7). Reproduced, not
 * imported; `test/util/clean-text.test.ts` pins agreement on a corpus.
 */

// Every control (Cc: C0, C1), format character (Cf: bidi embeddings,
// overrides, isolates and marks, zero-width characters, BOM, soft hyphen,
// tag characters, interlinear annotation controls) and line/paragraph
// separator (Zl, Zp): each could forge a line, hide text or reorder it.
const DIALOG_UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;
// Runs of whitespace (incl. every Zs space and the invisible letter-class
// fillers: Hangul fillers U+115F/U+1160/U+3164/U+FFA0, Braille blank U+2800,
// Mongolian vowel separator U+180E) collapse to one space.
const WHITESPACE_RUN = /[\s\p{Zs}ᅟᅠ᠎⠀ㅤﾠ]+/gu;

/** Most combining marks kept in a row. */
export const MAX_COMBINING_RUN = 4;
const COMBINING_OVERRUN = new RegExp(`(\\p{M}{${MAX_COMBINING_RUN}})\\p{M}+`, "gu");

/** Dialog-unsafe code points become spaces, whitespace runs collapse to one
 *  space and a run of combining marks is cut at `MAX_COMBINING_RUN`. */
export function cleanDialogText(text: string): string {
  return text.replace(DIALOG_UNSAFE, " ").replace(WHITESPACE_RUN, " ").replace(COMBINING_OVERRUN, "$1");
}

/** `cleanDialogText`, then cut at `maxCodePoints` code points, appending `…` when cut. */
export function sanitiseDialogText(text: string, maxCodePoints: number): string {
  const cleaned = cleanDialogText(text);
  const cps = Array.from(cleaned);
  return cps.length > maxCodePoints ? cps.slice(0, maxCodePoints).join("") + "…" : cleaned;
}

/** Whether `cleanDialogText` would leave `s` unchanged. */
export function isClean(s: string): boolean {
  return cleanDialogText(s) === s;
}

const INVISIBLE = /[\p{White_Space}\p{Default_Ignorable_Code_Point}\u2800]/gu;

/** Whether nothing would show (raw or after `cleanDialogText`): empty after removing White_Space, Default_Ignorable_Code_Point and U+2800 (braille blank). */
export function visiblyBlank(s: unknown): boolean {
  const raw = String(s ?? "");
  // checked on the raw text and on what the page shows after its own cleaning (a control becomes a space)
  return raw.replace(INVISIBLE, "") === "" || cleanDialogText(raw).replace(INVISIBLE, "") === "";
}

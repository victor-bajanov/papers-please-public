// SPDX-License-Identifier: BUSL-1.1
/**
 * Entry labels for the approval page (plan Q38). A local copy of
 * packages/approval `src/util/clean-text.ts` `cleanDialogText` (itself a
 * reproduction of the scaffold's), so a label the vault Worker ships is
 * already clean and the approvals Worker never refuses a `Display` for it.
 * `test/util/clean-label.test.ts` pins agreement on the same 20-string corpus.
 */
import { VAULT_LIMITS } from "@papers-please/contract";

// Every control (Cc), format character (Cf: bidi embeddings, overrides,
// isolates and marks, zero-width characters, BOM, soft hyphen, tag
// characters) and line/paragraph separator (Zl, Zp).
const DIALOG_UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;
// Runs of whitespace (every Zs space and the invisible letter-class fillers:
// Hangul fillers, Braille blank, Mongolian vowel separator) collapse to one space.
const WHITESPACE_RUN = /[\s\p{Zs}\u115F\u1160\u180E\u2800\u3164\uFFA0]+/gu;

/** Most combining marks kept in a row. */
const MAX_COMBINING_RUN = 4;
const COMBINING_OVERRUN = new RegExp(`(\\p{M}{${MAX_COMBINING_RUN}})\\p{M}+`, "gu");

/** Dialog-unsafe code points become spaces, whitespace runs collapse to one space and a run of combining marks is cut at 4. */
export function cleanDialogText(text: string): string {
  return text.replace(DIALOG_UNSAFE, " ").replace(WHITESPACE_RUN, " ").replace(COMBINING_OVERRUN, "$1");
}

/** A high surrogate not followed by a low one, or a low one not preceded by a high one. */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

/**
 * `cleanDialogText`, each lone surrogate replaced by U+FFFD (so the label is
 * well-formed UTF-16, which approvals' `checkEntryLabels` requires; card B),
 * then cut at `VAULT_LIMITS.label` (200) UTF-16 code units without splitting
 * a surrogate pair. A non-string gives "". This module is the one the
 * approvals package's cross-package test imports (by relative path).
 */
export function cleanLabel(label: string): string {
  if (typeof label !== "string") return "";
  const cleaned = cleanDialogText(label).replace(LONE_SURROGATE, "�");
  if (cleaned.length <= VAULT_LIMITS.label) return cleaned;
  let cut = cleaned.slice(0, VAULT_LIMITS.label);
  const last = cut.charCodeAt(cut.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut = cut.slice(0, -1);
  return cut;
}

/** White_Space, Default_Ignorable_Code_Point and U+2800: what shows nothing (packages/approval `visiblyBlank`). */
const INVISIBLE = /[\p{White_Space}\p{Default_Ignorable_Code_Point}\u2800]/gu;

/**
 * `cleanLabel(label)`, or null when it would show nothing on the approval
 * page: empty once White_Space, Default_Ignorable_Code_Point and U+2800 are
 * removed (a local copy of packages/approval `visiblyBlank`, which refuses
 * such a label; review finding 2: U+034F survives cleaning). The approvals
 * package's entry-labels test pins agreement.
 */
export function usableLabel(label: string): string | null {
  const cleaned = cleanLabel(label);
  return cleaned.replace(INVISIBLE, "") === "" ? null : cleaned;
}

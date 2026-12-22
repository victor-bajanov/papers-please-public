// SPDX-License-Identifier: BUSL-1.1
/**
 * What the review flow needs from comment stripping (spec §5.5). The
 * tree-sitter implementation lives in `./strip/` (card RW2) and is wired in
 * by the entrypoint; the flow depends only on these shapes, so tests pass a
 * fake.
 */

/**
 * One strip answer: RW2's `StripResult` (`text`, `stripped`, `comments`, and
 * `kept`, the comment lines left in the text by rule: the `#!` line and a
 * Python encoding declaration). The flow scans what `textsToScan` names.
 */
import type { StripResult } from "./strip/index.js";
export type { StripResult };

export interface CommentStripperLike {
  strip(language: string, text: string): StripResult | Promise<StripResult>;
}

/** The deterministic word scan (spec §5.5) over what `textsToScan` names for each text (SR-D40, SR-D43). */
export type ReviewerAddressedScan = (comments: readonly string[]) => boolean;

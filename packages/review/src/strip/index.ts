// SPDX-License-Identifier: BUSL-1.1
/**
 * Comment stripping and the reviewer-addressed scan (spec §5.5, plan SR-D17).
 *
 * `CommentStripper.strip(language, text)` removes only what a tree-sitter
 * grammar marks as a comment and never throws: a file that does not parse
 * cleanly, a language with no grammar, or any failure along the way gives the
 * original text with `stripped: false` and no comments.
 *
 * The stripper takes compiled `WebAssembly.Module`s, never bytes: workerd
 * refuses to compile wasm at run time, so the Worker passes the modules it
 * imported; Node compiles the shipped `.wasm` files itself.
 */
/**
 * Version of the stripping rules and of `REVIEWER_ADDRESSED_PHRASES`, for the
 * review cache key: bump it on any change to either (a cached result must
 * never outlive the rules it was made under). "s1" = SR-D40 rules; "s2" = SR-D43 (no shell stripping, `kept`, self-read refusal); "s3" = HTML-style comments refuse, wider self-read; "s4" = SR-D52 (an unstripped shell file's scan reads its comments, not its code).
 */
export const STRIP_VERSION = "s4";

export { REVIEWER_ADDRESSED_PHRASES, scanReviewerAddressed } from "./scan";
export { lexShellComments, mayRunShellTextAsOther, shellTextsToScan } from "./shell-comments";
import { shellTextsToScan } from "./shell-comments";
export { createTreeSitterStripper, STRIP_LANGUAGES, STRIP_LIMITS, unstripped } from "./tree-sitter";
export type { GrammarName, StripLanguage, StripOptions, TreeSitterModules } from "./tree-sitter";

export interface StripResult {
  /** The text with comments removed, or the original when `stripped` is false. */
  readonly text: string;
  /** True only when the file parsed cleanly and its comments were removed. */
  readonly stripped: boolean;
  /** The removed comments' text, in file order. */
  readonly comments: readonly string[];
  /**
   * Comment lines kept in `text` by rule, in file order (SR-D43): the `#!`
   * line and a Python encoding declaration. They reach the model, so the
   * reviewer-addressed scan must cover them too: use `textsToScan`.
   */
  readonly kept: readonly string[];
}

/**
 * What the reviewer-addressed scan must read for one file (SR-D40, SR-D43,
 * SR-D52): the kept and the removed comments of a stripped file; for an
 * unstripped shell file, its `#` comments and, wherever the lexer is unsure,
 * the rest of the file whole (`./shell-comments`); otherwise the whole text
 * of a file that was not stripped.
 */
export function textsToScan(r: StripResult, language?: string): readonly string[] {
  if (r.stripped) return [...r.kept, ...r.comments];
  return language === "shell" ? shellTextsToScan(r.text) : [r.text];
}

export interface CommentStripper {
  /** Never throws; any failure is `{ text, stripped: false, comments: [] }`. */
  strip(language: string, text: string): StripResult;
  /** The languages this stripper can strip (grammar loaded); empty means stripping is off (a health check). */
  readonly languages: readonly string[];
  /** Free the parsers' wasm memory; afterwards nothing is stripped. */
  dispose(): void;
}

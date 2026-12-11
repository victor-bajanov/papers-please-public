// SPDX-License-Identifier: BUSL-1.1
/**
 * Identity text checks. UTF-8 encoding maps every lone surrogate to U+FFFD,
 * so two strings that differ only there would hash alike (identityRef,
 * sessionRef); identity strings with a lone surrogate are refused instead.
 */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** A string with 1..max UTF-16 code units and no lone surrogate. */
export function isWellFormedText(x: unknown, max: number): x is string {
  return typeof x === "string" && x.length > 0 && x.length <= max && !LONE_SURROGATE.test(x);
}

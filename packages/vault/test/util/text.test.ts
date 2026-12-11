// SPDX-License-Identifier: BUSL-1.1
/** util/text.ts: the lone-surrogate and control-character tests both release paths share (S6 reuse-3, reuse-4). */
import { describe, expect, it } from "vitest";
import { C0_C1_CONTROL, hasLoneSurrogate, isCleanText } from "../../src/util/text";

describe("util/text: hasLoneSurrogate", () => {
  it("finds an unpaired high or low half anywhere", () => {
    for (const s of ["\uD800", "\uDBFF", "\uDC00", "\uDFFF", "a\uD83D", "\uDE00a", "\uDE00\uD83D", "ok😀\uD83D"]) expect(hasLoneSurrogate(s), JSON.stringify(s)).toBe(true);
  });

  it("passes a valid pair, ASCII, NUL, U+FFFF and the empty string", () => {
    for (const s of ["😀", "a😀b", "plain ascii", "\u0000", "￿", ""]) expect(hasLoneSurrogate(s), JSON.stringify(s)).toBe(false);
  });

  it("is stateless: the same answer however often it is asked", () => {
    for (let i = 0; i < 3; i++) {
      expect(hasLoneSurrogate("x\uD800")).toBe(true);
      expect(hasLoneSurrogate("😀")).toBe(false);
    }
  });
});

describe("util/text: C0_C1_CONTROL", () => {
  it("matches C0, DEL and C1, and nothing beside them", () => {
    for (const c of ["\u0000", "\t", "\n", "\r", "\u001f", "\u007f", "\u0080", "\u009f"]) expect(C0_C1_CONTROL.test(`a${c}b`), JSON.stringify(c)).toBe(true);
    for (const c of [" ", "~", " ", " ", "é"]) expect(C0_C1_CONTROL.test(c), JSON.stringify(c)).toBe(false);
  });

  it("carries neither the g nor the y flag (a shared stateful regex would skip matches)", () => {
    expect(C0_C1_CONTROL.global).toBe(false);
    expect(C0_C1_CONTROL.sticky).toBe(false);
    for (let i = 0; i < 3; i++) expect(C0_C1_CONTROL.test("\n")).toBe(true);
  });
});

describe("util/text: isCleanText", () => {
  it("accepts non-empty text up to max that dialog cleaning keeps", () => {
    expect(isCleanText("alice", 5)).toBe(true);
    expect(isCleanText("a b-c.d", 64)).toBe(true);
    expect(isCleanText("😀", 2)).toBe(true);
  });

  it("refuses a non-string, the empty string and text over max code units", () => {
    for (const x of [undefined, null, 1, {}, ["a"]]) expect(isCleanText(x, 10), String(x)).toBe(false);
    expect(isCleanText("", 10)).toBe(false);
    expect(isCleanText("abcdef", 5)).toBe(false);
    expect(isCleanText("😀", 1)).toBe(false);
  });

  it("refuses a lone surrogate and anything dialog cleaning would change", () => {
    expect(isCleanText("a\uD800", 10)).toBe(false);
    for (const s of ["a\nb", "a\u0000", "a‮b", "a​b", "a  b", "a\u0085"]) expect(isCleanText(s, 64), JSON.stringify(s)).toBe(false);
  });
});

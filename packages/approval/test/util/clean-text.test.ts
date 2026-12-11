// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { MAX_COMBINING_RUN, cleanDialogText, isClean, sanitiseDialogText } from "../../src/util/clean-text";

/**
 * [input, cleanDialogText(input), sanitiseDialogText(input, 10)] as produced
 * by codemode-mcp `packages/scaffold/src/elicit.ts` (`cleanDialogText`,
 * `sanitiseDialogText`), bundled and run unmodified on 2026-11-23. Data, not
 * code: the reproduction must agree on every string.
 */
const SCAFFOLD_CORPUS: ReadonlyArray<readonly [string, string, string]> = [
  ["Delete 3 Gmail messages", "Delete 3 Gmail messages", "Delete 3 G…"],
  ["invoice‮exe.pdf", "invoice exe.pdf", "invoice ex…"],
  ["zero​width‍join", "zero width join", "zero width…"],
  ["﻿bom at start", " bom at start", " bom at st…"],
  ["nul\u0000bell\u0007end", "nul bell end", "nul bell e…"],
  ["tab\tand\r\nnewline", "tab and newline", "tab and ne…"],
  ["c1\u0085next\u009bcsi", "c1 next csi", "c1 next cs…"],
  ["line sep para", "line sep para", "line sep p…"],
  ["nbsp  and   spaces", "nbsp and spaces", "nbsp and s…"],
  ["hangulㅤfillerᅟᅠx", "hangul filler x", "hangul fil…"],
  ["braille⠀blank᠎mongolian", "braille blank mongolian", "braille bl…"],
  ["zalgo á̂̃̄̅̆ done", "zalgo á̂̃̄ done", "zalgo á̂̃…"],
  ["Việt Nam", "Việt Nam", "Việt Nam"],
  ["soft­hyphen", "soft hyphen", "soft hyphe…"],
  ["tag󠁁󠁂chars", "tag chars", "tag chars"],
  ["family 👨‍👩‍👧", "family 👨 👩 👧", "family 👨 👩…"],
  ["  leading and trailing  ", " leading and trailing ", " leading a…"],
  ["ideographic　space", "ideographic space", "ideographi…"],
  ["anno￹tation￻end", "anno tation end", "anno tatio…"],
  ["isolate ⁦rtl⁩ and ‏mark", "isolate rtl and mark", "isolate rt…"],
];

describe("clean-text", () => {
  it("bidi overrides, zero-width and C0/C1 controls become spaces", () => {
    expect(cleanDialogText("a‮b")).toBe("a b");
    expect(cleanDialogText("a​b")).toBe("a b");
    expect(cleanDialogText("a\u0001b")).toBe("a b");
    expect(cleanDialogText("a\u009fb")).toBe("a b");
    expect(cleanDialogText("a⁦b⁩c")).toBe("a b c");
  });

  it("whitespace runs collapse", () => {
    expect(cleanDialogText("a \t\n 　b")).toBe("a b");
    expect(cleanDialogText("a​​b")).toBe("a b");
  });

  it("combining runs cut at 4", () => {
    expect(MAX_COMBINING_RUN).toBe(4);
    const four = "é̂̃̄";
    expect(cleanDialogText(four)).toBe(four);
    expect(cleanDialogText(four + "̅̆̇")).toBe(four);
  });

  it("isClean is false for any of the above and true for plain text", () => {
    for (const s of ["a‮b", "a​b", "a\u0001b", "a\u009fb", "a  b", "a\nb", "a\tb", "é̂̃̄̅", "a b"]) {
      expect(isClean(s), JSON.stringify(s)).toBe(false);
    }
    for (const s of ["Delete 3 Gmail messages", "", "Việt Nam", "café — 日本"]) {
      expect(isClean(s), JSON.stringify(s)).toBe(true);
    }
  });

  it("matches the scaffold on a pinned corpus of 20 strings", () => {
    expect(SCAFFOLD_CORPUS).toHaveLength(20);
    for (const [input, cleaned, sanitised] of SCAFFOLD_CORPUS) {
      expect(cleanDialogText(input), JSON.stringify(input)).toBe(cleaned);
      expect(sanitiseDialogText(input, 10), JSON.stringify(input)).toBe(sanitised);
      expect(isClean(input)).toBe(input === cleaned);
    }
  });
});

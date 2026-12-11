// SPDX-License-Identifier: BUSL-1.1
import { VAULT_LIMITS } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { cleanDialogText, cleanLabel, usableLabel } from "../../src/util/clean-label";

/**
 * Copied as data from packages/approval/test/util/clean-text.test.ts
 * (SCAFFOLD_CORPUS): [input, cleanDialogText(input), sanitiseDialogText(input, 10)].
 * Only the first two columns are used here; the third is kept so the copy
 * stays byte-comparable with the source.
 */
const SHARED_CORPUS: ReadonlyArray<readonly [string, string, string]> = [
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

describe("util/clean-label (Q38)", () => {
  it("matches packages/approval's cleanDialogText on the shared 20-string corpus", () => {
    expect(SHARED_CORPUS).toHaveLength(20);
    for (const [input, cleaned] of SHARED_CORPUS) {
      expect(cleanDialogText(input), JSON.stringify(input)).toBe(cleaned);
      expect(cleanLabel(input), JSON.stringify(input)).toBe(cleaned);
    }
  });

  it("cuts a cleaned label at 200 UTF-16 code units", () => {
    expect(VAULT_LIMITS.label).toBe(200);
    expect(cleanLabel("a".repeat(250))).toBe("a".repeat(200));
    expect(cleanLabel("a".repeat(200))).toBe("a".repeat(200));
    // cleaning happens first: 300 code units of control runs collapse to one space
    expect(cleanLabel(`x${"\u0000".repeat(300)}y`)).toBe("x y");
  });

  it("never splits a surrogate pair at the cut", () => {
    const s = `${"a".repeat(199)}😀tail`;
    const out = cleanLabel(s);
    expect(out).toBe("a".repeat(199));
    expect(out.length).toBeLessThanOrEqual(200);
  });

  it("a cleaned and cut label is stable under cleaning again", () => {
    for (const [input] of SHARED_CORPUS) {
      const once = cleanLabel(input.repeat(20));
      expect(cleanDialogText(once)).toBe(once);
    }
  });

  it("a lone high or low surrogate becomes U+FFFD, a pair is kept, and the result is well-formed UTF-16 (approval redesign card B, ar-rev-c N1)", () => {
    const LONE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
    const cases: Array<[string, string]> = [
      ["abc\uD800", "abc�"],
      ["\uDC00abc", "�abc"],
      ["a\uD83Db\uDE00c", "a�b�c"],
      // a low then a high is two lone halves, not a pair
      ["x\uDE00\uD83Dy", "x��y"],
      ["pair 😀 kept", "pair 😀 kept"],
    ];
    // compared as JSON escapes: a lone surrogate inside a failure message breaks the pool's websocket
    const esc = (t: string): string => JSON.stringify(t);
    for (const [input, want] of cases) {
      const out = cleanLabel(input);
      expect(esc(out), esc(input)).toBe(esc(want));
      expect(LONE.test(out), esc(input)).toBe(false);
    }
    // at the cut: the replacement is one unit, so a lone half at 199 is kept as U+FFFD within 200
    expect(esc(cleanLabel(`${"a".repeat(199)}\uD800tail`))).toBe(esc(`${"a".repeat(199)}�`));
    // a pair straddling the cut is still dropped whole, never split
    expect(esc(cleanLabel(`${"a".repeat(199)}😀tail`))).toBe(esc("a".repeat(199)));
    for (const n of [0, 1, 150, 199, 200, 201]) {
      const out = cleanLabel(`${"b".repeat(n)}􏿿\uD800${"\uDC00".repeat(3)}z`.repeat(3));
      expect(out.length).toBeLessThanOrEqual(VAULT_LIMITS.label);
      expect(LONE.test(out), String(n)).toBe(false);
      expect(esc(cleanLabel(out)), String(n)).toBe(esc(out));
    }
  });

  it("a non-string label becomes the empty string", () => {
    for (const x of [undefined, null, 1, {}, ["a"]]) expect(cleanLabel(x as unknown as string)).toBe("");
  });

  it("usableLabel: the cleaned label, or null when it shows nothing (review finding 2: a default-ignorable mark survives cleaning)", () => {
    for (const blank of ["", " ", "\u034F", " \u200B\n", "\u2800", "\u3164", "\u115F\u034F ", "\u180B"]) {
      expect(usableLabel(blank), JSON.stringify(blank)).toBeNull();
    }
    expect(usableLabel("Prod\u202e API\nkey")).toBe("Prod API key");
    expect(usableLabel("\u034FProd")).toBe("\u034FProd");
    expect(usableLabel("x".repeat(250))).toBe("x".repeat(VAULT_LIMITS.label));
  });
});

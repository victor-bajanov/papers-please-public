// SPDX-License-Identifier: Apache-2.0
/**
 * The stated intent's text rule (clients/pp/PROTOCOL.md §6.1 revision 3;
 * script-review plan SR-D1, SR-D30, SR-D31, SR-D36). intent.json is read in place
 * and consumed in full: every accept case is accepted, every refusal is
 * refused with its fixed reason (the first failing check, in V1's order).
 */
import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { INTENT_MAX, INTENT_REFUSAL_REASONS, LIMITS, checkIntent, intentProblem } from "../../src/index";

const contractRoot = fileURLToPath(new URL("../..", import.meta.url));
const TESTDATA = resolve(realpathSync(join(contractRoot, "node_modules")), "../../../clients/pp/testdata");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function vector(name: string): any {
  const v = JSON.parse(readFileSync(join(TESTDATA, name), "utf8"));
  expect(v.spdx, name).toBe("Apache-2.0");
  expect(v.version, name).toBe(1);
  return v;
}

const V = vector("intent.json");
const ACCEPTS = 16;
const REFUSALS = 58;

/** The case's string, from its normative UTF-16 code units (an ill-formed one has no `intent`). */
const textOf = (c: { utf16: number[] }): string => String.fromCharCode(...c.utf16);

describe("checkIntent (SR-D1, SR-D30, SR-D36)", () => {
  it("INTENT_MAX is the contract's reason limit and the vector's", () => {
    expect(INTENT_MAX).toBe(500);
    expect(INTENT_MAX).toBe(LIMITS.reason);
    expect(V.maxUtf16Units).toBe(INTENT_MAX);
  });

  it("every intent.json case: accepted, or refused with its fixed reason", () => {
    let accepted = 0;
    let refused = 0;
    for (const c of V.cases) {
      const s = textOf(c);
      if (c.intent !== undefined) expect(s, c.name).toBe(c.intent);
      if (c.accept === true) {
        expect(intentProblem(s), c.name).toBeNull();
        expect(checkIntent(s), c.name).toBe(true);
        accepted++;
      } else {
        expect(c.accept, c.name).toBe(false);
        expect(intentProblem(s), c.name).toBe(c.reason);
        expect(checkIntent(s), c.name).toBe(false);
        expect(INTENT_REFUSAL_REASONS, c.name).toContain(c.reason);
        refused++;
      }
    }
    expect([accepted, refused]).toEqual([ACCEPTS, REFUSALS]);
    expect(accepted + refused).toBe(V.cases.length);
  });

  it("each refusal reason is reached by at least one case, but not a string and visibly blank", () => {
    const seen = new Set(V.cases.filter((c: { accept: boolean }) => !c.accept).map((c: { reason: string }) => c.reason));
    // visibly blank is kept last but no string reaches it since SR-D36: every invisible code point is refused before it
    expect([...INTENT_REFUSAL_REASONS].filter((r) => !seen.has(r))).toEqual(["not a string", "visibly blank"]);
  });

  it("SR-D36: default-ignorable code points and the 66 noncharacters are invisible characters; unassigned ones stay accepted", () => {
    const refused: Array<[string, string]> = [
      ["U+FE0F after a letter", "a\ufe0f"],
      ["an emoji with VS16", "Ships \u2764\ufe0f to staging"],
      ["U+E0100", "a\u{E0100}b"],
      ["U+E01EF", "a\u{E01EF}b"],
      ["U+034F", "a\u034fb"],
      ["U+180B", "a\u180bb"],
      ["U+17B4", "a\u17b4b"],
      ["U+FDD0", "a\ufdd0b"],
      ["U+FDEF", "a\ufdefb"],
      ["U+FFFE", "a\ufffeb"],
      ["U+FFFF", "a\uffffb"],
      ["U+1FFFE", "a\u{1FFFE}b"],
      ["U+EFFFF", "a\u{EFFFF}b"],
      ["U+10FFFF", "a\u{10FFFF}b"],
      ["U+034F alone", "\u034f"],
    ];
    for (const [name, s] of refused) expect(intentProblem(s), name).toBe("invisible character");
    // every noncharacter, by its code point
    let n = 0;
    for (let cp = 0; cp <= 0x10ffff; cp++) {
      if ((cp >= 0xfdd0 && cp <= 0xfdef) || (cp & 0xfffe) === 0xfffe) {
        expect(intentProblem(`a${String.fromCodePoint(cp)}b`), cp.toString(16)).toBe("invisible character");
        n++;
      }
    }
    expect(n).toBe(66);
    for (const s of ["Deploys the site", "a\u0378b", "a\ufdcfb", "a\ufdf0b", "a\u{EFFFD}b", "a\u{1FFFD}b"]) expect(intentProblem(s), JSON.stringify(s)).toBeNull();
    // order: the cleaner, then private use, then invisible, then edge space
    expect(intentProblem("a\u200b\u034f")).toBe("not clean text");
    expect(intentProblem("a\ue000\u034f")).toBe("private-use character");
    expect(intentProblem(" \u034fb")).toBe("invisible character");
  });

  it("a non-string is not a string, never coerced", () => {
    for (const x of [null, undefined, 1, true, ["x"], { toString: () => "x" }, new String("x")]) {
      expect(intentProblem(x), String(x)).toBe("not a string");
      expect(checkIntent(x), String(x)).toBe(false);
    }
  });

  it("the private-use rule refuses each range's interior too (SR-D30)", () => {
    for (const cp of [0xe123, 0xf0123, 0x10abcd]) expect(intentProblem(`a${String.fromCodePoint(cp)}b`), cp.toString(16)).toBe("private-use character");
    for (const cp of [0xdfff + 1 + 0x1900, 0xffffe, 0x10fffe]) expect(intentProblem(`a${String.fromCodePoint(cp)}b`)).not.toBe("private-use character");
  });

  it("INTENT_REFUSAL_REASONS is frozen, in V1's check order", () => {
    expect([...INTENT_REFUSAL_REASONS]).toEqual([
      "not a string",
      "not a well-formed string",
      "empty",
      "over 500 UTF-16 units",
      "not clean text",
      "private-use character",
      "invisible character",
      "leading or trailing space",
      "visibly blank",
    ]);
    expect(Object.isFrozen(INTENT_REFUSAL_REASONS)).toBe(true);
  });
});

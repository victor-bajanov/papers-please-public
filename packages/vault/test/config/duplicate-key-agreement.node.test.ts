// SPDX-License-Identifier: BUSL-1.1
/**
 * The duplicate-key rule holds the same on both Workers (P3-16, Q10). The
 * approvals Worker has its own `hasDuplicateKey`
 * (packages/approval/src/util/json-keys.ts) because it may not import from
 * packages/vault (S22); the vault parses its registry vars with `parseJson`,
 * which delegates to the contract's `parseStrictJson`. This test (outside
 * both Workers' source, so S22's scan of packages/approval/src and
 * apps/approvals/src does not see it) runs one pinned corpus through both:
 * the approvals copy must give the pinned answer (or throw), and the vault's
 * `parseJson` must refuse exactly the rows pinned as duplicates and every row
 * `JSON.parse` refuses, and return `JSON.parse(text)` for the rest.
 */
import { describe, expect, it } from "vitest";
import { hasDuplicateKey as approvalCopy } from "../../../approval/src/util/json-keys";
import { parseJson } from "../../src/config/shared";

type Outcome = boolean | "throws";

function run(f: (t: string) => boolean, text: string): Outcome {
  try {
    return f(text);
  } catch {
    return "throws";
  }
}

/** [input, expected]: `expected` is pinned too, so both copies cannot drift together unnoticed. */
const CORPUS: ReadonlyArray<readonly [string, Outcome]> = [
  // plain
  ["{}", false],
  ['{"a":1}', false],
  ['{"a":1,"b":2}', false],
  ['{"a":1,"a":2}', true],
  // escapes: keys compare decoded
  ['{"a":1,"\\u0061":2}', true],
  ['{"\\u0061":1,"\\u0061":2}', true],
  ['{"a\\"b":1,"a\\u0022b":2}', true],
  ['{"a\\\\":1,"a\\u005c":2}', true],
  ['{"a\\\\":1,"a":2}', false],
  ['{"\\/":1,"/":2}', true],
  ['{"\\ud83d\\ude00":1,"😀":2}', true],
  ['{"A":1,"a":2}', false],
  // nested objects: each object has its own key set
  ['{"a":{"a":1},"b":{"a":1}}', false],
  ['{"a":{"x":1,"x":2}}', true],
  ['{"a":{"b":{"c":{"d":1,"d":2}}}}', true],
  ['{"a":{"b":1},"a":{"b":1}}', true],
  ['{"a":{"b":1},"c":2,"b":3}', false],
  // arrays: string values are never keys; objects inside arrays are checked
  ['["a","a"]', false],
  ['{"a":["a","a",{"a":1}],"b":1}', false],
  ['[{"a":1},{"a":1}]', false],
  ['[{"a":1,"a":1}]', true],
  ['{"a":[{"b":1}],"a":2}', true],
  ['{"a":[1,[2,{"c":1,"c":2}]]}', true],
  ['{"a":[],"b":[[]],"c":{}}', false],
  // strings holding quotes, braces, brackets, commas and colons
  ['{"a":"}{","a ":"x"}', false],
  ['{"k":"\\"a\\":1,\\"a\\":2","z":1}', false],
  ['{"k":"{\\"a\\":1,\\"a\\":2}"}', false],
  ['{"k":"[,]","k2":"{,}","k":0}', true],
  ['{"a:b":1,"a":2,"b":3}', false],
  ['{"x":",","x":","}', true],
  // whitespace
  [' \n\t{ "a" : 1 ,\r\n "a" : 2 } ', true],
  ['{ "a" : { } , "b" : [ ] }', false],
  // top-level scalars
  ['"a"', false],
  ["1", false],
  ["null", false],
  ["", false],
  // invalid JSON (both copies are only called after JSON.parse accepted the text; they must still agree and terminate)
  ['{"a":1,"a":2', true],
  ['{"a":1,}', false],
  ["{a:1,a:2}", false],
  ['{"a" 1 "a" 2}', false],
  ["}}]]", false],
  ['{"a', true],
  ['{"a":"b', true],
  ['["a', true],
  ['{"a\\', true],
  ['{"\\x":1}', "throws"],
];

/** `JSON.parse(text)`, or the `"invalid"` marker when it throws. */
function plainParse(text: string): { value: unknown } | "invalid" {
  try {
    return { value: JSON.parse(text) as unknown };
  } catch {
    return "invalid";
  }
}

describe("duplicate keys: the approvals copy and the vault's parseJson agree (P3-16, Q10)", () => {
  it("the corpus keeps all 46 rows", () => {
    expect(CORPUS.length).toBe(46);
  });

  it("every corpus input gets the pinned answer from the approvals copy", () => {
    for (const [text, expected] of CORPUS) {
      expect(run(approvalCopy, text), `approval ${JSON.stringify(text)}`).toBe(expected);
    }
  });

  it("the vault's parseJson refuses the pinned duplicates and the text JSON.parse refuses, and returns JSON.parse's value otherwise", () => {
    for (const [text, expected] of CORPUS) {
      const plain = plainParse(text);
      const why = `vault ${JSON.stringify(text)}`;
      if (plain === "invalid" || expected !== false) expect(parseJson(text), why).toBeUndefined();
      else expect(parseJson(text), why).toEqual(plain.value);
    }
  });
});

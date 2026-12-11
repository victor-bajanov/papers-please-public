// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { hasExactly, strictJsonObject } from "../../src/device/strict-body";

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);

describe("strict bodies (S2-a)", () => {
  it("an exact body round-trips, as a plain object", () => {
    const o = strictJsonObject(enc('{"a":1,"b":{"c":[true]}}'), ["a", "b"]);
    expect(o).toStrictEqual({ a: 1, b: { c: [true] } });
    expect(Object.getPrototypeOf(o)).toBe(Object.prototype);
    expect(strictJsonObject(enc("{}"), [])).toStrictEqual({});
  });

  it("a BOM, invalid UTF-8, a duplicate, extra or missing member, a non-object top level and a __proto__ member are null", () => {
    const cases: Uint8Array[] = [
      new Uint8Array([0xef, 0xbb, 0xbf, ...enc('{"a":1,"b":2}')]),
      new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x2c, ...enc('"b":2}')]),
      enc('{"a":1,"a":2,"b":2}'),
      enc('{"a":1,"b":2,"c":3}'),
      enc('{"a":1}'),
      enc('[{"a":1,"b":2}]'),
      enc('"x"'),
      enc("null"),
      enc('{"a":1,"__proto__":{}}'),
      enc('{"a":1,"b":2'),
    ];
    for (const c of cases) expect(strictJsonObject(c, ["a", "b"])).toBeNull();
  });

  it("strictJsonObject does no trimming of its own and has no depth limit (the handler checks depth)", () => {
    const deep = '{"a":' + "[".repeat(40) + "]".repeat(40) + ',"b":0}';
    expect(strictJsonObject(enc(deep), ["a", "b"])).not.toBeNull();
  });

  it("hasExactly counts own keys and checks each member is own", () => {
    expect(hasExactly({ a: 1, b: 2 }, ["a", "b"])).toBe(true);
    expect(hasExactly({ a: 1 }, ["a", "b"])).toBe(false);
    expect(hasExactly({ a: 1, b: 2, c: 3 }, ["a", "b"])).toBe(false);
    expect(hasExactly({ a: 1, c: 2 }, ["a", "b"])).toBe(false);
    expect(hasExactly(Object.create({ b: 1 }, { a: { value: 1, enumerable: true } }) as Record<string, unknown>, ["a", "b"])).toBe(false);
  });
});

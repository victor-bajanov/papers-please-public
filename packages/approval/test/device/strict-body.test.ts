// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { STRICT_JSON_MAX_DEPTH } from "@papers-please/contract";
import { hasExactly, hasMembers, strictJsonObject } from "../../src/device/strict-body";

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

  it("strictJsonObject does no trimming of its own; its only depth limit is the contract's STRICT_JSON_MAX_DEPTH (the handler checks its own, tighter)", () => {
    const deep = (n: number) => '{"a":' + "[".repeat(n) + "]".repeat(n) + ',"b":0}';
    expect(strictJsonObject(enc(deep(STRICT_JSON_MAX_DEPTH - 1)), ["a", "b"])).not.toBeNull();
    expect(strictJsonObject(enc(deep(STRICT_JSON_MAX_DEPTH)), ["a", "b"])).toBeNull();
  });

  it("hasExactly counts own keys and checks each member is own", () => {
    expect(hasExactly({ a: 1, b: 2 }, ["a", "b"])).toBe(true);
    expect(hasExactly({ a: 1 }, ["a", "b"])).toBe(false);
    expect(hasExactly({ a: 1, b: 2, c: 3 }, ["a", "b"])).toBe(false);
    expect(hasExactly({ a: 1, c: 2 }, ["a", "b"])).toBe(false);
    expect(hasExactly(Object.create({ b: 1 }, { a: { value: 1, enumerable: true } }) as Record<string, unknown>, ["a", "b"])).toBe(false);
  });

  it("SR-D3: optional members are allowed, never required, and nothing else is", () => {
    expect(strictJsonObject(enc('{"a":1,"b":2,"r":3}'), ["a", "b"], ["r"])).toStrictEqual({ a: 1, b: 2, r: 3 });
    expect(strictJsonObject(enc('{"a":1,"b":2}'), ["a", "b"], ["r"])).toStrictEqual({ a: 1, b: 2 });
    expect(strictJsonObject(enc('{"a":1,"r":3}'), ["a", "b"], ["r"])).toBeNull();
    expect(strictJsonObject(enc('{"a":1,"b":2,"r":3,"x":4}'), ["a", "b"], ["r"])).toBeNull();
    expect(strictJsonObject(enc('{"a":1,"b":2,"r":3,"r":3}'), ["a", "b"], ["r"])).toBeNull();
    expect(hasMembers({ a: 1, b: 2 }, ["a", "b"], ["r"])).toBe(true);
    expect(hasMembers({ a: 1, b: 2, r: 0 }, ["a", "b"], ["r"])).toBe(true);
    expect(hasMembers({ a: 1, r: 0 }, ["a", "b"], ["r"])).toBe(false);
    expect(hasMembers(Object.create({ r: 1 }, { a: { value: 1, enumerable: true }, b: { value: 1, enumerable: true } }) as Record<string, unknown>, ["a", "b"], ["r"])).toBe(true);
    expect(hasMembers({ a: 1, b: 2, toString: 1 }, ["a", "b"], ["r"])).toBe(false);
  });
});

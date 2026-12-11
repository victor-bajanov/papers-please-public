// SPDX-License-Identifier: BUSL-1.1
/** config/shared.ts: `isPlainRecord`, the prototype-checked predicate (S6 reuse-8), beside the looser `isPlainObject`; `parseJson`, the registry-var parser (Q10). */
import { describe, expect, it } from "vitest";
import { isPlainObject, isPlainRecord, parseJson } from "../../src/config/shared";

class Thing {
  a = 1;
}

describe("config/shared: isPlainRecord", () => {
  it("accepts an object literal and a null-prototype object", () => {
    expect(isPlainRecord({})).toBe(true);
    expect(isPlainRecord({ a: 1 })).toBe(true);
    expect(isPlainRecord(Object.create(null))).toBe(true);
    expect(isPlainRecord(JSON.parse('{"x":[1]}'))).toBe(true);
  });

  it("refuses a class instance, an array, an object with another prototype and every non-object", () => {
    for (const [name, x] of [
      ["class instance", new Thing()],
      ["array", []],
      ["array with items", [1, 2]],
      ["inheriting object", Object.create({ ok: true })],
      ["Date", new Date(0)],
      ["Map", new Map()],
      ["null", null],
      ["undefined", undefined],
      ["string", "x"],
      ["number", 1],
      ["function", () => undefined],
    ] as Array<[string, unknown]>) {
      expect(isPlainRecord(x), name).toBe(false);
    }
  });

  it("is stricter than isPlainObject, which still lets a class instance through", () => {
    expect(isPlainObject(new Thing())).toBe(true);
    expect(isPlainRecord(new Thing())).toBe(false);
  });
});

/** A raw lone surrogate: a JS string holding U+D800 itself (`JSON.stringify` would escape it). */
const RAW_HIGH = String.fromCharCode(0xd800);

describe("config/shared: parseJson (Q10, S6-d)", () => {
  it("refuses a lone surrogate in a member name or a string value, escaped or raw, at depth 1 or nested in an array", () => {
    for (const text of [
      '{"\\ud800":1}',
      '{"a":"\\ud800"}',
      '{"' + RAW_HIGH + '":1}',
      '{"a":"' + RAW_HIGH + '"}',
      '{"a":["\\udc00"]}',
      '{"a":[{"\\ud800x":1}]}',
      '{"a":["x' + RAW_HIGH + '"]}',
      '{"a":[{"' + RAW_HIGH + '":1}]}',
      '{"\\udc00\\ud800":1}',
    ]) {
      // compared as a boolean: a failure diff holding a lone surrogate cannot cross the workerd test transport
      expect(parseJson(text) === undefined, JSON.stringify(text)).toBe(true);
    }
  });

  it("refuses a lone surrogate 5,000 objects deep without throwing", () => {
    const deep = '{"a":'.repeat(5000) + '"\\udfff"' + "}".repeat(5000);
    expect(() => parseJson(deep)).not.toThrow();
    expect(parseJson(deep) === undefined).toBe(true);
  });

  it("refuses non-string input, a BOM, invalid or trailing text, and a duplicate member; accepts a real surrogate pair", () => {
    for (const raw of [undefined, null, 1, {}, new String("{}"), [], true]) expect(parseJson(raw), String(raw)).toBeUndefined();
    for (const text of ["", "﻿{}", "{", "{} x", '{"__proto__":1,"__proto__":2}', '{"a":{"b":1,"\\u0062":2}}']) {
      expect(parseJson(text), JSON.stringify(text)).toBeUndefined();
    }
    expect(parseJson('"😀"')).toBe("😀");
    expect(parseJson('{"\\ud83d\\ude00":["😀"]}')).toEqual({ "😀": ["😀"] });
    expect(parseJson('{"a":{"a":1},"b":["a","a"]}')).toEqual({ a: { a: 1 }, b: ["a", "a"] });
  });
});

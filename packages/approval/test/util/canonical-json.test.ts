// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { CANONICAL_JSON_MAX_DEPTH as AUDIT_CHAIN_MAX_DEPTH } from "../../src/tenant/audit-chain";
import { CANONICAL_JSON_MAX_DEPTH, canonicalJson } from "../../src/util/canonical-json";
import { isRefusal } from "../../src/util/errors";

function refusedWith(value: unknown): boolean {
  try {
    canonicalJson(value);
  } catch (e) {
    return isRefusal(e, "invalid_request");
  }
  return false;
}

describe("canonicalJson (the challenge encoder): golden corpus", () => {
  it("sorts keys at every depth and ignores insertion order", () => {
    expect(canonicalJson({ b: 1, a: { d: [true, null, "x"], c: "é" } })).toBe('{"a":{"c":"é","d":[true,null,"x"]},"b":1}');
    expect(canonicalJson({ b: 1, a: 2 })).toBe(canonicalJson({ a: 2, b: 1 }));
  });

  it("a fixed vector: nested unsorted keys, an array, a number, a boolean, null and an astral character", () => {
    expect(canonicalJson({ z: [3, true, null], a: { y: "😀", b: -1.5 } })).toBe('{"a":{"b":-1.5,"y":"😀"},"z":[3,true,null]}');
  });

  it("sorts keys by UTF-16 code units, not code points", () => {
    // U+FF5E is one unit 0xFF5E; U+1F600 is 0xD83D 0xDE00, so it sorts first by units (last by code points)
    expect(canonicalJson({ "～": 2, "😀": 1 })).toBe('{"😀":1,"～":2}');
  });

  it("sorts integer-like keys as strings, not in property order", () => {
    expect(canonicalJson({ "10": "b", "9": "c", "1": "a" })).toBe('{"1":"a","10":"b","9":"c"}');
  });

  it("encodes an own __proto__ key from JSON.parse and a null-prototype object", () => {
    const parsed: unknown = JSON.parse('{"a":2,"__proto__":{"x":1}}');
    expect(canonicalJson(parsed)).toBe('{"__proto__":{"x":1},"a":2}');
    const bare = Object.assign(Object.create(null) as Record<string, unknown>, { b: 1, a: 2 });
    expect(canonicalJson(bare)).toBe('{"a":2,"b":1}');
  });

  it("encodes empty and nested containers", () => {
    expect(canonicalJson({})).toBe("{}");
    expect(canonicalJson([])).toBe("[]");
    expect(canonicalJson({ b: { c: [] }, a: [{}, [], [[{}]]] })).toBe('{"a":[{},[],[[{}]]],"b":{"c":[]}}');
  });

  it("writes numbers as JSON does", () => {
    expect(canonicalJson(-0)).toBe("0");
    expect(canonicalJson(1e21)).toBe("1e+21");
    expect(canonicalJson(1e-7)).toBe("1e-7");
    expect(canonicalJson([0, -1, 1.25])).toBe("[0,-1,1.25]");
  });

  it("escapes strings as JSON does", () => {
    expect(canonicalJson('a"b')).toBe('"a\\"b"');
    expect(canonicalJson("a\\b")).toBe('"a\\\\b"');
    expect(canonicalJson("a\u0000b")).toBe('"a\\u0000b"');
    expect(canonicalJson("a b")).toBe('"a b"');
    expect(canonicalJson("a😀b")).toBe('"a😀b"');
    expect(canonicalJson({ 'k"\\': "v" })).toBe('{"k\\"\\\\":"v"}');
  });

  it("leaves out symbol keys and non-enumerable keys", () => {
    const o: Record<string | symbol, unknown> = { a: 1, [Symbol("s")]: 2 };
    Object.defineProperty(o, "hidden", { value: 3, enumerable: false });
    expect(canonicalJson(o)).toBe('{"a":1}');
  });

  it("refuses with invalid_request what JSON cannot represent exactly", () => {
    class Thing {
      a = 1;
    }
    const sparse: unknown[] = [1];
    sparse[2] = 3;
    const refused: [string, unknown][] = [
      ["undefined", undefined],
      ["NaN", Number.NaN],
      ["Infinity", Infinity],
      ["-Infinity", -Infinity],
      ["a function", () => 1],
      ["a bigint", 10n],
      ["a Date", new Date(0)],
      ["a Map", new Map()],
      ["a class instance", new Thing()],
      ["an undefined member", { a: undefined }],
      ["an undefined element", [undefined]],
      ["a sparse array", sparse],
      ["a lone surrogate in a value", { a: "x\ud800" }],
      ["a lone surrogate in a key", { "\udc00": 1 }],
      ["a symbol value", Symbol("s")],
    ];
    for (const [name, v] of refused) expect(refusedWith(v), name).toBe(true);
  });
});

describe("canonicalJson depth cap (Q6)", () => {
  /** `n` nested containers around a scalar: objects, arrays, or alternating (object outermost). */
  function nest(n: number, kind: "object" | "array" | "mixed"): unknown {
    let v: unknown = 1;
    for (let i = n - 1; i >= 0; i--) {
      const asObject = kind === "object" || (kind === "mixed" && i % 2 === 0);
      v = asObject ? { a: v } : [v];
    }
    return v;
  }

  it("is 32, its own constant, equal to the audit chain's", () => {
    expect(CANONICAL_JSON_MAX_DEPTH).toBe(32);
    expect(AUDIT_CHAIN_MAX_DEPTH).toBe(32);
  });

  it("32 nested containers pass with today's bytes; 33 are refused with invalid_request", () => {
    for (const kind of ["object", "array", "mixed"] as const) {
      const ok = canonicalJson(nest(32, kind));
      expect(ok, kind).toBe(JSON.stringify(nest(32, kind)));
      expect(refusedWith(nest(33, kind)), kind).toBe(true);
    }
  });

  it("scalars do not count toward the depth", () => {
    expect(canonicalJson(nest(32, "object")).endsWith(':1' + "}".repeat(32))).toBe(true);
    expect(refusedWith(nest(32, "array"))).toBe(false);
  });

  it("20 000 nested objects or arrays are refused with invalid_request, not a RangeError", () => {
    for (const kind of ["object", "array", "mixed"] as const) {
      let e: unknown;
      try {
        canonicalJson(nest(20_000, kind));
      } catch (x) {
        e = x;
      }
      expect(e instanceof RangeError, kind).toBe(false);
      expect(isRefusal(e, "invalid_request"), kind).toBe(true);
    }
  });

  it("takes no depth argument a caller (or Array.prototype.map) could supply", () => {
    expect(canonicalJson.length).toBe(1);
    // map passes the index as a second argument: index 39 must not count as depth 39
    const many = Array.from({ length: 40 }, () => [{ a: 1 }]);
    expect(many.map(canonicalJson as (v: unknown) => string)).toEqual(Array.from({ length: 40 }, () => '[{"a":1}]'));
  });
});

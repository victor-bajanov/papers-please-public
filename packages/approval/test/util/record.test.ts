// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { isPlainRecord, isRecord } from "../../src/util/record";

describe("record guards", () => {
  it("isPlainRecord accepts a plain or null-prototype object and nothing else", () => {
    class Thing {
      a = 1;
    }
    expect(isPlainRecord({})).toBe(true);
    expect(isPlainRecord({ a: 1 })).toBe(true);
    expect(isPlainRecord(Object.create(null))).toBe(true);
    for (const x of [[], null, undefined, new Date(), new Thing(), "x", 1, Object.create({ a: 1 })]) expect(isPlainRecord(x)).toBe(false);
  });

  it("isRecord is unchanged: any prototype, never null or an array", () => {
    expect(isRecord(new Date())).toBe(true);
    expect(isRecord({})).toBe(true);
    expect(isRecord([])).toBe(false);
    expect(isRecord(null)).toBe(false);
  });

  it("the registry parsers' former predicates map onto these (S5-a): isRecord for entries, isPlainRecord for binding props", () => {
    expect(isRecord(Object.create(null))).toBe(true);
    for (const bad of [null, undefined, [], "x", 1]) expect(isRecord(bad), String(bad)).toBe(false);
    expect(isPlainRecord(new Map())).toBe(false);
  });
});

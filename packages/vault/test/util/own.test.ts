// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { ownData, ownValue } from "../../src/util/own";

class Refused extends Error {}
const refuse = (): never => {
  throw new Refused("refused");
};

function withAccessor(): { calls: number; o: object } {
  const state = { calls: 0, o: {} as object };
  Object.defineProperty(state.o, "k", {
    enumerable: true,
    get() {
      state.calls++;
      return "from getter";
    },
  });
  return state;
}

describe("util/own: ownValue (undefined-returning)", () => {
  it("reads an own data property, whatever its value", () => {
    expect(ownValue({ k: 1 }, "k")).toBe(1);
    expect(ownValue({ k: undefined }, "k")).toBeUndefined();
    expect(ownValue(["a"], "0")).toBe("a");
  });

  it("is undefined for a non-object, an absent key or an inherited one", () => {
    for (const o of [null, undefined, 1, "k", true]) expect(ownValue(o, "k")).toBeUndefined();
    expect(ownValue({}, "k")).toBeUndefined();
    expect(ownValue(Object.create({ k: 1 }) as object, "k")).toBeUndefined();
    expect(ownValue({}, "toString")).toBeUndefined();
  });

  it("is undefined for an accessor, which it never invokes", () => {
    const a = withAccessor();
    expect(ownValue(a.o, "k")).toBeUndefined();
    expect(a.calls).toBe(0);
  });
});

describe("util/own: ownData (refusing)", () => {
  it("reads an own data property, undefined when absent or inherited", () => {
    expect(ownData({ k: "v" }, "k", refuse)).toBe("v");
    expect(ownData({}, "k", refuse)).toBeUndefined();
    expect(ownData(Object.create({ k: 1 }) as object, "k", refuse)).toBeUndefined();
  });

  it("refuses an accessor through the caller's refusal, without invoking it", () => {
    const a = withAccessor();
    expect(() => ownData(a.o, "k", refuse)).toThrow(Refused);
    expect(a.calls).toBe(0);
  });
});

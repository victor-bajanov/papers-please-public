// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { ERROR_CODES, isRefusal, refusal, refusalCodeOf } from "../../src/util/errors";

describe("errors", () => {
  it("the refusal codes are exactly the section 6 set", () => {
    expect([...ERROR_CODES].sort()).toEqual(
      ["contract_mismatch", "invalid_request", "registry_mismatch", "unavailable", "unsupported_tier", "wrong_object"].sort(),
    );
  });

  it("a refusal is an Error whose message is 'papers-please: <code>' and nothing else", () => {
    for (const code of ERROR_CODES) {
      const e = refusal(code);
      expect(e).toBeInstanceOf(Error);
      expect(e.message).toBe(`papers-please: ${code}`);
      expect(isRefusal(e, code)).toBe(true);
      expect(isRefusal(e)).toBe(true);
    }
  });

  it("isRefusal is false for other errors and other codes", () => {
    expect(isRefusal(new Error("papers-please: nope"))).toBe(false);
    expect(isRefusal(new Error("boom"))).toBe(false);
    expect(isRefusal("papers-please: invalid_request")).toBe(false);
    expect(isRefusal(refusal("invalid_request"), "wrong_object")).toBe(false);
  });

  it("refusalCodeOf gives a refusal's code, and null for anything else (simplify A7)", () => {
    for (const code of ERROR_CODES) expect(refusalCodeOf(refusal(code))).toBe(code);
    expect(refusalCodeOf(new Error("papers-please: nope"))).toBeNull();
    expect(refusalCodeOf(new Error("boom"))).toBeNull();
    expect(refusalCodeOf("papers-please: invalid_request")).toBeNull();
    expect(refusalCodeOf(undefined)).toBeNull();
  });
});

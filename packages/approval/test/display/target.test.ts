// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { targetKey, validateTarget } from "../../src/display/target";
import { utf8 } from "../../src/util/bytes";
import { lp, sha256Hex } from "../../src/util/lp";

const INVALID = "papers-please: invalid_request";

describe("target", () => {
  it("targetKey is stable and field-boundary safe", async () => {
    const k = await targetKey({ kind: "message", value: "18c2f" });
    expect(k).toMatch(/^[0-9a-f]{64}$/);
    expect(await targetKey({ kind: "message", value: "18c2f" })).toBe(k);
    expect(k).toBe(await sha256Hex(lp("papers-please-target-v1"), lp("message"), lp("18c2f")));
    // boundary shift between kind and value
    expect(await targetKey({ kind: "ab", value: "c" })).not.toBe(await targetKey({ kind: "a", value: "bc" }));
    expect(await targetKey({ kind: "message", value: "18c2f " })).not.toBe(k);
    // not a bare hash of the concatenation
    expect(k).not.toBe(await sha256Hex(utf8("message18c2f")));
  });

  it("validateTarget accepts a well-formed kind and a clean bounded value", () => {
    expect(validateTarget({ kind: "message", value: "18c2f" })).toEqual({ kind: "message", value: "18c2f" });
    expect(validateTarget({ kind: "a", value: "v".repeat(253) })).toEqual({ kind: "a", value: "v".repeat(253) });
    expect(validateTarget({ kind: "k" + "x".repeat(31), value: "x" })).toBeTruthy();
    expect(validateTarget({ kind: "test", value: "phone-check", extra: 1 })).toEqual({ kind: "test", value: "phone-check" });
  });

  it("a bad kind or a dirty or over-long value is invalid_request", () => {
    const bad: unknown[] = [
      null,
      "message",
      { kind: "Message", value: "x" },
      { kind: "1abc", value: "x" },
      { kind: "", value: "x" },
      { kind: "k" + "x".repeat(32), value: "x" },
      { kind: "a:b", value: "x" },
      { kind: "message", value: "" },
      { kind: "message", value: "v".repeat(254) },
      { kind: "message", value: "a‮b" },
      { kind: "message", value: "a\nb" },
      { kind: "message", value: "a\ud800" },
      { kind: "message", value: 7 },
      { kind: "message" },
    ];
    for (const t of bad) expect(() => validateTarget(t), JSON.stringify(t)).toThrow(INVALID);
  });
});

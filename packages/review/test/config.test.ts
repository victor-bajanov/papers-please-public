// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { loadApiKey, loadReviewModel } from "../src/config.js";

describe("REVIEW_MODEL loader", () => {
  it("accepts a plain identifier", () => {
    expect(loadReviewModel("test-model")).toEqual({ ok: true, value: "test-model" });
  });
  it.each([undefined, null, "", "   ", "PASTE_REVIEW_MODEL", "PASTE_", " test-model", "test model", 42, "a".repeat(129)])(
    "refuses %j",
    (v) => {
      expect(loadReviewModel(v)).toEqual({ ok: false });
    },
  );
});

describe("ANTHROPIC_API_KEY loader", () => {
  it("accepts a non-empty secret", () => {
    expect(loadApiKey("TEST_KEY_123")).toEqual({ ok: true, value: "TEST_KEY_123" });
  });
  it.each([undefined, "", "PASTE_ANTHROPIC_API_KEY", " k", "k\n", 1])("refuses %j", (v) => {
    expect(loadApiKey(v)).toEqual({ ok: false });
  });
});

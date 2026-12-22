// SPDX-License-Identifier: BUSL-1.1
// RS-02: the public-suffix list loads and answers inside workerd, where the approvals Worker runs it. The vectors and
// the pin are Node tests (psl.node.test.ts, psl-pin.node.test.ts): they read files from disk.
import { describe, expect, it } from "vitest";
import { publicSuffix, registrableDomain } from "../../src/psl";

describe("public-suffix list in workerd", () => {
  it("gives the site of a host and none for a public suffix", () => {
    expect(registrableDomain("www.example.com")).toBe("example.com");
    expect(registrableDomain("a.github.io")).toBe("a.github.io");
    expect(registrableDomain("github.io")).toBeUndefined();
    expect(publicSuffix("github.io")).toBe("github.io");
  });
});

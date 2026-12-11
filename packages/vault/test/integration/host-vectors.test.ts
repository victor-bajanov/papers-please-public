// SPDX-License-Identifier: BUSL-1.1
// The host-vector table inside the workerd integration pool, where the vault
// Worker runs (contract review I2): the same pinned answers as the Node twin
// (test/consumer/host-vectors.node.test.ts) and the contract's Node tests, so
// workerd's URL parser agrees with Node's on every vector.
import { describe, expect, it } from "vitest";
import { locatorMatches, normaliseHost } from "@papers-please/contract";
import { MATCH_VECTORS, NORMALISE_VECTORS, viaNormalised } from "../consumer/host-vectors";

describe("contract host vectors in workerd", () => {
  it("runs in workerd, not Node", () => {
    expect(typeof navigator !== "undefined" && navigator.userAgent).toBe("Cloudflare-Workers");
  });

  it("normaliseHost gives the pinned answer for every vector", () => {
    for (const [raw, want] of NORMALISE_VECTORS) expect(normaliseHost(raw), JSON.stringify(raw)).toBe(want);
  });

  it("locatorMatches gives the pinned answer for every vector", () => {
    for (const [locators, host, want] of MATCH_VECTORS) expect(locatorMatches(locators, host), `${JSON.stringify(locators)} ${host}`).toBe(want);
  });

  it("matchesNormalised, on hosts normalised once, gives the pinned answer for every vector", () => {
    for (const [locators, host, want] of MATCH_VECTORS) expect(viaNormalised(locators, host), `${JSON.stringify(locators)} ${host}`).toBe(want);
  });
});

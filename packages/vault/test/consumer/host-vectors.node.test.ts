// SPDX-License-Identifier: BUSL-1.1
// The host-vector table in Node (contract review I2); its twin runs in the
// workerd integration pool (test/integration/host-vectors.test.ts).
import { describe, expect, it } from "vitest";
import { locatorMatches, normaliseHost } from "@papers-please/contract";
import { MATCH_VECTORS, NORMALISE_VECTORS, viaNormalised } from "./host-vectors";

describe("contract host vectors in Node", () => {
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

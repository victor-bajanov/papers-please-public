// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { runtimeZones, standingZones } from "../../src/site/pages/approval-blocks";

describe("standingZones / runtimeZones (Mythos review nit 2)", () => {
  it("a runtime that answers supportedValuesOf with a non-array gives no runtime zones and the select still offers UTC", () => {
    const I = Intl as unknown as { supportedValuesOf: unknown };
    const original = I.supportedValuesOf;
    I.supportedValuesOf = () => ({ length: 1, 0: "Europe/Paris" });
    try {
      expect(runtimeZones()).toEqual([]);
      expect(standingZones()).toEqual(["UTC"]);
    } finally {
      I.supportedValuesOf = original;
    }
  });
});

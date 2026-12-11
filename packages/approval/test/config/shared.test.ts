// SPDX-License-Identifier: BUSL-1.1
/** The registry helpers every approvals registry parser shares (simplify A5). */
import { describe, expect, it } from "vitest";
import { parseRegistryJson } from "../../src/config/shared";
import { isDeploymentName } from "../../src/naming";

describe("config/shared", () => {
  it("parseRegistryJson: a plain object, or null for non-strings, bad JSON, non-objects and repeated keys", () => {
    expect(parseRegistryJson('{"a":{"b":1}}')).toEqual({ a: { b: 1 } });
    expect(parseRegistryJson("{}")).toEqual({});
    for (const bad of [undefined, 1, "", "{", "[]", "null", '"x"', '{"a":1,"a":2}', '{"a":{"b":1,"b":2}}']) {
      expect(parseRegistryJson(bad), String(bad)).toBeNull();
    }
  });

  it("isDeploymentName: lower-case, digits, '-' and '_', at most 64, not starting with '-' or '_'", () => {
    for (const ok of ["a", "gmail-test", "vault_dev", "0x", "a".repeat(64)]) expect(isDeploymentName(ok), ok).toBe(true);
    for (const bad of ["", "-a", "_a", "A", "a.b", "a:b", "a".repeat(65), 1, null]) expect(isDeploymentName(bad), String(bad)).toBe(false);
  });
});

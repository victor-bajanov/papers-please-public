// SPDX-License-Identifier: BUSL-1.1
import { VaultError } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { VAULT_REFUSAL_CODES, isVaultRefusal, vaultRefusal, vaultRefusalCodeOf } from "../../src/util/errors";

describe("util/errors", () => {
  it("the ConsumerApi refusal codes are exactly the four of plan section 5", () => {
    expect([...VAULT_REFUSAL_CODES]).toEqual(["invalid_request", "registry_mismatch", "contract_mismatch", "unavailable"]);
    expect(Object.isFrozen(VAULT_REFUSAL_CODES)).toBe(true);
  });

  it("a refusal is a plain Error whose message is the fixed string and nothing else", () => {
    for (const code of VAULT_REFUSAL_CODES) {
      const e = vaultRefusal(code);
      expect(e).toBeInstanceOf(Error);
      expect(e.message).toBe(`papers-please vault: ${code}`);
      expect(Object.keys(e)).toEqual([]);
      expect(e.cause).toBeUndefined();
    }
  });

  it("an unknown code at run time still gives a fixed string, never the input", () => {
    const e = vaultRefusal("secret-value-123" as never);
    expect(e.message).toBe("papers-please vault: unavailable");
  });

  it("isVaultRefusal recognises only exact refusals", () => {
    expect(isVaultRefusal(vaultRefusal("unavailable"))).toBe(true);
    expect(isVaultRefusal(vaultRefusal("unavailable"), "unavailable")).toBe(true);
    expect(isVaultRefusal(vaultRefusal("unavailable"), "invalid_request")).toBe(false);
    expect(isVaultRefusal(new Error("papers-please vault: unavailable x"))).toBe(false);
    expect(isVaultRefusal(new Error("papers-please: unavailable"))).toBe(false);
    expect(isVaultRefusal(new VaultError("unavailable"))).toBe(false);
    expect(isVaultRefusal("papers-please vault: unavailable")).toBe(false);
    expect(isVaultRefusal(null)).toBe(false);
  });

  it("vaultRefusalCodeOf gives a refusal's own code, and unavailable for anything else", () => {
    for (const code of VAULT_REFUSAL_CODES) expect(vaultRefusalCodeOf(vaultRefusal(code))).toBe(code);
    const typed = new TypeError("papers-please vault: invalid_request");
    const longer = new Error("papers-please vault: invalid_request extra");
    for (const e of [typed, longer, new VaultError("not_found"), new Error("x"), "papers-please vault: invalid_request", null, undefined]) {
      expect(vaultRefusalCodeOf(e)).toBe("unavailable");
    }
  });
});

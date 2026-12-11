// SPDX-License-Identifier: BUSL-1.1
// C7 (S1): the one retry predicate both release paths share. Only a real
// `VaultError` whose own data property `code` is exactly "unavailable"
// counts; everything else, however it is dressed, does not.
import { VAULT_ERROR_CODES, VaultError } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { isUnavailableVaultError } from "../../src/util/vault-error";

describe("isUnavailableVaultError", () => {
  it("is true for a VaultError whose own code is unavailable, with or without a retry hint", () => {
    expect(isUnavailableVaultError(new VaultError("unavailable"))).toBe(true);
    expect(isUnavailableVaultError(new VaultError("unavailable", 5))).toBe(true);
  });

  it("is false for every other contract code", () => {
    for (const code of VAULT_ERROR_CODES.filter((c) => c !== "unavailable")) {
      expect(isUnavailableVaultError(new VaultError(code)), code).toBe(false);
    }
  });

  it("is false for another code whose cause is an unavailable VaultError", () => {
    const e = new VaultError("throttled");
    Object.defineProperty(e, "cause", { value: new VaultError("unavailable") });
    expect(isUnavailableVaultError(e)).toBe(false);
  });

  it("is false for a VaultError whose own code is not exactly the string unavailable", () => {
    for (const value of ["UNAVAILABLE", "unavailable ", new String("unavailable"), undefined]) {
      const e = new VaultError("unavailable");
      Object.defineProperty(e, "code", { value });
      expect(isUnavailableVaultError(e), String(value)).toBe(false);
    }
  });

  it("is false for a plain Error carrying code unavailable", () => {
    const e = Object.assign(new Error("vault unavailable"), { code: "unavailable" });
    expect(isUnavailableVaultError(e)).toBe(false);
  });

  it("is false for a look-alike class named VaultError with an own code", () => {
    class LookAlike extends Error {
      readonly code = "unavailable";
      constructor() {
        super("papers-please vault: vault unavailable");
        this.name = "VaultError";
      }
    }
    Object.defineProperty(LookAlike, "name", { value: "VaultError" });
    expect(isUnavailableVaultError(new LookAlike())).toBe(false);
    expect(isUnavailableVaultError({ name: "VaultError", code: "unavailable" })).toBe(false);
  });

  it("is false for a VaultError-prototype object whose code is inherited", () => {
    const parent = Object.create(VaultError.prototype, { code: { value: "unavailable" } }) as object;
    const child = Object.create(parent) as unknown;
    expect(child instanceof VaultError).toBe(true);
    expect((child as { code: unknown }).code).toBe("unavailable");
    expect(isUnavailableVaultError(child)).toBe(false);
  });

  it("is false for an accessor code, and never calls the getter", () => {
    let calls = 0;
    const e = new VaultError("unavailable");
    Object.defineProperty(e, "code", {
      get() {
        calls++;
        return "unavailable";
      },
    });
    expect(isUnavailableVaultError(e)).toBe(false);
    expect(calls).toBe(0);
  });

  it("is false for a thrown string, null, undefined, a number and a bare object", () => {
    for (const v of ["unavailable", null, undefined, 0, { code: "unavailable" }]) {
      expect(isUnavailableVaultError(v), String(v)).toBe(false);
    }
  });

  it("is false, without throwing, for a Proxy whose traps throw", () => {
    const trap = (): never => {
      throw new Error("trap");
    };
    const allTraps = new Proxy(new VaultError("unavailable"), { getPrototypeOf: trap, getOwnPropertyDescriptor: trap, get: trap });
    expect(() => isUnavailableVaultError(allTraps)).not.toThrow();
    expect(isUnavailableVaultError(allTraps)).toBe(false);
    // the prototype check passes, the own-property read throws
    const descriptorOnly = new Proxy(new VaultError("unavailable"), { getOwnPropertyDescriptor: trap, get: trap });
    expect(descriptorOnly instanceof VaultError).toBe(true);
    expect(isUnavailableVaultError(descriptorOnly)).toBe(false);
  });
});

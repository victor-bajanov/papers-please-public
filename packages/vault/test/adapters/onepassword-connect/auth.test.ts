// SPDX-License-Identifier: BUSL-1.1
// The Connect token name per slot (Q31, Q35) and the bearer token read through the secret port (Q34).
import { VaultError } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { bearerToken, secretNameFor } from "../../../src/adapters/onepassword-connect/auth";

describe("adapters/onepassword-connect/auth", () => {
  it("secretNameFor names OP_TOKEN_<SLOT upper-cased>", () => {
    expect(secretNameFor("u1")).toBe("OP_TOKEN_U1");
    expect(secretNameFor("abc123")).toBe("OP_TOKEN_ABC123");
  });

  it("a slot outside ^[a-z0-9]{1,16}$ names nothing (it throws auth_failed)", () => {
    for (const slot of ["", "U1", "a_b", "a-b", "a".repeat(17), "../x", "u1\n"]) {
      expect(() => secretNameFor(slot)).toThrow(VaultError);
    }
  });

  it("bearerToken asks the port for exactly the slot's name and returns its value", () => {
    const asked: string[] = [];
    expect(bearerToken("u1", (n) => (asked.push(n), "tok-u1-value"))).toBe("tok-u1-value");
    expect(asked).toEqual(["OP_TOKEN_U1"]);
  });

  it("a missing, empty or non-header-safe secret is auth_failed and the error never carries it", () => {
    for (const v of [undefined, "", "has space", "line\nbreak", "tab\there", "café", 7 as unknown as string]) {
      let err: unknown;
      try {
        bearerToken("u1", () => v);
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(VaultError);
      expect((err as VaultError).code).toBe("auth_failed");
      if (typeof v === "string" && v !== "") expect(`${(err as Error).message}${JSON.stringify(err)}`).not.toContain(v);
    }
  });

  it("a port that throws is auth_failed, without its message", () => {
    let err: unknown;
    try {
      bearerToken("u1", () => {
        throw new Error("port exploded with tok-secret");
      });
    } catch (e) {
      err = e;
    }
    expect((err as VaultError).code).toBe("auth_failed");
    expect((err as Error).message).not.toContain("tok-secret");
  });
});

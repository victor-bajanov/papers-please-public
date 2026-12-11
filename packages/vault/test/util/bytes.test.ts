// SPDX-License-Identifier: BUSL-1.1
import { approvalRef } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { sha256Hex, utf8, utf8ByteLength } from "../../src/util/bytes";

describe("util/bytes", () => {
  it("sha256Hex is lower-case hex SHA-256 over the concatenated parts (WebCrypto)", async () => {
    expect(await sha256Hex(utf8("abc"))).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(await sha256Hex(utf8("a"), utf8("bc"))).toBe(await sha256Hex(utf8("abc")));
    expect(await sha256Hex()).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    // two lower-case digits per byte, leading zeros kept
    expect(await sha256Hex(utf8("5"))).toMatch(/^[0-9a-f]{64}$/);
  });

  it("the audit ref is the contract's approvalRef: the first 12 hex of SHA-256 of the UTF-8 string, as the vault's own ref12 was", async () => {
    expect(await approvalRef("abc")).toBe("ba7816bf8f01");
    for (const x of ["", "abc", "bücher", "alice@example.com", "😀", "\ud800", "a\udc00b", "x".repeat(1000)]) {
      expect(await approvalRef(x), JSON.stringify(x)).toBe((await sha256Hex(utf8(x))).slice(0, 12));
    }
  });

  it("utf8ByteLength counts UTF-8 bytes", () => {
    expect(utf8ByteLength("a")).toBe(1);
    expect(utf8ByteLength("é")).toBe(2);
    expect(utf8ByteLength("日")).toBe(3);
    expect(utf8ByteLength("😀")).toBe(4);
    expect(utf8ByteLength("")).toBe(0);
  });
});

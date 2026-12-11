// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { hexOf, utf8 } from "../../src/util/bytes";
import { hmacSha256, importStateKey, lp, opt, ref12, ref12Sync, sha256, sha256Hex, sha256HexSync, sha256Sync, u32 } from "../../src/util/lp";

describe("lp", () => {
  it("lp is 4-byte big-endian length then bytes", () => {
    expect([...lp("ab")]).toEqual([0, 0, 0, 2, 0x61, 0x62]);
    expect([...lp("")]).toEqual([0, 0, 0, 0]);
    // UTF-8 bytes, not UTF-16 units: "é" is two bytes
    expect([...lp("é")]).toEqual([0, 0, 0, 2, 0xc3, 0xa9]);
    expect([...lp(new Uint8Array(300))].slice(0, 4)).toEqual([0, 0, 1, 44]);
    expect([...u32(0x01020304)]).toEqual([1, 2, 3, 4]);
    expect(() => u32(-1)).toThrow("papers-please: invalid_request");
    expect(() => u32(2 ** 32)).toThrow("papers-please: invalid_request");
    expect(() => u32(1.5)).toThrow("papers-please: invalid_request");
  });

  it("opt is 0x00 when absent, else 0x01 then lp", () => {
    expect([...opt(undefined)]).toEqual([0]);
    expect([...opt("")]).toEqual([1, 0, 0, 0, 0]);
    expect([...opt("a")]).toEqual([1, 0, 0, 0, 1, 0x61]);
  });

  it("('ab','c') and ('a','bc') encode differently", async () => {
    const x = await sha256Hex(lp("ab"), lp("c"));
    const y = await sha256Hex(lp("a"), lp("bc"));
    expect(x).not.toBe(y);
    expect(x).toMatch(/^[0-9a-f]{64}$/);
  });

  it("sha256 hashes the concatenation of its parts", async () => {
    // SHA-256("abc"), FIPS 180-2 B.1
    const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    expect(await sha256Hex(utf8("abc"))).toBe(want);
    expect(await sha256Hex(utf8("a"), utf8("bc"))).toBe(want);
    expect(hexOf(await sha256(utf8("abc")))).toBe(want);
  });

  it("hmacSha256 matches RFC 4231 test case 2", async () => {
    const mac = await hmacSha256(utf8("Jefe"), utf8("what do ya want for nothing?"));
    expect(hexOf(mac)).toBe("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
  });

  it("ref12 is 12 lower-case hex", async () => {
    const r = await ref12("approval-id");
    expect(r).toMatch(/^[0-9a-f]{12}$/);
    expect(r).toBe((await sha256Hex(utf8("approval-id"))).slice(0, 12));
    expect(await ref12("approval-id")).toBe(r);
    expect(await ref12("approval-ie")).not.toBe(r);
  });

  it("ref12Sync equals ref12, computed synchronously (simplify A3)", async () => {
    for (const x of ["approval-id", "", "grant-\u00e9", "x".repeat(200)]) {
      expect(ref12Sync(x)).toBe(await ref12(x));
    }
  });

  it("sha256Sync equals WebCrypto's digest across block boundaries, as a fresh 32-byte array (S2-c)", async () => {
    for (const n of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000]) {
      const bytes = crypto.getRandomValues(new Uint8Array(n));
      const want = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
      const got = sha256Sync(bytes);
      expect(got, `length ${n}`).toBeInstanceOf(Uint8Array);
      expect([...got], `length ${n}`).toStrictEqual([...want]);
      expect(got.byteLength).toBe(32);
      expect(got.buffer.byteLength).toBe(32);
      expect(sha256HexSync(bytes)).toBe(hexOf(want));
    }
    expect(hexOf(sha256Sync(utf8("abc")))).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(sha256Sync(utf8("abc"))).not.toBe(sha256Sync(utf8("abc")));
  });
});

describe("importStateKey (APPROVAL_STATE_KEY, S3-b reuse-1)", () => {
  const b64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
  const seq = (n: number): Uint8Array => Uint8Array.from({ length: n }, (_, i) => (i * 7 + 3) & 0xff);

  it("is null for a missing, non-string, empty, non-base64 or short key", async () => {
    const k31 = b64(seq(31));
    expect(k31.endsWith("=")).toBe(true);
    const bad: unknown[] = [
      undefined,
      null,
      32,
      seq(32),
      "",
      "not base64!",
      b64(seq(32)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") + "-_",
      ` ${b64(seq(32))}`,
      k31,
      k31.replace(/=+$/, ""),
    ];
    for (const raw of bad) expect(await importStateKey(raw), String(raw)).toBeNull();
  });

  it("a 32-byte key imports as a non-extractable sign-only HMAC key that matches WebCrypto on a fixed vector", async () => {
    const bytes = seq(32);
    const key = await importStateKey(b64(bytes));
    expect(key).not.toBeNull();
    expect(key!.extractable).toBe(false);
    expect(key!.usages).toEqual(["sign"]);
    expect(key!.algorithm).toMatchObject({ name: "HMAC", hash: { name: "SHA-256" } });
    const ref = await crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const data = utf8("papers-please state key vector");
    const want = new Uint8Array(await crypto.subtle.sign("HMAC", ref, data));
    expect(hexOf(await hmacSha256(key!, data))).toBe(hexOf(want));
  });
});

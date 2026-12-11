// SPDX-License-Identifier: BUSL-1.1
import { b64urlEncode, hex } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import {
  b64url,
  b64urlDecode,
  concatBytes,
  constantTimeEqual,
  constantTimeEqualString,
  hexOf,
  utf8,
  utf8Decode,
} from "../../src/util/bytes";

describe("bytes", () => {
  it("base64url round-trips without padding and uses - and _", () => {
    const bytes = Uint8Array.of(0xfb, 0xff, 0xbf, 0x00, 0x01);
    const s = b64url(bytes);
    expect(s).toBe("-_-_AAE");
    expect([...b64urlDecode(s)]).toEqual([...bytes]);
    expect(b64url(new Uint8Array(0))).toBe("");
    for (let n = 0; n < 40; n++) {
      const b = crypto.getRandomValues(new Uint8Array(n));
      expect([...b64urlDecode(b64url(b))]).toEqual([...b]);
    }
  });

  it("base64url decode refuses padding, standard alphabet and bad lengths", () => {
    for (const bad of ["AA==", "+/", "A", "AB C", "AB\n", "AB.C"]) {
      expect(() => b64urlDecode(bad), bad).toThrow("papers-please: invalid_request");
    }
  });

  it("utf8 encodes and decodes, refusing invalid UTF-8 on decode", () => {
    expect([...utf8("é")]).toEqual([0xc3, 0xa9]);
    expect(utf8Decode(Uint8Array.of(0xc3, 0xa9))).toBe("é");
    expect(() => utf8Decode(Uint8Array.of(0xff))).toThrow("papers-please: invalid_request");
  });

  it("concat joins in order", () => {
    expect([...concatBytes(Uint8Array.of(1), new Uint8Array(0), Uint8Array.of(2, 3))]).toEqual([1, 2, 3]);
    expect(concatBytes().length).toBe(0);
  });

  it("hexOf is lower-case two digits per byte", () => {
    expect(hexOf(Uint8Array.of(0, 15, 255))).toBe("000fff");
  });

  it("constant-time compare is equality, including length", () => {
    expect(constantTimeEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 2))).toBe(true);
    expect(constantTimeEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 3))).toBe(false);
    expect(constantTimeEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 2, 0))).toBe(false);
    expect(constantTimeEqual(new Uint8Array(0), new Uint8Array(0))).toBe(true);
    expect(constantTimeEqualString("abc", "abc")).toBe(true);
    expect(constantTimeEqualString("abc", "abd")).toBe(false);
    expect(constantTimeEqualString("abc", "ab")).toBe(false);
    expect(constantTimeEqualString("é", "è")).toBe(false);
  });

  it("constant-time string compare never equates strings that differ only in lone surrogates", () => {
    expect(constantTimeEqualString("\uD800", "\uD801")).toBe(false);
    expect(constantTimeEqualString("a\uFFFD", "a\uDC00")).toBe(false);
    expect(constantTimeEqualString("\uDC00", "\uDC00")).toBe(true);
    expect(constantTimeEqualString("😀", "😀")).toBe(true);
    expect(constantTimeEqualString("😀", "\uD83D\uDE01")).toBe(false);
  });
});

describe("b64url and hexOf against the contract's encoders (S13-c characterisation)", () => {
  /** Deterministic pseudo-random bytes (xorshift32), so every run checks the same inputs. */
  function bytesOf(n: number, seed: number): Uint8Array {
    const out = new Uint8Array(n);
    let x = seed >>> 0 || 1;
    for (let i = 0; i < n; i++) {
      x ^= x << 13;
      x >>>= 0;
      x ^= x >>> 17;
      x ^= x << 5;
      x >>>= 0;
      out[i] = x & 0xff;
    }
    return out;
  }

  it("fixed vectors", () => {
    expect(b64url(Uint8Array.of(0xfb, 0xff))).toBe("-_8");
    expect(b64url(new Uint8Array(0))).toBe("");
    expect(b64url(Uint8Array.of(0, 0, 0))).toBe("AAAA");
    expect(b64url(Uint8Array.of(0xff))).toBe("_w");
    expect(hexOf(Uint8Array.of(0, 15, 255))).toBe("000fff");
    expect(hexOf(new Uint8Array(0))).toBe("");
  });

  it("agree with b64urlEncode and hex on every length 0..70 and on both sides of the old 0x8000 chunk edge", () => {
    const lengths = [...Array.from({ length: 71 }, (_, i) => i), 0x7fff, 0x8000, 0x8001, 0x10001];
    for (const n of lengths) {
      const b = bytesOf(n, n + 1);
      expect(b64url(b), `b64url length ${n}`).toBe(b64urlEncode(b));
      expect(hexOf(b), `hexOf length ${n}`).toBe(hex(b));
    }
  });
});

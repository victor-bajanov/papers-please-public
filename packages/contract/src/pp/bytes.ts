// SPDX-License-Identifier: Apache-2.0
/**
 * Byte primitives of the `pp` protocol (clients/pp/PROTOCOL.md §1, §2):
 * `U32`, `U64`, `LP`, `OPT`, SHA-256, lower-case hex, and canonical base64url
 * and base64. `U32`, `LP` and `OPT` are exactly those of `../display.ts`;
 * `U64` is new. WebCrypto and BigInt only; no dependency, no Node API.
 *
 * Every refusal throws `papers-please: invalid_request` (fixed text, never
 * the input). The decoders return `null` instead of throwing, because they
 * read untrusted request text.
 */

/** A high surrogate not followed by a low one, or a low surrogate not preceded by a high one. */
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

const encoder = new TextEncoder();

export function invalid(): Error {
  return new Error("papers-please: invalid_request");
}

/** Whether `s` is a string with no lone surrogate (so it is a sequence of Unicode scalar values). */
export function isWellFormed(s: unknown): s is string {
  return typeof s === "string" && !LONE_SURROGATE.test(s);
}

/** The UTF-8 bytes of `s`. Throws on a lone surrogate, which would otherwise encode as U+FFFD. */
export function utf8(s: string): Uint8Array {
  if (!isWellFormed(s)) throw invalid();
  return encoder.encode(s);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  let size = 0;
  for (const p of parts) size += p.length;
  const out = new Uint8Array(size);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** `U32(n)`: 4 bytes, big-endian, 0 ≤ n ≤ 2^32 − 1. */
export function u32(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw invalid();
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}

/** `U64(n)`: 8 bytes, big-endian, 0 ≤ n ≤ 2^64 − 1. */
export function u64(n: bigint): Uint8Array {
  if (typeof n !== "bigint" || n < 0n || n > 0xffffffffffffffffn) throw invalid();
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, false);
  return b;
}

/** `LP(x) = U32(len(x)) ‖ x`: a string is its UTF-8 bytes, a byte string is used as is. */
export function lp(x: string | Uint8Array): Uint8Array {
  const b = typeof x === "string" ? utf8(x) : x;
  if (!(b instanceof Uint8Array)) throw invalid();
  return concat(u32(b.length), b);
}

/** `OPT(x)`: `0x00` when absent, `0x01 ‖ LP(x)` when present (an empty string is present). */
export function opt(x: string | Uint8Array | undefined): Uint8Array {
  if (x === undefined) return Uint8Array.of(0);
  return concat(Uint8Array.of(1), lp(x));
}

/** SHA-256 of `b`. */
export async function sha256(b: Uint8Array): Promise<Uint8Array> {
  // A copy, so the argument's buffer type never matters to WebCrypto.
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(b)));
}

/** Lower-case hexadecimal. */
export function hex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/** Byte order of the UTF-8 encodings of `a` and `b` (PROTOCOL.md §1): negative, zero or positive. */
export function compareUtf8(a: string, b: string): number {
  const x = utf8(a);
  const y = utf8(b);
  const n = Math.min(x.length, y.length);
  for (let i = 0; i < n; i++) if (x[i] !== y[i]) return x[i]! - y[i]!;
  return x.length - y.length;
}

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function encode64(b: Uint8Array, alphabet: string, pad: boolean): string {
  let out = "";
  let i = 0;
  for (; i + 3 <= b.length; i += 3) {
    const n = (b[i]! << 16) | (b[i + 1]! << 8) | b[i + 2]!;
    out += alphabet[n >> 18]! + alphabet[(n >> 12) & 63]! + alphabet[(n >> 6) & 63]! + alphabet[n & 63]!;
  }
  const rest = b.length - i;
  if (rest === 1) {
    const n = b[i]! << 16;
    out += alphabet[n >> 18]! + alphabet[(n >> 12) & 63]! + (pad ? "==" : "");
  } else if (rest === 2) {
    const n = (b[i]! << 16) | (b[i + 1]! << 8);
    out += alphabet[n >> 18]! + alphabet[(n >> 12) & 63]! + alphabet[(n >> 6) & 63]! + (pad ? "=" : "");
  }
  return out;
}

/** Decodes unpadded text over `alphabet`; `null` for a foreign character or length 1 mod 4. */
function decode64(s: string, alphabet: string): Uint8Array | null {
  if (s.length % 4 === 1) return null;
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let acc = 0;
  let bits = 0;
  let at = 0;
  for (let i = 0; i < s.length; i++) {
    const v = alphabet.indexOf(s[i]!);
    if (v < 0) return null;
    acc = ((acc << 6) | v) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[at++] = (acc >> bits) & 0xff;
    }
  }
  return out;
}

/** base64url without padding (RFC 4648 §5). */
export function b64urlEncode(b: Uint8Array): string {
  return encode64(b, B64URL, false);
}

/**
 * Canonical unpadded base64url: `null` for padding, a character outside the
 * alphabet, or non-canonical trailing bits (decoding then encoding must give
 * the same text).
 */
export function b64urlDecode(s: string): Uint8Array | null {
  if (typeof s !== "string") return null;
  const b = decode64(s, B64URL);
  if (b === null || b64urlEncode(b) !== s) return null;
  return b;
}

/** Standard base64 with padding (RFC 4648 §4), for `Content-Digest` and `Signature`. */
export function b64Encode(b: Uint8Array): string {
  return encode64(b, B64, true);
}

/** Canonical padded standard base64, or `null`. */
export function b64Decode(s: string): Uint8Array | null {
  if (typeof s !== "string" || s.length % 4 !== 0) return null;
  const body = s.endsWith("==") ? s.slice(0, -2) : s.endsWith("=") ? s.slice(0, -1) : s;
  const b = decode64(body, B64);
  if (b === null || b64Encode(b) !== s) return null;
  return b;
}

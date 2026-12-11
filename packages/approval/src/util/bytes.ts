// SPDX-License-Identifier: BUSL-1.1
/** Byte helpers: base64url, UTF-8, concatenation, hex and constant-time comparison. */
import { refusal } from "./errors";

const B64URL = /^[A-Za-z0-9_-]*$/;

/** Unpadded base64url (RFC 4648 §5): the contract's encoder. */
export { b64urlEncode as b64url } from "@papers-please/contract";

/** Decodes unpadded base64url; anything else throws `invalid_request`. */
export function b64urlDecode(s: string): Uint8Array<ArrayBuffer> {
  if (typeof s !== "string" || !B64URL.test(s) || s.length % 4 === 1) throw refusal("invalid_request");
  const std = s.replace(/-/g, "+").replace(/_/g, "/");
  let bin: string;
  try {
    bin = atob(std + "=".repeat((4 - (std.length % 4)) % 4));
  } catch {
    throw refusal("invalid_request");
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** UTF-8 bytes of `s` (a lone surrogate becomes U+FFFD). */
export function utf8(s: string): Uint8Array<ArrayBuffer> {
  return encoder.encode(s) as Uint8Array<ArrayBuffer>;
}

/** Strict UTF-8 decode (a BOM is kept); invalid input throws `invalid_request`. */
export function utf8Decode(bytes: Uint8Array): string {
  try {
    return decoder.decode(bytes);
  } catch {
    throw refusal("invalid_request");
  }
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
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

/** Lower-case hex, two digits per byte: the contract's encoder. */
export { hex as hexOf } from "@papers-please/contract";

/**
 * Equality whose running time depends only on the lengths. A length
 * difference is not hidden (lengths of the values compared here are public).
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/**
 * Equality of two strings over their UTF-16 code units, in time that depends
 * only on the lengths. Comparing code units (not UTF-8) keeps strings that
 * differ only in lone surrogates distinct; UTF-8 would map each to U+FFFD.
 */
export function constantTimeEqualString(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

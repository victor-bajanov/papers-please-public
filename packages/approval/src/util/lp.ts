// SPDX-License-Identifier: BUSL-1.1
/**
 * Length-prefixed canonical encodings (Q10) and the WebCrypto digests over
 * them. `LP(x)` is a 4-byte big-endian length then the bytes (UTF-8 for a
 * string); `OPT(x)` is 0x00 when absent or 0x01 ‖ LP(x). The same encoding
 * the contract's display digest uses (Q9). Also a synchronous SHA-256 for
 * callers inside a `transactionSync` (the tenant audit chain, grant refs).
 */
import { concatBytes, hexOf, utf8 } from "./bytes";
import { refusal } from "./errors";

/** 4-byte big-endian unsigned integer; anything outside 0..2^32-1 throws `invalid_request`. */
export function u32(n: number): Uint8Array<ArrayBuffer> {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw refusal("invalid_request");
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}

/** LP(x): u32(byte length) ‖ bytes; a string is encoded as UTF-8. */
export function lp(x: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof x !== "string" && !(x instanceof Uint8Array)) throw refusal("invalid_request");
  const bytes = typeof x === "string" ? utf8(x) : x;
  return concatBytes(u32(bytes.length), bytes);
}

/** OPT(x): 0x00 when `x` is undefined, else 0x01 ‖ LP(x). */
export function opt(x: string | Uint8Array | undefined): Uint8Array<ArrayBuffer> {
  return x === undefined ? Uint8Array.of(0) : concatBytes(Uint8Array.of(1), lp(x));
}

/** SHA-256 of the concatenation of `parts`. */
export async function sha256(...parts: Uint8Array[]): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", concatBytes(...parts)));
}

/** Lower-case hex SHA-256 of the concatenation of `parts`. */
export async function sha256Hex(...parts: Uint8Array[]): Promise<string> {
  return hexOf(await sha256(...parts));
}

/** HMAC-SHA-256 of `data` under raw key bytes (or an imported HMAC key). */
export async function hmacSha256(key: Uint8Array | CryptoKey, data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const k =
    key instanceof Uint8Array
      ? await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
      : key;
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}

/** Standard base64 (the encoding of APPROVAL_STATE_KEY). */
const STD_B64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * The HMAC key of an `APPROVAL_STATE_KEY` value (CSRF tokens, link codes):
 * a string of standard base64 that decodes to at least 32 bytes, imported
 * non-extractable for `sign` only. `null` for anything else, and when the
 * import fails. No cache here: callers memoise on the raw value if they wish.
 */
export async function importStateKey(raw: unknown): Promise<CryptoKey | null> {
  if (typeof raw !== "string" || !STD_B64.test(raw)) return null;
  try {
    const bytes = Uint8Array.from(atob(raw), (c) => c.charCodeAt(0));
    if (bytes.length < 32) return null;
    return await crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  } catch {
    return null;
  }
}

/** The 12-hex reference of an id for logs: hex(SHA-256(UTF-8 x))[0..12] (§6 "Audit"). */
export async function ref12(x: string): Promise<string> {
  return (await sha256Hex(utf8(x))).slice(0, 12);
}

/** `ref12(x)`, computed synchronously (for callers inside a `transactionSync`, e.g. grant refs). */
export function ref12Sync(x: string): string {
  return sha256HexSync(utf8(x)).slice(0, 12);
}

// ---------------------------------------------------------------------------
// Synchronous SHA-256 (FIPS 180-4). Checked against WebCrypto in the tests.

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
  0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
  0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Lower-case hex SHA-256 of `data`, computed synchronously. */
export function sha256HexSync(data: Uint8Array): string {
  return hexOf(sha256Sync(data));
}

/** SHA-256 of `data` as a fresh 32-byte array, computed synchronously. */
export function sha256Sync(data: Uint8Array): Uint8Array {
  const bitLen = data.length * 8;
  const padded = new Uint8Array((((data.length + 9 + 63) >> 6) << 6) >>> 0);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padded.length - 4, bitLen >>> 0, false);
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15]!;
      const b = w[i - 2]!;
      const s0 = rotr(a, 7) ^ rotr(a, 18) ^ (a >>> 3);
      const s1 = rotr(b, 17) ^ rotr(b, 19) ^ (b >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = [h[0]!, h[1]!, h[2]!, h[3]!, h[4]!, h[5]!, h[6]!, h[7]!];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i]! + w[i]!) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0]! + a) >>> 0;
    h[1] = (h[1]! + b) >>> 0;
    h[2] = (h[2]! + c) >>> 0;
    h[3] = (h[3]! + d) >>> 0;
    h[4] = (h[4]! + e) >>> 0;
    h[5] = (h[5]! + f) >>> 0;
    h[6] = (h[6]! + g) >>> 0;
    h[7] = (h[7]! + hh) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i]!, false);
  return out;
}

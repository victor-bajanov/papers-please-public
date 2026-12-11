// SPDX-License-Identifier: Apache-2.0
// PROVISIONAL (phase 4a): byte primitives of clients/pp/PROTOCOL.md §2.
// LP, OPT and U32 are exactly packages/contract/src/display.ts; U64 is new.

const te = new TextEncoder();
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

export function utf8(s) {
  if (typeof s !== "string" || LONE_SURROGATE.test(s)) throw new Error("not a well-formed string");
  return te.encode(s);
}

export function concat(...parts) {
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

export function u32(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Error("u32 out of range");
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}

export function u64(n) {
  const v = BigInt(n);
  if (v < 0n || v > 0xffffffffffffffffn) throw new Error("u64 out of range");
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, false);
  return b;
}

/** LP(x): U32(byte length) ‖ bytes. A string is its UTF-8 bytes. */
export function lp(x) {
  const b = typeof x === "string" ? utf8(x) : x;
  if (!(b instanceof Uint8Array)) throw new Error("lp: string or bytes");
  return concat(u32(b.length), b);
}

/** OPT(x): 0x00 when absent (undefined or null), else 0x01 ‖ LP(x). */
export function opt(x) {
  if (x === undefined || x === null) return Uint8Array.of(0);
  return concat(Uint8Array.of(1), lp(x));
}

export function hex(b) {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

export function fromHex(s) {
  if (typeof s !== "string" || s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) throw new Error("bad hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function b64(b) {
  return Buffer.from(b).toString("base64");
}

/** base64url without padding (RFC 4648 §5). */
export function b64url(b) {
  return Buffer.from(b).toString("base64url");
}

/** Strict base64url without padding: refuses padding, other alphabets and non-canonical trailing bits. */
export function fromB64url(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error("bad base64url");
  const b = new Uint8Array(Buffer.from(s, "base64url"));
  if (b64url(b) !== s) throw new Error("non-canonical base64url");
  return b;
}

/** Strict standard base64 with padding. */
export function fromB64(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) throw new Error("bad base64");
  const b = new Uint8Array(Buffer.from(s, "base64"));
  if (b64(b) !== s) throw new Error("non-canonical base64");
  return b;
}

export async function sha256(b) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", b));
}

export async function hmacSha256(key, data) {
  // WebCrypto refuses a zero-length HMAC key. HMAC pads a short key with
  // zeros to the 64-byte block, so 32 zero bytes is the same key (RFC 2104 §2).
  const k = key.length === 0 ? new Uint8Array(32) : key;
  const ck = await crypto.subtle.importKey("raw", k, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", ck, data));
}

export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

// SPDX-License-Identifier: Apache-2.0
/**
 * SSH public key blobs and their fingerprints. The key types a sign request
 * may name (D2: `ssh-ed25519`, OpenSSH's composite `ssh-mldsa44-ed25519`) and
 * the host key types a session bind may carry (SB12: Ed25519, ECDSA over
 * P-256, P-384 and P-521, RSA of 2048 to 8192 bits). Anything else, `sk-`
 * types and certificates included, is `null`.
 *
 *   ssh-ed25519          string type ‖ string key(32)                        RFC 8709 §4
 *   ssh-mldsa44-ed25519  string type ‖ string (ML-DSA-44 pk(1312) ‖ Ed25519 pk(32))   OpenSSH ssh-mldsa-eddsa.c
 *   ecdsa-sha2-<id>      string type ‖ string id ‖ string Q (0x04 ‖ X ‖ Y, on the curve)   RFC 5656 §3.1
 *   ssh-rsa              string type ‖ mpint e ‖ mpint n                       RFC 4253 §6.6
 *
 * Parsers never throw. Fingerprints are OpenSSH's default form:
 * `SHA256:` ‖ unpadded standard base64 of SHA-256(blob).
 */
import { b64Encode, invalid, sha256 } from "../pp/bytes.js";
import { toBigInt } from "../pp/point.js";
import { SIGN_LIMITS } from "./limits.js";
import { SshReader } from "./wire.js";

export const ED25519_PUBLIC = 32;
export const MLDSA44_PUBLIC = 1312;

export type EcdsaKeyType = "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521";

export type SshPublicKey =
  | { readonly type: "ssh-ed25519"; readonly key: Uint8Array }
  | { readonly type: "ssh-mldsa44-ed25519"; readonly mldsa: Uint8Array; readonly ed25519: Uint8Array }
  | { readonly type: EcdsaKeyType; readonly curve: "P-256" | "P-384" | "P-521"; readonly point: Uint8Array }
  | { readonly type: "ssh-rsa"; readonly e: Uint8Array; readonly n: Uint8Array; readonly bits: number };

/** The curve of each ECDSA key type: WebCrypto's name, OpenSSH's identifier, coordinate size, field prime, b and order. */
export const ECDSA_CURVES = Object.freeze({
  "ecdsa-sha2-nistp256": Object.freeze({
    curve: "P-256",
    id: "nistp256",
    size: 32,
    hash: "SHA-256",
    p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
    b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
    n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  }),
  "ecdsa-sha2-nistp384": Object.freeze({
    curve: "P-384",
    id: "nistp384",
    size: 48,
    hash: "SHA-384",
    p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
    b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
    n: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
  }),
  "ecdsa-sha2-nistp521": Object.freeze({
    curve: "P-521",
    id: "nistp521",
    size: 66,
    hash: "SHA-512",
    p: (1n << 521n) - 1n,
    b: 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00n,
    n: 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n,
  }),
} as const);

/**
 * The magnitude of a canonical, positive RFC 4251 mpint (a fresh copy), or
 * `null` for zero, a negative value, or a superfluous leading zero byte.
 */
export function mpintMagnitude(m: Uint8Array): Uint8Array | null {
  if (m.length === 0) return null;
  if (m[0]! & 0x80) return null;
  if (m[0] === 0) {
    if (m.length === 1 || !(m[1]! & 0x80)) return null;
    return m.slice(1);
  }
  return m.slice();
}

function bitLength(mag: Uint8Array): number {
  return mag.length === 0 ? 0 : (mag.length - 1) * 8 + (32 - Math.clz32(mag[0]!));
}

function onCurve(point: Uint8Array, c: { size: number; p: bigint; b: bigint }): boolean {
  if (point.length !== 1 + 2 * c.size || point[0] !== 0x04) return false;
  const x = toBigInt(point.subarray(1, 1 + c.size));
  const y = toBigInt(point.subarray(1 + c.size));
  if (x >= c.p || y >= c.p) return false;
  const lhs = (y * y) % c.p;
  const rhs = (((x * x * x - 3n * x + c.b) % c.p) + c.p) % c.p;
  return lhs === rhs;
}

function parse(bytes: Uint8Array): SshPublicKey | null {
  const r = new SshReader(bytes);
  const type = r.name(SIGN_LIMITS.algorithmName);
  if (type === null) return null;
  let key: SshPublicKey | null = null;
  if (type === "ssh-ed25519") {
    const k = r.string(ED25519_PUBLIC);
    if (k === null || k.length !== ED25519_PUBLIC) return null;
    key = Object.freeze({ type, key: k });
  } else if (type === "ssh-mldsa44-ed25519") {
    const k = r.string(MLDSA44_PUBLIC + ED25519_PUBLIC);
    if (k === null || k.length !== MLDSA44_PUBLIC + ED25519_PUBLIC) return null;
    key = Object.freeze({ type, mldsa: k.slice(0, MLDSA44_PUBLIC), ed25519: k.slice(MLDSA44_PUBLIC) });
  } else if (type === "ecdsa-sha2-nistp256" || type === "ecdsa-sha2-nistp384" || type === "ecdsa-sha2-nistp521") {
    const c = ECDSA_CURVES[type];
    const id = r.name(16);
    if (id !== c.id) return null;
    const point = r.string(1 + 2 * c.size);
    if (point === null || !onCurve(point, c)) return null;
    key = Object.freeze({ type, curve: c.curve, point });
  } else if (type === "ssh-rsa") {
    const eRaw = r.string(8);
    const nRaw = r.string(SIGN_LIMITS.rsaMaxBits / 8 + 1);
    if (eRaw === null || nRaw === null) return null;
    const e = mpintMagnitude(eRaw);
    const n = mpintMagnitude(nRaw);
    if (e === null || n === null) return null;
    // e odd, at least 3, at most 32 bits (WebCrypto's accepted range everywhere)
    if (e.length > 4 || !(e[e.length - 1]! & 1) || (e.length === 1 && e[0]! < 3)) return null;
    const bits = bitLength(n);
    if (bits < SIGN_LIMITS.rsaMinBits || bits > SIGN_LIMITS.rsaMaxBits || !(n[n.length - 1]! & 1)) return null;
    key = Object.freeze({ type, e, n, bits });
  } else {
    return null;
  }
  return r.done() ? key : null;
}

/**
 * The key a public key blob holds, for the types above only, or `null`
 * (unknown, `sk-` or certificate type, wrong sizes, a point off the curve,
 * an RSA modulus outside 2048..8192 bits, trailing bytes). Never throws.
 */
export function parsePublicKeyBlob(bytes: Uint8Array): SshPublicKey | null {
  try {
    if (!(bytes instanceof Uint8Array)) return null;
    return parse(bytes);
  } catch {
    return null;
  }
}

/** OpenSSH's default fingerprint of a key blob: `SHA256:` and 43 characters of unpadded base64. */
export async function sshFingerprint(blob: Uint8Array): Promise<string> {
  if (!(blob instanceof Uint8Array)) throw invalid();
  return "SHA256:" + b64Encode(await sha256(blob)).replace(/=+$/, "");
}

/**
 * The y coordinates (little-endian, sign bit cleared) of the eight small-order points of Ed25519: the
 * identity (1), the point of order 2 (p − 1), the two of order 4 (0) and the four of order 8 (two values,
 * each with both signs). A host key with one of them "signs" every message with a fixed signature.
 */
const ED25519_SMALL_ORDER_Y = Object.freeze([
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
]);
const ED25519_P = (1n << 255n) - 19n;

/**
 * Whether a 32-byte Ed25519 public key is usable as a host key: its y is canonical (below p) and it is not
 * one of the small-order points, with either sign bit.
 */
export function isStrongEd25519Key(key: Uint8Array): boolean {
  if (!(key instanceof Uint8Array) || key.length !== ED25519_PUBLIC) return false;
  const y = key.slice();
  y[31] = y[31]! & 0x7f;
  let hex = "";
  for (const b of y) hex += b.toString(16).padStart(2, "0");
  if (ED25519_SMALL_ORDER_Y.includes(hex)) return false;
  return toBigInt(y.slice().reverse()) < ED25519_P;
}

/** Whether two byte strings are equal (public values only; not constant time). */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

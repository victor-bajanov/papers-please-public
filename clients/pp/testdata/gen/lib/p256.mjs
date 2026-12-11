// SPDX-License-Identifier: Apache-2.0
// PROVISIONAL (phase 4a): P-256 arithmetic for the vector generator only.
// Not constant time; it handles TEST KEYS only. It exists so that public keys
// and RFC 6979 signatures are computed independently of WebCrypto, which then
// cross-checks them (ECDH, ECDSA verify).

import { concat, hmacSha256, sha256, b64url } from "./enc.mjs";

export const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const A = P - 3n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
export const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const G = [
  0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
];

const mod = (x, m) => ((x % m) + m) % m;
function inv(x, m) {
  let [a, b, u, v] = [mod(x, m), m, 1n, 0n];
  while (a !== 0n) {
    const q = b / a;
    [a, b] = [b - q * a, a];
    [u, v] = [v - q * u, u];
  }
  if (b !== 1n) throw new Error("not invertible");
  return mod(v, m);
}

function add(p1, p2) {
  if (p1 === null) return p2;
  if (p2 === null) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  let l;
  if (x1 === x2) {
    if (mod(y1 + y2, P) === 0n) return null;
    l = mod((3n * x1 * x1 + A) * inv(2n * y1, P), P);
  } else {
    l = mod((y2 - y1) * inv(x2 - x1, P), P);
  }
  const x3 = mod(l * l - x1 - x2, P);
  return [x3, mod(l * (x1 - x3) - y1, P)];
}

export function mul(k, pt = G) {
  let r = null;
  let q = pt;
  let e = k;
  while (e > 0n) {
    if (e & 1n) r = add(r, q);
    q = add(q, q);
    e >>= 1n;
  }
  return r;
}

export function bytesToInt(b) {
  let x = 0n;
  for (const v of b) x = (x << 8n) | BigInt(v);
  return x;
}

export function intToBytes(x, len = 32) {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  if (x !== 0n) throw new Error("integer too large");
  return out;
}

/** SEC1 uncompressed point (65 bytes) of scalar d. */
export function publicKey(d) {
  if (d <= 0n || d >= N) throw new Error("scalar out of range");
  const [x, y] = mul(d);
  return concat(Uint8Array.of(4), intToBytes(x), intToBytes(y));
}

/** Whether `b` is a 65-byte uncompressed point on P-256 (not infinity). */
export function isValidPoint(b) {
  if (!(b instanceof Uint8Array) || b.length !== 65 || b[0] !== 4) return false;
  const x = bytesToInt(b.subarray(1, 33));
  const y = bytesToInt(b.subarray(33));
  if (x >= P || y >= P) return false;
  return mod(y * y - (x * x * x + A * x + B), P) === 0n;
}

/** RFC 6979 §3.2 nonce for P-256 with SHA-256 (qlen = hlen = 256, so bits2int is plain OS2IP). */
async function rfc6979k(d, h1) {
  const x = intToBytes(d);
  const h = intToBytes(mod(bytesToInt(h1), N));
  let V = new Uint8Array(32).fill(1);
  let K = new Uint8Array(32);
  K = await hmacSha256(K, concat(V, Uint8Array.of(0), x, h));
  V = await hmacSha256(K, V);
  K = await hmacSha256(K, concat(V, Uint8Array.of(1), x, h));
  V = await hmacSha256(K, V);
  for (;;) {
    V = await hmacSha256(K, V);
    const k = bytesToInt(V);
    if (k >= 1n && k < N) return k;
    K = await hmacSha256(K, concat(V, Uint8Array.of(0)));
    V = await hmacSha256(K, V);
  }
}

/**
 * ECDSA P-256 SHA-256 with the RFC 6979 nonce. Returns { r, s, k, lowS }:
 * r and s as computed (possibly high-S), lowS the 64-byte r‖s with s ≤ (n-1)/2.
 */
export async function signDeterministic(d, message) {
  const h1 = await sha256(message);
  const e = bytesToInt(h1);
  const k = await rfc6979k(d, h1);
  const r = mod(mul(k)[0], N);
  const s = mod(inv(k, N) * (e + r * d), N);
  // r = 0 or s = 0 has probability ~2^-256; RFC 6979 would continue the loop.
  if (r === 0n || s === 0n) throw new Error("degenerate signature");
  const sLow = s > N / 2n ? N - s : s;
  return { r, s, k, lowS: concat(intToBytes(r), intToBytes(sLow)) };
}

export function isLowS(sig64) {
  return bytesToInt(sig64.subarray(32)) <= N / 2n;
}

export function highS(sig64) {
  const s = bytesToInt(sig64.subarray(32));
  return concat(sig64.subarray(0, 32), intToBytes(N - s));
}

/** WebCrypto CryptoKey pair for scalar d (independent check of publicKey via JWK import). */
export async function webcryptoKeys(d, usage) {
  const pub = publicKey(d);
  const jwk = {
    kty: "EC",
    crv: "P-256",
    x: b64url(pub.subarray(1, 33)),
    y: b64url(pub.subarray(33)),
    d: b64url(intToBytes(d)),
    ext: true,
  };
  const alg = usage === "ecdh" ? { name: "ECDH", namedCurve: "P-256" } : { name: "ECDSA", namedCurve: "P-256" };
  const priv = await crypto.subtle.importKey("jwk", jwk, alg, true, usage === "ecdh" ? ["deriveBits"] : ["sign"]);
  const pubKey = await crypto.subtle.importKey("raw", pub, alg, true, usage === "ecdh" ? [] : ["verify"]);
  return { priv, pub: pubKey, pubBytes: pub };
}

/** PKCS#8 DER of scalar d, as WebCrypto exports it (includes the public key). */
export async function pkcs8(d) {
  const { priv } = await webcryptoKeys(d, "ecdsa");
  return new Uint8Array(await crypto.subtle.exportKey("pkcs8", priv));
}

/** Derives the public key from a PKCS#8 that carries only the scalar, via WebCrypto (independent of mul). */
export async function webcryptoPublicFromScalar(d) {
  // Minimal RFC 5915 ECPrivateKey without the optional publicKey, wrapped in PKCS#8.
  const prefix = Uint8Array.from([
    0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20,
  ]);
  const der = concat(prefix, intToBytes(d));
  const k = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", k);
  return concat(Uint8Array.of(4), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url"));
}

export async function webcryptoVerify(pubBytes, sig64, message) {
  const k = await crypto.subtle.importKey("raw", pubBytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, k, sig64, message);
}

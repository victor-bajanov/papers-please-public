// SPDX-License-Identifier: Apache-2.0
/**
 * Is a byte string a valid uncompressed P-256 point (clients/pp/PROTOCOL.md
 * §5)? `0x04 ‖ X ‖ Y`, 65 bytes, `X, Y < p`, and `Y² = X³ − 3X + b (mod p)`,
 * with BigInt. The inputs are public keys, so nothing here needs to be
 * constant time. The port of `pp-core/src/point.rs`; vectors: device-id.json.
 */

/** The field prime p of P-256. */
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
/** The curve coefficient b of P-256. */
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

/** The order n of the P-256 group (for range checks on signatures). */
export const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/** The big-endian unsigned integer of `b` (public values only: point coordinates, signature r and s). */
export function toBigInt(b: Uint8Array): bigint {
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  return n;
}

/** True for a 65-byte SEC1 uncompressed point on P-256 with both coordinates below p. */
export function isP256Point(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 65 || bytes[0] !== 0x04) return false;
  const x = toBigInt(bytes.subarray(1, 33));
  const y = toBigInt(bytes.subarray(33, 65));
  if (x >= P || y >= P) return false;
  const lhs = (y * y) % P;
  const rhs = (((x * x * x - 3n * x + B) % P) + P) % P;
  return lhs === rhs;
}

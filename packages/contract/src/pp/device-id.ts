// SPDX-License-Identifier: Apache-2.0
/**
 * Device id, fingerprint and server key id (clients/pp/PROTOCOL.md §5,
 * §11.5, §13.4):
 *
 *   deviceId    = "ppd_" ‖ base64url(SHA-256(point))   (47 characters; the RFC 9421 keyid)
 *   serverKeyId = "pps_" ‖ base64url(SHA-256(point))
 *   fingerprint = SHA-256(point)[0..10], upper-case hex, five groups of four joined by "-"
 *
 * `point` is the 65-byte uncompressed P-256 point; anything else is refused
 * (`papers-please: invalid_request`). Vectors: device-id.json,
 * release-signature.json.
 */
import { b64urlEncode, hex, invalid, sha256 } from "./bytes.js";
import { isP256Point } from "./point.js";

/** The last character class is the canonical final character of unpadded base64url of 32 bytes. */
export const DEVICE_ID_PATTERN = "^ppd_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$";
export const SERVER_KEY_ID_PATTERN = "^pps_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$";

const DEVICE_ID = new RegExp(DEVICE_ID_PATTERN);
const SERVER_KEY_ID = new RegExp(SERVER_KEY_ID_PATTERN);

/** Whether `s` has the form of a deviceId (`DEVICE_ID_PATTERN`). */
export const isDeviceId: (s: string) => boolean = Object.freeze(function isDeviceId(s: string): boolean {
  return typeof s === "string" && DEVICE_ID.test(s);
});

/** Whether `s` has the form of a serverKeyId (`SERVER_KEY_ID_PATTERN`). */
export const isServerKeyId: (s: string) => boolean = Object.freeze(function isServerKeyId(s: string): boolean {
  return typeof s === "string" && SERVER_KEY_ID.test(s);
});

async function pointDigest(point: Uint8Array): Promise<Uint8Array> {
  if (!isP256Point(point)) throw invalid();
  return sha256(point);
}

/** `"ppd_" ‖ base64url(SHA-256(point))`. */
export async function deviceIdOf(point: Uint8Array): Promise<string> {
  return "ppd_" + b64urlEncode(await pointDigest(point));
}

/** `"pps_" ‖ base64url(SHA-256(point))`. */
export async function serverKeyIdOf(point: Uint8Array): Promise<string> {
  return "pps_" + b64urlEncode(await pointDigest(point));
}

/** The first 10 bytes of SHA-256(point), upper-case hex, `XXXX-XXXX-XXXX-XXXX-XXXX`. */
export async function fingerprintOf(point: Uint8Array): Promise<string> {
  const h = hex((await pointDigest(point)).subarray(0, 10)).toUpperCase();
  return [0, 4, 8, 12, 16].map((i) => h.slice(i, i + 4)).join("-");
}

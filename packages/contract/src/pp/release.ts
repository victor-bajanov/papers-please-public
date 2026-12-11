// SPDX-License-Identifier: Apache-2.0
/**
 * The release's HPKE `info` and `aad` and the server's release signature
 * (clients/pp/PROTOCOL.md §11.2, §11.5; phase 4b plan D5, D30, E5). The port
 * of `crates/pp-hpke/src/binding.rs` and `release.rs`; vectors:
 * hpke-release.json, release-signature.json.
 *
 *   info    = LP("papers-please-pp-release-v1") ‖ LP(deviceId) ‖ LP(approvalId) ‖ LP(requestDigest)
 *   aad     = LP("papers-please-pp-value-v1") ‖ LP(name) ‖ LP(ref) ‖ OPT(version) ‖ LP(field)
 *   message = LP("papers-please-pp-release-sig-v1") ‖ LP(info) ‖ U32(n)
 *             ‖ for each value in name order (UTF-8 bytes): LP(name) ‖ LP(enc) ‖ LP(ct)
 *
 * The signature is ECDSA P-256 / SHA-256, raw `r ‖ s` (WebCrypto's form), S
 * as WebCrypto computed it; the verifier accepts both S forms (§11.5) and
 * requires `0 < r, s < n`. Refusals are fixed strings that never carry a key,
 * a value or a signature.
 */
import { b64urlDecode, b64urlEncode, compareUtf8, concat, invalid, isWellFormed, lp, opt, u32 } from "./bytes.js";
import { isDeviceId } from "./device-id.js";
import { P256_ORDER, isP256Point, toBigInt } from "./point.js";
import { isApprovalId } from "./wire.js";

export const RELEASE_INFO_DOMAIN = "papers-please-pp-release-v1";
export const VALUE_AAD_DOMAIN = "papers-please-pp-value-v1";
export const RELEASE_SIGNATURE_DOMAIN = "papers-please-pp-release-sig-v1";

const REQUEST_DIGEST = /^[0-9a-f]{64}$/;
const SIGNATURE_LEN = 64;

/** One released value as the signature covers it: `enc` and `ct` are the decoded bytes. */
export interface ReleaseSignedValue {
  name: string;
  enc: Uint8Array;
  ct: Uint8Array;
}

/** `info` of §11.2, from the stored binding's `deviceId`, the `approvalId` and the 64-hex `requestDigest`. */
export function releaseInfo(deviceId: string, approvalId: string, requestDigest: string): Uint8Array {
  if (!isDeviceId(deviceId) || !isApprovalId(approvalId) || typeof requestDigest !== "string" || !REQUEST_DIGEST.test(requestDigest)) {
    throw invalid();
  }
  return concat(lp(RELEASE_INFO_DOMAIN), lp(deviceId), lp(approvalId), lp(requestDigest));
}

/** `aad` of §11.2 for one mapping entry (`field` decoded; `version` absent is `undefined`). */
export function valueAad(name: string, ref: string, version: string | undefined, field: string): Uint8Array {
  if (!isWellFormed(name) || !isWellFormed(ref) || !isWellFormed(field) || (version !== undefined && !isWellFormed(version))) {
    throw invalid();
  }
  return concat(lp(VALUE_AAD_DOMAIN), lp(name), lp(ref), opt(version), lp(field));
}

/**
 * The §11.5 message over `values` in any order: they are sorted by the
 * UTF-8 bytes of their names (a stable sort, as the client's).
 */
export function releaseSignatureMessage(info: Uint8Array, values: readonly ReleaseSignedValue[]): Uint8Array {
  if (!(info instanceof Uint8Array) || !Array.isArray(values)) throw invalid();
  // Each value read once into a private copy before it is checked and used.
  // Array.from visits holes (as undefined), so a sparse list is refused below like any other non-value.
  const copies = Array.from(values, (v: ReleaseSignedValue | undefined) => {
    const name: unknown = v?.name;
    const enc: unknown = v?.enc;
    const ct: unknown = v?.ct;
    if (!isWellFormed(name) || !(enc instanceof Uint8Array) || !(ct instanceof Uint8Array)) throw invalid();
    return { name, enc: new Uint8Array(enc), ct: new Uint8Array(ct) };
  });
  copies.sort((a, b) => compareUtf8(a.name, b.name));
  const parts: Uint8Array[] = [lp(RELEASE_SIGNATURE_DOMAIN), lp(new Uint8Array(info)), u32(copies.length)];
  for (const v of copies) parts.push(lp(v.name), lp(v.enc), lp(v.ct));
  return concat(...parts);
}

class SignFailed extends Error {
  constructor() {
    super("papers-please: release_sign_failed");
  }
}

/**
 * Signs a §11.5 message with the release key (an ECDSA P-256 private
 * `CryptoKey` with `sign`): base64url of the raw 64-byte `r ‖ s`, S not
 * normalised (D30).
 */
export async function signRelease(privateKey: CryptoKey, message: Uint8Array): Promise<string> {
  try {
    if (!(message instanceof Uint8Array)) throw new SignFailed();
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, new Uint8Array(message)));
    if (sig.length !== SIGNATURE_LEN) throw new SignFailed();
    return b64urlEncode(sig);
  } catch {
    throw new SignFailed();
  }
}

/**
 * Whether `signature` (canonical base64url text, or the raw bytes) is the
 * key `point`'s §11.5 signature of `message`: 64 bytes, `0 < r < n`,
 * `0 < s < n`, either S form, checked by WebCrypto. Never throws.
 */
export async function verifyReleaseSignature(
  point: Uint8Array,
  message: Uint8Array,
  signature: string | Uint8Array | null | undefined,
): Promise<boolean> {
  try {
    if (!(point instanceof Uint8Array) || !(message instanceof Uint8Array)) return false;
    const pk = new Uint8Array(point);
    if (!isP256Point(pk)) return false;
    const raw =
      typeof signature === "string" ? b64urlDecode(signature) : signature instanceof Uint8Array ? new Uint8Array(signature) : null;
    if (raw === null || raw.length !== SIGNATURE_LEN) return false;
    const r = toBigInt(raw.subarray(0, 32));
    const s = toBigInt(raw.subarray(32, 64));
    if (r <= 0n || r >= P256_ORDER || s <= 0n || s >= P256_ORDER) return false;
    const key = await crypto.subtle.importKey("raw", pk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return (await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(raw), new Uint8Array(message))) === true;
  } catch {
    return false;
  }
}

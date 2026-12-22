// SPDX-License-Identifier: Apache-2.0
/**
 * Digests over `pp` data (clients/pp/PROTOCOL.md §6.2, §12; plan D8):
 *
 *   sessionRef    = hex(SHA-256(LP("papers-please-pp-session-v1") ‖ LP(deviceId) ‖ LP(recipientKey)))[0..16]
 *   releaseRef    = hex(SHA-256(LP("papers-please-pp-release-set-v1") ‖ U32(n)
 *                     ‖ (LP(name) ‖ LP(ref) ‖ OPT(version) ‖ LP(field))…))      entries in name byte order
 *
 * `recipientKey` enters as its 65 raw bytes. Refusals throw
 * `papers-please: invalid_request`.
 */
import { intentOf, isUnmasked, isValidatedBinding, ownVersion, type Binding } from "./binding.js";
import { b64urlDecode, compareUtf8, concat, hex, invalid, isWellFormed, lp, opt, sha256, u32 } from "./bytes.js";
import { isDeviceId } from "./device-id.js";
import { isP256Point } from "./point.js";

export const REQUEST_DOMAIN = "papers-please-pp-request-v1";
export const SESSION_DOMAIN = "papers-please-pp-session-v1";
export const RELEASE_SET_DOMAIN = "papers-please-pp-release-set-v1";
/** Revision 2 (plan NM2): the trailer an unmasked request's canonical bytes end with, after the providers. */
const MASKING_OFF_TRAILER = "masking-off";
/** Revision 3 (script-review plan SR-D2): the label of the intent trailer, after the providers and before the masking trailer. */
const INTENT_TRAILER = "intent";

/** One released entry of a device approval: the variable and the vault entry it maps to (decoded field). */
export interface ReleaseSetEntry {
  name: string;
  ref: string;
  version?: string;
  field: string;
}

/** The 65 bytes of a canonical base64url P-256 point, or a throw. */
export function recipientKeyBytes(recipientKey: string): Uint8Array {
  const b = b64urlDecode(recipientKey);
  if (b === null || !isP256Point(b)) throw invalid();
  return b;
}

/**
 * The bytes `requestDigest` hashes (PROTOCOL.md §6.2):
 *
 *   LP(domain) ‖ LP(deviceId) ‖ LP(recipientKey bytes) ‖ LP(cwd) ‖ LP(program)
 *   ‖ U32(argc) ‖ LP(argv[i])… ‖ U32(n) ‖ (LP(name) ‖ LP(ref) ‖ OPT(version) ‖ LP(field))…   by name
 *   ‖ U32(k) ‖ LP(passEnv[i])… ‖ U32(p) ‖ provider… [ ‖ LP("intent") ‖ LP(intent) ] [ ‖ LP("masking-off") ]
 *   provider = LP(name) ‖ 0x01 ‖ LP(digestInput bytes) ‖ U32(f) ‖ (LP(label) ‖ LP(value))…   collected
 *            | LP(name) ‖ 0x00 ‖ LP(reason)                                                    unavailable
 *
 * The intent trailer is present only for a binding with an intent (revision
 * 3), the masking trailer only for an unmasked binding (revision 2); a binding
 * with neither has exactly the bytes of revision 1.
 *
 * Only for a binding `validateBinding` returned; anything else throws.
 */
export function canonicalRequestBytes(binding: Binding): Uint8Array {
  if (!isValidatedBinding(binding)) throw invalid();
  const b = binding;
  const parts: Uint8Array[] = [lp(REQUEST_DOMAIN), lp(b.deviceId), lp(recipientKeyBytes(b.recipientKey)), lp(b.cwd), lp(b.program), u32(b.argv.length)];
  for (const a of b.argv) parts.push(lp(a));
  const env = [...b.env].sort((x, y) => compareUtf8(x.name, y.name));
  parts.push(u32(env.length));
  for (const m of env) parts.push(lp(m.name), lp(m.ref), opt(ownVersion(m)), lp(m.field));
  parts.push(u32(b.passEnv.length));
  for (const n of b.passEnv) parts.push(lp(n));
  parts.push(u32(b.context.length));
  for (const c of b.context) {
    if (c.status === "collected") {
      const digest = b64urlDecode(c.digestInput);
      if (digest === null) throw invalid();
      parts.push(lp(c.name), Uint8Array.of(1), lp(digest), u32(c.facts.length));
      for (const [label, value] of c.facts) parts.push(lp(label), lp(value));
    } else {
      parts.push(lp(c.name), Uint8Array.of(0), lp(c.reason));
    }
  }
  const intent = intentOf(b);
  if (intent !== undefined) parts.push(lp(INTENT_TRAILER), lp(intent));
  if (isUnmasked(b)) parts.push(lp(MASKING_OFF_TRAILER));
  return concat(...parts);
}

/** `requestDigest`: lower-case hex SHA-256 of `canonicalRequestBytes(binding)`. */
export async function requestDigestHex(binding: Binding): Promise<string> {
  return hex(await sha256(canonicalRequestBytes(binding)));
}

/** `sessionRef` of PROTOCOL.md §12 for a deviceId and a base64url recipient key. */
export async function sessionRefOf(deviceId: string, recipientKey: string): Promise<string> {
  if (!isDeviceId(deviceId)) throw invalid();
  const key = recipientKeyBytes(recipientKey);
  return hex(await sha256(concat(lp(SESSION_DOMAIN), lp(deviceId), lp(key)))).slice(0, 16);
}

/**
 * `releaseRef` of plan D8 over the entries of a device approval, in name byte
 * order whatever order they are given in. Refuses an empty set, a repeated
 * name, and a member that is not a well-formed string.
 */
export async function releaseSetRefOf(entries: ReadonlyArray<ReleaseSetEntry>): Promise<string> {
  if (!Array.isArray(entries) || entries.length === 0) throw invalid();
  // Each entry copied to a plain object first (every member read once); only the copies are checked and hashed.
  const copies: ReleaseSetEntry[] = [];
  for (const e of Array.from(entries)) {
    if (typeof e !== "object" || e === null) throw invalid();
    const { name, ref, field } = e;
    const version: unknown = Object.hasOwn(e, "version") ? e.version : undefined;
    for (const s of [name, ref, field]) if (!isWellFormed(s)) throw invalid();
    if (version !== undefined && !isWellFormed(version)) throw invalid();
    copies.push(version === undefined ? { name, ref, field } : { name, ref, field, version: version as string });
  }
  const sorted = copies.sort((a, b) => compareUtf8(a.name, b.name));
  for (let i = 1; i < sorted.length; i++) if (sorted[i - 1]!.name === sorted[i]!.name) throw invalid();
  const parts: Uint8Array[] = [lp(RELEASE_SET_DOMAIN), u32(sorted.length)];
  for (const e of sorted) parts.push(lp(e.name), lp(e.ref), opt(ownVersion(e)), lp(e.field));
  return hex(await sha256(concat(...parts)));
}

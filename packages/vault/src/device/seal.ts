// SPDX-License-Identifier: BUSL-1.1
/**
 * Sealing and signing a device release (phase 4b D30, D46; PROTOCOL.md
 * §11.1–§11.5).
 *
 * - `sealValue`: one value, sealed with the contract's `sealBase` (four
 *   arguments, a fresh ephemeral key every call: no caller can choose or
 *   reuse one) under `info` and the entry's own `aad`. The plaintext bytes
 *   handed over are zeroed before it returns or throws, so the caller's only
 *   copy of the value is gone once it is sealed. A value outside 8..32 768
 *   bytes or with a NUL is refused before any WebCrypto work (the route
 *   answers those as `too_short`/`policy` before it gets here; this is the
 *   last line).
 * - `signValueSet`: the §11.5 signature, made only over a set the client can
 *   accept: 1 to 25 values, every name a well-formed string and unique
 *   (`releaseSignatureMessage` itself accepts duplicates, D46), every `enc`
 *   65 bytes and every `ct` 24 to 32 784 bytes (§11.4 check 3). A set that
 *   fails any of these is never signed.
 * - `releaseBody`: the 200 body, values in UTF-8 name order, `leaseSeconds: 0`
 *   (informational; the client does not read it).
 *
 * Errors are two fixed messages (`seal_failed`, `sign_refused`) that never
 * carry a value, a name, a ref, a key or a signature (B7).
 */
import { b64urlEncode, compareUtf8, releaseSignatureMessage, sealBase, signRelease, valueAad, type ReleasedValue } from "@papers-please/contract";
import { hasLoneSurrogate } from "../util/text";

/** One sealed value: the variable's name and the decoded `enc` and `ct`. */
export interface SealedValue {
  readonly name: string;
  readonly enc: Uint8Array;
  readonly ct: Uint8Array;
}

/** The mapping entry a value is sealed for (`field` decoded; `version` absent when the binding has none). */
export interface SealEntry {
  readonly name: string;
  readonly ref: string;
  readonly version?: string | undefined;
  readonly field: string;
}

/** PROTOCOL.md §11.4: the sizes the client accepts. */
export const VALUE_MIN_BYTES = 8;
export const VALUE_MAX_BYTES = 32768;
export const ENC_BYTES = 65;
export const CT_MIN_BYTES = VALUE_MIN_BYTES + 16;
export const CT_MAX_BYTES = VALUE_MAX_BYTES + 16;
/** PROTOCOL.md §3: a mapping has 1 to 25 variables. */
export const MAX_VALUES = 25;

function sealFailed(): Error {
  return new Error("papers-please vault: seal_failed");
}

function signRefused(): Error {
  return new Error("papers-please vault: sign_refused");
}

/**
 * Seals `plaintext` to `recipient` (the 65-byte point) under `info` and the
 * `aad` of `entry`, and zeroes `plaintext` whatever happens.
 */
export async function sealValue(recipient: Uint8Array, info: Uint8Array, entry: SealEntry, plaintext: Uint8Array): Promise<SealedValue> {
  try {
    if (!(plaintext instanceof Uint8Array)) throw sealFailed();
    if (plaintext.length < VALUE_MIN_BYTES || plaintext.length > VALUE_MAX_BYTES || plaintext.includes(0)) throw sealFailed();
    const name = entry.name;
    const aad = valueAad(name, entry.ref, entry.version, entry.field);
    const { enc, ct } = await sealBase(recipient, info, aad, plaintext);
    if (enc.length !== ENC_BYTES || ct.length !== plaintext.length + 16) throw sealFailed();
    return Object.freeze({ name, enc, ct });
  } catch {
    throw sealFailed();
  } finally {
    if (plaintext instanceof Uint8Array) plaintext.fill(0);
  }
}

/**
 * The base64url `serverSignature` over `values` (any order) with the
 * tenant's release key, or a `sign_refused` throw for a set the client
 * could not accept.
 */
export async function signValueSet(key: CryptoKey, info: Uint8Array, values: readonly SealedValue[]): Promise<string> {
  if (!Array.isArray(values) || values.length === 0 || values.length > MAX_VALUES) throw signRefused();
  const names = new Set<string>();
  // Each value read once into a private copy, checked, and only the copy is signed.
  const copies: SealedValue[] = [];
  for (const v of Array.from(values as unknown[])) {
    if (typeof v !== "object" || v === null) throw signRefused();
    const { name, enc, ct } = v as Record<string, unknown>;
    if (typeof name !== "string" || name === "" || hasLoneSurrogate(name) || names.has(name)) throw signRefused();
    if (!(enc instanceof Uint8Array) || enc.length !== ENC_BYTES) throw signRefused();
    if (!(ct instanceof Uint8Array) || ct.length < CT_MIN_BYTES || ct.length > CT_MAX_BYTES) throw signRefused();
    names.add(name);
    copies.push({ name, enc: new Uint8Array(enc), ct: new Uint8Array(ct) });
  }
  try {
    return await signRelease(key, releaseSignatureMessage(info, copies));
  } catch {
    throw signRefused();
  }
}

/** The `{ ok: true }` body: values in UTF-8 name order, `enc`/`ct` base64url, `leaseSeconds: 0`. */
export function releaseBody(values: readonly SealedValue[], serverSignature: string): { ok: true; leaseSeconds: 0; values: ReleasedValue[]; serverSignature: string } {
  const sorted = [...values].sort((a, b) => compareUtf8(a.name, b.name));
  return {
    ok: true,
    leaseSeconds: 0,
    values: sorted.map((v) => ({ name: v.name, enc: b64urlEncode(v.enc), ct: b64urlEncode(v.ct) })),
    serverSignature,
  };
}

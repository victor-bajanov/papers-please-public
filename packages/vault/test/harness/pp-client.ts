// SPDX-License-Identifier: BUSL-1.1
/**
 * Test-only `pp` client pieces for the vault's device-release tests
 * (phase 4b P4B-08; D4, D36). Never deployed, never imported by `src`.
 *
 * - The vectors `hpke-release.json` and `release-signature.json`, read in
 *   place from `clients/pp/testdata` (D4, read only) and bundled into the
 *   workerd test Worker as JSON modules.
 * - A single-shot HPKE OpenBase (RFC 9180 §4, §5.1), written independently
 *   of the contract's `hpke.ts` (the server only seals), so a sealed value
 *   is proven by opening it with the recipient key, never by choosing the
 *   ephemeral key (D46: the seal's test hook is not in the package index).
 * - The client's PROTOCOL.md §11.4 checks in order, over a mapping, a
 *   pinned server key and a recipient key, as `pp` runs them
 *   (`crates/pp-hpke/src/release.rs` `open_release`).
 * - The test server key of `release-signature.json` as the JWK the vault's
 *   `PP_RELEASE_KEY_*` secret holds (D20), and the vector recipient's key.
 *
 * Every key here is labelled "TEST KEY — never enrol" in the vector files.
 */
import { b64urlDecode, b64urlEncode, compareUtf8, releaseInfo, releaseSignatureMessage, valueAad, verifyReleaseSignature, type ReleaseSignedValue } from "@papers-please/contract";
import hpkeRelease from "../../../../clients/pp/testdata/hpke-release.json";
import releaseSignature from "../../../../clients/pp/testdata/release-signature.json";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export const H: any = hpkeRelease;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export const R: any = releaseSignature;

export function fromHex(s: string): Uint8Array<ArrayBuffer> {
  if (typeof s !== "string" || s.length % 2 !== 0 || !/^[0-9a-f]*$/.test(s)) throw new Error("fromHex: not lower-case hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

const te = new TextEncoder();
const cat = (...xs: Uint8Array[]): Uint8Array<ArrayBuffer> => {
  const out = new Uint8Array(xs.reduce((n, x) => n + x.length, 0));
  let at = 0;
  for (const x of xs) {
    out.set(x, at);
    at += x.length;
  }
  return out;
};
const be2 = (n: number) => Uint8Array.of(n >> 8, n & 0xff);
const KEM_ID = cat(te.encode("KEM"), be2(0x10));
const SUITE_ID = cat(te.encode("HPKE"), be2(0x10), be2(1), be2(1));

async function hmac(key: Uint8Array, data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  // RFC 2104: a short key is zero-padded, so 32 zero bytes stand in for the empty salt (PROTOCOL.md §11.3).
  const k = await crypto.subtle.importKey("raw", key.length === 0 ? new Uint8Array(32) : cat(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, cat(data)));
}
const extract = (suite: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) => hmac(salt, cat(te.encode("HPKE-v1"), suite, te.encode(label), ikm));
async function expand(suite: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, len: number): Promise<Uint8Array<ArrayBuffer>> {
  const labeled = cat(be2(len), te.encode("HPKE-v1"), suite, te.encode(label), info);
  let t: Uint8Array<ArrayBuffer> = new Uint8Array(0);
  let out: Uint8Array<ArrayBuffer> = new Uint8Array(0);
  for (let i = 1; out.length < len; i++) {
    t = await hmac(prk, cat(t, labeled, Uint8Array.of(i)));
    out = cat(out, t);
  }
  return out.slice(0, len);
}

/** An ECDH P-256 private key from its scalar and point. */
export async function ecdhPrivate(d: Uint8Array, point: Uint8Array): Promise<CryptoKey> {
  const jwk = { kty: "EC", crv: "P-256", d: b64urlEncode(d), x: b64urlEncode(point.subarray(1, 33)), y: b64urlEncode(point.subarray(33, 65)) };
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
}

/** OpenBase, sequence 0. Throws on any failure. */
export async function openBase(skR: CryptoKey, pkR: Uint8Array, enc: Uint8Array, info: Uint8Array, aad: Uint8Array, ct: Uint8Array): Promise<Uint8Array> {
  if (enc.length !== 65) throw new Error("enc");
  const pkE = await crypto.subtle.importKey("raw", cat(enc), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdh = { name: "ECDH", public: pkE };
  const dh = new Uint8Array(await crypto.subtle.deriveBits(ecdh, skR, 256));
  const eae = await extract(KEM_ID, new Uint8Array(0), "eae_prk", dh);
  const shared = await expand(KEM_ID, eae, "shared_secret", cat(enc, pkR), 32);
  const empty = new Uint8Array(0);
  const ksc = cat(Uint8Array.of(0), await extract(SUITE_ID, empty, "psk_id_hash", empty), await extract(SUITE_ID, empty, "info_hash", info));
  const secret = await extract(SUITE_ID, shared, "secret", empty);
  const key = await expand(SUITE_ID, secret, "key", ksc, 16);
  const nonce = await expand(SUITE_ID, secret, "base_nonce", ksc, 12);
  const k = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: cat(aad), tagLength: 128 }, k, cat(ct)));
}

/** OpenBase, or `null` on any failure. */
export async function opens(...args: Parameters<typeof openBase>): Promise<Uint8Array | null> {
  try {
    return await openBase(...args);
  } catch {
    return null;
  }
}

/** The vector recipient (hpke-release.json `recipient`): its key pair and the base64url `recipientKey`. */
export async function vectorRecipient(): Promise<{ sk: CryptoKey; pk: Uint8Array; recipientKey: string }> {
  const pk = fromHex(H.recipient.pkR);
  return { sk: await ecdhPrivate(fromHex(H.recipient.skR), pk), pk, recipientKey: b64urlEncode(pk) };
}

/** The test server key of release-signature.json as the JWK a `PP_RELEASE_KEY_*` secret holds (D20). */
export function testServerKeyJwk(which: "serverKey" | "otherServerKey" = "serverKey"): { kty: "EC"; crv: "P-256"; x: string; y: string; d: string } {
  const k = R[which];
  const point = fromHex(k.publicKey);
  return { kty: "EC", crv: "P-256", x: b64urlEncode(point.subarray(1, 33)), y: b64urlEncode(point.subarray(33, 65)), d: b64urlEncode(fromHex(k.d)) };
}

/** The test server key's public point and `serverKeyId`. */
export function testServerPoint(which: "serverKey" | "otherServerKey" = "serverKey"): { point: Uint8Array; serverKeyId: string } {
  return { point: fromHex(R[which].publicKey), serverKeyId: R[which].serverKeyId };
}

/** One mapping entry, as the client's binding holds it. */
export interface MappingEntry {
  name: string;
  ref: string;
  version?: string;
  field: string;
}

export interface CheckReleaseArgs {
  deviceId: string;
  approvalId: string;
  requestDigest: string;
  mapping: readonly MappingEntry[];
  serverPoint: Uint8Array;
  recipient: { sk: CryptoKey; pk: Uint8Array };
  values: unknown;
  serverSignature: unknown;
}

export type CheckReleaseResult = { ok: true; plaintexts: Record<string, string> } | { ok: false; code: string };

const byName = (a: string, b: string) => compareUtf8(a, b);

/** PROTOCOL.md §11.4 checks 1–8 in order, as `pp` runs them; plaintexts decoded as UTF-8 on success. */
export async function checkRelease(a: CheckReleaseArgs): Promise<CheckReleaseResult> {
  if (!Array.isArray(a.values)) return { ok: false, code: "unexpected_response" };
  const values = a.values as Array<{ name: unknown; enc: unknown; ct: unknown }>;
  const names = values.map((v) => v?.name);
  if (!names.every((n): n is string => typeof n === "string")) return { ok: false, code: "unexpected_response" };
  if (new Set(names).size !== names.length) return { ok: false, code: "duplicate_name" };
  const want = a.mapping.map((m) => m.name);
  if (names.length !== want.length || !want.every((n) => names.includes(n))) return { ok: false, code: "name_set_mismatch" };
  const decoded: ReleaseSignedValue[] = [];
  for (const v of values) {
    const enc = typeof v.enc === "string" ? b64urlDecode(v.enc) : null;
    const ct = typeof v.ct === "string" ? b64urlDecode(v.ct) : null;
    if (enc === null || ct === null || enc.length !== 65 || ct.length < 24 || ct.length > 32784) return { ok: false, code: "open_failed" };
    decoded.push({ name: v.name as string, enc, ct });
  }
  const info = releaseInfo(a.deviceId, a.approvalId, a.requestDigest);
  if (typeof a.serverSignature !== "string" || !(await verifyReleaseSignature(a.serverPoint, releaseSignatureMessage(info, decoded), a.serverSignature))) {
    return { ok: false, code: "bad_server_signature" };
  }
  const plaintexts: Record<string, string> = {};
  for (const m of [...a.mapping].sort((x, y) => byName(x.name, y.name))) {
    const d = decoded.find((x) => x.name === m.name)!;
    const pt = await opens(a.recipient.sk, a.recipient.pk, d.enc, info, valueAad(m.name, m.ref, m.version, m.field), d.ct);
    if (pt === null) return { ok: false, code: "open_failed" };
    if (pt.length < 8) return { ok: false, code: "too_short" };
    if (pt.length > 32768) return { ok: false, code: "too_long" };
    if (pt.includes(0)) return { ok: false, code: "contains_nul" };
    plaintexts[m.name] = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(pt);
  }
  return { ok: true, plaintexts };
}

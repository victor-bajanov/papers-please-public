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
 * - A sign client (ssh-agent plan P7): the two test signing keys (an
 *   Ed25519 user key from a fixed seed, as `sign-request.json` makes it, held
 *   as a 1Password SSH Key item's PKCS#8; and OpenSSH's published
 *   `ssh-mldsa44-ed25519` test key, held as a D9 item), login and SSHSIG
 *   sign requests built from fixed-seed host keys, the `POST /device/v1/sign`
 *   body with its `requestDigest`, and an independent check of a returned
 *   signature blob (WebCrypto Ed25519 and noble ML-DSA-44).
 *
 * Every key here is labelled "TEST KEY — never enrol" in the vector files,
 * or comes from a fixed seed labelled "never use".
 */
import {
  b64urlDecode,
  b64urlEncode,
  compareUtf8,
  readSignRequest,
  releaseInfo,
  releaseSignatureMessage,
  signRequestDigestHex,
  valueAad,
  verifyReleaseSignature,
  type ReleaseSignedValue,
  type SshSignAlgorithm,
} from "@papers-please/contract";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { d9KeyItem, sshKeyItem, type ConnectItem } from "../../src/adapters/onepassword-connect/fake/index";
import type { SigningKeyMaterial } from "../../src/sign/key-material";
import * as V from "../fixtures/openssh/vectors";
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

// ---------------------------------------------------------------- the sign client (ssh-agent plan P7)

/** A test signing key: its type, public blob (and base64url), `.pub` line, the material an item holds, and an item builder. */
export interface TestSigningKey {
  readonly type: SshSignAlgorithm;
  readonly blob: Uint8Array;
  readonly publicKey: string;
  readonly pubLine: string;
  readonly material: SigningKeyMaterial;
  /** A Connect item holding this key (an SSH Key item for Ed25519, a D9 item for the hybrid key). */
  item(spec: { id: string; vaultId: string; version: number; title?: string }): ConnectItem;
}

const sha256Of = async (s: string): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(s)));

/** An Ed25519 key from a 32-byte seed: its raw public key and a signer (WebCrypto, deterministic). */
async function ed25519FromSeed(seed: Uint8Array): Promise<{ pub: Uint8Array; sign(m: Uint8Array): Promise<Uint8Array> }> {
  const key = await crypto.subtle.importKey("pkcs8", V.pkcs8v1(seed) as Uint8Array<ArrayBuffer>, { name: "Ed25519" }, true, ["sign"]);
  const jwk = (await crypto.subtle.exportKey("jwk", key)) as JsonWebKey;
  const pub = b64urlDecode(jwk.x!)!;
  return { pub, sign: async (m) => new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, cat(m))) };
}

const b64std = (b: Uint8Array): string => V.b64(b);

/** The Ed25519 user test key of `sign-request.json` (seed `SHA-256("papers-please pp TEST SSH USER KEY 1 - never use")`), held as an SSH Key item. */
export async function userEd25519Key(label = "papers-please pp TEST SSH USER KEY 1 - never use"): Promise<TestSigningKey> {
  const seed = await sha256Of(label);
  const { pub } = await ed25519FromSeed(seed);
  const blob = V.cat(V.str("ssh-ed25519"), V.str(pub));
  const pubLine = `ssh-ed25519 ${b64std(blob)}`;
  const privateKeyPem = V.pkcs8Pem(V.pkcs8v2(seed, pub));
  return Object.freeze({
    type: "ssh-ed25519",
    blob,
    publicKey: b64urlEncode(blob),
    pubLine,
    material: Object.freeze({ kind: "pkcs8-pem", value: privateKeyPem, publicLine: pubLine }),
    item: (spec) => sshKeyItem({ id: spec.id, vaultId: spec.vaultId, version: spec.version, title: spec.title ?? "SSH key (test)", privateKeyPem, publicKey: pubLine }),
  } satisfies TestSigningKey);
}

/** OpenSSH's published `ssh-mldsa44-ed25519` test key (test/fixtures/openssh), held as a D9 item. */
export function hybridKey(): TestSigningKey {
  const blob = V.pubLineBlob(V.VECTORS.mldsa44.pub);
  const pubLine = V.VECTORS.mldsa44.pub.trimEnd();
  const opensshBase64 = V.d9Line(V.VECTORS.mldsa44.key);
  return Object.freeze({
    type: "ssh-mldsa44-ed25519",
    blob,
    publicKey: b64urlEncode(blob),
    pubLine,
    material: Object.freeze({ kind: "openssh-base64", value: opensshBase64, publicLine: pubLine }),
    item: (spec) => d9KeyItem({ id: spec.id, vaultId: spec.vaultId, version: spec.version, title: spec.title ?? "Hybrid SSH key (test)", opensshBase64, publicLine: pubLine }),
  } satisfies TestSigningKey);
}

/** A test host key `i` (Ed25519 from the seed `SHA-256("papers-please vault TEST SSH HOST KEY <i> - never use")`). */
async function hostKey(i: number): Promise<{ blob: Uint8Array; signBlob(m: Uint8Array): Promise<Uint8Array> }> {
  const k = await ed25519FromSeed(await sha256Of(`papers-please vault TEST SSH HOST KEY ${i} - never use`));
  return { blob: V.cat(V.str("ssh-ed25519"), V.str(k.pub)), signBlob: async (m) => V.cat(V.str("ssh-ed25519"), V.str(await k.sign(m))) };
}

/** OpenSSH's SHA-256 fingerprint of a key blob (`SHA256:` + unpadded standard base64). */
export async function fingerprintOf(blob: Uint8Array): Promise<string> {
  return `SHA256:${b64std(new Uint8Array(await crypto.subtle.digest("SHA-256", cat(blob)))).replace(/=+$/, "")}`;
}

export type UserauthMethod = "publickey" | "publickey-hostbound-v00@openssh.com";

/** The wire `sign` member of a login through `hops` forwarding hops (0: direct), user `user`; every bind verifies. */
export async function loginSign(key: TestSigningKey, opts: { user?: string; hops?: number; method?: UserauthMethod; entryRef?: string; entryVersion?: string } = {}): Promise<Record<string, unknown>> {
  const hops = opts.hops ?? 0;
  const method = opts.method ?? "publickey-hostbound-v00@openssh.com";
  const binds: Array<Record<string, unknown>> = [];
  let last: { blob: Uint8Array; sid: Uint8Array } | undefined;
  for (let i = 0; i <= hops; i++) {
    const h = await hostKey(i + 1);
    const sid = await sha256Of(`papers-please vault test session ${i + 1}`);
    binds.push({ hostKey: b64urlEncode(h.blob), sessionId: b64urlEncode(sid), signature: b64urlEncode(await h.signBlob(sid)), forwarding: i < hops });
    last = { blob: h.blob, sid };
  }
  const data = V.cat(
    V.str(last!.sid),
    Uint8Array.of(50),
    V.str(opts.user ?? "git"),
    V.str("ssh-connection"),
    V.str(method),
    Uint8Array.of(1),
    V.str(key.type),
    V.str(key.blob),
    method === "publickey-hostbound-v00@openssh.com" ? V.str(last!.blob) : new Uint8Array(0),
  );
  return {
    entryRef: opts.entryRef ?? "ssh-key",
    ...(opts.entryVersion === undefined ? {} : { entryVersion: opts.entryVersion }),
    publicKey: key.publicKey,
    algorithm: key.type,
    purpose: "login",
    data: b64urlEncode(data),
    login: { binds },
  };
}

/** A git commit object (public test data). */
export const TEST_COMMIT =
  "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nparent 8d1f3c2b7a6e5d4c3b2a19087f6e5d4c3b2a1908\nauthor Ada Example <ada@example.invalid> 1765900000 +1100\ncommitter Ada Example <ada@example.invalid> 1765900000 +1100\n\nFix the parser\n";

/** The wire `sign` member of an SSHSIG over `message` (sha512) in `namespace`, with `repo` when given. */
export async function sshsigSign(
  key: TestSigningKey,
  opts: { namespace?: string; message?: string; repo?: { root: string; origin?: string }; entryRef?: string; entryVersion?: string } = {},
): Promise<Record<string, unknown>> {
  const message = te.encode(opts.message ?? TEST_COMMIT);
  const data = await V.sshsigSignedData(opts.namespace ?? "git", "sha512", message);
  return {
    entryRef: opts.entryRef ?? "ssh-key",
    ...(opts.entryVersion === undefined ? {} : { entryVersion: opts.entryVersion }),
    publicKey: key.publicKey,
    algorithm: key.type,
    purpose: "sshsig",
    data: b64urlEncode(data),
    sshsig: { message: b64urlEncode(message), ...(opts.repo === undefined ? {} : { repo: opts.repo }) },
  };
}

/** The `requestDigest` of `sign` for `deviceId` (contract `signRequestDigestHex`); throws for a request the strict reader refuses. */
export async function signDigest(deviceId: string, sign: unknown): Promise<string> {
  const r = readSignRequest(sign);
  if (!r.ok) throw new Error(`signDigest: ${r.code}`);
  return signRequestDigestHex(deviceId, r.sign);
}

/** A `POST /device/v1/sign` body for `sign` under `approvalId`, with the digest for `deviceId` (or `requestDigest` as given). */
export async function signBody(deviceId: string, approvalId: string, sign: unknown, requestDigest?: string): Promise<{ text: string; requestDigest: string }> {
  const digest = requestDigest ?? (await signDigest(deviceId, sign));
  return { text: JSON.stringify({ approvalId, requestDigest: digest, sign }), requestDigest: digest };
}

const COMPOSITE_LABEL = "COMPSIG-MLDSA44-Ed25519-SHA512";

/**
 * Whether `sigBlob` (`string algorithm ‖ string signature`) is `key`'s valid
 * signature of `data`: Ed25519 by WebCrypto; `ssh-mldsa44-ed25519` as
 * OpenSSH's `ssh-mldsa-eddsa.c`, ML-DSA-44 by noble, written apart from the
 * vault's signer.
 */
export async function verifySshSignature(key: TestSigningKey, data: Uint8Array, sigBlob: Uint8Array): Promise<boolean> {
  try {
    const { algorithm, signature } = V.splitSignatureBlob(sigBlob);
    if (algorithm !== key.type) return false;
    const r = new V.Reader(key.blob);
    r.str();
    const pub = r.str();
    const edVerify = async (edPub: Uint8Array, sig: Uint8Array, m: Uint8Array): Promise<boolean> => {
      const k = await crypto.subtle.importKey("raw", cat(edPub), { name: "Ed25519" }, false, ["verify"]);
      return crypto.subtle.verify({ name: "Ed25519" }, k, cat(sig), cat(m));
    };
    if (key.type === "ssh-ed25519") return signature.length === 64 && (await edVerify(pub, signature, data));
    if (signature.length !== 2484 || pub.length !== 1344) return false;
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-512", cat(data)));
    const m = cat(te.encode("CompositeAlgorithmSignatures2025"), te.encode(COMPOSITE_LABEL), Uint8Array.of(0), hash);
    return ml_dsa44.verify(signature.slice(0, 2420), m, pub.slice(0, 1312), { context: te.encode(COMPOSITE_LABEL) }) && (await edVerify(pub.slice(1312), signature.slice(2420), m));
  } catch {
    return false;
  }
}

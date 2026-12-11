// SPDX-License-Identifier: Apache-2.0
/**
 * RFC 9180 HPKE single-shot SealBase for the `pp` release (clients/pp/
 * PROTOCOL.md §11.1, §11.3; phase 4b plan D5, D30): mode_base,
 * DHKEM(P-256, HKDF-SHA256) (KEM 0x0010), HKDF-SHA256 (KDF 0x0001),
 * AES-128-GCM (AEAD 0x0001), one message at sequence 0 per call, each with
 * its own fresh ephemeral key. No PSK, no exporter.
 *
 * Hand-written on WebCrypto (ECDH `deriveBits`, HMAC-SHA-256, AES-GCM),
 * modelled on `clients/pp/testdata/gen/lib/hpke.mjs`; no dependency. The
 * HMAC trap of §11.3: WebCrypto refuses a zero-length HMAC key and HPKE
 * extracts with an empty salt, so the empty salt is passed as 32 zero bytes,
 * which HMAC's zero padding makes the same key (RFC 2104 §2).
 *
 * The recipient point is validated (§5) before any WebCrypto work. Errors
 * are fixed strings: `papers-please: invalid_request` for a bad argument,
 * `papers-please: seal_failed` for anything WebCrypto refuses. Neither ever
 * carries a key, a secret or a plaintext. Intermediate secrets this module
 * holds as bytes are zeroed once used.
 */
import { b64urlDecode, invalid } from "./bytes.js";
import { isP256Point } from "./point.js";

const KEM_ID = 0x0010;
const KDF_ID = 0x0001;
const AEAD_ID = 0x0001;
const N_SECRET = 32;
const N_K = 16;
const N_N = 12;

/** Bytes over a plain `ArrayBuffer`, which is what WebCrypto takes. */
type Buf = Uint8Array<ArrayBuffer>;

function cat(...parts: Uint8Array[]): Buf {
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

const ascii = (s: string): Buf => cat(new TextEncoder().encode(s));
const i2osp2 = (n: number): Buf => Uint8Array.of((n >> 8) & 0xff, n & 0xff);
const KEM_SUITE = cat(ascii("KEM"), i2osp2(KEM_ID));
const HPKE_SUITE = cat(ascii("HPKE"), i2osp2(KEM_ID), i2osp2(KDF_ID), i2osp2(AEAD_ID));
const V1 = ascii("HPKE-v1");
const EMPTY: Buf = new Uint8Array(0);
/** The empty HKDF salt as an HMAC key WebCrypto accepts (§11.3). */
const ZERO_SALT_LEN = 32;

export interface Sealed {
  /** The ephemeral public key, 65 bytes. */
  enc: Uint8Array;
  /** The AES-128-GCM ciphertext with its 16-byte tag. */
  ct: Uint8Array;
}

class SealFailed extends Error {
  constructor() {
    super("papers-please: seal_failed");
  }
}

async function hmacSha256(key: Buf, data: Buf): Promise<Buf> {
  const k = await crypto.subtle.importKey(
    "raw",
    key.length === 0 ? new Uint8Array(ZERO_SALT_LEN) : key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}

/** RFC 9180 §4 LabeledExtract. */
function labeledExtract(suite: Buf, salt: Buf, label: string, ikm: Buf): Promise<Buf> {
  return hmacSha256(salt, cat(V1, suite, ascii(label), ikm));
}

/** RFC 9180 §4 LabeledExpand (HKDF-Expand, L ≤ 255·32). */
async function labeledExpand(suite: Buf, prk: Buf, label: string, info: Buf, length: number): Promise<Buf> {
  const labeled = cat(i2osp2(length), V1, suite, ascii(label), info);
  const out = new Uint8Array(length);
  let t: Buf = EMPTY;
  for (let i = 1, at = 0; at < length; i++) {
    t = await hmacSha256(prk, cat(t, labeled, Uint8Array.of(i)));
    out.set(t.subarray(0, Math.min(t.length, length - at)), at);
    at += t.length;
  }
  t.fill(0);
  return out;
}

const isBytes = (x: unknown): x is Uint8Array => x instanceof Uint8Array;

/** Checks the four arguments and takes private copies (the caller cannot change them after the check). */
function sealArgs(recipientPoint: unknown, info: unknown, aad: unknown, plaintext: unknown): [Buf, Buf, Buf, Buf] {
  if (!isBytes(recipientPoint) || !isBytes(info) || !isBytes(aad) || !isBytes(plaintext)) throw invalid();
  const pkR = new Uint8Array(recipientPoint);
  if (!isP256Point(pkR)) throw invalid();
  return [pkR, new Uint8Array(info), new Uint8Array(aad), new Uint8Array(plaintext)];
}

/**
 * Single-shot SealBase(pkR, info, aad, pt) → `{ enc, ct }` (RFC 9180 §6.1),
 * always with a fresh ephemeral key: there is no way to choose it here, so
 * no caller can reuse one (a reused ephemeral key with the same `pkR` and
 * `info` reuses the AES key and nonce, since `aad` does not enter the key
 * schedule). `recipientPoint` is the 65-byte uncompressed P-256 point;
 * anything else is refused before any WebCrypto call.
 */
export async function sealBase(recipientPoint: Uint8Array, info: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Promise<Sealed> {
  const [pkR, infoBytes, aadBytes, pt] = sealArgs(recipientPoint, info, aad, plaintext);
  return seal(null, pkR, infoBytes, aadBytes, pt);
}

/**
 * TESTS ONLY, never re-exported by the package index: SealBase with a given
 * ephemeral ECDH P-256 key pair, so known-answer vectors (RFC 9180 A.3.1,
 * hpke-release.json) reproduce `enc` and `ct`. The private key must be
 * extractable, and the pair must match (its private key's public point is
 * its public key), else `papers-please: invalid_request`.
 */
export async function sealBaseWithEphemeralForTest(
  ephemeral: CryptoKeyPair,
  recipientPoint: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Promise<Sealed> {
  const [pkR, infoBytes, aadBytes, pt] = sealArgs(recipientPoint, info, aad, plaintext);
  let matches = false;
  try {
    const jwk = (await crypto.subtle.exportKey("jwk", ephemeral.privateKey)) as JsonWebKey;
    const raw: unknown = await crypto.subtle.exportKey("raw", ephemeral.publicKey);
    if (raw instanceof ArrayBuffer && typeof jwk.x === "string" && typeof jwk.y === "string") {
      const point = new Uint8Array(raw);
      const x = b64urlDecode(jwk.x);
      const y = b64urlDecode(jwk.y);
      matches =
        point.length === 65 && x !== null && y !== null && x.length === 32 && y.length === 32 &&
        x.every((b, i) => b === point[1 + i]) && y.every((b, i) => b === point[33 + i]);
    }
  } catch {
    matches = false;
  }
  if (!matches) throw invalid();
  return seal(ephemeral, pkR, infoBytes, aadBytes, pt);
}

async function seal(ephemeral: CryptoKeyPair | null, pkR: Buf, infoBytes: Buf, aadBytes: Buf, pt: Buf): Promise<Sealed> {

  const secrets: Buf[] = [];
  try {
    // Encap (RFC 9180 §4.1): a fresh ephemeral key unless a test supplies one.
    const pair =
      ephemeral ?? ((await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair);
    const exported: unknown = await crypto.subtle.exportKey("raw", pair.publicKey);
    if (!(exported instanceof ArrayBuffer)) throw new SealFailed();
    const enc = new Uint8Array(exported);
    if (!isP256Point(enc)) throw new SealFailed();
    const recipient = await crypto.subtle.importKey("raw", pkR, { name: "ECDH", namedCurve: "P-256" }, false, []);
    // Not an inline literal: the Workers types spell the member `$public` (the runtime reads `public`),
    // and a variable passes both the DOM and the Workers typings.
    const ecdh = { name: "ECDH", public: recipient };
    const dh = new Uint8Array(await crypto.subtle.deriveBits(ecdh, pair.privateKey, 256));
    secrets.push(dh);
    const eaePrk = await labeledExtract(KEM_SUITE, EMPTY, "eae_prk", dh);
    secrets.push(eaePrk);
    const sharedSecret = await labeledExpand(KEM_SUITE, eaePrk, "shared_secret", cat(enc, pkR), N_SECRET);
    secrets.push(sharedSecret);

    // KeySchedule, mode_base (RFC 9180 §5.1): psk and psk_id empty.
    const pskIdHash = await labeledExtract(HPKE_SUITE, EMPTY, "psk_id_hash", EMPTY);
    const infoHash = await labeledExtract(HPKE_SUITE, EMPTY, "info_hash", infoBytes);
    const context = cat(Uint8Array.of(0x00), pskIdHash, infoHash);
    const secret = await labeledExtract(HPKE_SUITE, sharedSecret, "secret", EMPTY);
    secrets.push(secret);
    const key = await labeledExpand(HPKE_SUITE, secret, "key", context, N_K);
    secrets.push(key);
    // Sequence 0: the nonce is base_nonce itself.
    const nonce = await labeledExpand(HPKE_SUITE, secret, "base_nonce", context, N_N);
    secrets.push(nonce);

    const aes = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["encrypt"]);
    const ct = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aadBytes, tagLength: 128 }, aes, pt),
    );
    if (ct.length !== pt.length + 16) throw new SealFailed();
    return { enc, ct };
  } catch {
    throw new SealFailed();
  } finally {
    for (const s of secrets) s.fill(0);
    pt.fill(0);
  }
}

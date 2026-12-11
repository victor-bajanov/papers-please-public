// SPDX-License-Identifier: Apache-2.0
// PROVISIONAL (phase 4a): RFC 9180 base mode for DHKEM(P-256, HKDF-SHA256),
// HKDF-SHA256, AES-128-GCM, on WebCrypto only (ECDH, HMAC, AES-GCM). This is
// the shape a Workers implementation takes; see PROTOCOL.md §9.

import { concat, hmacSha256, utf8 } from "./enc.mjs";
import { N, bytesToInt, intToBytes, publicKey, isValidPoint, webcryptoKeys } from "./p256.mjs";

export const KEM_ID = 0x0010;
export const KDF_ID = 0x0001;
export const AEAD_ID = 0x0001;
const NSECRET = 32;
const NK = 16;
const NN = 12;
const NH = 32;

const i2osp2 = (n) => Uint8Array.of((n >> 8) & 0xff, n & 0xff);
const KEM_SUITE = concat(utf8("KEM"), i2osp2(KEM_ID));
const HPKE_SUITE = concat(utf8("HPKE"), i2osp2(KEM_ID), i2osp2(KDF_ID), i2osp2(AEAD_ID));
const V1 = utf8("HPKE-v1");

async function hkdfExpand(prk, info, L) {
  let t = new Uint8Array(0);
  const out = [];
  let size = 0;
  for (let i = 1; size < L; i++) {
    t = await hmacSha256(prk, concat(t, info, Uint8Array.of(i)));
    out.push(t);
    size += t.length;
  }
  return concat(...out).subarray(0, L);
}

const labeledExtract = (suite, salt, label, ikm) => hmacSha256(salt, concat(V1, suite, utf8(label), ikm));
const labeledExpand = (suite, prk, label, info, L) =>
  hkdfExpand(prk, concat(i2osp2(L), V1, suite, utf8(label), info), L);

/** RFC 9180 §7.1.3 DeriveKeyPair for P-256 (bitmask 0xff). Returns { sk: bigint, skBytes, pk }. */
export async function deriveKeyPair(ikm) {
  const dkpPrk = await labeledExtract(KEM_SUITE, new Uint8Array(0), "dkp_prk", ikm);
  for (let counter = 0; counter < 256; counter++) {
    const bytes = await labeledExpand(KEM_SUITE, dkpPrk, "candidate", Uint8Array.of(counter), 32);
    bytes[0] &= 0xff;
    const sk = bytesToInt(bytes);
    if (sk !== 0n && sk < N) return { sk, skBytes: intToBytes(sk), pk: publicKey(sk) };
  }
  throw new Error("DeriveKeyPairError");
}

/** DH(sk, pk) = x-coordinate of sk·pk, through WebCrypto ECDH. */
async function dh(sk, pkBytes) {
  if (!isValidPoint(pkBytes)) throw new Error("invalid public key");
  const { priv } = await webcryptoKeys(sk, "ecdh");
  const pub = await crypto.subtle.importKey("raw", pkBytes, { name: "ECDH", namedCurve: "P-256" }, false, []);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, priv, 256));
}

async function extractAndExpand(dhBytes, kemContext) {
  const eaePrk = await labeledExtract(KEM_SUITE, new Uint8Array(0), "eae_prk", dhBytes);
  return labeledExpand(KEM_SUITE, eaePrk, "shared_secret", kemContext, NSECRET);
}

/** Encap with a derived ephemeral key (ikmE), as the RFC 9180 test vectors do. */
export async function encapDeterministic(pkR, ikmE) {
  const e = await deriveKeyPair(ikmE);
  const dhBytes = await dh(e.sk, pkR);
  const enc = e.pk;
  const sharedSecret = await extractAndExpand(dhBytes, concat(enc, pkR));
  return { sharedSecret, enc, skE: e.skBytes };
}

export async function decap(enc, skR) {
  const dhBytes = await dh(skR, enc);
  return extractAndExpand(dhBytes, concat(enc, publicKey(skR)));
}

/** RFC 9180 §5.1 KeySchedule, mode_base (psk and psk_id empty). */
export async function keySchedule(sharedSecret, info) {
  const empty = new Uint8Array(0);
  const pskIdHash = await labeledExtract(HPKE_SUITE, empty, "psk_id_hash", empty);
  const infoHash = await labeledExtract(HPKE_SUITE, empty, "info_hash", info);
  const ksc = concat(Uint8Array.of(0), pskIdHash, infoHash);
  const secret = await labeledExtract(HPKE_SUITE, sharedSecret, "secret", empty);
  const key = await labeledExpand(HPKE_SUITE, secret, "key", ksc, NK);
  const baseNonce = await labeledExpand(HPKE_SUITE, secret, "base_nonce", ksc, NN);
  const exporterSecret = await labeledExpand(HPKE_SUITE, secret, "exp", ksc, NH);
  return { keyScheduleContext: ksc, secret, key, baseNonce, exporterSecret };
}

export function nonceFor(baseNonce, seq) {
  const n = baseNonce.slice();
  const s = intToBytes(BigInt(seq), NN);
  for (let i = 0; i < NN; i++) n[i] ^= s[i];
  return n;
}

export async function aeadSeal(key, nonce, aad, pt) {
  const k = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]);
  return new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, k, pt));
}

export async function aeadOpen(key, nonce, aad, ct) {
  const k = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, k, ct));
}

export async function exportSecret(exporterSecret, ctx, L) {
  return labeledExpand(HPKE_SUITE, exporterSecret, "sec", ctx, L);
}

/** Single-shot SealBase with a derived ephemeral key: one message, sequence 0. */
export async function sealBase(pkR, info, aad, pt, ikmE) {
  const { sharedSecret, enc } = await encapDeterministic(pkR, ikmE);
  const ks = await keySchedule(sharedSecret, info);
  return { enc, ct: await aeadSeal(ks.key, nonceFor(ks.baseNonce, 0), aad, pt) };
}

/** Single-shot OpenBase: throws on any failure. */
export async function openBase(skR, enc, info, aad, ct) {
  if (enc.length !== 65) throw new Error("bad enc length");
  const sharedSecret = await decap(enc, skR);
  const ks = await keySchedule(sharedSecret, info);
  return aeadOpen(ks.key, nonceFor(ks.baseNonce, 0), aad, ct);
}


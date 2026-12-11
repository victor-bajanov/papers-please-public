// SPDX-License-Identifier: Apache-2.0
/**
 * The HPKE base-mode seal (clients/pp/PROTOCOL.md §11.1–§11.4; plan D5, D30):
 * DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM on WebCrypto.
 * hpke-rfc9180-a3.json and hpke-release.json are read in place (D4);
 * hpke-release.json is consumed in full (info, aad, every value, every single
 * open and every whole response), each test counting its cases against the
 * file's own count.
 *
 * The opener below is test-only and written independently of `hpke.ts` from
 * RFC 9180 §4, §5.1 and §7.1: the server only seals.
 */
import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  b64urlDecode,
  b64urlEncode,
  hex,
  releaseInfo,
  releaseSignatureMessage,
  sealBase,
  valueAad,
  verifyReleaseSignature,
} from "../../src/index";
import * as INDEX from "../../src/index";
// The test-only hook is a module export the package index does not re-export (review finding 1).
import { sealBaseWithEphemeralForTest } from "../../src/pp/hpke";

const contractRoot = fileURLToPath(new URL("../..", import.meta.url));
/** clients/pp/testdata through node_modules' real path (see encodings.test.ts). */
const TESTDATA = resolve(realpathSync(join(contractRoot, "node_modules")), "../../../clients/pp/testdata");
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function vector(name: string): any {
  const v = JSON.parse(readFileSync(join(TESTDATA, name), "utf8"));
  expect(v.spdx, name).toBe("Apache-2.0");
  expect(v.version, name).toBe(1);
  return v;
}

const fromHex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));

// ---------------------------------------------------------------------------
// A test-only single-shot OpenBase (RFC 9180 §5.1, §5.2, §7.1.3 not needed).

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
  // RFC 2104: a key shorter than the block is zero-padded, so 32 zero bytes stand in for the empty salt.
  const k = await crypto.subtle.importKey("raw", key.length === 0 ? new Uint8Array(32) : cat(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, cat(data)));
}
const extract = (suite: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) =>
  hmac(salt, cat(te.encode("HPKE-v1"), suite, te.encode(label), ikm));
async function expand(suite: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, len: number) {
  const labeled = cat(be2(len), te.encode("HPKE-v1"), suite, te.encode(label), info);
  let t: Uint8Array<ArrayBuffer> = new Uint8Array(0);
  let out: Uint8Array<ArrayBuffer> = new Uint8Array(0);
  for (let i = 1; out.length < len; i++) {
    t = await hmac(prk, cat(t, labeled, Uint8Array.of(i)));
    out = cat(out, t);
  }
  return out.subarray(0, len);
}

async function ecdhPrivate(d: Uint8Array, point: Uint8Array): Promise<CryptoKey> {
  const jwk = { kty: "EC", crv: "P-256", d: b64urlEncode(d), x: b64urlEncode(point.subarray(1, 33)), y: b64urlEncode(point.subarray(33, 65)) };
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
}

/** OpenBase, sequence 0. Throws on any failure. */
async function openBase(skR: CryptoKey, pkR: Uint8Array, enc: Uint8Array, info: Uint8Array, aad: Uint8Array, ct: Uint8Array): Promise<Uint8Array> {
  if (enc.length !== 65) throw new Error("enc");
  const pkE = await crypto.subtle.importKey("raw", cat(enc), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const dh = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: pkE }, skR, 256));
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

async function opens(...args: Parameters<typeof openBase>): Promise<Uint8Array | null> {
  try {
    return await openBase(...args);
  } catch {
    return null;
  }
}

/** The P-256 group order. */
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/**
 * RFC 9180 §7.1.3 DeriveKeyPair for P-256 (bitmask 0xff), the scalar only: the
 * vectors give the matching public point as `enc`, so no scalar multiplication is needed.
 */
async function deriveSecretScalar(ikm: Uint8Array): Promise<Uint8Array> {
  const prk = await extract(KEM_ID, new Uint8Array(0), "dkp_prk", ikm);
  for (let counter = 0; counter < 256; counter++) {
    const candidate = await expand(KEM_ID, prk, "candidate", Uint8Array.of(counter), 32);
    let sk = 0n;
    for (const x of candidate) sk = (sk << 8n) | BigInt(x);
    if (sk !== 0n && sk < ORDER) return candidate;
  }
  throw new Error("DeriveKeyPairError");
}

// ---------------------------------------------------------------------------

const H = vector("hpke-release.json");

describe("RFC 9180 A.3.1 (hpke-rfc9180-a3.json)", () => {
  it("RFC 9180 A.3.1: with skEm/pkEm imported as the ephemeral key, enc and the first ciphertext match", async () => {
    const a3 = vector("hpke-rfc9180-a3.json");
    const v = a3.vector;
    expect([v.mode, v.kem_id, v.kdf_id, v.aead_id]).toEqual([0, 16, 1, 1]);
    const pkEm = fromHex(v.pkEm);
    const ephemeral: CryptoKeyPair = {
      privateKey: await ecdhPrivate(fromHex(v.skEm), pkEm),
      publicKey: await crypto.subtle.importKey("raw", pkEm, { name: "ECDH", namedCurve: "P-256" }, true, []),
    };
    const first = v.encryptions.find((e: { sequence: number }) => e.sequence === 0);
    expect(v.encryptions.length).toBe(6);
    const sealed = await sealBaseWithEphemeralForTest(ephemeral, fromHex(v.pkRm), fromHex(v.info), fromHex(first.aad), fromHex(first.pt));
    expect(hex(sealed.enc)).toBe(v.enc);
    expect(hex(sealed.ct)).toBe(first.ct);
    // And the test opener agrees with the RFC.
    const skR = await ecdhPrivate(fromHex(v.skRm), fromHex(v.pkRm));
    const pt = await openBase(skR, fromHex(v.pkRm), sealed.enc, fromHex(v.info), fromHex(first.aad), sealed.ct);
    expect(hex(pt)).toBe(first.pt);
  });
});

describe("hpke-release.json (PROTOCOL.md §11)", () => {
  it("hpke-release.json: info and aad bytes match; each vector ciphertext opens with skR in a test-only opener", async () => {
    expect([H.suite.mode, H.suite.kem_id, H.suite.kdf_id, H.suite.aead_id]).toEqual([0, 16, 1, 1]);
    const info = releaseInfo(H.deviceId, H.approvalId, H.requestDigest);
    expect(hex(info)).toBe(H.infoHex);
    expect(b64urlEncode(fromHex(H.recipient.pkR))).toBe(H.recipient.pkRBase64url);
    const skR = await ecdhPrivate(fromHex(H.recipient.skR), fromHex(H.recipient.pkR));
    const other = await ecdhPrivate(fromHex(H.otherRecipient.skR), fromHex(H.otherRecipient.pkR));

    let values = 0;
    for (const v of H.values) {
      const m = v.mapping;
      const aad = valueAad(m.name, m.ref, m.version, m.field);
      expect(hex(aad), m.name).toBe(v.aadHex);
      expect(b64urlEncode(fromHex(v.encHex)), m.name).toBe(v.enc);
      expect(b64urlEncode(fromHex(v.ctHex)), m.name).toBe(v.ct);
      expect(hex(te.encode(v.plaintextText)), m.name).toBe(v.plaintextHex);
      const pt = await openBase(skR, fromHex(H.recipient.pkR), fromHex(v.encHex), info, aad, fromHex(v.ctHex));
      expect(hex(pt), m.name).toBe(v.plaintextHex);
      values++;
    }
    expect(values).toBe(H.values.length);
    expect(values).toBe(2);
    expect(H.mapping.map((m: { name: string }) => m.name)).toEqual(H.values.map((v: { mapping: { name: string } }) => v.mapping.name));

    let good = 0;
    let bad = 0;
    for (const o of H.opens) {
      const [sk, pk] = o.skR === "recipient" ? [skR, H.recipient.pkR] : o.skR === "other" ? [other, H.otherRecipient.pkR] : [null, null];
      if (sk === null) throw new Error(`unknown recipient in ${o.name}`);
      const pt = await opens(sk, fromHex(pk), fromHex(o.encHex), fromHex(o.infoHex), fromHex(o.aadHex), fromHex(o.ctHex));
      if (o.expect.ok === true) {
        expect(pt === null ? null : hex(pt), o.name).toBe(o.expect.plaintextHex);
        good++;
      } else if (o.expect.ok === false) {
        expect(pt, o.name).toBeNull();
        bad++;
      } else {
        throw new Error(`unknown case ${o.name}`);
      }
    }
    expect(good + bad).toBe(H.opens.length);
    expect([good, bad]).toEqual([3, 11]);
  });

  it("hpke-release.json: the real seal path, with the ephemeral key DeriveKeyPair(ikmE), reproduces every value byte for byte", async () => {
    const info = releaseInfo(H.deviceId, H.approvalId, H.requestDigest);
    let n = 0;
    for (const v of H.values) {
      const m = v.mapping;
      const enc = fromHex(v.encHex);
      const ephemeral: CryptoKeyPair = {
        privateKey: await ecdhPrivate(await deriveSecretScalar(fromHex(v.ikmE)), enc),
        publicKey: await crypto.subtle.importKey("raw", enc, { name: "ECDH", namedCurve: "P-256" }, true, []),
      };
      const sealed = await sealBaseWithEphemeralForTest(ephemeral, fromHex(H.recipient.pkR), info, valueAad(m.name, m.ref, m.version, m.field), fromHex(v.plaintextHex));
      expect(hex(sealed.enc), m.name).toBe(v.encHex);
      expect(hex(sealed.ct), m.name).toBe(v.ctHex);
      n++;
    }
    expect(n).toBe(H.values.length);
    expect(n).toBe(2);
  });

  it("hpke-release.json: every whole response passes or fails the §11.4 checks as stated", async () => {
    const info = releaseInfo(H.deviceId, H.approvalId, H.requestDigest);
    const serverPoint = fromHex(H.serverKey.publicKey);
    const skR = await ecdhPrivate(fromHex(H.recipient.skR), fromHex(H.recipient.pkR));
    const pkR = fromHex(H.recipient.pkR);
    const codes: string[] = H.releaseCodesInCheckOrder;
    const mapping: Array<{ name: string; ref: string; version?: string; field: string }> = H.mapping;
    const byName = (a: string, b: string) => Buffer.compare(Buffer.from(a), Buffer.from(b));

    /** The client's §11.4, in order. */
    async function check(values: Array<{ name: string; enc: string; ct: string }>, sig: unknown) {
      const names = values.map((v) => v.name);
      if (new Set(names).size !== names.length) return { ok: false, code: codes[0] };
      const want = mapping.map((m) => m.name);
      if (names.length !== want.length || !want.every((n) => names.includes(n))) return { ok: false, code: codes[1] };
      const decoded: Array<{ name: string; enc: Uint8Array; ct: Uint8Array }> = [];
      for (const v of values) {
        const enc = b64urlDecode(v.enc);
        const ct = b64urlDecode(v.ct);
        if (enc === null || ct === null || enc.length !== H.sizeLimits.enc || ct.length < H.sizeLimits.ctMin || ct.length > H.sizeLimits.ctMax) {
          return { ok: false, code: codes[2] };
        }
        decoded.push({ name: v.name, enc, ct });
      }
      if (typeof sig !== "string" || !(await verifyReleaseSignature(serverPoint, releaseSignatureMessage(info, decoded), sig))) {
        return { ok: false, code: codes[3] };
      }
      for (const m of [...mapping].sort((a, b) => byName(a.name, b.name))) {
        const d = decoded.find((x) => x.name === m.name)!;
        const pt = await opens(skR, pkR, d.enc, info, valueAad(m.name, m.ref, m.version, m.field), d.ct);
        if (pt === null) return { ok: false, code: codes[4] };
        if (pt.length < 8) return { ok: false, code: codes[5] };
        if (pt.length > 32768) return { ok: false, code: codes[6] };
        if (pt.includes(0)) return { ok: false, code: codes[7] };
      }
      return { ok: true, names: [...names].sort(byName) };
    }

    let ok = 0;
    let refused = 0;
    let messages = 0;
    for (const r of H.responses) {
      const got = await check(r.values, r.serverSignature);
      if (r.expect.ok === true) {
        expect(got, r.name).toEqual({ ok: true, names: r.expect.names });
        ok++;
      } else if (r.expect.ok === false) {
        expect(got, r.name).toEqual({ ok: false, code: r.expect.code });
        refused++;
      } else {
        throw new Error(`unknown case ${r.name}`);
      }
      // The signed message the generator wrote, reproduced wherever every enc and ct decodes.
      const decoded = r.values.map((v: { name: string; enc: string; ct: string }) => ({ name: v.name, enc: b64urlDecode(v.enc), ct: b64urlDecode(v.ct) }));
      if (decoded.every((d: { enc: unknown; ct: unknown }) => d.enc !== null && d.ct !== null)) {
        expect(hex(releaseSignatureMessage(info, decoded)), r.name).toBe(r.signedMessageHex);
        messages++;
      }
    }
    expect(ok + refused).toBe(H.responses.length);
    expect([ok, refused, messages]).toEqual([4, 12, 15]);
  });
});

describe("sealBase", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function recipient() {
    const pair = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair;
    return { sk: pair.privateKey, pk: new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)) };
  }

  it("seal then open round-trips 8 and 32 768 byte values", async () => {
    const r = await recipient();
    const info = releaseInfo(H.deviceId, H.approvalId, H.requestDigest);
    for (const size of [8, 32768]) {
      const pt = crypto.getRandomValues(new Uint8Array(Math.min(size, 65536)));
      const aad = valueAad("NAME", "ref", undefined, "credential");
      const a = await sealBase(r.pk, info, aad, pt);
      const b = await sealBase(r.pk, info, aad, pt);
      expect(a.enc.length).toBe(65);
      expect(a.ct.length).toBe(size + 16);
      // A fresh ephemeral key per call.
      expect(hex(a.enc)).not.toBe(hex(b.enc));
      expect(hex(a.ct)).not.toBe(hex(b.ct));
      expect(hex((await openBase(r.sk, r.pk, a.enc, info, aad, a.ct)))).toBe(hex(pt));
      expect(hex((await openBase(r.sk, r.pk, b.enc, info, aad, b.ct)))).toBe(hex(pt));
      // Bound to info and aad.
      expect(await opens(r.sk, r.pk, a.enc, releaseInfo(H.deviceId, "AAAAAAAAAAAAAAAAAAAAAA", H.requestDigest), aad, a.ct)).toBeNull();
      expect(await opens(r.sk, r.pk, a.enc, info, valueAad("NAME", "ref", "1", "credential"), a.ct)).toBeNull();
    }
  });

  it("an invalid recipient point is refused before any work", async () => {
    const subtle = crypto.subtle;
    const spies = (["generateKey", "importKey", "deriveBits", "encrypt", "sign", "exportKey", "digest"] as const).map((m) => vi.spyOn(subtle, m));
    const good = fromHex(H.recipient.pkR);
    const offCurve = new Uint8Array(good);
    offCurve[64] = offCurve[64]! ^ 1;
    const compressed = cat(Uint8Array.of(0x02), good.subarray(1, 33));
    const bad: unknown[] = [offCurve, compressed, good.subarray(0, 64), cat(good, Uint8Array.of(0)), new Uint8Array(65), "BEjv", null, undefined, Array.from(good)];
    for (const point of bad) {
      await expect(sealBase(point as Uint8Array, new Uint8Array(1), new Uint8Array(1), new Uint8Array(8))).rejects.toThrow(/^papers-please: invalid_request$/);
    }
    for (const s of spies) expect(s).not.toHaveBeenCalled();
    // Arguments that are not bytes are refused the same way.
    for (const args of [
      [good, "info", new Uint8Array(1), new Uint8Array(8)],
      [good, new Uint8Array(1), null, new Uint8Array(8)],
      [good, new Uint8Array(1), new Uint8Array(1), "plaintext"],
    ]) {
      await expect(sealBase(...(args as [Uint8Array, Uint8Array, Uint8Array, Uint8Array]))).rejects.toThrow(/^papers-please: invalid_request$/);
    }
    for (const s of spies) expect(s).not.toHaveBeenCalled();
  });

  it("a failure inside WebCrypto surfaces as one fixed message", async () => {
    const r = await recipient();
    const wrongKind = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    await expect(sealBaseWithEphemeralForTest(wrongKind, r.pk, new Uint8Array(1), new Uint8Array(1), new Uint8Array(8))).rejects.toThrow(/^papers-please: seal_failed$/);
  });
});

describe("choosing the ephemeral key (review finding 1)", () => {
  it("the package index offers no way to choose the ephemeral key", async () => {
    expect(Object.keys(INDEX).filter((k) => /ephemeral|fortest/i.test(k))).toEqual([]);
    expect(INDEX.sealBase.length).toBe(4);
    const r = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
    const pk = new Uint8Array(await crypto.subtle.exportKey("raw", r.publicKey));
    const fixed = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
    const fixedEnc = hex(new Uint8Array(await crypto.subtle.exportKey("raw", fixed.publicKey)));
    const pt = new Uint8Array(8).fill(65);
    // @ts-expect-error sealBase takes exactly four arguments; a fifth is a type error and is ignored.
    const a = await sealBase(pk, new Uint8Array(1), new Uint8Array(1), pt, { ephemeral: fixed });
    // @ts-expect-error as above.
    const b = await sealBase(pk, new Uint8Array(1), new Uint8Array(1), pt, { ephemeral: fixed });
    expect(hex(a.enc)).not.toBe(fixedEnc);
    expect(hex(b.enc)).not.toBe(fixedEnc);
    expect(hex(a.enc)).not.toBe(hex(b.enc));
  });

  it("the test hook refuses a key pair whose halves do not match", async () => {
    const one = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
    const two = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
    const pk = fromHex(H.recipient.pkR);
    await expect(
      sealBaseWithEphemeralForTest({ privateKey: one.privateKey, publicKey: two.publicKey }, pk, new Uint8Array(1), new Uint8Array(1), new Uint8Array(8)),
    ).rejects.toThrow(/^papers-please: invalid_request$/);
    const ok = await sealBaseWithEphemeralForTest(one, pk, new Uint8Array(1), new Uint8Array(1), new Uint8Array(8));
    expect(hex(ok.enc)).toBe(hex(new Uint8Array(await crypto.subtle.exportKey("raw", one.publicKey))));
  });
});

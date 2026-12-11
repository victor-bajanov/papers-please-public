// SPDX-License-Identifier: BUSL-1.1
/**
 * device/seal.ts (phase 4b P4B-08; D30, D46): one value sealed per call with
 * a fresh ephemeral key, its plaintext bytes zeroed once sealed; the value
 * set signed only when every name is unique and every `enc` and `ct` has the
 * size the client accepts (PROTOCOL.md §11.4 check 3); the 200 body in name
 * order with `leaseSeconds: 0`.
 */
import { b64urlDecode, b64urlEncode, hex, releaseInfo, releaseSignatureMessage, valueAad, verifyReleaseSignature } from "@papers-please/contract";
import { afterEach, describe, expect, it, vi } from "vitest";
import { releaseBody, sealValue, signValueSet, type SealedValue } from "../../src/device/seal";
import { H, opens, testServerKeyJwk, testServerPoint } from "../harness/pp-client";

const INFO = releaseInfo(H.deviceId, H.approvalId, H.requestDigest);
const ENTRY = { name: "API_TOKEN", ref: "cf-prod", field: "credential" };

async function recipient(): Promise<{ sk: CryptoKey; pk: Uint8Array }> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair;
  return { sk: pair.privateKey, pk: new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer) };
}

async function signingKey(): Promise<CryptoKey> {
  return crypto.subtle.importKey("jwk", testServerKeyJwk(), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
}

const bytes = (s: string) => new TextEncoder().encode(s);

function sealed(name: string, enc = 65, ct = 24): SealedValue {
  const e = new Uint8Array(enc);
  if (enc > 0) e[0] = 4;
  return { name, enc: e, ct: new Uint8Array(ct) };
}

describe("device/seal: sealValue", () => {
  afterEach(() => vi.restoreAllMocks());

  it("a sealed value opens with the recipient key under its own info and aad only", async () => {
    const r = await recipient();
    const s = await sealValue(r.pk, INFO, ENTRY, bytes("value-0123456789"));
    expect(s.name).toBe(ENTRY.name);
    expect(s.enc.length).toBe(65);
    expect(s.ct.length).toBe(16 + 16);
    const aad = valueAad(ENTRY.name, ENTRY.ref, undefined, ENTRY.field);
    expect(new TextDecoder().decode((await opens(r.sk, r.pk, s.enc, INFO, aad, s.ct))!)).toBe("value-0123456789");
    // another field, another version, another approval: no open
    expect(await opens(r.sk, r.pk, s.enc, INFO, valueAad(ENTRY.name, ENTRY.ref, undefined, "other"), s.ct)).toBeNull();
    expect(await opens(r.sk, r.pk, s.enc, INFO, valueAad(ENTRY.name, ENTRY.ref, "1", ENTRY.field), s.ct)).toBeNull();
    expect(await opens(r.sk, r.pk, s.enc, releaseInfo(H.deviceId, "AAAAAAAAAAAAAAAAAAAAAA", H.requestDigest), aad, s.ct)).toBeNull();
    // a versioned entry binds its version
    const v = await sealValue(r.pk, INFO, { ...ENTRY, version: "3" }, bytes("value-0123456789"));
    expect(await opens(r.sk, r.pk, v.enc, INFO, valueAad(ENTRY.name, ENTRY.ref, "3", ENTRY.field), v.ct)).not.toBeNull();
  });

  it("each value gets a fresh ephemeral key", async () => {
    const r = await recipient();
    const a = await sealValue(r.pk, INFO, ENTRY, bytes("same-value-12345"));
    const b = await sealValue(r.pk, INFO, ENTRY, bytes("same-value-12345"));
    expect(hex(a.enc)).not.toBe(hex(b.enc));
    expect(hex(a.ct)).not.toBe(hex(b.ct));
  });

  it("the plaintext bytes it was given are zeroed once sealed, and also when sealing fails", async () => {
    const r = await recipient();
    const pt = bytes("value-0123456789");
    await sealValue(r.pk, INFO, ENTRY, pt);
    expect(pt.every((b) => b === 0)).toBe(true);
    const bad = bytes("value-0123456789");
    await expect(sealValue(new Uint8Array(65), INFO, ENTRY, bad)).rejects.toThrow(/^papers-please vault: seal_failed$/);
    expect(bad.every((b) => b === 0)).toBe(true);
  });

  it("a value under 8 bytes, over 32 768 bytes or with a NUL is refused before any WebCrypto work", async () => {
    const r = await recipient();
    const subtle = crypto.subtle;
    const spies = (["generateKey", "importKey", "deriveBits", "encrypt", "sign", "exportKey"] as const).map((m) => vi.spyOn(subtle, m));
    for (const pt of [new Uint8Array(7).fill(65), new Uint8Array(32769).fill(65), bytes("abc\u0000defgh")]) {
      await expect(sealValue(r.pk, INFO, ENTRY, pt)).rejects.toThrow(/^papers-please vault: seal_failed$/);
      expect(pt.every((b) => b === 0)).toBe(true);
    }
    for (const s of spies) expect(s).not.toHaveBeenCalled();
    // 8 and 32 768 bytes seal
    vi.restoreAllMocks();
    for (const n of [8, 32768]) expect((await sealValue(r.pk, INFO, ENTRY, new Uint8Array(n).fill(66))).ct.length).toBe(n + 16);
  });

  it("an error never carries the value, the entry or the key", async () => {
    const pt = bytes("SECRET-VALUE-canary-77");
    const e = await sealValue(new Uint8Array(65), INFO, { name: "CANARY_NAME", ref: "canary-ref", field: "canary-field" }, pt).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(Error);
    expect(String((e as Error).message)).toBe("papers-please vault: seal_failed");
    expect(JSON.stringify(e)).not.toMatch(/canary|SECRET/i);
  });
});

describe("device/seal: signValueSet", () => {
  afterEach(() => vi.restoreAllMocks());

  it("signs the section 11.5 message over the set, which verifies with the test server point", async () => {
    const r = await recipient();
    const values = [await sealValue(r.pk, INFO, { ...ENTRY, name: "B_TOKEN" }, bytes("bbbbbbbbbb")), await sealValue(r.pk, INFO, { ...ENTRY, name: "A_TOKEN" }, bytes("aaaaaaaaaa"))];
    const sig = await signValueSet(await signingKey(), INFO, values);
    expect(sig).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(await verifyReleaseSignature(testServerPoint().point, releaseSignatureMessage(INFO, values), sig)).toBe(true);
    expect(await verifyReleaseSignature(testServerPoint("otherServerKey").point, releaseSignatureMessage(INFO, values), sig)).toBe(false);
  });

  it("a value set with a repeated name is never signed", async () => {
    const key = await signingKey();
    const sign = vi.spyOn(crypto.subtle, "sign");
    await expect(signValueSet(key, INFO, [sealed("A"), sealed("B"), sealed("A")])).rejects.toThrow(/^papers-please vault: sign_refused$/);
    expect(sign).not.toHaveBeenCalled();
  });

  it("an enc that is not 65 bytes or a ct outside 24..32 784 bytes is never signed", async () => {
    const key = await signingKey();
    const sign = vi.spyOn(crypto.subtle, "sign");
    for (const v of [sealed("A", 64), sealed("A", 66), sealed("A", 65, 23), sealed("A", 65, 32785), sealed("A", 0, 24)]) {
      await expect(signValueSet(key, INFO, [sealed("B"), v])).rejects.toThrow(/^papers-please vault: sign_refused$/);
    }
    expect(sign).not.toHaveBeenCalled();
    vi.restoreAllMocks();
    // the bounds themselves sign
    expect(await signValueSet(key, INFO, [sealed("A", 65, 24), sealed("B", 65, 32784)])).toMatch(/^[A-Za-z0-9_-]{86}$/);
  });

  it("an empty set, a non-array, a name that is not a string and more than 25 values are never signed", async () => {
    const key = await signingKey();
    const sign = vi.spyOn(crypto.subtle, "sign");
    const many = Array.from({ length: 26 }, (_, i) => sealed(`N${i}`));
    for (const values of [[], null, "AB", [{ name: 1, enc: new Uint8Array(65), ct: new Uint8Array(24) }], [{ name: "\ud800", enc: new Uint8Array(65), ct: new Uint8Array(24) }], many]) {
      await expect(signValueSet(key, INFO, values as SealedValue[]), String(values)).rejects.toThrow(/^papers-please vault: sign_refused$/);
    }
    expect(sign).not.toHaveBeenCalled();
  });

  it("a key that cannot sign is a fixed refusal", async () => {
    const ecdh = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair;
    await expect(signValueSet(ecdh.privateKey, INFO, [sealed("A")])).rejects.toThrow(/^papers-please vault: sign_refused$/);
  });
});

describe("device/seal: releaseBody", () => {
  it("lists values in UTF-8 name order with leaseSeconds 0 and canonical base64url", () => {
    const a = sealed("～");
    const b = sealed("\u{1f600}");
    const z = sealed("Z");
    const body = releaseBody([b, z, a], "sig");
    expect(Object.keys(body)).toEqual(["ok", "leaseSeconds", "values", "serverSignature"]);
    expect(body.ok).toBe(true);
    expect(body.leaseSeconds).toBe(0);
    expect(body.serverSignature).toBe("sig");
    expect(body.values.map((v) => v.name)).toEqual(["Z", "～", "\u{1f600}"]);
    for (const v of body.values) {
      expect(Object.keys(v)).toEqual(["name", "enc", "ct"]);
      expect(b64urlEncode(b64urlDecode(v.enc)!)).toBe(v.enc);
      expect(b64urlDecode(v.enc)!.length).toBe(65);
      expect(b64urlDecode(v.ct)!.length).toBe(24);
    }
  });
});

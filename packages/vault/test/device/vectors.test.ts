// SPDX-License-Identifier: BUSL-1.1
/**
 * B2 in workerd (phase 4b P4B-08): the HPKE and release-signature vectors,
 * which the contract's Node tests consume, reproduce in the runtime the
 * vault Worker runs in, and the vault's own seal and signer produce what the
 * client accepts. The vector files are read in place (D4) and consumed in
 * full; every loop counts its cases against the file's own count, so a
 * skipped or unknown case fails.
 *
 * The seal is proven by opening it with the vector recipient key in the
 * test-only opener (test/harness/pp-client.ts), never by choosing the
 * ephemeral key: the contract's test hook is not in its package index (D46).
 */
import { b64urlDecode, b64urlEncode, concat, hex, releaseInfo, releaseSignatureMessage, serverKeyIdOf, valueAad, verifyReleaseSignature, type ReleaseSignedValue } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { releaseBody, sealValue, signValueSet } from "../../src/device/seal";
import { TEST_DEVICE_VARS, TEST_RELEASE_KEY } from "../harness/pool";
import { checkRelease, ecdhPrivate, fromHex, H, opens, R, testServerKeyJwk, testServerPoint, vectorRecipient, type MappingEntry } from "../harness/pp-client";

const te = new TextEncoder();

describe("workerd WebCrypto as the seal uses it", () => {
  it("ECDH deriveBits works with the `public` member and exportKey('raw') returns an ArrayBuffer", async () => {
    const a = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair;
    const b = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair;
    const rawA: unknown = await crypto.subtle.exportKey("raw", a.publicKey);
    const rawB: unknown = await crypto.subtle.exportKey("raw", b.publicKey);
    expect(rawA).toBeInstanceOf(ArrayBuffer);
    expect(rawB).toBeInstanceOf(ArrayBuffer);
    expect((rawA as ArrayBuffer).byteLength).toBe(65);
    // The member is spelled `public` at run time (the Workers typings call it `$public`).
    const ab = { name: "ECDH", public: b.publicKey };
    const ba = { name: "ECDH", public: a.publicKey };
    const x = new Uint8Array(await crypto.subtle.deriveBits(ab, a.privateKey, 256));
    const y = new Uint8Array(await crypto.subtle.deriveBits(ba, b.privateKey, 256));
    expect(x.length).toBe(32);
    expect(hex(x)).toBe(hex(y));
  });
});

describe("hpke-release.json in workerd (PROTOCOL.md section 11.2 to section 11.4)", () => {
  it("hpke-release.json reproduces in workerd: info, aad, every value, every single open and every whole response", async () => {
    expect([H.spdx, H.version]).toEqual(["Apache-2.0", 1]);
    expect([H.suite.mode, H.suite.kem_id, H.suite.kdf_id, H.suite.aead_id]).toEqual([0, 16, 1, 1]);
    const info = releaseInfo(H.deviceId, H.approvalId, H.requestDigest);
    expect(hex(info)).toBe(H.infoHex);
    const recipient = await vectorRecipient();
    expect(recipient.recipientKey).toBe(H.recipient.pkRBase64url);
    const other = await ecdhPrivate(fromHex(H.otherRecipient.skR), fromHex(H.otherRecipient.pkR));

    let values = 0;
    for (const v of H.values) {
      const m = v.mapping;
      const aad = valueAad(m.name, m.ref, m.version, m.field);
      expect(hex(aad), m.name).toBe(v.aadHex);
      expect(b64urlEncode(fromHex(v.encHex)), m.name).toBe(v.enc);
      expect(b64urlEncode(fromHex(v.ctHex)), m.name).toBe(v.ct);
      expect(hex(te.encode(v.plaintextText)), m.name).toBe(v.plaintextHex);
      const pt = await opens(recipient.sk, recipient.pk, fromHex(v.encHex), info, aad, fromHex(v.ctHex));
      expect(pt === null ? null : hex(pt), m.name).toBe(v.plaintextHex);
      values++;
    }
    expect(values).toBe(H.values.length);
    expect(values).toBe(2);

    let good = 0;
    let bad = 0;
    for (const o of H.opens) {
      const [sk, pk] = o.skR === "recipient" ? [recipient.sk, H.recipient.pkR] : o.skR === "other" ? [other, H.otherRecipient.pkR] : [null, null];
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

    const serverPoint = fromHex(H.serverKey.publicKey);
    const codes: string[] = H.releaseCodesInCheckOrder;
    expect(codes).toEqual(["duplicate_name", "name_set_mismatch", "open_failed", "bad_server_signature", "open_failed", "too_short", "too_long", "contains_nul"]);
    let ok = 0;
    let refused = 0;
    let messages = 0;
    for (const r of H.responses) {
      const got = await checkRelease({
        deviceId: H.deviceId,
        approvalId: H.approvalId,
        requestDigest: H.requestDigest,
        mapping: H.mapping,
        serverPoint,
        recipient,
        values: r.values,
        serverSignature: r.serverSignature,
      });
      if (r.expect.ok === true) {
        expect(got.ok, r.name).toBe(true);
        expect(Object.keys((got as { plaintexts: object }).plaintexts).sort(), r.name).toEqual([...r.expect.names].sort());
        ok++;
      } else if (r.expect.ok === false) {
        expect(got, r.name).toEqual({ ok: false, code: r.expect.code });
        refused++;
      } else {
        throw new Error(`unknown case ${r.name}`);
      }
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

describe("release-signature.json in workerd (PROTOCOL.md section 11.5)", () => {
  it("release-signature.json reproduces in workerd: the message, every signature case, every encoding and every response", async () => {
    expect([R.spdx, R.version, R.domain]).toEqual(["Apache-2.0", 1, "papers-please-pp-release-sig-v1"]);
    const { point, serverKeyId } = testServerPoint();
    expect(await serverKeyIdOf(point)).toBe(serverKeyId);
    expect(b64urlEncode(point)).toBe(R.serverKey.publicKeyBase64url);
    const info = releaseInfo(R.deviceId, R.approvalId, R.requestDigest);
    expect(hex(info)).toBe(R.infoHex);
    const decoded: ReleaseSignedValue[] = R.release.valuesInNameOrder.map((v: { name: string; enc: string; ct: string }) => ({ name: v.name, enc: b64urlDecode(v.enc)!, ct: b64urlDecode(v.ct)! }));
    const message = releaseSignatureMessage(info, decoded);
    expect(hex(message)).toBe(R.release.messageHex);
    expect(hex(b64urlDecode(R.release.serverSignature)!)).toBe(R.release.signatureHex);
    expect(await verifyReleaseSignature(point, message, R.release.serverSignature)).toBe(true);
    expect(R.release.sIsLow).toBe(false);

    let valid = 0;
    let invalid = 0;
    for (const c of R.signatures) {
      expect(await verifyReleaseSignature(fromHex(c.publicKey), fromHex(c.messageHex), fromHex(c.signatureHex)), c.name).toBe(c.valid);
      if (c.valid === true) valid++;
      else if (c.valid === false) invalid++;
      else throw new Error(`unknown case ${c.name}`);
    }
    expect(valid + invalid).toBe(R.signatures.length);
    expect([valid, invalid]).toEqual([3, 14]);

    let goodEnc = 0;
    let badEnc = 0;
    for (const c of R.encodings) {
      expect(await verifyReleaseSignature(point, message, c.serverSignature), c.name).toBe(c.valid);
      if (c.valid === true) goodEnc++;
      else if (c.valid === false) badEnc++;
      else throw new Error(`unknown case ${c.name}`);
    }
    expect(goodEnc + badEnc).toBe(R.encodings.length);
    expect([goodEnc, badEnc]).toEqual([2, 7]);

    // Whole responses through the client's §11.4 order with the hpke-release.json recipient.
    const recipient = await vectorRecipient();
    let ok = 0;
    let refused = 0;
    for (const r of R.responses) {
      const got = await checkRelease({
        deviceId: R.deviceId,
        approvalId: R.approvalId,
        requestDigest: R.requestDigest,
        mapping: H.mapping,
        serverPoint: point,
        recipient,
        values: r.values,
        serverSignature: r.serverSignature,
      });
      if (r.expect.ok === true) {
        expect(got.ok, r.name).toBe(true);
        ok++;
      } else if (r.expect.ok === false) {
        expect(got, r.name).toEqual({ ok: false, code: r.expect.code });
        refused++;
      } else {
        throw new Error(`unknown case ${r.name}`);
      }
    }
    expect(ok + refused).toBe(R.responses.length);
    expect([ok, refused]).toEqual([3, 12]);
  });
});

describe("the vault's seal and signer against the vectors", () => {
  it("the pools' test release key is release-signature.json's test server key", async () => {
    expect(TEST_RELEASE_KEY.jwk).toEqual(testServerKeyJwk());
    expect(TEST_RELEASE_KEY.serverKeyId).toBe(R.serverKey.serverKeyId);
    const point = concat(Uint8Array.of(4), b64urlDecode(TEST_RELEASE_KEY.jwk.x)!, b64urlDecode(TEST_RELEASE_KEY.jwk.y)!);
    expect(await serverKeyIdOf(point)).toBe(TEST_RELEASE_KEY.serverKeyId);
    expect(JSON.parse(TEST_DEVICE_VARS.PP_RELEASE_KEY_ACME)).toEqual(TEST_RELEASE_KEY.jwk);
  });

  it("a sealed value opens with the test recipient key, and the signed set passes every client check", async () => {
    const recipient = await vectorRecipient();
    const info = releaseInfo(H.deviceId, H.approvalId, H.requestDigest);
    const jwk = testServerKeyJwk();
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const mapping: MappingEntry[] = H.mapping;
    expect(mapping.length).toBe(H.values.length);
    const sealed = [];
    for (const v of H.values) {
      const pt = te.encode(v.plaintextText);
      const s = await sealValue(recipient.pk, info, v.mapping, pt);
      // The plaintext bytes handed over are zeroed once sealed.
      expect(pt.every((b) => b === 0)).toBe(true);
      expect(s.enc.length).toBe(65);
      // A fresh ephemeral key, never the vector's.
      expect(hex(s.enc)).not.toBe(v.encHex);
      const opened = await opens(recipient.sk, recipient.pk, s.enc, info, valueAad(v.mapping.name, v.mapping.ref, v.mapping.version, v.mapping.field), s.ct);
      expect(opened === null ? null : new TextDecoder().decode(opened)).toBe(v.plaintextText);
      sealed.push(s);
    }
    const signature = await signValueSet(key, info, sealed);
    const body = releaseBody(sealed, signature);
    const got = await checkRelease({
      deviceId: H.deviceId,
      approvalId: H.approvalId,
      requestDigest: H.requestDigest,
      mapping,
      serverPoint: testServerPoint().point,
      recipient,
      values: body.values,
      serverSignature: body.serverSignature,
    });
    expect(got).toEqual({ ok: true, plaintexts: Object.fromEntries(H.values.map((v: { mapping: { name: string }; plaintextText: string }) => [v.mapping.name, v.plaintextText])) });
  });
});

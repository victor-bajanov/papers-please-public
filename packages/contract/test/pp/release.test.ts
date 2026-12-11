// SPDX-License-Identifier: Apache-2.0
/**
 * The server's release signature (clients/pp/PROTOCOL.md §11.5, §11.4 check
 * 4; plan D30, E5). release-signature.json is read in place (D4) and consumed
 * in full: the message, every byte-level signature case, every
 * `serverSignature` encoding and every whole response, each test counting
 * its cases against the file's own count.
 */
import { readFileSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  P256_ORDER,
  b64urlDecode,
  b64urlEncode,
  hex,
  releaseInfo,
  releaseSignatureMessage,
  serverKeyIdOf,
  signRelease,
  valueAad,
  verifyReleaseSignature,
  type ReleaseSignedValue,
} from "../../src/index";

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
const R = vector("release-signature.json");
const SERVER_POINT = fromHex(R.serverKey.publicKey);
/** The main scenario's mapping (hpke-release.json), for the response cases' check 2. */
const MAPPING_NAMES: string[] = vector("hpke-release.json").mapping.map((m: { name: string }) => m.name);

function decodedValues(values: Array<{ name: string; enc: string; ct: string }>): ReleaseSignedValue[] {
  return values.map((v) => ({ name: v.name, enc: b64urlDecode(v.enc)!, ct: b64urlDecode(v.ct)! }));
}

/** S in the other form: `n − s`. */
function otherS(sig: Uint8Array): Uint8Array {
  let s = 0n;
  for (const x of sig.subarray(32)) s = (s << 8n) | BigInt(x);
  s = P256_ORDER - s;
  const out = new Uint8Array(sig);
  for (let i = 63; i >= 32; i--) {
    out[i] = Number(s & 0xffn);
    s >>= 8n;
  }
  return out;
}

async function importServerKey(pkcs8: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("pkcs8", Buffer.from(pkcs8, "base64"), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
}

describe("release-signature.json (PROTOCOL.md §11.5)", () => {
  it("release-signature.json: the message bytes match; every verification case is accepted or refused as stated", async () => {
    expect(R.domain).toBe("papers-please-pp-release-sig-v1");
    expect(await serverKeyIdOf(SERVER_POINT)).toBe(R.serverKey.serverKeyId);
    expect(b64urlEncode(SERVER_POINT)).toBe(R.serverKey.publicKeyBase64url);
    const info = releaseInfo(R.deviceId, R.approvalId, R.requestDigest);
    expect(hex(info)).toBe(R.infoHex);
    const message = releaseSignatureMessage(info, decodedValues(R.release.valuesInNameOrder));
    expect(hex(message)).toBe(R.release.messageHex);
    expect(hex(b64urlDecode(R.release.serverSignature)!)).toBe(R.release.signatureHex);
    expect(await verifyReleaseSignature(SERVER_POINT, message, R.release.serverSignature)).toBe(true);
    // The vector's signature is high-S as computed; the client accepts it.
    expect(R.release.sIsLow).toBe(false);

    let valid = 0;
    let invalid = 0;
    for (const c of R.signatures) {
      const got = await verifyReleaseSignature(fromHex(c.publicKey), fromHex(c.messageHex), fromHex(c.signatureHex));
      expect(got, c.name).toBe(c.valid);
      if (c.valid === true) valid++;
      else if (c.valid === false) invalid++;
      else throw new Error(`unknown case ${c.name}`);
    }
    expect(valid + invalid).toBe(R.signatures.length);
    expect([valid, invalid]).toEqual([3, 14]);

    let goodEnc = 0;
    let badEnc = 0;
    for (const c of R.encodings) {
      expect(await verifyReleaseSignature(SERVER_POINT, message, c.serverSignature), c.name).toBe(c.valid);
      if (c.valid === true) goodEnc++;
      else if (c.valid === false) badEnc++;
      else throw new Error(`unknown case ${c.name}`);
    }
    expect(goodEnc + badEnc).toBe(R.encodings.length);
    expect([goodEnc, badEnc]).toEqual([2, 7]);

    // Whole responses, §11.4 checks 1–4 (every refusal here is at check 4 or before; opening is hpke.test.ts).
    let ok = 0;
    let refused = 0;
    for (const r of R.responses) {
      const got = await checksOneToFour(info, r.values, r.serverSignature);
      if (r.expect.ok === true) {
        expect(got, r.name).toEqual({ ok: true });
        ok++;
      } else if (r.expect.ok === false) {
        expect(["duplicate_name", "name_set_mismatch", "open_failed", "bad_server_signature"], r.name).toContain(r.expect.code);
        expect(got, r.name).toEqual({ ok: false, code: r.expect.code });
        refused++;
      } else {
        throw new Error(`unknown case ${r.name}`);
      }
    }
    expect(ok + refused).toBe(R.responses.length);
    expect([ok, refused]).toEqual([3, 12]);
  });

  it("a WebCrypto signature over the main message verifies in both S forms", async () => {
    const key = await importServerKey(R.serverKey.pkcs8);
    const message = fromHex(R.release.messageHex);
    for (let i = 0; i < 8; i++) {
      const text = await signRelease(key, message);
      expect(text).toMatch(/^[A-Za-z0-9_-]{86}$/);
      const raw = b64urlDecode(text)!;
      expect(raw.length).toBe(64);
      expect(await verifyReleaseSignature(SERVER_POINT, message, text)).toBe(true);
      expect(await verifyReleaseSignature(SERVER_POINT, message, otherS(raw))).toBe(true);
      expect(await verifyReleaseSignature(SERVER_POINT, message, b64urlEncode(otherS(raw)))).toBe(true);
      // Not by another key, not over another message.
      expect(await verifyReleaseSignature(fromHex(R.otherServerKey.publicKey), message, text)).toBe(false);
      const flipped = new Uint8Array(message);
      flipped[flipped.length - 1] = flipped[flipped.length - 1]! ^ 1;
      expect(await verifyReleaseSignature(SERVER_POINT, flipped, text)).toBe(false);
    }
  });

  it("values in any order give the same message", () => {
    const info = fromHex(R.infoHex);
    const values = decodedValues(R.release.valuesInNameOrder);
    const extra: ReleaseSignedValue = { name: "Z_LAST", enc: values[0]!.enc, ct: values[1]!.ct };
    const three = [...values, extra];
    const want = hex(releaseSignatureMessage(info, three));
    const perms = [
      [0, 1, 2],
      [0, 2, 1],
      [1, 0, 2],
      [1, 2, 0],
      [2, 0, 1],
      [2, 1, 0],
    ];
    for (const p of perms) expect(hex(releaseSignatureMessage(info, p.map((i) => three[i]!)))).toBe(want);
    expect(hex(releaseSignatureMessage(info, [...values].reverse()))).toBe(R.release.messageHex);
    // Byte order of UTF-8, not UTF-16 order: U+FF5E sorts before U+1F600 in UTF-8 but after it in UTF-16.
    const a: ReleaseSignedValue = { name: "～", enc: values[0]!.enc, ct: values[0]!.ct };
    const b: ReleaseSignedValue = { name: "\u{1f600}", enc: values[1]!.enc, ct: values[1]!.ct };
    expect(hex(releaseSignatureMessage(info, [b, a]))).toBe(hex(releaseSignatureMessage(info, [a, b])));
    const m = releaseSignatureMessage(info, [b, a]);
    const firstName = new TextDecoder().decode(m.subarray(4 + 31 + 4 + info.length + 4 + 4, 4 + 31 + 4 + info.length + 4 + 4 + 3));
    expect(firstName).toBe("～");
  });

  it("the empty value set gives the pinned n = 0 message", () => {
    const empty = R.signatures.find((c: { name: string }) => c.name === "an empty value set (n = 0), signed");
    expect(hex(releaseSignatureMessage(fromHex(R.infoHex), []))).toBe(empty.messageHex);
  });

  it("info and aad refuse what they cannot encode, with one fixed message", () => {
    const bad: Array<() => unknown> = [
      () => releaseInfo("not-a-device-id", R.approvalId, R.requestDigest),
      () => releaseInfo(R.deviceId, "short", R.requestDigest),
      () => releaseInfo(R.deviceId, R.approvalId, R.requestDigest.toUpperCase()),
      () => releaseInfo(R.deviceId, R.approvalId, R.requestDigest.slice(1)),
      () => valueAad("\ud800", "ref", undefined, "field"),
      () => valueAad("NAME", 7 as unknown as string, undefined, "field"),
      () => valueAad("NAME", "ref", null as unknown as undefined, "field"),
      () => releaseSignatureMessage(fromHex(R.infoHex), [{ name: "A", enc: "x" as unknown as Uint8Array, ct: new Uint8Array(24) }]),
    ];
    for (const f of bad) expect(f).toThrow(/^papers-please: invalid_request$/);
  });

  it("releaseSignatureMessage refuses a sparse, array-like or non-array value list with the fixed message", () => {
    const info = fromHex(R.infoHex);
    const [v] = decodedValues(R.release.valuesInNameOrder);
    // eslint-disable-next-line no-sparse-arrays
    const sparse = [, v] as unknown as ReleaseSignedValue[];
    const lists: unknown[] = [sparse, new Array(2), [null], [undefined], { length: 1, 0: v }, "AB", null, undefined, 7];
    for (const values of lists) {
      expect(() => releaseSignatureMessage(info, values as ReleaseSignedValue[]), String(values)).toThrow(/^papers-please: invalid_request$/);
    }
  });

  it("signRelease refuses a key that cannot sign, with one fixed message", async () => {
    const ecdh = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"])) as CryptoKeyPair;
    const verifyOnly = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    for (const key of [ecdh.privateKey, verifyOnly.publicKey, null as unknown as CryptoKey]) {
      await expect(signRelease(key, new Uint8Array(8))).rejects.toThrow(/^papers-please: release_sign_failed$/);
    }
    await expect(signRelease(verifyOnly.privateKey, "text" as unknown as Uint8Array)).rejects.toThrow(/^papers-please: release_sign_failed$/);
  });

  it("verifyReleaseSignature is false, never a throw, for any malformed argument", async () => {
    const message = fromHex(R.release.messageHex);
    const sig = R.release.serverSignature;
    const cases: Array<[unknown, unknown, unknown]> = [
      [SERVER_POINT.subarray(0, 64), message, sig],
      [new Uint8Array(65), message, sig],
      [null, message, sig],
      [SERVER_POINT, "message", sig],
      [SERVER_POINT, null, sig],
      [SERVER_POINT, message, 42],
      [SERVER_POINT, message, undefined],
      [SERVER_POINT, message, new Uint8Array(0)],
    ];
    for (const [p, m, s] of cases) {
      expect(await verifyReleaseSignature(p as Uint8Array, m as Uint8Array, s as string)).toBe(false);
    }
  });
});

/** The client's §11.4 checks 1 to 4 against the main mapping and the pinned server key. */
async function checksOneToFour(info: Uint8Array, values: Array<{ name: string; enc: string; ct: string }>, sig: unknown) {
  const names = values.map((v) => v.name);
  if (new Set(names).size !== names.length) return { ok: false, code: "duplicate_name" };
  if (names.length !== MAPPING_NAMES.length || !MAPPING_NAMES.every((n) => names.includes(n))) return { ok: false, code: "name_set_mismatch" };
  const decoded: ReleaseSignedValue[] = [];
  for (const v of values) {
    const enc = b64urlDecode(v.enc);
    const ct = b64urlDecode(v.ct);
    if (enc === null || ct === null || enc.length !== 65 || ct.length < 24 || ct.length > 32784) return { ok: false, code: "open_failed" };
    decoded.push({ name: v.name, enc, ct });
  }
  if (typeof sig !== "string" || !(await verifyReleaseSignature(SERVER_POINT, releaseSignatureMessage(info, decoded), sig))) {
    return { ok: false, code: "bad_server_signature" };
  }
  return { ok: true };
}

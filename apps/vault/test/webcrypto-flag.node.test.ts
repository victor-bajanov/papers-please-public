// SPDX-License-Identifier: BUSL-1.1
/**
 * D20: `webcrypto_modern_algorithms` changes nothing the vault already does
 * with WebCrypto, and adds ML-DSA-44.
 *
 * One inline module runs in Miniflare 5 twice, at the vault config's date
 * (`wrangler.jsonc`, or the public tree's `wrangler.example.jsonc`),
 * once with `compatibilityFlags: []` and once with exactly the vault config's
 * flags (`["webcrypto_modern_algorithms"]`). On fixed inputs it does every
 * operation the card lists: SHA-256 and SHA-512 digests; ECDSA P-256 sign
 * and verify (verify of a fixed signature), import and export as JWK, raw,
 * SPKI and PKCS#8; ECDH P-256 `deriveBits`; HMAC-SHA-256; AES-GCM with a fixed
 * IV; HKDF; RSASSA-PKCS1-v1_5 and Ed25519 verify of fixed vectors; Ed25519
 * sign with a fixed v1 PKCS#8 key (deterministic); the error name for an
 * unknown algorithm. Every output is byte-identical across the two runs;
 * the randomised ECDSA signature is compared by verifying it, not by bytes.
 * Node's own WebCrypto recomputes the deterministic outputs as an
 * independent check. With the flag, ML-DSA-44 imports a raw seed and signs
 * (2420 bytes); without it, the import throws NotSupportedError.
 *
 * Public test data only: the P-256 key is the "TEST KEY — never enrol"
 * release key of clients/pp/testdata/release-signature.json (as in
 * packages/vault/test/harness/pool.ts), the ECDH peer and the RSA key were
 * generated once for this test, and the Ed25519 vector is RFC 8032 section
 * 7.1, test 1.
 */
import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { beforeAll, describe, expect, it } from "vitest";
import { appConfigPath } from "./support/config-path";
import { parseJsonc } from "./support/jsonc";

const APP_DIR = fileURLToPath(new URL("..", import.meta.url));
const CONFIG = parseJsonc(readFileSync(appConfigPath(APP_DIR), "utf8")) as Record<string, any>;
const DATE: string = CONFIG.compatibility_date;
const FLAGS: string[] = CONFIG.compatibility_flags;

const MESSAGE = "papers-please webcrypto flag check v1";
const EC_JWK = { kty: "EC", crv: "P-256", x: "s0nziEETMK6MPURzFYO5pgUrE3FDAdsXE5LeK3H4L2E", y: "GqIcM-HDuu5Fg1vzHmHQ2Pa2uXdId9T1_g7gtg_zSLY", d: "CWIZyDC2WWEc1Dg_0d0LHE_fhC-SFtj7zYfAUap1b24" };
const PEER_JWK = { kty: "EC", crv: "P-256", x: "CYC4D2FX9VJt8jUDITobOO_K88cYnWHUOjVR2colSaw", y: "aGWlU85GJTzUrsBygO2el-ZAMoOFq78zeV5zl8sZzvg" };
/** ECDSA P-256 / SHA-256 signature of MESSAGE by EC_JWK, made once (IEEE P1363 form). */
const ECDSA_SIG = "u-GmfRlf--mC0z7cDy06QEHcYc-t4Y9RIetHLP19CmzuRLFM136EZ4u9xomh-QIZQHw7i0gZcCcSMUUbTmUmvA";
/** An RSA-2048 public key (SPKI) and its RSASSA-PKCS1-v1_5 / SHA-256 signature of MESSAGE, made once. */
const RSA_SPKI = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnGisk5rR0r0VbEXbhIv_o4myV1642FlV8_n7H-5ZkjtleCH6rJqbfJQ7UNrjv5xHcvWMPcQX48ViyMAD7NgUKp2BeA1xkrrxD1d6-L_Nrt_qwFkdvXF1pUui36uU8cOvlC5IjOLAg4KmRCavkyH8CyH2YKS871ARv2L9IrEUstEWwcA2bYE7lVKyvJAj_Gs1kDiYh-Xjqv9dfYO3_BQzkK5iGRVKVcuNlw_elCDPXH77XR5dUCgjGIRKy5agClVaG_NSnMRr6oCID1HKSNKT_nYz5jU6p0hBDLx6MVW8sBaC95zNehYUINLpVviHhyoB60-4NofakqfG1HbQw7tqMQIDAQAB";
const RSA_SIG = "PmWJnQv9ORbZkoGJ2-hGBV6IgaQEPKrDmGrp8Bpbye91UyBse498k9H_I10apwYiUZMwD_3W8rhabRIJk8Dwk1G6isZXJaZqeXD0Ad8zIaj4-zLq7YX_92ztiVYoKfMZ-9EGh_WEnsLVBIviEq9WkEvYnQn3w7sFYwrQX_RR83gfGXbt63PXzI3GVDHPTHJOXxIO4c4_WUEUWcyzwzeIek9uEmavGv3HALB9Wjtge4yGpyRe6h68B3KAMfxdQ1inm-jDMoo7EhIRKrlUHB6FJSy8BExbgJaBD9QfvRoQY6uiTCRBEnr3husK6bZUIzhYrXbMWsDDKCMZNGhuUr7SAQ";
/** RFC 8032 section 7.1, test 1: secret key, public key, and the signature of the empty message. */
const ED_SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const ED_PUB = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const ED_SIG = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
/** A v1 PKCS#8 (RFC 8410) wrapping of ED_SEED. */
const ED_PKCS8 = `302e020100300506032b657004220420${ED_SEED}`;
const HMAC_KEY = "0b".repeat(32);
const AES_KEY = Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, "0")).join("");
const AES_IV = "07".repeat(12);
const HKDF_IKM = "0b".repeat(22);
const HKDF_SALT = "000102030405060708090a0b0c";
const HKDF_INFO = "f0f1f2f3f4f5f6f7f8f9";
const MLDSA_SEED = AES_KEY;

/** The module both runs execute: every operation, on the inputs above, answered as JSON. */
const PROBE = `
const MESSAGE = ${JSON.stringify(MESSAGE)};
const EC_JWK = ${JSON.stringify(EC_JWK)};
const PEER_JWK = ${JSON.stringify(PEER_JWK)};
const I = ${JSON.stringify({ ECDSA_SIG, RSA_SPKI, RSA_SIG, ED_PUB, ED_SIG, ED_PKCS8, HMAC_KEY, AES_KEY, AES_IV, HKDF_IKM, HKDF_SALT, HKDF_INFO, MLDSA_SEED })};
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const unb64u = (t) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
async function attempt(f) {
  try { return { ok: true, value: await f() }; } catch (e) { return { ok: false, name: e && e.name }; }
}
export default {
  async fetch() {
    const s = crypto.subtle;
    const msg = new TextEncoder().encode(MESSAGE);
    const o = {};
    o.sha256 = hex(await s.digest("SHA-256", msg));
    o.sha512 = hex(await s.digest("SHA-512", msg));
    const ecdsa = { name: "ECDSA", namedCurve: "P-256" };
    const priv = await s.importKey("jwk", EC_JWK, ecdsa, true, ["sign"]);
    const { d: _d, ...pubJwk } = EC_JWK;
    const pub = await s.importKey("jwk", pubJwk, ecdsa, true, ["verify"]);
    const sig = await s.sign({ name: "ECDSA", hash: "SHA-256" }, priv, msg);
    o.ecdsaSignVerifies = await s.verify({ name: "ECDSA", hash: "SHA-256" }, pub, sig, msg);
    o.ecdsaSignature = hex(sig);
    o.ecdsaFixedVerifies = await s.verify({ name: "ECDSA", hash: "SHA-256" }, pub, unb64u(I.ECDSA_SIG), msg);
    o.ecdsaFixedOtherMessage = await s.verify({ name: "ECDSA", hash: "SHA-256" }, pub, unb64u(I.ECDSA_SIG), msg.slice(1));
    o.ecJwkPrivate = await s.exportKey("jwk", priv);
    o.ecJwkPublic = await s.exportKey("jwk", pub);
    o.ecRaw = hex(await s.exportKey("raw", pub));
    o.ecSpki = hex(await s.exportKey("spki", pub));
    const pkcs8 = await s.exportKey("pkcs8", priv);
    o.ecPkcs8 = hex(pkcs8);
    const fromRaw = await s.importKey("raw", unhex(o.ecRaw), ecdsa, true, ["verify"]);
    const fromSpki = await s.importKey("spki", unhex(o.ecSpki), ecdsa, true, ["verify"]);
    const fromPkcs8 = await s.importKey("pkcs8", pkcs8, ecdsa, true, ["sign"]);
    o.ecReimported = [hex(await s.exportKey("raw", fromRaw)), hex(await s.exportKey("raw", fromSpki)), (await s.exportKey("jwk", fromPkcs8)).d];
    const ecdhPriv = await s.importKey("jwk", EC_JWK, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const ecdhPeer = await s.importKey("jwk", PEER_JWK, { name: "ECDH", namedCurve: "P-256" }, false, []);
    o.ecdh = hex(await s.deriveBits({ name: "ECDH", public: ecdhPeer }, ecdhPriv, 256));
    const hmacKey = await s.importKey("raw", unhex(I.HMAC_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    o.hmac = hex(await s.sign("HMAC", hmacKey, msg));
    const aesKey = await s.importKey("raw", unhex(I.AES_KEY), "AES-GCM", false, ["encrypt", "decrypt"]);
    const iv = unhex(I.AES_IV);
    const ct = await s.encrypt({ name: "AES-GCM", iv }, aesKey, msg);
    o.aesGcm = hex(ct);
    o.aesGcmDecrypted = new TextDecoder().decode(await s.decrypt({ name: "AES-GCM", iv }, aesKey, ct));
    const ikm = await s.importKey("raw", unhex(I.HKDF_IKM), "HKDF", false, ["deriveBits"]);
    o.hkdf = hex(await s.deriveBits({ name: "HKDF", hash: "SHA-256", salt: unhex(I.HKDF_SALT), info: unhex(I.HKDF_INFO) }, ikm, 336));
    const rsaPub = await s.importKey("spki", unb64u(I.RSA_SPKI), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    o.rsaVerifies = await s.verify("RSASSA-PKCS1-v1_5", rsaPub, unb64u(I.RSA_SIG), msg);
    o.rsaOtherMessage = await s.verify("RSASSA-PKCS1-v1_5", rsaPub, unb64u(I.RSA_SIG), msg.slice(1));
    const edPub = await s.importKey("raw", unhex(I.ED_PUB), { name: "Ed25519" }, true, ["verify"]);
    o.ed25519FixedVerifies = await s.verify("Ed25519", edPub, unhex(I.ED_SIG), new Uint8Array(0));
    const edPriv = await s.importKey("pkcs8", unhex(I.ED_PKCS8), { name: "Ed25519" }, false, ["sign"]);
    o.ed25519SignEmpty = hex(await s.sign("Ed25519", edPriv, new Uint8Array(0)));
    o.ed25519Sign = hex(await s.sign("Ed25519", edPriv, msg));
    o.unknownAlgorithm = await attempt(() => s.digest("PP-NO-SUCH-ALGORITHM", msg));
    o.mldsa44 = await attempt(async () => {
      const key = await s.importKey("raw-seed", unhex(I.MLDSA_SEED), { name: "ML-DSA-44" }, false, ["sign"]);
      return (await s.sign({ name: "ML-DSA-44" }, key, msg)).byteLength;
    });
    return Response.json(o);
  },
};`;

type Probe = Record<string, any>;

async function run(flags: string[]): Promise<Probe> {
  const mf = new Miniflare({
    workers: [
      {
        config: {
          name: "webcrypto-probe",
          compatibilityDate: DATE,
          compatibilityFlags: flags,
          manifest: { mainModule: "probe.mjs", modulesRoot: APP_DIR, modules: { "probe.mjs": { type: "esm", contents: PROBE } } },
          env: {},
        },
      },
    ],
  });
  try {
    const res = await mf.dispatchFetch("http://probe.test/");
    return (await res.json()) as Probe;
  } finally {
    await mf.dispose();
  }
}

const { subtle } = webcrypto;
const hex = (b: ArrayBuffer): string => Buffer.from(b).toString("hex");
const unhex = (h: string): Uint8Array => Uint8Array.from(Buffer.from(h, "hex"));

let without: Probe;
let withFlag: Probe;

beforeAll(async () => {
  without = await run([]);
  withFlag = await run(FLAGS);
}, 120_000);

/** The outputs that must not depend on the flag: all but ML-DSA-44 and the randomised ECDSA signature bytes. */
function shared(p: Probe): Probe {
  const { mldsa44: _m, ecdsaSignature: _s, ...rest } = p;
  return rest;
}

describe("webcrypto_modern_algorithms in the vault's runtime (D20)", () => {
  it("runs at the vault config's date, with exactly its flags and with none", () => {
    expect(DATE).toBe("2026-11-01");
    expect(FLAGS).toEqual(["webcrypto_modern_algorithms"]);
  });

  it("every existing operation gives byte-identical outputs with and without the flag", () => {
    expect(Object.keys(shared(without)).sort()).toEqual(Object.keys(shared(withFlag)).sort());
    expect(shared(withFlag)).toEqual(shared(without));
  });

  it("the outputs are right, by Node's own WebCrypto and the fixed vectors", async () => {
    const msg = new TextEncoder().encode(MESSAGE);
    for (const p of [without, withFlag]) {
      expect(p.sha256).toBe(hex(await subtle.digest("SHA-256", msg)));
      expect(p.sha512).toBe(hex(await subtle.digest("SHA-512", msg)));
      expect([p.ecdsaSignVerifies, p.ecdsaFixedVerifies, p.ecdsaFixedOtherMessage]).toEqual([true, true, false]);
      expect(p.ecJwkPrivate).toMatchObject(EC_JWK);
      expect(p.ecJwkPublic).toMatchObject({ kty: "EC", crv: "P-256", x: EC_JWK.x, y: EC_JWK.y });
      expect(p.ecJwkPublic.d).toBeUndefined();
      const nodePub = await subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: EC_JWK.x, y: EC_JWK.y }, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
      expect(p.ecRaw).toBe(hex(await subtle.exportKey("raw", nodePub)));
      expect(p.ecSpki).toBe(hex(await subtle.exportKey("spki", nodePub)));
      expect(p.ecReimported).toEqual([p.ecRaw, p.ecRaw, EC_JWK.d]);
      // the workerd PKCS#8 imports in Node as the same private key
      const fromPkcs8 = await subtle.importKey("pkcs8", unhex(p.ecPkcs8), { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
      expect((await subtle.exportKey("jwk", fromPkcs8)).d).toBe(EC_JWK.d);
      // the workerd signature of this run verifies in Node too
      expect(await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, nodePub, unhex(p.ecdsaSignature), msg)).toBe(true);
      const ecdhPriv = await subtle.importKey("jwk", EC_JWK, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
      const ecdhPeer = await subtle.importKey("jwk", PEER_JWK, { name: "ECDH", namedCurve: "P-256" }, false, []);
      expect(p.ecdh).toBe(hex(await subtle.deriveBits({ name: "ECDH", public: ecdhPeer }, ecdhPriv, 256)));
      const hmacKey = await subtle.importKey("raw", unhex(HMAC_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      expect(p.hmac).toBe(hex(await subtle.sign("HMAC", hmacKey, msg)));
      const aesKey = await subtle.importKey("raw", unhex(AES_KEY), "AES-GCM", false, ["encrypt"]);
      expect(p.aesGcm).toBe(hex(await subtle.encrypt({ name: "AES-GCM", iv: unhex(AES_IV) }, aesKey, msg)));
      expect(p.aesGcmDecrypted).toBe(MESSAGE);
      const ikm = await subtle.importKey("raw", unhex(HKDF_IKM), "HKDF", false, ["deriveBits"]);
      expect(p.hkdf).toBe(hex(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: unhex(HKDF_SALT), info: unhex(HKDF_INFO) }, ikm, 336)));
      expect([p.rsaVerifies, p.rsaOtherMessage]).toEqual([true, false]);
      expect(p.ed25519FixedVerifies).toBe(true);
      // Ed25519 is deterministic: the fixed key signs the empty message to RFC 8032's signature, and MESSAGE as Node does
      expect(p.ed25519SignEmpty).toBe(ED_SIG);
      const nodeEd = await subtle.importKey("pkcs8", unhex(ED_PKCS8), { name: "Ed25519" }, false, ["sign"]);
      expect(p.ed25519Sign).toBe(hex(await subtle.sign({ name: "Ed25519" }, nodeEd, msg)));
      expect(p.unknownAlgorithm).toEqual({ ok: false, name: "NotSupportedError" });
    }
  });

  it("with the flag, ML-DSA-44 imports a raw seed and signs (2420 bytes); without, it throws NotSupportedError", () => {
    expect(withFlag.mldsa44).toEqual({ ok: true, value: 2420 });
    expect(without.mldsa44).toEqual({ ok: false, name: "NotSupportedError" });
  });
});

// SPDX-License-Identifier: BUSL-1.1
// SSH signatures (D2, D3, plan SB13): ssh-ed25519 signs the data with Ed25519;
// ssh-mldsa44-ed25519 is OpenSSH's composite (ssh-mldsa-eddsa.c): M' =
// "CompositeAlgorithmSignatures2025" ‖ label ‖ u8(0) ‖ SHA-512(data), signed by
// ML-DSA-44 with context = label and by Ed25519; signature = ML-DSA (2420) ‖
// Ed25519 (64). The vault signs with WebCrypto only (D3); @noble/post-quantum
// is used here to verify, independently. ML-DSA output is hedged, so no
// known-answer test is possible for it: OpenSSH's own .sig verifying under this
// module's M' is what pins the construction. Runs in the workers pool.
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import { parseSigningKey, type SigningKeyMaterial } from "../../src/sign/key-material";
import { COMPOSITE_LABEL, COMPOSITE_PREFIX, compositeMessage, sshSignatureBlob } from "../../src/sign/ssh-signer";
import * as V from "../fixtures/openssh/vectors";

const enc = new TextEncoder();
const ed = V.opensshParts(V.VECTORS.ed25519.key);
const ml = V.opensshParts(V.VECTORS.mldsa44.key);
const mlPub = ml.publicKey.slice(0, 1312);
const mlEdPub = ml.publicKey.slice(1312);
const message = enc.encode(V.VECTORS.signedData);

const openssh = (fileText: string): SigningKeyMaterial => ({ kind: "openssh-base64", value: V.d9Line(fileText) });

async function edVerify(publicKey: Uint8Array, signature: Uint8Array, data: Uint8Array): Promise<boolean> {
  const k = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify({ name: "Ed25519" }, k, signature, data);
}

/** M' built here from its parts, so a test can change one part. */
async function mPrime(prefix: string, label: string, ctx: Uint8Array | null, hash: "SHA-512" | "SHA-256", data: Uint8Array): Promise<Uint8Array> {
  const h = new Uint8Array(await crypto.subtle.digest(hash, data));
  return V.cat(enc.encode(prefix), enc.encode(label), ctx === null ? new Uint8Array(0) : V.cat(Uint8Array.of(ctx.length), ctx), h);
}

describe("sign/ssh-signer: ssh-ed25519", () => {
  it("Ed25519 over OpenSSH's SSHSIG signed-data equals the signature inside ed25519.sig (KAT)", async () => {
    const sig = V.parseArmouredSshsig(V.VECTORS.ed25519.sig);
    expect(sig.namespace).toBe(V.VECTORS.namespace);
    expect(sig.hashAlgorithm).toBe("sha512");
    const data = await V.sshsigSignedData(sig.namespace, "sha512", message);
    // from the OpenSSH file (D9 form) and from the same seed as an SSH Key item's PKCS#8: both give OpenSSH's bytes
    const fromFile = await parseSigningKey(openssh(V.VECTORS.ed25519.key));
    expect([...(await fromFile.sign(data))]).toEqual([...sig.signatureBlob]);
    const fromPkcs8 = await parseSigningKey({ kind: "pkcs8-pem", value: V.pkcs8Pem(V.pkcs8v2(ed.seeds.slice(0, 32), ed.publicKey)) });
    expect([...(await fromPkcs8.sign(data))]).toEqual([...sig.signatureBlob]);
  });

  it("sshSignatureBlob is string \"ssh-ed25519\" ‖ string sig(64), over the data itself", async () => {
    const key = await crypto.subtle.importKey("pkcs8", V.pkcs8v1(ed.seeds.slice(0, 32)), { name: "Ed25519" }, false, ["sign"]);
    const data = enc.encode("any bytes at all");
    const blob = await sshSignatureBlob("ssh-ed25519", data, { ed25519: key });
    const { algorithm, signature } = V.splitSignatureBlob(blob);
    expect(algorithm).toBe("ssh-ed25519");
    expect(signature.length).toBe(64);
    expect(blob.length).toBe(4 + 11 + 4 + 64);
    expect(await edVerify(ed.publicKey, signature, data)).toBe(true);
  });
});

describe("sign/ssh-signer: ssh-mldsa44-ed25519 (OpenSSH's composite)", () => {
  it("the constants are OpenSSH's", () => {
    expect(COMPOSITE_PREFIX).toBe("CompositeAlgorithmSignatures2025");
    expect(COMPOSITE_LABEL).toBe("COMPSIG-MLDSA44-Ed25519-SHA512");
  });

  it("OpenSSH's mldsa44-ed25519.sig verifies with this module's M' and noble ml_dsa44 (context = label) and WebCrypto Ed25519", async () => {
    const sig = V.parseArmouredSshsig(V.VECTORS.mldsa44.sig);
    expect(V.equalBytes(sig.publicKey, V.pubLineBlob(V.VECTORS.mldsa44.pub))).toBe(true);
    const data = await V.sshsigSignedData(sig.namespace, sig.hashAlgorithm as "sha512", message);
    const { algorithm, signature } = V.splitSignatureBlob(sig.signatureBlob);
    expect(algorithm).toBe("ssh-mldsa44-ed25519");
    expect(signature.length).toBe(2484);
    const m = await compositeMessage(data);
    expect(V.equalBytes(m, await mPrime(COMPOSITE_PREFIX, COMPOSITE_LABEL, new Uint8Array(0), "SHA-512", data))).toBe(true);
    expect(ml_dsa44.verify(signature.slice(0, 2420), m, mlPub, { context: enc.encode(COMPOSITE_LABEL) })).toBe(true);
    expect(await edVerify(mlEdPub, signature.slice(2420), m)).toBe(true);
  });

  it("a wrong context or prefix makes the OpenSSH vector fail (the test proves it pins the construction)", async () => {
    const sig = V.parseArmouredSshsig(V.VECTORS.mldsa44.sig);
    const data = await V.sshsigSignedData(sig.namespace, "sha512", message);
    const { signature } = V.splitSignatureBlob(sig.signatureBlob);
    const mlSig = signature.slice(0, 2420);
    const edSig = signature.slice(2420);
    const label = enc.encode(COMPOSITE_LABEL);
    const good = await compositeMessage(data);
    // ML-DSA's context: none, empty, another label
    expect(ml_dsa44.verify(mlSig, good, mlPub)).toBe(false);
    expect(ml_dsa44.verify(mlSig, good, mlPub, { context: new Uint8Array(0) })).toBe(false);
    expect(ml_dsa44.verify(mlSig, good, mlPub, { context: enc.encode("COMPSIG-MLDSA44-Ed25519-SHA256") })).toBe(false);
    // M' with one part changed: prefix, label, no context-length byte, SHA-256, the data unhashed
    const wrong = [
      await mPrime("CompositeAlgorithmSignatures2024", COMPOSITE_LABEL, new Uint8Array(0), "SHA-512", data),
      await mPrime(COMPOSITE_PREFIX, "COMPSIG-MLDSA44-Ed25519", new Uint8Array(0), "SHA-512", data),
      await mPrime(COMPOSITE_PREFIX, COMPOSITE_LABEL, null, "SHA-512", data),
      await mPrime(COMPOSITE_PREFIX, COMPOSITE_LABEL, new Uint8Array(0), "SHA-256", data),
      data,
    ];
    for (const m of wrong) {
      expect(ml_dsa44.verify(mlSig, m, mlPub, { context: label })).toBe(false);
      expect(await edVerify(mlEdPub, edSig, m)).toBe(false);
    }
    // and the halves in the other order fail
    expect(ml_dsa44.verify(signature.slice(64), good, mlPub, { context: label })).toBe(false);
  });

  it("a composite signature this module makes verifies the same way and has 2484 bytes", async () => {
    const key = await parseSigningKey(openssh(V.VECTORS.mldsa44.key));
    for (const data of [await V.sshsigSignedData("git", "sha512", enc.encode("tree 0\n")), new Uint8Array(0), new Uint8Array(65536).fill(0xa5)]) {
      const k = data.length === 0 ? key : await parseSigningKey(openssh(V.VECTORS.mldsa44.key));
      const blob = await k.sign(data);
      const { algorithm, signature } = V.splitSignatureBlob(blob);
      expect(algorithm).toBe("ssh-mldsa44-ed25519");
      expect(signature.length).toBe(2484);
      expect(blob.length).toBe(4 + 19 + 4 + 2484);
      const m = await mPrime(COMPOSITE_PREFIX, COMPOSITE_LABEL, new Uint8Array(0), "SHA-512", data);
      expect(ml_dsa44.verify(signature.slice(0, 2420), m, mlPub, { context: enc.encode(COMPOSITE_LABEL) })).toBe(true);
      expect(await edVerify(mlEdPub, signature.slice(2420), m)).toBe(true);
    }
  });

  it("sshSignatureBlob refuses a composite without both keys, an unknown type, or data that is not bytes or over 64 KiB", async () => {
    const edKey = await crypto.subtle.importKey("pkcs8", V.pkcs8v1(ed.seeds.slice(0, 32)), { name: "Ed25519" }, false, ["sign"]);
    const data = new Uint8Array(4);
    await expect(sshSignatureBlob("ssh-mldsa44-ed25519", data, { ed25519: edKey })).rejects.toThrow();
    await expect(sshSignatureBlob("ssh-rsa" as never, data, { ed25519: edKey })).rejects.toThrow();
    await expect(sshSignatureBlob("ssh-ed25519", "data" as never, { ed25519: edKey })).rejects.toThrow();
    await expect(sshSignatureBlob("ssh-ed25519", new Uint8Array(65537), { ed25519: edKey })).rejects.toThrow();
  });
});

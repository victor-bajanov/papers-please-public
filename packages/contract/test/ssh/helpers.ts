// SPDX-License-Identifier: Apache-2.0
/**
 * Test-only SSH encoders and host keys, written independently of src/ssh
 * (node:crypto for hashes and keys), so the parsers are checked against
 * another implementation.
 */
import { createHash, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const subtle = webcrypto.subtle;
const enc = new TextEncoder();

export const VECTORS = fileURLToPath(new URL("../vectors/openssh/", import.meta.url));
export function vectorFile(name: string): Uint8Array {
  return new Uint8Array(readFileSync(VECTORS + name));
}
export function vectorText(name: string): string {
  return readFileSync(VECTORS + name, "utf8");
}

export function cat(...p: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(p.reduce((n, x) => n + x.length, 0));
  let at = 0;
  for (const x of p) {
    out.set(x, at);
    at += x.length;
  }
  return out;
}
export function u32(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}
export function str(x: string | Uint8Array): Uint8Array {
  const b = typeof x === "string" ? enc.encode(x) : x;
  return cat(u32(b.length), b);
}
/** RFC 4251 mpint of a non-negative big-endian magnitude. */
export function mpint(mag: Uint8Array): Uint8Array {
  let i = 0;
  while (i < mag.length && mag[i] === 0) i++;
  const m = mag.subarray(i);
  if (m.length === 0) return u32(0);
  return m[0]! & 0x80 ? str(cat(Uint8Array.of(0), m)) : str(m);
}
export function b64(b: Uint8Array): string {
  return Buffer.from(b).toString("base64");
}
export function fromB64(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, "base64"));
}
export function b64url(b: Uint8Array): string {
  return Buffer.from(b).toString("base64url");
}
/** OpenSSH's SHA256 fingerprint, by node:crypto. */
export function opensshFingerprint(blob: Uint8Array): string {
  return "SHA256:" + createHash("sha256").update(blob).digest("base64").replace(/=+$/, "");
}
/** The blob of a `.pub` line. */
export function pubBlob(line: string): Uint8Array {
  return fromB64(line.trim().split(" ")[1]!);
}
export function sha(alg: "sha256" | "sha512", b: Uint8Array): Uint8Array {
  return new Uint8Array(createHash(alg).update(b).digest());
}

/** Parses an armoured SSHSIG (PROTOCOL.sshsig) into its fields; test-only, trusting its input. */
export function parseArmouredSshsig(text: string): { publicKey: Uint8Array; namespace: string; reserved: Uint8Array; hashAlgorithm: string; signature: Uint8Array } {
  const body = text.replace(/-----(BEGIN|END) SSH SIGNATURE-----/g, "").replace(/\s+/g, "");
  const b = fromB64(body);
  let at = 6;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const take = () => {
    const n = dv.getUint32(at);
    const v = b.slice(at + 4, at + 4 + n);
    at += 4 + n;
    return v;
  };
  if (new TextDecoder().decode(b.subarray(0, 6)) !== "SSHSIG") throw new Error("not SSHSIG");
  at += 4; // version
  const publicKey = take();
  const namespace = new TextDecoder().decode(take());
  const reserved = take();
  const hashAlgorithm = new TextDecoder().decode(take());
  const signature = take();
  return { publicKey, namespace, reserved, hashAlgorithm, signature };
}

/** The SSHSIG signed-data blob (PROTOCOL.sshsig "Signed Data, of which the signature goes into the blob above"). */
export function sshsigSignedData(namespace: string, hashAlgorithm: string, hash: Uint8Array, reserved: Uint8Array = new Uint8Array(0)): Uint8Array {
  return cat(enc.encode("SSHSIG"), str(namespace), str(reserved), str(hashAlgorithm), str(hash));
}

// ---------------------------------------------------------------- host keys and their signatures

export type HostAlg = "ssh-ed25519" | "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" | "rsa-sha2-256" | "rsa-sha2-512" | "ssh-rsa";
export interface HostKey {
  /** The public key blob. */
  blob: Uint8Array;
  /** The host signature blob over `data` (string alg ‖ string sig). */
  sign(data: Uint8Array): Promise<Uint8Array>;
}

const CURVES = { "ecdsa-sha2-nistp256": ["P-256", "nistp256", "SHA-256", 32], "ecdsa-sha2-nistp384": ["P-384", "nistp384", "SHA-384", 48], "ecdsa-sha2-nistp521": ["P-521", "nistp521", "SHA-512", 66] } as const;

export async function hostKey(alg: HostAlg, rsaBits = 2048): Promise<HostKey> {
  if (alg === "ssh-ed25519") {
    const kp = (await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as webcrypto.CryptoKeyPair;
    const raw = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
    return {
      blob: cat(str("ssh-ed25519"), str(raw)),
      async sign(data) {
        const s = new Uint8Array(await subtle.sign({ name: "Ed25519" }, kp.privateKey, data));
        return cat(str("ssh-ed25519"), str(s));
      },
    };
  }
  if (alg in CURVES) {
    const [curve, id, hash, size] = CURVES[alg as keyof typeof CURVES];
    const kp = (await subtle.generateKey({ name: "ECDSA", namedCurve: curve }, true, ["sign", "verify"])) as webcrypto.CryptoKeyPair;
    const raw = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
    return {
      blob: cat(str(alg), str(id), str(raw)),
      async sign(data) {
        const s = new Uint8Array(await subtle.sign({ name: "ECDSA", hash }, kp.privateKey, data));
        return cat(str(alg), str(cat(mpint(s.subarray(0, size)), mpint(s.subarray(size)))));
      },
    };
  }
  const hash = alg === "rsa-sha2-512" ? "SHA-512" : alg === "ssh-rsa" ? "SHA-1" : "SHA-256";
  const kp = (await subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: rsaBits, publicExponent: Uint8Array.of(1, 0, 1), hash }, true, ["sign", "verify"])) as webcrypto.CryptoKeyPair;
  const jwk = await subtle.exportKey("jwk", kp.publicKey);
  const e = new Uint8Array(Buffer.from(jwk.e!, "base64url"));
  const n = new Uint8Array(Buffer.from(jwk.n!, "base64url"));
  return {
    blob: cat(str("ssh-rsa"), mpint(e), mpint(n)),
    async sign(data) {
      const s = new Uint8Array(await subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, kp.privateKey, data));
      return cat(str(alg), str(s));
    },
  };
}

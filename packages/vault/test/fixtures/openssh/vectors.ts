// SPDX-License-Identifier: BUSL-1.1
/**
 * Loads OpenSSH's sshsig test vectors (see NOTICE here) as text, by Vite's
 * `?raw` imports, so the workers pool can read them without a file system;
 * and test-only SSH encoders written apart from src/sign (atob/btoa, a
 * hand-rolled reader), so the vault's parsers are checked against another
 * implementation. Trusts its input: test data only.
 */
import ed25519Key from "./ed25519?raw";
import ed25519Pub from "./ed25519.pub?raw";
import ed25519Sig from "./ed25519.sig?raw";
import mldsaKey from "./mldsa44-ed25519?raw";
import mldsaPub from "./mldsa44-ed25519.pub?raw";
import mldsaSig from "./mldsa44-ed25519.sig?raw";
import namespaceText from "./namespace?raw";
import signedDataText from "./signed-data?raw";

export const VECTORS = Object.freeze({
  ed25519: { key: ed25519Key, pub: ed25519Pub, sig: ed25519Sig },
  mldsa44: { key: mldsaKey, pub: mldsaPub, sig: mldsaSig },
  namespace: namespaceText,
  signedData: signedDataText,
});

const enc = new TextEncoder();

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
  return Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
}
export function str(x: string | Uint8Array): Uint8Array {
  const b = typeof x === "string" ? enc.encode(x) : x;
  return cat(u32(b.length), b);
}
export function hexBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}
export function b64(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}
export function fromB64(s: string): Uint8Array {
  const t = atob(s);
  const out = new Uint8Array(t.length);
  for (let i = 0; i < t.length; i++) out[i] = t.charCodeAt(i);
  return out;
}
export function ascii(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return s;
}
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** A tiny SSH wire reader (test-only). */
export class Reader {
  at = 0;
  constructor(readonly b: Uint8Array) {}
  u32(): number {
    const n = ((this.b[this.at]! << 24) >>> 0) + (this.b[this.at + 1]! << 16) + (this.b[this.at + 2]! << 8) + this.b[this.at + 3]!;
    this.at += 4;
    return n;
  }
  str(): Uint8Array {
    const n = this.u32();
    const v = this.b.slice(this.at, this.at + n);
    this.at += n;
    return v;
  }
  rest(): Uint8Array {
    return this.b.slice(this.at);
  }
}

/** The body of a PEM-like armour (`-----BEGIN <label>-----`), decoded. */
export function armourBody(text: string): Uint8Array {
  return fromB64(text.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, ""));
}

/** The public key blob of a `.pub` line. */
export function pubLineBlob(line: string): Uint8Array {
  return fromB64(line.trim().split(" ")[1]!);
}

/** An armoured SSHSIG's fields (PROTOCOL.sshsig). */
export function parseArmouredSshsig(text: string): { publicKey: Uint8Array; namespace: string; hashAlgorithm: string; signatureBlob: Uint8Array } {
  const r = new Reader(armourBody(text));
  r.at = 6;
  r.u32(); // version
  const publicKey = r.str();
  const namespace = ascii(r.str());
  r.str(); // reserved
  const hashAlgorithm = ascii(r.str());
  const signatureBlob = r.str();
  return { publicKey, namespace, hashAlgorithm, signatureBlob };
}

/** A signature blob's algorithm name and raw signature. */
export function splitSignatureBlob(blob: Uint8Array): { algorithm: string; signature: Uint8Array } {
  const r = new Reader(blob);
  const algorithm = ascii(r.str());
  const signature = r.str();
  return { algorithm, signature };
}

/** The SSHSIG signed data for `message` (PROTOCOL.sshsig §"Signed Data"). */
export async function sshsigSignedData(namespace: string, hashAlgorithm: "sha256" | "sha512", message: Uint8Array): Promise<Uint8Array> {
  const h = new Uint8Array(await crypto.subtle.digest(hashAlgorithm === "sha512" ? "SHA-512" : "SHA-256", message));
  return cat(enc.encode("SSHSIG"), str(namespace), str(""), str(hashAlgorithm), str(h));
}

/** The parts of an unencrypted `openssh-key-v1` file (one key), as OpenSSH writes them. */
export interface OpensshParts {
  magic: Uint8Array;
  cipher: string;
  kdf: string;
  kdfOptions: Uint8Array;
  publicBlobs: Uint8Array[];
  check1: number;
  check2: number;
  type: string;
  /** The private section's key fields after the type, as written (each already an SSH string or raw bytes). */
  keyFields: Uint8Array;
  comment: string;
  /** Explicit padding; default OpenSSH's 1, 2, 3… up to a multiple of 8. */
  padding?: Uint8Array;
}

/** Splits an OpenSSH private key file (one key, cipher none) into its parts. */
export function opensshParts(fileText: string): OpensshParts & { seeds: Uint8Array; publicKey: Uint8Array } {
  const r = new Reader(armourBody(fileText));
  const magic = r.b.slice(0, 15);
  r.at = 15;
  const cipher = ascii(r.str());
  const kdf = ascii(r.str());
  const kdfOptions = r.str();
  const n = r.u32();
  const publicBlobs: Uint8Array[] = [];
  for (let i = 0; i < n; i++) publicBlobs.push(r.str());
  const p = new Reader(r.str());
  const check1 = p.u32();
  const check2 = p.u32();
  const type = ascii(p.str());
  const start = p.at;
  const publicKey = p.str();
  const seeds = p.str();
  const keyFields = p.b.slice(start, p.at);
  const comment = ascii(p.str());
  const padding = p.rest();
  return { magic, cipher, kdf, kdfOptions, publicBlobs, check1, check2, type, keyFields, comment, padding, seeds, publicKey };
}

/** Builds an OpenSSH private key file's text from parts. */
export function opensshFile(parts: OpensshParts): string {
  const body = cat(u32(parts.check1), u32(parts.check2), str(parts.type), parts.keyFields, str(parts.comment));
  let padding = parts.padding;
  if (padding === undefined) {
    const n = (8 - (body.length % 8)) % 8;
    padding = Uint8Array.from({ length: n }, (_, i) => i + 1);
  }
  const bin = cat(parts.magic, str(parts.cipher), str(parts.kdf), str(parts.kdfOptions), u32(parts.publicBlobs.length), ...parts.publicBlobs.map((b) => str(b)), str(cat(body, padding)));
  return opensshArmour(bin);
}

/** Armours `openssh-key-v1` bytes as ssh-keygen does (70 columns). */
export function opensshArmour(bin: Uint8Array): string {
  const t = b64(bin);
  const lines: string[] = [];
  for (let i = 0; i < t.length; i += 70) lines.push(t.slice(i, i + 70));
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${lines.join("\n")}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

/** D9's storage form: the file's text as one base64 line. */
export function d9Line(fileText: string): string {
  return b64(enc.encode(fileText));
}

/** The 83-byte PKCS#8 v2 (OneAsymmetricKey) Ed25519 layout 1Password SSH Key items hold (spike finding 2). */
export function pkcs8v2(seed: Uint8Array, publicKey: Uint8Array): Uint8Array {
  return cat(hexBytes("3051020101300506032b657004220420"), seed, hexBytes("812100"), publicKey);
}
/** The 48-byte PKCS#8 v1 Ed25519 layout (seed only). */
export function pkcs8v1(seed: Uint8Array): Uint8Array {
  return cat(hexBytes("302e020100300506032b657004220420"), seed);
}
/** A PKCS#8 PEM (64 columns) as Connect returns it. */
export function pkcs8Pem(der: Uint8Array): string {
  const t = b64(der);
  const lines: string[] = [];
  for (let i = 0; i < t.length; i += 64) lines.push(t.slice(i, i + 64));
  return `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

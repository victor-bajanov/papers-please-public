// SPDX-License-Identifier: BUSL-1.1
/**
 * SSH signature blobs (RFC 4253 §6.6: `string algorithm ‖ string signature`)
 * for the two key types the vault signs with (D2, plan SB13), by Workers
 * WebCrypto only (D3: `webcrypto_modern_algorithms` for ML-DSA-44, D20).
 *
 * - `ssh-ed25519` (RFC 8709 §6): Ed25519 over the data; 64 bytes.
 * - `ssh-mldsa44-ed25519`, as OpenSSH's `ssh-mldsa-eddsa.c` (commit
 *   99f8c73af442f519b415e6c0ce7698f4c439a881):
 *     M' = "CompositeAlgorithmSignatures2025" ‖ "COMPSIG-MLDSA44-Ed25519-SHA512"
 *          ‖ u8(0) (an empty application context) ‖ SHA-512(data)
 *   ML-DSA-44 signs M' with context string "COMPSIG-MLDSA44-Ed25519-SHA512"
 *   (hedged), Ed25519 signs M'; signature = ML-DSA (2420) ‖ Ed25519 (64).
 *
 * The keys are the caller's (`key-material.ts`, the only holder); nothing
 * here keeps one. A wrong type, a missing key, data that is not bytes or is
 * over the largest `data` a sign request may carry, or a signature of the
 * wrong length throws a fixed-text error.
 */
import { SIGN_LIMITS, type SshSignAlgorithm } from "@papers-please/contract";

export const COMPOSITE_PREFIX = "CompositeAlgorithmSignatures2025";
export const COMPOSITE_LABEL = "COMPSIG-MLDSA44-Ed25519-SHA512";

const ED25519_SIGNATURE = 64;
const MLDSA44_SIGNATURE = 2420;
/** The largest `data` a sign request carries (a `login`'s userauth request). */
const MAX_DATA = Math.max(SIGN_LIMITS.loginData, SIGN_LIMITS.sshsigData);

const encoder = new TextEncoder();

/** The keys of one signing call. `mldsa44` only for `ssh-mldsa44-ed25519`. */
export interface SigningKeys {
  readonly ed25519: CryptoKey;
  readonly mldsa44?: CryptoKey;
}

function refuse(): never {
  throw new Error("papers-please vault: signing failed");
}

function cat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

function sshString(b: Uint8Array): Uint8Array {
  const n = b.length;
  return cat(Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff), b);
}

function checkedData(data: unknown): Uint8Array<ArrayBuffer> {
  if (!(data instanceof Uint8Array) || data.length > MAX_DATA) refuse();
  // a copy: WebCrypto reads our own buffer, never the caller's
  return new Uint8Array(data);
}

/** OpenSSH's M' for `ssh-mldsa44-ed25519` over `data`. */
export async function compositeMessage(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const d = checkedData(data);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-512", d));
  return cat(encoder.encode(COMPOSITE_PREFIX), encoder.encode(COMPOSITE_LABEL), Uint8Array.of(0), hash);
}

async function signEd25519(key: CryptoKey, message: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, message));
  if (sig.length !== ED25519_SIGNATURE) refuse();
  return sig;
}

/** The SSH signature blob of `data` under `type` with `keys`. */
export async function sshSignatureBlob(type: SshSignAlgorithm, data: Uint8Array, keys: SigningKeys): Promise<Uint8Array> {
  const d = checkedData(data);
  if (type === "ssh-ed25519") {
    const sig = await signEd25519(keys.ed25519, d);
    return cat(sshString(encoder.encode(type)), sshString(sig));
  }
  if (type === "ssh-mldsa44-ed25519") {
    if (keys.mldsa44 === undefined) refuse();
    const m = await compositeMessage(d);
    const mlParams = { name: "ML-DSA-44", context: encoder.encode(COMPOSITE_LABEL) } as unknown as Parameters<SubtleCrypto["sign"]>[0];
    const mlSig = new Uint8Array(await crypto.subtle.sign(mlParams, keys.mldsa44, m));
    if (mlSig.length !== MLDSA44_SIGNATURE) refuse();
    const edSig = await signEd25519(keys.ed25519, m);
    return cat(sshString(encoder.encode(type)), sshString(cat(mlSig, edSig)));
  }
  return refuse();
}

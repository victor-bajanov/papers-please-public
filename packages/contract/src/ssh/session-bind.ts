// SPDX-License-Identifier: Apache-2.0
/**
 * `session-bind@openssh.com` (OpenSSH PROTOCOL.agent): the host key of one
 * SSH session, its session id, and the host's signature over that session
 * id. `verifyBind` checks the signature with flag-free WebCrypto, so the
 * approvals Worker (no compatibility flag, D20) and the vault Worker run the
 * same check (D13). Plan SB12: the host key types are
 *
 *   ssh-ed25519                                signature "ssh-ed25519", 64 bytes
 *   ecdsa-sha2-nistp256 / -nistp384 / -nistp521 signature of the same name: string (mpint r ‖ mpint s),
 *                                              SHA-256 / SHA-384 / SHA-512 (RFC 5656 §3.1.2)
 *   ssh-rsa, 2048..8192 bits                   signature "rsa-sha2-256" or "rsa-sha2-512" (RFC 8332),
 *                                              at most the modulus length, left-padded as OpenSSH does
 *
 * and anything else (`ssh-rsa` SHA-1 signatures, `sk-` types, certificates,
 * hybrid ML-DSA host keys) is `false`. An Ed25519 host key that is a
 * small-order point or a non-canonical encoding is `false` too: such a key
 * "signs" every session id with a fixed signature. Never throws.
 */
import { b64urlEncode } from "../pp/bytes.js";
import { toBigInt } from "../pp/point.js";
import { ECDSA_CURVES, isStrongEd25519Key, mpintMagnitude, parsePublicKeyBlob } from "./keys.js";
import { SIGN_LIMITS } from "./limits.js";
import { SshReader } from "./wire.js";

/** One received bind, decoded. */
export interface SessionBind {
  hostKey: Uint8Array;
  sessionId: Uint8Array;
  signature: Uint8Array;
}

/** The fixed-size big-endian `r ‖ s` (IEEE P1363) of an SSH ECDSA signature, or `null`. */
function ecdsaP1363(inner: Uint8Array, c: { size: number; n: bigint }): Uint8Array<ArrayBuffer> | null {
  const r = new SshReader(inner);
  const rRaw = r.string(c.size + 1);
  const sRaw = r.string(c.size + 1);
  if (rRaw === null || sRaw === null || !r.done()) return null;
  const rm = mpintMagnitude(rRaw);
  const sm = mpintMagnitude(sRaw);
  if (rm === null || sm === null || rm.length > c.size || sm.length > c.size) return null;
  const rv = toBigInt(rm);
  const sv = toBigInt(sm);
  if (rv === 0n || sv === 0n || rv >= c.n || sv >= c.n) return null;
  const out = new Uint8Array(2 * c.size);
  out.set(rm, c.size - rm.length);
  out.set(sm, 2 * c.size - sm.length);
  return out;
}

async function verify(bind: SessionBind): Promise<boolean> {
  const { hostKey, sessionId, signature } = bind;
  if (sessionId.length < 1 || sessionId.length > SIGN_LIMITS.sessionId) return false;
  if (hostKey.length > SIGN_LIMITS.hostKey || signature.length > SIGN_LIMITS.bindSignature) return false;
  const key = parsePublicKeyBlob(hostKey);
  if (key === null) return false;
  const r = new SshReader(signature);
  const alg = r.name(SIGN_LIMITS.algorithmName);
  const sig = r.string(SIGN_LIMITS.bindSignature);
  if (alg === null || sig === null || !r.done()) return false;
  const subtle = crypto.subtle;
  const data = new Uint8Array(sessionId);
  switch (key.type) {
    case "ssh-ed25519": {
      if (alg !== "ssh-ed25519" || sig.length !== 64 || !isStrongEd25519Key(key.key)) return false;
      const k = await subtle.importKey("raw", new Uint8Array(key.key), { name: "Ed25519" }, false, ["verify"]);
      return subtle.verify({ name: "Ed25519" }, k, new Uint8Array(sig), data);
    }
    case "ecdsa-sha2-nistp256":
    case "ecdsa-sha2-nistp384":
    case "ecdsa-sha2-nistp521": {
      if (alg !== key.type) return false;
      const c = ECDSA_CURVES[key.type];
      const raw = ecdsaP1363(sig, c);
      if (raw === null) return false;
      const k = await subtle.importKey("raw", new Uint8Array(key.point), { name: "ECDSA", namedCurve: c.curve }, false, ["verify"]);
      return subtle.verify({ name: "ECDSA", hash: c.hash }, k, raw, data);
    }
    case "ssh-rsa": {
      const hash = alg === "rsa-sha2-256" ? "SHA-256" : alg === "rsa-sha2-512" ? "SHA-512" : null;
      if (hash === null) return false;
      const modLen = key.n.length;
      if (sig.length === 0 || sig.length > modLen) return false;
      const padded = new Uint8Array(modLen);
      padded.set(sig, modLen - sig.length);
      const jwk = { kty: "RSA", n: b64urlEncode(key.n), e: b64urlEncode(key.e), ext: true };
      const k = await subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash }, false, ["verify"]);
      return subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, k, padded, data);
    }
    default:
      return false;
  }
}

/**
 * Whether the bind's host signature verifies over its session id with its
 * host key, for the SB12 types only. `false` for any fault; never throws.
 */
export async function verifyBind(bind: SessionBind): Promise<boolean> {
  try {
    if (typeof bind !== "object" || bind === null) return false;
    // read once into locals; only the locals are used
    const hostKey: unknown = bind.hostKey;
    const sessionId: unknown = bind.sessionId;
    const signature: unknown = bind.signature;
    if (!(hostKey instanceof Uint8Array) || !(sessionId instanceof Uint8Array) || !(signature instanceof Uint8Array)) return false;
    return (await verify({ hostKey: hostKey.slice(), sessionId: sessionId.slice(), signature: signature.slice() })) === true;
  } catch {
    return false;
  }
}

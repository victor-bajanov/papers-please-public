// SPDX-License-Identifier: Apache-2.0
// SSH encodings for the sign vectors (PROTOCOL.md §6.4, §13.10, §13.11; plan SB7-SB11), written
// independently of packages/contract/src/ssh: SSH strings (RFC 4251 §5), Ed25519 keys from fixed
// seeds (WebCrypto, deterministic), OpenSSH fingerprints, the userauth request, the SSHSIG
// signed-data blob, the agent messages (draft-miller-ssh-agent) and the sign request's
// canonical bytes.

import { concat, lp, opt, sha256, u32, utf8, b64, fromB64url } from "./enc.mjs";

/** An SSH `string` is exactly LP. */
export const str = lp;

const subtle = globalThis.crypto.subtle;

/** An Ed25519 key from a 32-byte seed: its public key blob, and a signer giving raw 64-byte signatures. */
export async function ed25519FromSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error("seed");
  const pkcs8 = concat(Uint8Array.of(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20), seed);
  const priv = await subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
  const jwk = await subtle.exportKey("jwk", priv);
  const raw = fromB64url(jwk.x);
  const blob = concat(str("ssh-ed25519"), str(raw));
  const pub = await subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
  return {
    raw,
    blob,
    async signRaw(data) {
      return new Uint8Array(await subtle.sign({ name: "Ed25519" }, priv, data));
    },
    /** An SSH signature blob: string "ssh-ed25519" ‖ string sig. */
    async sign(data) {
      return concat(str("ssh-ed25519"), str(await this.signRaw(data)));
    },
    async verifyRaw(data, sig) {
      return subtle.verify({ name: "Ed25519" }, pub, sig, data);
    },
  };
}

/** OpenSSH's default fingerprint: "SHA256:" ‖ unpadded base64(SHA-256(blob)). */
export async function fingerprint(blob) {
  return "SHA256:" + b64(await sha256(blob)).replace(/=+$/, "");
}

/** The `.pub` line of a key blob. */
export function pubLine(type, blob, comment) {
  return `${type} ${b64(blob)}${comment ? " " + comment : ""}`;
}

/** RFC 4252 §7 userauth request as an agent sees it (OpenSSH ssh-agent.c parse_userauth_request). */
export function userauth({ sessionId, user, method = "publickey", algorithm, keyBlob, hostKey }) {
  return concat(
    str(sessionId),
    Uint8Array.of(50),
    str(user),
    str("ssh-connection"),
    str(method),
    Uint8Array.of(1),
    str(algorithm),
    str(keyBlob),
    method === "publickey-hostbound-v00@openssh.com" ? str(hostKey) : new Uint8Array(0),
  );
}

/** OpenSSH PROTOCOL.sshsig signed data: "SSHSIG" ‖ string ns ‖ string "" ‖ string alg ‖ string H(m). */
export async function sshsigSignedData(namespace, hashAlgorithm, message) {
  const h = new Uint8Array(await subtle.digest(hashAlgorithm === "sha256" ? "SHA-256" : "SHA-512", message));
  return concat(utf8("SSHSIG"), str(namespace), str(new Uint8Array(0)), str(hashAlgorithm), str(h));
}

// ---------------------------------------------------------------- agent messages

export const AGENT = Object.freeze({
  FAILURE: 5,
  SUCCESS: 6,
  REQUEST_IDENTITIES: 11,
  IDENTITIES_ANSWER: 12,
  SIGN_REQUEST: 13,
  SIGN_RESPONSE: 14,
  EXTENSION: 27,
});

/** One framed agent message: uint32 length ‖ byte type ‖ contents. */
export function frame(type, ...contents) {
  const body = concat(Uint8Array.of(type), ...contents);
  return concat(u32(body.length), body);
}

export function sessionBindMessage({ hostKey, sessionId, signature, forwarding }) {
  return frame(AGENT.EXTENSION, str("session-bind@openssh.com"), str(hostKey), str(sessionId), str(signature), Uint8Array.of(forwarding ? 1 : 0));
}

// ---------------------------------------------------------------- the sign request

export const SIGN_REQUEST_DOMAIN = "papers-please-pp-sign-request-v1";

/**
 * The canonical bytes of a sign request (PROTOCOL.md §6.4), from its wire form:
 *   LP(domain) ‖ LP(deviceId) ‖ LP(entryRef) ‖ OPT(entryVersion) ‖ LP(publicKey) ‖ LP(algorithm) ‖ LP(purpose) ‖ LP(data) ‖ tail
 */
export function signRequestBytes(deviceId, sign) {
  const parts = [
    lp(SIGN_REQUEST_DOMAIN),
    lp(deviceId),
    lp(sign.entryRef),
    opt(sign.entryVersion),
    lp(fromB64url(sign.publicKey)),
    lp(sign.algorithm),
    lp(sign.purpose),
    lp(fromB64url(sign.data)),
  ];
  if (sign.purpose === "login") {
    parts.push(u32(sign.login.binds.length));
    for (const b of sign.login.binds) parts.push(lp(fromB64url(b.hostKey)), lp(fromB64url(b.sessionId)), lp(fromB64url(b.signature)), Uint8Array.of(b.forwarding ? 1 : 0));
  } else if (sign.sshsig.message === undefined) {
    // hash-only (SB28a): LP("") ‖ U8(2) ‖ U32(n) ‖ binds…, so it never shares bytes with a message-bearing request
    const binds = sign.sshsig.binds ?? [];
    parts.push(lp(new Uint8Array(0)), Uint8Array.of(2), u32(binds.length));
    for (const b of binds) parts.push(lp(fromB64url(b.hostKey)), lp(fromB64url(b.sessionId)), lp(fromB64url(b.signature)), Uint8Array.of(b.forwarding ? 1 : 0));
  } else {
    parts.push(lp(fromB64url(sign.sshsig.message)));
    const repo = sign.sshsig.repo;
    if (repo === undefined) parts.push(Uint8Array.of(0));
    else parts.push(Uint8Array.of(1), lp(repo.root), opt(repo.origin));
  }
  return concat(...parts);
}

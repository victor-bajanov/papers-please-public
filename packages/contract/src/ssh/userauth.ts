// SPDX-License-Identifier: Apache-2.0
/**
 * The SSH userauth request a `login` sign request carries as `data`
 * (RFC 4252 §7, OpenSSH PROTOCOL "publickey-hostbound-v00@openssh.com"),
 * read as OpenSSH's agent reads it (`ssh-agent.c` `parse_userauth_request`):
 *
 *   string session id (1..128) ‖ byte 50 ‖ string user ‖ string "ssh-connection"
 *   ‖ string method ‖ bool 1 ‖ string algorithm ‖ string key blob
 *   [‖ string host key blob]      when method is publickey-hostbound-v00@openssh.com
 *
 * and nothing after it. Never throws; any fault is `null`.
 */
import { bytesEqual, parsePublicKeyBlob } from "./keys.js";
import { SIGN_LIMITS } from "./limits.js";
import { SshReader } from "./wire.js";

export const SSH2_MSG_USERAUTH_REQUEST = 50;
export const USERAUTH_METHODS = Object.freeze(["publickey", "publickey-hostbound-v00@openssh.com"] as const);
export type UserauthMethod = (typeof USERAUTH_METHODS)[number];

export interface UserauthRequest {
  readonly sessionId: Uint8Array;
  readonly user: string;
  readonly method: UserauthMethod;
  readonly algorithm: string;
  readonly keyBlob: Uint8Array;
  /** Only for `publickey-hostbound-v00@openssh.com`. */
  readonly hostKey?: Uint8Array;
}

/** What the userauth request must name: the sign request's own key blob and algorithm. */
export interface UserauthExpected {
  publicKey: Uint8Array;
  algorithm: string;
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
/** Control and format characters, and line or paragraph separators. */
const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

/** 1..255 bytes of UTF-8 without control or format characters. */
function userName(b: Uint8Array): string | null {
  if (b.length < 1 || b.length > SIGN_LIMITS.user) return null;
  let s: string;
  try {
    s = utf8.decode(b);
  } catch {
    return null;
  }
  return UNPRINTABLE.test(s) ? null : s;
}

function parse(data: Uint8Array, expected: UserauthExpected | undefined): UserauthRequest | null {
  const r = new SshReader(data);
  const sessionId = r.string(SIGN_LIMITS.sessionId);
  if (sessionId === null || sessionId.length === 0) return null;
  if (r.u8() !== SSH2_MSG_USERAUTH_REQUEST) return null;
  const userBytes = r.string(SIGN_LIMITS.user);
  if (userBytes === null) return null;
  const user = userName(userBytes);
  if (user === null) return null;
  if (r.name(32) !== "ssh-connection") return null;
  const method = r.name(64);
  if (method !== "publickey" && method !== "publickey-hostbound-v00@openssh.com") return null;
  if (r.u8() !== 1) return null;
  const algorithm = r.name(SIGN_LIMITS.algorithmName);
  if (algorithm === null) return null;
  const keyBlob = r.string(SIGN_LIMITS.publicKey);
  if (keyBlob === null) return null;
  let hostKey: Uint8Array | undefined;
  if (method === "publickey-hostbound-v00@openssh.com") {
    const h = r.string(SIGN_LIMITS.hostKey);
    if (h === null || parsePublicKeyBlob(h) === null) return null;
    hostKey = h;
  }
  if (!r.done()) return null;
  if (expected !== undefined) {
    if (!bytesEqual(keyBlob, expected.publicKey) || algorithm !== expected.algorithm) return null;
  }
  const out: UserauthRequest = hostKey === undefined ? { sessionId, user, method, algorithm, keyBlob } : { sessionId, user, method, algorithm, keyBlob, hostKey };
  return Object.freeze(out);
}

/**
 * The userauth request in `data`, or `null`. With `expected`, also `null`
 * unless its key blob and algorithm equal the sign request's (OpenSSH
 * compares the key, and the algorithm's key type, the same way).
 */
export function parseUserauthRequest(data: Uint8Array, expected?: UserauthExpected): UserauthRequest | null {
  try {
    if (!(data instanceof Uint8Array)) return null;
    let exp: UserauthExpected | undefined;
    if (expected !== undefined) {
      const { publicKey, algorithm } = expected;
      if (!(publicKey instanceof Uint8Array) || typeof algorithm !== "string") return null;
      exp = { publicKey, algorithm };
    }
    return parse(data, exp);
  } catch {
    return null;
  }
}

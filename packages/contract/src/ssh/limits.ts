// SPDX-License-Identifier: Apache-2.0
/**
 * Bounds of the `pp` sign request (plan SB9, card "Signing contract (D17)")
 * and the signing algorithms the contract knows (D2, D6). Byte counts are of
 * the decoded bytes unless stated otherwise; every base64url text is checked
 * against its byte cap before it is decoded (SB8).
 */

/** OpenSSH's own algorithm names (D6). A tenant policy can narrow this list, never widen it (D8). */
export const SSH_SIGN_ALGORITHMS = Object.freeze(["ssh-ed25519", "ssh-mldsa44-ed25519"] as const);
export type SshSignAlgorithm = (typeof SSH_SIGN_ALGORITHMS)[number];

/** Whether `s` is one of `SSH_SIGN_ALGORITHMS`. */
export function isSshSignAlgorithm(s: unknown): s is SshSignAlgorithm {
  return typeof s === "string" && (SSH_SIGN_ALGORITHMS as readonly string[]).includes(s);
}

/** The two purposes of a sign request. */
export const SIGN_PURPOSES = Object.freeze(["login", "sshsig"] as const);
export type SignPurpose = (typeof SIGN_PURPOSES)[number];

export const SIGN_LIMITS = Object.freeze({
  /** `publicKey`: the signing key's blob. */
  publicKey: 2048,
  /** `data` of a `login`: the userauth request. */
  loginData: 65536,
  /** `data` of an `sshsig`: the SSHSIG signed-data blob. */
  sshsigData: 1024,
  /** `login.binds`: 1 to this many (D5: none is refused). */
  binds: 8,
  hostKey: 4096,
  /** A session id is 1 to this many bytes (OpenSSH `AGENT_MAX_SID_LEN`). */
  sessionId: 128,
  /** A bind's host signature blob. */
  bindSignature: 4096,
  /** `sshsig.message`: 1 MiB. */
  message: 1048576,
  /** `repo.root` and `repo.origin`, UTF-8 bytes each. */
  repoText: 1024,
  /** The SSH user name in a userauth request, bytes. */
  user: 255,
  /** An SSHSIG namespace: printable ASCII without space. */
  namespace: 64,
  /** An SSH algorithm or key type name. */
  algorithmName: 64,
  rsaMinBits: 2048,
  rsaMaxBits: 8192,
  /** Git details: author and the message's first line, UTF-16 units after cleaning. */
  gitText: 200,
  gitParents: 16,
  gitTagName: 200,
  /** `entryRef` (the `vault://` ref grammar of PROTOCOL.md §4.2) and `entryVersion`. */
  entryRef: 128,
  entryVersion: 64,
} as const);

export type SignLimits = typeof SIGN_LIMITS;

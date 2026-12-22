// SPDX-License-Identifier: Apache-2.0
/**
 * The SSHSIG signed-data blob (OpenSSH PROTOCOL.sshsig), which `ssh-keygen
 * -Y sign` asks an agent to sign and an `sshsig` sign request carries as
 * `data`:
 *
 *   byte[6] "SSHSIG" ‖ string namespace ‖ string reserved (empty)
 *   ‖ string hash_algorithm ("sha256" | "sha512") ‖ string H(message)
 *
 * The namespace is 1..64 printable ASCII without space. Never throws.
 */
import { SIGN_LIMITS } from "./limits.js";
import { SshReader } from "./wire.js";

export const SSHSIG_PREAMBLE = "SSHSIG";
export const SSHSIG_HASHES = Object.freeze(["sha256", "sha512"] as const);
export type SshsigHash = (typeof SSHSIG_HASHES)[number];

export interface SshsigSignedData {
  readonly namespace: string;
  readonly hashAlgorithm: SshsigHash;
  readonly hash: Uint8Array;
}

const HASH_BYTES: Record<SshsigHash, number> = { sha256: 32, sha512: 64 };

function parse(data: Uint8Array): SshsigSignedData | null {
  const r = new SshReader(data);
  const pre = r.raw(6);
  if (pre === null || String.fromCharCode(...pre) !== SSHSIG_PREAMBLE) return null;
  const namespace = r.name(SIGN_LIMITS.namespace);
  if (namespace === null) return null;
  const reserved = r.string(0);
  if (reserved === null) return null;
  const hashAlgorithm = r.name(16);
  if (hashAlgorithm !== "sha256" && hashAlgorithm !== "sha512") return null;
  const hash = r.string(HASH_BYTES[hashAlgorithm]);
  if (hash === null || hash.length !== HASH_BYTES[hashAlgorithm]) return null;
  if (!r.done()) return null;
  return Object.freeze({ namespace, hashAlgorithm, hash });
}

/** The fields of an SSHSIG signed-data blob, or `null` for any fault (trailing bytes included). */
export function parseSshsigSignedData(data: Uint8Array): SshsigSignedData | null {
  try {
    if (!(data instanceof Uint8Array)) return null;
    return parse(data);
  } catch {
    return null;
  }
}

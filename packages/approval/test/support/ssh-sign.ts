// SPDX-License-Identifier: BUSL-1.1
/**
 * Sign request fixtures for the approvals Worker's signing tests (plan P6),
 * built in workerd with WebCrypto: Ed25519 keys from fixed seeds (the
 * signing key and each host key), session binds signed by the host keys,
 * the userauth request a login signs, and the SSHSIG blob a git signature
 * signs. Written apart from the contract's code so its checks are exercised
 * against an independent encoder. Public test data only.
 */
import { b64urlEncode, readSignRequest, signRequestDigestHex, sshFingerprint } from "@papers-please/contract";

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
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}

/** An SSH `string`. */
export function str(x: string | Uint8Array): Uint8Array {
  const b = typeof x === "string" ? enc.encode(x) : x;
  return cat(u32(b.length), b);
}

/** The RFC 8410 PKCS#8 prefix of an Ed25519 private key (v1, seed only). */
const PKCS8_PREFIX = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

export interface EdKey {
  /** The SSH public key blob (`string "ssh-ed25519" ‖ string key`). */
  blob: Uint8Array;
  fingerprint: string;
  /** An SSH signature blob over `data` (`string "ssh-ed25519" ‖ string sig`). */
  sign(data: Uint8Array): Promise<Uint8Array>;
}

/** An Ed25519 key from the fixed 32-byte seed `seed` (every byte `n`). */
export async function edKey(n: number): Promise<EdKey> {
  const pkcs8 = cat(PKCS8_PREFIX, new Uint8Array(32).fill(n));
  const priv = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
  const jwk = (await crypto.subtle.exportKey("jwk", priv)) as JsonWebKey;
  const raw = Uint8Array.from(atob((jwk.x as string).replace(/-/g, "+").replace(/_/g, "/") + "="), (c) => c.charCodeAt(0));
  const blob = cat(str("ssh-ed25519"), str(raw));
  return {
    blob,
    fingerprint: await sshFingerprint(blob),
    sign: async (data) => cat(str("ssh-ed25519"), str(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, priv, data)))),
  };
}

/** The signing key of every fixture request. */
export const SIGNING_SEED = 7;

export type Wire = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

export interface LoginOpts {
  /** Number of binds (hops + 1). */
  binds?: number;
  user?: string;
  method?: "publickey" | "publickey-hostbound-v00@openssh.com";
  /** The host key seeds, first hop first (defaults: 41, 42, …). */
  hostSeeds?: number[];
  entryRef?: string;
  entryVersion?: string;
}

/** A valid login request: `binds` binds, its userauth bound to the last one (hostbound unless told otherwise). */
export async function loginWire(o: LoginOpts = {}): Promise<{ wire: Wire; key: EdKey; hosts: EdKey[] }> {
  const n = o.binds ?? 1;
  const key = await edKey(SIGNING_SEED);
  const hosts: EdKey[] = [];
  for (let i = 0; i < n; i++) hosts.push(await edKey(o.hostSeeds?.[i] ?? 41 + i));
  const binds: Wire[] = [];
  const sessionIds = hosts.map((_, i) => new Uint8Array(32).fill(i + 1));
  for (let i = 0; i < n; i++) {
    binds.push({ hostKey: b64urlEncode(hosts[i]!.blob), sessionId: b64urlEncode(sessionIds[i]!), signature: b64urlEncode(await hosts[i]!.sign(sessionIds[i]!)), forwarding: i < n - 1 });
  }
  const last = hosts[n - 1]!;
  const method = o.method ?? "publickey-hostbound-v00@openssh.com";
  const data = cat(
    str(sessionIds[n - 1]!),
    Uint8Array.of(50),
    str(o.user ?? "git-user-marker"),
    str("ssh-connection"),
    str(method),
    Uint8Array.of(1),
    str("ssh-ed25519"),
    str(key.blob),
    method === "publickey" ? new Uint8Array(0) : str(last.blob),
  );
  const wire: Wire = {
    entryRef: o.entryRef ?? "ssh-key-ref",
    ...(o.entryVersion !== undefined ? { entryVersion: o.entryVersion } : {}),
    publicKey: b64urlEncode(key.blob),
    algorithm: "ssh-ed25519",
    purpose: "login",
    data: b64urlEncode(data),
    login: { binds },
  };
  return { wire, key, hosts };
}

/** A git commit object whose texts are markers. */
export const COMMIT = enc.encode(
  "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nparent " +
    "a".repeat(40) +
    "\nauthor Author Marker <author-marker@example.invalid> 1765900000 +1100\ncommitter C <c@example.invalid> 1765900000 +1100\n\nmessage-line-marker\n\nbody-marker\n",
);

export interface SshsigOpts {
  message?: Uint8Array;
  namespace?: string;
  repo?: { root: string; origin?: string };
}

/** A valid SSHSIG request over `message` (sha512), with the repo when given. */
export async function sshsigWire(o: SshsigOpts = {}): Promise<{ wire: Wire; key: EdKey }> {
  const key = await edKey(SIGNING_SEED);
  const message = o.message ?? COMMIT;
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-512", message));
  const data = cat(enc.encode("SSHSIG"), str(o.namespace ?? "git"), str(new Uint8Array(0)), str("sha512"), str(hash));
  const sshsig: Wire = { message: b64urlEncode(message), ...(o.repo !== undefined ? { repo: o.repo } : {}) };
  return { wire: { entryRef: "ssh-key-ref", publicKey: b64urlEncode(key.blob), algorithm: "ssh-ed25519", purpose: "sshsig", data: b64urlEncode(data), sshsig }, key };
}

/**
 * A hash-only SSHSIG request (SB28a) over `message` (sha512): no message, no
 * repo; with `hops` binds (host seeds 51, 52, …), every one forwarding, as a
 * forwarded agent connection carries them.
 */
export async function hashOnlyWire(o: { message?: Uint8Array; namespace?: string; hops?: number } = {}): Promise<{ wire: Wire; key: EdKey; hash: string; hosts: EdKey[] }> {
  const key = await edKey(SIGNING_SEED);
  const message = o.message ?? COMMIT;
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-512", message));
  const data = cat(enc.encode("SSHSIG"), str(o.namespace ?? "git"), str(new Uint8Array(0)), str("sha512"), str(hash));
  const hosts: EdKey[] = [];
  const binds: Wire[] = [];
  for (let i = 0; i < (o.hops ?? 0); i++) {
    const h = await edKey(51 + i);
    const sid = new Uint8Array(32).fill(0x60 + i);
    hosts.push(h);
    binds.push({ hostKey: b64urlEncode(h.blob), sessionId: b64urlEncode(sid), signature: b64urlEncode(await h.sign(sid)), forwarding: true });
  }
  const sshsig: Wire = binds.length > 0 ? { binds } : {};
  const wire = { entryRef: "ssh-key-ref", publicKey: b64urlEncode(key.blob), algorithm: "ssh-ed25519", purpose: "sshsig", data: b64urlEncode(data), sshsig };
  return { wire, key, hash: Array.from(hash, (b) => b.toString(16).padStart(2, "0")).join(""), hosts };
}

/** The `requestDigest` of `wire` for `deviceId` (SB10), through the contract's reader. */
export async function digestOf(deviceId: string, wire: Wire): Promise<string> {
  const r = readSignRequest(structuredClone(wire));
  if (!r.ok) throw new Error(`fixture does not read: ${r.code}`);
  return signRequestDigestHex(deviceId, r.sign);
}

/** The `approvals/sign` body `{ sign, requestDigest }` for `deviceId`. */
export async function signBody(deviceId: string, wire: Wire): Promise<{ sign: Wire; requestDigest: string }> {
  return { sign: wire, requestDigest: await digestOf(deviceId, wire) };
}

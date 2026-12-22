// SPDX-License-Identifier: Apache-2.0
/** Sign request fixtures for the tests: valid `login` and `sshsig` requests built from generated host keys and OpenSSH's vector keys. */
import { b64url, cat, hostKey, pubBlob, sha, sshsigSignedData, str, vectorText, type HostKey } from "./helpers";

export const KEY = pubBlob(vectorText("ed25519.pub"));
export const HYBRID = pubBlob(vectorText("mldsa44-ed25519.pub"));
export const DEVICE_ID = "ppd_" + "A".repeat(43);

export interface Hop {
  key: HostKey;
  sessionId: Uint8Array;
  forwarding: boolean;
}

export function userauth(o: { sid: Uint8Array; user?: string | undefined; method?: string | undefined; alg?: string | undefined; key?: Uint8Array | undefined; host?: Uint8Array | undefined }): Uint8Array {
  return cat(
    str(o.sid),
    Uint8Array.of(50),
    str(o.user ?? "git"),
    str("ssh-connection"),
    str(o.method ?? "publickey"),
    Uint8Array.of(1),
    str(o.alg ?? "ssh-ed25519"),
    str(o.key ?? KEY),
    o.host ? str(o.host) : new Uint8Array(0),
  );
}

export async function hops(n: number): Promise<Hop[]> {
  const out: Hop[] = [];
  for (let i = 0; i < n; i++) out.push({ key: await hostKey("ssh-ed25519"), sessionId: new Uint8Array(32).fill(i + 1), forwarding: i < n - 1 });
  return out;
}

export async function bindsOf(list: Hop[]): Promise<Array<{ hostKey: string; sessionId: string; signature: string; forwarding: boolean }>> {
  const out = [];
  for (const h of list) out.push({ hostKey: b64url(h.key.blob), sessionId: b64url(h.sessionId), signature: b64url(await h.key.sign(h.sessionId)), forwarding: h.forwarding });
  return out;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Wire = Record<string, any>;

/** A valid login request: `n` binds, the userauth bound to the last one (hostbound when forwarded). */
export async function loginRequest(n = 1, o: { user?: string; method?: string } = {}): Promise<{ wire: Wire; hops: Hop[] }> {
  const list = await hops(n);
  const last = list[list.length - 1]!;
  const method = o.method ?? (n > 1 ? "publickey-hostbound-v00@openssh.com" : "publickey");
  const data = userauth({ sid: last.sessionId, user: o.user ?? "git", method, host: method === "publickey" ? undefined : last.key.blob });
  return {
    wire: { entryRef: "ssh-key", publicKey: b64url(KEY), algorithm: "ssh-ed25519", purpose: "login", data: b64url(data), login: { binds: await bindsOf(list) } },
    hops: list,
  };
}

export const COMMIT = new TextEncoder().encode(
  "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nparent " + "a".repeat(40) + "\nauthor Ada Example <ada@example.invalid> 1765900000 +1100\ncommitter Ada Example <ada@example.invalid> 1765900000 +1100\n\nFix the parser\n",
);

/** A valid sshsig request over `message` in `namespace` (sha512), with an optional repo. */
export function sshsigRequest(o: { message?: Uint8Array; namespace?: string; hash?: "sha256" | "sha512"; repo?: Wire | undefined } = {}): Wire {
  const message = o.message ?? COMMIT;
  const hash = o.hash ?? "sha512";
  const data = sshsigSignedData(o.namespace ?? "git", hash, sha(hash, message));
  const sshsig: Wire = { message: b64url(message) };
  if (o.repo !== undefined) sshsig.repo = o.repo;
  return { entryRef: "ssh-key", publicKey: b64url(KEY), algorithm: "ssh-ed25519", purpose: "sshsig", data: b64url(data), sshsig };
}

/** Hops of a forwarded agent connection (SB28a): every bind is forwarding, as `ssh` binds the channels it forwards. */
export async function forwardedHops(n: number): Promise<Hop[]> {
  const list = await hops(n);
  for (const h of list) h.forwarding = true;
  return list;
}

/**
 * A hash-only sshsig request (SB28a): the SSHSIG blob over `message`, no
 * message and no repo; `binds` (the agent connection's session binds) when
 * `via` is given.
 */
export async function hashOnlyRequest(o: { message?: Uint8Array; namespace?: string; hash?: "sha256" | "sha512"; via?: Hop[] } = {}): Promise<Wire> {
  const message = o.message ?? COMMIT;
  const hash = o.hash ?? "sha512";
  const data = sshsigSignedData(o.namespace ?? "git", hash, sha(hash, message));
  const sshsig: Wire = o.via === undefined ? {} : { binds: await bindsOf(o.via) };
  return { entryRef: "ssh-key", publicKey: b64url(KEY), algorithm: "ssh-ed25519", purpose: "sshsig", data: b64url(data), sshsig };
}

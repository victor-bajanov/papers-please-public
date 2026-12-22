// SPDX-License-Identifier: BUSL-1.1
/**
 * The chain's fake Connect (pp ssh-agent build P9): the vault's dev fake
 * Connect server (`@papers-please/vault/fake-vault`, as `apps/fake-connect`
 * deploys it) with the dev seed, plus the chain's two SSH key items in
 * alice's vault. The vault fake and its `devSeed()` are used as they are;
 * this file only adds items, through the fake's own `seedItems`.
 *
 * The Worker is bundled by the chain config with wrangler as
 * `apps/fake-connect` is. It reads `TOKEN_DIGESTS` as the dev Worker does,
 * seeds the dev seed, then the two items `chainSshItems` builds from the
 * `SSH_ITEMS` binding (JSON `ChainSshSpec`: ids, the Ed25519 seed byte and
 * the hybrid key's files as text) with the fake's own builders
 * (`sshKeyItem`, `d9KeyItem`). It logs nothing (the chain's tail for it must
 * stay empty) and holds public test data only.
 */
import { createFakeConnect, d9KeyItem, devSeed, parseTokenDigests, sshKeyItem, type ConnectItem, type FakeConnect } from "../../../../vault/src/adapters/onepassword-connect/fake/index";

/** Standard base64 of `b`. */
function b64(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

function cat(...p: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(p.reduce((n, x) => n + x.length, 0));
  let at = 0;
  for (const x of p) {
    out.set(x, at);
    at += x.length;
  }
  return out;
}

/** An SSH `string`. */
function str(x: string | Uint8Array): Uint8Array {
  const b = typeof x === "string" ? new TextEncoder().encode(x) : x;
  const n = new Uint8Array(4);
  new DataView(n.buffer).setUint32(0, b.length, false);
  return cat(n, b);
}

const PKCS8_V1 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
const PKCS8_V2 = Uint8Array.from([0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
const PKCS8_V2_PUBLIC = Uint8Array.from([0x81, 0x21, 0x00]);

/** A PKCS#8 PEM (64 columns) as Connect returns it. */
function pem(der: Uint8Array): string {
  const t = b64(der);
  const lines: string[] = [];
  for (let i = 0; i < t.length; i += 64) lines.push(t.slice(i, i + 64));
  return `-----BEGIN PRIVATE KEY-----\n${lines.join("\n")}\n-----END PRIVATE KEY-----\n`;
}

export interface ChainSshSpec {
  vaultId: string;
  ed25519: { itemId: string; version: number; title: string };
  hybrid: { itemId: string; version: number; title: string };
  /** The Ed25519 seed is 32 bytes of this value. */
  edSeedByte: number;
  /** OpenSSH's `ssh-mldsa44-ed25519` test key file and `.pub` line, as text. */
  hybridKeyText: string;
  hybridPubLine: string;
}

/** The two SSH key items: an SSH Key item (Ed25519, PKCS#8 v2 as 1Password holds it) and a D9 item (the hybrid key). */
export async function chainSshItems(spec: ChainSshSpec): Promise<ConnectItem[]> {
  const seed = new Uint8Array(32).fill(spec.edSeedByte);
  const priv = await crypto.subtle.importKey("pkcs8", cat(PKCS8_V1, seed), { name: "Ed25519" }, true, ["sign"]);
  const x = ((await crypto.subtle.exportKey("jwk", priv)) as JsonWebKey).x!;
  const pub = Uint8Array.from(atob(x.replace(/-/g, "+").replace(/_/g, "/") + "="), (c) => c.charCodeAt(0));
  const edPubLine = `ssh-ed25519 ${b64(cat(str("ssh-ed25519"), str(pub)))}`;
  return [
    sshKeyItem({ id: spec.ed25519.itemId, vaultId: spec.vaultId, title: spec.ed25519.title, version: spec.ed25519.version, privateKeyPem: pem(cat(PKCS8_V2, seed, PKCS8_V2_PUBLIC, pub)), publicKey: edPubLine }),
    d9KeyItem({
      id: spec.hybrid.itemId,
      vaultId: spec.vaultId,
      title: spec.hybrid.title,
      version: spec.hybrid.version,
      opensshBase64: b64(new TextEncoder().encode(spec.hybridKeyText)),
      publicLine: spec.hybridPubLine.trimEnd(),
    }),
  ];
}

export interface SeededFakeEnv {
  TOKEN_DIGESTS?: string;
  /** JSON `ChainSshSpec`: the SSH key items to seed after the dev seed. */
  SSH_ITEMS?: string;
}

let memo: { tokens: unknown; extra: unknown; fake: Promise<FakeConnect> } | undefined;

/** An own data member of `env`, never through a getter. */
function own(env: unknown, key: string): unknown {
  if (typeof env !== "object" || env === null) return undefined;
  const d = Object.getOwnPropertyDescriptor(env, key);
  return d !== undefined && "value" in d ? d.value : undefined;
}

async function build(tokens: unknown, extra: unknown): Promise<FakeConnect> {
  const fake = createFakeConnect({ tokenDigests: parseTokenDigests(tokens), record: false });
  fake.control.seedItems(devSeed());
  if (typeof extra === "string") fake.control.seedItems(await chainSshItems(JSON.parse(extra) as ChainSshSpec));
  return fake;
}

function seeded(tokens: unknown, extra: unknown): Promise<FakeConnect> {
  if (memo === undefined || memo.tokens !== tokens || memo.extra !== extra) memo = { tokens, extra, fake: build(tokens, extra) };
  return memo.fake;
}

export default {
  async fetch(request: Request, env: SeededFakeEnv): Promise<Response> {
    return (await seeded(own(env, "TOKEN_DIGESTS"), own(env, "SSH_ITEMS"))).fetch(request);
  },
};

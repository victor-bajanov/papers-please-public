// SPDX-License-Identifier: BUSL-1.1
/**
 * The fixed seed of the dev fake Connect Worker (plan Q36): one vault holding
 * one item with one concealed `password` field. Public test data, not a
 * credential; it exists so the dev exit runs with no real vault at all.
 *
 * Also the shapes of the two SSH key items the signing reader reads (D9,
 * D19), for tests to seed with `seedItems`. They carry no key material of
 * their own (the dev seed holds no SSH key): the caller passes public test
 * keys.
 */
import type { ConnectItem } from "./server";

export const DEV_VAULT_ID = "ppdevreleasecheck000000000";
export const DEV_ITEM_ID = "ppdevitem00000000000000001";

export function devSeed(): ConnectItem[] {
  return [
    {
      id: DEV_ITEM_ID,
      title: "Release check (test credential)",
      vault: { id: DEV_VAULT_ID },
      version: 1,
      updatedAt: "2026-11-23T00:00:00Z",
      urls: [{ href: "https://release-check.example.com", primary: true }],
      fields: [{ id: "password", type: "CONCEALED", purpose: "PASSWORD", label: "password", value: "papers-please-dev-test-secret-0001" }],
    },
  ];
}

/** An SSH Key item (spike `ssh-agent-entry-format`, findings 1 and 2), for tests: the caller supplies public test key text. */
export interface SshKeyItemSpec {
  id: string;
  vaultId: string;
  title: string;
  version: number;
  /** The `private_key` field's value: a PKCS#8 PEM, as Connect returns it. */
  privateKeyPem: string;
  /** The `public_key` field's value: a `.pub` line without its comment. Omitted, the item has no such field. */
  publicKey?: string;
  state?: "ARCHIVED" | "DELETED";
}

/**
 * A 1Password SSH Key item as Connect returns it: category `SSH_KEY`, the
 * private key in field `private_key` of type `SSHKEY`, and the `STRING`
 * fields `public_key`, `fingerprint` (a placeholder: the adapter does not
 * read it) and `key_type`. Holds no key of its own: tests pass public test
 * keys (OpenSSH's vectors, or keys made from fixed seeds).
 */
export function sshKeyItem(spec: SshKeyItemSpec): ConnectItem {
  return {
    id: spec.id,
    title: spec.title,
    category: "SSH_KEY",
    vault: { id: spec.vaultId },
    ...(spec.state !== undefined ? { state: spec.state } : {}),
    version: spec.version,
    updatedAt: "2026-12-14T00:00:00Z",
    fields: [
      { id: "private_key", type: "SSHKEY", label: "private key", value: spec.privateKeyPem },
      ...(spec.publicKey !== undefined ? [{ id: "public_key", type: "STRING" as const, label: "public key", value: spec.publicKey }] : []),
      { id: "fingerprint", type: "STRING", label: "fingerprint", value: "SHA256:fake-connect-placeholder" },
      { id: "key_type", type: "STRING", label: "key type", value: "ed25519" },
    ],
  };
}

/** A D9 item: a Password item holding an OpenSSH private key file as one base64 line, for tests. */
export interface D9KeyItemSpec {
  id: string;
  vaultId: string;
  title: string;
  version: number;
  /** The `ssh-private-key` field's value: the OpenSSH private key file, base64 on one line. */
  opensshBase64: string;
  /** The `ssh-public-key` field's value (a `.pub` line). Omitted, the item has no such field. */
  publicLine?: string;
  /** A password field next to the key (a D9 item is a Password item). Omitted, the item has none. */
  password?: string;
  state?: "ARCHIVED" | "DELETED";
}

/**
 * A D9 hybrid-key item as Connect returns it (spike finding 4): category
 * `PASSWORD`, a `CONCEALED` field labelled `ssh-private-key` in a custom
 * section, and optionally a `STRING` field labelled `ssh-public-key` and a
 * password. Holds no key of its own: tests pass public test keys.
 */
export function d9KeyItem(spec: D9KeyItemSpec): ConnectItem {
  return {
    id: spec.id,
    title: spec.title,
    category: "PASSWORD",
    vault: { id: spec.vaultId },
    ...(spec.state !== undefined ? { state: spec.state } : {}),
    version: spec.version,
    updatedAt: "2026-12-14T00:00:00Z",
    fields: [
      ...(spec.password !== undefined ? [{ id: "password", type: "CONCEALED" as const, purpose: "PASSWORD" as const, label: "password", value: spec.password }] : []),
      { id: "sshprivatekey", type: "CONCEALED", label: "ssh-private-key", value: spec.opensshBase64, section: { id: "ssh" } },
      ...(spec.publicLine !== undefined ? [{ id: "sshpublickey", type: "STRING" as const, label: "ssh-public-key", value: spec.publicLine, section: { id: "ssh" } }] : []),
    ],
  };
}

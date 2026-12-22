// SPDX-License-Identifier: BUSL-1.1
// The signing-only reader of a Connect item (D9, D19, plan SB14): the one SSH
// private key an item holds, as an SSHKEY field (SSH Key items, PKCS#8 PEM) or
// a concealed field labelled ssh-private-key (D9, one base64 line of an
// OpenSSH private key file), with the optional public line. The release
// reader never returns either (SB15).
import { VAULT_LIMITS, VaultError } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { itemToSecretMaterial } from "../../../src/adapters/onepassword-connect/map";
import { itemToSigningKey } from "../../../src/adapters/onepassword-connect/signing-key";
import { SignKeyError } from "../../../src/sign/key-material";

const VAULT = "ppsignvault000000000000000";
const OTHER_VAULT = "ppsignvaultother0000000000";
const ID = "ppsignitem0000000000000001";
const OTHER_ID = "ppsignitem0000000000000002";

type Json = Record<string, unknown>;

// Values are markers, not keys (no PEM armour, so a secret scanner sees no key shape): this reader
// only selects fields; parsing is key-material.ts's.
const PEM = "pkcs8-pem-armour-elided\nMFECAQEwBQYDK2VwBCIEIA-marker-pkcs8\n";
const PUB_LINE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIlizSIN3DQV78VPNjVvvwjgf+P5HqbPYCYu3BOMdjAE";
const OPENSSH_LINE = "LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0K-marker-openssh";
const HYBRID_PUB_LINE = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTk-marker hybrid@example";

const SSHKEY = { id: "private_key", type: "SSHKEY", label: "private key", value: PEM };
const PUBLIC_KEY = { id: "public_key", type: "STRING", label: "public key", value: PUB_LINE };
const FINGERPRINT = { id: "fingerprint", type: "STRING", label: "fingerprint", value: "SHA256:marker" };
const KEY_TYPE = { id: "key_type", type: "STRING", label: "key type", value: "ed25519" };
const CONCEALED_KEY = { id: "k1", type: "CONCEALED", label: "ssh-private-key", value: OPENSSH_LINE, section: { id: "s1" } };
const PUBLIC_LINE_FIELD = { id: "k2", type: "STRING", label: "ssh-public-key", value: HYBRID_PUB_LINE };
const PASSWORD = { id: "password", type: "CONCEALED", purpose: "PASSWORD", label: "password", value: "unrelated-password-0001" };

const TITLE = "Deploy key";

function item(fields: unknown[], over: Json = {}): Json {
  return { id: ID, title: TITLE, vault: { id: VAULT }, version: 4, updatedAt: "2026-12-14T00:00:00Z", fields, ...over };
}

async function codeOf(fn: () => unknown): Promise<string> {
  try {
    await fn();
  } catch (e) {
    if (e instanceof VaultError || e instanceof SignKeyError) return e.code;
    throw e;
  }
  throw new Error("expected a refusal");
}

describe("adapters/onepassword-connect/signing-key: itemToSigningKey", () => {
  it("an SSH Key item gives pkcs8-pem with public_key", () => {
    expect(itemToSigningKey(item([SSHKEY, PUBLIC_KEY, FINGERPRINT, KEY_TYPE]), VAULT, ID)).toEqual({ kind: "pkcs8-pem", value: PEM, publicLine: PUB_LINE, label: TITLE });
    expect(itemToSigningKey(item([SSHKEY]), VAULT, ID, "4")).toEqual({ kind: "pkcs8-pem", value: PEM, label: TITLE });
  });

  it("a Password item with the concealed ssh-private-key gives openssh-base64 with the optional ssh-public-key line", () => {
    expect(itemToSigningKey(item([PASSWORD, CONCEALED_KEY, PUBLIC_LINE_FIELD]), VAULT, ID)).toEqual({ kind: "openssh-base64", value: OPENSSH_LINE, publicLine: HYBRID_PUB_LINE, label: TITLE });
    expect(itemToSigningKey(item([PASSWORD, CONCEALED_KEY]), VAULT, ID)).toEqual({ kind: "openssh-base64", value: OPENSSH_LINE, label: TITLE });
  });

  it("the labels compare ignoring ASCII case, whatever the concealed field's purpose", () => {
    for (const label of ["SSH-Private-Key", "SSH-PRIVATE-KEY"]) {
      for (const purpose of [undefined, "PASSWORD", "NOTES"]) {
        const f = { ...CONCEALED_KEY, label, ...(purpose !== undefined ? { purpose } : {}) };
        expect(itemToSigningKey(item([f, { ...PUBLIC_LINE_FIELD, label: "SSH-Public-Key" }]), VAULT, ID)).toEqual({ kind: "openssh-base64", value: OPENSSH_LINE, publicLine: HYBRID_PUB_LINE, label: TITLE });
      }
    }
  });

  it("no key, two keys, or both kinds: not_signing_key (a real item, so final)", async () => {
    expect(await codeOf(() => itemToSigningKey(item([PASSWORD]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([PUBLIC_KEY, PUBLIC_LINE_FIELD, PASSWORD]), VAULT, ID))).toBe("not_signing_key");
    // a concealed field with a label that is not even loosely ssh-private-key is not a key
    expect(await codeOf(() => itemToSigningKey(item([{ ...CONCEALED_KEY, label: "ssh-private-key2" }]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY, { ...SSHKEY, id: "private_key2" }]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([CONCEALED_KEY, { ...CONCEALED_KEY, id: "k3" }]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY, CONCEALED_KEY]), VAULT, ID))).toBe("not_signing_key");
  });

  it("a label that is loosely but not exactly ssh-private-key is not_signing_key, never a key nor silence (review F1)", async () => {
    for (const label of ["ssh-private-key ", " ssh-private-key", "cookie:ssh-private-key", "ssh_private_key", "SSH Private Key", "ssh-private-\u212aey", "\u017fsh-private-key", "ssh\u2010private\u2010key", "ssh-private-key\u200b"]) {
      for (const type of ["CONCEALED", "STRING"]) {
        expect(await codeOf(() => itemToSigningKey(item([PASSWORD, { ...CONCEALED_KEY, type, label }]), VAULT, ID)), JSON.stringify(label)).toBe("not_signing_key");
        // even next to a real key
        expect(await codeOf(() => itemToSigningKey(item([SSHKEY, { ...CONCEALED_KEY, type, label }]), VAULT, ID)), JSON.stringify(label)).toBe("not_signing_key");
      }
    }
  });

  it("a key field that is empty, not a string, too long, or labelled ssh-private-key but not concealed is not_signing_key", async () => {
    expect(await codeOf(() => itemToSigningKey(item([{ ...SSHKEY, value: "" }]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([{ ...SSHKEY, value: undefined }]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([{ ...CONCEALED_KEY, value: 7 }]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([{ ...CONCEALED_KEY, value: "A".repeat(16385) }]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([{ ...CONCEALED_KEY, type: "STRING" }]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([{ ...CONCEALED_KEY, type: "OTP" }]), VAULT, ID))).toBe("not_signing_key");
  });

  it("two public lines, or one that is empty, not a string or too long, is not_signing_key", async () => {
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY, PUBLIC_KEY, { ...PUBLIC_LINE_FIELD, value: PUB_LINE }]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([CONCEALED_KEY, PUBLIC_LINE_FIELD, { ...PUBLIC_LINE_FIELD, id: "k4" }]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY, { ...PUBLIC_KEY, value: "" }]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY, { ...PUBLIC_KEY, value: 1 }]), VAULT, ID))).toBe("not_signing_key");
    expect(await codeOf(() => itemToSigningKey(item([CONCEALED_KEY, { ...PUBLIC_LINE_FIELD, value: "s".repeat(8193) }]), VAULT, ID))).toBe("not_signing_key");
  });

  it("a public_key field that is not STRING, or an ssh-public-key field that is not STRING, is not a public line", () => {
    expect(itemToSigningKey(item([SSHKEY, { ...PUBLIC_KEY, type: "CONCEALED" }]), VAULT, ID)).toEqual({ kind: "pkcs8-pem", value: PEM, label: TITLE });
    expect(itemToSigningKey(item([CONCEALED_KEY, { ...PUBLIC_LINE_FIELD, type: "URL" }]), VAULT, ID)).toEqual({ kind: "openssh-base64", value: OPENSSH_LINE, label: TITLE });
  });

  it("another vault, id or version: not_found; archived or deleted: expired", async () => {
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY]), OTHER_VAULT, ID))).toBe("not_found");
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY]), VAULT, OTHER_ID))).toBe("not_found");
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY]), VAULT, ID, "3"))).toBe("not_found");
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY], { state: "ARCHIVED" }), VAULT, ID))).toBe("expired");
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY], { state: "DELETED" }), VAULT, ID))).toBe("expired");
    // the same precedence as the release reader: vault and id before state, state before version
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY], { state: "ARCHIVED" }), OTHER_VAULT, ID))).toBe("not_found");
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY], { state: "ARCHIVED" }), VAULT, ID, "3"))).toBe("expired");
  });

  it("a body of the wrong shape (not a Connect item, or a field that is not an object) is malformed_entry, which the sign route answers as unavailable", async () => {
    for (const bad of [null, [], "x", item([SSHKEY], { version: "4" }), item([SSHKEY], { state: "WEIRD" }), { ...item([]), fields: undefined }, { ...item([]), fields: {} }, item([SSHKEY, "x"]), item([SSHKEY, null])]) {
      expect(await codeOf(() => itemToSigningKey(bad, VAULT, ID))).toBe("malformed_entry");
    }
  });

  it("reads own data members only: inherited or accessor fields are not keys", async () => {
    const inherited = Object.create({ type: "SSHKEY", value: PEM }) as Json;
    inherited.id = "private_key";
    expect(await codeOf(() => itemToSigningKey(item([inherited]), VAULT, ID))).toBe("not_signing_key");
    let reads = 0;
    const accessor = { id: "private_key", type: "SSHKEY" } as Json;
    Object.defineProperty(accessor, "value", { enumerable: true, get: () => (++reads, PEM) });
    expect(await codeOf(() => itemToSigningKey(item([accessor]), VAULT, ID))).toBe("not_signing_key");
    expect(reads).toBe(0);
  });

  it("the material carries the item title, cleaned (usableLabel), and none when it shows nothing", () => {
    const labelOf = (title: unknown): unknown => (itemToSigningKey(item([SSHKEY, PUBLIC_KEY], { title }), VAULT, ID) as { label?: unknown }).label;
    expect(labelOf("SSH Proxymoxy root key pair")).toBe("SSH Proxymoxy root key pair");
    // a bidi override, a zero-width space and a newline become spaces, and the run collapses
    expect(labelOf("Prod\u202e\u200b\nkey")).toBe("Prod key");
    // cut at VAULT_LIMITS.label (200)
    expect(labelOf("t".repeat(300))).toBe("t".repeat(VAULT_LIMITS.label));
    // a title that shows nothing gives no label member at all
    for (const blank of ["", "   ", "\u200b\u200b", "\u200b", "\u034f", "\n\t"]) {
      const m = itemToSigningKey(item([CONCEALED_KEY], { title: blank }), VAULT, ID);
      expect(Object.hasOwn(m, "label"), JSON.stringify(blank)).toBe(false);
      expect(m).toEqual({ kind: "openssh-base64", value: OPENSSH_LINE });
    }
  });

  it("a title never changes which key is read or a refusal", async () => {
    const titles = ["Deploy key", "", "\u200b", "\u202eevil\u202c", "x".repeat(5000), "ssh-private-key", "public_key"];
    for (const title of titles) {
      const strip = (m: object): object => {
        const { label: _label, ...rest } = m as Record<string, unknown>;
        return rest;
      };
      expect(strip(itemToSigningKey(item([SSHKEY, PUBLIC_KEY, FINGERPRINT], { title }), VAULT, ID)), title.slice(0, 20)).toEqual({ kind: "pkcs8-pem", value: PEM, publicLine: PUB_LINE });
      expect(strip(itemToSigningKey(item([PASSWORD, CONCEALED_KEY, PUBLIC_LINE_FIELD], { title }), VAULT, ID)), title.slice(0, 20)).toEqual({ kind: "openssh-base64", value: OPENSSH_LINE, publicLine: HYBRID_PUB_LINE });
      expect(await codeOf(() => itemToSigningKey(item([PASSWORD], { title }), VAULT, ID))).toBe("not_signing_key");
      expect(await codeOf(() => itemToSigningKey(item([SSHKEY, CONCEALED_KEY], { title }), VAULT, ID))).toBe("not_signing_key");
      expect(await codeOf(() => itemToSigningKey(item([SSHKEY], { title }), OTHER_VAULT, ID))).toBe("not_found");
      expect(await codeOf(() => itemToSigningKey(item([SSHKEY], { title, state: "ARCHIVED" }), VAULT, ID))).toBe("expired");
    }
    // a title that is not a string is not a Connect item, as before (fetchedItem's shape check)
    expect(await codeOf(() => itemToSigningKey(item([SSHKEY], { title: 7 }), VAULT, ID))).toBe("malformed_entry");
  });

  it("the result is a fresh frozen value", () => {
    const r = itemToSigningKey(item([CONCEALED_KEY, PUBLIC_LINE_FIELD]), VAULT, ID);
    expect(Object.isFrozen(r)).toBe(true);
  });

  it("no refusal names a value", async () => {
    for (const fields of [[SSHKEY, CONCEALED_KEY], [SSHKEY, PUBLIC_KEY, { ...PUBLIC_LINE_FIELD, value: PUB_LINE }]]) {
      try {
        itemToSigningKey(item(fields), VAULT, ID);
      } catch (e) {
        const text = `${String(e)} ${(e as Error).message} ${JSON.stringify(e)}`;
        for (const marker of ["marker-pkcs8", "marker-openssh", "AAAAC3Nza"]) expect(text).not.toContain(marker);
      }
    }
  });

  it("the release reader still returns no field of either", () => {
    const released = itemToSecretMaterial(item([PASSWORD, SSHKEY, PUBLIC_KEY, CONCEALED_KEY, PUBLIC_LINE_FIELD, FINGERPRINT, KEY_TYPE]), VAULT, ID);
    expect(released.fields).toEqual([{ name: "password", value: PASSWORD.value, kind: "password" }]);
    expect(JSON.stringify(released)).not.toMatch(/marker-pkcs8|marker-openssh/);
  });
});

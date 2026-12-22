// SPDX-License-Identifier: BUSL-1.1
// The pure Connect item mapping (Q34): item JSON to EntryMeta on list and to
// SecretMaterial on fetch, with shape checks. Only password-purpose fields,
// cookie:/header:-labelled concealed fields and other concealed fields are
// released (decision 65); usernames and notes never are.
import { VaultError, type SecretMaterial } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { isConnectId, isSshPrivateKeyLabelLoose, itemToEntryMeta, itemToSecretMaterial, parseItemList, SUBDOMAINS_LABEL } from "../../../src/adapters/onepassword-connect/map";
import * as V from "../../fixtures/openssh/vectors";

const VAULT = "ppmapvault0000000000000000";
const OTHER_VAULT = "ppmapvaultother00000000000";
const ID = "ppmapitem00000000000000001";

type Json = Record<string, unknown>;

function summary(over: Json = {}): Json {
  return {
    id: ID,
    title: "Example login",
    vault: { id: VAULT },
    version: 3,
    updatedAt: "2026-11-20T10:00:00Z",
    urls: [{ href: "https://example.com/login", primary: true }],
    ...over,
  };
}

const PASSWORD = { id: "password", type: "CONCEALED", purpose: "PASSWORD", label: "password", value: "hunter2-hunter2-hunter2" };
const USERNAME = { id: "username", type: "STRING", purpose: "USERNAME", label: "username", value: "alice@example.com" };
const NOTES = { id: "notesPlain", type: "STRING", purpose: "NOTES", label: "notesPlain", value: "the backup code is under the mat" };

function full(fields: unknown[], over: Json = {}): Json {
  return { ...summary(over), fields };
}

async function vaultError(fn: () => unknown): Promise<VaultError> {
  try {
    await fn();
  } catch (e) {
    expect(e).toBeInstanceOf(VaultError);
    return e as VaultError;
  }
  throw new Error("expected a VaultError");
}

describe("adapters/onepassword-connect/map: ids", () => {
  it("a Connect id is exactly 26 lower-case letters and digits, and a valid release ref", () => {
    expect(isConnectId(ID)).toBe(true);
    for (const bad of ["", "..", "../ppmapitem0000000000000001", "PPMAPITEM00000000000000001", "ppmapitem0000000000000001", "ppmapitem000000000000000012", "ppmapitem0000000000000000.", "ppmapitem000000000000/0001", 26, null, undefined]) {
      expect(isConnectId(bad)).toBe(false);
    }
  });
});

describe("adapters/onepassword-connect/map: list entries", () => {
  it("maps id, title, version, updatedAt and URLs; an active item is enabled with no validity window", () => {
    expect(itemToEntryMeta(summary(), VAULT)).toEqual({
      ref: ID,
      label: "Example login",
      version: "3",
      updatedAt: "2026-11-20T10:00:00Z",
      locators: [{ host: "example.com", match: "exact" }],
      enabled: true,
    });
  });

  it("ARCHIVED and DELETED are disabled", () => {
    expect(itemToEntryMeta(summary({ state: "ARCHIVED" }), VAULT)?.enabled).toBe(false);
    expect(itemToEntryMeta(summary({ state: "DELETED" }), VAULT)?.enabled).toBe(false);
    // An unknown state is not trusted to mean active.
    expect(itemToEntryMeta(summary({ state: "SOMETHING" }), VAULT)).toBeNull();
  });

  it("a URL labelled papers-please:subdomains gives match subdomains; any other label gives exact", () => {
    expect(SUBDOMAINS_LABEL).toBe("papers-please:subdomains");
    const m = itemToEntryMeta(
      summary({
        urls: [
          { href: "https://a.example.com", label: "papers-please:subdomains" },
          { href: "https://b.example.com", label: "website" },
          { href: "https://c.example.com", label: "Papers-Please:Subdomains" },
          { href: "https://d.example.com" },
        ],
      }),
      VAULT,
    );
    expect(m?.locators).toEqual([
      { host: "a.example.com", match: "subdomains" },
      { host: "b.example.com", match: "exact" },
      { host: "c.example.com", match: "exact" },
      { host: "d.example.com", match: "exact" },
    ]);
  });

  it("non-http(s) hrefs and invalid hosts are dropped", () => {
    const m = itemToEntryMeta(
      summary({
        urls: [
          { href: "ftp://files.example.com" },
          { href: "javascript:alert(1)" },
          { href: "not a url" },
          { href: "https://127.0.0.1/admin" },
          { href: "https://[::1]/" },
          { href: 42 },
          "https://bare-string.example.com",
          { href: "http://Plain.Example.COM:8080/path?q=1" },
          { href: "https://bücher.example/" },
        ],
      }),
      VAULT,
    );
    expect(m?.locators).toEqual([
      { host: "plain.example.com", match: "exact" },
      { host: "xn--bcher-kva.example", match: "exact" },
    ]);
  });

  it("an href with no scheme is read as https://, only when its authority is a plain host (CR#4)", () => {
    const hosts = (href: string) => itemToEntryMeta(summary({ urls: [{ href }] }), VAULT)?.locators;
    expect(hosts("example.com")).toEqual([{ host: "example.com", match: "exact" }]);
    expect(hosts("example.com/path")).toEqual([{ host: "example.com", match: "exact" }]);
    expect(hosts("Login.Example.COM/sign-in?next=/x#top")).toEqual([{ host: "login.example.com", match: "exact" }]);
    expect(hosts("bücher.example")).toEqual([{ host: "xn--bcher-kva.example", match: "exact" }]);
    for (const href of [
      "user@evil.com",
      "user:pw@evil.com/x",
      "evil.com:8080",
      "evil.com:8080/x",
      "//evil.com",
      "///evil.com",
      "\\\\evil.com",
      "\\evil.com",
      "/evil.com",
      "example.com\\@evil.com",
      "?evil.com",
      "#evil.com",
      "127.0.0.1",
      "exa mple.com",
      "",
    ]) {
      expect(hosts(href), JSON.stringify(href)).toEqual([]);
    }
    // the subdomains label still applies
    expect(itemToEntryMeta(summary({ urls: [{ href: "example.com", label: SUBDOMAINS_LABEL }] }), VAULT)?.locators).toEqual([{ host: "example.com", match: "subdomains" }]);
  });

  it("an item with no urls lists with no locators; repeated locators are listed once", () => {
    const none = summary();
    delete none.urls;
    expect(itemToEntryMeta(none, VAULT)?.locators).toEqual([]);
    expect(itemToEntryMeta(summary({ urls: [{ href: "https://x.example" }, { href: "https://X.example/other" }] }), VAULT)?.locators).toEqual([{ host: "x.example", match: "exact" }]);
  });

  it("a bad item id drops the item", () => {
    for (const id of ["..", "ppmapitem/0000000000000001", "PPMAPITEM00000000000000001", "short", 7, undefined]) {
      expect(itemToEntryMeta(summary({ id }), VAULT)).toBeNull();
    }
  });

  it("an item of another vault, or with no vault, is dropped (rule 3)", () => {
    expect(itemToEntryMeta(summary({ vault: { id: OTHER_VAULT } }), VAULT)).toBeNull();
    expect(itemToEntryMeta(summary({ vault: undefined }), VAULT)).toBeNull();
    expect(itemToEntryMeta(summary({ vault: OTHER_VAULT }), VAULT)).toBeNull();
  });

  it("a missing or non-integer version, a non-string title or a non-array urls drops the item", () => {
    expect(itemToEntryMeta(summary({ version: undefined }), VAULT)).toBeNull();
    expect(itemToEntryMeta(summary({ version: "3" }), VAULT)).toBeNull();
    expect(itemToEntryMeta(summary({ version: 1.5 }), VAULT)).toBeNull();
    expect(itemToEntryMeta(summary({ version: -1 }), VAULT)).toBeNull();
    expect(itemToEntryMeta(summary({ title: 9 }), VAULT)).toBeNull();
    expect(itemToEntryMeta(summary({ urls: "https://example.com" }), VAULT)).toBeNull();
    expect(itemToEntryMeta(null, VAULT)).toBeNull();
    expect(itemToEntryMeta([summary()], VAULT)).toBeNull();
  });

  it("a non-string updatedAt is left out", () => {
    expect(itemToEntryMeta(summary({ updatedAt: 5 }), VAULT)).not.toHaveProperty("updatedAt");
  });

  it("a list carries no value even when the vault wrongly sends fields", () => {
    const m = itemToEntryMeta(full([PASSWORD]), VAULT);
    expect(JSON.stringify(m)).not.toContain(PASSWORD.value);
    expect(m).not.toHaveProperty("fieldNames");
  });

  it("parseItemList keeps good items, drops bad ones, and refuses a body that is not an array", async () => {
    expect(parseItemList([summary(), summary({ id: "bad" }), summary({ id: "ppmapitem00000000000000002", vault: { id: OTHER_VAULT } })], VAULT).map((m) => m.ref)).toEqual([ID]);
    for (const body of [null, {}, { items: [] }, "[]"]) {
      expect((await vaultError(() => parseItemList(body, VAULT))).code).toBe("malformed_entry");
    }
  });

  it("parseItemList: a malformed item before or after good ones is dropped, never fails the list, and good items keep their order (the list offsets count only kept entries)", () => {
    const ID2 = "ppmapitem00000000000000002";
    const junk = [null, "item", 7, [], {}, summary({ id: "bad" }), summary({ version: -1 }), summary({ vault: null }), summary({ urls: "x" })];
    const out = parseItemList([...junk, summary(), ...junk, summary({ id: ID2 }), ...junk], VAULT);
    expect(out.map((m) => m.ref)).toEqual([ID, ID2]);
  });
});

describe("adapters/onepassword-connect/map: secret material", () => {
  const material = (fields: unknown[], over: Json = {}, version?: string): ReturnType<typeof itemToSecretMaterial> => itemToSecretMaterial(full(fields, over), VAULT, ID, version);

  it("password purpose, cookie:/header: labels and other concealed fields map per Q34; usernames and notes are never released", () => {
    const m = material([
      USERNAME,
      PASSWORD,
      NOTES,
      { id: "f1", type: "CONCEALED", label: "cookie:session_id", value: "cookie-value-0001" },
      { id: "f2", type: "CONCEALED", label: "header:X-Api-Key", value: "header-value-0001" },
      { id: "f3", type: "CONCEALED", label: "recovery code", value: "recovery-0001" },
      { id: "f4", type: "STRING", label: "plain note", value: "not a secret at all" },
      { id: "f5", type: "URL", label: "website", value: "https://example.com" },
      { id: "f6", type: "EMAIL", label: "email", value: "alice@example.com" },
      { id: "f7", type: "CONCEALED", purpose: "USERNAME", label: "user2", value: "concealed username" },
      { id: "f8", type: "CONCEALED", purpose: "NOTES", label: "notes2", value: "concealed notes" },
    ]);
    expect(m.fields).toEqual([
      { name: "password", value: PASSWORD.value, kind: "password" },
      { name: "session_id", value: "cookie-value-0001", kind: "cookie" },
      { name: "X-Api-Key", value: "header-value-0001", kind: "header" },
      { name: "recovery code", value: "recovery-0001", kind: "text" },
    ]);
    const text = JSON.stringify(m);
    for (const never of [USERNAME.value, NOTES.value, "not a secret at all", "concealed username", "concealed notes"]) expect(text).not.toContain(never);
  });

  it("a password field is named by its label, or password when the label is empty; a cookie:/header: label on it wins", () => {
    expect(material([{ ...PASSWORD, label: "" }]).fields).toEqual([{ name: "password", value: PASSWORD.value, kind: "password" }]);
    expect(material([{ ...PASSWORD, label: undefined }]).fields).toEqual([{ name: "password", value: PASSWORD.value, kind: "password" }]);
    expect(material([{ ...PASSWORD, label: "pin" }]).fields).toEqual([{ name: "pin", value: PASSWORD.value, kind: "password" }]);
    expect(material([{ ...PASSWORD, label: "cookie:sid" }]).fields).toEqual([{ name: "sid", value: PASSWORD.value, kind: "cookie" }]);
  });

  it("a cookie:/header: label on a field that is not concealed is not released", () => {
    expect(material([PASSWORD, { id: "f1", type: "STRING", label: "cookie:sid", value: "visible-cookie-01" }]).fields.map((f) => f.name)).toEqual(["password"]);
  });

  it("empty values and concealed fields with no label are not released", () => {
    expect(material([PASSWORD, { id: "f1", type: "CONCEALED", label: "empty", value: "" }, { id: "f2", type: "CONCEALED", label: "", value: "nameless-value" }, { id: "f3", type: "CONCEALED", label: "novalue" }]).fields.map((f) => f.name)).toEqual(["password"]);
  });

  it("duplicate names or zero releasable fields are malformed_entry", async () => {
    expect((await vaultError(() => material([PASSWORD, { ...PASSWORD, id: "password2" }]))).code).toBe("malformed_entry");
    expect((await vaultError(() => material([PASSWORD, { id: "f1", type: "CONCEALED", label: "password", value: "another-value" }]))).code).toBe("malformed_entry");
    expect((await vaultError(() => material([USERNAME, NOTES]))).code).toBe("malformed_entry");
    expect((await vaultError(() => material([]))).code).toBe("malformed_entry");
  });

  it("duplicate names are compared without case for every kind (L2)", async () => {
    expect((await vaultError(() => material([{ id: "f1", type: "CONCEALED", label: "header:X-Api", value: "header-value-01" }, { id: "f2", type: "CONCEALED", label: "HEADER:x-api", value: "header-value-02" }]))).code).toBe("malformed_entry");
    expect((await vaultError(() => material([{ ...PASSWORD, label: "Token" }, { id: "f1", type: "CONCEALED", label: "token", value: "text-value-0001" }]))).code).toBe("malformed_entry");
    expect((await vaultError(() => material([{ id: "f1", type: "CONCEALED", label: "cookie:SID", value: "cookie-value-01" }, { id: "f2", type: "CONCEALED", label: "header:sid", value: "header-value-01" }]))).code).toBe("malformed_entry");
  });

  it("release is an allow-list on type: password purpose only when CONCEALED; purposes compare without case (I1)", () => {
    const names = (fields: unknown[]) => material([{ id: "keep", type: "CONCEALED", label: "keep", value: "keep-value-0001" }, ...fields]).fields.map((f) => f.name);
    expect(names([{ id: "otp", type: "OTP", purpose: "PASSWORD", label: "otp", value: "otpauth://totp/x?secret=ABC" }])).toEqual(["keep"]);
    expect(names([{ id: "u", type: "STRING", purpose: "PASSWORD", label: "username", value: "alice@example.com" }])).toEqual(["keep"]);
    expect(names([{ id: "u", type: "CONCEALED", purpose: "username", label: "user", value: "concealed-user-1" }])).toEqual(["keep"]);
    expect(names([{ id: "n", type: "CONCEALED", purpose: "Notes", label: "notes", value: "concealed-notes-1" }])).toEqual(["keep"]);
    expect(material([{ ...PASSWORD, purpose: "password" }]).fields).toEqual([{ name: "password", value: PASSWORD.value, kind: "password" }]);
  });

  it("a cookie:/header: label whose name is not an RFC 7230 token, or is longer than 128, is malformed_entry", async () => {
    for (const label of ["cookie:", "header:", "cookie:a b", "header:X-Key:1", "cookie:sid;x", `header:${"a".repeat(129)}`, "header:café"]) {
      expect((await vaultError(() => material([PASSWORD, { id: "f1", type: "CONCEALED", label, value: "tagged-value-01" }]))).code).toBe("malformed_entry");
    }
    expect(material([{ id: "f1", type: "CONCEALED", label: `header:${"a".repeat(128)}`, value: "tagged-value-01" }]).fields[0]?.name).toHaveLength(128);
  });

  it("a released name longer than 128 or with control characters, or a value over 16384 UTF-8 bytes, is malformed_entry", async () => {
    expect((await vaultError(() => material([{ id: "f1", type: "CONCEALED", label: "x".repeat(129), value: "long-name-value" }]))).code).toBe("malformed_entry");
    expect((await vaultError(() => material([{ id: "f1", type: "CONCEALED", label: "a\nb", value: "ctl-name-value" }]))).code).toBe("malformed_entry");
    expect((await vaultError(() => material([{ ...PASSWORD, value: "é".repeat(8193) }]))).code).toBe("malformed_entry");
    expect(material([{ ...PASSWORD, value: "a".repeat(16384) }]).fields[0]?.value).toHaveLength(16384);
  });

  it("a cookie:/header: value with a C0/C1 control character is malformed_entry (MYTHOS L2)", async () => {
    for (const c of ["\r", "\n", "\r\n", "\u0000", "\t", "\u0001", "\u001f", "\u007f", "\u0080", "\u0085", "\u009f"]) {
      for (const label of ["header:Authorization", "cookie:sid"]) {
        const value = `Bearer x${c}X-Evil: 1`;
        expect((await vaultError(() => material([PASSWORD, { id: "f1", type: "CONCEALED", label, value }]))).code, JSON.stringify([label, c])).toBe("malformed_entry");
      }
    }
    // a control in a password or text value is not a header and is released as read
    expect(material([{ ...PASSWORD, value: "pass\nword-0001" }]).fields[0]?.value).toBe("pass\nword-0001");
    // printable header and cookie values pass
    expect(material([{ id: "f1", type: "CONCEALED", label: "header:Authorization", value: "Bearer a b \"c\" ~" }]).fields).toEqual([{ name: "Authorization", value: "Bearer a b \"c\" ~", kind: "header" }]);
  });

  it("a cookie:/header: value outside printable ASCII (0x20-0x7e) is malformed_entry: čĊ, U+2028, bidi overrides, fullwidth, Latin-1 (MYTHOS R1)", async () => {
    for (const value of ["Bearer x\u010d\u010aX-Evil: 1", "x\u2028y-value", "x\u202ey-value", "\uff21\uff22\uff23\uff24\uff25\uff26\uff27\uff28", "caf\u00e9-value", "x\u00a0y-value", "x\u{1f511}-value"]) {
      for (const label of ["header:Authorization", "cookie:sid"]) {
        expect((await vaultError(() => material([PASSWORD, { id: "f1", type: "CONCEALED", label, value }]))).code, JSON.stringify([label, value])).toBe("malformed_entry");
      }
    }
    // a password value may still hold any character
    expect(material([{ ...PASSWORD, value: "caf\u00e9-\u010d\u010a-p\u00e4ss" }]).fields[0]?.value).toBe("caf\u00e9-\u010d\u010a-p\u00e4ss");
    const ascii = Array.from({ length: 0x7f - 0x20 }, (_, i) => String.fromCharCode(0x20 + i)).join("");
    expect(material([{ id: "f1", type: "CONCEALED", label: "header:X-All", value: ascii }]).fields[0]?.value).toBe(ascii);
  });

  it("carries the item title as label, as the vault wrote it (the release route cleans it; approval redesign card B)", () => {
    expect(itemToSecretMaterial(full([PASSWORD], { title: "Prod \u202eAPI\nkey" }), VAULT, ID).label).toBe("Prod \u202eAPI\nkey");
    expect(material([PASSWORD]).label).toBe("Example login");
  });

  it("carries the version and the locators read with the value, and no notAfter", () => {
    const m = material([PASSWORD], { urls: [{ href: "https://moved.example.com", label: SUBDOMAINS_LABEL }] });
    expect(m.version).toBe("3");
    expect(m.locators).toEqual([{ host: "moved.example.com", match: "subdomains" }]);
    expect(m).not.toHaveProperty("notAfter");
    expect(m).not.toHaveProperty("leaseId");
  });

  it("an inactive item is expired", async () => {
    expect((await vaultError(() => material([PASSWORD], { state: "ARCHIVED" }))).code).toBe("expired");
    expect((await vaultError(() => material([PASSWORD], { state: "DELETED" }))).code).toBe("expired");
  });

  it("a version mismatch is not_found; a matching version is released", async () => {
    expect((await vaultError(() => material([PASSWORD], {}, "2"))).code).toBe("not_found");
    expect(material([PASSWORD], {}, "3").version).toBe("3");
  });

  it("an item of another vault, or with another id, is not_found (rule 3)", async () => {
    expect((await vaultError(() => material([PASSWORD], { vault: { id: OTHER_VAULT } }))).code).toBe("not_found");
    expect((await vaultError(() => material([PASSWORD], { id: "ppmapitem00000000000000002" }))).code).toBe("not_found");
  });

  it("a body of the wrong shape is malformed_entry", async () => {
    expect((await vaultError(() => itemToSecretMaterial(null, VAULT, ID))).code).toBe("malformed_entry");
    expect((await vaultError(() => itemToSecretMaterial([], VAULT, ID))).code).toBe("malformed_entry");
    expect((await vaultError(() => itemToSecretMaterial(summary(), VAULT, ID))).code).toBe("malformed_entry");
    expect((await vaultError(() => itemToSecretMaterial(full([PASSWORD], { version: "3" }), VAULT, ID))).code).toBe("malformed_entry");
    expect((await vaultError(() => itemToSecretMaterial(full([PASSWORD], { state: "WEIRD" }), VAULT, ID))).code).toBe("malformed_entry");
    expect((await vaultError(() => itemToSecretMaterial(full([PASSWORD, "x"]), VAULT, ID))).code).toBe("malformed_entry");
  });

  it("no thrown error names a value", async () => {
    const e = await vaultError(() => material([PASSWORD, { ...PASSWORD, id: "p2" }]));
    expect(`${e.message} ${JSON.stringify(e)}`).not.toContain(PASSWORD.value);
  });
});

describe("adapters/onepassword-connect/map: SSH keys are never released (D14, D19, SB15)", () => {
  const material = (fields: unknown[]): SecretMaterial => itemToSecretMaterial(full(fields), VAULT, ID);
  const KEEP = { id: "keep", type: "CONCEALED", label: "keep", value: "keep-value-0001" };
  const OPENSSH_LINE = "LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0K-marker-openssh-line";
  // markers, not keys (no PEM armour, so a secret scanner sees no key shape)
  const PKCS8_PEM = "pkcs8-pem-armour-elided\nMFECAQEwBQYDK2VwBCIEIA-marker-pkcs8\n";

  it("a concealed field labelled ssh-private-key (any case, any purpose) is never released; an item holding only it is malformed_entry", async () => {
    for (const label of ["ssh-private-key", "SSH-Private-Key", "SSH-PRIVATE-KEY"]) {
      for (const purpose of [undefined, "PASSWORD", "password", "OTHER"]) {
        const f = { id: "k", type: "CONCEALED", label, value: OPENSSH_LINE, ...(purpose !== undefined ? { purpose } : {}) };
        const m = material([KEEP, f]);
        expect(m.fields.map((x) => x.name)).toEqual(["keep"]);
        expect(JSON.stringify(m)).not.toContain("marker-openssh-line");
        expect((await vaultError(() => material([f]))).code).toBe("malformed_entry");
      }
    }
  });

  it("the label rule holds whatever the field's type (a STRING or SSHKEY field labelled ssh-private-key is not released either)", () => {
    for (const type of ["STRING", "SSHKEY", "CONCEALED"]) {
      expect(material([KEEP, { id: "k", type, label: "ssh-private-key", value: OPENSSH_LINE }]).fields.map((x) => x.name)).toEqual(["keep"]);
    }
  });

  it("an SSHKEY field is never released (pinned), whatever its label or purpose", async () => {
    for (const f of [
      { id: "private_key", type: "SSHKEY", label: "private key", value: PKCS8_PEM },
      { id: "private_key", type: "SSHKEY", purpose: "PASSWORD", label: "password", value: PKCS8_PEM },
      { id: "private_key", type: "SSHKEY", label: "header:X-Key", value: "printable" },
    ]) {
      const m = material([KEEP, f]);
      expect(m.fields.map((x) => x.name)).toEqual(["keep"]);
      expect(JSON.stringify(m)).not.toContain("marker-pkcs8");
      expect((await vaultError(() => material([f]))).code).toBe("malformed_entry");
    }
  });

  it("a label that only contains ssh-private-key is an ordinary text field (the rule is equality, not a substring)", () => {
    expect(material([{ id: "k", type: "CONCEALED", label: "my-ssh-private-key-notes", value: "text-value-0001" }]).fields).toEqual([{ name: "my-ssh-private-key-notes", value: "text-value-0001", kind: "text" }]);
  });
});

// Security review P4 F1: near-miss labels and the key's own text (D19's purpose: a storage mistake must not leak the key).
describe("adapters/onepassword-connect/map: near-miss labels and OpenSSH key text are never released (D19, review F1)", () => {
  const material = (fields: unknown[]): SecretMaterial => itemToSecretMaterial(full(fields), VAULT, ID);
  const KEEP = { id: "keep", type: "CONCEALED", label: "keep", value: "keep-value-0001" };
  const D9_LINE = V.d9Line(V.VECTORS.mldsa44.key);
  const OPENSSH_TEXT = V.VECTORS.ed25519.key;
  const LOOSE = [
    "ssh-private-key ",
    " ssh-private-key",
    "cookie:ssh-private-key",
    "header:ssh-private-key",
    "header: ssh-private-key",
    "COOKIE:SSH-Private-Key",
    "ssh_private_key",
    "ssh private key",
    "SSH Private Key",
    "ssh-private-\u212aey",
    "\u017fsh-private-key",
    "ssh\u2010private\u2010key",
    "ssh\u2013private\u2014key",
    "\uff53\uff53\uff48-private-key",
    "ssh-private-key\n",
    "ssh-private-key\u0000",
    "\tssh-private-key",
    "ssh-private-key\u200b",
    "ssh-\u00adprivate-key",
  ];

  it("the loose label predicate: NFKC, controls and format characters and outer whitespace dropped, a cookie:/header: tag dropped, case folded, _ space and dashes as -", () => {
    for (const l of [...LOOSE, "ssh-private-key", "SSH-PRIVATE-KEY"]) expect(isSshPrivateKeyLabelLoose(l), JSON.stringify(l)).toBe(true);
    for (const l of ["ssh-private-keys", "ssh-priv\u0430te-key", "my-ssh-private-key-notes", "ssh-private-key2", "sshprivatekey", "ssh-public-key", "", undefined, 7]) expect(isSshPrivateKeyLabelLoose(l), JSON.stringify(l)).toBe(false);
  });

  it("a field whose label is loosely ssh-private-key is skipped, whatever its value, type or purpose; alone it leaves the item malformed_entry", async () => {
    for (const label of LOOSE) {
      for (const purpose of [undefined, "PASSWORD"]) {
        for (const value of [D9_LINE, "ordinary-value-0001"]) {
          const f = { id: "k", type: "CONCEALED", label, value, ...(purpose !== undefined ? { purpose } : {}) };
          const m = material([KEEP, f]);
          expect(m.fields.map((x) => x.name), JSON.stringify(label)).toEqual(["keep"]);
          expect((await vaultError(() => material([f]))).code).toBe("malformed_entry");
        }
      }
    }
  });

  it("a released field never carries the name ssh-private-key, even after its tag is removed", () => {
    for (const label of ["cookie:ssh-private-key", "header:SSH-PRIVATE-KEY", "cookie:ssh_private_key"]) {
      const m = material([KEEP, { id: "k", type: "CONCEALED", label, value: "printable-value-01" }]);
      expect(m.fields.some((x) => isSshPrivateKeyLabelLoose(x.name))).toBe(false);
    }
  });

  it("labels the predicate does not fold (a plural, a Cyrillic letter) are still never released with a key in them: the value rule refuses the item", async () => {
    for (const label of ["ssh-private-keys", "ssh-priv\u0430te-key", "notes", "deploy"]) {
      for (const purpose of [undefined, "PASSWORD"]) {
        const f = { id: "k", type: "CONCEALED", label, value: D9_LINE, ...(purpose !== undefined ? { purpose } : {}) };
        expect((await vaultError(() => material([KEEP, f]))).code, JSON.stringify(label)).toBe("malformed_entry");
      }
      // the same label with an ordinary value is released as before
      expect(material([KEEP, { id: "k", type: "CONCEALED", label, value: "ordinary-value-0001" }]).fields.length).toBe(2);
    }
  });

  it("the value rule: OpenSSH armour anywhere, or its base64 at any of the three alignments anywhere, refuses the item; other PEM private keys are still released", async () => {
    const b64 = (t: string) => V.b64(new TextEncoder().encode(t));
    const refused = [OPENSSH_TEXT, `notes before\n${OPENSSH_TEXT}`, D9_LINE, b64(`\n${OPENSSH_TEXT}`), b64(`ab${OPENSSH_TEXT}`), b64(`xyz${OPENSSH_TEXT}`), `prefix ${D9_LINE}`, "-----BEGIN OPENSSH PRIVATE KEY-----"];
    for (const value of refused) {
      for (const f of [
        { id: "k", type: "CONCEALED", label: "deploy", value },
        { id: "k", type: "CONCEALED", purpose: "PASSWORD", label: "password", value },
        { id: "k", type: "CONCEALED", label: "header:X-Key", value: value.replace(/\n/g, " ") },
      ]) {
        expect((await vaultError(() => material([KEEP, f]))).code).toBe("malformed_entry");
      }
    }
    // a PKCS#8 PEM (any private key a pp run consumer may legitimately need) is not blocked by this rule
    const pkcs8 = V.pkcs8Pem(V.pkcs8v2(new Uint8Array(32).fill(7), new Uint8Array(32).fill(9)));
    expect(material([{ id: "k", type: "CONCEALED", label: "tls-key", value: pkcs8 }]).fields).toEqual([{ name: "tls-key", value: pkcs8, kind: "text" }]);
    // fields that are never released are not checked (a key pasted in notes does not refuse the item)
    expect(material([KEEP, { id: "n", type: "STRING", purpose: "NOTES", label: "notesPlain", value: OPENSSH_TEXT }]).fields.map((x) => x.name)).toEqual(["keep"]);
  });

  it("the label is read first: a loosely ssh-private-key field has nothing else read from it (review F4)", () => {
    for (const label of ["ssh-private-key", "SSH Private Key", "cookie:ssh-private-key"]) {
      const read: string[] = [];
      const target = { id: "k", type: "CONCEALED", purpose: "PASSWORD", label, value: D9_LINE };
      const f = new Proxy(target, {
        getOwnPropertyDescriptor(t, k) {
          read.push(String(k));
          return Reflect.getOwnPropertyDescriptor(t, k);
        },
      });
      expect(material([KEEP, f]).fields.map((x) => x.name)).toEqual(["keep"]);
      expect(read).toEqual(["label"]);
    }
  });
});

// SPDX-License-Identifier: BUSL-1.1
// The pure Connect item mapping (Q34): item JSON to EntryMeta on list and to
// SecretMaterial on fetch, with shape checks. Only password-purpose fields,
// cookie:/header:-labelled concealed fields and other concealed fields are
// released (decision 65); usernames and notes never are.
import { VaultError, type SecretMaterial } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { isConnectId, itemToEntryMeta, itemToSecretMaterial, parseItemList, SUBDOMAINS_LABEL } from "../../../src/adapters/onepassword-connect/map";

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

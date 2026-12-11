// SPDX-License-Identifier: BUSL-1.1
import { VAULT_LIMITS, locatorMatches, normaliseHost, type EntryMeta, type Locator } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { activeAt, matchEntries, orderedLocators } from "../../src/index/url-index";

const NOW = Date.UTC(2026, 10, 23, 12, 0, 0);

function meta(over: Partial<EntryMeta> = {}): EntryMeta {
  return { ref: "item-1", label: "Example login", locators: [{ host: "example.com", match: "exact" }], version: "3", enabled: true, ...over };
}

function unversioned(): EntryMeta {
  const m = meta();
  delete m.version;
  return m;
}

describe("index/url-index: activeAt", () => {
  it("enabled with no window is active", () => {
    expect(activeAt(meta(), NOW)).toBe(true);
  });

  it("disabled, not-yet-valid and expired entries are inactive; the window is [notBefore, notAfter)", () => {
    expect(activeAt(meta({ enabled: false }), NOW)).toBe(false);
    expect(activeAt(meta({ notBefore: NOW + 1 }), NOW)).toBe(false);
    expect(activeAt(meta({ notBefore: NOW }), NOW)).toBe(true);
    expect(activeAt(meta({ notAfter: NOW }), NOW)).toBe(false);
    expect(activeAt(meta({ notAfter: NOW + 1 }), NOW)).toBe(true);
  });

  it("anything malformed is inactive (fail closed)", () => {
    expect(activeAt(meta({ enabled: "true" as unknown as boolean }), NOW)).toBe(false);
    expect(activeAt(meta({ notBefore: Number.NaN }), NOW)).toBe(false);
    expect(activeAt(meta({ notAfter: "2099" as unknown as number }), NOW)).toBe(false);
    expect(activeAt(meta({ notAfter: null as unknown as number }), NOW)).toBe(false);
    expect(activeAt(null as unknown as EntryMeta, NOW)).toBe(false);
    expect(activeAt(meta(), Number.NaN)).toBe(false);
  });
});

describe("index/url-index: matchEntries (S5, Q32, Q33)", () => {
  it("an exact locator matches its host and returns a fresh, normalised ConsumerEntry", () => {
    const m = meta({ locators: [{ host: "Example.COM.", match: "exact" }], updatedAt: "x", fieldNames: ["password"] });
    const out = matchEntries([m], "example.com", NOW);
    expect(out).toEqual([{ ref: "item-1", version: "3", label: "Example login", locators: [{ host: "example.com", match: "exact" }] }]);
    expect(out[0]!.locators).not.toBe(m.locators);
    expect(matchEntries([unversioned()], "example.com", NOW)).toEqual([{ ref: "item-1", label: "Example login", locators: [{ host: "example.com", match: "exact" }] }]);
    expect(Object.keys(matchEntries([unversioned()], "example.com", NOW)[0]!)).not.toContain("version");
  });

  it("an item with no URL never matches", () => {
    expect(matchEntries([meta({ locators: [] })], "example.com", NOW)).toEqual([]);
    expect(matchEntries([meta({ locators: undefined as unknown as Locator[] })], "example.com", NOW)).toEqual([]);
    // invalid locators count as none
    const junk = [{ host: "", match: "exact" }, { host: "*", match: "subdomains" }, { host: "127.0.0.1", match: "exact" }, { host: "example.com:443", match: "exact" }, { host: "example.com", match: "prefix" }, null, "example.com"];
    expect(matchEntries([meta({ locators: junk as unknown as Locator[] })], "example.com", NOW)).toEqual([]);
  });

  it("a sibling subdomain without the marker never matches", () => {
    const m = meta({ locators: [{ host: "login.example.com", match: "exact" }] });
    for (const host of ["evil.example.com", "a.login.example.com", "example.com", "login.example.com.evil", "evil-login.example.com"]) {
      expect(matchEntries([m], host, NOW), host).toEqual([]);
    }
    expect(matchEntries([m], "LOGIN.example.com", NOW)).toHaveLength(1);
  });

  it("the marker allows subdomains on a label boundary", () => {
    const m = meta({ locators: [{ host: "example.com", match: "subdomains" }] });
    for (const host of ["example.com", "a.example.com", "a.b.example.com"]) expect(matchEntries([m], host, NOW), host).toHaveLength(1);
    for (const host of ["evil-example.com", "evilexample.com", "example.com.evil", "example.co", "com"]) expect(matchEntries([m], host, NOW), host).toEqual([]);
    // a single-label subdomains locator never matches
    expect(matchEntries([meta({ locators: [{ host: "com", match: "subdomains" }] })], "example.com", NOW)).toEqual([]);
  });

  it("disabled, not-yet-valid and expired entries are dropped", () => {
    const entries = [
      meta({ ref: "on" }),
      meta({ ref: "off", enabled: false }),
      meta({ ref: "early", notBefore: NOW + 60_000 }),
      meta({ ref: "late", notAfter: NOW - 1 }),
      meta({ ref: "window", notBefore: NOW - 1, notAfter: NOW + 1 }),
    ];
    expect(matchEntries(entries, "example.com", NOW).map((e) => e.ref)).toEqual(["on", "window"]);
  });

  it("labels with bidi or control characters are cleaned and cut at 200", () => {
    const out = matchEntries([meta({ label: "Bank‮\u0000 login" }), meta({ ref: "long", label: "x".repeat(500) })], "example.com", NOW);
    expect(out[0]!.label).toBe("Bank login");
    expect(out[1]!.label).toBe("x".repeat(200));
    expect(VAULT_LIMITS.label).toBe(200);
  });

  it("an entry with an invalid ref, version or label is dropped", () => {
    const bad = [
      meta({ ref: "" }),
      meta({ ref: "a/b" }),
      meta({ ref: ".." }),
      meta({ ref: "r".repeat(129) }),
      meta({ ref: 1 as unknown as string }),
      meta({ version: "a:b" }),
      meta({ version: "" }),
      meta({ version: 3 as unknown as string }),
      meta({ label: undefined as unknown as string }),
      null as unknown as EntryMeta,
      "item" as unknown as EntryMeta,
    ];
    expect(matchEntries(bad, "example.com", NOW)).toEqual([]);
  });

  it("an invalid requested host matches nothing", () => {
    for (const host of ["", "*", "example.com:443", "https://example.com", "127.0.0.1", " example.com"]) {
      expect(matchEntries([meta({ locators: [{ host: "example.com", match: "subdomains" }] })], host, NOW), host).toEqual([]);
    }
  });

  it("locators are de-duplicated, matching ones first, at most 16; invalid ones are dropped", () => {
    const many: Locator[] = [];
    for (let i = 0; i < 20; i++) many.push({ host: `h${i}.other.com`, match: "exact" });
    many.push({ host: "EXAMPLE.com", match: "exact" }, { host: "example.com", match: "exact" }, { host: "bad host", match: "exact" });
    const out = matchEntries([meta({ locators: many })], "example.com", NOW);
    expect(out).toHaveLength(1);
    expect(out[0]!.locators).toHaveLength(VAULT_LIMITS.locatorsPerEntry);
    expect(out[0]!.locators[0]).toEqual({ host: "example.com", match: "exact" });
    expect(locatorMatches(out[0]!.locators, "example.com")).toBe(true);
    expect(out[0]!.locators.filter((l) => l.host === "example.com")).toHaveLength(1);
    expect(out[0]!.locators.some((l) => l.host === "bad host")).toBe(false);
  });

  it("at most entriesPerPage entries are returned", () => {
    const entries = Array.from({ length: 250 }, (_, i) => meta({ ref: `item-${i}` }));
    expect(matchEntries(entries, "example.com", NOW)).toHaveLength(VAULT_LIMITS.entriesPerPage);
    expect(matchEntries("x" as unknown as EntryMeta[], "example.com", NOW)).toEqual([]);
  });
});

describe("index/url-index: orderedLocators (one rule for list and release)", () => {
  it("normalises and de-duplicates on match and host, matching locators first, at most locatorsPerEntry", () => {
    const raw = [
      { host: "other.com", match: "exact" },
      { host: "EXAMPLE.com", match: "subdomains" },
      { host: "example.com", match: "subdomains" },
      { host: "example.com", match: "exact" },
      { host: "bad host", match: "exact" },
      { host: "x.com", match: "prefix" },
      null,
      "example.com",
    ];
    expect(orderedLocators(raw, "a.example.com")).toEqual([
      { host: "example.com", match: "subdomains" },
      { host: "other.com", match: "exact" },
      { host: "example.com", match: "exact" },
    ]);
    const many = Array.from({ length: 20 }, (_, i) => ({ host: `h${i}.other.com`, match: "exact" }));
    const out = orderedLocators([...many, { host: "example.com", match: "exact" }], "example.com");
    expect(out).toHaveLength(VAULT_LIMITS.locatorsPerEntry);
    expect(out[0]).toEqual({ host: "example.com", match: "exact" });
  });

  it("keeps the original order when nothing matches, and is empty for a non-array", () => {
    expect(orderedLocators([{ host: "b.com", match: "exact" }, { host: "a.com", match: "exact" }], "example.com")).toEqual([
      { host: "b.com", match: "exact" },
      { host: "a.com", match: "exact" },
    ]);
    for (const raw of [undefined, null, "example.com", { host: "example.com", match: "exact" }]) expect(orderedLocators(raw, "example.com")).toEqual([]);
  });

  it("reads host and match as own data properties: an inherited or accessor field is dropped, never invoked", () => {
    let calls = 0;
    const accessor = { match: "exact" } as Record<string, unknown>;
    Object.defineProperty(accessor, "host", {
      enumerable: true,
      get() {
        calls++;
        return "example.com";
      },
    });
    const inherited = Object.create({ host: "example.com", match: "exact" }) as object;
    expect(orderedLocators([accessor, inherited], "example.com")).toEqual([]);
    expect(matchEntries([meta({ locators: [accessor, inherited] as unknown as Locator[] })], "example.com", NOW)).toEqual([]);
    expect(calls).toBe(0);
  });
});

/**
 * Deferred contract review item I2: Node and workerd must agree on the host
 * rule. A subset of packages/contract/test/host.test.ts's vectors (expected
 * values from the Node run), here run inside the workerd unit pool.
 */
describe("host rule in workerd agrees with Node (I2)", () => {
  const NORMALISED: ReadonlyArray<readonly [string, string | null]> = [
    ["Example.COM", "example.com"],
    ["bücher.example", "xn--bcher-kva.example"],
    ["BÜCHER.example", "xn--bcher-kva.example"],
    ["xn--bcher-kva.example", "xn--bcher-kva.example"],
    ["пример.com", "xn--e1afmkfd.com"],
    ["a-b_c.example.com", "a-b_c.example.com"],
    ["example.com.", "example.com"],
    ["example.com..", null],
    ["", null],
    ["*.example.com", null],
    ["example.com:443", null],
    ["user@example.com", null],
    ["example.com/path", null],
    ["127.0.0.1", null],
    ["0x7f.1", null],
    ["2130706433", null],
    ["[::1]", null],
    [" example.com", null],
    ["ex%41mple.com", null],
    ["example。com", null],
    ["Kelvin.example", null],
    ["bü​cher.example", null],
    ["bü­.example", null],
    ["bü️cher.example", null],
    ["ｘｎ--80ak6aa92e.com", null],
    ["xn--bcher­-kva.example", null],
    [`${"a".repeat(64)}.example.com`, null],
  ];

  it("normaliseHost gives the Node results", () => {
    for (const [raw, want] of NORMALISED) expect(normaliseHost(raw), JSON.stringify(raw)).toBe(want);
    const host253 = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`;
    expect(normaliseHost(host253)).toBe(host253);
    expect(normaliseHost(`${host253}x`)).toBeNull();
  });

  it("locatorMatches gives the Node results", () => {
    const subs = (host: string): Locator => ({ host, match: "subdomains" });
    const exact = (host: string): Locator => ({ host, match: "exact" });
    const cases: ReadonlyArray<readonly [Locator[], string, boolean]> = [
      [[exact("example.com")], "EXAMPLE.com.", true],
      [[exact("bücher.example")], "xn--bcher-kva.example", true],
      [[exact("example.com")], "www.example.com", false],
      [[subs("example.com")], "a.b.example.com", true],
      [[subs("example.com")], "evil-example.com", false],
      [[subs("example.com")], "example.com.evil", false],
      [[subs("com")], "evil.com", false],
      [[exact("login.example.com")], "evil.example.com", false],
      [[], "example.com", false],
      [[exact("127.0.0.1")], "127.0.0.1", false],
    ];
    for (const [locators, host, want] of cases) expect(locatorMatches(locators, host), `${JSON.stringify(locators)} ${host}`).toBe(want);
  });
});

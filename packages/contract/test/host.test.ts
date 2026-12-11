// SPDX-License-Identifier: Apache-2.0
// Q33: the host rule shared by the vault Worker and every consumer (§5.10
// "the consumer re-checks them").
import { describe, expect, expectTypeOf, it } from "vitest";
import { locatorMatches, matchesNormalised, normaliseHost, type Locator } from "../src/index";

const exact = (host: string): Locator => ({ host, match: "exact" });
const subs = (host: string): Locator => ({ host, match: "subdomains" });

describe("normaliseHost (Q33)", () => {
  it("has the decided signature", () => {
    expectTypeOf(normaliseHost).toEqualTypeOf<(raw: string) => string | null>();
  });

  it("lower-cases and converts IDN to punycode (bücher.example → xn--bcher-kva.example)", () => {
    expect(normaliseHost("Example.COM")).toBe("example.com");
    expect(normaliseHost("bücher.example")).toBe("xn--bcher-kva.example");
    expect(normaliseHost("BÜCHER.example")).toBe("xn--bcher-kva.example");
    expect(normaliseHost("xn--bcher-kva.example")).toBe("xn--bcher-kva.example");
    expect(normaliseHost("a-b_c.example.com")).toBe("a-b_c.example.com");
    expect(normaliseHost("localhost")).toBe("localhost");
  });

  it("strips one trailing dot", () => {
    expect(normaliseHost("example.com.")).toBe("example.com");
    expect(normaliseHost("example.com..")).toBeNull();
    expect(normaliseHost(".")).toBeNull();
    expect(normaliseHost(".example.com")).toBeNull();
    expect(normaliseHost("a..example.com")).toBeNull();
  });

  it("refuses empty, '*', ports, userinfo, paths, IPv4, IPv6, 254-character hosts, 64-character labels", () => {
    const refused = [
      "",
      "*",
      "*.example.com",
      "a*b.example.com",
      "example.com:443",
      "example.com:",
      "user@example.com",
      "user:pw@example.com",
      "example.com/",
      "example.com/path",
      "example.com?q=1",
      "example.com#frag",
      "example.com\\x",
      "https://example.com",
      "127.0.0.1",
      "10.0.0.1.",
      "0x7f.1",
      "2130706433",
      "[::1]",
      "::1",
      "[2001:db8::1]",
      `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(62)}`, // 254 characters
      `${"a".repeat(64)}.example.com`,
    ];
    for (const raw of refused) expect(normaliseHost(raw), JSON.stringify(raw)).toBeNull();
    // The bounds themselves are accepted.
    const host253 = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`;
    expect(host253.length).toBe(253);
    expect(normaliseHost(host253)).toBe(host253);
    expect(normaliseHost(`${host253}.`)).toBe(host253);
    expect(normaliseHost(`${"a".repeat(63)}.example.com`)).toBe(`${"a".repeat(63)}.example.com`);
  });

  it("trims nothing and refuses anything the URL parser would change beyond case and IDNA", () => {
    const refused = [
      " example.com",
      "example.com ",
      "exa mple.com",
      "exa\tmple.com",
      "exa\nmple.com",
      "example.com\u0000",
      "ex%41mple.com",
      "example。com", // ideographic full stop becomes a dot
      "example．com", // full-width full stop becomes a dot
      "ex<ample.com",
      "ex^ample.com",
      "ex|ample.com",
      "ex!ample.com",
      "ex'ample.com",
      "ex~ample.com",
      "Kelvin.example", // Kelvin sign maps to ASCII "k", not to punycode
    ];
    for (const raw of refused) expect(normaliseHost(raw), JSON.stringify(raw)).toBeNull();
  });

  it("refuses a non-ASCII label the parser changes beyond IDNA (review L1)", () => {
    const refused = [
      "b\u00fc\tcher.example", // tab stripped by the parser
      "b\u00fc\ncher.example", // LF stripped
      "b\u00fc\rcher.example", // CR stripped
      "b\u00fc%41.example", // escape decoded
      "b\u00fc cher.example", // space
      "b\u00fc.cher.example\u0000",
      "b\u00fc\u200bcher.example", // ZWSP dropped
      "b\u00fc\u00ad.example", // soft hyphen dropped
      "b\u00fc\u200dcher.example", // ZWJ
      "b\u00fc\u200ccher.example", // ZWNJ
      "b\u00fc\u2060cher.example", // word joiner
      "b\u00fc\ufeffcher.example", // BOM
      "b\u00fc\u0085cher.example", // C1 control (NEL)
      "\uff58\uff4e--80ak6aa92e.com", // full-width "xn" maps to an ASCII xn-- label
      "xn--bcher\u00ad-kva.example", // soft hyphen inside an ASCII-looking xn-- label
      "XN--BCHER\u00ad-KVA.example",
      "b\u00fc\ufe0fcher.example", // variation selector 16 (review R1)
      "b\u00fc\u034fcher.example", // combining grapheme joiner
      "b\u00fc\u180bcher.example", // Mongolian free variation selector
      "x\u034fn--bcher-kva.example", // CGJ inside an ASCII-looking xn-- label
    ];
    for (const raw of refused) expect(normaliseHost(raw), JSON.stringify(raw)).toBeNull();
    // Plain IDN labels are still accepted.
    expect(normaliseHost("b\u00fccher.example")).toBe("xn--bcher-kva.example");
    expect(normaliseHost("\u043f\u0440\u0438\u043c\u0435\u0440.com")).toBe("xn--e1afmkfd.com");
    expect(normaliseHost("b\u00fc_c-her.example")).not.toBeNull();
  });

  it("refuses non-strings at run time", () => {
    for (const raw of [undefined, null, 1, {}, ["example.com"]]) {
      expect(normaliseHost(raw as unknown as string)).toBeNull();
    }
  });
});

describe("locatorMatches (Q33)", () => {
  it("has the decided signature", () => {
    expectTypeOf(locatorMatches).toEqualTypeOf<(locators: readonly Locator[], host: string) => boolean>();
  });

  it("exact matches only the same host", () => {
    expect(locatorMatches([exact("example.com")], "example.com")).toBe(true);
    expect(locatorMatches([exact("example.com")], "EXAMPLE.com.")).toBe(true);
    expect(locatorMatches([exact("Example.com")], "example.com")).toBe(true);
    expect(locatorMatches([exact("bücher.example")], "xn--bcher-kva.example")).toBe(true);
    expect(locatorMatches([exact("example.com")], "www.example.com")).toBe(false);
    expect(locatorMatches([exact("www.example.com")], "example.com")).toBe(false);
    expect(locatorMatches([exact("example.com")], "example.co")).toBe(false);
    expect(locatorMatches([exact("example.com")], "example.com.evil")).toBe(false);
  });

  it("subdomains matches the host and a.b.host but not evil-host or host.evil", () => {
    const l = [subs("example.com")];
    expect(locatorMatches(l, "example.com")).toBe(true);
    expect(locatorMatches(l, "a.example.com")).toBe(true);
    expect(locatorMatches(l, "a.b.example.com")).toBe(true);
    expect(locatorMatches(l, "evil-example.com")).toBe(false);
    expect(locatorMatches(l, "evilexample.com")).toBe(false);
    expect(locatorMatches(l, "example.com.evil")).toBe(false);
    expect(locatorMatches(l, "example.co")).toBe(false);
    expect(locatorMatches(l, "com")).toBe(false);
  });

  it("an empty locator list never matches", () => {
    expect(locatorMatches([], "example.com")).toBe(false);
    expect(locatorMatches([], "")).toBe(false);
  });

  it("a sibling subdomain does not match an exact locator", () => {
    expect(locatorMatches([exact("login.example.com")], "evil.example.com")).toBe(false);
    expect(locatorMatches([exact("login.example.com")], "a.login.example.com")).toBe(false);
    expect(locatorMatches([subs("login.example.com")], "evil.example.com")).toBe(false);
  });

  it("a subdomains locator on a single label never matches (review I1)", () => {
    // No public-suffix list (no dependency): only the single-label case is refused.
    expect(locatorMatches([subs("com")], "evil.com")).toBe(false);
    expect(locatorMatches([subs("com")], "com")).toBe(false);
    expect(locatorMatches([subs("localhost")], "a.localhost")).toBe(false);
    // exact on a single label is still a plain equality.
    expect(locatorMatches([exact("localhost")], "localhost")).toBe(true);
    // Two labels are enough.
    expect(locatorMatches([subs("example.com")], "a.example.com")).toBe(true);
  });

  it("any one matching locator in the list is enough", () => {
    expect(locatorMatches([exact("other.com"), subs("example.com")], "a.example.com")).toBe(true);
  });

  it("an invalid host or locator never matches (fail closed)", () => {
    expect(locatorMatches([exact("example.com")], "example.com:443")).toBe(false);
    expect(locatorMatches([exact("example.com")], "")).toBe(false);
    expect(locatorMatches([subs("*")], "example.com")).toBe(false);
    expect(locatorMatches([subs("")], "example.com")).toBe(false);
    expect(locatorMatches([exact("127.0.0.1")], "127.0.0.1")).toBe(false);
    // An unknown match kind from vault data is not a match, even on the same host.
    const odd = { host: "example.com", match: "prefix" } as unknown as Locator;
    expect(locatorMatches([odd], "example.com")).toBe(false);
    // Malformed run-time input.
    expect(locatorMatches(null as unknown as Locator[], "example.com")).toBe(false);
    expect(locatorMatches([null as unknown as Locator], "example.com")).toBe(false);
    expect(locatorMatches([{ match: "exact" } as unknown as Locator], "example.com")).toBe(false);
  });
});

describe("matchesNormalised (the rule of locatorMatches on hosts already normalised)", () => {
  it("has the signature (locator, normalised host) => boolean", () => {
    expectTypeOf(matchesNormalised).toEqualTypeOf<(locator: Locator, h: string) => boolean>();
  });

  it("exact is plain equality; subdomains covers the host and anything ending in '.' + host", () => {
    expect(matchesNormalised(exact("example.com"), "example.com")).toBe(true);
    expect(matchesNormalised(exact("example.com"), "www.example.com")).toBe(false);
    expect(matchesNormalised(exact("localhost"), "localhost")).toBe(true);
    expect(matchesNormalised(subs("example.com"), "example.com")).toBe(true);
    expect(matchesNormalised(subs("example.com"), "a.b.example.com")).toBe(true);
    expect(matchesNormalised(subs("example.com"), "evil-example.com")).toBe(false);
    expect(matchesNormalised(subs("example.com"), "example.com.evil")).toBe(false);
  });

  it("a single-label subdomains locator never matches, and an unknown kind never matches", () => {
    expect(matchesNormalised(subs("com"), "evil.com")).toBe(false);
    expect(matchesNormalised(subs("com"), "com")).toBe(false);
    expect(matchesNormalised(subs("localhost"), "a.localhost")).toBe(false);
    expect(matchesNormalised({ host: "example.com", match: "prefix" } as unknown as Locator, "example.com")).toBe(false);
  });

  it("does not normalise: it compares the strings it is given", () => {
    expect(matchesNormalised(exact("Example.com"), "example.com")).toBe(false);
    expect(matchesNormalised(exact("example.com"), "example.com.")).toBe(false);
  });

  it("an argument that is not normalised-shaped never matches (Mythos final I3): no upper case, trailing or empty label, other characters, or overlong host", () => {
    // a raw string passed as h: suffix matching on it would be wrong
    expect(matchesNormalised(subs("example.com"), "evil.net/x.example.com")).toBe(false);
    expect(matchesNormalised(subs("example.com"), "evil.net:443.example.com")).toBe(false);
    expect(matchesNormalised(subs("example.com"), "x..example.com")).toBe(false);
    expect(matchesNormalised(subs("example.com"), ".example.com")).toBe(false);
    expect(matchesNormalised(subs("example.com"), "A.example.com")).toBe(false);
    expect(matchesNormalised(subs("example.com"), "a b.example.com")).toBe(false);
    expect(matchesNormalised(subs("example.com"), "ü.example.com")).toBe(false);
    expect(matchesNormalised(subs("example.com"), `${"a".repeat(64)}.example.com`)).toBe(false);
    expect(matchesNormalised(subs("example.com"), `${"a.".repeat(122)}example.com`)).toBe(false); // 255 characters
    expect(matchesNormalised(subs("example.com"), "")).toBe(false);
    expect(matchesNormalised(subs("example.com"), 42 as unknown as string)).toBe(false);
    // the same for the locator host, both kinds
    expect(matchesNormalised(exact("example.com."), "example.com.")).toBe(false);
    expect(matchesNormalised(exact("EXAMPLE.COM"), "EXAMPLE.COM")).toBe(false);
    expect(matchesNormalised(exact("a/b"), "a/b")).toBe(false);
    expect(matchesNormalised(exact(""), "")).toBe(false);
    expect(matchesNormalised(subs(".com"), "a.com")).toBe(false);
    expect(matchesNormalised({ host: 7, match: "exact" } as unknown as Locator, "7")).toBe(false);
    // normalised-shaped still matches, at the length limits
    const long = `${"a.".repeat(120)}example.com`; // 251 characters
    expect(long.length).toBeLessThanOrEqual(253);
    expect(matchesNormalised(subs("example.com"), long)).toBe(true);
    expect(matchesNormalised(exact(`${"a".repeat(63)}.com`), `${"a".repeat(63)}.com`)).toBe(true);
    expect(matchesNormalised(subs("xn--bcher-kva.example"), "a_b-1.xn--bcher-kva.example")).toBe(true);
  });

  it("agrees with locatorMatches once both sides are normalised", () => {
    const cases: Array<[Locator, string]> = [
      [exact("Example.com"), "EXAMPLE.com."],
      [subs("bücher.example"), "a.xn--bcher-kva.example"],
      [subs("com"), "evil.com"],
      [exact("login.example.com"), "evil.example.com"],
      [subs("example.com"), "a.b.example.com"],
    ];
    for (const [l, host] of cases) {
      const lh = normaliseHost(l.host)!;
      const h = normaliseHost(host)!;
      expect(matchesNormalised({ host: lh, match: l.match }, h), `${l.match} ${l.host} ${host}`).toBe(locatorMatches([l], host));
    }
  });
});

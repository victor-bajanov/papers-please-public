// SPDX-License-Identifier: BUSL-1.1
/**
 * A subset of the contract's host vectors (packages/contract/test/host.test.ts,
 * Q33), with the answers the contract's Node tests pin. The vault Worker runs
 * `normaliseHost` and `locatorMatches` in workerd, whose URL parser is not
 * Node's; the same table runs in the integration pool
 * (test/integration/host-vectors.test.ts) and in Node
 * (test/consumer/host-vectors.node.test.ts), so the two runtimes are shown to
 * agree (contract review I2). Chosen for the parser-dependent cases: IDNA,
 * characters the parser strips or maps, and label boundaries.
 */
import { matchesNormalised, normaliseHost, type Locator } from "@papers-please/contract";

export const NORMALISE_VECTORS: ReadonlyArray<readonly [string, string | null]> = [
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
  ["example．com", null],
  ["Kelvin.example", null],
  ["bü\tcher.example", null],
  ["bü​cher.example", null],
  ["bü­.example", null],
  ["bü‍cher.example", null],
  ["bü﻿cher.example", null],
  ["bü\u0085cher.example", null],
  ["ｘｎ--80ak6aa92e.com", null],
  ["xn--bcher­-kva.example", null],
  ["bü️cher.example", null],
  ["bü͏cher.example", null],
  [`${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`, `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`],
  [`${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(62)}`, null],
  [`${"a".repeat(64)}.example.com`, null],
];

const exact = (host: string): Locator => ({ host, match: "exact" });
const subs = (host: string): Locator => ({ host, match: "subdomains" });

export const MATCH_VECTORS: ReadonlyArray<readonly [readonly Locator[], string, boolean]> = [
  [[exact("example.com")], "EXAMPLE.com.", true],
  [[exact("bücher.example")], "xn--bcher-kva.example", true],
  [[exact("example.com")], "www.example.com", false],
  [[subs("example.com")], "a.b.example.com", true],
  [[subs("example.com")], "evil-example.com", false],
  [[subs("example.com")], "example.com.evil", false],
  [[subs("com")], "evil.com", false],
  [[exact("login.example.com")], "evil.example.com", false],
  [[exact("other.com"), subs("example.com")], "a.example.com", true],
  [[], "example.com", false],
  [[exact("127.0.0.1")], "127.0.0.1", false],
  [[exact("example.com")], "example.com:443", false],
];

/** `locatorMatches` rebuilt from `matchesNormalised`: normalise the host and each locator host once, then match. */
export function viaNormalised(locators: readonly Locator[], host: string): boolean {
  const h = normaliseHost(host);
  if (h === null) return false;
  return locators.some((l) => {
    const lh = normaliseHost(l.host);
    return lh !== null && matchesNormalised({ host: lh, match: l.match }, h);
  });
}

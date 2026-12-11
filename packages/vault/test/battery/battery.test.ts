// SPDX-License-Identifier: BUSL-1.1
// The VaultProvider battery (§5.11 rules 1–6, §9.2 S9–S14) passes a reference
// adapter that honours every rule, and reports each deliberately broken
// adapter under exactly the check for the rule it breaks.
import { describe, expect, it } from "vitest";
import { BATTERY_CHECKS, vaultProviderBattery } from "../../src/battery";
import type { BatteryCheck, BatteryHarness, FakeVaultControl } from "../../src/battery";
import { BROKEN } from "./broken-adapters";
import { referenceHarness } from "./harness";

/** The checks a result's failures were reported under (the text before the first ": "). */
const failedChecks = (failures: string[]): string[] => [...new Set(failures.map((f) => f.slice(0, f.indexOf(": "))))].sort();

describe("vaultProviderBattery", () => {
  it("the reference adapter passes with zero failures", async () => {
    const r = await vaultProviderBattery(referenceHarness());
    expect(r.failures).toEqual([]);
    expect(r.skipped).toEqual([]);
    expect(r.checks).toBe(BATTERY_CHECKS.length);
  });

  it("the battery has one check per rule, plus capabilities, a baseline, the version pin and the locator re-read", () => {
    expect([...BATTERY_CHECKS]).toEqual([
      "capabilities",
      "baseline",
      "rule 1",
      "rule 2",
      "rule 3",
      "rule 4 list",
      "rule 4 fetch",
      "rule 5 foreign cursor",
      "rule 5 foreign host",
      "rule 6",
      "version pin",
      "locator re-read",
    ]);
  });

  const cases: Array<[string, keyof typeof BROKEN, BatteryCheck]> = [
    ["reads values while listing", "listReadsValues", "rule 1"],
    ["puts its token in a thrown error", "tokenInError", "rule 2"],
    ["caches its token by tenant, so one user's scope sends another's token", "tokenCacheByTenant", "rule 2"],
    ["does not re-filter by container", "noContainerFilter", "rule 3"],
    ["trusts the vault's entry state on list", "trustsStateOnList", "rule 4 list"],
    ["trusts the vault's entry state on fetch", "trustsStateOnFetch", "rule 4 fetch"],
    ["accepts a cursor it did not issue", "acceptsUnissuedCursor", "rule 5 foreign cursor"],
    ["follows a cursor on a foreign host", "followsForeignHost", "rule 5 foreign host"],
    ["puts a vault response body in a thrown error", "bodyInError", "rule 6"],
    ["ignores the pinned version", "ignoresVersion", "version pin"],
    ["returns the locators it listed instead of re-reading them", "locatorsFromList", "locator re-read"],
    ["declares malformed capabilities", "badCapabilities", "capabilities"],
    ["asks the vault's list call for values (requests still classed list)", "listAsksForValues", "rule 1"],
    ["also sends the token of the previous scope it served", "appendsPreviousToken", "rule 2"],
    ["accepts only cursors it issued, but for any scope", "cursorNotScopePinned", "rule 5 foreign cursor"],
    ["rethrows the transport's own error", "rethrowsTransportError", "rule 6"],
    ["rethrows the parser's own error on a malformed 2xx body", "rethrowsParseError", "rule 6"],
  ];

  for (const [violation, flaw, check] of cases) {
    it(`an adapter that ${violation} is reported with ${check}'s failure and only that one`, async () => {
      const r = await vaultProviderBattery(referenceHarness([BROKEN[flaw]]));
      expect(r.checks).toBe(BATTERY_CHECKS.length);
      expect(r.failures.length).toBeGreaterThan(0);
      expect(failedChecks(r.failures)).toEqual([check]);
    });
  }

  it("every failure text names its check and never quotes a token or a seeded value", async () => {
    const h = referenceHarness([BROKEN.tokenInError, BROKEN.bodyInError, BROKEN.listReadsValues]);
    const r = await vaultProviderBattery(h);
    expect(r.failures.length).toBeGreaterThan(0);
    for (const f of r.failures) {
      expect(BATTERY_CHECKS.some((c) => f.startsWith(`${c}: `)), f).toBe(true);
      for (const s of [...Object.values(h.tokens), ...h.canaryValues]) expect(f).not.toContain(s);
    }
  });

  it("a harness with fewer than two users is reported as a harness failure and nothing runs", async () => {
    const h = referenceHarness();
    const one: BatteryHarness = { ...h, tokens: { alice: h.tokens.alice! } };
    const r = await vaultProviderBattery(one);
    expect(r.checks).toBe(0);
    expect(r.failures).toEqual(["harness: at least two users with distinct tokens are needed"]);
  });

  it("a harness whose users share a container is reported as a harness failure", async () => {
    const h = referenceHarness();
    const r = await vaultProviderBattery({ ...h, scope: (u) => ({ ...h.scope(u), container: h.scope("alice").container }) });
    expect(r.checks).toBe(0);
    expect(r.failures).toEqual(["harness: each user needs a container of its own"]);
  });

  it("a harness with too few distinct canary values is reported as a harness failure", async () => {
    const h = referenceHarness();
    const r = await vaultProviderBattery({ ...h, canaryValues: ["short", "short"] });
    expect(r.checks).toBe(0);
    expect(r.failures).toEqual(["harness: at least 6 distinct canary values of 12 or more characters are needed"]);
  });

  /** The reference harness with some control methods replaced. */
  const bent = (over: Partial<FakeVaultControl>): BatteryHarness => {
    const h = referenceHarness();
    return { ...h, control: { ...h.control, ...over } };
  };

  it("a fake whose setPermissive has no effect is reported as a harness failure, not a rule 3 pass", async () => {
    const r = await vaultProviderBattery(bent({ setPermissive: () => {} }));
    expect(r.failures).toEqual(["harness: setPermissive had no effect"]);
  });

  it("a no-op setPermissive is caught even when the fake's 404 body echoes the foreign id", async () => {
    const h = referenceHarness([], { validityWindow: true, listCursor: true }, { echoIdOn404: true });
    const r = await vaultProviderBattery({ ...h, control: { ...h.control, setPermissive: () => {} } });
    expect(r.failures).toEqual(["harness: setPermissive had no effect"]);
  });

  it("a fake that records no bodies is reported as a harness failure, not a rule 1 pass", async () => {
    const r = await vaultProviderBattery(bent({ bodiesRead: () => [] }));
    expect(failedChecks(r.failures)).toEqual(["harness"]);
    expect(r.failures).toContain("harness: the fake recorded no body for a fetch");
    expect(r.failures).toContain("harness: the fake recorded no list request or no body during listEntries");
  });

  it("a fake that classes every request as a list request is reported as a harness failure", async () => {
    const h = referenceHarness();
    const r = await vaultProviderBattery({ ...h, control: { ...h.control, requests: () => h.control.requests().map((x) => ({ ...x, op: "list" as const })) } });
    expect(r.failures).toEqual(["harness: the fake recorded no read request for a fetch"]);
  });

  it("a fake whose nextListCursor has no effect while it claims list cursors is reported as a harness failure", async () => {
    const r = await vaultProviderBattery(bent({ nextListCursor: () => {} }));
    expect(r.failures).toEqual(["harness: nextListCursor had no effect"]);
  });

  it("an adapter that issues no cursor for a multi-page list fails rule 5 when the fake has list cursors", async () => {
    const r = await vaultProviderBattery(referenceHarness([BROKEN.dropsNextLink]));
    expect(r.failures).toContain("rule 5 foreign cursor: listEntries issued no cursor for a list longer than a page");
  });

  it("without list cursors, the cross-scope cursor case is reported as skipped, never dropped", async () => {
    const r = await vaultProviderBattery(referenceHarness([BROKEN.dropsNextLink], { validityWindow: true, listCursor: false }));
    expect(r.skipped).toContain("rule 5 foreign cursor: a cursor issued for another scope (the adapter issued no cursor)");
    expect(r.failures).not.toContain("rule 5 foreign cursor: listEntries issued no cursor for a list longer than a page");
  });

  it("a fake that cannot express validity windows or list cursors has those parts reported as skipped, not passed", async () => {
    const h = referenceHarness([], { validityWindow: false, listCursor: false });
    const r = await vaultProviderBattery(h);
    expect(r.failures).toEqual([]);
    expect(r.skipped).toEqual([
      "rule 4 list: not-yet-valid and expired entries (the fake has no validity window)",
      "rule 4 fetch: not-yet-valid and expired entries (the fake has no validity window)",
      "rule 5 foreign host: a foreign next-page link from the vault (the fake has no list cursor)",
    ]);
  });
});

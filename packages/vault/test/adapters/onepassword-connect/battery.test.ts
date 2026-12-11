// SPDX-License-Identifier: BUSL-1.1
// The VaultProvider battery (P3-06, §5.11 rules 1–6, §9.2 S9–S14) against the
// Connect adapter and the fake Connect, through the same transport seam the
// vault Worker uses (Q35). Two positive controls show the battery bites with
// this fake: a wrapper that reads values while listing, and one that drops
// the version pin, are each reported under their rule.
import type { VaultProvider, VaultScope } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { BATTERY_CHECKS, vaultProviderBattery, type BatteryHarness } from "../../../src/battery";
import { createConnectAdapter } from "../../../src/adapters/onepassword-connect/adapter";
import { createFakeConnect, tokenDigest } from "../../../src/adapters/onepassword-connect/fake";

const ENDPOINT = "https://connect.internal";
const USERS = {
  alice: { tenant: "acme", slot: "a", vault: "ppbatteryvaultalice0000000", token: "pp-battery-connect-token-alice-0f3c9a7e" },
  bob: { tenant: "acme", slot: "b", vault: "ppbatteryvaultbob000000000", token: "pp-battery-connect-token-bob-7d21e0c4" },
  carol: { tenant: "beta", slot: "c", vault: "ppbatteryvaultcarol0000000", token: "pp-battery-connect-token-carol-5e08b3d1" },
} as const;
type User = keyof typeof USERS;

/** What the Connect fake cannot express, and why each is covered elsewhere (see the report). */
const JUSTIFIED_SKIPS = [
  // Connect items have no validity window (Q34): only ARCHIVED/DELETED, which the disabled case covers.
  "rule 4 list: not-yet-valid and expired entries (the fake has no validity window)",
  "rule 4 fetch: not-yet-valid and expired entries (the fake has no validity window)",
  // Connect does not paginate (Q34): the adapter issues no cursor and refuses every one (adapter.test.ts "any cursor is forbidden").
  "rule 5 foreign cursor: a cursor issued for another scope (the adapter issued no cursor)",
  "rule 5 foreign host: a foreign next-page link from the vault (the fake has no list cursor)",
];

async function harness(wrap: (a: VaultProvider) => VaultProvider = (a) => a): Promise<BatteryHarness> {
  const digests: Record<string, string[]> = {};
  for (const u of Object.values(USERS)) digests[await tokenDigest(u.token)] = [u.vault];
  const fake = createFakeConnect({ origin: ENDPOINT, tokenDigests: digests });
  const secrets: Record<string, string> = {};
  for (const u of Object.values(USERS)) secrets[`OP_TOKEN_${u.slot.toUpperCase()}`] = u.token;
  return {
    adapter: () => wrap(createConnectAdapter({ transport: fake, secret: (n) => (Object.hasOwn(secrets, n) ? secrets[n] : undefined) })),
    scope(user): VaultScope {
      if (!Object.hasOwn(USERS, user)) throw new Error("no such test user");
      const u = USERS[user as User];
      return { tenant: u.tenant, userId: user, credentialSlot: u.slot, container: { endpoint: ENDPOINT, namespace: u.vault } };
    },
    control: fake.control,
    canaryValues: [
      "pp-connect-canary-01-3b8e2f9c",
      "pp-connect-canary-02-a41d7c05",
      "pp-connect-canary-03-e96b0f12",
      "pp-connect-canary-04-57c3d8a4",
      "pp-connect-canary-05-c02f6e91",
      "pp-connect-canary-06-1a9d4b37",
    ],
    tokens: Object.fromEntries(Object.entries(USERS).map(([k, u]) => [k, u.token])),
  };
}

const failedChecks = (failures: string[]): string[] => [...new Set(failures.map((f) => f.slice(0, f.indexOf(": "))))].sort();

describe("onepassword-connect: VaultProvider battery", () => {
  it("the Connect adapter passes vaultProviderBattery against the fake with zero failures", async () => {
    const r = await vaultProviderBattery(await harness());
    expect(r.failures).toEqual([]);
    expect(r.checks).toBe(BATTERY_CHECKS.length);
    expect(r.skipped).toEqual(JUSTIFIED_SKIPS);
  });

  it("control: an adapter that reads values while listing is reported under rule 1", async () => {
    const r = await vaultProviderBattery(
      await harness((a) => ({
        kind: a.kind,
        capabilities: a.capabilities,
        fetchEntry: (s, ref, o) => a.fetchEntry(s, ref, o),
        async listEntries(s, c) {
          const page = await a.listEntries(s, c);
          for (const e of page.entries) await a.fetchEntry(s, e.ref, {}).catch(() => undefined);
          return page;
        },
      })),
    );
    expect(failedChecks(r.failures)).toEqual(["rule 1"]);
  });

  it("control: an adapter that drops the version pin is reported under version pin", async () => {
    const r = await vaultProviderBattery(
      await harness((a) => ({ kind: a.kind, capabilities: a.capabilities, listEntries: (s, c) => a.listEntries(s, c), fetchEntry: (s, ref) => a.fetchEntry(s, ref, {}) })),
    );
    expect(failedChecks(r.failures)).toEqual(["version pin"]);
  });
});

// SPDX-License-Identifier: BUSL-1.1
/** The battery harness for the reference fake and adapter, optionally with flaws. Test-only. */
import type { VaultScope } from "@papers-please/contract";
import type { BatteryHarness } from "../../src/battery";
import { createReferenceAdapter, type Flaw } from "./reference-adapter";
import { createReferenceFake } from "./reference-fake";

export const ENDPOINT = "https://vault.battery.test";

/**
 * alice and bob share tenant "acme"; carol is in tenant "beta". Each has a
 * slot of their own. Two tenants never share a slot here: a slot names one
 * vault Worker secret (`VaultScope.credentialSlot`), so the same slot holds
 * the same credential in every tenant, and a cache keyed by slot alone would
 * still send the right one. A cache keyed by tenant alone is the bug that
 * matters, and alice/bob catch it.
 */
const TOKENS = { alice: "kvtok-alice-0f3c9a7e51d24b88", bob: "kvtok-bob-7d21e0c4a9b35f16", carol: "kvtok-carol-5e08b3d1c7a2f946" } as const;
const TENANTS = { alice: "acme", bob: "acme", carol: "beta" } as const;

export function referenceHarness(
  flaws: readonly Flaw[] = [],
  supports: { validityWindow: boolean; listCursor: boolean } = { validityWindow: true, listCursor: true },
  fakeOptions: { echoIdOn404?: boolean } = {},
): BatteryHarness & { tokens: Record<keyof typeof TOKENS, string> } {
  const now = () => Date.now();
  const fake = createReferenceFake({
    endpoint: ENDPOINT,
    tokens: { [TOKENS.alice]: "ns-alice", [TOKENS.bob]: "ns-bob", [TOKENS.carol]: "ns-carol" },
    now,
    supports,
    ...fakeOptions,
  });
  const secrets: Record<string, string> = { KV_TOKEN_ALICE: TOKENS.alice, KV_TOKEN_BOB: TOKENS.bob, KV_TOKEN_CAROL: TOKENS.carol };
  return {
    adapter: () =>
      createReferenceAdapter({
        transport: fake,
        secret: (name) => (Object.prototype.hasOwnProperty.call(secrets, name) ? secrets[name] : undefined),
        now,
        flaws,
      }),
    scope(user): VaultScope {
      if (user !== "alice" && user !== "bob" && user !== "carol") throw new Error(`no test user ${user}`);
      return { tenant: TENANTS[user], userId: user, credentialSlot: user, container: { endpoint: ENDPOINT, namespace: `ns-${user}` } };
    },
    control: fake.control,
    canaryValues: [
      "pp-canary-value-01-3b8e2f9c",
      "pp-canary-value-02-a41d7c05",
      "pp-canary-value-03-e96b0f12",
      "pp-canary-value-04-57c3d8a4",
      "pp-canary-value-05-c02f6e91",
      "pp-canary-value-06-1a9d4b37",
      "pp-canary-value-07-8f5e2c60",
      "pp-canary-value-08-d7b4a19e",
    ],
    tokens: { ...TOKENS },
    now,
  };
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * The fake Connect seed of the integration and POC pools: one vault per test
 * user (TEST_NAMESPACES), public test data only. Values are distinctive so a
 * test can search logs and bodies for them.
 */
import type { FakeVaultEntry } from "../../src/battery/fake-vault";
import { TEST_NAMESPACES } from "../harness/pool";

export const APP_HOST = "app.example.com";
export const SHORT_HOST = "short.example.com";

export const ALICE_ITEM = {
  ref: "ppitemalice000000000000001",
  label: "Alice app login (test)",
  value: "alice-test-secret-value-0001",
} as const;

export const ALICE_SHORT_ITEM = {
  ref: "ppitemaliceshort0000000002",
  label: "Alice short value (test)",
  value: "1234567",
} as const;

export const BOB_ITEM = {
  ref: "ppitembob00000000000000001",
  label: "Bob app login (test)",
  value: "bob-test-secret-value-0002",
} as const;

const entry = (item: { ref: string; label: string; value: string }, host: string): FakeVaultEntry => ({
  ref: item.ref,
  label: item.label,
  locators: [{ host, match: "exact" }],
  version: "1",
  state: "active",
  fields: [{ name: "password", value: item.value, kind: "password" }],
});

/** `[namespace, entries]` per test user. */
export function testSeed(): Array<[string, FakeVaultEntry[]]> {
  return [
    [TEST_NAMESPACES.alice, [entry(ALICE_ITEM, APP_HOST), entry(ALICE_SHORT_ITEM, SHORT_HOST)]],
    [TEST_NAMESPACES.bob, [entry(BOB_ITEM, APP_HOST)]],
  ];
}

/** Every seeded secret value. */
export const SEEDED_VALUES: readonly string[] = [ALICE_ITEM.value, ALICE_SHORT_ITEM.value, BOB_ITEM.value];

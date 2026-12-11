// SPDX-License-Identifier: BUSL-1.1
/**
 * The fixed seed of the dev fake Connect Worker (plan Q36): one vault holding
 * one item with one concealed `password` field. Public test data, not a
 * credential; it exists so the dev exit runs with no real vault at all.
 */
import type { ConnectItem } from "./server";

export const DEV_VAULT_ID = "ppdevreleasecheck000000000";
export const DEV_ITEM_ID = "ppdevitem00000000000000001";

export function devSeed(): ConnectItem[] {
  return [
    {
      id: DEV_ITEM_ID,
      title: "Release check (test credential)",
      vault: { id: DEV_VAULT_ID },
      version: 1,
      updatedAt: "2026-11-23T00:00:00Z",
      urls: [{ href: "https://release-check.example.com", primary: true }],
      fields: [{ id: "password", type: "CONCEALED", purpose: "PASSWORD", label: "password", value: "papers-please-dev-test-secret-0001" }],
    },
  ];
}

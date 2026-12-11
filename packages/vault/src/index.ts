// SPDX-License-Identifier: BUSL-1.1
/**
 * `@papers-please/vault` for adapter authors: the `VaultProvider` contract
 * battery, the fake-vault control surface it drives, and the contract's
 * vault types. The Worker itself is `@papers-please/vault/entry`; the fake
 * Connect server is `@papers-please/vault/fake-vault` (never in the Worker
 * bundle, V15).
 */
export { BATTERY_CHECKS, STATUS_CODES, vaultProviderBattery } from "./battery/index";
export type { BatteryCheck, BatteryHarness, BatteryResult, FakeVaultControl, FakeVaultEntry, FakeVaultRequest } from "./battery/index";
export { VAULT_CONTRACT, VAULT_ERROR_CODES, VAULT_LIMITS, VaultError } from "@papers-please/contract";
export type {
  ConsumerApi,
  ConsumerEntry,
  EntryMeta,
  Isolation,
  ListEntriesArgs,
  ListEntriesResult,
  Locator,
  ReleaseArgs,
  ReleasedField,
  ReleaseRefusalCode,
  ReleaseResult,
  SecretMaterial,
  VaultErrorCode,
  VaultProvider,
  VaultScope,
} from "@papers-please/contract";

// SPDX-License-Identifier: BUSL-1.1
// Mirrors packages/approval/src/util/errors.ts (`refusal`, `isRefusal`) with the vault's prefix and codes,
// kept in step by hand (S22: the vault never imports from the approvals package).
/**
 * The only place the vault Worker's `ConsumerApi` refusal messages are built
 * (plan §5 "Vault errors", V2). A refusal is
 * `new Error("papers-please vault: <code>")` with one of these codes and
 * nothing else, so no vault data, argument or secret can reach a caller or a
 * log through an error. Release refusals are `{ ok: false, code }` values,
 * not errors; adapters throw only the contract's `VaultError`.
 */

export const VAULT_REFUSAL_CODES = Object.freeze(["invalid_request", "registry_mismatch", "contract_mismatch", "unavailable"] as const);

export type VaultRefusalCode = (typeof VAULT_REFUSAL_CODES)[number];

const PREFIX = "papers-please vault: ";
const CODES: ReadonlySet<string> = new Set(VAULT_REFUSAL_CODES);
const MESSAGES: ReadonlySet<string> = new Set(VAULT_REFUSAL_CODES.map((c) => PREFIX + c));

/** A refusal error for `code`. Throw it; never add detail to it. An unknown code at run time gives `unavailable`. */
export function vaultRefusal(code: VaultRefusalCode): Error {
  return new Error(PREFIX + (CODES.has(code) ? code : "unavailable"));
}

/** Whether `e` is a vault refusal (of `code`, when given). */
export function isVaultRefusal(e: unknown, code?: VaultRefusalCode): e is Error {
  if (!(e instanceof Error) || e.name !== "Error") return false;
  return code === undefined ? MESSAGES.has(e.message) : e.message === PREFIX + code;
}

/** The code of vault refusal `e`; `unavailable` for anything that is not one. */
export function vaultRefusalCodeOf(e: unknown): VaultRefusalCode {
  return isVaultRefusal(e) ? (e.message.slice(PREFIX.length) as VaultRefusalCode) : "unavailable";
}

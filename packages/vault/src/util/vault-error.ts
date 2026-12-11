// SPDX-License-Identifier: BUSL-1.1
/**
 * The one sanitiser of adapter errors (V2, L1). The Connect transport and
 * adapter let only its result out, and the `ConsumerApi` logic reads an
 * adapter's error only through it, so nothing a transport, an adapter or a
 * hostile `Response` throws can carry text, or a code outside the contract,
 * any further.
 */
import { VAULT_ERROR_CODES, VaultError } from "@papers-please/contract";

/** The largest `retryAfterSeconds` kept (Q34). */
export const MAX_RETRY_AFTER = 3600;

const CODES: ReadonlySet<string> = new Set(VAULT_ERROR_CODES);

/**
 * A fresh `VaultError` from any thrown value: the code is kept only when it
 * is one of the contract's codes and `retryAfterSeconds` only when it is a
 * safe integer 0..3600; anything else is `unavailable`. So nothing a transport
 * or a hostile `Response` throws can carry text out, even an object made with
 * `VaultError.prototype`.
 */
export function freshVaultError(e: unknown): VaultError {
  if (!(e instanceof VaultError)) return new VaultError("unavailable");
  let code: unknown;
  let retry: unknown;
  try {
    code = Object.getOwnPropertyDescriptor(e, "code")?.value;
    retry = Object.getOwnPropertyDescriptor(e, "retryAfterSeconds")?.value;
  } catch {
    return new VaultError("unavailable");
  }
  if (typeof code !== "string" || !CODES.has(code)) return new VaultError("unavailable");
  if (retry === undefined) return new VaultError(code as VaultError["code"]);
  if (typeof retry !== "number" || !Number.isSafeInteger(retry) || retry < 0 || retry > MAX_RETRY_AFTER) return new VaultError("unavailable");
  return new VaultError(code as VaultError["code"], retry);
}

/**
 * C7 (S1): whether `e` is a real `VaultError` whose own data property `code`
 * is exactly `"unavailable"`, the only failure retried after a cold ready on
 * both release paths. A plain throw, a look-alike, an inherited or accessor
 * `code`, every other code and a value whose traps throw are all `false`.
 */
export function isUnavailableVaultError(e: unknown): boolean {
  try {
    return e instanceof VaultError && Object.getOwnPropertyDescriptor(e, "code")?.value === "unavailable";
  } catch {
    return false;
  }
}

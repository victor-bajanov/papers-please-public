// SPDX-License-Identifier: BUSL-1.1
/**
 * Connect authentication (design §5.10 tenancy mapping, plan Q31, Q34, Q35).
 *
 * One Connect token per user vault, held as the vault Worker secret
 * `OP_TOKEN_<SLOT>`. This file is the only place in shipped code that spells
 * that prefix (V1, V10). The token is read through the `secret(name)` port
 * on every call, sent as `Authorization: Bearer <token>`, and never cached,
 * logged or put in an error.
 */
import { VaultError } from "@papers-please/contract";
import { SLOT } from "../../config/shared";
/** A token that is safe in a header value: visible ASCII only, so `Headers` can never throw with it in a message. */
const HEADER_SAFE = /^[\x21-\x7e]{1,4096}$/;

/** The name of the vault Worker secret that holds the Connect token of `slot`. A slot outside the `SCOPES` rule throws `auth_failed`. */
export function secretNameFor(slot: string): string {
  if (typeof slot !== "string" || !SLOT.test(slot)) throw new VaultError("auth_failed");
  return "OP_TOKEN_" + slot.toUpperCase();
}

/**
 * The bearer token for `slot`, read now through `secret`. A missing, empty or
 * non-header-safe secret, or a port that throws, is `auth_failed` (fixed text).
 */
export function bearerToken(slot: string, secret: (name: string) => string | undefined): string {
  const name = secretNameFor(slot);
  let token: unknown;
  try {
    token = secret(name);
  } catch {
    throw new VaultError("auth_failed");
  }
  if (typeof token !== "string" || !HEADER_SAFE.test(token)) throw new VaultError("auth_failed");
  return token;
}

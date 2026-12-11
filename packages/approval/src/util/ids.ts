// SPDX-License-Identifier: BUSL-1.1
/**
 * Random identifiers (Q10): `approvalId`, `grantId`, `userId` are 16 random
 * bytes as 22 base64url characters; nonces and tickets 32 bytes (43
 * characters); user codes 8 characters from a 30-character alphabet without
 * look-alikes, drawn without modulo bias.
 */
import { b64url } from "./bytes";

const ID_RE = /^[A-Za-z0-9_-]{22}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;

export const USER_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789";
export const USER_CODE_LENGTH = 8;
const USER_CODE_RE = new RegExp(`^[${USER_CODE_ALPHABET}]{${USER_CODE_LENGTH}}$`);

function randomB64url(n: number): string {
  return b64url(crypto.getRandomValues(new Uint8Array(n)));
}

export function newId(): string {
  return randomB64url(16);
}
export const newApprovalId = newId;
export const newGrantId = newId;
export const newUserId = newId;

export function newNonce(): string {
  return randomB64url(32);
}
export const newTicket = newNonce;

/** 8 characters from `USER_CODE_ALPHABET`, by rejection sampling (bytes ≥ 240 are redrawn). */
export function newUserCode(): string {
  const n = USER_CODE_ALPHABET.length;
  const limit = 256 - (256 % n);
  let out = "";
  while (out.length < USER_CODE_LENGTH) {
    for (const b of crypto.getRandomValues(new Uint8Array(16))) {
      if (b >= limit) continue;
      out += USER_CODE_ALPHABET[b % n];
      if (out.length === USER_CODE_LENGTH) break;
    }
  }
  return out;
}

/** A 16-byte id: exactly 22 base64url characters. */
export function isId(x: unknown): x is string {
  return typeof x === "string" && ID_RE.test(x);
}

/** A 32-byte nonce or ticket: exactly 43 base64url characters. */
export function isToken(x: unknown): x is string {
  return typeof x === "string" && TOKEN_RE.test(x);
}

export function isUserCode(x: unknown): x is string {
  return typeof x === "string" && USER_CODE_RE.test(x);
}

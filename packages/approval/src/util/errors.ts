// SPDX-License-Identifier: BUSL-1.1
/**
 * The only place refusal messages are built (§6 "Errors"). An RPC refusal is
 * `new Error("papers-please: <code>")` with one of these codes and nothing
 * else in the message, so no request content can reach a caller or a log
 * through an error (G9).
 */

export const ERROR_CODES = [
  "invalid_request",
  "registry_mismatch",
  "contract_mismatch",
  "unsupported_tier",
  "unavailable",
  "wrong_object",
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];

const PREFIX = "papers-please: ";
const MESSAGES: ReadonlySet<string> = new Set(ERROR_CODES.map((c) => PREFIX + c));

/** A refusal error for `code`. Throw it; never add detail to it. */
export function refusal(code: ErrorCode): Error {
  return new Error(PREFIX + code);
}

/** Whether `e` is a refusal (of `code`, when given). */
export function isRefusal(e: unknown, code?: ErrorCode): e is Error {
  if (!(e instanceof Error)) return false;
  return code === undefined ? MESSAGES.has(e.message) : e.message === PREFIX + code;
}

/** The code of refusal `e`, or null when `e` is not a refusal. */
export function refusalCodeOf(e: unknown): ErrorCode | null {
  return isRefusal(e) ? (e.message.slice(PREFIX.length) as ErrorCode) : null;
}

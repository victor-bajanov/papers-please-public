// SPDX-License-Identifier: BUSL-1.1
/**
 * The device API's answers (clients/pp/PROTOCOL.md §13.9; phase 4b plan
 * D15, D48). Every answer is JSON that no cache stores; every HTTP-level
 * error body is one of §13.9's fixed bodies, built from constants here and
 * never from request text (B7). Hints (`retryAfterSeconds`,
 * `pollAfterSeconds`) are integers from 1 to 60 (PROTOCOL §16), except the
 * wait on an `approvals` create refusal (`cooling_down`, `rate_limited`,
 * `session_locked`), which is the real wait, from 1 to 86400 (PROTOCOL §14.1).
 */
import type { UnauthorizedReason } from "@papers-please/contract";

/** Headers of every device answer. */
function headers(extra: Record<string, string> = {}): Headers {
  return new Headers({
    "content-type": "application/json",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...extra,
  });
}

/** `payload` as a JSON answer with `status` (200 by default). */
export function deviceJson(payload: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(payload), { status, headers: headers(extra) });
}

/** The §13.9 errors whose body is `{ error }` alone, and their statuses. */
const PLAIN = {
  invalid_request: 400,
  revoked: 403,
  not_found: 404,
  method_not_allowed: 405,
  too_large: 413,
} as const;

export type PlainDeviceError = keyof typeof PLAIN;

/** 400, 403, 404, 405 (with `Allow: POST`) or 413, body `{ error }`. */
export function httpError(error: PlainDeviceError): Response {
  const status = PLAIN[error];
  return deviceJson({ error }, status, status === 405 ? { allow: "POST" } : {});
}

/** 401 `{ error: "unauthorized", reason }`. */
export function unauthorized(reason: UnauthorizedReason): Response {
  return deviceJson({ error: "unauthorized", reason }, 401);
}

/**
 * D48: each of content-digest, signature-input and signature is at most this
 * many characters; the device handler and verifyDeviceRelease refuse longer.
 * The vault keeps its own copy in `packages/vault/src/device/release-route.ts`
 * (it may not import this one, S22), and the two must be equal. A larger vault
 * value would forward headers that verifyDeviceRelease refuses here with 400,
 * before the rate limit or any grant work; a smaller one refuses at the vault
 * first.
 */
export const SIGNATURE_HEADER_MAX = 4096;

/** The seconds a device is told to wait after a 429 (D15). */
export const RATE_LIMITED_RETRY_SECONDS = 60;
/** The hint on a 503. */
export const UNAVAILABLE_RETRY_SECONDS = 30;

/** 429 `{ error: "rate_limited", retryAfterSeconds: 60 }`. */
export function rateLimited(): Response {
  return deviceJson({ error: "rate_limited", retryAfterSeconds: RATE_LIMITED_RETRY_SECONDS }, 429, { "retry-after": String(RATE_LIMITED_RETRY_SECONDS) });
}

/** 503 `{ error: "unavailable", retryAfterSeconds }` (hint clamped to 1..60). */
export function unavailable(retryAfterSeconds: number = UNAVAILABLE_RETRY_SECONDS): Response {
  return deviceJson({ error: "unavailable", retryAfterSeconds: hintSeconds(retryAfterSeconds) ?? UNAVAILABLE_RETRY_SECONDS }, 503);
}

/** A wait hint as an integer from 1 to 60 (rounded up), or null for anything but a finite number. */
export function hintSeconds(n: unknown): number | null {
  if (typeof n !== "number" || !Number.isFinite(n)) return null;
  return Math.min(60, Math.max(1, Math.ceil(n)));
}

/** The longest wait a create refusal reports: a day, the longest limit window. */
export const CREATE_WAIT_MAX_SECONDS = 86_400;

/** A create refusal's wait as an integer from 1 to 86400 (rounded up), or null for anything but a finite number. */
export function waitSeconds(n: unknown): number | null {
  if (typeof n !== "number" || !Number.isFinite(n)) return null;
  return Math.min(CREATE_WAIT_MAX_SECONDS, Math.max(1, Math.ceil(n)));
}

/** Milliseconds since the epoch as RFC 3339 UTC (`Date#toISOString`), or null for a value that is not a time. */
export function rfc3339(ms: unknown): string | null {
  if (typeof ms !== "number" || !Number.isSafeInteger(ms) || ms < 0 || ms > 8.64e15) return null;
  return new Date(ms).toISOString();
}

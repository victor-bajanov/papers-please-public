// SPDX-License-Identifier: BUSL-1.1
/**
 * `APPROVAL_RETENTION_DAYS`: how long a decided approval is kept. It must be a
 * plain decimal integer string (ASCII digits only: no sign, space, exponent,
 * fraction or leading zero) between `MIN_RETENTION_DAYS` and `MAX_RETENTION_DAYS`. The floor
 * is the longest reusable grant plus a day, so an approval is never removed
 * while a grant it issued can still be redeemed. Anything else is a config
 * failure and refuses with `registry_mismatch`, the same refusal the
 * `TENANTS`/`PROVIDERS` checks give, so callers fail closed (G2). Parsing is
 * memoised per isolate on the raw value.
 */
import type { Env } from "../env";
import { MAX_REUSE_SECONDS } from "../user/grant-terms";
import { refusal } from "../util/errors";

const DAY_MS = 86_400_000;

/** The longest reusable grant plus one day, in whole days (2). */
export const MIN_RETENTION_DAYS = Math.ceil((MAX_REUSE_SECONDS * 1000 + DAY_MS) / DAY_MS);

/** Ten years. */
export const MAX_RETENTION_DAYS = 3650;

/**
 * No leading zero (as the pre-deploy config test requires) and at most 4
 * digits, so longer strings are refused before any number is built.
 */
const DAYS = /^[1-9][0-9]{0,3}$/;

/** The day count of a raw `APPROVAL_RETENTION_DAYS`, or `null` when it is invalid. */
export function parseRetentionDays(raw: unknown): number | null {
  if (typeof raw !== "string" || !DAYS.test(raw)) return null;
  const days = Number.parseInt(raw, 10);
  return days >= MIN_RETENTION_DAYS && days <= MAX_RETENTION_DAYS ? days : null;
}

let memo: { raw: unknown; value: number | null } | undefined;

/** Retention in milliseconds; throws `registry_mismatch` when the value is missing or invalid. */
export function approvalRetentionMs(env: Pick<Env, "APPROVAL_RETENTION_DAYS">): number {
  const raw = (env as Partial<Pick<Env, "APPROVAL_RETENTION_DAYS">>).APPROVAL_RETENTION_DAYS;
  if (memo === undefined || memo.raw !== raw) memo = { raw, value: parseRetentionDays(raw) };
  if (memo.value === null) throw refusal("registry_mismatch");
  return memo.value * DAY_MS;
}

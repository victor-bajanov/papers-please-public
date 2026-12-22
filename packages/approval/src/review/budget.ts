// SPDX-License-Identifier: BUSL-1.1
/**
 * The script review budget (SR-D18, spec §5.6), counted exactly in the
 * UserDO over its `review` table (user/review-store.ts):
 *
 * - `perDevicePerHour`: reviews for this device in the rolling hour;
 * - `perUserPerHour`: reviews for this user (every device and provider
 *   request) in the rolling hour;
 * - `inputBytesPerUserPerDay`: the counted reviews' `inputBytes` in the
 *   rolling day, plus this request's.
 *
 * A row is counted when the UserDO called the reviewer for it (`called = 1`,
 * set by `markReviewCalledInTx`, SR-D39) and its result was not a cache
 * hit: in flight, reviewed, or not reviewed for any `why`. What came back
 * never takes a called row out of the count (a Worker answer of `budget` or
 * `too-large` still cost a call). Out-of-scope rows and rows never called
 * are not counted. A window holds the rows created after `now - window`, so
 * a row leaves it exactly one window after it was created.
 *
 * Call it before inserting the current approval's own row, in the same
 * transaction. It never throws: a malformed budget, size or time, and any
 * storage fault, is over budget (`invalid`), so the review is
 * `not-reviewed` / `budget` and, under the gate, a human decides
 * (invariants 3, 4).
 */
import { ensureUserSchema } from "../storage/migrate";
import type { ReviewPolicy } from "../tenant/policy";
import { MAX_REVIEW_INPUT_BYTES } from "../user/review-store";

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;

export type BudgetVerdict = { ok: true } | { ok: false; exceeded: keyof ReviewPolicy["budget"] | "invalid" };

/** The rows that count (see the module comment), as a SQL condition on `review`. */
const COUNTED = "called = 1 AND COALESCE(cacheHit, 0) = 0";

const positiveInt = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 1;
const count = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

/**
 * Whether one more review of `inputBytes` for `deviceId` (null for a
 * provider request, which has no device budget) fits the budget of
 * `policy` at `now`; else which limit it passes, checked device, user,
 * bytes in that order.
 */
export function budgetVerdict(sql: SqlStorage, policy: Pick<ReviewPolicy, "budget">, deviceId: string | null, now: number, inputBytes: number): BudgetVerdict {
  try {
    return verdict(sql, policy, deviceId, now, inputBytes);
  } catch {
    return { ok: false, exceeded: "invalid" };
  }
}

function verdict(sql: SqlStorage, policy: Pick<ReviewPolicy, "budget">, deviceId: string | null, now: number, inputBytes: number): BudgetVerdict {
  const b: unknown = typeof policy === "object" && policy !== null ? policy.budget : undefined;
  if (typeof b !== "object" || b === null) return { ok: false, exceeded: "invalid" };
  const { perDevicePerHour, perUserPerHour, inputBytesPerUserPerDay } = b as Record<string, unknown>;
  if (!positiveInt(perDevicePerHour) || !positiveInt(perUserPerHour) || !positiveInt(inputBytesPerUserPerDay)) return { ok: false, exceeded: "invalid" };
  if (!count(inputBytes) || inputBytes > MAX_REVIEW_INPUT_BYTES || !count(now) || (deviceId !== null && typeof deviceId !== "string")) return { ok: false, exceeded: "invalid" };
  ensureUserSchema(sql);
  if (deviceId !== null) {
    const { n } = sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM review WHERE deviceId = ? AND createdAt > ? AND ${COUNTED}`, deviceId, now - HOUR_MS).one();
    if (n >= perDevicePerHour) return { ok: false, exceeded: "perDevicePerHour" };
  }
  const { n } = sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM review WHERE createdAt > ? AND ${COUNTED}`, now - HOUR_MS).one();
  if (n >= perUserPerHour) return { ok: false, exceeded: "perUserPerHour" };
  const { bytes } = sql.exec<{ bytes: number }>(`SELECT TOTAL(inputBytes) AS bytes FROM review WHERE createdAt > ? AND ${COUNTED}`, now - DAY_MS).one();
  if (bytes + inputBytes > inputBytesPerUserPerDay) return { ok: false, exceeded: "inputBytesPerUserPerDay" };
  return { ok: true };
}

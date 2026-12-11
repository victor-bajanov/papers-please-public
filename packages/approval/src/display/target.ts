// SPDX-License-Identifier: BUSL-1.1
/**
 * Approval targets: the arrival check and `targetKey` (Q10):
 *   targetKey = hex(SHA-256(LP("papers-please-target-v1") ‖ LP(kind) ‖ LP(value)))
 */
import { LIMITS } from "@papers-please/contract";
import { refusal } from "../util/errors";
import { lp, sha256Hex } from "../util/lp";
import { isRecord } from "../util/record";
import { isBoundedCleanText } from "./validate";

export const TARGET_DOMAIN = "papers-please-target-v1";

const TARGET_KIND = new RegExp(`^[a-z][a-z0-9_-]{0,${LIMITS.targetKind - 1}}$`);

export interface Target {
  kind: string;
  value: string;
}

/** A fresh `{ kind, value }`, or `invalid_request`: kind `^[a-z][a-z0-9_-]{0,31}$`, value clean, non-empty, ≤ 253. */
export function validateTarget(raw: unknown): Target {
  if (!isRecord(raw)) throw refusal("invalid_request");
  const { kind, value } = raw as { kind?: unknown; value?: unknown };
  if (typeof kind !== "string" || !TARGET_KIND.test(kind)) throw refusal("invalid_request");
  if (!isBoundedCleanText(value, LIMITS.targetValue) || value === "") throw refusal("invalid_request");
  return { kind, value };
}

/** The 64-hex key a grant is indexed by. */
export async function targetKey(target: Target): Promise<string> {
  return sha256Hex(lp(TARGET_DOMAIN), lp(target.kind), lp(target.value));
}

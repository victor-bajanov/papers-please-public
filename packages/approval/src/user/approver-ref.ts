// SPDX-License-Identifier: BUSL-1.1
/**
 * The approver pin of a vault scope entry (P3-14, plan item 106).
 *
 *   approverRef = hex(SHA-256(LP("papers-please-approver-ref-v1") ‖ LP(tenant) ‖ LP(userId)))[0..32]
 *
 * Stable for a user for life, per tenant, and not reversible to the userId
 * (unkeyed, as the audit refs are, plan item 91: it identifies, it does not
 * authorise). The admin directory page shows it next to each user; an
 * operator copies it into the vault Worker's scope entry for that user's
 * principals. The vault Worker sends it with every `verifyForRelease`, and
 * a principal now linked to any other user is refused (`release.ts`,
 * `verifier-logic.ts`). 32 hex characters (128 bits), so it can never be
 * mistaken for the 12-hex `userRef` of an `AUDIT` line.
 */
import { refusal } from "../util/errors";
import { lp, sha256Hex } from "../util/lp";
import type { UserState } from "./state";

/** The domain-separation label of `approverRef`. */
export const APPROVER_REF_DOMAIN = "papers-please-approver-ref-v1";

/** The `approverRef` of `(tenant, userId)`. Throws `invalid_request` on a non-string. */
export async function approverRefOf(tenant: string, userId: string): Promise<string> {
  if (typeof tenant !== "string" || typeof userId !== "string") throw refusal("invalid_request");
  return (await sha256Hex(lp(APPROVER_REF_DOMAIN), lp(tenant), lp(userId))).slice(0, 32);
}

/**
 * This user object's own `approverRef` (`approverRefOf(who)`), memoised in
 * the instance's `state.memory` keyed on tenant and userId, so the release
 * path hashes it once per object instance. The pin comparison is unchanged.
 */
export async function ownApproverRef(state: Pick<UserState, "who" | "memory">): Promise<string> {
  const key = `approver-ref:${state.who.tenant}:${state.who.userId}`;
  const hit = state.memory.get(key);
  if (typeof hit === "string") return hit;
  const ref = await approverRefOf(state.who.tenant, state.who.userId);
  state.memory.set(key, ref);
  return ref;
}

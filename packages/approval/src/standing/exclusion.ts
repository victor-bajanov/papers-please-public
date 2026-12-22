// SPDX-License-Identifier: BUSL-1.1
/**
 * S10 exclusions of standing approvals (plan §4.1 step 1, §4.6; rulings
 * SA-R2, SA-R4, SA-R12, SA-R21; Card B2). One definition for E (at use) and
 * F1 (to hide the timed option). Pure, never throws: every fault is an
 * exclusion (`unavailable`), never `null` (SA1).
 *
 * `exclusionOf(policy: StandingPolicy, facts: ExclusionFacts): RequestExclusion | null`
 *
 * Request-level, decided on its own, before and independently of matching
 * (SA-R4). In order, the first that applies:
 *
 * - `unavailable`: `policy` or `facts` malformed (not an object, an unknown
 *   `callerKind`, `entryRefs` or `neverEntries` not an array of strings, a
 *   throwing accessor);
 * - `disabled`: `policy.enabled` is not exactly `true` (S11);
 * - `alwaysAsk`: `facts.alwaysAsk` is not exactly `false` (SA-R21: absent,
 *   `undefined`, `"false"`, `0` all exclude). Pass `terms.alwaysAsk` as is;
 * - `neverEntries`: any of `facts.entryRefs` is listed (exact string). For
 *   a device, every binding `env[].ref`; for a provider, the `release.ref`
 *   when there is one, every ref of a site release set (SR4), else `[]`;
 *   For a sign request (SB20), `[entryRef]`;
 * - `minAssurance`: devices and sign requests only: `facts.assurance` below
 *   `policy.minAssurance`, or either is not a known assurance. A sign
 *   request must also meet `sign.minAssurance`, which the caller checks
 *   before any standing step (SB20).
 *
 * Tier 3 never reaches this (SA-R2): it is refused before any standing code.
 *
 * Two more request-level reasons are not computed here but by E from the
 * request itself and passed to `chooseRow` as `preExclusion` (Card E fix
 * round 1): `approverStale` (SA-R30: the owner is stale, spec §3.6) and
 * `credentialChange` (SA-R32: a `credential_change` request is never decided
 * by a standing approval). A site release set is no longer pre-excluded
 * (SR5): the matcher matches its `releases` exactly.
 *
 * `rowExclusionOf(policy: StandingPolicy, row: { createdAt, notAfter }): RowExclusion | null`
 *
 * Row-level (one line per matching row skipped): `maxDays` when the row's
 * life runs past `createdAt + policy.maxDays` days under the **current**
 * policy (S6: `notAfter ≤ createdAt + maxDays` passes), `unavailable` for a
 * bad ceiling or bad row times.
 */
import { meetsAssurance, type StandingPolicy } from "../tenant/policy";
import { isRecord } from "../util/record";
import { MAX_DAYS_MAX } from "./spec";
import { isTime } from "./time";

export type RequestExclusion = "disabled" | "alwaysAsk" | "neverEntries" | "minAssurance" | "unavailable" | PreExclusion;

/** The request-level reasons E computes itself and passes to `chooseRow` (SA-R30, SA-R32). */
export const PRE_EXCLUSIONS = Object.freeze(["approverStale", "credentialChange"] as const);
export type PreExclusion = (typeof PRE_EXCLUSIONS)[number];
export type RowExclusion = "maxDays" | "unavailable";

/** What `exclusionOf` reads of a request. Built by E (and F1) from the request and its resolved terms. */
export interface ExclusionFacts {
  readonly callerKind: "device" | "provider" | "sign";
  /** `terms.alwaysAsk`, verbatim: only exactly `false` lets a standing approval decide. */
  readonly alwaysAsk: unknown;
  /** Devices and sign requests: the device row's assurance. Unread for providers. */
  readonly assurance?: unknown;
  /** Device: every `env[].ref` of the binding; provider: `[release.ref]`, every ref of a set, or `[]`; sign: `[entryRef]`. */
  readonly entryRefs: readonly string[];
}

const DAY_MS = 86_400_000;

function strings(v: unknown): readonly string[] | null {
  if (!Array.isArray(v)) return null;
  const a = Array.from(v as unknown[]);
  return a.every((x) => typeof x === "string") ? (a as string[]) : null;
}

/** The S10 request-level reason, or null when a standing approval may decide this request. Never throws. */
export function exclusionOf(policy: StandingPolicy, facts: ExclusionFacts): RequestExclusion | null {
  try {
    if (!isRecord(policy) || !isRecord(facts)) return "unavailable";
    // each member read once, into locals
    const enabled: unknown = policy.enabled;
    const neverEntries = strings(policy.neverEntries);
    const minAssurance: unknown = policy.minAssurance;
    const callerKind: unknown = facts.callerKind;
    const alwaysAsk: unknown = facts.alwaysAsk;
    const entryRefs = strings(facts.entryRefs);
    const fromDevice = callerKind === "device" || callerKind === "sign";
    const assurance: unknown = fromDevice ? facts.assurance : undefined;
    if (neverEntries === null || entryRefs === null || (!fromDevice && callerKind !== "provider")) return "unavailable";

    if (enabled !== true) return "disabled";
    if (alwaysAsk !== false) return "alwaysAsk";
    if (entryRefs.some((r) => neverEntries.includes(r))) return "neverEntries";
    if (fromDevice && !meetsAssurance(assurance, minAssurance)) return "minAssurance";
    return null;
  } catch {
    return "unavailable";
  }
}

/** `maxDays` when the row outlives the current ceiling; `unavailable` when anything is off. Never throws. */
export function rowExclusionOf(policy: StandingPolicy, row: { readonly createdAt: number; readonly notAfter: number }): RowExclusion | null {
  try {
    if (!isRecord(policy) || !isRecord(row)) return "unavailable";
    const maxDays: unknown = policy.maxDays;
    const createdAt: unknown = row.createdAt;
    const notAfter: unknown = row.notAfter;
    if (typeof maxDays !== "number" || !Number.isSafeInteger(maxDays) || maxDays < 1 || maxDays > MAX_DAYS_MAX) return "unavailable";
    if (!isTime(createdAt) || !isTime(notAfter) || notAfter < createdAt) return "unavailable";
    return notAfter <= createdAt + maxDays * DAY_MS ? null : "maxDays";
  } catch {
    return "unavailable";
  }
}

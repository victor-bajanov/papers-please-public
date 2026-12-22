// SPDX-License-Identifier: BUSL-1.1
/**
 * The standing approval store (plan 2026-12-08 §3.1, §4.5, §4.6; Card D1):
 * the owner's rows in their `UserDO`, the audit lines of their life (S14),
 * the alarm's expiry and tidy, the cascades, and the owner/admin RPC.
 *
 * Tables (`USER_SCHEMA` step 5, storage/migrate.ts): `standing` (one row per
 * standing approval), `standing_use` (each auto-approved use, one per
 * approval: the rolling hour, `minIntervalSeconds`, the digest),
 * `standing_begin` (Card D2's staged specs) and `standing_meta` (Card H's
 * digest watermark).
 *
 * Store API. Synchronous; every `…InTx` function runs inside the caller's
 * `transactionSync` and records its audit lines there too (`recordEvent`:
 * history and outbox), so a failing audit write rolls the row change back.
 * `fx` collects the `AUDIT` log lines and the outbox flush for `publish`
 * (approvals.ts) after the commit.
 *
 *   createStandingInTx(state, fx, input: CreateStandingInput): CreateStandingResult
 *       Re-validates the spec (B1 `validateSpec`) at `input.now` against
 *       `input.ceilings`, checks `input.specDigest` is its digest, stores the
 *       canonical spec, its digest and `notAfter = notAfterOf(spec, now)`
 *       (SA-R25: derived, never supplied). `{ ok: false, reason: "too_many" }`
 *       at 50 unrevoked, unexpired rows. A device spec is stored only for
 *       this user's active device (else `invalid_request`, nit 7). Writes
 *       `standing.created`. `allowUnusedSecrets` is fixed here, never
 *       taken from the input: 1 only for a timed row whose
 *       `fromApprovalId`'s stored review is the page's caution state
 *       (`allowsUnusedSecrets`); the summary carries `allowUnusedSecrets:
 *       true` only then.
 *   liveRowsInTx(sql, callerKind, now, ceilings): StandingRowView[]
 *       Unrevoked, unexpired rows of that caller kind (`sign`: the rows
 *       stored as `device` with `matcherKind = 'sign'`; `device`: the other
 *       `device` rows), oldest first, in the
 *       shape B2's `chooseRow` reads (SA-R27). Each stored spec is re-read
 *       with `parseStoredSpec`, re-digested and checked against its columns
 *       (SA-R12/R23/R27); any failure makes the row a `DamagedRow`
 *       (`damaged: true`, no spec), never a matcher. Never throws for
 *       ceilings (only for a bad clock or caller kind): with bad ceilings every
 *       row has `effective: null, withinMaxDays: false`, so E can still name a
 *       row in its `standing.excluded` line. `effective` and `withinMaxDays`
 *       are informational: E decides with B2's `chooseRow`, never with them.
 *   isDamaged(row): row is DamagedRow
 *   recordUseInTx(state, fx, { standingId, approvalId, now, ceilings }): UseResult
 *       One auto-approved use: `uses + 1`, `lastUsedAt`, a `standing_use` row.
 *       Refuses (throws, so the caller's transaction rolls back) a row that is
 *       not live, damaged, before `notBefore`, inside `minIntervalSeconds`,
 *       at `maxUses` or at its rolling-hour rate (`unavailable`), and a
 *       second use of one approval (`invalid_request`). Writes
 *       `standing.exhausted` on the use that reaches `maxUses`. Also refuses a
 *       row whose life exceeds the current `maxDays`, and bad ceilings. Returns the
 *       use number and the uses in the last hour (for E's `approval.approved`).
 *       The daily `window` is B2's and is not re-checked here.
 *   recordSkipInTx(state, fx, skip: StandingSkip): boolean
 *       `standing.limited` / `standing.excluded` with a fixed reason and typed
 *       detail; never touches the row's counters. False (nothing written) for an
 *       unknown, revoked or expired row. A `tz` that is not the row's own
 *       window zone is dropped with `localTime` and the line is written
 *       without them (so no other text reaches the tenant line, SA8). The
 *       history copy holds the standing id, label and detail only, not the
 *       full row. Every remaining validation throw (`invalid_request`) happens
 *       before the first write; E catches around each call.
 *   revokeInTx(state, fx, standingId, revokedBy, now): boolean
 *   revokeForDeviceInTx(state, fx, deviceId, revokedBy, now): number
 *   revokeAllInTx(state, fx, revokedBy, now): number
 *       One `standing.revoked` line per row this call ended. Only a row that
 *       is unrevoked, unexpired and before `notAfter` is revoked.
 *   expireDueInTx(state, now, fx): number
 *       `standing.expired` once per row whose `notAfter` passed (with
 *       `notAfter`, total uses, and the write time as `ts`).
 *   sweepDevicesInTx(state, now, fx): number
 *       Revokes the rows of a device that expired (`device-expired`, SA-R10)
 *       or is revoked or gone (`device`).
 *   expireDue(state, deps): number                (the alarm: expiry and the device sweep in two transactions, each published)
 *   armStandingAlarm(state): Promise<void>        (post-commit: alarm at `nextDeadline` unless an earlier one is set; never rejects)
 *   tidy(storage, now): number                    (rows 30 d after revocation or expiry, uses after 25 h, expired staging)
 *   nextDeadline(state): number | null            (the alarm's deadline)
 *   usesInLastHour(sql, standingId, now): number  (exactly 60 minutes)
 *   usesSince(sql, since): { standingId, uses }[] (Card H's digest; `ts >= since`, inclusive, while
 *                                                  `usesInLastHour` is exclusive at `now - 1 h`)
 *   specDigestSync(spec): string                  (B1's `specDigest`, synchronously)
 *
 * The alarm. Nothing in a commit arms it by itself (`publish` only re-arms
 * for the outbox). Every caller that commits a standing write outside this
 * module (D2/F1/G1's creation, after `createStandingInTx` commits) MUST call
 * `armStandingAlarm(state)` after the commit, so `standing.expired` is
 * written at `notAfter` and not at some later unrelated alarm. This
 * module's RPCs, the device cascade and deprovision call it themselves.
 *
 * RPC (`StandingRpc`, user-do.ts): `listStanding(ceilings, signCeilings)`,
 * `revokeStanding(id)` (the owner; a foreign or unknown id is `false`),
 * `revokeAllStanding()` (an admin's one power over a user's standing
 * approvals, S5), `standingOffer(approvalId)` (Card F1).
 *
 * Audit (S14, §4.6, SA-R5, SA8). Every line goes through `recordEvent`. The
 * tenant row carries the standing actor (`papers-please:standing`, the
 * standing id), `deployment` (provider rows), `policyVersion`, the reason or
 * limit in `state`, and the §4.6 summary in `displaySnapshot`; never a
 * matcher field, pattern, path, request line, ref or label. The owner's own
 * history keeps the full row in the user-only `standing` field, which the
 * outbox forward drops. Each line also writes a refs-only `AUDIT` line
 * (`StandingAuditEntry`).
 */
import { isDeviceId, LIMITS, PP_DEPLOYMENT } from "@papers-please/contract";
import { REVIEW_WHY, type AuditEntry, type ReviewWhy, type StandingLineState } from "../audit/log-line";
import { readDeviceBinding } from "../device/binding-state";
import {
  canonicalSpec,
  effectiveLimits,
  FIELD_MAX_UNITS,
  HHMM,
  MAX_DAYS_MAX,
  notAfterOf,
  NOTIFY_LEVELS,
  parseStoredSpec,
  specDigestSync,
  USES_PER_HOUR_MAX,
  validateSpec,
  type EffectiveLimits,
  type StandingCeilings,
  type StandingSpec,
} from "../standing/spec";
import { isTime } from "../standing/time";
import { ensureUserSchema } from "../storage/migrate";
import { refusal } from "../util/errors";
import { isId, newId } from "../util/ids";
import { ref12Sync } from "../util/lp";
import { deviceColumnsOf, effects, publish, rowById, signDeviceOf, type Effects, type ServiceDeps, type StoredSignRequest } from "./approvals";
import { HOSTBOUND_METHOD } from "../standing/matcher";
import { getDevice, isActive } from "./devices";
import { recordEvent, type HistoryEvent } from "./history";
import { readReview } from "./review-store";
import { bindWho } from "./meta";
import type { UserState } from "./state";

// ---------------------------------------------------------------------------
// Constants

/** The issuer of the standing actor (S1). */
export const STANDING_ISSUER = "papers-please:standing";
/** At most this many unrevoked, unexpired rows per user (§3.1). */
export const MAX_LIVE_STANDING = 50;
/** Rows are deleted this long after revocation or `notAfter` (§3.1); their audit lines stay. */
export const STANDING_KEEP_MS = 30 * 86_400_000;
/** `standing_use` rows are kept this long (the rolling hour, and a day for the digest). */
export const STANDING_USE_KEEP_MS = 25 * 3_600_000;
/** The rolling hour of `usesPerHour` (S12): exactly 60 minutes. */
export const ROLLING_HOUR_MS = 3_600_000;
/** `listStanding` returns at most this many ended (revoked or expired) rows, the most recently ended. */
export const LIST_ENDED_MAX = 100;
/** A configured row's owner-written label (§3.1). */
export const LABEL_MAX = 60;

export const REVOKED_BY = ["user", "admin", "device", "device-expired", "deprovisioned", "recovered"] as const;
export type RevokedBy = (typeof REVOKED_BY)[number];
/** The limits of `standing.limited` (§4.6). */
export const LIMIT_REASONS = ["usesPerHour", "maxUses", "notBefore", "window", "minIntervalSeconds"] as const;
export type LimitReason = (typeof LIMIT_REASONS)[number];
/**
 * The policy reasons of `standing.excluded` this store writes (§4.6, SA-R2: no tier 3, SA-R12: `unavailable`,
 * SA-R30: `approverStale`, SA-R32: `credentialChange`). `releaseSet` is no longer written (SR5: a set is matched,
 * not excluded); lines written before #72 still validate through the audit vocabulary (`STANDING_LINE_STATES`).
 * The review gate states (script review SR-D14): `reviewMismatch`, `reviewDangerous`, `reviewUnavailable`, `reviewMissing`.
 */
export const EXCLUSION_REASONS = [
  "disabled",
  "alwaysAsk",
  "neverEntries",
  "minAssurance",
  "maxDays",
  "unavailable",
  "approverStale",
  "credentialChange",
  "reviewMismatch",
  "reviewDangerous",
  "reviewUnavailable",
  "reviewMissing",
] as const;
export type ExclusionReason = (typeof EXCLUSION_REASONS)[number];

const DAY_MS = 86_400_000;
const CREDENTIAL_REF = /^[0-9a-f]{12}$/;
const TZ_NAME = /^[A-Za-z_][A-Za-z0-9_+\-/]{0,63}$/;
/** Controls, format characters, separators and lone surrogates: not in a label. */
const LABEL_BAD = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/u;

// ---------------------------------------------------------------------------
// Types

export interface CreateStandingInput {
  /** A spec B1 returned (`validateSpec`); re-validated here at `now`. */
  spec: StandingSpec;
  /** B1's `specDigest(spec)`, as the creating challenge bound it. */
  specDigest: string;
  /** The current tenant ceilings (the `standing` policy section). */
  ceilings: StandingCeilings;
  /** The server clock used for validation; becomes `createdAt`. */
  now: number;
  /** `ref12` of the creating passkey credential. */
  credentialRef: string;
  /** The tenant policy version at creation (audit only). */
  policyVersion: number;
  /** Configured rows only: ≤ 60 units of clean text. */
  label?: string;
  /** The approval a timed row (or a `?from=` configured row) was made from. */
  fromApprovalId?: string;
}

export type CreateStandingResult = { ok: true; standingId: string; createdAt: number; notAfter: number } | { ok: false; reason: "too_many" };

/**
 * The caller kind of a row as matched: the stored `callerKind` column, or
 * `sign` for a row stored as `device` with `matcherKind = 'sign'` (plan
 * SB17: so the device cascades end it, and the column's CHECK is unchanged).
 */
export type CallerKind = "device" | "provider" | "sign";

/** A row that may decide (E/B2): its parsed spec and its counters. */
export interface LiveRow {
  standingId: string;
  kind: StandingSpec["kind"];
  callerKind: CallerKind;
  spec: StandingSpec;
  specDigest: string;
  createdAt: number;
  notAfter: number;
  uses: number;
  lastUsedAt: number | null;
  /** Auto-approved uses in the last 60 minutes. */
  usesInLastHour: number;
  /** Informational: the stricter of the row and the current ceilings (S6); null when the ceilings are bad. */
  effective: EffectiveLimits | null;
  /** Informational: `notAfter ≤ createdAt + ceilings.maxDays` (§4.1 step 2); false when the ceilings are bad. */
  withinMaxDays: boolean;
  credentialRef: string;
  policyVersion: number;
  /**
   * The row may decide a request whose review carries an `unused-secret`
   * note under the standing gate (`allowsUnusedSecrets`, fixed at creation).
   * Absent reads as false.
   */
  allowUnusedSecrets?: boolean;
}

/**
 * A row that decides nothing (SA1, SA-R12): E writes `standing.excluded`
 * (`unavailable`) for it. Its numbers are the stored ones when sane, else 0
 * (`lastUsedAt`: null); they mean nothing and decide nothing.
 */
export interface DamagedRow {
  standingId: string;
  callerKind: CallerKind;
  damaged: true;
  createdAt: number;
  notAfter: number;
  uses: number;
  usesInLastHour: number;
  lastUsedAt: number | null;
}

/** One row of `liveRowsInTx` (SA-R27): a row that may decide, or a damaged one. */
export type StandingRowView = LiveRow | DamagedRow;

/** Whether `row` is damaged (decides nothing). */
export function isDamaged(row: StandingRowView): row is DamagedRow {
  return (row as { damaged?: unknown }).damaged === true;
}

export interface UseArgs {
  standingId: string;
  approvalId: string;
  now: number;
  ceilings: StandingCeilings;
}

export interface UseResult {
  /** The row's total uses, this one included. */
  useNumber: number;
  /** Uses in the last 60 minutes, this one included. */
  usesInLastHour: number;
  /** This use reached `maxUses` (`standing.exhausted` was written). */
  exhausted: boolean;
}

interface SkipBase {
  standingId: string;
  now: number;
  policyVersion: number;
  /** The effective value of the limit (an integer). */
  value?: number;
  /** For `window`: the local time evaluated (`HH:MM`) and its zone. */
  localTime?: string;
  tz?: string;
  /** For `minIntervalSeconds`: when the next use is allowed (ms). */
  nextAllowedAt?: number;
  /** For `reviewUnavailable` only (SR-D14): why the review was not available, from `REVIEW_WHY`. */
  why?: ReviewWhy;
}

export type StandingSkip = (SkipBase & { outcome: "limited"; reason: LimitReason }) | (SkipBase & { outcome: "excluded"; reason: ExclusionReason });

export type StandingState = "active" | "not-yet-active" | "exhausted" | "expired" | "revoked" | "damaged";

/** One row of `/grants`' list (the owner's own view: spec and label included). */
export interface StandingListItem {
  standingId: string;
  kind: string;
  callerKind: string;
  label: string | null;
  deviceId: string | null;
  deployment: string | null;
  /** The canonical spec as plain data; null for a damaged row. */
  spec: unknown;
  specDigest: string | null;
  createdAt: number | null;
  notAfter: number | null;
  notBefore: number | null;
  fromApprovalId: string | null;
  uses: number | null;
  lastUsedAt: number | null;
  usesInLastHour: number;
  /** After the current policy; null for a damaged row or when the ceilings are bad. */
  effective: EffectiveLimits | null;
  /** The ceilings passed were bad: `effective` is null and `state` comes from the row's own limits. */
  policyUnavailable: boolean;
  state: StandingState;
  revokedAt: number | null;
  revokedBy: string | null;
  /** The row also covers a request whose review says it gets a secret it never uses (fixed at creation). */
  allowUnusedSecrets: boolean;
}

/** What the approval page needs to offer a timed standing approval (Card F1, SA-R18). */
export interface StandingOffer {
  callerKind: CallerKind;
  /** The device row's assurance (device and signing requests), else null. */
  assurance: string | null;
  /** The bound entries' refs (device requests); every ref of a site release set, in set order (SR7). */
  entryRefs: string[];
  /** The release's entry ref (provider requests), else null; null for a site release set. */
  releaseRef: string | null;
  /** The approval is a site release set (a stored set, SR7). */
  releaseSet: boolean;
  /** A `git` context provider was collected (device requests). */
  gitCollected: boolean;
  /** Every field of the request fits its §3.4 cap. */
  fieldsFit: boolean;
  /**
   * Signing requests only (SB17a, SB18): whether a timed row could ever
   * match this request: a hostbound login, or a git commit or tag with a
   * repo. Anything else is one-off only.
   */
  signMatchable?: boolean;
  /** Signing requests only: the stored algorithm (SB20: a row decides only while it is in `sign.algorithms`). */
  signAlgorithm?: string;
  /** Signing requests only: a forwarded login (SB20: a row decides only with `sign.allowForwarded`). */
  signForwarded?: boolean;
}

export interface StandingRpc {
  /**
   * `/grants`: every live row and at most `LIST_ENDED_MAX` most recently ended ones; never throws for bad ceilings.
   * Signing rows are listed under `signCeilings` (SB20, `signCeilingsOf`); absent or null: "policy unavailable".
   */
  listStanding(ceilings: StandingCeilings, signCeilings?: StandingCeilings | null): Promise<StandingListItem[]>;
  /** `/grants` revoke (the owner): true when this call revoked it; a foreign or unknown id is false. */
  revokeStanding(standingId: string): Promise<boolean>;
  /** The admin's revoke of every row of this user (S5); returns how many. */
  revokeAllStanding(): Promise<number>;
  /** Card F1: null unless `approvalId` is this user's pending approval. */
  standingOffer(approvalId: string): Promise<StandingOffer | null>;
  /** SA-R43, `/grants`: this user's own history holds a `standing.notice-undelivered` line from the last 24 hours. */
  standingNoticeUndelivered(): Promise<boolean>;
}

interface Row extends Record<string, SqlStorageValue> {
  standingId: string;
  kind: string;
  callerKind: string;
  deviceId: string | null;
  deployment: string | null;
  label: string | null;
  spec: string;
  specDigest: string;
  createdAt: number;
  notAfter: number;
  fromApprovalId: string | null;
  credentialRef: string;
  policyVersion: number;
  uses: number;
  lastUsedAt: number | null;
  revokedAt: number | null;
  revokedBy: string | null;
  expiredAt: number | null;
  /** `'sign'` for a signing row (stored with `callerKind = 'device'`), else NULL (`USER_SCHEMA` step 7). */
  matcherKind: string | null;
  /** 1 when the row allows a review's `unused-secret` note under the gate, else 0 (`USER_SCHEMA` step 12). */
  allowUnusedSecrets: number;
}

// ---------------------------------------------------------------------------
// Helpers

function clock(now: unknown): number {
  if (!isTime(now)) throw refusal("unavailable");
  return now;
}

export function isLabel(v: unknown): v is string {
  return typeof v === "string" && v.length >= 1 && v.length <= LABEL_MAX && v.trim() === v && !LABEL_BAD.test(v);
}

/**
 * The stored spec of `r`, re-read and checked (SA-R12, SA-R23), or null when
 * the row is damaged: the counters and times are not sane integers, the spec
 * does not parse, is not in canonical form, does not hash to the stored
 * digest, disagrees with the row's columns, or `notAfter` is not the one its
 * life derives. Never throws.
 */
function specOfRow(r: Row): StandingSpec | null {
  try {
    if (!isTime(r.createdAt) || !isTime(r.notAfter) || !isTime(r.uses) || !(r.lastUsedAt === null || isTime(r.lastUsedAt))) return null;
    // SA-R27: a row has a last use exactly when it has uses
    if ((r.uses === 0) !== (r.lastUsedAt === null)) return null;
    if (!isTime(r.policyVersion) || typeof r.credentialRef !== "string" || !CREDENTIAL_REF.test(r.credentialRef)) return null;
    if (typeof r.spec !== "string" || typeof r.specDigest !== "string") return null;
    const spec = parseStoredSpec(JSON.parse(r.spec) as unknown);
    if (canonicalSpec(spec) !== r.spec || specDigestSync(spec) !== r.specDigest) return null;
    if (spec.kind !== r.kind) return null;
    const m = spec.matcher;
    // a signing row is stored as `device` with `matcherKind = 'sign'` (SB17); no other row has a matcher kind
    if (m.callerKind === "sign") {
      if (r.callerKind !== "device" || r.matcherKind !== "sign" || r.deviceId !== m.deviceId || r.deployment !== null) return null;
    } else {
      if (r.matcherKind !== null || m.callerKind !== r.callerKind) return null;
      if (m.callerKind === "device" ? r.deviceId !== m.deviceId || r.deployment !== null : r.deployment !== m.deployment || r.deviceId !== null) return null;
    }
    if (notAfterOf(spec, r.createdAt) !== r.notAfter) return null;
    if (spec.kind === "timed" ? r.label !== null : !(r.label === null || isLabel(r.label))) return null;
    return spec;
  } catch {
    return null;
  }
}

/** `effectiveLimits` under `ceilings`, or null when the ceilings are bad (never throws). */
function effectiveOrNull(spec: StandingSpec, ceilings: StandingCeilings): EffectiveLimits | null {
  try {
    return effectiveLimits(spec, ceilings);
  } catch {
    return null;
  }
}

function rowOf(sql: SqlStorage, standingId: string): Row | null {
  return sql.exec<Row>("SELECT * FROM standing WHERE standingId = ?", standingId).toArray()[0] ?? null;
}

/** Auto-approved uses of `standingId` in the 60 minutes before `now` (exact, S12). */
export function usesInLastHour(sql: SqlStorage, standingId: string, now: number): number {
  ensureUserSchema(sql);
  return sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_use WHERE standingId = ? AND ts > ?", standingId, now - ROLLING_HOUR_MS).one().n;
}

/** The live-row count of the 50-row cap: unrevoked, unexpired, before `notAfter`. */
export function liveCount(sql: SqlStorage, now: number): number {
  return sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing WHERE revokedAt IS NULL AND expiredAt IS NULL AND notAfter > ?", now).one().n;
}

// ---------------------------------------------------------------------------
// Audit lines

/** The row as the owner's own history keeps it (user-only, SA-R5). */
function fullRow(r: Row): Record<string, unknown> {
  return { ...r };
}

/**
 * Records one standing event for row `r` (history and outbox, in the caller's
 * transaction) and queues its refs-only `AUDIT` line. The tenant row gets
 * the standing actor, `deployment` (provider rows), `policyVersion`,
 * `state` and the summary `snapshot` only (SA8).
 */
function recordLine(
  state: UserState,
  fx: Effects,
  r: Row,
  event: HistoryEvent["event"],
  lineState: StandingLineState,
  now: number,
  snapshot: Record<string, unknown>,
  policyVersion?: number,
  own: Record<string, unknown> = fullRow(r),
): void {
  const pv = policyVersion ?? (isTime(r.policyVersion) ? r.policyVersion : undefined);
  const entry: HistoryEvent = {
    event,
    ts: now,
    actor: { issuer: STANDING_ISSUER, subject: r.standingId },
    ...(r.callerKind === "provider" && typeof r.deployment === "string" && r.deployment !== PP_DEPLOYMENT ? { deployment: r.deployment } : {}),
    ...(pv !== undefined ? { policyVersion: pv } : {}),
    state: lineState,
    displaySnapshot: snapshot,
    standing: own,
  };
  recordEvent(state.storage.sql, entry);
  fx.recorded++;
  const line: AuditEntry = {
    event,
    tenant: state.who.tenant,
    userId: state.who.userId,
    standingId: r.standingId,
    state: lineState,
    ...(isTime(r.uses) ? { count: r.uses } : {}),
    ...(pv !== undefined ? { policyVersion: pv } : {}),
    // SR-D14: the why of a review-unavailable exclusion (a fixed word; the formatter writes it on that state only)
    ...(typeof snapshot.why === "string" ? ({ why: snapshot.why } as Record<string, unknown>) : {}),
  };
  fx.lines.push(line);
}

/** §4.6's creation summary: no matcher contents, no label (SA8). */
function createdSummary(r: Row, spec: StandingSpec, ceilings: StandingCeilings): Record<string, unknown> {
  const m = spec.matcher;
  return {
    kind: spec.kind,
    callerKind: m.callerKind,
    ...(m.callerKind === "device" || m.callerKind === "sign" ? { deviceRef: ref12Sync(m.deviceId) } : {}),
    life: spec.kind === "timed" ? { minutes: spec.life.minutes } : { days: spec.life.days },
    notAfter: r.notAfter,
    effective: { ...effectiveLimits(spec, ceilings) },
    specDigest: r.specDigest,
    ...(r.fromApprovalId !== null ? { fromApprovalRef: ref12Sync(r.fromApprovalId) } : {}),
    credentialRef: r.credentialRef,
    // a fixed fact, present only when on
    ...(r.allowUnusedSecrets === 1 ? { allowUnusedSecrets: true } : {}),
  };
}

/**
 * Whether a standing row made from `approvalId` may decide, under the
 * standing gate, a request whose review carries an `unused-secret` note:
 * the approval's stored review finished, was reviewed, matches, is not
 * dangerous and carries that note, which is exactly the page's amber
 * caution box (`reviewBoxState` → `caution`), so the owner saw the note
 * when they chose the row. Read from the server's own review row, never
 * from the request. No row, any other state, or a read fault: false.
 */
export function allowsUnusedSecrets(sql: SqlStorage, approvalId: string): boolean {
  try {
    const r = readReview(sql, approvalId);
    return r !== null && r.state === "done" && r.status === "reviewed" && r.accuracy === "matches" && r.dangerous !== true && r.reasonCodes.includes("unused-secret");
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Create

/** See the module comment. Inside the caller's transaction. */
export function createStandingInTx(state: UserState, fx: Effects, input: CreateStandingInput): CreateStandingResult {
  if (input === null || typeof input !== "object") throw refusal("invalid_request");
  const { spec, specDigest, ceilings, credentialRef, policyVersion, label, fromApprovalId } = input;
  const now = clock(input.now);
  // a spec the B1 parser did not return throws `unavailable` here (SA-R23)
  const canonical = canonicalSpec(spec);
  // re-validated against the ceilings at the same `now` that becomes createdAt (SA-R25)
  const checked = validateSpec(JSON.parse(canonical) as unknown, ceilings, now);
  if (canonicalSpec(checked) !== canonical) throw refusal("invalid_request");
  if (typeof specDigest !== "string" || specDigest !== specDigestSync(checked)) throw refusal("invalid_request");
  if (typeof credentialRef !== "string" || !CREDENTIAL_REF.test(credentialRef)) throw refusal("invalid_request");
  if (!isTime(policyVersion)) throw refusal("invalid_request");
  if (label !== undefined && (checked.kind === "timed" || !isLabel(label))) throw refusal("invalid_request");
  if (fromApprovalId !== undefined && !isId(fromApprovalId)) throw refusal("invalid_request");

  const m = checked.matcher;
  if (m.callerKind === "device" || m.callerKind === "sign") {
    // only this user's active device (nit 7); the same refusal as a bad spec
    const d = getDevice(state, m.deviceId);
    if (d === null || !isActive(d, now)) throw refusal("invalid_request");
  }
  const sql = state.storage.sql;
  ensureUserSchema(sql);
  if (liveCount(sql, now) >= MAX_LIVE_STANDING) return { ok: false, reason: "too_many" };
  const r: Row = {
    standingId: newId(),
    kind: checked.kind,
    // a signing row is a device row for the cascades, told apart by its matcher kind (SB17)
    callerKind: m.callerKind === "sign" ? "device" : m.callerKind,
    deviceId: m.callerKind === "provider" ? null : m.deviceId,
    deployment: m.callerKind === "provider" ? m.deployment : null,
    label: label ?? null,
    spec: canonical,
    specDigest,
    createdAt: now,
    notAfter: notAfterOf(checked, now),
    fromApprovalId: fromApprovalId ?? null,
    credentialRef,
    policyVersion,
    uses: 0,
    lastUsedAt: null,
    revokedAt: null,
    revokedBy: null,
    expiredAt: null,
    matcherKind: m.callerKind === "sign" ? "sign" : null,
    // only a timed row, the one the approval page makes, and only from a caution review (the owner saw the note there)
    allowUnusedSecrets: checked.kind === "timed" && fromApprovalId !== undefined && allowsUnusedSecrets(sql, fromApprovalId) ? 1 : 0,
  };
  sql.exec(
    `INSERT INTO standing (standingId, kind, callerKind, deviceId, deployment, label, spec, specDigest, createdAt, notAfter,
       fromApprovalId, credentialRef, policyVersion, uses, lastUsedAt, revokedAt, revokedBy, expiredAt, matcherKind, allowUnusedSecrets)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, NULL, NULL, ?, ?)`,
    r.standingId,
    r.kind,
    r.callerKind,
    r.deviceId,
    r.deployment,
    r.label,
    r.spec,
    r.specDigest,
    r.createdAt,
    r.notAfter,
    r.fromApprovalId,
    r.credentialRef,
    r.policyVersion,
    r.matcherKind,
    r.allowUnusedSecrets,
  );
  recordLine(state, fx, r, "standing.created", checked.kind, now, createdSummary(r, checked, ceilings), policyVersion);
  return { ok: true, standingId: r.standingId, createdAt: now, notAfter: r.notAfter };
}

// ---------------------------------------------------------------------------
// Read for a decision

/** See the module comment. Inside the caller's transaction. */
export function liveRowsInTx(sql: SqlStorage, callerKind: CallerKind, now: number, ceilings: StandingCeilings): StandingRowView[] {
  if (callerKind !== "device" && callerKind !== "provider" && callerKind !== "sign") throw refusal("invalid_request");
  const t = clock(now);
  ensureUserSchema(sql);
  // SB17: signing rows are stored as `device` rows with a matcher kind; each kind sees only its own
  const where =
    callerKind === "sign" ? "callerKind = 'device' AND matcherKind = 'sign'" : callerKind === "device" ? "callerKind = 'device' AND matcherKind IS NULL" : "callerKind = 'provider'";
  const rows = sql
    .exec<Row>(`SELECT * FROM standing WHERE ${where} AND revokedAt IS NULL AND expiredAt IS NULL AND notAfter > ? ORDER BY createdAt, standingId`, t)
    .toArray();
  const out: StandingRowView[] = [];
  for (const r of rows) {
    const spec = specOfRow(r);
    const hour = usesInLastHour(sql, r.standingId, t);
    // SA-R27: the rolling hour never holds more uses than the row has
    if (spec === null || hour > r.uses) {
      out.push({
        standingId: r.standingId,
        callerKind,
        damaged: true,
        createdAt: num(r.createdAt) ?? 0,
        notAfter: num(r.notAfter) ?? 0,
        uses: num(r.uses) ?? 0,
        usesInLastHour: hour,
        lastUsedAt: num(r.lastUsedAt),
      });
      continue;
    }
    const effective = effectiveOrNull(spec, ceilings);
    out.push({
      standingId: r.standingId,
      kind: spec.kind,
      callerKind,
      spec,
      specDigest: r.specDigest,
      createdAt: r.createdAt,
      notAfter: r.notAfter,
      uses: r.uses,
      lastUsedAt: r.lastUsedAt,
      usesInLastHour: hour,
      effective,
      withinMaxDays: effective !== null && r.notAfter - r.createdAt <= ceilings.maxDays * DAY_MS,
      credentialRef: r.credentialRef,
      policyVersion: r.policyVersion,
      allowUnusedSecrets: r.allowUnusedSecrets === 1,
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Uses and skips

/** See the module comment. Inside the caller's transaction. */
export function recordUseInTx(state: UserState, fx: Effects, a: UseArgs): UseResult {
  if (a === null || typeof a !== "object") throw refusal("invalid_request");
  const { standingId, approvalId, ceilings } = a;
  const now = clock(a.now);
  if (!isId(approvalId) || typeof standingId !== "string") throw refusal("invalid_request");
  const sql = state.storage.sql;
  ensureUserSchema(sql);
  // a retried decision of the same approval never counts twice
  if (sql.exec("SELECT 1 FROM standing_use WHERE approvalId = ?", approvalId).toArray().length > 0) throw refusal("invalid_request");
  const r = rowOf(sql, standingId);
  if (r === null || r.revokedAt !== null || r.expiredAt !== null) throw refusal("unavailable");
  const spec = specOfRow(r);
  if (spec === null || !(now < r.notAfter)) throw refusal("unavailable");
  // the store's own backstop of the counters (B2's chooseRow decides; this never lets a use past them)
  const eff = effectiveLimits(spec, ceilings);
  if (r.notAfter - r.createdAt > ceilings.maxDays * DAY_MS) throw refusal("unavailable");
  const notBefore = spec.limits.notBefore;
  if (notBefore !== undefined && now < notBefore) throw refusal("unavailable");
  if (eff.maxUses !== null && r.uses >= eff.maxUses) throw refusal("unavailable");
  if (eff.minIntervalSeconds !== null && r.lastUsedAt !== null && now - r.lastUsedAt < eff.minIntervalSeconds * 1000) throw refusal("unavailable");
  const hour = usesInLastHour(sql, standingId, now);
  if (hour >= eff.usesPerHour || hour > r.uses) throw refusal("unavailable");

  sql.exec("INSERT INTO standing_use (standingId, ts, approvalId) VALUES (?, ?, ?)", standingId, now, approvalId);
  const after = sql
    .exec<Row>("UPDATE standing SET uses = uses + 1, lastUsedAt = ? WHERE standingId = ? AND uses = ? AND revokedAt IS NULL AND expiredAt IS NULL RETURNING *", now, standingId, r.uses)
    .toArray()[0];
  if (after === undefined) throw refusal("unavailable");
  const exhausted = eff.maxUses !== null && after.uses === eff.maxUses;
  if (exhausted) recordLine(state, fx, after, "standing.exhausted", "maxUses", now, { maxUses: eff.maxUses, uses: after.uses });
  return { useNumber: after.uses, usesInLastHour: hour + 1, exhausted };
}

function skipDetail(s: StandingSkip): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (s.value !== undefined) {
    if (!isTime(s.value)) throw refusal("invalid_request");
    out.value = s.value;
  }
  if (s.localTime !== undefined) {
    if (typeof s.localTime !== "string" || !HHMM.test(s.localTime)) throw refusal("invalid_request");
    out.localTime = s.localTime;
  }
  if (s.tz !== undefined) {
    if (typeof s.tz !== "string" || !TZ_NAME.test(s.tz)) throw refusal("invalid_request");
    out.tz = s.tz;
  }
  if (s.nextAllowedAt !== undefined) {
    if (!isTime(s.nextAllowedAt)) throw refusal("invalid_request");
    out.nextAllowedAt = s.nextAllowedAt;
  }
  if (s.why !== undefined) {
    // SR-D14: a fixed word, on the review-unavailable exclusion only
    if (s.reason !== "reviewUnavailable" || typeof s.why !== "string" || !(REVIEW_WHY as readonly string[]).includes(s.why)) throw refusal("invalid_request");
    out.why = s.why;
  }
  return out;
}

/** See the module comment. Inside the caller's transaction. */
export function recordSkipInTx(state: UserState, fx: Effects, s: StandingSkip): boolean {
  if (s === null || typeof s !== "object") throw refusal("invalid_request");
  const limited = s.outcome === "limited" && (LIMIT_REASONS as readonly string[]).includes(s.reason);
  const excluded = s.outcome === "excluded" && (EXCLUSION_REASONS as readonly string[]).includes(s.reason);
  if (!limited && !excluded) throw refusal("invalid_request");
  if (!isTime(s.policyVersion)) throw refusal("invalid_request");
  const now = clock(s.now);
  const detail = skipDetail(s);
  if (typeof s.standingId !== "string") return false;
  const sql = state.storage.sql;
  ensureUserSchema(sql);
  // a revoked or expired row is skipped silently (nit 8)
  const r = sql.exec<Row>("SELECT * FROM standing WHERE standingId = ? AND revokedAt IS NULL AND expiredAt IS NULL AND notAfter > ?", s.standingId, now).toArray()[0];
  if (r === undefined) return false;
  // the zone is the row's own window zone, so no other text reaches the tenant line (nit 9, SA8)
  // a zone that is not the row's own drops both window fields; the line is still written (R1)
  if (detail.tz !== undefined && specOfRow(r)?.limits.window?.tz !== detail.tz) {
    delete detail.tz;
    delete detail.localTime;
  }
  const snapshot = limited ? { limit: s.reason, ...detail } : { reason: s.reason, ...detail };
  const own = { standingId: r.standingId, label: typeof r.label === "string" ? r.label : null, ...snapshot };
  recordLine(state, fx, r, limited ? "standing.limited" : "standing.excluded", s.reason, now, snapshot, s.policyVersion, own);
  return true;
}

// ---------------------------------------------------------------------------
// Ending

function checkRevokedBy(by: unknown): RevokedBy {
  if (typeof by !== "string" || !(REVOKED_BY as readonly string[]).includes(by)) throw refusal("invalid_request");
  return by as RevokedBy;
}

/** See the module comment. Inside the caller's transaction. */
export function revokeInTx(state: UserState, fx: Effects, standingId: string, revokedBy: RevokedBy, now: number): boolean {
  const by = checkRevokedBy(revokedBy);
  const t = clock(now);
  if (typeof standingId !== "string") return false;
  const sql = state.storage.sql;
  ensureUserSchema(sql);
  const r = sql
    .exec<Row>(
      "UPDATE standing SET revokedAt = ?, revokedBy = ? WHERE standingId = ? AND revokedAt IS NULL AND expiredAt IS NULL AND notAfter > ? RETURNING *",
      t,
      by,
      standingId,
      t,
    )
    .toArray()[0];
  if (r === undefined) return false;
  recordLine(state, fx, r, "standing.revoked", by, t, { revokedBy: by, ...(isTime(r.uses) ? { uses: r.uses } : {}) });
  return true;
}

/** See the module comment. Inside the caller's transaction (the device change's own, §4.5). */
export function revokeForDeviceInTx(state: UserState, fx: Effects, deviceId: string, revokedBy: "device" | "device-expired", now: number): number {
  if (revokedBy !== "device" && revokedBy !== "device-expired") throw refusal("invalid_request");
  const t = clock(now);
  const sql = state.storage.sql;
  ensureUserSchema(sql);
  const ids = sql
    .exec<{ standingId: string }>("SELECT standingId FROM standing WHERE deviceId = ? AND revokedAt IS NULL AND expiredAt IS NULL AND notAfter > ? ORDER BY createdAt, standingId", deviceId, t)
    .toArray();
  let n = 0;
  for (const { standingId } of ids) if (revokeInTx(state, fx, standingId, revokedBy, t)) n++;
  return n;
}

/** See the module comment. Inside the caller's transaction. */
export function revokeAllInTx(state: UserState, fx: Effects, revokedBy: RevokedBy, now: number): number {
  const by = checkRevokedBy(revokedBy);
  const t = clock(now);
  const sql = state.storage.sql;
  ensureUserSchema(sql);
  const ids = sql.exec<{ standingId: string }>("SELECT standingId FROM standing WHERE revokedAt IS NULL AND expiredAt IS NULL AND notAfter > ? ORDER BY createdAt, standingId", t).toArray();
  let n = 0;
  for (const { standingId } of ids) if (revokeInTx(state, fx, standingId, by, t)) n++;
  return n;
}

/** The revocation a device's state calls for: none while it is active, else `device-expired` or `device`. */
function deviceEnding(state: UserState, deviceId: string | null, now: number): "device" | "device-expired" | null {
  const d = typeof deviceId === "string" && isDeviceId(deviceId) ? getDevice(state, deviceId) : null;
  if (d === null || d.revokedAt !== null) return "device";
  if (isActive(d, now)) return null;
  return "device-expired";
}

/** The device ids of unrevoked, unexpired device rows. */
function liveDeviceIds(sql: SqlStorage): (string | null)[] {
  return sql
    .exec<{ deviceId: string | null }>("SELECT DISTINCT deviceId FROM standing WHERE callerKind = 'device' AND revokedAt IS NULL AND expiredAt IS NULL ORDER BY deviceId")
    .toArray()
    .map((r) => r.deviceId);
}

/** See the module comment. Inside the caller's transaction. */
export function expireDueInTx(state: UserState, now: number, fx: Effects): number {
  const t = clock(now);
  const sql = state.storage.sql;
  ensureUserSchema(sql);
  // a notAfter that is not an integer (a damaged row) is ended at once too, so it cannot sit live forever (SA-R27)
  const due = sql
    .exec<{ standingId: string }>(
      "SELECT standingId FROM standing WHERE revokedAt IS NULL AND expiredAt IS NULL AND (typeof(notAfter) != 'integer' OR notAfter <= ?) ORDER BY notAfter, standingId",
      t,
    )
    .toArray();
  let expired = 0;
  for (const { standingId } of due) {
    const r = sql.exec<Row>("UPDATE standing SET expiredAt = ? WHERE standingId = ? AND revokedAt IS NULL AND expiredAt IS NULL RETURNING *", t, standingId).toArray()[0];
    if (r === undefined) continue;
    recordLine(state, fx, r, "standing.expired", "expired", t, { notAfter: isTime(r.notAfter) ? r.notAfter : null, ...(isTime(r.uses) ? { uses: r.uses } : {}) });
    expired++;
  }
  return expired;
}

/**
 * SA-R10: a device's expiry is a time, not a transaction; the live rows of a
 * device that expired (`device-expired`), or is revoked or gone (`device`),
 * are revoked here. Inside the caller's transaction; returns how many.
 */
export function sweepDevicesInTx(state: UserState, now: number, fx: Effects): number {
  const t = clock(now);
  const sql = state.storage.sql;
  ensureUserSchema(sql);
  let n = 0;
  for (const deviceId of liveDeviceIds(sql)) {
    const by = deviceEnding(state, deviceId, t);
    if (by === null) continue;
    if (deviceId === null) {
      // a device row without a device id is damaged: revoke each such row
      const ids = sql.exec<{ standingId: string }>("SELECT standingId FROM standing WHERE callerKind = 'device' AND deviceId IS NULL AND revokedAt IS NULL AND expiredAt IS NULL").toArray();
      for (const { standingId } of ids) if (revokeInTx(state, fx, standingId, "device", t)) n++;
    } else {
      n += revokeForDeviceInTx(state, fx, deviceId, by, t);
    }
  }
  return n;
}

/**
 * The alarm's expiry step: `expireDueInTx`, then `sweepDevicesInTx`, each
 * in its own transaction and published, so a sweep fault never rolls back
 * the expiry lines (nit 10). Returns how many rows expired; a sweep fault
 * is thrown after the expiry is committed.
 */
export function expireDue(state: UserState, deps: ServiceDeps = {}): number {
  const fx = effects();
  const n = state.storage.transactionSync(() => expireDueInTx(state, state.now(), fx));
  publish(state, fx, deps);
  const sweepFx = effects();
  state.storage.transactionSync(() => sweepDevicesInTx(state, state.now(), sweepFx));
  publish(state, sweepFx, deps);
  return n;
}

/**
 * After a commit that wrote a standing row: sets the alarm to
 * `nextDeadline(state)` when none is set or the set one is later (an
 * earlier alarm is kept; the alarm handler then reschedules for every
 * store). Done here, not through alarm.ts, which imports this module.
 * Never rejects.
 */
export async function armStandingAlarm(state: UserState): Promise<void> {
  try {
    const next = nextDeadline(state);
    if (next === null) return;
    const current = await state.storage.getAlarm();
    if (current === null || current > next) await state.storage.setAlarm(next);
  } catch {
    // the next transition or alarm reschedules
  }
}

// ---------------------------------------------------------------------------
// Tidy and deadlines

/**
 * Deletes rows 30 days after their revocation or expiry (an unrevoked row
 * only once its `standing.expired` line was written, and counted from that
 * write, which is at or after `notAfter`; so a row whose `notAfter` is not a
 * sane time, which the expiry step ends at once, is tidied too), `standing_use`
 * rows older than 25 h (and those of deleted rows), and expired staged
 * specs. Never a live row, never an audit line. One transaction; returns
 * how many rows were deleted.
 */
export function tidy(storage: DurableObjectStorage, now: number): number {
  const t = clock(now);
  const cutoff = t - STANDING_KEEP_MS;
  return storage.transactionSync(() => {
    const sql = storage.sql;
    ensureUserSchema(sql);
    const gone = sql
      .exec<{ standingId: string }>(
        `DELETE FROM standing
         WHERE (revokedAt IS NOT NULL AND revokedAt <= ?)
            OR (revokedAt IS NULL AND expiredAt IS NOT NULL AND expiredAt <= ?)
         RETURNING standingId`,
        cutoff,
        cutoff,
      )
      .toArray();
    for (const { standingId } of gone) sql.exec("DELETE FROM standing_use WHERE standingId = ?", standingId);
    sql.exec("DELETE FROM standing_use WHERE ts <= ?", t - STANDING_USE_KEEP_MS);
    sql.exec("DELETE FROM standing_begin WHERE expiresAt <= ?", t);
    return gone.length;
  });
}

/** The earliest device change the alarm must act on: a live row's device that expired, expires, or is gone or revoked (now). */
function nextDeviceDeadline(state: UserState): number | null {
  const sql = state.storage.sql;
  let next: number | null = null;
  for (const deviceId of liveDeviceIds(sql)) {
    const d = typeof deviceId === "string" && isDeviceId(deviceId) ? getDevice(state, deviceId) : null;
    const at = d === null || d.revokedAt !== null ? state.now() : d.expiresAt;
    if (isTime(at) && (next === null || at < next)) next = at;
  }
  return next;
}

/**
 * When the alarm next has standing work: the earliest unexpired `notAfter`
 * (a past one stays until its expiry line is written, which clears it), a
 * damaged live row (now), the earliest tidy, and the earliest device
 * expiry or revocation that has live rows. Null when none.
 */
export function nextDeadline(state: UserState): number | null {
  const sql = state.storage.sql;
  ensureUserSchema(sql);
  const all: number[] = [];
  const push = (v: unknown) => {
    if (isTime(v)) all.push(v);
  };
  push(sql.exec<{ m: number | null }>("SELECT MIN(notAfter) AS m FROM standing WHERE revokedAt IS NULL AND expiredAt IS NULL AND typeof(notAfter) = 'integer'").one().m);
  if (sql.exec("SELECT 1 FROM standing WHERE revokedAt IS NULL AND expiredAt IS NULL AND typeof(notAfter) != 'integer' LIMIT 1").toArray().length > 0) push(state.now());
  const ended = sql
    .exec<{ m: number | null }>(
      `SELECT MIN(COALESCE(revokedAt, expiredAt)) AS m
       FROM standing WHERE revokedAt IS NOT NULL OR expiredAt IS NOT NULL`,
    )
    .one().m;
  if (isTime(ended)) push(ended + STANDING_KEEP_MS);
  const use = sql.exec<{ m: number | null }>("SELECT MIN(ts) AS m FROM standing_use").one().m;
  if (isTime(use)) push(use + STANDING_USE_KEEP_MS);
  push(sql.exec<{ m: number | null }>("SELECT MIN(expiresAt) AS m FROM standing_begin").one().m);
  try {
    push(nextDeviceDeadline(state));
  } catch {
    // a device store fault: the other deadlines still count
  }
  return all.length === 0 ? null : Math.min(...all);
}

/** Auto-approved uses per row at or after `since` (Card H's digest), by standing id. */
export function usesSince(sql: SqlStorage, since: number): { standingId: string; uses: number }[] {
  ensureUserSchema(sql);
  return sql
    .exec<{ standingId: string; uses: number }>("SELECT standingId, COUNT(*) AS uses FROM standing_use WHERE ts >= ? GROUP BY standingId ORDER BY standingId", since)
    .toArray()
    .map((r) => ({ standingId: r.standingId, uses: r.uses }));
}

// ---------------------------------------------------------------------------
// RPC

function num(v: unknown): number | null {
  return isTime(v) ? v : null;
}

function listItem(sql: SqlStorage, r: Row, now: number, ceilings: StandingCeilings, policyUnavailable: boolean): StandingListItem {
  const spec = specOfRow(r);
  const effective = spec === null || policyUnavailable ? null : effectiveOrNull(spec, ceilings);
  const maxUses = spec?.limits.maxUses;
  let state: StandingState;
  if (r.revokedAt !== null) state = "revoked";
  else if (spec === null) state = "damaged";
  else if (r.expiredAt !== null || r.notAfter <= now) state = "expired";
  else if (maxUses !== undefined && r.uses >= maxUses) state = "exhausted";
  else if (spec.limits.notBefore !== undefined && now < spec.limits.notBefore) state = "not-yet-active";
  else state = "active";
  return {
    standingId: r.standingId,
    kind: r.kind,
    callerKind: r.callerKind === "device" && r.matcherKind === "sign" ? "sign" : r.callerKind,
    label: typeof r.label === "string" ? r.label : null,
    deviceId: typeof r.deviceId === "string" ? r.deviceId : null,
    deployment: typeof r.deployment === "string" ? r.deployment : null,
    spec: spec === null ? null : (JSON.parse(canonicalSpec(spec)) as unknown),
    specDigest: spec === null ? null : r.specDigest,
    createdAt: num(r.createdAt),
    notAfter: num(r.notAfter),
    notBefore: spec?.limits.notBefore ?? null,
    fromApprovalId: typeof r.fromApprovalId === "string" ? r.fromApprovalId : null,
    uses: num(r.uses),
    lastUsedAt: num(r.lastUsedAt),
    usesInLastHour: usesInLastHour(sql, r.standingId, now),
    effective: effective === null ? null : { ...effective },
    policyUnavailable,
    state,
    revokedAt: num(r.revokedAt),
    revokedBy: typeof r.revokedBy === "string" ? r.revokedBy : null,
    allowUnusedSecrets: r.allowUnusedSecrets === 1,
  };
}

/** Whether `ceilings` are good (`effectiveLimits` accepts them): B1's ceiling bounds (`MAX_DAYS_MAX`, `USES_PER_HOUR_MAX`, `NOTIFY_LEVELS`), never a copy. */
function ceilingsOk(ceilings: StandingCeilings): boolean {
  if (ceilings === null || typeof ceilings !== "object") return false;
  const { maxDays, minNotify, usesPerHour } = ceilings;
  return (
    Number.isSafeInteger(maxDays) && maxDays >= 1 && maxDays <= MAX_DAYS_MAX &&
    Number.isSafeInteger(usesPerHour) && usesPerHour >= 1 && usesPerHour <= USES_PER_HOUR_MAX &&
    (NOTIFY_LEVELS as readonly unknown[]).includes(minNotify)
  );
}

/**
 * `/grants`: every live row and at most `LIST_ENDED_MAX` of the most
 * recently ended ones (nit 13), oldest first. Never throws for bad ceilings
 * (finding 5): every row is listed with `effective: null` and
 * `policyUnavailable: true`, so the owner can still find and revoke it.
 */
export function listStanding(state: UserState, ceilings: StandingCeilings, signCeilings: StandingCeilings | null = null): StandingListItem[] {
  const sql = state.storage.sql;
  ensureUserSchema(sql);
  const now = clock(state.now());
  const policyUnavailable = !ceilingsOk(ceilings);
  // a signing row is listed under SB20's ceilings (`signCeilingsOf`), never the standing section's; none given
  // or bad ones: "policy unavailable" for that row (fail closed)
  const signUnavailable = policyUnavailable || signCeilings === null || !ceilingsOk(signCeilings);
  const live = sql.exec<Row>("SELECT * FROM standing WHERE revokedAt IS NULL AND expiredAt IS NULL").toArray();
  const ended = sql
    .exec<Row>("SELECT * FROM standing WHERE revokedAt IS NOT NULL OR expiredAt IS NOT NULL ORDER BY COALESCE(revokedAt, expiredAt) DESC, standingId LIMIT ?", LIST_ENDED_MAX)
    .toArray();
  const byAge = (a: Row, b: Row) => (a.createdAt < b.createdAt ? -1 : a.createdAt > b.createdAt ? 1 : a.standingId < b.standingId ? -1 : 1);
  return [...live, ...ended]
    .sort(byAge)
    .map((r) => (r.matcherKind === "sign" ? listItem(sql, r, now, signCeilings as StandingCeilings, signUnavailable) : listItem(sql, r, now, ceilings, policyUnavailable)));
}

/** How far back `/grants` looks for an undelivered standing notice (SA-R43). */
export const NOTICE_UNDELIVERED_WINDOW_MS = 86_400_000;

/** SA-R43: a read of the owner's own history only; true when a notice of a use or a digest was not delivered in the last day. */
export function standingNoticeUndelivered(state: UserState): boolean {
  const sql = state.storage.sql;
  ensureUserSchema(sql);
  const since = clock(state.now()) - NOTICE_UNDELIVERED_WINDOW_MS;
  return sql.exec("SELECT 1 FROM history WHERE event = 'standing.notice-undelivered' AND ts > ? LIMIT 1", since).toArray().length > 0;
}

/** Within `max` UTF-16 units and not empty. */
function fits(v: unknown, max: number = FIELD_MAX_UNITS): boolean {
  return typeof v === "string" && v.length >= 1 && v.length <= max;
}

function gitCollectedOf(binding: unknown): boolean {
  if (binding === null || typeof binding !== "object") return false;
  const context = (binding as { context?: unknown }).context;
  return Array.isArray(context) && context.some((c: unknown) => c !== null && typeof c === "object" && (c as { name?: unknown }).name === "git" && (c as { status?: unknown }).status === "collected");
}

/**
 * Whether a timed signing row could match this request (SB17a, SB18): a
 * login signed with the hostbound method, or a git commit or tag with a repo.
 */
function signMatchableOf(sign: StoredSignRequest): boolean {
  if (sign.purpose === "login") return sign.login?.method === HOSTBOUND_METHOD;
  const x = sign.sshsig;
  // SB28a: a hash-only SSHSIG is never offered
  if (x === undefined || x.hashOnly === true) return false;
  return x.namespace === "git" && x.repo !== undefined && (x.git?.kind === "commit" || x.git?.kind === "tag");
}

/** Card F1: what the approval page needs to offer a timed standing approval; null unless this user's pending approval. */
export function standingOffer(state: UserState, approvalId: string): StandingOffer | null {
  if (!isId(approvalId)) return null;
  const sql = state.storage.sql;
  const now = state.now();
  try {
    ensureUserSchema(sql);
    const a = rowById(sql, approvalId);
    if (a === null || a.state !== "pending" || !(now < a.expiresAt) || a.approverUserId !== state.who.userId) return null;
    const sign = a.signRequest;
    if (sign !== undefined) {
      // a signing approval (SB16): its device must be this object's active one
      const deviceId = signDeviceOf(sql, approvalId);
      const d = deviceId === null ? null : getDevice(state, deviceId);
      if (d === null || !isActive(d, now)) return null;
      return {
        callerKind: "sign",
        assurance: d.assurance,
        entryRefs: [sign.entryRef],
        releaseRef: null,
        releaseSet: false,
        gitCollected: false,
        fieldsFit: true,
        signMatchable: signMatchableOf(sign),
        signAlgorithm: sign.algorithm,
        signForwarded: sign.purpose === "login" && sign.login?.forwarded === true,
      };
    }
    const cols = deviceColumnsOf(sql, approvalId);
    if (cols !== null) {
      const d = getDevice(state, cols.deviceId);
      if (d === null || !isActive(d, now)) return null;
      const binding = readDeviceBinding(sql, approvalId) as { cwd?: unknown; program?: unknown } | null;
      const requestLine = (a.display as { requestLine?: unknown }).requestLine;
      return {
        callerKind: "device",
        assurance: d.assurance,
        entryRefs: cols.entries.map((e) => e.ref),
        releaseRef: null,
        releaseSet: false,
        gitCollected: gitCollectedOf(binding),
        fieldsFit: binding !== null && typeof binding === "object" && fits(binding.cwd) && fits(binding.program) && fits(requestLine),
      };
    }
    if (a.deployment === PP_DEPLOYMENT) return null;
    // SR7: a site release set offers its stored entries (every host and ref within the cap), never a single release
    const set = a.siteEntries;
    const releaseRef = set !== undefined ? null : (a.releaseEntry?.ref ?? null);
    return {
      callerKind: "provider",
      assurance: null,
      entryRefs: set !== undefined ? set.map((e) => e.ref) : [],
      releaseRef,
      releaseSet: set !== undefined,
      gitCollected: false,
      fieldsFit:
        fits(a.capability) &&
        fits(a.targetValue) &&
        fits(a.principal, LIMITS.principal) &&
        fits(a.targetKind, LIMITS.targetKind) &&
        (a.category === null || fits(a.category, 64)) &&
        (releaseRef === null || fits(releaseRef)) &&
        (set === undefined || set.every((e) => fits(e.host) && fits(e.ref))),
    };
  } catch {
    // a damaged approval or device row offers nothing (fail closed)
    return null;
  }
}

/** Every method checks the object binding (Q18) first. */
export function standingRpc(state: UserState, deps: ServiceDeps = {}): StandingRpc {
  const guard = async <R>(fn: () => R | Promise<R>): Promise<R> => {
    bindWho(state);
    return fn();
  };
  const revoking = async <R extends number | boolean>(fn: (fx: Effects, now: number) => R): Promise<R> => {
    const fx = effects();
    const out = state.storage.transactionSync(() => fn(fx, clock(state.now())));
    publish(state, fx, deps);
    await armStandingAlarm(state);
    return out;
  };
  return {
    listStanding: (ceilings, signCeilings) => guard(() => listStanding(state, ceilings, signCeilings ?? null)),
    revokeStanding: (standingId) =>
      guard(() => (typeof standingId === "string" && isId(standingId) ? revoking((fx, now) => revokeInTx(state, fx, standingId, "user", now)) : false)),
    revokeAllStanding: () => guard(() => revoking((fx, now) => revokeAllInTx(state, fx, "admin", now))),
    standingOffer: (approvalId) => guard(() => standingOffer(state, approvalId)),
    standingNoticeUndelivered: () => guard(() => standingNoticeUndelivered(state)),
  };
}

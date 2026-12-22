// SPDX-License-Identifier: BUSL-1.1
/**
 * `AUDIT {json}` log lines (§5.9 sink 1, §6 "Audit", G9). This is the only
 * module in the approvals code that writes to the log stream.
 *
 * The line is built from an allow-list: only the fields of `AuditEntry` are
 * read, every id is written as `ref12(id)` under a `*Ref` key, strings are
 * capped, control/format/separator characters are escaped, and `email` appears only when
 * `ALLOW_PII_IN_LOGS` is exactly `"true"`. Displays, reasons, target values,
 * principals and tickets have no field here, so they cannot reach a line;
 * the full entry goes to the tenant audit chain instead (Q17).
 *
 * Formatting never throws: a field of the wrong type is dropped, an unknown
 * event becomes `"unknown"`, a non-finite clock gives `ts: null`. Time is
 * injected by the caller.
 */
import {
  APPROVALS_REFUSAL_CODES,
  DEVICE_HTTP_ERRORS,
  DEVICE_RELEASE_CODES,
  DEVICE_SIGN_CODES,
  SIGN_APPROVALS_REFUSAL_CODES,
  ENROL_REFUSAL_CODES,
  UNAUTHORIZED_REASONS,
  type ApprovalRequest,
  type ApprovalsRefusalCode,
  type ApprovalState,
  type Decision,
  type DeviceHttpError,
  type DeviceReleaseCode,
  type DeviceSignCode,
  type EnrolRefusalCode,
  type ReportOutcomeArgs,
  type SignApprovalsRefusalCode,
  type UnauthorizedReason,
} from "@papers-please/contract";
import type { Env } from "../env";
import { IDENTITY_REFUSALS, type IdentityRefusal } from "../identity/refusal";
import { isTenantSlug } from "../naming";
import type { ErrorCode } from "../util/errors";
import { ref12 } from "../util/lp";

/** The device events (phase 4b D34: the pp device API, refs only): a line for one of them carries only the fields of `DeviceAuditEntry`. */
export const DEVICE_AUDIT_EVENTS = [
  "device.enrolment-started",
  "device.enrolled",
  "device.revoked",
  "device.refused",
  "device.request-refused",
] as const;

/**
 * The standing approval events (plan 2026-12-08 §4.6, S14, Card D1): a line
 * for one of them carries only the fields of `StandingAuditEntry` (refs and
 * fixed values, SA8). The use itself is `approval.approved` with the
 * standing actor.
 */
export const STANDING_AUDIT_EVENTS = [
  "standing.created",
  "standing.limited",
  "standing.excluded",
  "standing.exhausted",
  "standing.expired",
  "standing.revoked",
  // SA-R41 (Card H): a standing notice reached no subscription; `state` is the kind (`use` or `digest`), nothing else (SA8)
  "standing.notice-undelivered",
] as const;

/**
 * The script review events (SR-D21): a review finished (`review.completed`)
 * and an admin read a review's text (`review.admin-read`, SR-D22). A line for
 * one of them carries only the fields of `ReviewAuditEntry` (refs and fixed
 * values); the intent, description, reasons, paths and model output never
 * reach a line.
 */
export const REVIEW_AUDIT_EVENTS = ["review.completed", "review.admin-read"] as const;

export type ReviewAuditEvent = (typeof REVIEW_AUDIT_EVENTS)[number];

/**
 * The browser identity adapter refused a request and the site answered with
 * the adapter's challenge (router step 5). A line for it carries only the
 * fields of `IdentityAuditEntry`: the tenant slug and one fixed reason code.
 * There is no field for the token, a claim, a key id, the path or an error's
 * text.
 */
export const IDENTITY_AUDIT_EVENT = "identity.refused";

/** The codes an `identity.refused` line may carry: the adapter's fixed reasons, or `unspecified` when it gave none. */
export const IDENTITY_LINE_CODES = [...IDENTITY_REFUSALS, "unspecified"] as const;

export type IdentityLineCode = IdentityRefusal | "unspecified";

const IDENTITY_CODES: ReadonlySet<string> = new Set(IDENTITY_LINE_CODES);

const REVIEW_EVENTS: ReadonlySet<string> = new Set(REVIEW_AUDIT_EVENTS);

/** A review's result on a line (SR-D21, spec §7): the accuracy when reviewed, else `not-reviewed` or `out-of-scope`. */
export const REVIEW_LINE_RESULTS = ["matches", "incomplete", "contradicts", "not-reviewed", "out-of-scope"] as const;

export type ReviewLineResult = (typeof REVIEW_LINE_RESULTS)[number];

const REVIEW_RESULTS: ReadonlySet<string> = new Set(REVIEW_LINE_RESULTS);

/**
 * Why a request was `not-reviewed` (spec §5.1, plus `unverified`, SR-D9, and
 * `no-intent`, SR-D12): on a review line, and on a `standing.excluded` line
 * whose state is `reviewUnavailable` (SR-D14). Any other value is dropped.
 */
export const REVIEW_WHY = ["unavailable", "timeout", "refused", "malformed", "too-large", "budget", "disabled", "unverified", "no-intent"] as const;

export type ReviewWhy = (typeof REVIEW_WHY)[number];

const REVIEW_WHYS: ReadonlySet<string> = new Set(REVIEW_WHY);

/**
 * The fixed values a standing line's `state` may take: the kind (created),
 * a limit (`standing.limited`), a policy reason (`standing.excluded`, SA-R2:
 * no tier 3, SA-R12: `unavailable` for a damaged row), a review gate state
 * (`standing.excluded`, SR-D14), `maxUses` (exhausted), `expired`, who
 * revoked (`standing.revoked`), and the kind of an undelivered notice
 * (`standing.notice-undelivered`, SA-R41).
 */
export const STANDING_LINE_STATES = [
  "timed",
  "configured",
  "usesPerHour",
  "maxUses",
  "notBefore",
  "window",
  "minIntervalSeconds",
  "disabled",
  "alwaysAsk",
  "neverEntries",
  "minAssurance",
  "maxDays",
  "unavailable",
  "approverStale",
  "credentialChange",
  // historical: written before #72 (a site release set was excluded, RS12); no longer written, still read
  "releaseSet",
  "expired",
  "user",
  "admin",
  "device",
  "device-expired",
  "deprovisioned",
  "recovered",
  // the kind of an undelivered standing notice (SA-R41)
  "use",
  "digest",
  // SR-D14: the review gate held a matching row back (incomplete or contradicts; dangerous; not reviewed, with its why; no review)
  "reviewMismatch",
  "reviewDangerous",
  "reviewUnavailable",
  "reviewMissing",
] as const;

export type StandingLineState = (typeof STANDING_LINE_STATES)[number];

const STANDING_STATES: ReadonlySet<string> = new Set(STANDING_LINE_STATES);

/** The events of §5.9, plus `approval.refused` (Q12), `push.config-fault` (Q20), `bootstrap.refused` (a wrong bootstrap key, P1-11 N2) and `audit.forward-refused` (Q17: a forwarded outbox row the tenant refused outright was parked, P1-08 B1). */
export const AUDIT_EVENTS = [
  "approval.created",
  "approval.approved",
  "approval.denied",
  "approval.expired",
  "approval.failed",
  "approval.cancelled",
  "approval.refused",
  "grant.redeemed",
  "grant.checked-revoked",
  "grant.revoked",
  "grant.expired",
  "grant.verified-for-release",
  "grant.verify-refused",
  "credential.added",
  "credential.removed",
  "credential.suspended",
  "subscription.added",
  "subscription.removed",
  "ticket.issued",
  "ticket.redeemed",
  "link.created",
  "link.removed",
  "policy.changed",
  "user.deprovisioned",
  "user.role-changed",
  "provider.registry-mismatch",
  "verifier.registry-mismatch",
  // P3-03 (Q28): a GrantVerifierApi call answered { ok: false }; `code` says which check refused it.
  "verifier.refused",
  "limit.hit",
  "push.config-fault",
  "bootstrap.refused",
  "audit.forward-refused",
  // P1-13 (review N3): operator signals with fixed fields only (route-table path or method name, status code).
  "config.invalid",
  "site.error",
  "rpc.refused",
  // a browser request without a valid sign-in (router step 5): tenant slug and a fixed reason code only
  IDENTITY_AUDIT_EVENT,
  ...STANDING_AUDIT_EVENTS,
  // Card G1 (SA-R37): an admin revoked every standing approval of a user; admin actor, target user and count only (SA8)
  "standing.revoked-all",
  ...REVIEW_AUDIT_EVENTS,
  ...DEVICE_AUDIT_EVENTS,
] as const;

export type AuditEvent = (typeof AUDIT_EVENTS)[number];

const EVENTS: ReadonlySet<string> = new Set(AUDIT_EVENTS);

export type DeviceAuditEvent = (typeof DEVICE_AUDIT_EVENTS)[number];

const DEVICE_EVENTS: ReadonlySet<string> = new Set(DEVICE_AUDIT_EVENTS);

export type StandingAuditEvent = (typeof STANDING_AUDIT_EVENTS)[number];

const STANDING_EVENTS: ReadonlySet<string> = new Set(STANDING_AUDIT_EVENTS);

/**
 * Controls (C0, DEL, C1 incl. NEL), format characters (bidi overrides and
 * isolates, LRM/RLM, zero-width, soft hyphen) and the line/paragraph
 * separators. JSON leaves all but C0 raw; a log viewer may break lines on
 * them or reorder what an operator reads, so each is written as `\uXXXX`.
 * Outside JSON strings the serialised line contains none of them.
 */
const UNSAFE_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

function escapeUnsafe(json: string): string {
  // an astral match (tag characters, U+1D173…) is two code units; escape both
  return json.replace(UNSAFE_CHARS, (c) => {
    let out = "";
    for (let i = 0; i < c.length; i++) out += `\\u${c.charCodeAt(i).toString(16).padStart(4, "0")}`;
    return out;
  });
}

/** Maximum UTF-16 length of a string field before it is cut (an ellipsis is appended). */
export const AUDIT_STRING_MAX = 256;

/** Id fields: logged only as `ref12(value)` under the mapped key. */
const ID_FIELDS = {
  userId: "userRef",
  approvalId: "approvalRef",
  grantId: "grantRef",
  credentialId: "credentialRef",
  subscriptionId: "subscriptionRef",
  ticketId: "ticketRef",
  linkId: "linkRef",
  sessionRef: "sessionRef",
  targetKey: "targetRef",
  chainHash: "chainRef",
  standingId: "standingRef",
} as const;

/** Plain string fields: written capped. None of them carries request content. */
const STRING_FIELDS = ["tenant", "provider", "caller", "verifier", "consumer", "capability", "state", "channel", "outcome", "code", "route"] as const;

/** Plain number fields: written when finite. */
const NUMBER_FIELDS = ["tier", "policyVersion", "count"] as const;

/**
 * Why a `GrantVerifierApi` call was `{ ok: false }` (Q28 steps 2–6): the
 * tenant is not served by the verifier, the arguments are invalid, the
 * consumer is not that tenant's registered caller, the principal is not
 * linked, the principal is linked to another user than the one the vault's
 * scope entry pins (`approver`, P3-14), the user object refused the
 * grant, or the release would take the session over its live-hosts cap
 * (`live_hosts`, release sets RS28). Only in the log line; the vault Worker
 * gets exactly `{ ok: false }` (G6), except for `live_hosts`, which it gets
 * as `too_many_live_hosts` with a retry-after (RS26).
 */
export const VERIFIER_REFUSAL_CODES = ["tenant", "invalid", "consumer", "principal", "approver", "grant", "live_hosts"] as const;

export type VerifierRefusalCode = (typeof VERIFIER_REFUSAL_CODES)[number];

/**
 * Why a release request was refused before anything was created (P3-16,
 * Mythos P316 L1 and VG I2): its resolved tier is below the passkey floor,
 * no `VERIFIERS` entry serves the caller's tenant, or a site release set has
 * more entries than the tenant's live-hosts cap, so it could never be
 * released (release sets RS21, CR-PP finding 1). Written under `refusal`
 * only when it is one of these constants.
 */
export const RELEASE_REFUSALS = ["release_tier_floor", "release_not_served", "release_set_over_cap"] as const;

export type ReleaseRefusal = (typeof RELEASE_REFUSALS)[number];

const REFUSALS: ReadonlySet<string> = new Set(RELEASE_REFUSALS);

/**
 * Why a device request was refused by policy (phase 4b D23, D25, D31, D32,
 * D19): an inline interpreter, an entry outside the device's allow-list,
 * too low an assurance, a code-loading `passEnv` name, an unbound context,
 * or a revoked or expired device; for signing (plan P6, D8, D18), signing
 * turned off, an algorithm outside the tenant's list, or a forwarded login
 * the tenant does not allow (too low an assurance is `assurance`); output
 * unmasked where policy does not allow it (`masking`, #77 NM6). Written
 * under `refusal` on a device event only when it is one of these constants.
 */
export const DEVICE_REFUSALS = ["interpreter", "allow_list", "assurance", "pass_env", "context_unbound", "device_inactive", "sign_disabled", "sign_algorithm", "sign_forwarded", "masking"] as const;

export type DeviceRefusal = (typeof DEVICE_REFUSALS)[number];

const DEVICE_REFUSAL_SET: ReadonlySet<string> = new Set(DEVICE_REFUSALS);

/**
 * Why the device handler refused a revision 3 `approvals` body's review
 * material (script-review plan SR-D3, SR-D8; card S1): fixed words only, one
 * per check, written as `reviewRefusal` on a `device.request-refused` line.
 * The wire answer stays `invalid_request`; no path, intent or script text
 * ever goes with it (SR-D34).
 */
export const REVIEW_INGEST_REFUSALS = [
  "review-pairing",
  "review-member",
  "review-not-validated",
  "review-content-hash",
  "review-inline-index",
  "review-program-record",
  "review-argument-record",
  "review-no-script-entry",
  "review-digest-mismatch",
  "review-internal",
] as const;
export type ReviewIngestRefusal = (typeof REVIEW_INGEST_REFUSALS)[number];

const REVIEW_INGEST_REFUSAL_SET: ReadonlySet<string> = new Set(REVIEW_INGEST_REFUSALS);

/** The codes a device line may carry: the contract's wire codes (PROTOCOL §13), nothing else. */
export type DeviceAuditCode = DeviceHttpError | UnauthorizedReason | EnrolRefusalCode | ApprovalsRefusalCode | DeviceReleaseCode | SignApprovalsRefusalCode | DeviceSignCode;

const DEVICE_CODES: ReadonlySet<string> = new Set<string>([
  ...Object.keys(DEVICE_HTTP_ERRORS),
  ...UNAUTHORIZED_REASONS,
  ...ENROL_REFUSAL_CODES,
  ...APPROVALS_REFUSAL_CODES,
  ...DEVICE_RELEASE_CODES,
  ...SIGN_APPROVALS_REFUSAL_CODES,
  ...DEVICE_SIGN_CODES,
]);

/**
 * A device event's entry (phase 4b D34, B7). Refs only: the device as
 * `deviceRef = ref12(deviceId)`, the owner as `userRef`, the tenant slug, a
 * fixed refusal and code, and the HTTP status the device was answered with.
 * There is no field for a public key, a device name, argv, cwd, an entry
 * ref or a value, and the formatter reads no other field of a device entry.
 */
export interface DeviceAuditEntry {
  event: DeviceAuditEvent;
  tenant?: string;
  /** Written only as `deviceRef` (12 hex). */
  deviceId?: string;
  /** Written only as `userRef` (12 hex). */
  userId?: string;
  refusal?: DeviceRefusal;
  code?: DeviceAuditCode;
  /** The HTTP status of the answer, an integer in 100..599. */
  http?: number;
  /** The device API pipeline step that refused (phase 4b D15: 0..11; a §9.3 failure carries the verifier's step). */
  step?: number;
  /** S1, SR-D8: which review-material check refused; written only on `device.request-refused`. */
  reviewRefusal?: ReviewIngestRefusal;
}

/**
 * A standing approval event's entry (§4.6, SA8). Refs only: the standing
 * approval as `standingRef = ref12(standingId)`, the owner as `userRef`,
 * the tenant slug, a fixed `state`, the use count and the policy version.
 * There is no field for a spec, a matcher, a pattern, a path, a request
 * line, an entry ref or a label, and the formatter reads no other field of
 * a standing entry.
 */
export interface StandingAuditEntry {
  event: StandingAuditEvent;
  tenant?: string;
  /** Written only as `userRef` (12 hex). */
  userId?: string;
  /** Written only as `standingRef` (12 hex). */
  standingId?: string;
  state?: StandingLineState;
  /** The row's total uses. */
  count?: number;
  policyVersion?: number;
  /** SR-D14: why the review was unavailable; written only on `standing.excluded` with state `reviewUnavailable`. */
  why?: ReviewWhy;
}

/**
 * A script review event's entry (SR-D21, SR-D22). Refs and fixed values
 * only: the owner as `userRef`, the approval as `approvalRef`, the tenant
 * slug, the result, `dangerous`, `why`, the policy version and the chain
 * anchor. There is no field for the intent, its digest, the description, a
 * reason, a path, a file, the model or the prompt version, and the
 * formatter reads no other field of a review entry.
 */
export interface ReviewAuditEntry {
  event: ReviewAuditEvent;
  tenant?: string;
  /** Written only as `userRef` (12 hex). */
  userId?: string;
  /** Written only as `approvalRef` (12 hex). */
  approvalId?: string;
  result?: ReviewLineResult;
  dangerous?: boolean;
  why?: ReviewWhy;
  policyVersion?: number;
  /** The tenant audit chain's `prevHash` after this row; written only as `chainRef`. */
  chainHash?: string;
}

/** An `identity.refused` entry: the tenant slug and a fixed reason code. The formatter reads no other field of it. */
export interface IdentityAuditEntry {
  event: typeof IDENTITY_AUDIT_EVENT;
  tenant?: string;
  code?: IdentityLineCode;
}

/**
 * A general entry. Its `event` may be a device event (the tenant chain
 * forwards its rows' events as they are, D34); the line for one is then
 * built from the `DeviceAuditEntry` fields alone, and every other field of
 * the entry is ignored. Device call sites use `DeviceAuditEntry`.
 */
export interface AuditEntry {
  event: AuditEvent;
  tenant?: string;
  /** Provider name from `PROVIDERS` (never from the caller's arguments). */
  provider?: string;
  /** Calling deployment name from `PROVIDERS`. */
  caller?: string;
  /** The vault Worker's deployment name from `VERIFIERS` via its props (never from arguments). */
  verifier?: string;
  /** The consumer deployment a release was verified for, from validated `GrantVerifierApi` arguments. */
  consumer?: string;
  capability?: string;
  /** Approval state (contract `ApprovalState`), or a standing line's fixed state (`StandingAuditEntry`). */
  state?: ApprovalState | StandingLineState;
  /** Request channel (contract `ApprovalRequest["channel"]`), or "standing" on an auto-approval's `approval.approved` line (SA-R44). */
  channel?: ApprovalRequest["channel"] | "standing";
  /** A decision's or a reported execution's outcome. */
  outcome?: Decision["outcome"] | ReportOutcomeArgs["outcome"];
  code?: ErrorCode | VerifierRefusalCode;
  /** A fixed release refusal reason (`RELEASE_REFUSALS`); any other value is dropped. */
  refusal?: ReleaseRefusal;
  /** A route-table path or RPC method name (a constant of this Worker, never a request path). */
  route?: string;
  tier?: number;
  policyVersion?: number;
  count?: number;
  userId?: string;
  approvalId?: string;
  grantId?: string;
  credentialId?: string;
  subscriptionId?: string;
  ticketId?: string;
  linkId?: string;
  /** The contract's session ref; re-digested to 12 hex like every id. */
  sessionRef?: string;
  /** The Q10 target key (a digest of the target); written as `targetRef`. */
  targetKey?: string;
  /** The tenant audit chain's `prevHash` after this row (anchors the chain in the log stream); written as `chainRef`. */
  chainHash?: string;
  /** Written only when `ALLOW_PII_IN_LOGS === "true"`. */
  email?: string;
  /** A standing approval's id: on a standing event (`StandingAuditEntry`) or an auto-approval's `approval.approved` line (SA-R44); written only as `standingRef`. */
  standingId?: string;
}

type LogEnv = Pick<Env, "DEPLOYMENT_NAME" | "ALLOW_PII_IN_LOGS">;

/** `s` cut to `AUDIT_STRING_MAX` UTF-16 units (never splitting a surrogate pair) plus "…". */
function cap(s: string): string {
  if (s.length <= AUDIT_STRING_MAX) return s;
  let cut = s.slice(0, AUDIT_STRING_MAX);
  const last = cut.charCodeAt(cut.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut = cut.slice(0, -1);
  return `${cut}…`;
}

/** Lone surrogates, which UTF-8 cannot carry. */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

/** `s` with every lone surrogate replaced by U+FFFD (`String#toWellFormed`, which ES2022 lacks). */
function wellFormed(s: string): string {
  return s.replace(LONE_SURROGATE, "\uFFFD");
}

function str(x: unknown): string | undefined {
  return typeof x === "string" ? cap(wellFormed(x)) : undefined;
}

function isoTs(now: number): string | null {
  return Number.isFinite(now) && Math.abs(now) <= 8.64e15 ? new Date(now).toISOString() : null;
}

/** A device line: only the `DeviceAuditEntry` fields, each checked (D34, B7). */
async function formatDeviceLine(out: Record<string, unknown>, e: Record<string, unknown>, now: number): Promise<string> {
  // a slug or nothing: no free text on a device line (review finding 4)
  if (isTenantSlug(e.tenant)) out.tenant = e.tenant;
  if (typeof e.deviceId === "string") out.deviceRef = await ref12(e.deviceId);
  if (typeof e.userId === "string") out.userRef = await ref12(e.userId);
  if (typeof e.refusal === "string" && DEVICE_REFUSAL_SET.has(e.refusal)) out.refusal = e.refusal;
  if (typeof e.code === "string" && DEVICE_CODES.has(e.code)) out.code = e.code;
  if (Number.isInteger(e.http) && (e.http as number) >= 100 && (e.http as number) <= 599) out.http = e.http;
  if (Number.isInteger(e.step) && (e.step as number) >= 0 && (e.step as number) <= 11) out.step = e.step;
  if (out.event === "device.request-refused" && typeof e.reviewRefusal === "string" && REVIEW_INGEST_REFUSAL_SET.has(e.reviewRefusal)) out.reviewRefusal = e.reviewRefusal;
  out.ts = isoTs(now);
  return `AUDIT ${escapeUnsafe(JSON.stringify(out))}`;
}

/** A standing line: only the `StandingAuditEntry` fields, each checked (§4.6, SA8). */
async function formatStandingLine(out: Record<string, unknown>, e: Record<string, unknown>, now: number): Promise<string> {
  if (isTenantSlug(e.tenant)) out.tenant = e.tenant;
  if (typeof e.userId === "string") out.userRef = await ref12(e.userId);
  if (typeof e.standingId === "string") out.standingRef = await ref12(e.standingId);
  if (typeof e.state === "string" && STANDING_STATES.has(e.state)) out.state = e.state;
  if (Number.isSafeInteger(e.count) && (e.count as number) >= 0) out.count = e.count;
  if (Number.isSafeInteger(e.policyVersion) && (e.policyVersion as number) >= 0) out.policyVersion = e.policyVersion;
  // SR-D14: the why of an unavailable review, on that exclusion only
  if (out.event === "standing.excluded" && out.state === "reviewUnavailable" && typeof e.why === "string" && REVIEW_WHYS.has(e.why)) out.why = e.why;
  out.ts = isoTs(now);
  return `AUDIT ${escapeUnsafe(JSON.stringify(out))}`;
}

/** A review line: only the `ReviewAuditEntry` fields, each checked (SR-D21). */
async function formatReviewLine(out: Record<string, unknown>, e: Record<string, unknown>, now: number): Promise<string> {
  if (isTenantSlug(e.tenant)) out.tenant = e.tenant;
  if (typeof e.userId === "string") out.userRef = await ref12(e.userId);
  if (typeof e.approvalId === "string") out.approvalRef = await ref12(e.approvalId);
  if (typeof e.result === "string" && REVIEW_RESULTS.has(e.result)) out.result = e.result;
  if (typeof e.dangerous === "boolean") out.dangerous = e.dangerous;
  // why only beside a not-reviewed result (ST1 J1): a line never reads `matches` with a why
  if (out.result === "not-reviewed" && typeof e.why === "string" && REVIEW_WHYS.has(e.why)) out.why = e.why;
  if (Number.isSafeInteger(e.policyVersion) && (e.policyVersion as number) >= 0) out.policyVersion = e.policyVersion;
  if (typeof e.chainHash === "string") out.chainRef = await ref12(e.chainHash);
  out.ts = isoTs(now);
  return `AUDIT ${escapeUnsafe(JSON.stringify(out))}`;
}

/** An identity line: only the `IdentityAuditEntry` fields, each checked. */
function formatIdentityLine(out: Record<string, unknown>, e: Record<string, unknown>, now: number): string {
  if (isTenantSlug(e.tenant)) out.tenant = e.tenant;
  if (typeof e.code === "string" && IDENTITY_CODES.has(e.code)) out.code = e.code;
  out.ts = isoTs(now);
  return `AUDIT ${escapeUnsafe(JSON.stringify(out))}`;
}

type AnyAuditEntry = AuditEntry | DeviceAuditEntry | StandingAuditEntry | ReviewAuditEntry | IdentityAuditEntry;

/** The line `auditLine` writes, for tests and for callers that batch. */
export async function formatAuditLine(env: LogEnv, entry: AnyAuditEntry, now: number): Promise<string> {
  const e = (entry ?? {}) as unknown as Record<string, unknown>;
  const out: Record<string, unknown> = {
    deployment: str(env.DEPLOYMENT_NAME) ?? "unknown",
    event: typeof e.event === "string" && EVENTS.has(e.event) ? e.event : "unknown",
  };
  if (typeof e.event === "string" && DEVICE_EVENTS.has(e.event)) return formatDeviceLine(out, e, now);
  if (typeof e.event === "string" && STANDING_EVENTS.has(e.event)) return formatStandingLine(out, e, now);
  if (typeof e.event === "string" && REVIEW_EVENTS.has(e.event)) return formatReviewLine(out, e, now);
  if (e.event === IDENTITY_AUDIT_EVENT) return formatIdentityLine(out, e, now);
  for (const k of STRING_FIELDS) {
    const v = str(e[k]);
    if (v !== undefined) out[k] = v;
  }
  if (typeof e.refusal === "string" && REFUSALS.has(e.refusal)) out.refusal = e.refusal;
  for (const k of NUMBER_FIELDS) {
    const v = e[k];
    if (typeof v === "number" && Number.isFinite(v)) out[k] = v;
  }
  for (const [k, refKey] of Object.entries(ID_FIELDS)) {
    const v = e[k];
    if (typeof v === "string") out[refKey] = await ref12(v);
  }
  if (env.ALLOW_PII_IN_LOGS === "true") {
    const v = str(e.email);
    if (v !== undefined) out.email = v;
  }
  out.ts = isoTs(now);
  return `AUDIT ${escapeUnsafe(JSON.stringify(out))}`;
}

/** Writes one `AUDIT` line for `entry` at time `now` (ms since the epoch). */
export async function auditLine(env: LogEnv, entry: AnyAuditEntry, now: number): Promise<void> {
  console.log(await formatAuditLine(env, entry, now));
}

/** The one log line a standing fault writes (SA1): fixed text, nothing from the request (SA8). */
export const STANDING_FAULT_LOG = "papers-please: standing approval step failed; the request takes the ordinary path";

/** Writes the standing fault's one fixed-text line (`STANDING_FAULT_LOG`); takes nothing, so no request text can reach it. */
export function standingFaultLine(): void {
  console.log(STANDING_FAULT_LOG);
}

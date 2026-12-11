// SPDX-License-Identifier: BUSL-1.1
/**
 * Creating an approval (§2.5, §4.2 `requestApproval`, §4.4, §5.5, §5.6) and
 * the approvals RPC surface of the UserDO.
 *
 * `createApproval(state, input)` takes a request P1-09 has already
 * validated, the terms it resolved from the tenant policy (Q13), the
 * policy's limits, and the approver's directory row. All digests are
 * computed first; then one synchronous transaction decides everything:
 *
 *  1. an open approval with the same stored idempotency key (Q10) and the
 *     same tier and grant is returned as it is: no limit counted, no push
 *     (F4). Another capability or target under that key is
 *     `invalid_request`; other tier or grant terms under a newer policy
 *     version cancel the old approval and the request continues as a new
 *     one (the cancel stands even if that new request is then refused);
 *     other terms under the same policy version are `invalid_request`;
 *  2. T2 without a usable passkey, or no push subscription → `not_enrolled`;
 *  3. a standing decision (below), only for an input with `standing`;
 *  4. `checkCreate` (session lock, cool-down, open approvals, rates) →
 *     the refusal, audited `limit.hit`, with no push (F1, F2);
 *  5. the record is inserted with its `displaySnapshotDigest`, the creation
 *     is counted, and `approval.created` goes to history and the outbox.
 *
 * **Standing approvals** (plan 2026-12-08 §4.1, Card E; S1, S2, S6, S10,
 * S12, S14; SA-R2, SA-R3, SA-R4, SA-R15, SA-R21, SA-R27). The one hook,
 * fed by the optional `standing` input that `provider-logic.ts` and
 * `createDeviceApproval` set; an input without it never auto-approves. It
 * runs inside the same transaction, after the device-active check, the
 * idempotency branch and `not_enrolled`, and only when `checkHeld` (the
 * locks and cool-downs `checkCreate` asks first) answers ok and the user
 * has a usable passkey (SA-R15). Tier 3 never reaches it (SA-R2). The
 * section received is untrusted plain data and is validated again
 * (`resolveStandingPolicy`); one that does not validate is an `unavailable`
 * exclusion (SA-R27). The decision is B2's `chooseRow` alone, over
 * `liveRowsInTx` and the request's facts (never a digest, `sessionRef`,
 * `recipientKey` or a client time). Each request-level exclusion naming a
 * row, each row-level exclusion and each limit skip writes one
 * `standing.excluded` / `standing.limited` line (`recordSkipInTx`), each in
 * its own savepoint: a throw there loses that line only. On a decision, in
 * one savepoint: the approval is inserted and moved to `approved` with
 * `decidedBy = { issuer: "papers-please:standing", subject: standingId,
 * credentialRef: <the row's creating credential> }`, its grant is written
 * by `writeGrant` exactly as a human approval's (the device release
 * binding included), the use is recorded (`recordUseInTx`, which writes
 * `standing.exhausted`), and `approval.created` and `approval.approved`
 * (the standing actor; the standing id, use number, uses in the last hour
 * and effective notify level as its snapshot) go to history and the
 * outbox. Any throw rolls the savepoint back and the request goes on as an
 * ordinary one; so does a `chooseRow` fault. Either writes one fixed-text
 * log line (`STANDING_FAULT_LOG`) and no chain line (SA1, SA8). An
 * auto-approval counts toward no human-facing limit (no `recordCreate`, not
 * open, the expired streak untouched: S12) and sends no approval push; the
 * caller gets today's `pending` with `notified: 0` (S2), and the first read
 * answers `approved`. After the commit, in its own turn, `recordStandingUse`
 * (`standing-notify.ts`, Card H, S7) marks the digest; after the
 * reschedule, `sendStandingUse` sends the `standing-use` notice, at the
 * level E computed; neither throws or changes the decision. `createApprovalDecided` also returns what was
 * auto-approved.
 *
 * A request with `release: { ref, version? }` (§5.10, Q30) also stores its
 * `releaseRef`, the resolved release window and the plain entry in the
 * approval row's release columns (P3-17), written with the record. An idempotent match must carry
 * the same `releaseRef` (or none on both sides), else `invalid_request`;
 * the window is a term like the tier and grant.
 *
 * A device request (phase 4b D7–D9, D35, P4B-09) carries `deviceRelease`:
 * the binding `validateBinding` returned in this isolate, its D32
 * context state and its D65 script state (which must be the binding's own,
 * `scriptStateOf`). Only `createDeviceApproval` builds one, and only with the
 * D9 mapping (`deployment = "pp-device"`, provider `pp`, capability
 * `pp:run`, target `device:<deviceId>`, principal `deviceId`, the PROTOCOL
 * §12 `sessionRef`, tier and minTier 2, grant `once`, no reason, label or
 * category, no plain `release`); any disagreement with the binding is
 * `invalid_request`. The row then also stores, in the D35 columns,
 * `deviceId`, `deviceEntries` (the set `[{name, ref, version?, field}]` in
 * name byte order), `recipientKey`, `contextState` and `scriptState`, and as its release
 * binding the set's `releaseRef` (D8, `releaseSetRefOf`) with the tenant's
 * release window; the binding itself goes to the device binding store
 * (`device/binding-state.ts`) in the same transaction. A device approval's
 * history and outbox rows carry no content (no Display, argv, cwd, device
 * name or ref: B7). An idempotent match must carry the same device columns.
 * The reserved deployment without `deviceRelease`, `deviceRelease` under
 * any other deployment, and either through the `ApprovalsRpc` surface (the
 * `ProviderApi` path) are `invalid_request`, so no other path can write a
 * row a device can redeem (D47).
 *
 * After the commit the alarm is set, and unless the user is stale (§3.6) or
 * pushes are paused (§5.5) the channel's `start` sends the pushes; its
 * count is the result's `notified` (all failing → 0, the approval still
 * exists, §4.4). Tier 3 is refused fail-closed (Q12).
 */
import {
  compareUtf8,
  isDeviceId,
  isValidatedBinding,
  LIMITS,
  PP_CAPABILITY,
  PP_DEPLOYMENT,
  PP_PROVIDER,
  PP_TARGET_KIND,
  releaseSetRefOf,
  requestDigestHex,
  sessionRefOf,
  type Binding,
  type DeviceReleaseEntry,
  type DirectoryUser,
  type GetApprovalResult,
  type GrantSpec,
  type RequestResult,
} from "@papers-please/contract";
import { scriptStateOf, storeDeviceBinding } from "../device/binding-state";
import { CONTEXT_STATES, isScriptState, type ContextState, type ScriptState } from "../device/states";
import { isTenantHost } from "../config/tenants";
import { SitePasskeyChannel } from "../decision/site-passkey";
import { isDigestHex } from "../passkeys/challenge";
import { canonicalJson } from "../util/canonical-json";
import { isTenantSlug } from "../naming";
import { targetKey as targetKeyOf } from "../display/target";
import { chooseRow, type DeviceRequestFacts, type StandingOutcome, type StandingRequest } from "../standing/matcher";
import type { NotifyLevel, StandingCeilings } from "../standing/spec";
import { isRecord } from "../util/record";
import { resolveStandingPolicy, type StandingPolicy, type TenantPolicy, type Terms } from "../tenant/policy";
import { validateRelease, type ValidatedRequest } from "../rpc/validate-request";
import { isWellFormedText } from "../identity/text";
import { refusal } from "../util/errors";
import { isId, newApprovalId } from "../util/ids";
import { ref12, ref12Sync } from "../util/lp";
import { rescheduleAlarm } from "./alarm";
import { recordStandingUse, sendStandingUse } from "./standing-notify";
import {
  cancel,
  deviceColumnsOf,
  displaySnapshotDigestOf,
  effects,
  expireDueInTx,
  findOpenByIdempotency,
  getApproval,
  getForOwner,
  idempotencyKeyOf,
  insertApproval,
  listPending,
  openStats,
  publish,
  recordApprovalEvent,
  setNotified,
  toView,
  transition,
  writeDeviceColumns,
  type ApprovalRelease,
  type ApprovalView,
  type CallerBinding,
  type DeviceColumns,
  type Effects,
  type ServiceDeps,
  type StoredApproval,
} from "./approvals";
import { countUsable, usableCredentialIds } from "./credentials";
import { getDevice, isActive } from "./devices";
import { listGrantUses, listHistory, listHomeHistory, recordEvent, type GrantUseSummary, type HistoryRow, type HomeHistory } from "./history";
import { writeGrant } from "./grants";
import { checkCreate, checkHeld, checkLimits, pushesPaused, recordCreate, type CreateKey, type LimitsPolicy } from "./limits";
import { bindWho } from "./meta";
import type { UserState } from "./state";
import { ONCE_GRANT_MAX_SECONDS, ONCE_GRANT_MIN_SECONDS, onceLifeMsOf, RELEASE_WINDOW_MAX_SECONDS, RELEASE_WINDOW_MIN_SECONDS } from "./grant-terms";
import { releaseRefOf } from "./release";
import { isDamaged, liveRowsInTx, recordSkipInTx, recordUseInTx, STANDING_ISSUER, type DamagedRow, type LiveRow, type StandingRowView, type StandingSkip } from "./standing";
import { listSubscriptions } from "./subscriptions";
import { standingFaultLine } from "../audit/log-line";
import { entryLabelsOf } from "./entry-labels";

export interface CreateApprovalInput {
  request: ValidatedRequest;
  /** From `PROVIDERS` via the binding's props, never from the request (G5). */
  deployment: string;
  provider: string;
  /** `resolveTerms` of the current tenant policy (Q13). */
  terms: Terms;
  /** The tenant policy's `limits` (§5.5, Q13). */
  limits: LimitsPolicy;
  /** The approver's directory row; must be this object's user and active. */
  approver: DirectoryUser;
  /** Whether the approver is stale (§3.6): no push. */
  approverStale: boolean;
  /** The tenant from `TENANTS`. */
  tenant: { slug: string; host: string };
  /** A `pp` device request only (D7): set by `createDeviceApproval`, never by the `ProviderApi` path. */
  deviceRelease?: DeviceReleaseInput;
  /**
   * Standing approvals (SA-R3): the current policy's `standing` section and
   * the terms' `alwaysAsk`, set by both callers. Absent: no standing
   * decision. Plain data from the caller: validated again here.
   */
  standing?: StandingInput;
}

/** What a caller passes for a standing decision (plan 2026-12-08 §4.1, Card E). */
export interface StandingInput {
  /** `resolveStandingPolicy(policy)` at the caller; null when it could not be read there (an `unavailable` exclusion, SA-R27). */
  policy: StandingPolicy | null;
  /** `terms.alwaysAsk`, verbatim: only exactly `false` lets a standing approval decide (SA-R21). */
  alwaysAsk: boolean;
  /** Device requests: the device row's assurance (S10 `minAssurance`). Unread for providers. */
  device?: { assurance: string };
}

/** One auto-approval, for Card H's post-commit push (S7): what was approved, by which row, and the notify level in force. */
export interface StandingAutoApproval {
  approvalId: string;
  standingId: string;
  /** The louder of the row's `notify` and the tenant's `minNotify` (S7). */
  notify: NotifyLevel;
  /** The row's total uses, this one included. */
  useNumber: number;
  /** The row's uses in the last 60 minutes, this one included. */
  usesInLastHour: number;
  /** This use reached the row's `maxUses`. */
  exhausted: boolean;
}

/** The one log line a standing fault writes (SA1): fixed text, nothing from the request (SA8); written by `standingFaultLine` (G9). */
export { STANDING_FAULT_LOG } from "../audit/log-line";

/**
 * The device half of a create input (D7, D8, D32). `deviceId`,
 * `recipientKey` and the release set are the binding's own, so they can
 * never disagree with it.
 */
export interface DeviceReleaseInput {
  /** `validateBinding`'s result in this isolate (D44); anything else is `invalid_request`. */
  binding: Binding;
  /** `contextStateOf(binding)` (D32). */
  contextState: ContextState;
  /** `scriptStateOf(binding)` (D65); anything else is `invalid_request`. */
  scriptState: ScriptState;
}

const HEX16 = /^[0-9a-f]{16}$/;
const TTL_MIN = 30;
const TTL_MAX = 900;

const LONE_SURROGATE = /\p{Cs}/u;

/**
 * Non-empty, bounded and well-formed. A lone surrogate is refused here,
 * whatever P1-09 checked, because the tenant audit chain refuses it and the
 * row would otherwise sit in the outbox (review B1).
 */
const str = isWellFormedText;

/** Every string anywhere in `v` (keys included) is well-formed. */
function wellFormedDeep(v: unknown, depth = 0): boolean {
  if (depth > 8) return false;
  if (typeof v === "string") return !LONE_SURROGATE.test(v);
  if (Array.isArray(v)) return v.every((x) => wellFormedDeep(x, depth + 1));
  if (typeof v === "object" && v !== null) return Object.entries(v).every(([k, x]) => !LONE_SURROGATE.test(k) && wellFormedDeep(x, depth + 1));
  return true;
}

/**
 * Defensive shape checks: anything off is `invalid_request`. Returns whether
 * the request is tier 3 (asked for, or raised by policy): the caller audits
 * that as `approval.refused` and throws `unsupported_tier` (Q12). Every
 * other field is checked first, so the refusal row is itself well-formed.
 */
function check(state: UserState, input: CreateApprovalInput): { tier3: boolean } {
  const r = input?.request;
  if (!r || typeof r !== "object") throw refusal("invalid_request");
  const t = input.terms;
  if (!t || typeof t !== "object") throw refusal("invalid_request");
  const tier3 = r.tier === 3 || (t as { tier: number }).tier === 3;
  const c = r.caller;
  if (!c || !str(c.principal, LIMITS.principal) || typeof c.sessionRef !== "string" || !HEX16.test(c.sessionRef)) throw refusal("invalid_request");
  if (c.clientLabel !== undefined && !str(c.clientLabel, LIMITS.clientLabel)) throw refusal("invalid_request");
  if (!str(r.capability, LIMITS.capability) || !str(r.action, LIMITS.action)) throw refusal("invalid_request");
  if (r.category !== undefined && !str(r.category, 64)) throw refusal("invalid_request");
  if (r.reason !== undefined && (typeof r.reason !== "string" || r.reason.length > LIMITS.reason || LONE_SURROGATE.test(r.reason))) {
    throw refusal("invalid_request");
  }
  if (!r.target || !str(r.target.kind, LIMITS.targetKind) || !str(r.target.value, LIMITS.targetValue)) throw refusal("invalid_request");
  if (!isDigestHex(r.requestDigest) || !isDigestHex(r.displayDigest)) throw refusal("invalid_request");
  if (r.idempotencyKey !== r.requestDigest + r.displayDigest + c.sessionRef) throw refusal("invalid_request");
  if (typeof r.display !== "object" || r.display === null || !wellFormedDeep(r.display)) throw refusal("invalid_request");
  if (!str(input.deployment, 128) || !str(input.provider, 128)) throw refusal("invalid_request");
  const a = input.approver;
  if (!a || a.userId !== state.who.userId || a.status !== "active" || !isId(a.userId)) throw refusal("invalid_request");
  if (typeof input.approverStale !== "boolean") throw refusal("invalid_request");
  const tn = input.tenant;
  if (!tn || !isTenantSlug(tn.slug) || tn.slug !== state.who.tenant || !isTenantHost(tn.host)) {
    throw refusal("invalid_request");
  }
  if (tier3) return { tier3 };
  if ((t.tier !== 1 && t.tier !== 2) || !Number.isSafeInteger(t.policyVersion) || t.policyVersion < 1) throw refusal("invalid_request");
  if (!Number.isSafeInteger(t.approvalTtlSeconds) || t.approvalTtlSeconds < TTL_MIN || t.approvalTtlSeconds > TTL_MAX) throw refusal("invalid_request");
  const o = t.onceGrantSeconds;
  if (!Number.isSafeInteger(o) || o < ONCE_GRANT_MIN_SECONDS || o > ONCE_GRANT_MAX_SECONDS || !(o <= t.releaseWindowSeconds)) throw refusal("invalid_request");
  if (t.grant !== "once" && !(typeof t.grant === "object" && t.grant !== null && Number.isSafeInteger(t.grant.reuseSeconds) && t.grant.reuseSeconds > 0)) {
    throw refusal("invalid_request");
  }
  if (r.channel !== "push") throw refusal("invalid_request");
  if (r.tier !== 1 && r.tier !== 2) throw refusal("invalid_request");
  if (r.minTier !== 1 && r.minTier !== 2) throw refusal("invalid_request");
  if (t.tier < r.minTier) throw refusal("invalid_request"); // policy never lowers below the caller's floor (Q13)
  // D47: the reserved deployment and the device release set travel together, or not at all
  if ((input.deployment === PP_DEPLOYMENT) !== (input.deviceRelease !== undefined)) throw refusal("invalid_request");
  if (input.deviceRelease !== undefined) checkDevice(input);
  if (r.release !== undefined) {
    // the arrival check again (defence in depth): own data `ref`/`version` only, per VAULT_LIMITS
    validateRelease(r.release);
    // credential release is at least passkey (P3-16, Mythos final L1): the resolved tier, as requestApproval checks it
    if (t.tier < 2) throw refusal("invalid_request");
    const w = t.releaseWindowSeconds;
    if (!Number.isSafeInteger(w) || w < RELEASE_WINDOW_MIN_SECONDS || w > RELEASE_WINDOW_MAX_SECONDS) throw refusal("invalid_request");
  }
  return { tier3 };
}

/**
 * The D9 mapping of a device request, against its own binding (the
 * synchronous half; `createApproval` checks `sessionRef` and
 * `requestDigest`, which need digests). Anything off is `invalid_request`.
 */
function checkDevice(input: CreateApprovalInput): void {
  const d = input.deviceRelease;
  if (d === null || typeof d !== "object") throw refusal("invalid_request");
  const b = d.binding;
  if (!isValidatedBinding(b) || !isDeviceId(b.deviceId)) throw refusal("invalid_request");
  if (typeof d.contextState !== "string" || !(CONTEXT_STATES as readonly string[]).includes(d.contextState)) throw refusal("invalid_request");
  // D65: the binding's own script state (scriptStateOf throws invalid_request for an entry pp never sends)
  if (!isScriptState(d.scriptState) || d.scriptState !== scriptStateOf(b)) throw refusal("invalid_request");
  const r = input.request;
  const t = input.terms;
  if (input.deployment !== PP_DEPLOYMENT || input.provider !== PP_PROVIDER || r.capability !== PP_CAPABILITY) throw refusal("invalid_request");
  if (r.target.kind !== PP_TARGET_KIND || r.target.value !== b.deviceId || r.caller.principal !== b.deviceId) throw refusal("invalid_request");
  if (r.caller.clientLabel !== undefined || r.reason !== undefined || r.category !== undefined || r.release !== undefined) throw refusal("invalid_request");
  if (r.tier !== 2 || r.minTier !== 2 || t.tier !== 2 || t.grant !== "once") throw refusal("invalid_request");
  if (r.grant !== "once") throw refusal("invalid_request");
}

/** The release set of a validated binding: `{ name, ref, version?, field }` in name byte order (D8). */
export function deviceEntriesOf(binding: Binding): DeviceReleaseEntry[] {
  return [...binding.env]
    .sort((x, y) => compareUtf8(x.name, y.name))
    .map((e) => (Object.hasOwn(e, "version") ? { name: e.name, ref: e.ref, version: e.version as string, field: e.field } : { name: e.name, ref: e.ref, field: e.field }));
}

/** What a tier-3 refusal is audited with (all server-derived or already checked). */
export interface TierRefusal {
  deployment: string;
  capability: string;
  sessionRef: string;
  provider?: string;
}

/** Tier-3 refusals are recorded (history + tenant audit) at most once per key per this window; AUDIT lines always (P1-09 review S1). */
export const TIER_REFUSAL_WINDOW_MS = 10 * 60_000;

/**
 * Whether a refusal for `(deployment, capability, sessionRef)` at `now` may
 * be recorded: true (and the slot taken) when none was recorded in the last
 * window. Synchronous, inside the caller's transaction; the table is created
 * on every call (no schema memo), and rows past the window are dropped.
 */
function claimRefusalSlot(sql: SqlStorage, a: TierRefusal, now: number): boolean {
  sql.exec("CREATE TABLE IF NOT EXISTS tier_refusal (k TEXT PRIMARY KEY, at INTEGER NOT NULL)");
  sql.exec("DELETE FROM tier_refusal WHERE at <= ?", now - TIER_REFUSAL_WINDOW_MS);
  const k = JSON.stringify([a.deployment, a.capability, a.sessionRef]);
  if (sql.exec("SELECT 1 FROM tier_refusal WHERE k = ?", k).toArray().length > 0) return false;
  sql.exec("INSERT INTO tier_refusal (k, at) VALUES (?, ?)", k, now);
  return true;
}

/**
 * Q12: a request whose effective tier is 3 is refused fail-closed and
 * audited `approval.refused` (history, outbox, `AUDIT` line). Called by
 * `createApproval`, and by P1-09 (through the RPC) when `resolveTerms`
 * throws `unsupported_tier` before the request reaches this object.
 * Coalesced: one recorded row per (deployment, capability, sessionRef) per
 * 10 minutes, so a caller cannot flood history and the tenant chain; every
 * refusal still writes its `AUDIT` line.
 */
export function recordTierRefusal(state: UserState, a: TierRefusal, deps: ServiceDeps = {}): void {
  if (!str(a?.deployment, 128) || !str(a.capability, LIMITS.capability) || typeof a.sessionRef !== "string" || !HEX16.test(a.sessionRef)) {
    throw refusal("invalid_request");
  }
  if (a.provider !== undefined && !str(a.provider, 128)) throw refusal("invalid_request");
  const fx = effects();
  state.storage.transactionSync(() => {
    const now = state.now();
    if (claimRefusalSlot(state.storage.sql, a, now)) {
      recordEvent(state.storage.sql, {
        event: "approval.refused",
        ts: now,
        deployment: a.deployment,
        capability: a.capability,
        sessionRef: a.sessionRef,
        tier: 3,
        state: "unsupported_tier",
      });
      fx.recorded++;
    }
    fx.lines.push({
      event: "approval.refused",
      tenant: state.who.tenant,
      userId: state.who.userId,
      caller: a.deployment,
      capability: a.capability,
      sessionRef: a.sessionRef,
      tier: 3,
      code: "unsupported_tier",
      ...(a.provider !== undefined ? { provider: a.provider } : {}),
    });
  });
  publish(state, fx, deps);
}

type Decided =
  | { kind: "existing"; rec: StoredApproval }
  | { kind: "created"; rec: StoredApproval }
  | { kind: "standing"; rec: StoredApproval; use: StandingAutoApproval }
  | { kind: "refused"; result: RequestResult }
  | { kind: "device_inactive" };

/** `createApprovalFor`'s extra answer: the device of a device request is no longer active (revoked or expired) when the row would be inserted. */
export type DeviceInactive = { status: "device_inactive" };

/** Creates an approval (see the module comment). A device whose row became inactive meanwhile is `unavailable` here (nothing inserted). */
export async function createApproval(state: UserState, input: CreateApprovalInput, deps: ServiceDeps = {}): Promise<RequestResult> {
  const r = await createApprovalFor(state, input, deps);
  if (r.status === "device_inactive") throw refusal("unavailable");
  return r;
}

/**
 * `createApproval`, plus `device_inactive` for a device request whose own
 * device row is revoked or expired inside the insert transaction (D33: a
 * create racing a revoke inserts nothing and sends no push).
 */
export async function createApprovalFor(state: UserState, input: CreateApprovalInput, deps: ServiceDeps = {}): Promise<RequestResult | DeviceInactive> {
  return (await createApprovalDecided(state, input, deps)).result;
}

/**
 * `createApprovalFor`, plus what a standing approval auto-approved
 * (`autoApproved`, null when the request took the ordinary path): the seam
 * for Card H's post-commit push.
 */
export async function createApprovalDecided(
  state: UserState,
  input: CreateApprovalInput,
  deps: ServiceDeps = {},
): Promise<{ result: RequestResult | DeviceInactive; autoApproved: StandingAutoApproval | null }> {
  const done = (result: RequestResult | DeviceInactive) => ({ result, autoApproved: null });
  if (check(state, input).tier3) {
    recordTierRefusal(
      state,
      { deployment: input.deployment, capability: input.request.capability, sessionRef: input.request.caller.sessionRef, provider: input.provider },
      deps,
    );
    throw refusal("unsupported_tier");
  }
  const { request: r, terms } = input;
  const now = state.now();
  const approvalId = newApprovalId();
  const grantSpec: GrantSpec = terms.grant === "once" ? { mode: "once" } : { mode: "reusable", reuseSeconds: terms.grant.reuseSeconds };
  const expiresAt = now + terms.approvalTtlSeconds * 1000;
  const clientLabel = r.caller.clientLabel ?? null;
  const reason = r.reason ?? null;
  const [approvalRef, idempotencyKey, targetKey, releaseRef] = await Promise.all([
    ref12(approvalId),
    idempotencyKeyOf({ deployment: input.deployment, principal: r.caller.principal, requestDigest: r.requestDigest, displayDigest: r.displayDigest, sessionRef: r.caller.sessionRef }),
    targetKeyOf({ kind: r.target.kind, value: r.target.value }),
    r.release === undefined ? null : releaseRefOf(r.release.ref, r.release.version),
  ]);
  const device = await deviceReleaseOf(input);
  const ref = device?.releaseRef ?? releaseRef;
  const release: ApprovalRelease | null = ref === null ? null : { releaseRef: ref, windowMs: terms.releaseWindowSeconds * 1000 };
  const displaySnapshotDigest = await displaySnapshotDigestOf({
    displayDigest: r.displayDigest,
    tenant: state.who.tenant,
    deployment: input.deployment,
    provider: input.provider,
    capability: r.capability,
    targetKind: r.target.kind,
    targetValue: r.target.value,
    sessionRef: r.caller.sessionRef,
    clientLabel,
    reason,
    tier: terms.tier,
    grantSpec,
    createdAt: now,
    expiresAt,
  });
  // SA-R31: a standing decision always mints a `once` grant, and its record says so (grant spec and snapshot digest agree)
  const onceSnapshotDigest =
    input.standing !== undefined && grantSpec.mode !== "once"
      ? await displaySnapshotDigestOf({
          displayDigest: r.displayDigest,
          tenant: state.who.tenant,
          deployment: input.deployment,
          provider: input.provider,
          capability: r.capability,
          targetKind: r.target.kind,
          targetValue: r.target.value,
          sessionRef: r.caller.sessionRef,
          clientLabel,
          reason,
          tier: terms.tier,
          grantSpec: { mode: "once" },
          createdAt: now,
          expiresAt,
        })
      : null;
  const rec: StoredApproval = {
    approvalId,
    approvalRef,
    approverUserId: state.who.userId,
    idempotencyKey,
    deployment: input.deployment,
    provider: input.provider,
    capability: r.capability,
    category: r.category ?? null,
    targetKind: r.target.kind,
    targetValue: r.target.value,
    targetKey,
    sessionRef: r.caller.sessionRef,
    principal: r.caller.principal,
    clientLabel,
    display: r.display,
    action: r.action,
    reason,
    requestDigest: r.requestDigest,
    displayDigest: r.displayDigest,
    tier: terms.tier,
    minTier: r.minTier,
    policyVersion: terms.policyVersion,
    grantSpec,
    channel: "push",
    state: "pending",
    createdAt: now,
    expiresAt,
    decidedAt: null,
    decidedBy: null,
    displaySnapshotDigest,
    notified: 0,
    policy: { limits: { ...input.limits }, onceGrantSeconds: terms.onceGrantSeconds },
    // a device approval's release binding is its set's releaseRef (D8); its entries live in deviceEntries, not here
    ...(release !== null ? { release } : {}),
    // the plain entry goes with the release, for the approval page only (Mythos final I1); insertApproval checks both
    ...(r.release !== undefined ? { releaseEntry: r.release.version === undefined ? { ref: r.release.ref } : { ref: r.release.ref, version: r.release.version } } : {}),
  };

  const fx = effects();
  const sql = state.storage.sql;
  const decided = state.storage.transactionSync((): Decided => {
    // the clock as it is now, after the awaits above (review N5); createdAt/expiresAt stay as digested
    const now = Math.max(state.now(), rec.createdAt);
    if (now >= rec.expiresAt) throw refusal("unavailable");
    if (device !== null) {
      // the device row in this transaction, with its clock: a revoke that ran during the awaits above wins (D33)
      const row = getDevice(state, device.columns.deviceId);
      if (row === null || !isActive(row, now)) return { kind: "device_inactive" };
    }
    expireDueInTx(state, now, fx);
    const open = findOpenByIdempotency(sql, idempotencyKey, now);
    if (open !== null) {
      // the Q10 key covers the caller's digests and session only; the rest must match too (review N2)
      if (open.capability !== rec.capability || open.targetKey !== rec.targetKey) throw refusal("invalid_request");
      // the same device part, or none on both sides (D7)
      if (!sameDevice(deviceColumnsOf(sql, open.approvalId), device)) throw refusal("invalid_request");
      // the same entry, or no release on both sides (Q30); the caller's digests should already cover it
      const openRelease = open.release;
      if ((openRelease?.releaseRef ?? null) !== (release?.releaseRef ?? null)) throw refusal("invalid_request");
      // the open approval's once life as its grant would get it (legacy rule for one created before item 107, L2)
      const sameOnceLife = onceLifeMsOf(open.policy.onceGrantSeconds, openRelease?.windowMs) === terms.onceGrantSeconds * 1000;
      if (sameTerms(open, rec) && openRelease?.windowMs === release?.windowMs && sameOnceLife) {
        return { kind: "existing", rec: open };
      }
      // Different terms under the same key under the same policy: the caller changed its own
      // ask (tier, minTier, grant offer) without changing its digests. Refused (review F1).
      if (open.policyVersion === rec.policyVersion) throw refusal("invalid_request");
      // The policy changed since: never hand back the old approval under stale (possibly
      // lower) terms. Cancel it (it can no longer be decided) and create the request afresh
      // under the current terms (code review 3). By design the cancel stands even if the
      // fresh request is then refused below (not_enrolled, a limit): rolling it back would
      // leave a stale-terms approval approvable (review F2).
      if (transition(sql, open.approvalId, "cancelled", now)) {
        recordApprovalEvent(sql, state.who, { ...open, state: "cancelled", decidedAt: now }, "cancelled", now, fx, { detail: "policy-changed" });
      }
    }
    if ((terms.tier === 2 && countUsable(state) === 0) || listSubscriptions(state).length === 0) {
      return { kind: "refused", result: { status: "not_enrolled", enrolUrl: `https://${input.tenant.host}/enrol` } };
    }
    // standing approvals (Card E): after every check above, and only when no lock or cool-down holds the request (SA-R15).
    // Its skip lines are written only for a request that is decided or passes checkCreate (rev-e finding 5).
    // An idempotent retry of an auto-approved request is not an open approval: it is a new request and, when a row
    // decides it again, a second counted use (as a retry after a human approval is a second approval; backlog B-SA5).
    let skips: StandingSkip[] = [];
    if (input.standing !== undefined) {
      // the limits the ordinary path would refuse are refused here too, before any decision (rev-e finding 7)
      checkLimits(input.limits);
      const onceRec: StoredApproval = onceSnapshotDigest === null ? rec : { ...rec, grantSpec: { mode: "once" }, displaySnapshotDigest: onceSnapshotDigest };
      const step = standingStepInTx(state, input, onceRec, device, now, fx);
      if (step.auto !== null) return { kind: "standing", rec: step.auto.rec, use: step.auto.use };
      skips = step.skips;
    }
    const stats = openStats(sql, now);
    const limit = checkCreate(
      state.storage,
      {
        deployment: input.deployment,
        sessionRef: rec.sessionRef,
        capability: rec.capability,
        targetKey,
        // a device request is held back by its device's denials too, whatever recipient key it picked (D64)
        ...(device !== null ? { device: { deviceId: device.columns.deviceId, refs: device.columns.entries.map((e) => e.ref) } } : {}),
        openApprovals: stats.count,
        ...(stats.nextExpiresAt !== null ? { openNextExpiresAt: stats.nextExpiresAt } : {}),
      },
      input.limits,
      now,
    );
    if (!limit.ok) {
      recordEvent(sql, {
        event: "limit.hit",
        ts: now,
        deployment: input.deployment,
        capability: rec.capability,
        targetKey,
        sessionRef: rec.sessionRef,
        tier: terms.tier,
        policyVersion: terms.policyVersion,
        state: limit.status,
      });
      fx.recorded++;
      fx.lines.push({ event: "limit.hit", tenant: state.who.tenant, userId: state.who.userId, provider: input.provider, caller: input.deployment, capability: rec.capability, sessionRef: rec.sessionRef, tier: terms.tier });
      return { kind: "refused", result: { status: limit.status, retryAfterSeconds: limit.retryAfterSeconds } };
    }
    writeSkipsInTx(state, skips, fx);
    insertApproval(sql, rec);
    if (device !== null) {
      writeDeviceColumns(sql, rec.approvalId, device.columns);
      storeDeviceBinding(sql, rec.approvalId, device.binding);
    }
    recordCreate(state.storage, { deployment: input.deployment }, now);
    // a device approval's Display is request text (argv, cwd, device name, refs): never in history or the chain (B7)
    recordApprovalEvent(sql, state.who, rec, "pending", now, fx, { withContent: device === null });
    return { kind: "created", rec };
  });
  publish(state, fx, deps);

  if (decided.kind === "device_inactive") return done({ status: "device_inactive" });
  if (decided.kind === "refused") return done(decided.result);
  if (decided.kind === "existing") return done(pendingResult(decided.rec, input.tenant.host));
  if (decided.kind === "standing") {
    // S7 (Card H): the digest mark, synchronously in the commit's turn. Nothing may be awaited before this line,
    // and it comes before the reschedule so the alarm's deadline includes the digest. Never throws.
    const sendPush = recordStandingUse(state, decided.use);
    // after the commit, never inside it: every deadline (the grant, the use row and the standing rows included, alarm.ts) as after any create
    try {
      await rescheduleAlarm(state);
    } catch {
      // the next call or alarm reschedules
    }
    // then the one `standing-use` push, as the ordinary path sends after its reschedule; never throws, never changes the decision
    if (sendPush) await sendStandingUse(state, decided.use.approvalId, input.tenant.host, deps);
    // S2: today's pending shape, `notified: 0` whatever the standing notice sent
    return { result: pendingResult({ ...decided.rec, notified: 0 }, input.tenant.host), autoApproved: decided.use };
  }

  try {
    await rescheduleAlarm(state);
  } catch {
    // reads and decisions check expiry themselves; the next call reschedules
  }
  let notified = 0;
  if (!input.approverStale && !pushesPaused(state.storage, state.now())) {
    const channel = new SitePasskeyChannel({
      state,
      host: input.tenant.host,
      ...(deps.fetch !== undefined ? { fetch: deps.fetch } : {}),
      ...(deps.auditPort !== undefined ? { auditPort: deps.auditPort } : {}),
    });
    try {
      notified = (await channel.start(toView(rec), input.approver)).notified;
    } catch {
      notified = 0;
    }
    try {
      setNotified(sql, approvalId, notified);
    } catch {
      // the count is informational
    }
  }
  return done(pendingResult({ ...rec, notified }, input.tenant.host));
}

interface DeviceRelease {
  columns: DeviceColumns;
  releaseRef: string;
  binding: Binding;
}

// ---------------------------------------------------------------------------
// Standing approvals at use (plan 2026-12-08 §4.1, Card E)

/** A policy that validates as nothing: `exclusionOf` answers `unavailable` and `chooseRow` decides nothing (SA-R27). */
const UNREADABLE_POLICY = Object.freeze({}) as unknown as StandingPolicy;

/** A `datetime-local` value (`time.ts` `localValue`); group 1 is its time of day. */
const LOCAL_TIME = /^\d{4}-\d{2}-\d{2}T(\d{2}:\d{2})$/;

/** Writes the fault's one fixed-text line (SA1, SA8). Never throws. */
function standingFault(): void {
  try {
    standingFaultLine();
  } catch {
    // nothing else to do
  }
}

/** The received section validated again (S6), or `UNREADABLE_POLICY`. */
function standingPolicyOf(p: unknown): StandingPolicy {
  if (!isRecord(p)) return UNREADABLE_POLICY;
  try {
    return resolveStandingPolicy({ standing: p } as unknown as TenantPolicy);
  } catch {
    return UNREADABLE_POLICY;
  }
}

/**
 * The facts `chooseRow` matches (§3.2, §3.3): the validated binding and the
 * Display's `requestLine` for a device; the server-derived deployment and the
 * request's fields for a provider (`category` and `release` only when present).
 */
function standingFactsOf(input: CreateApprovalInput, device: DeviceRelease | null): StandingRequest {
  const r = input.request;
  if (device !== null) {
    const b = device.binding;
    return {
      callerKind: "device",
      deviceId: b.deviceId,
      cwd: b.cwd,
      program: b.program,
      requestLine: (r.display as { requestLine?: string }).requestLine as string,
      env: b.env,
      passEnv: b.passEnv,
      context: b.context as DeviceRequestFacts["context"],
    };
  }
  return {
    callerKind: "provider",
    deployment: input.deployment,
    principal: r.caller.principal,
    capability: r.capability,
    ...(r.category !== undefined ? { category: r.category } : {}),
    targetKind: r.target.kind,
    targetValue: r.target.value,
    ...(r.release !== undefined ? { release: r.release.version === undefined ? { ref: r.release.ref } : { ref: r.release.ref, version: r.release.version } } : {}),
  };
}

/** Moves a committed savepoint's effects into the request's. */
function mergeEffects(into: Effects, from: Effects): void {
  into.changed.push(...from.changed);
  into.lines.push(...from.lines);
  into.recorded += from.recorded;
}

/** The skip lines of `outcome` (SA-R4, SA-R12, SA-R27): one per row named. */
function skipsOf(outcome: StandingOutcome, policy: StandingPolicy, now: number, policyVersion: number): StandingSkip[] {
  const skips: StandingSkip[] = [];
  const base = { now, policyVersion };
  const ex = outcome.excluded;
  if (ex !== null && ex.standingId !== null) skips.push({ ...base, outcome: "excluded", reason: ex.reason, standingId: ex.standingId });
  for (const r of outcome.rowExcluded) {
    const maxDays: unknown = policy.maxDays;
    skips.push({ ...base, outcome: "excluded", reason: r.reason, standingId: r.standingId, ...(r.reason === "maxDays" && Number.isSafeInteger(maxDays) ? { value: maxDays as number } : {}) });
  }
  for (const l of outcome.limited) {
    const s = { ...base, outcome: "limited" as const, standingId: l.standingId };
    switch (l.limit) {
      case "notBefore":
        skips.push({ ...s, reason: "notBefore", value: l.notBefore });
        break;
      case "window": {
        // B2 gives the local date and time (`YYYY-MM-DDTHH:MM`); the line keeps the time of day in the row's zone (§4.6)
        const hhmm = typeof l.local === "string" ? LOCAL_TIME.exec(l.local)?.[1] : undefined;
        skips.push({ ...s, reason: "window", ...(hhmm !== undefined ? { localTime: hhmm } : {}), ...(l.tz !== null ? { tz: l.tz } : {}) });
        break;
      }
      case "maxUses":
        skips.push({ ...s, reason: "maxUses", value: l.maxUses });
        break;
      case "usesPerHour":
        skips.push({ ...s, reason: "usesPerHour", value: l.usesPerHour });
        break;
      case "minIntervalSeconds":
        skips.push({ ...s, reason: "minIntervalSeconds", value: l.minIntervalSeconds, nextAllowedAt: l.nextAllowedAt });
        break;
    }
  }
  return skips;
}

/** Writes `skips`, each in its own savepoint: a throw loses that line only (SA1). */
function writeSkipsInTx(state: UserState, skips: readonly StandingSkip[], fx: Effects): void {
  for (const skip of skips) {
    const local = effects();
    try {
      state.storage.transactionSync(() => recordSkipInTx(state, local, skip));
      mergeEffects(fx, local);
    } catch {
      // the line is lost; the request goes on as an ordinary one (SA1)
    }
  }
}

/**
 * Inside the create transaction: the standing decision for this request, or
 * null (the ordinary path follows). Never throws: any fault is null with one
 * fixed-text log line (SA1).
 */
function standingStepInTx(
  state: UserState,
  input: CreateApprovalInput,
  rec: StoredApproval,
  device: DeviceRelease | null,
  now: number,
  fx: Effects,
): { auto: { rec: StoredApproval; use: StandingAutoApproval } | null; skips: StandingSkip[] } {
  const none = { auto: null, skips: [] };
  try {
    const st: unknown = input.standing;
    if (!isRecord(st)) {
      standingFault();
      return none;
    }
    // SA-R15: a lock or cool-down answers as today, from checkCreate below
    const key: CreateKey = {
      deployment: input.deployment,
      sessionRef: rec.sessionRef,
      capability: rec.capability,
      targetKey: rec.targetKey,
      ...(device !== null ? { device: { deviceId: device.columns.deviceId, refs: device.columns.entries.map((e) => e.ref) } } : {}),
    };
    if (!checkHeld(state.storage, key, now).ok) return none;
    // SA-R15: no usable passkey (a §5.8 compromise signal, or a deprovisioned user) is never decided, at any tier
    if (countUsable(state) === 0) return none;

    const policy = standingPolicyOf(st.policy);
    const sql = state.storage.sql;
    // SA-R29: a row decides only while the passkey that created it is stored and not suspended; any other row is
    // passed as damaged, so it decides nothing and is audited `unavailable` (SA-R12), and a later row may still decide
    const usableRefs = new Set(usableCredentialIds(state).map((id) => ref12Sync(id)));
    const rows = liveRowsInTx(sql, device !== null ? "device" : "provider", now, policy as unknown as StandingCeilings).map(
      (x): StandingRowView => (isDamaged(x) || usableRefs.has(x.credentialRef) ? x : damagedOf(x)),
    );
    // the device row's assurance, read in this transaction (rev-e finding 8); never the input's
    const assurance = device !== null ? getDevice(state, device.columns.deviceId)?.assurance : undefined;
    // request-level exclusions E computes itself: a stale owner (SA-R30), then a credential change (SA-R32)
    const preExclusion = input.approverStale === true ? "approverStale" : input.request.category === "credential_change" ? "credentialChange" : undefined;
    const outcome = chooseRow({
      rows,
      request: standingFactsOf(input, device),
      now,
      policy,
      alwaysAsk: st.alwaysAsk,
      ...(device !== null ? { assurance } : {}),
      ...(preExclusion !== undefined ? { preExclusion } : {}),
    });
    if (outcome.fault) {
      standingFault();
      return none;
    }
    const skips = skipsOf(outcome, policy, now, rec.policyVersion);
    const chosen = outcome.chosen;
    if (chosen === null) return { auto: null, skips };
    const row = rows.find((x): x is LiveRow => x.standingId === chosen.standingId && !isDamaged(x));
    if (row === undefined) {
      standingFault();
      return { auto: null, skips };
    }
    const local = effects();
    let decided: { rec: StoredApproval; use: StandingAutoApproval };
    try {
      decided = state.storage.transactionSync(() => decideInTx(state, local, rec, device, row, chosen.limits.notify, policy, now));
    } catch {
      standingFault();
      return { auto: null, skips };
    }
    mergeEffects(fx, local);
    // decided: the skips of earlier rows are written now (S14)
    writeSkipsInTx(state, skips, fx);
    return { auto: decided, skips: [] };
  } catch {
    standingFault();
    return none;
  }
}

/** `row` as one that decides nothing (SA-R29): `chooseRow` reports it `unavailable`. */
function damagedOf(row: LiveRow): DamagedRow {
  return {
    standingId: row.standingId,
    callerKind: row.callerKind,
    damaged: true,
    createdAt: row.createdAt,
    notAfter: row.notAfter,
    uses: row.uses,
    usesInLastHour: row.usesInLastHour,
    lastUsedAt: row.lastUsedAt,
  };
}

/**
 * The decision (S1), in its own savepoint: insert, approve with the standing
 * actor, the grant through `writeGrant`, the use, and the history and outbox
 * rows. Any throw rolls all of it back.
 */
function decideInTx(
  state: UserState,
  fx: Effects,
  rec: StoredApproval,
  device: DeviceRelease | null,
  row: LiveRow,
  notify: NotifyLevel,
  policy: StandingPolicy,
  now: number,
): { rec: StoredApproval; use: StandingAutoApproval } {
  const sql = state.storage.sql;
  // SA-R31: the record must say once, as the grant will (never a grant that disagrees with its record)
  if (rec.grantSpec.mode !== "once") throw refusal("unavailable");
  insertApproval(sql, rec);
  if (device !== null) {
    writeDeviceColumns(sql, rec.approvalId, device.columns);
    storeDeviceBinding(sql, rec.approvalId, device.binding);
  }
  // the created event as the ordinary path writes it (B7: no content for a device approval)
  recordApprovalEvent(sql, state.who, rec, "pending", now, fx, { withContent: device === null });
  const decidedBy = { issuer: STANDING_ISSUER, subject: row.standingId, credentialRef: row.credentialRef };
  if (!transition(sql, rec.approvalId, "approved", now, decidedBy)) throw refusal("unavailable");
  // the grant exactly as applyDecision writes it (decide-service.ts), so redeem and release are unchanged
  const release = rec.release;
  writeGrant(state.storage, {
    approvalId: rec.approvalId,
    approvalRef: rec.approvalRef,
    deployment: rec.deployment,
    principal: rec.principal,
    sessionRef: rec.sessionRef,
    capability: rec.capability,
    targetKey: rec.targetKey,
    requestDigest: rec.requestDigest,
    displayDigest: rec.displayDigest,
    // SA-R31: always once (the caller passes a record narrowed to once), so every operation is a counted use
    grant: "once",
    approvedAt: now,
    onceLifeMs: onceLifeMsOf(rec.policy.onceGrantSeconds, release?.windowMs),
    ...(release !== undefined ? { release: { releaseRef: release.releaseRef, windowMs: release.windowMs } } : {}),
  });
  const used = recordUseInTx(state, fx, { standingId: row.standingId, approvalId: rec.approvalId, now, ceilings: policy as unknown as StandingCeilings });
  const approved: StoredApproval = { ...rec, state: "approved", decidedAt: now, decidedBy };
  const use: StandingAutoApproval = {
    approvalId: rec.approvalId,
    standingId: row.standingId,
    notify,
    useNumber: used.useNumber,
    usesInLastHour: used.usesInLastHour,
    exhausted: used.exhausted,
  };
  recordStandingApproved(state, approved, now, fx, use);
  return { rec: approved, use };
}

/**
 * `approval.approved` for an auto-approval: the fields `recordApprovalEvent`
 * writes for a human decision, the standing actor (S1), and as its snapshot
 * the §4.6 summary (standing id, use number, uses in the last hour, notify
 * level): ids and numbers only, no request text (SA8). The AUDIT line
 * carries the use number as `count`.
 */
function recordStandingApproved(state: UserState, a: StoredApproval, now: number, fx: Effects, use: StandingAutoApproval): void {
  const by = a.decidedBy!;
  recordEvent(state.storage.sql, {
    event: "approval.approved",
    ts: now,
    approvalId: a.approvalId,
    approvalRef: a.approvalRef,
    deployment: a.deployment,
    capability: a.capability,
    targetKey: a.targetKey,
    sessionRef: a.sessionRef,
    tier: a.tier,
    policyVersion: a.policyVersion,
    state: "approved",
    actor: { issuer: by.issuer, subject: by.subject, ...(by.credentialRef !== null ? { credentialRef: by.credentialRef } : {}) },
    displaySnapshot: { standingId: use.standingId, useNumber: use.useNumber, usesInLastHour: use.usesInLastHour, notify: use.notify },
  });
  fx.recorded++;
  fx.changed.push(a.approvalId);
  fx.lines.push({
    event: "approval.approved",
    tenant: state.who.tenant,
    userId: state.who.userId,
    provider: a.provider,
    caller: a.deployment,
    capability: a.capability,
    state: "approved",
    // SA-R44: decided by a standing approval, not a human push approval; the row is named by ref only
    channel: "standing",
    tier: a.tier,
    policyVersion: a.policyVersion,
    approvalId: a.approvalId,
    sessionRef: a.sessionRef,
    targetKey: a.targetKey,
    standingId: use.standingId,
    outcome: "approved",
    count: use.useNumber,
  });
}

/**
 * The device part of `input` (null for a plain request), with the digest
 * checks `check` cannot make synchronously: `sessionRef` is PROTOCOL §12's
 * for the binding's device and recipient key, and `requestDigest` is the
 * binding's (§6.2). Anything off is `invalid_request`.
 */
async function deviceReleaseOf(input: CreateApprovalInput): Promise<DeviceRelease | null> {
  const d = input.deviceRelease;
  if (d === undefined) return null;
  const b = d.binding;
  const r = input.request;
  let sessionRef: string;
  let digest: string;
  let releaseRef: string;
  const entries = deviceEntriesOf(b);
  try {
    [sessionRef, digest, releaseRef] = await Promise.all([sessionRefOf(b.deviceId, b.recipientKey), requestDigestHex(b), releaseSetRefOf(entries)]);
  } catch {
    throw refusal("invalid_request");
  }
  if (r.caller.sessionRef !== sessionRef || r.requestDigest !== digest) throw refusal("invalid_request");
  return { columns: { deviceId: b.deviceId, entries, recipientKey: b.recipientKey, contextState: d.contextState, scriptState: d.scriptState }, releaseRef, binding: b };
}

/** Whether a stored device part equals the new request's (both absent counts as equal). */
function sameDevice(open: DeviceColumns | null, device: DeviceRelease | null): boolean {
  if (open === null || device === null) return open === null && device === null;
  const c = device.columns;
  return (
    open.deviceId === c.deviceId &&
    open.recipientKey === c.recipientKey &&
    open.contextState === c.contextState &&
    open.scriptState === c.scriptState &&
    JSON.stringify(open.entries) === JSON.stringify(c.entries)
  );
}

/** Whether an open approval found by idempotency key was created under the same tier and grant as `rec`. */
function sameTerms(open: StoredApproval, rec: StoredApproval): boolean {
  return open.tier === rec.tier && canonicalJson(open.grantSpec) === canonicalJson(rec.grantSpec);
}

function pendingResult(rec: StoredApproval, host: string): RequestResult {
  return {
    status: "pending",
    approvalId: rec.approvalId,
    action: rec.action,
    expiresAt: new Date(rec.expiresAt).toISOString(),
    tier: rec.tier,
    url: `https://${host}/r/${rec.approvalId}`,
    notified: rec.notified,
  };
}

// ---------------------------------------------------------------------------
// RPC surface (P1-13 delegates one line per method)

export type CallerApprovalArgs = CallerBinding & { approvalId: string };

/**
 * One released entry as the owner's view shows it: the stored entry, plus the
 * vault's last-reported title for its ref (approval redesign §2.1 #2), or null
 * when none was reported. The label is display-only: nothing that decides or
 * verifies reads it (C8).
 */
export type OwnerViewEntry = DeviceReleaseEntry & { label: string | null };

/**
 * SA-R45: which of the owner's standing approvals decided an auto-approved
 * approval. The label is the owner's own (the standing row, null once the row
 * is gone); the use number comes from the owner's own `approval.approved`
 * history line (null when it cannot be read). Owner-only, display-only.
 */
export interface StandingDecisionView {
  label: string | null;
  useNumber: number | null;
}

/** The owner's view of an approval; a device approval's also carries its release set, context state and script state (P4B-13, D65). */
export type OwnerApprovalView = ApprovalView & {
  device?: { contextState: ContextState; scriptState: ScriptState; entries: OwnerViewEntry[] };
  /** Present only when the decision's issuer is the standing issuer (SA-R45). */
  standingDecision?: StandingDecisionView;
};

/** SA-R45: the label and use number for an approval decided by standing row `standingId`; nulls for anything unreadable, never a throw. */
function standingDecisionOf(sql: SqlStorage, approvalId: string, standingId: string): StandingDecisionView {
  let label: string | null = null;
  let useNumber: number | null = null;
  try {
    const r = sql.exec<{ label: string | null }>("SELECT label FROM standing WHERE standingId = ?", standingId).toArray()[0];
    if (r !== undefined && typeof r.label === "string") label = r.label;
  } catch {
    label = null;
  }
  try {
    const h = sql.exec<{ entry: string }>("SELECT entry FROM history WHERE approvalId = ? AND event = 'approval.approved' ORDER BY seq LIMIT 1", approvalId).toArray()[0];
    const snap = h === undefined ? undefined : (JSON.parse(h.entry) as { displaySnapshot?: { standingId?: unknown; useNumber?: unknown } }).displaySnapshot;
    if (snap !== undefined && snap.standingId === standingId && Number.isSafeInteger(snap.useNumber) && (snap.useNumber as number) > 0) useNumber = snap.useNumber as number;
  } catch {
    useNumber = null;
  }
  return { label, useNumber };
}

/** `toView(rec)`, plus the device part of a device approval (read from its D35 columns). */
export function ownerViewOf(sql: SqlStorage, rec: StoredApproval): OwnerApprovalView {
  const view: OwnerApprovalView = toView(rec);
  const d = deviceColumnsOf(sql, rec.approvalId);
  if (d !== null) {
    // display-only: the vault's last-reported title per ref, or null (C8: nothing that decides reads it)
    const labels = entryLabelsOf(sql, d.entries.map((e) => e.ref));
    view.device = { contextState: d.contextState, scriptState: d.scriptState, entries: d.entries.map((e) => ({ ...e, label: labels.get(e.ref) ?? null })) };
  }
  if (rec.decidedBy?.issuer === STANDING_ISSUER) view.standingDecision = standingDecisionOf(sql, rec.approvalId, rec.decidedBy.subject);
  return view;
}

export interface ApprovalsRpc {
  createApproval(input: CreateApprovalInput): Promise<RequestResult>;
  /** §4.2 `getApproval` for the caller's own binding; long-polls up to 25 s. */
  getApproval(a: CallerApprovalArgs & { waitMs?: number }): Promise<GetApprovalResult>;
  /** §4.2 `cancelApproval`: the creator session only. */
  cancelApproval(a: CallerApprovalArgs): Promise<{ status: ApprovalRecordState | "not_found" }>;
  /** The owner's open approvals (site `/`). */
  listPending(): Promise<ApprovalView[]>;
  /** The owner's view of one approval (site `/r/<id>`); null when unknown. A device approval's carries `device`. */
  viewApproval(approvalId: string): Promise<OwnerApprovalView | null>;
  /** The owner's own history, newest first; `{ grantUses: false }` leaves grant uses out. */
  listHistory(limit?: number, opts?: { grantUses?: boolean }): Promise<HistoryRow[]>;
  /** The owner's grant uses grouped per grant, most recently used first. */
  listGrantUses(limit?: number): Promise<GrantUseSummary[]>;
  /** Site `/`: the history without grant uses (at most `limit`) and the grant-use summaries, in one call. */
  listHomeHistory(limit?: number): Promise<HomeHistory>;
  /** Q12: P1-09 calls this when `resolveTerms` refuses with `unsupported_tier`, then throws it. */
  recordTierRefusal(a: TierRefusal): Promise<void>;
}

type ApprovalRecordState = StoredApproval["state"];

/** Every method checks the object binding (Q18) first. */
export function approvalsRpc(state: UserState, deps: ServiceDeps = {}): ApprovalsRpc {
  const guard = async <R>(fn: () => R | Promise<R>): Promise<R> => {
    bindWho(state);
    return fn();
  };
  return {
    // the ProviderApi path: never a device request (only createDeviceApproval builds one, D47)
    createApproval: (input) =>
      guard(() => {
        if (input === null || typeof input !== "object" || input.deviceRelease !== undefined || input.deployment === PP_DEPLOYMENT) {
          throw refusal("invalid_request");
        }
        return createApproval(state, input, deps);
      }),
    getApproval: (a) => guard(() => getApproval(state, a, deps)),
    cancelApproval: (a) => guard(() => cancel(state, a, deps)),
    listPending: () => guard(() => listPending(state, deps).map((rec) => toView(rec))),
    viewApproval: (id) =>
      guard(() => {
        const rec = getForOwner(state, id, deps);
        return rec === null ? null : ownerViewOf(state.storage.sql, rec);
      }),
    listHistory: (limit, opts) => guard(() => listHistory(state, limit, opts)),
    listGrantUses: (limit) => guard(() => listGrantUses(state, limit)),
    listHomeHistory: (limit) => guard(() => listHomeHistory(state, limit)),
    recordTierRefusal: (a) => guard(() => recordTierRefusal(state, a, deps)),
  };
}

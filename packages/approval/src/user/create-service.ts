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
 * A site release set (`releases`, #70; RS4, RS8, RS12, RS22) is checked
 * again here (`validateReleases`: target kind `site`, the entries, the
 * public-suffix site, one Display item per host), and only as a `once`
 * grant at tier 2 with a valid release window; `release` with `releases`,
 * and a `site` target without `releases`, are `invalid_request`. Its
 * `releaseRef` is the set ref (`siteReleaseSetRefOf` of the site and the
 * entries) with the single release's window, and the entries are stored in
 * `siteEntries`; the idempotent match compares the `releaseRef`, so a
 * changed set under the same key is refused. A set is one request for every
 * limit and cool-down. A standing approval decides one only when its spec
 * names exactly that set (`releases`, #72 SR3); the facts it is matched on
 * are the record's own (`standingFactsOf`: target and `siteEntries`, never
 * the input's `releases`), and a record whose stored set and target kind
 * disagree decides nothing (SR6). Both grant writers pass the release hosts
 * (`grantReleaseOf`, decide-service.ts) for the live-hosts cap, and a set is
 * one use of a standing row.
 *
 * A device request (phase 4b D7–D9, D35, P4B-09) carries `deviceRelease`:
 * the binding `validateBinding` returned in this isolate, its D32
 * context state and its D65 script state (which must be the binding's own,
 * `scriptStateOf`). Only `createDeviceApproval` builds one, and only with the
 * D9 mapping (`deployment = "pp-device"`, provider `pp`, capability
 * `pp:run`, target `device:<deviceId>`, principal `deviceId`, the PROTOCOL
 * §12 `sessionRef`, tier and minTier 2, grant `once`, a reason exactly when
 * the binding carries an intent and equal to it (script-review SR-D2), no label or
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
 * A signing request (`pp ssh-agent`, plan SB7, SB16) carries `signRequest`:
 * the requesting device, the facts `checkSignRequest` derived in this isolate,
 * the request's public key blob and, when the Display carries one, the vault
 * title stored for its `(entryRef, fingerprint)` (`keyLabel`, a usable label,
 * display-only). Only `createSignApproval`
 * (sign-service.ts) builds one, with the SB16 mapping (`pp-device`,
 * provider `pp`, capability `pp:ssh-sign`, target `ssh-sign:<key
 * fingerprint>`, principal the device, tier and minTier 2, grant `once`, no
 * reason, label, category or release), and the `sessionRef` of the request
 * (`signSessionRefOf`); any disagreement is `invalid_request`. The row
 * stores the facts in `signRequest` and the device in `deviceId` (no other
 * D35 column), and its history and outbox rows carry no content (B7: the
 * user name, repo path and git details are the requester's). It is held
 * back by its device's lock as a device request is. Its standing step reads
 * only `sign` rows, matches the facts the record stored (`standingFactsOf`),
 * and runs under the SB20 ceilings: the standing section's `maxDays` and
 * `minNotify` with the sign section's `usesPerHour` (`standing.sign`). An
 * idempotent match must carry the same facts and device.
 *
 * **Script review** (plan 2026-12-19 SR-D12 to SR-D15, SR-D28, SR-D39,
 * SR-D41; card S3; `review-runner.ts`). Before the transaction the review
 * plan is prepared from the request alone (`prepareReview`, with the
 * `reviewPolicy` both callers pass, validated again; null fails closed:
 * review off, gate on). Inside it, when a standing row would decide a
 * request the review covers (or the row says `review: "always"`) and the
 * gate is on (`review.standingGate`), the row is held: the request is
 * inserted as an ordinary pending approval (after `checkCreate`, stored
 * `once`), its review row names the row (`standingHold`), and no push is
 * sent; a request the review cannot run for (a revision 1/2 body, disabled,
 * unbound, over budget, unverified, too large) excludes the row now
 * (`standing.excluded` with the SR-D14 state) and is pushed with the fixed
 * `review-fallback` title. With the gate off the row decides as before and
 * the review still runs (path `standing-decided`). The review row is
 * written before the created event (so no event of a reviewed approval
 * carries its reason), in its own savepoint; after the commit the reviewer
 * is called in `waitUntil`. A held approval is resolved by the completion
 * (`resolveHeldInTx`): it decides only on a clean `matches`, else it falls
 * back to a person.
 *
 * After the commit the alarm is set, and unless the user is stale (§3.6) or
 * pushes are paused (§5.5) the channel's `start` sends the pushes; its
 * count is the result's `notified` (all failing → 0, the approval still
 * exists, §4.4). Tier 3 is refused fail-closed (Q12).
 */
import {
  compareUtf8,
  isCheckedSignFacts,
  isDeviceId,
  isUnmasked,
  intentOf,
  isValidatedBinding,
  LIMITS,
  PP_CAPABILITY,
  PP_DEPLOYMENT,
  PP_PROVIDER,
  PP_SIGN_CAPABILITY,
  PP_TARGET_KIND,
  releaseSetRefOf,
  requestDigestHex,
  sessionRefOf,
  SITE_TARGET_KIND,
  siteReleaseSetRefOf,
  SSH_SIGN_TARGET_KIND,
  type Binding,
  type DeviceReleaseEntry,
  type DirectoryUser,
  type GetApprovalResult,
  type GitMessage,
  type GrantSpec,
  type RequestResult,
  type SignFacts,
  type SiteReleaseEntry,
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
import { validateRelease, validateReleases, type ValidatedRequest } from "../rpc/validate-request";
import type { PreExclusion } from "../standing/exclusion";
import { isWellFormedText } from "../identity/text";
import { refusal } from "../util/errors";
import { isId, newApprovalId } from "../util/ids";
import { lp, ref12, ref12Sync, sha256Hex } from "../util/lp";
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
  narrowToOnceInTx,
  openStats,
  publish,
  recordApprovalEvent,
  rowById,
  setNotified,
  signDeviceOf,
  toView,
  transition,
  writeDeviceColumns,
  writeSignDevice,
  writeSignMessage,
  type ApprovalRelease,
  type ApprovalView,
  type CallerBinding,
  type DeviceColumns,
  type Effects,
  type ServiceDeps,
  type StoredApproval,
  type StoredSignRequest,
} from "./approvals";
import { countUsable, usableCredentialIds } from "./credentials";
import { getDevice, isActive } from "./devices";
import { listGrantUses, listHistory, listHomeHistory, recordEvent, type GrantUseSummary, type HistoryRow, type HomeHistory } from "./history";
import { writeGrant } from "./grants";
import { grantReleaseOf } from "./decide-service";
import { checkCreate, checkHeld, checkLimits, pushesPaused, recordCreate, type CreateKey, type LimitsPolicy } from "./limits";
import { bindWho } from "./meta";
import type { UserState } from "./state";
import type { DeviceReviewInput } from "../review/types";
import { ONCE_GRANT_MAX_SECONDS, ONCE_GRANT_MIN_SECONDS, onceLifeMsOf, RELEASE_WINDOW_MAX_SECONDS, RELEASE_WINDOW_MIN_SECONDS } from "./grant-terms";
import { releaseRefOf } from "./release";
import { isDamaged, liveRowsInTx, recordSkipInTx, recordUseInTx, STANDING_ISSUER, type DamagedRow, type LiveRow, type StandingRowView, type StandingSkip } from "./standing";
import { listSubscriptions } from "./subscriptions";
import { createNotifier } from "../push/vapid";
import { tenantBySlug } from "../config/tenants";
import type { ReviewPolicy } from "../tenant/policy";
import { completeReviewInTx, readReview, reviewFactsOf, type ReviewPath } from "./review-store";
import {
  callReviewer,
  gateAtCreateInTx,
  holdKey,
  ownerReviewOf,
  prepareReview,
  recordCompletedInTx,
  writeReviewInTx,
  type GateState,
  type OwnerReviewView,
  type PendingCall,
  type ReviewPlan,
} from "./review-runner";
import type { ReviewWhy } from "../audit/log-line";
import { standingFaultLine } from "../audit/log-line";
import { entryLabelsOf, isUsableLabel } from "./entry-labels";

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
  /** A `pp` signing request only (SB16): set by `createSignApproval`, never by the `ProviderApi` path. */
  signRequest?: SignRequestInput;
  /**
   * Standing approvals (SA-R3): the current policy's `standing` section and
   * the terms' `alwaysAsk`, set by both callers. Absent: no standing
   * decision. Plain data from the caller: validated again here.
   */
  standing?: StandingInput;
  /**
   * Script review (plan 2026-12-19 SR-D3, SR-D10; card S1): set by
   * `createDeviceApproval` only, the trigger's verdict and, for a revision 3
   * body, the review material checked in that isolate. Plain data. Only with
   * `deviceRelease` (anything else is `invalid_request`).
   */
  review?: DeviceReviewInput;
  /**
   * Script review (SR-D13, SR-D25; card S3): the tenant's `review` section,
   * set by both callers (`resolveReviewPolicy` there), validated again here.
   * Null: the caller could not read it, which fails closed (review off and
   * the standing gate on: no row decides a request unattended). Absent: the
   * defaults (off).
   */
  reviewPolicy?: ReviewPolicy | null;
}

/** What a caller passes for a standing decision (plan 2026-12-08 §4.1, Card E). */
export interface StandingInput {
  /** `resolveStandingPolicy(policy)` at the caller; null when it could not be read there (an `unavailable` exclusion, SA-R27). */
  policy: StandingPolicy | null;
  /** `terms.alwaysAsk`, verbatim: only exactly `false` lets a standing approval decide (SA-R21). */
  alwaysAsk: boolean;
  /** Device requests: the device row's assurance (S10 `minAssurance`). Unread for providers. */
  device?: { assurance: string };
  /**
   * Signing requests (SB20): the sign section's `usesPerHour`, the rate
   * ceiling of a signing row in place of the standing section's. Required
   * with `signRequest`; read for nothing else.
   */
  sign?: { usesPerHour: number };
}

/** The signing half of a create input (SB16): set only by `createSignApproval`. */
export interface SignRequestInput {
  /** The requesting device (the verified `keyid`). */
  deviceId: string;
  /** `checkSignRequest`'s facts in this isolate (anything else is `invalid_request`). */
  facts: SignFacts;
  /** The request's public key blob, as it carried it (canonical base64url). */
  publicKey: string;
  /**
   * The vault title stored for the request's own `(entryRef, fingerprint)`
   * (`signKeyLabelOf`), when the Display's `key` fact carries it; stored as
   * `signRequest.keyLabel`. Display-only (C8). Must be a usable label, and
   * the exact string passed to `buildSignDisplay` for this request's Display
   * (`createSignApproval`, the only setter, uses one variable for both).
   */
  keyLabel?: string;
  /**
   * A git signing request's commit or tag message (`gitMessageText`,
   * SR-D24, SR-D35), written to `approval.signMessage` and its columns in
   * the insert transaction (`writeSignMessage`). Display-only: never in the
   * stored facts. Absent or null for every other signing request.
   */
  signMessage?: GitMessage | null;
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
/**
 * What `check` read once, synchronously: the target, a set's fresh entry copies (`validateReleases`) and a
 * single release's fresh copy (`validateRelease`), so the release ref, the stored entries, the stored entry and
 * the stored target all come from one read, whatever the caller does with its objects across the awaits that
 * follow (rev-rs08 F1, SEC F1 of #72).
 */
interface Checked {
  tier3: boolean;
  target: { kind: string; value: string };
  releases?: SiteReleaseEntry[];
  release?: { ref: string; version?: string };
}

function check(state: UserState, input: CreateApprovalInput): Checked {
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
  const target = { kind: r.target.kind, value: r.target.value };
  if (tier3) return { tier3, target };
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
  // D47: the reserved deployment and a device part (a release set or a sign request, never both) travel together, or not at all
  if (input.deviceRelease !== undefined && input.signRequest !== undefined) throw refusal("invalid_request");
  if ((input.deployment === PP_DEPLOYMENT) !== (input.deviceRelease !== undefined || input.signRequest !== undefined)) throw refusal("invalid_request");
  // S1 review note 2: device review material rides only with a device release request
  if (input.review !== undefined && input.deviceRelease === undefined) throw refusal("invalid_request");
  if (input.deviceRelease !== undefined) checkDevice(input);
  if (input.signRequest !== undefined) checkSign(input);
  // a site release set (RS8): never with a plain release, and a `site` target always carries one
  const isSet = r.releases !== undefined || target.kind === SITE_TARGET_KIND;
  let releases: SiteReleaseEntry[] | undefined;
  if (isSet) {
    if (r.release !== undefined || r.releases === undefined) throw refusal("invalid_request");
    // the arrival check again (defence in depth): kind `site`, the entries, the public-suffix site, the Display items
    releases = validateReleases(r.releases, target, r.display);
    // one `once` grant releases the bound set (RS8): never a reusable one
    if (r.grant !== "once" || t.grant !== "once") throw refusal("invalid_request");
  }
  let release: { ref: string; version?: string } | undefined;
  if (r.release !== undefined) {
    // the arrival check again (defence in depth): own data `ref`/`version` only, per VAULT_LIMITS; a fresh copy
    release = validateRelease(r.release);
  }
  if (release !== undefined || isSet) {
    // credential release is at least passkey (P3-16, Mythos final L1): the resolved tier, as requestApproval checks it
    if (t.tier < 2) throw refusal("invalid_request");
    const w = t.releaseWindowSeconds;
    if (!Number.isSafeInteger(w) || w < RELEASE_WINDOW_MIN_SECONDS || w > RELEASE_WINDOW_MAX_SECONDS) throw refusal("invalid_request");
  }
  return { tier3, target, ...(releases !== undefined ? { releases } : {}), ...(release !== undefined ? { release } : {}) };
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
  if (r.caller.clientLabel !== undefined || r.category !== undefined || r.release !== undefined || r.releases !== undefined) throw refusal("invalid_request");
  // SR-D2: a device request's reason is exactly its binding's own intent, and present when the binding has one
  if (r.reason !== intentOf(b)) throw refusal("invalid_request");
  if (r.tier !== 2 || r.minTier !== 2 || t.tier !== 2 || t.grant !== "once") throw refusal("invalid_request");
  if (r.grant !== "once") throw refusal("invalid_request");
}

/**
 * The SB16 mapping of a signing request, against its own facts (the
 * synchronous half; `createApproval` checks `sessionRef`). Anything off is
 * `invalid_request`.
 */
function checkSign(input: CreateApprovalInput): void {
  const g = input.signRequest;
  if (g === null || typeof g !== "object") throw refusal("invalid_request");
  if (!isCheckedSignFacts(g.facts) || typeof g.deviceId !== "string" || !isDeviceId(g.deviceId) || typeof g.publicKey !== "string") throw refusal("invalid_request");
  if (Object.hasOwn(g, "keyLabel") && !isUsableLabel(g.keyLabel)) throw refusal("invalid_request");
  const r = input.request;
  const t = input.terms;
  if (input.deployment !== PP_DEPLOYMENT || input.provider !== PP_PROVIDER || r.capability !== PP_SIGN_CAPABILITY) throw refusal("invalid_request");
  if (r.target.kind !== SSH_SIGN_TARGET_KIND || r.target.value !== g.facts.key.fingerprint || r.caller.principal !== g.deviceId) throw refusal("invalid_request");
  if (r.caller.clientLabel !== undefined || r.reason !== undefined || r.category !== undefined || r.release !== undefined || r.releases !== undefined) throw refusal("invalid_request");
  if (r.tier !== 2 || r.minTier !== 2 || t.tier !== 2 || t.grant !== "once" || r.grant !== "once") throw refusal("invalid_request");
  const st = input.standing;
  if (st !== undefined && (st.sign === undefined || !Number.isSafeInteger(st.sign.usesPerHour))) throw refusal("invalid_request");
}

/**
 * What a signing approval stores (SB16, SB16a), built from the facts
 * `checkSignRequest` derived: fresh plain values, the repo's `origin` only
 * when the request had one, never `data`, the message or a signature. A
 * hash-only SSHSIG (SB28a) stores its namespace, hash algorithm, full hash,
 * hops and whether it was forwarded.
 */
export function storedSignRequestOf(facts: SignFacts, publicKey: string, keyLabel?: string): StoredSignRequest {
  const key = (k: { fingerprint: string; type: string }) => ({ fingerprint: k.fingerprint, type: k.type });
  const base = {
    entryRef: facts.entryRef,
    ...(facts.entryVersion !== undefined ? { entryVersion: facts.entryVersion } : {}),
    publicKey,
    key: key(facts.key),
    algorithm: facts.algorithm,
    ...(keyLabel !== undefined ? { keyLabel } : {}),
  };
  if (facts.purpose === "login") {
    const l = facts.login;
    return { ...base, purpose: "login", login: { user: l.user, method: l.method, destination: key(l.destination), hops: l.hops.map(key), forwarded: l.forwarded } };
  }
  const x = facts.sshsig;
  if (x.hashOnly === true) {
    // SB28a: what the blob and the binds say, nothing more
    return { ...base, purpose: "sshsig", sshsig: { hashOnly: true, namespace: x.namespace, hashAlgorithm: x.hashAlgorithm, hash: x.hash, hops: x.hops.map(key), forwarded: x.forwarded } };
  }
  const repo = x.repo === undefined ? undefined : x.repo.origin === undefined ? { root: x.repo.root } : { root: x.repo.root, origin: x.repo.origin };
  const git = x.git === null ? null : x.git.kind === "commit" ? { kind: "commit" as const, author: x.git.author, firstLine: x.git.firstLine, parents: [...x.git.parents] } : { kind: "tag" as const, tagName: x.git.tagName, object: x.git.object };
  return { ...base, purpose: "sshsig", sshsig: { namespace: x.namespace, hashAlgorithm: x.hashAlgorithm, messageDigest: x.messageDigest, ...(repo !== undefined ? { repo } : {}), git } };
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
  const checked = check(state, input);
  if (checked.tier3) {
    recordTierRefusal(
      state,
      { deployment: input.deployment, capability: input.request.capability, sessionRef: input.request.caller.sessionRef, provider: input.provider },
      deps,
    );
    throw refusal("unsupported_tier");
  }
  const { request: r, terms } = input;
  // one read of the target, the set's entries and the single release, taken in check() before any await (rev-rs08 F1)
  const { target, releases, release: single } = checked;
  const now = state.now();
  const approvalId = newApprovalId();
  const grantSpec: GrantSpec = terms.grant === "once" ? { mode: "once" } : { mode: "reusable", reuseSeconds: terms.grant.reuseSeconds };
  const expiresAt = now + terms.approvalTtlSeconds * 1000;
  const clientLabel = r.caller.clientLabel ?? null;
  const reason = r.reason ?? null;
  const [approvalRef, idempotencyKey, targetKey, releaseRef] = await Promise.all([
    ref12(approvalId),
    idempotencyKeyOf({ deployment: input.deployment, principal: r.caller.principal, requestDigest: r.requestDigest, displayDigest: r.displayDigest, sessionRef: r.caller.sessionRef }),
    targetKeyOf(target),
    single !== undefined
      ? releaseRefOf(single.ref, single.version)
      : releases !== undefined
        ? siteReleaseSetRefOf(target.value, releases)
        : null,
  ]);
  const device = await deviceReleaseOf(input);
  const sign = await signRequestOf(input);
  // script review (card S3): the plan from the request alone, before the transaction (SR-D15)
  const plan: ReviewPlan | null = await prepareReview(state, {
    review: input.review,
    reviewPolicy: input.reviewPolicy,
    isDevice: device !== null,
    isSign: sign !== null,
    binding: device?.binding ?? null,
    capability: r.capability,
    reason,
    display: r.display,
    target,
    deviceId: device?.columns.deviceId ?? null,
  });
  const ref = device?.releaseRef ?? releaseRef;
  const release: ApprovalRelease | null = ref === null ? null : { releaseRef: ref, windowMs: terms.releaseWindowSeconds * 1000 };
  const displaySnapshotDigest = await displaySnapshotDigestOf({
    displayDigest: r.displayDigest,
    tenant: state.who.tenant,
    deployment: input.deployment,
    provider: input.provider,
    capability: r.capability,
    targetKind: target.kind,
    targetValue: target.value,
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
          targetKind: target.kind,
          targetValue: target.value,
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
    targetKind: target.kind,
    targetValue: target.value,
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
    ...(single !== undefined ? { releaseEntry: single.version === undefined ? { ref: single.ref } : { ref: single.ref, version: single.version } } : {}),
    // a site release set's entries (RS22), copied; the releaseRef above is their set ref, so insertApproval checks both
    ...(releases !== undefined ? { siteEntries: releases } : {}),
    // a signing request's facts (SB16); insertApproval checks them against the mapping
    ...(sign !== null ? { signRequest: sign.stored } : {}),
  };

  const fx = effects();
  const sql = state.storage.sql;
  // script review (card S3): the call to make after the commit, the standing row held for the review, and whether
  // the request fell back from a row because of the review (its push is the review-fallback one)
  let call: PendingCall | null = null;
  let hold: string | null = null;
  let fallback = false;
  const decided = state.storage.transactionSync((): Decided => {
    call = null;
    hold = null;
    fallback = false;
    // the clock as it is now, after the awaits above (review N5); createdAt/expiresAt stay as digested
    const now = Math.max(state.now(), rec.createdAt);
    if (now >= rec.expiresAt) throw refusal("unavailable");
    const deviceId = device?.columns.deviceId ?? sign?.deviceId ?? null;
    if (deviceId !== null) {
      // the device row in this transaction, with its clock: a revoke that ran during the awaits above wins (D33)
      const row = getDevice(state, deviceId);
      if (row === null || !isActive(row, now)) return { kind: "device_inactive" };
    }
    expireDueInTx(state, now, fx);
    const open = findOpenByIdempotency(sql, idempotencyKey, now);
    if (open !== null) {
      // the Q10 key covers the caller's digests and session only; the rest must match too (review N2)
      if (open.capability !== rec.capability || open.targetKey !== rec.targetKey) throw refusal("invalid_request");
      // the same device part, or none on both sides (D7)
      if (!sameDevice(deviceColumnsOf(sql, open.approvalId), device)) throw refusal("invalid_request");
      // the same signing device and facts, or none on both sides (SB16)
      if (!sameSign(open, signDeviceOf(sql, open.approvalId), sign)) throw refusal("invalid_request");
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
    let reviewAlways = false;
    if (input.standing !== undefined) {
      // the limits the ordinary path would refuse are refused here too, before any decision (rev-e finding 7)
      checkLimits(input.limits);
      const onceRec: StoredApproval = onceSnapshotDigest === null ? rec : { ...rec, grantSpec: { mode: "once" }, displaySnapshotDigest: onceSnapshotDigest };
      const step = standingStepInTx(state, input, onceRec, device, sign, now, fx, plan);
      if (step.auto !== null) {
        call = step.auto.call;
        return { kind: "standing", rec: step.auto.rec, use: step.auto.use };
      }
      skips = step.skips;
      reviewAlways = step.reviewAlways;
      fallback = step.fallback;
      // SR-D15: a held approval keeps the requested terms (an idempotent retry and a person after the fallback see
      // them, sec-S3 MAJOR-1); only a row's decision after the review narrows it to `once` (SA-R31, resolveHeldInTx)
      if (step.hold !== null) hold = step.hold;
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
        ...deviceKeyOf(device, sign),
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
    const created = rec;
    insertApproval(sql, created);
    if (device !== null) {
      writeDeviceColumns(sql, created.approvalId, device.columns);
      storeDeviceBinding(sql, created.approvalId, device.binding);
    }
    if (sign !== null) {
      writeSignDevice(sql, created.approvalId, sign.deviceId);
      if (sign.signMessage !== null) writeSignMessage(sql, created.approvalId, sign.signMessage);
    }
    recordCreate(state.storage, { deployment: input.deployment }, now);
    // script review (SR-D15, SR-D28): the review row before the created event, so no event of an approval with a
    // review carries its reason (SR-D39)
    call = writeReviewSafelyInTx(state, fx, plan, created, reviewAlways || hold !== null, hold, now, fallback ? "standing-fell-back" : undefined);
    // a held approval whose review cannot be called after all is not held: its row is excluded with the why and
    // the request goes to a person now, as a fallback (sec-S3 MINOR-4); a row left reviewing is completed here, so
    // the deadline sweep never falls back (and pushes) a second time
    let completedNow = false;
    if (hold !== null && call === null) {
      const standingId = hold;
      hold = null;
      let why: ReviewWhy = "malformed";
      try {
        const rv = readReview(sql, created.approvalId);
        if (rv !== null && rv.state === "reviewing") {
          completedNow = completeReviewInTx(sql, created.approvalId, { status: "not-reviewed", why: "unavailable" }, now);
          why = "unavailable";
        } else if (rv !== null && rv.why !== null) {
          why = rv.why;
        }
      } catch {
        // no readable row: malformed
      }
      writeSkipsInTx(state, [{ now, policyVersion: rec.policyVersion, outcome: "excluded", reason: "reviewUnavailable", standingId, why } as StandingSkip], fx);
      fallback = true;
    }
    // a device approval's Display is request text (argv, cwd, device name, refs; a signing one's user, repo and
    // git details): never in history or the chain (B7)
    recordApprovalEvent(sql, state.who, created, "pending", now, fx, { withContent: device === null && sign === null });
    if (completedNow) recordCompletedInTx(state, fx, created, "standing-fell-back");
    return { kind: "created", rec: created };
  });
  const pendingCall = call as PendingCall | null;
  const held = hold as string | null;
  publish(state, fx, deps);

  // the hold's create context, for the completion's fresh standing decision (lost on eviction: the alarm falls back)
  if (decided.kind === "created" && held !== null) state.memory.set(holdKey(decided.rec.approvalId), { input, device, onceSnapshotDigest } satisfies HoldContext);
  // after the commit, never awaited by the caller (SR-D15)
  if (pendingCall !== null && (decided.kind === "created" || decided.kind === "standing")) {
    try {
      state.waitUntil(callReviewer(state, pendingCall, deps));
    } catch {
      // the deadline sweep completes the row as timeout
    }
  }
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
  // SR-D15: an approval held for its review sends no push now; the completion decides it or pushes it
  if (held === null && !input.approverStale && !pushesPaused(state.storage, state.now())) {
    notified = await pushApproval(state, decided.rec, input.tenant.host, input.approver, fallback ? "review-fallback" : "approval", deps);
  }
  return done(pendingResult({ ...decided.rec, notified }, input.tenant.host));
}

/**
 * `writeReviewInTx` in its own savepoint, so a refusal there never escapes
 * the create transaction (invariant 4): on a throw the row is written again
 * as a bare `not-reviewed` / `malformed` review (facts and `intentDigest`
 * only, no material, nothing called), so the request still goes to a person
 * under the gate and its events still omit the reason (SR-D39). If even that
 * fails, the request goes on without a review row.
 */
function writeReviewSafelyInTx(state: UserState, fx: Effects, plan: ReviewPlan | null, rec: StoredApproval, reviewAlways: boolean, hold: string | null, now: number, path?: ReviewPath): PendingCall | null {
  const local = effects();
  try {
    const call = state.storage.transactionSync(() => writeReviewInTx(state, local, plan, rec, reviewAlways, hold, now, path));
    mergeEffects(fx, local);
    return call;
  } catch {
    if (plan === null || plan.row === null) return null;
    const bare: ReviewPlan = {
      ...plan,
      triggered: true,
      early: "malformed",
      input: null,
      inputBytes: 0,
      row: { ...plan.row, files: [], inline: [], unresolved: [], remote: [], contents: [], inputBytes: 0 },
    };
    const again = effects();
    try {
      // a held request falls back from its row once this bare row is written (sec-S3 MINOR-4)
      state.storage.transactionSync(() => writeReviewInTx(state, again, bare, rec, true, null, now, hold !== null ? "standing-fell-back" : path));
      mergeEffects(fx, again);
    } catch {
      // no review row: the request goes on as an ordinary one
    }
    return null;
  }
}

/**
 * Pushes approval `rec` to the owner's subscriptions with the payload
 * `kind` (`approval`, or SR-D19's fixed `review-fallback` title) and stores
 * the count. Never throws (0 on any fault).
 */
async function pushApproval(state: UserState, rec: StoredApproval, host: string, approver: Pick<DirectoryUser, "userId">, kind: "approval" | "review-fallback", deps: ServiceDeps): Promise<number> {
  let notified = 0;
  try {
    const notifier = kind === "approval" ? undefined : await createNotifier(state.env, { host, payload: kind, now: () => state.now(), ...(deps.fetch !== undefined ? { fetch: deps.fetch } : {}) });
    const channel = new SitePasskeyChannel({
      state,
      host,
      ...(notifier !== undefined ? { notifier } : {}),
      ...(deps.fetch !== undefined ? { fetch: deps.fetch } : {}),
      ...(deps.auditPort !== undefined ? { auditPort: deps.auditPort } : {}),
    });
    notified = (await channel.start(toView(rec), approver as DirectoryUser)).notified;
  } catch {
    notified = 0;
  }
  try {
    setNotified(state.storage.sql, rec.approvalId, notified);
  } catch {
    // the count is informational
  }
  return notified;
}

/** What a held approval's completion needs to decide it afresh (SR-D15): kept in the object's memory only. */
export interface HoldContext {
  input: CreateApprovalInput;
  device: DeviceRelease | null;
  /** The snapshot digest of the request's `once` form (SA-R31), or null when the request already asked for once. */
  onceSnapshotDigest: string | null;
}

function isHoldContext(v: unknown): v is HoldContext {
  if (!isRecord(v) || !isRecord((v as { input?: unknown }).input) || !("device" in v)) return false;
  const d: unknown = (v as { onceSnapshotDigest?: unknown }).onceSnapshotDigest;
  return d === null || typeof d === "string";
}

/** How a held approval's completion ended (`resolveHeldInTx`). */
export type HeldResolution =
  | { kind: "none" }
  | { kind: "decided"; use: StandingAutoApproval }
  | { kind: "fell-back" }
  /** The review passed but no row decides any more (revoked, limited, excluded): an ordinary approval. */
  | { kind: "unchosen" };

/**
 * Inside the completion's transaction: resolves the hold of `rec` (still
 * pending) after its review completed (SR-D15). `gate` is
 * `gateAfterReview`'s answer: an exclusion writes `standing.excluded` with
 * that state against the held row and falls back; null re-runs `chooseRow`
 * over live rows and, if a row chooses it, approves it through the same
 * steps as a decision at create (use counted, `approval.approved` with the
 * standing actor). Without the create context (an evicted object) a passed
 * review cannot be matched again: `unavailable`, fallen back. Never throws.
 */
export function resolveHeldInTx(
  state: UserState,
  fx: Effects,
  rec: StoredApproval,
  row: { standingHold: string | null; reasonCodes?: readonly string[] },
  ctx: unknown,
  gate: { state: GateState; why?: ReviewWhy } | null,
  now: number,
): HeldResolution {
  try {
    const standingId = row.standingHold;
    if (standingId === null || rec.state !== "pending" || now >= rec.expiresAt) return { kind: "none" };
    const exclude = (reason: GateState | "unavailable", why?: ReviewWhy): HeldResolution => {
      const skip = { now, policyVersion: rec.policyVersion, outcome: "excluded", reason, standingId, ...(why !== undefined && reason === "reviewUnavailable" ? { why } : {}) } as StandingSkip;
      writeSkipsInTx(state, [skip], fx);
      return { kind: "fell-back" };
    };
    if (gate !== null) return exclude(gate.state, gate.why);
    if (!isHoldContext(ctx)) return exclude("unavailable");
    const device = ctx.device;
    const pick = chooseInTx(state, ctx.input, rec, device, null, now);
    if (pick === null) {
      standingFault();
      return { kind: "unchosen" };
    }
    if (pick.chosen === null) {
      writeSkipsInTx(state, pick.skips, fx);
      return { kind: "unchosen" };
    }
    // a review that says the request gets a secret it never uses is decided only by a row made from a caution page:
    // the gate asked the held row; the row chosen now (another one, when the held row ended) must allow it too
    if (row.reasonCodes?.includes("unused-secret") === true && pick.chosen.row.allowUnusedSecrets !== true) {
      writeSkipsInTx(state, pick.skips, fx);
      writeSkipsInTx(state, [{ now, policyVersion: rec.policyVersion, outcome: "excluded", reason: "reviewMismatch", standingId: pick.chosen.row.standingId } as StandingSkip], fx);
      return { kind: "fell-back" };
    }
    const local = effects();
    let use: StandingAutoApproval;
    try {
      const chosen = pick.chosen;
      const onceDigest = ctx.onceSnapshotDigest;
      use = state.storage.transactionSync(() => {
        // SA-R31: the row's decision is a `once` grant, and the record is narrowed to say so first (sec-S3 MAJOR-1)
        let onceRec = rec;
        if (rec.grantSpec.mode !== "once") {
          if (onceDigest === null || !narrowToOnceInTx(state.storage.sql, rec.approvalId, onceDigest)) throw new Error("hold: no once form");
          onceRec = { ...rec, grantSpec: { mode: "once" }, displaySnapshotDigest: onceDigest };
        }
        return approveByRowInTx(state, local, onceRec, device, chosen.row, chosen.notify, pick.ceilings, now).use;
      });
    } catch {
      standingFault();
      writeSkipsInTx(state, pick.skips, fx);
      return { kind: "unchosen" };
    }
    mergeEffects(fx, local);
    writeSkipsInTx(state, pick.skips, fx);
    return { kind: "decided", use };
  } catch {
    standingFault();
    // sec-S3 MINOR-3: a fault here never leaves a held, pending approval unpushed: the row is excluded
    // `unavailable` (as for a lost context) and the request falls back to a person
    try {
      if (row.standingHold === null || rec.state !== "pending" || now >= rec.expiresAt) return { kind: "none" };
      writeSkipsInTx(state, [{ now, policyVersion: rec.policyVersion, outcome: "excluded", reason: "unavailable", standingId: row.standingHold } as StandingSkip], fx);
      return { kind: "fell-back" };
    } catch {
      return { kind: "fell-back" };
    }
  }
}

/** After a completion's commit: the standing use notice, or the fallback / ordinary push. Never throws. */
export async function afterHold(state: UserState, approvalId: string, held: HeldResolution, deps: ServiceDeps = {}): Promise<void> {
  try {
    const host = tenantBySlug(state.env, state.who.tenant)?.host;
    if (held.kind === "decided") {
      const sendPush = recordStandingUse(state, held.use);
      await safeReschedule(state);
      if (sendPush && host !== undefined) await sendStandingUse(state, approvalId, host, deps);
      return;
    }
    await safeReschedule(state);
    if (held.kind === "none" || host === undefined) return;
    if (pushesPaused(state.storage, state.now())) return;
    const rec = rowById(state.storage.sql, approvalId);
    if (rec === null || rec.state !== "pending") return;
    await pushApproval(state, rec, host, { userId: state.who.userId }, held.kind === "fell-back" ? "review-fallback" : "approval", deps);
  } catch {
    // a notice never fails the completion
  }
}

async function safeReschedule(state: UserState): Promise<void> {
  try {
    await rescheduleAlarm(state);
  } catch {
    // the next call or alarm reschedules
  }
}

interface DeviceRelease {
  columns: DeviceColumns;
  releaseRef: string;
  binding: Binding;
}

/** A signing request's part, checked (SB16): its device and the facts the row stores. */
interface SignPart {
  deviceId: string;
  stored: StoredSignRequest;
  /** The git message to store beside it (SR-D24, SR-D35), or null. */
  signMessage: GitMessage | null;
}

/** The limits key's device part (D64): a release set's refs, or a signing request's key entry. */
function deviceKeyOf(device: DeviceRelease | null, sign: SignPart | null): Pick<CreateKey, "device"> {
  if (device !== null) return { device: { deviceId: device.columns.deviceId, refs: device.columns.entries.map((e) => e.ref) } };
  if (sign !== null) return { device: { deviceId: sign.deviceId, refs: [sign.stored.entryRef] } };
  return {};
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
 * stored request's fields for a provider (`category` and `release` only when
 * present). A provider's principal, capability, category, target, single
 * release (`releaseEntry`) and site release set come from the record `rec`,
 * never the input (SR6: one read of the request, rev-rs08 F1, SEC F1 of #72),
 * the release and the set as fresh copies (`version` only when a string). A
 * signing request's are the facts its record stored (SB16a), with its device.
 * Null when the record disagrees with itself (a stored set without target
 * kind `site`, or `site` without a stored set; signing facts without a
 * signing device or the reverse): the caller ends the standing step as a
 * fault.
 */
export function standingFactsOf(input: CreateApprovalInput, rec: StoredApproval, device: DeviceRelease | null, signDeviceId: string | null = null): StandingRequest | null {
  const r = input.request;
  if (signDeviceId !== null) {
    // SB16a: the facts the record stored (method and git kind included), never the input's
    const g = rec.signRequest;
    if (g === undefined) return null;
    return { callerKind: "sign", deviceId: signDeviceId, ...structuredClone(g) } as unknown as StandingRequest;
  }
  if (rec.signRequest !== undefined) return null;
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
      // NM8: from the validated binding only, never the input around it and never defaulted
      masking: isUnmasked(b) ? "off" : "on",
    };
  }
  const set = rec.siteEntries;
  if ((set !== undefined) !== (rec.targetKind === SITE_TARGET_KIND)) return null;
  const one = rec.releaseEntry;
  return {
    callerKind: "provider",
    deployment: input.deployment,
    principal: rec.principal,
    capability: rec.capability,
    ...(rec.category !== null ? { category: rec.category } : {}),
    targetKind: rec.targetKind,
    targetValue: rec.targetValue,
    ...(one !== undefined ? { release: typeof one.version === "string" ? { ref: one.ref, version: one.version } : { ref: one.ref } } : {}),
    ...(set !== undefined ? { releases: set.map((e) => (typeof e.version === "string" ? { host: e.host, ref: e.ref, version: e.version } : { host: e.host, ref: e.ref })) } : {}),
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

/** What `standingStepInTx` answers: a decision, or the skips to write and what the review gate made of a matching row. */
interface StandingStep {
  auto: { rec: StoredApproval; use: StandingAutoApproval; call: PendingCall | null } | null;
  skips: StandingSkip[];
  /** The chosen row's own `review: "always"` (SR-D14). */
  reviewAlways: boolean;
  /** SR-D15: the row held back until the review completes. */
  hold: string | null;
  /** SR-D14: the row was excluded by the review gate now (its push is the review-fallback one). */
  fallback: boolean;
}

/** `chooseInTx`'s answer: the row that decides (with its notify level and review flag), the skips, the ceilings. */
interface RowPick {
  chosen: { row: LiveRow; notify: NotifyLevel; reviewAlways: boolean } | null;
  skips: StandingSkip[];
  ceilings: StandingCeilings;
}

/**
 * Inside a transaction: B2's choice for `rec` over the live rows, or null on
 * a fault (the caller writes the fault line). A lock or cool-down, a user
 * without a usable passkey, or a standing input that is not a record choose
 * nothing (no skip lines). Shared by the create step and the completion of a
 * held approval (SR-D15).
 */
function chooseInTx(state: UserState, input: CreateApprovalInput, rec: StoredApproval, device: DeviceRelease | null, sign: SignPart | null, now: number): RowPick | null {
  const nothing = (ceilings: StandingCeilings): RowPick => ({ chosen: null, skips: [], ceilings });
  const st: unknown = input.standing;
  if (!isRecord(st)) return null;
  // SA-R15: a lock or cool-down answers as today, from checkCreate below
  const key: CreateKey = {
    deployment: input.deployment,
    sessionRef: rec.sessionRef,
    capability: rec.capability,
    targetKey: rec.targetKey,
    ...deviceKeyOf(device, sign),
  };
  const policy = standingPolicyOf(st.policy);
  // SB20: a signing request's rate ceiling is sign.usesPerHour (D16), with the standing section's maxDays and
  // minNotify; every other request's are the standing section's
  const ceilings = sign !== null ? signCeilingsFrom(policy, st.sign) : (policy as unknown as StandingCeilings);
  if (!checkHeld(state.storage, key, now).ok) return nothing(ceilings);
  // SA-R15: no usable passkey (a §5.8 compromise signal, or a deprovisioned user) is never decided, at any tier
  if (countUsable(state) === 0) return nothing(ceilings);
  const sql = state.storage.sql;
  const kind = sign !== null ? "sign" : device !== null ? "device" : "provider";
  // SA-R29: a row decides only while the passkey that created it is stored and not suspended; any other row is
  // passed as damaged, so it decides nothing and is audited `unavailable` (SA-R12), and a later row may still decide
  const usableRefs = new Set(usableCredentialIds(state).map((id) => ref12Sync(id)));
  const rows = liveRowsInTx(sql, kind, now, ceilings).map((x): StandingRowView => (isDamaged(x) || usableRefs.has(x.credentialRef) ? x : damagedOf(x)));
  // the device row's assurance, read in this transaction (rev-e finding 8); never the input's
  const deviceId = device?.columns.deviceId ?? sign?.deviceId;
  const assurance = deviceId !== undefined ? getDevice(state, deviceId)?.assurance : undefined;
  // request-level exclusions E computes itself: a stale owner (SA-R30), a credential change (SA-R32)
  const preExclusion = standingPreExclusionOf({ ...(rec.category !== null ? { category: rec.category } : {}) }, input.approverStale);
  // the facts from the record (SR6, one read of the request): a record whose set and target kind disagree is a fault
  const request = standingFactsOf(input, rec, device, sign?.deviceId ?? null);
  if (request === null) return null;
  const outcome = chooseRow({
    rows,
    request,
    now,
    policy,
    alwaysAsk: st.alwaysAsk,
    ...(deviceId !== undefined ? { assurance } : {}),
    ...(sign !== null ? { ceilings } : {}),
    ...(preExclusion !== undefined ? { preExclusion } : {}),
  });
  if (outcome.fault) return null;
  const skips = skipsOf(outcome, policy, now, rec.policyVersion);
  const chosen = outcome.chosen;
  if (chosen === null) return { chosen: null, skips, ceilings };
  const row = rows.find((x): x is LiveRow => x.standingId === chosen.standingId && !isDamaged(x));
  if (row === undefined) return null;
  return { chosen: { row, notify: chosen.limits.notify, reviewAlways: chosen.reviewAlways === true }, skips, ceilings };
}

/**
 * Inside the create transaction: the standing decision for this request, or
 * the ordinary path (with its skips, and what the review gate made of a
 * matching row: hold it for the review, or exclude it now, SR-D14,
 * SR-D15). Never throws: any fault is the ordinary path with one
 * fixed-text log line (SA1).
 */
function standingStepInTx(
  state: UserState,
  input: CreateApprovalInput,
  rec: StoredApproval,
  device: DeviceRelease | null,
  sign: SignPart | null,
  now: number,
  fx: Effects,
  plan: ReviewPlan | null,
): StandingStep {
  const none: StandingStep = { auto: null, skips: [], reviewAlways: false, hold: null, fallback: false };
  try {
    const pick = chooseInTx(state, input, rec, device, sign, now);
    if (pick === null) {
      standingFault();
      return none;
    }
    const chosen = pick.chosen;
    if (chosen === null) return { ...none, skips: pick.skips };
    const skips = pick.skips;
    const reviewAlways = chosen.reviewAlways;
    // the review gate (SR-D14): only for a request it covers, and only when the tenant turned it on (or the policy failed)
    const gate = gateAtCreateInTx(state.storage.sql, plan, reviewAlways, now);
    if (gate.kind === "hold") return { auto: null, skips, reviewAlways, hold: chosen.row.standingId, fallback: false };
    if (gate.kind === "exclude") {
      const skip = { now, policyVersion: rec.policyVersion, outcome: "excluded", reason: gate.state, standingId: chosen.row.standingId, ...(gate.why !== undefined && gate.state === "reviewUnavailable" ? { why: gate.why } : {}) } as StandingSkip;
      return { auto: null, skips: [...skips, skip], reviewAlways, hold: null, fallback: true };
    }
    const local = effects();
    let decided: { rec: StoredApproval; use: StandingAutoApproval; call: PendingCall | null };
    try {
      decided = state.storage.transactionSync(() =>
        decideInTx(state, local, rec, device, sign, chosen.row, chosen.notify, pick.ceilings, now, () => writeReviewInTx(state, local, plan, rec, reviewAlways, null, now, "standing-decided")),
      );
    } catch {
      standingFault();
      return { ...none, skips, reviewAlways };
    }
    mergeEffects(fx, local);
    // decided: the skips of earlier rows are written now (S14)
    writeSkipsInTx(state, skips, fx);
    return { ...none, auto: decided };
  } catch {
    standingFault();
    return none;
  }
}

/**
 * The request-level standing exclusion (`chooseRow`'s `preExclusion`), in
 * order: a stale owner (SA-R30); a credential change (SA-R32). Undefined
 * when none applies. A site release set is not excluded here (SR5): the
 * matcher decides it, and only a spec naming exactly that set matches.
 */
export function standingPreExclusionOf(r: Pick<ValidatedRequest, "category">, approverStale: boolean): PreExclusion | undefined {
  if (approverStale === true) return "approverStale";
  if (r.category === "credential_change") return "credentialChange";
  return undefined;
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
 * The decision (S1), in its own savepoint: insert, the review row
 * (`writeReview`, before the created event, SR-D39), approve with the
 * standing actor, the grant through `writeGrant`, the use, and the history
 * and outbox rows. Any throw rolls all of it back.
 */
function decideInTx(
  state: UserState,
  fx: Effects,
  rec: StoredApproval,
  device: DeviceRelease | null,
  sign: SignPart | null,
  row: LiveRow,
  notify: NotifyLevel,
  ceilings: StandingCeilings,
  now: number,
  writeReview: () => PendingCall | null = () => null,
): { rec: StoredApproval; use: StandingAutoApproval; call: PendingCall | null } {
  const sql = state.storage.sql;
  // SA-R31: the record must say once, as the grant will (never a grant that disagrees with its record)
  if (rec.grantSpec.mode !== "once") throw refusal("unavailable");
  insertApproval(sql, rec);
  if (device !== null) {
    writeDeviceColumns(sql, rec.approvalId, device.columns);
    storeDeviceBinding(sql, rec.approvalId, device.binding);
  }
  if (sign !== null) {
    writeSignDevice(sql, rec.approvalId, sign.deviceId);
    if (sign.signMessage !== null) writeSignMessage(sql, rec.approvalId, sign.signMessage);
  }
  const call = writeReview();
  // the created event as the ordinary path writes it (B7: no content for a device or signing approval)
  recordApprovalEvent(sql, state.who, rec, "pending", now, fx, { withContent: device === null && sign === null });
  return { ...approveByRowInTx(state, fx, rec, device, row, notify, ceilings, now), call };
}

/**
 * Moves the stored pending approval `rec` to `approved` by standing row
 * `row`: the standing actor, its grant exactly as a human approval's, the
 * use, and `approval.approved`. In the caller's savepoint; throws to roll
 * it back. Used at create (`decideInTx`) and when a held approval's review
 * passes (SR-D15).
 */
function approveByRowInTx(
  state: UserState,
  fx: Effects,
  rec: StoredApproval,
  device: DeviceRelease | null,
  row: LiveRow,
  notify: NotifyLevel,
  ceilings: StandingCeilings,
  now: number,
): { rec: StoredApproval; use: StandingAutoApproval } {
  const sql = state.storage.sql;
  if (rec.grantSpec.mode !== "once") throw refusal("unavailable");
  const decidedBy = { issuer: STANDING_ISSUER, subject: row.standingId, credentialRef: row.credentialRef };
  if (!transition(sql, rec.approvalId, "approved", now, decidedBy)) throw refusal("unavailable");
  // the grant exactly as applyDecision writes it (decide-service.ts), so redeem and release are unchanged
  const release = grantReleaseOf(rec);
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
    ...(release !== undefined ? { release } : {}),
  });
  const used = recordUseInTx(state, fx, { standingId: row.standingId, approvalId: rec.approvalId, now, ceilings });
  const approved: StoredApproval = { ...rec, state: "approved", decidedAt: now, decidedBy };
  const use: StandingAutoApproval = {
    approvalId: rec.approvalId,
    standingId: row.standingId,
    notify,
    useNumber: used.useNumber,
    usesInLastHour: used.usesInLastHour,
    exhausted: used.exhausted,
  };
  recordStandingApproved(state, approved, now, fx, use, device !== null && device.columns.masking === "off");
  return { rec: approved, use };
}

/**
 * `approval.approved` for an auto-approval: the fields `recordApprovalEvent`
 * writes for a human decision, the standing actor (S1), and as its snapshot
 * the §4.6 summary (standing id, use number, uses in the last hour, notify
 * level): ids and numbers only, no request text (SA8), plus the fixed flag
 * `masking: "off"` for an unmasked device request (NM10). The AUDIT line
 * carries the use number as `count`.
 */
function recordStandingApproved(state: UserState, a: StoredApproval, now: number, fx: Effects, use: StandingAutoApproval, unmasked: boolean): void {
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
    displaySnapshot: { standingId: use.standingId, useNumber: use.useNumber, usesInLastHour: use.usesInLastHour, notify: use.notify, ...(unmasked ? { masking: "off" } : {}), ...standingReviewFacts(state.storage.sql, a.approvalId) },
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

/** SR-D21: the review facts of a standing decision (`path: standing-decided`), or nothing when the approval has no review row. */
function standingReviewFacts(sql: SqlStorage, approvalId: string): Record<string, unknown> {
  const row = readReview(sql, approvalId);
  return row === null ? {} : { ...reviewFactsOf(row, "standing-decided") };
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
  // NM4: the masking flag comes only from the validated binding
  const masking = isUnmasked(b) ? "off" : "on";
  return { columns: { deviceId: b.deviceId, entries, recipientKey: b.recipientKey, contextState: d.contextState, scriptState: d.scriptState, masking }, releaseRef, binding: b };
}

/**
 * The signing part of `input` (null for any other request), with the check
 * `check` cannot make synchronously: `sessionRef` is `signSessionRefOf` of
 * the device and the request's digest. Anything off is `invalid_request`.
 */
async function signRequestOf(input: CreateApprovalInput): Promise<SignPart | null> {
  const g = input.signRequest;
  if (g === undefined) return null;
  let sessionRef: string;
  try {
    sessionRef = await signSessionRefOf(g.deviceId, input.request.requestDigest);
  } catch {
    throw refusal("invalid_request");
  }
  if (input.request.caller.sessionRef !== sessionRef) throw refusal("invalid_request");
  return { deviceId: g.deviceId, stored: storedSignRequestOf(g.facts, g.publicKey, g.keyLabel), signMessage: g.signMessage ?? null };
}

/** The domain of a signing request's `sessionRef`. */
export const SIGN_SESSION_DOMAIN = "papers-please-pp-sign-session-v1";

/**
 * A signing request's `sessionRef` (16 hex): `hex(SHA-256(LP(domain) ‖
 * LP(deviceId) ‖ LP(requestDigest)))[0..16]`. One request is one session, so
 * a retry of the same request finds its open approval (Q10) and any other
 * request asks again; the device's own lock and cool-downs hold it back
 * across requests (D64).
 */
export async function signSessionRefOf(deviceId: string, requestDigest: string): Promise<string> {
  if (!isDeviceId(deviceId) || !isDigestHex(requestDigest)) throw refusal("invalid_request");
  return (await sha256Hex(lp(SIGN_SESSION_DOMAIN), lp(deviceId), lp(requestDigest))).slice(0, 16);
}

/**
 * The SB20 ceilings of a signing request: the standing section's `maxDays`
 * and `minNotify` with the sign section's `usesPerHour`. A malformed value
 * reaches the matcher as is and excludes the request (`unavailable`).
 */
function signCeilingsFrom(policy: StandingPolicy, sign: unknown): StandingCeilings {
  const usesPerHour: unknown = isRecord(sign) ? sign.usesPerHour : undefined;
  return { maxDays: policy.maxDays, minNotify: policy.minNotify, usesPerHour: usesPerHour as number };
}

/** Whether an open approval's signing part equals the new request's (both absent counts as equal). */
function sameSign(open: StoredApproval, openDevice: string | null, sign: SignPart | null): boolean {
  if (open.signRequest === undefined || sign === null) return open.signRequest === undefined && sign === null && openDevice === null;
  return openDevice === sign.deviceId && canonicalJson(open.signRequest) === canonicalJson(sign.stored);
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
    open.masking === c.masking &&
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
  device?: { contextState: ContextState; scriptState: ScriptState; masking: "on" | "off"; entries: OwnerViewEntry[] };
  /** Present only when the decision's issuer is the standing issuer (SA-R45). */
  standingDecision?: StandingDecisionView;
  /** Script review (SR-D20, SR-D23): the approval's review row as the owner sees it; absent when it has none. */
  review?: OwnerReviewView;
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
    view.device = { contextState: d.contextState, scriptState: d.scriptState, masking: d.masking, entries: d.entries.map((e) => ({ ...e, label: labels.get(e.ref) ?? null })) };
  }
  // The release entry label store is never read for a signing approval: it is keyed by the requester's
  // entryRef alone, and nothing binds an entry title to the verified public key (sec-final L3). A signing
  // approval's bound title (plan 2026-12-18 ssh key title) is already in its own signRequest.keyLabel.
  if (rec.decidedBy?.issuer === STANDING_ISSUER) view.standingDecision = standingDecisionOf(sql, rec.approvalId, rec.decidedBy.subject);
  const review = ownerReviewOf(sql, rec.approvalId);
  if (review !== null) view.review = review;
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
    // the ProviderApi path: never a device or signing request (only createDeviceApproval and createSignApproval build one, D47)
    createApproval: (input) =>
      guard(() => {
        if (input === null || typeof input !== "object" || input.deviceRelease !== undefined || input.signRequest !== undefined || input.deployment === PP_DEPLOYMENT) {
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

// SPDX-License-Identifier: BUSL-1.1
/**
 * The approval site's decisions inside the approver's user object (§5.4,
 * §5.8, §5.12 `site-passkey`; G2, G4; decisions 30, 31, 37, 38).
 *
 * T2 approve is a passkey ceremony in three steps, in this order:
 *
 *  1. `beginApproval` mints a 60-second nonce bound to the approval, the
 *     signed-in identity (`identityRef`) and the record's
 *     `displaySnapshotDigest`, makes it this user's one current passkey
 *     ceremony, and returns request options whose challenge is the §5.4
 *     approval challenge computed from the stored record.
 *  2. `approveWithAssertion` loads the record again, recomputes the
 *     challenge from it and the nonce (never from the request), and runs
 *     `verifyUserAssertion` outside any transaction (it awaits crypto).
 *  3. `applyDecision` then performs the transition with a `Decision`
 *     (G4: never an assertion), and the passkey commit runs as its
 *     `sideEffects`: the ceremony slot is ended and `commitAssertionInTx`
 *     consumes the nonce and stores the counter, with the nonce binding
 *     derived from the locked record `applyDecision` passes in, never from
 *     this ceremony's own copy, so a ceremony for approval A can never
 *     approve approval B (decision 38).
 *
 * Per-user serialisation (decision 31) lives in P1-06: `mint` makes the
 * nonce the user's one current passkey ceremony (a later begin of any
 * assertion ceremony supersedes it), `verifyUserAssertion` answers a
 * superseded ceremony as `replay` before looking at its counter, and
 * `commitAssertionInTx` ends the ceremony in the decision's transaction.
 * So two ceremonies signed in parallel can never commit out of counter
 * order and suspend the passkey.
 *
 * Results: `counter` (the passkey was just suspended, §5.8) carries what the
 * Worker needs to audit and notify; `replay` and every other verification
 * failure are a plain refusal. T1 approve and decline are session decisions
 * (`authTime` from the verified identity). Every RPC method checks the
 * object binding first (Q18).
 *
 * `notifySuspension` sends the fixed "passkey suspended" push to this
 * object's devices (the suspended user's, or a tenant admin's).
 */
import { SITE_TARGET_KIND, type ApprovalRecord, type ApprovalState, type Decision } from "@papers-please/contract";
import type { AuthenticationResponseJSON, PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { isTenantHost } from "../config/tenants";
import { readDeviceBinding } from "../device/binding-state";
import { exclusionOf } from "../standing/exclusion";
import { canonicalSpec, ceilingsOf, NOTIFY_LEVELS, parseStoredSpec, specDigestSync, timedPresets, validateSpec, type StandingCeilings, type StandingSpec } from "../standing/spec";
import { stageSpecInTx, stagedDigest, takeStagedSpecInTx } from "../standing/staging";
import { isZoneName, localToUtc } from "../standing/time";
import { meetsAssurance, resolveSignPolicy, resolveStandingPolicy, resolveTerms, type TenantPolicy } from "../tenant/policy";
import { approvalChallenge, isDigestHex, type ApprovalChallengeFields } from "../passkeys/challenge";
import { HOSTBOUND_METHOD } from "../standing/matcher";
import { authenticationOptions, isRpHost } from "../passkeys/webauthn";
import { createNotifier } from "../push/vapid";
import type { Notifier, NotifyResult } from "../push/webpush";
import { refusal } from "../util/errors";
import { isRecord } from "../util/record";
import { isId, isToken } from "../util/ids";
import { ref12 } from "../util/lp";
import { deviceColumnsOf, effects, getForOwner, publish, signDeviceOf, type Effects, type ServiceDeps, type StoredApproval } from "./approvals";
import { commitAssertionInTx, countUsable, get as getCredential, list as listCredentials, verifyUserAssertion, type AssertionRefusal } from "./credentials";
import { applyDecision, type ApplyDecisionInput, type ApplyDecisionResult } from "./decide-service";
import { bindWho } from "./meta";
import { mint, type NonceBinding } from "./nonces";
import type { UserState } from "./state";
import { armStandingAlarm, createStandingInTx, liveCount, MAX_LIVE_STANDING, standingOffer, type StandingOffer } from "./standing";
import { signCeilingsOf } from "./sign-service";
import { subscriptionNeeded } from "./standing-ceremony";
import { applyPushOutcomesInTx, listSubscriptions, toPushSubscription, type StoredSubscription } from "./subscriptions";

/** The category whose T2 approval may require a device-bound passkey (§5.7). */
export const CREDENTIAL_CHANGE_CATEGORY = "credential_change";

type Actor = Decision["actor"];

// ---------------------------------------------------------------------------
// Results

export type DecideResult =
  /** `standingCreated`: present (true) only when this approval also created a timed standing approval (Card F1). */
  | { ok: true; state: "approved" | "denied"; decidedAt: number; standingCreated?: true }
  | { ok: false; reason: "not_found" }
  | { ok: false; reason: "conflict"; state: ApprovalState; decidedAt: number }
  | { ok: false; reason: "refused"; detail: AssertionRefusal | "device_bound" | "assurance" | "actor" | "malformed" | "side_effects" }
  /** The asserting passkey failed the counter rule and is now suspended (§5.8). */
  | { ok: false; reason: "counter"; credentialId: string; usable: number };

export type BeginApprovalResult =
  | { ok: true; nonce: string; options: PublicKeyCredentialRequestOptionsJSON }
  | { ok: false; reason: "not_found" | "not_passkey" | "no_passkey" }
  /** Standing choices were posted and refused (never clamped, never ignored); nothing was minted or staged. */
  | { ok: false; reason: "standing"; detail: StandingRefusal }
  | { ok: false; reason: "conflict"; state: ApprovalState; decidedAt: number };

function fromApply(r: ApplyDecisionResult): DecideResult {
  if (r.ok) return { ok: true, state: r.state, decidedAt: r.decidedAt };
  if ("conflict" in r) return { ok: false, reason: "conflict", state: r.conflict.state, decidedAt: r.conflict.decidedAt };
  if (r.refused === "not_found") return { ok: false, reason: "not_found" };
  return { ok: false, reason: "refused", detail: r.refused };
}

function conflictOf(rec: StoredApproval): { ok: false; reason: "conflict"; state: ApprovalState; decidedAt: number } {
  return { ok: false, reason: "conflict", state: rec.state, decidedAt: rec.decidedAt ?? rec.createdAt };
}

/** Whether policy requires a device-bound passkey for this approval (§5.7). */
function deviceBoundRequired(rec: Pick<ApprovalRecord, "category">, policyRequires: boolean): boolean {
  return policyRequires === true && rec.category === CREDENTIAL_CHANGE_CATEGORY;
}

// ---------------------------------------------------------------------------
// Timed standing approvals (plan 2026-12-08 §3.5, §4.2; S3, S5, S10, S13; Card F1)
//
// The approval page may offer "Also allow this again for …" (a timed
// standing approval). The offer rules (`timedOfferOf`) are one definition
// for the page (to show the block), `/begin` (to accept choices) and
// `/approve` (to create the row): T2 only (SA-R9), `standing.enabled`, no
// S10 exclusion (`exclusionOf`, facts from D1's `standingOffer`; for a site
// release set every ref of the set, SR4), never a `credential_change`
// request (SA-R32), a `site` target only with a stored set (SR7), every
// field within its cap (SA-R18), and at least one preset within `maxDays`.
// A signing request (plan P10; SB17, SB17a, SB18, SB20) is offered only when
// a timed row could match it (`signMatchable`), with signing on, the device
// at both minimum assurances, under SB20's ceilings (`signCeilingsOf`); its
// matcher is SB17's timed form from the stored facts (`signTimedMatcherOf`).
//
// The spec's matcher is built only from the stored record
// (`timedMatcherOf`; a set gives `releases` naming exactly its stored hosts,
// refs and versions); the posted choices (`STANDING_FIELDS`, strings as a
// form posts them) give only the life and the narrowing controls. Each is
// validated against the current policy by B1's `validateSpec`: refused,
// never clamped. Local times are converted here with B2's `localToUtc`.

/** The form fields of the standing block, as posted to `/r/<id>/begin` (all strings; `standingWindowDays` an array). */
export const STANDING_FIELDS = Object.freeze([
  "standingLife",
  "standingUsesPerHour",
  "standingMaxUses",
  "standingNotify",
  "standingGitClean",
  "standingNotBefore",
  "standingWindowStart",
  "standingWindowEnd",
  "standingWindowDays",
  "standingTz",
  "standingMinInterval",
] as const);
export type StandingField = (typeof STANDING_FIELDS)[number];

/** Why posted standing choices were refused; `no_subscription` (S16): the level in force needs a push and the owner has no stored subscription. */
export type StandingRefusal = "not_offered" | "invalid" | "gap" | "repeated" | "unavailable" | "no_subscription";

/** What `timedOfferOf` reads of an approval (a stored record or the owner's view). */
export type OfferRecord = Pick<ApprovalRecord, "state" | "tier" | "minTier" | "deployment" | "capability" | "category" | "targetKind">;

/** The timed option for one approval, when it is offered. */
export interface TimedOffer {
  /** `sign`: a `pp` signing request (plan SB17); its ceilings are SB20's (`signCeilingsOf`). */
  callerKind: "device" | "provider" | "sign";
  ceilings: StandingCeilings;
  /** `timedPresets(ceilings)`: the lives (minutes) that fit `maxDays`. */
  presets: readonly number[];
  /** A `git` context provider was collected: the git-clean checkbox is offered. */
  gitCollected: boolean;
  /** A provider request with no release: a standing approval matches any request body (§3.3). Never for a set. */
  anyBody: boolean;
  /** A site release set (SR7): the standing approval names exactly its hosts and vault entries. */
  releaseSet: boolean;
}

/** SA-R32: a `credential_change` request is never decided by a standing approval. (To move to B2's exclusion helper.) */
export function isCredentialChangeRequest(rec: Pick<ApprovalRecord, "category">): boolean {
  return rec.category === CREDENTIAL_CHANGE_CATEGORY;
}

/** `terms.alwaysAsk` under the current policy for this record; `undefined` (which excludes, SA-R21) when it cannot be resolved. */
function alwaysAskOf(policy: TenantPolicy, rec: OfferRecord): unknown {
  try {
    return resolveTerms(policy, {
      deployment: rec.deployment,
      capability: rec.capability,
      ...(typeof rec.category === "string" ? { category: rec.category } : {}),
      tier: rec.tier,
      minTier: rec.minTier,
      grant: "once",
    }).alwaysAsk;
  } catch {
    return undefined;
  }
}

/**
 * The offer rules (see above): the timed option for `rec`, or null when it
 * is not offered. Pure; never throws (any fault is "not offered", SA1).
 */
export function timedOfferOf(policy: TenantPolicy, rec: OfferRecord, offer: StandingOffer | null): TimedOffer | null {
  try {
    if (offer === null || typeof offer !== "object" || rec === null || typeof rec !== "object") return null;
    if (rec.state !== "pending" || rec.tier !== 2 || isCredentialChangeRequest(rec)) return null;
    // SR7: a `site` record is offered only as a stored site release set, and a set only on a `site` record; a site
    // record without a stored set (a plain site row from before release sets) is not offered, nor is a record
    // without a string target kind (fail closed)
    const targetKind: unknown = rec.targetKind;
    if (typeof targetKind !== "string") return null;
    const releaseSet = offer.releaseSet === true;
    if ((targetKind === SITE_TARGET_KIND) !== releaseSet) return null;
    if (offer.fieldsFit !== true) return null;
    const sp = resolveStandingPolicy(policy);
    if (sp.enabled !== true) return null;
    const callerKind = offer.callerKind;
    if (callerKind === "sign") return signTimedOfferOf(policy, rec, offer);
    if (callerKind !== "device" && callerKind !== "provider") return null;
    if (releaseSet && callerKind !== "provider") return null;
    // a set's every ref is checked against neverEntries (SR4)
    const entryRefs = callerKind === "device" || releaseSet ? offer.entryRefs : offer.releaseRef === null ? [] : [offer.releaseRef];
    const excluded = exclusionOf(sp, { callerKind, alwaysAsk: alwaysAskOf(policy, rec), assurance: offer.assurance, entryRefs });
    if (excluded !== null) return null;
    const ceilings = ceilingsOf(sp);
    const presets = timedPresets(ceilings);
    if (presets.length === 0) return null;
    return {
      callerKind,
      ceilings,
      presets,
      gitCollected: callerKind === "device" && offer.gitCollected === true,
      anyBody: callerKind === "provider" && offer.releaseRef === null && !releaseSet,
      releaseSet,
    };
  } catch {
    return null;
  }
}

/**
 * The timed option of a signing request (plan SB17, SB17a, SB18, SB20), or
 * null: only when a timed row could ever match it (`signMatchable`: a
 * hostbound login, or a git commit or tag with a repo) under the current
 * policy (its algorithm in `sign.algorithms`; forwarded only with
 * `sign.allowForwarded`), with signing on,
 * the device at least `sign.minAssurance` (and the standing section's
 * minimum, through `exclusionOf`), the entry not never-auto-approved, and
 * the ceilings SB20's: the standing section's `maxDays` and `minNotify`
 * with `sign.usesPerHour` (`signCeilingsOf`), never the standing section's
 * rate. The caller has checked state, tier, category and the standing
 * section. Never throws.
 */
function signTimedOfferOf(policy: TenantPolicy, rec: OfferRecord, offer: StandingOffer): TimedOffer | null {
  try {
    if (offer.signMatchable !== true || offer.releaseSet === true) return null;
    const sign = resolveSignPolicy(policy);
    if (sign.enabled !== true || !meetsAssurance(offer.assurance, sign.minAssurance)) return null;
    // SB20 at use: a row decides only while the request's algorithm is allowed and, when forwarded, forwarding is;
    // a row that could never match under the current policy is not offered (fail closed without the facts)
    if (typeof offer.signAlgorithm !== "string" || !(sign.algorithms as readonly string[]).includes(offer.signAlgorithm)) return null;
    if (offer.signForwarded !== false && (offer.signForwarded !== true || sign.allowForwarded !== true)) return null;
    const sp = resolveStandingPolicy(policy);
    const excluded = exclusionOf(sp, { callerKind: "sign", alwaysAsk: alwaysAskOf(policy, rec), assurance: offer.assurance, entryRefs: offer.entryRefs });
    if (excluded !== null) return null;
    const ceilings = signCeilingsOf(policy);
    if (ceilings === null) return null;
    const presets = timedPresets(ceilings);
    if (presets.length === 0) return null;
    return { callerKind: "sign", ceilings, presets, gitCollected: false, anyBody: false, releaseSet: false };
  } catch {
    return null;
  }
}

/** The S9 timed condition ("only while the git tree is clean"). */
const GIT_CLEAN_CONDITION = Object.freeze({ label: "git tree", re: "clean" });

function plain(v: unknown): Record<string, unknown> | null {
  return isRecord(v) ? v : null;
}

/**
 * The matcher of a timed spec, from the stored record only (§3.2, §3.3), all
 * `eq`. A device request: the stored binding (device, cwd, program, env with
 * versions as stored, passEnv, masking: "off" or absent) and the Display's `requestLine`. A provider
 * request: its own fields, and its release entry when it has one; a site
 * release set (SR7): target `site` with `eq` the site and `releases` from the
 * stored entries in their order, each ref `eq`, a version pinned exactly when
 * the entry has one, and no `release`. Throws when the record does not hold
 * what a spec needs.
 */
function timedMatcherOf(sql: SqlStorage, rec: StoredApproval, gitClean: boolean): Record<string, unknown> {
  if (rec.signRequest !== undefined) return signTimedMatcherOf(sql, rec, gitClean);
  const cols = deviceColumnsOf(sql, rec.approvalId);
  if (cols !== null) {
    const b = plain(readDeviceBinding(sql, rec.approvalId));
    if (b === null || b.deviceId !== cols.deviceId || !Array.isArray(b.env) || !Array.isArray(b.passEnv)) throw refusal("invalid_request");
    const requestLine = plain(rec.display)?.requestLine;
    const env = (b.env as unknown[]).map((e) => {
      const o = plain(e);
      if (o === null) throw refusal("invalid_request");
      return { name: o.name, ref: o.ref, field: o.field, ...(Object.hasOwn(o, "version") ? { version: o.version } : {}) };
    });
    // #77 NM9: masking is copied from the stored binding only; absent is on (no key), "off" is the one other value
    let masking: { masking?: "off" } = {};
    if (Object.hasOwn(b, "masking")) {
      if (b.masking !== "off") throw refusal("invalid_request");
      masking = { masking: "off" };
    }
    // the binding and the stored column (what the page showed) must agree
    if ((masking.masking ?? "on") !== cols.masking) throw refusal("invalid_request");
    return {
      callerKind: "device",
      deviceId: cols.deviceId,
      cwd: { eq: b.cwd },
      program: { eq: b.program },
      requestLine: { eq: requestLine },
      env,
      passEnv: [...(b.passEnv as unknown[])],
      conditions: gitClean ? [{ ...GIT_CLEAN_CONDITION }] : [],
      ...masking,
    };
  }
  if (gitClean) throw refusal("invalid_request");
  const set = rec.siteEntries;
  if (set !== undefined) {
    if (rec.targetKind !== SITE_TARGET_KIND || rec.releaseEntry !== undefined) throw refusal("invalid_request");
    return {
      callerKind: "provider",
      deployment: rec.deployment,
      principal: rec.principal,
      capability: { eq: rec.capability },
      ...(typeof rec.category === "string" ? { category: rec.category } : {}),
      targetKind: SITE_TARGET_KIND,
      targetValue: { eq: rec.targetValue },
      releases: set.map((e) => ({ host: e.host, ref: { eq: e.ref }, ...(typeof e.version === "string" ? { version: e.version } : {}) })),
    };
  }
  if (rec.release !== undefined && rec.releaseEntry === undefined) throw refusal("invalid_request");
  const entry = rec.releaseEntry;
  return {
    callerKind: "provider",
    deployment: rec.deployment,
    principal: rec.principal,
    capability: { eq: rec.capability },
    ...(typeof rec.category === "string" ? { category: rec.category } : {}),
    targetKind: rec.targetKind,
    targetValue: { eq: rec.targetValue },
    ...(entry !== undefined ? { release: { ref: { eq: entry.ref }, ...(typeof entry.version === "string" ? { version: entry.version } : {}) } } : {}),
  };
}

/**
 * SB17's timed matcher of a signing request, from the stored facts and the
 * stored signing device only: the device, the entry ref and the key's
 * fingerprint; for a login (hostbound only, SB17a) the user, exactly the
 * one destination and the hop chain in order; for git signing (a commit or
 * tag with a repo, SB18) the namespace and the repo, its origin when the
 * request had one. Anything else throws (never offered, fail closed).
 */
function signTimedMatcherOf(sql: SqlStorage, rec: StoredApproval, gitClean: boolean): Record<string, unknown> {
  const sign = rec.signRequest!;
  const deviceId = signDeviceOf(sql, rec.approvalId);
  if (gitClean || deviceId === null) throw refusal("invalid_request");
  const base = { callerKind: "sign", deviceId, entryRef: sign.entryRef, keyFingerprint: sign.key.fingerprint };
  if (sign.purpose === "login") {
    const l = sign.login;
    if (l === undefined || l.method !== HOSTBOUND_METHOD) throw refusal("invalid_request");
    return { ...base, purpose: "login", login: { user: l.user, destinations: [l.destination.fingerprint], hops: l.hops.map((h) => h.fingerprint) } };
  }
  const x = sign.sshsig;
  // SB28a: a hash-only SSHSIG is never standing (no repo, no git kind: nothing to scope a row by)
  if (x === undefined || x.hashOnly === true || x.namespace !== "git" || x.repo === undefined || (x.git?.kind !== "commit" && x.git?.kind !== "tag")) throw refusal("invalid_request");
  const repo = x.repo.origin !== undefined ? { root: x.repo.root, origin: x.repo.origin } : { root: x.repo.root };
  return { ...base, purpose: "sshsig", sshsig: { namespace: "git", repo } };
}

class StandingRefused extends Error {
  constructor(readonly detail: StandingRefusal) {
    super(detail);
  }
}

function refuse(detail: StandingRefusal): never {
  throw new StandingRefused(detail);
}

const INT = /^[1-9][0-9]{0,5}$/;
const STANDING_FIELD_SET: ReadonlySet<string> = new Set(STANDING_FIELDS);

/** An optional string field: absent and `""` are absent; anything that is not a string is refused. */
function opt(c: Record<string, unknown>, k: StandingField): string | undefined {
  if (!Object.hasOwn(c, k)) return undefined;
  const v = c[k];
  if (typeof v !== "string" || v.length > 64) refuse("invalid");
  return v === "" ? undefined : (v as string);
}

function optInt(c: Record<string, unknown>, k: StandingField): number | undefined {
  const v = opt(c, k);
  if (v === undefined) return undefined;
  if (!INT.test(v)) refuse("invalid");
  return Number(v);
}

/**
 * The raw timed spec for `choices` (or null for "(no)"), the matcher from
 * the stored record; validated by the caller with `validateSpec`. Throws
 * `StandingRefused`.
 */
function rawTimedSpec(sql: SqlStorage, rec: StoredApproval, choices: unknown, offer: TimedOffer): Record<string, unknown> | null {
  const c = plain(choices);
  if (c === null) refuse("invalid");
  const keys = Object.keys(c);
  if (keys.some((k) => !STANDING_FIELD_SET.has(k))) refuse("invalid");
  const life = opt(c, "standingLife");
  if (life === undefined) refuse("invalid");
  if (life === "no") {
    // "(no)" is the whole choice: nothing else may ride along
    if (keys.some((k) => k !== "standingLife")) refuse("invalid");
    return null;
  }
  if (!INT.test(life)) refuse("invalid");
  const minutes = Number(life);
  if (!offer.presets.includes(minutes)) refuse("invalid");

  // usesPerHour is a control only for a life above an hour; otherwise the row stores the ceiling (§3.5)
  const posted = optInt(c, "standingUsesPerHour");
  if (minutes <= 60 && posted !== undefined) refuse("invalid");
  const usesPerHour = posted ?? offer.ceilings.usesPerHour;
  const maxUses = optInt(c, "standingMaxUses");
  const notify = opt(c, "standingNotify") ?? offer.ceilings.minNotify;
  if (!(NOTIFY_LEVELS as readonly string[]).includes(notify)) refuse("invalid");

  const git = opt(c, "standingGitClean");
  if (git !== undefined && git !== "on") refuse("invalid");
  const gitClean = git === "on";
  if (gitClean && !offer.gitCollected) refuse("invalid");

  const tz = opt(c, "standingTz");
  // a posted zone is checked whether or not anything uses it: refused, never dropped (B2's rule, SA-R24)
  if (tz !== undefined && !isZoneName(tz)) refuse("invalid");
  let notBefore: number | undefined;
  const nb = opt(c, "standingNotBefore");
  if (nb !== undefined) {
    if (tz === undefined) refuse("invalid");
    const t = localToUtc(nb, tz);
    if (!t.ok) refuse(t.reason === "gap" || t.reason === "repeated" ? t.reason : "invalid");
    else notBefore = t.ms;
  }

  const start = opt(c, "standingWindowStart");
  const end = opt(c, "standingWindowEnd");
  let days: string[] | undefined;
  if (Object.hasOwn(c, "standingWindowDays")) {
    const d = c.standingWindowDays;
    if (!Array.isArray(d) || d.length > 7 || !d.every((x) => typeof x === "string" && x.length <= 3)) refuse("invalid");
    days = d.length === 0 ? undefined : [...d];
  }
  let window: Record<string, unknown> | undefined;
  if (start !== undefined || end !== undefined) {
    if (start === undefined || end === undefined || tz === undefined) refuse("invalid");
    window = { start, end, tz, ...(days !== undefined ? { days } : {}) };
  } else if (days !== undefined) refuse("invalid");
  const minIntervalSeconds = optInt(c, "standingMinInterval");

  let matcher: Record<string, unknown>;
  try {
    matcher = timedMatcherOf(sql, rec, gitClean);
  } catch {
    return refuse("invalid");
  }
  return {
    kind: "timed",
    matcher,
    life: { minutes },
    limits: {
      usesPerHour,
      notify,
      ...(maxUses !== undefined ? { maxUses } : {}),
      ...(notBefore !== undefined ? { notBefore } : {}),
      ...(window !== undefined ? { window } : {}),
      ...(minIntervalSeconds !== undefined ? { minIntervalSeconds } : {}),
    },
  };
}

/** The offer for `rec` now, from the store (D1) and `policy`; null when not offered. */
function currentOffer(state: UserState, rec: StoredApproval, policy: unknown): TimedOffer | null {
  if (policy === null || typeof policy !== "object") return null;
  return timedOfferOf(policy as TenantPolicy, rec, standingOffer(state, rec.approvalId));
}

/** The validated spec for posted `choices` at `now`, or null for "(no)". Throws `StandingRefused` (S16 `no_subscription` included). */
function chosenSpec(state: UserState, rec: StoredApproval, choices: unknown, policy: unknown, now: number): StandingSpec | null {
  const offer = currentOffer(state, rec, policy);
  if (offer === null) refuse("not_offered");
  const raw = rawTimedSpec(state.storage.sql, rec, choices, offer);
  if (raw === null) return null;
  let spec: StandingSpec;
  try {
    spec = validateSpec(raw, offer.ceilings, now);
  } catch (e) {
    return refuse(isRefusalCode(e, "unavailable") ? "unavailable" : "invalid");
  }
  // S16: the level in force needs a push and the owner has no stored subscription (approve checks again in its transaction)
  if (subscriptionNeeded(state, spec, offer.ceilings)) refuse("no_subscription");
  return spec;
}

function isRefusalCode(e: unknown, code: string): boolean {
  return e !== null && typeof e === "object" && (e as { code?: unknown }).code === code;
}

// ---------------------------------------------------------------------------
// Begin (T2)

export interface BeginApprovalInput {
  approvalId: string;
  /** Q10 identityRef of the verified identity (from the Worker, never from a request body). */
  identityRef: string;
  /** The tenant host. */
  rpID: string;
  /** The tenant policy's `requireDeviceBoundCredential`. */
  requireDeviceBoundCredential: boolean;
  /**
   * Present when the request posted any standing field (Card F1): the posted
   * choices and the current tenant policy. Refused (`standing`) unless the
   * timed option is offered for this approval.
   */
  standing?: { choices: Record<string, unknown>; policy: TenantPolicy };
}

/** Step 1: nonce, ceremony slot and request options for a pending T2 approval. */
export async function beginApproval(state: UserState, p: BeginApprovalInput, deps: ServiceDeps = {}): Promise<BeginApprovalResult> {
  if (!isId(p?.approvalId) || !isDigestHex(p.identityRef) || !isRpHost(p.rpID)) return { ok: false, reason: "not_found" };
  const rec = getForOwner(state, p.approvalId, deps);
  if (rec === null) return { ok: false, reason: "not_found" };
  if (rec.state !== "pending") return conflictOf(rec);
  if (rec.tier !== 2) return { ok: false, reason: "not_passkey" };
  const strict = deviceBoundRequired(rec, p.requireDeviceBoundCredential);
  const allow = listCredentials(state)
    .filter((c) => c.suspendedAt === null && (!strict || !c.backupEligible))
    .map((c) => c.credentialId);
  if (allow.length === 0) return { ok: false, reason: "no_passkey" };
  const sql = state.storage.sql;
  const binding: NonceBinding = { approvalId: rec.approvalId, identityRef: p.identityRef, bindingDigest: rec.displaySnapshotDigest };
  const now = state.now();
  let spec: StandingSpec | null = null;
  let digest = "";
  if (p.standing !== undefined) {
    try {
      spec = chosenSpec(state, rec, p.standing?.choices, p.standing?.policy, now);
      if (spec !== null) {
        // at the live-row cap the row could never be created: say so before the passkey step (approve checks again)
        if (liveCount(sql, now) >= MAX_LIVE_STANDING) return { ok: false, reason: "standing", detail: "unavailable" };
        digest = specDigestSync(spec);
      }
    } catch (e) {
      return { ok: false, reason: "standing", detail: e instanceof StandingRefused ? e.detail : "unavailable" };
    }
  }
  let nonce: string;
  try {
    nonce = state.storage.transactionSync(() => {
      // mint also makes this nonce the user's one current passkey ceremony (P1-06, decision 31)
      const n = mint(sql, binding, now);
      // D2: staged in the same transaction, after the mint, with the same now; a refusal rolls the mint back
      if (spec !== null) stageSpecInTx(sql, n, rec.approvalId, spec, digest, now);
      return n;
    });
  } catch (e) {
    if (spec === null) throw e;
    return { ok: false, reason: "standing", detail: "unavailable" };
  }
  const challenge = await approvalChallenge(rec, nonce, state.who, digest);
  const options = await authenticationOptions({ rpID: p.rpID, challenge: challenge.bytes, allowCredentialIds: allow });
  return { ok: true, nonce, options };
}

// ---------------------------------------------------------------------------
// The passkey Decision (steps 2 and 3)

export interface PasskeyCeremonyInput {
  actor: Actor;
  identityRef: string;
  nonce: string;
  response: AuthenticationResponseJSON;
  rpID: string;
  /** Exactly `https://<rpID>`. */
  origin: string;
  requireDeviceBoundCredential: boolean;
}

export type PasskeyDecision =
  | { ok: true; decision: Decision; sideEffects: NonNullable<ApplyDecisionInput["sideEffects"]> }
  | { ok: false; reason: AssertionRefusal | "device_bound" | "malformed" };

type ChallengeRecord = ApprovalChallengeFields & Pick<ApprovalRecord, "category">;

/**
 * Verifies the assertion for `rec` (the stored record, read by the caller in
 * this object) and returns the `Decision` plus the commit to run inside
 * `applyDecision`. Never writes, except that a counter fault suspends the
 * credential (inside `verifyUserAssertion`, §5.8).
 */
export async function passkeyDecision(state: UserState, rec: ChallengeRecord, p: PasskeyCeremonyInput, standingSpecDigest = ""): Promise<PasskeyDecision> {
  if (!isToken(p?.nonce) || !isDigestHex(p.identityRef) || typeof p.response !== "object" || p.response === null) return { ok: false, reason: "malformed" };
  const identityRef = p.identityRef;
  const expect: NonceBinding = { approvalId: rec.approvalId, identityRef, bindingDigest: rec.displaySnapshotDigest };
  // recomputed from the stored record and the stored nonce's value, never taken from the request
  const challenge = await approvalChallenge(rec, p.nonce, state.who, standingSpecDigest);
  // decision 31: verifyUserAssertion refuses a superseded ceremony as `replay` before it looks at the counter
  const v = await verifyUserAssertion(state, { response: p.response, challenge: challenge.b64url, origin: p.origin, rpID: p.rpID, nonce: p.nonce, expect });
  if (!v.ok) return { ok: false, reason: v.reason };
  if (deviceBoundRequired(rec, p.requireDeviceBoundCredential)) {
    const row = getCredential(state, v.credentialId);
    if (row === null || row.backupEligible) return { ok: false, reason: "device_bound" };
  }
  const credentialRef = await ref12(v.credentialId);
  const decision: Decision = {
    outcome: "approved",
    actor: { issuer: p.actor.issuer, subject: p.actor.subject },
    // decision 38: whole seconds, the time of this verified assertion
    assurance: { userVerified: v.userVerified, authTime: Math.floor(state.now() / 1000), method: "passkey" },
    evidence: { credentialRef },
  };
  const nonce = p.nonce;
  const sideEffects = (txSql: SqlStorage, locked: Readonly<StoredApproval>): void => {
    const now = state.now();
    // commitAssertionInTx ends the ceremony slot, consumes the nonce and stores the counter (P1-06);
    // decision 38: the binding comes from the locked record being decided
    commitAssertionInTx(txSql, {
      nonce,
      expect: { approvalId: locked.approvalId, identityRef, bindingDigest: locked.displaySnapshotDigest },
      credentialId: v.credentialId,
      newCounter: v.newCounter,
      now,
    });
  };
  return { ok: true, decision, sideEffects };
}

/** A session Decision (T1 approve, or decline): `authTime` is the verified identity's, in seconds. */
export function sessionDecision(outcome: Decision["outcome"], actor: Actor, authTime: number): Decision {
  return {
    outcome,
    actor: { issuer: actor?.issuer, subject: actor?.subject },
    assurance: { userVerified: false, authTime, method: "session" },
    evidence: null,
  };
}

export interface ApproveWithAssertionInput extends PasskeyCeremonyInput {
  approvalId: string;
  /** The userId the verified identity resolved to through identity_link (the Worker's `ctx.userId`). */
  actorUserId: string;
  /**
   * The current tenant policy (Card F1). Read only when a standing spec was
   * staged with this nonce; without it such a ceremony is refused (SA1).
   */
  policy?: TenantPolicy;
}

/**
 * Inside the decision's transaction, after the passkey commit consumed the
 * nonce (D2 duties): takes the spec staged under `nonce` with the digest the
 * challenge bound, re-checks the offer and the spec against the current
 * policy, and creates the row from the locked record. Any failure throws,
 * so the decision aborts and the approval stays pending: never an ordinary
 * approval when the user signed for a standing one.
 */
function createTimedInTx(
  state: UserState,
  fx: Effects,
  a: { sql: SqlStorage; locked: Readonly<StoredApproval>; nonce: string; digest: string; policy: unknown; credentialRef: string },
): void {
  const now = state.now();
  const taken = takeStagedSpecInTx(a.sql, a.nonce, a.locked.approvalId, a.digest, now);
  if (taken === null) throw refusal("invalid_request");
  const offer = currentOffer(state, a.locked as StoredApproval, a.policy);
  if (offer === null || taken.spec.kind !== "timed" || !offer.presets.includes(taken.spec.life.minutes)) throw refusal("invalid_request");
  // what was staged is still what the stored record builds (the matcher never comes from anywhere else)
  const gitClean = taken.spec.matcher.callerKind === "device" && taken.spec.matcher.conditions.length > 0;
  if (gitClean && !offer.gitCollected) throw refusal("invalid_request");
  const rebuilt = parseStoredSpec({ ...(JSON.parse(canonicalSpec(taken.spec)) as Record<string, unknown>), matcher: timedMatcherOf(a.sql, a.locked as StoredApproval, gitClean) });
  if (canonicalSpec(rebuilt) !== canonicalSpec(taken.spec)) throw refusal("invalid_request");
  // S16: the subscription may have been removed (or the tenant minimum raised) since begin
  if (subscriptionNeeded(state, taken.spec, offer.ceilings)) throw refusal("invalid_request");
  const r = createStandingInTx(state, fx, {
    spec: taken.spec,
    specDigest: taken.specDigest,
    ceilings: offer.ceilings,
    now,
    credentialRef: a.credentialRef,
    policyVersion: (a.policy as TenantPolicy).version,
    fromApprovalId: a.locked.approvalId,
  });
  if (!r.ok) throw refusal("invalid_request");
}

/** Steps 2 and 3 for a T2 approval. */
export async function approveWithAssertion(state: UserState, p: ApproveWithAssertionInput, deps: ServiceDeps = {}): Promise<DecideResult> {
  if (!isId(p?.approvalId)) return { ok: false, reason: "not_found" };
  const rec = getForOwner(state, p.approvalId, deps);
  if (rec === null) return { ok: false, reason: "not_found" };
  if (rec.state !== "pending") return conflictOf(rec);
  // D2: the staged digest is read before the (async) assertion check; the challenge is computed over it
  const digest = stagedDigest(state.storage.sql, p.nonce, rec.approvalId, state.now()) ?? "";
  const d = await passkeyDecision(state, rec, p, digest);
  if (!d.ok) {
    if (d.reason === "counter") {
      const id = (p.response as { id?: unknown }).id;
      return { ok: false, reason: "counter", credentialId: typeof id === "string" ? id : "", usable: countUsable(state) };
    }
    return { ok: false, reason: "refused", detail: d.reason };
  }
  if (digest === "") {
    return fromApply(applyDecision(state, { approvalId: rec.approvalId, decision: d.decision, actorUserId: p.actorUserId, sideEffects: d.sideEffects }, deps));
  }
  const fx = effects();
  const nonce = p.nonce;
  const policy = p.policy;
  // SA-R29: the ref of the credential that made this assertion, as the decision's credentialRef
  const credentialRef = (d.decision.evidence as { credentialRef?: unknown } | null)?.credentialRef;
  const sideEffects = (sql: SqlStorage, locked: Readonly<StoredApproval>): void => {
    // the passkey commit first (it consumes the nonce), then the take, in the same transaction
    d.sideEffects(sql, locked);
    if (typeof credentialRef !== "string") throw refusal("invalid_request");
    createTimedInTx(state, fx, { sql, locked, nonce, digest, policy, credentialRef });
  };
  const result = fromApply(applyDecision(state, { approvalId: rec.approvalId, decision: d.decision, actorUserId: p.actorUserId, sideEffects }, deps));
  if (!result.ok) return result;
  // the row committed with the decision: its audit lines go out, and the alarm covers its expiry (D1)
  publish(state, fx, deps);
  await armStandingAlarm(state);
  return { ...result, standingCreated: true };
}

export interface SessionDecisionInput {
  approvalId: string;
  actor: Actor;
  actorUserId: string;
  /** `VerifiedIdentity.authTime` (seconds). */
  authTime: number;
}

/** T1 approve: the session's freshness is checked against the record's tier by `applyDecision`. */
export function approveWithSession(state: UserState, p: SessionDecisionInput, deps: ServiceDeps = {}): DecideResult {
  return fromApply(applyDecision(state, { approvalId: p?.approvalId, decision: sessionDecision("approved", p?.actor, p?.authTime), actorUserId: p?.actorUserId }, deps));
}

/** Decline: approver only, no passkey (§5.4). */
export function declineApproval(state: UserState, p: SessionDecisionInput, deps: ServiceDeps = {}): DecideResult {
  return fromApply(applyDecision(state, { approvalId: p?.approvalId, decision: sessionDecision("denied", p?.actor, p?.authTime), actorUserId: p?.actorUserId }, deps));
}

// ---------------------------------------------------------------------------
// Suspension notice (§5.8 "the user and tenant admins are notified", decision 37)

export type SuspensionAudience = "owner" | "admin";

/** A suspension notice stays deliverable for a day. */
const SUSPENSION_TTL_SECONDS = 86_400;

/** The notifier payload for `audience`, by explicit equality (never built from the RPC argument); null for anything else. */
function suspensionKind(audience: unknown): "suspended-owner" | "suspended-admin" | null {
  if (audience === "owner") return "suspended-owner";
  if (audience === "admin") return "suspended-admin";
  return null;
}

async function notifyOne(n: Notifier, sub: StoredSubscription): Promise<NotifyResult> {
  try {
    return await n.notify(toPushSubscription(sub), { ttlSeconds: SUSPENSION_TTL_SECONDS });
  } catch {
    return { outcome: "retry", status: null };
  }
}

/**
 * Sends the suspension notice for `audience` to every push subscription of
 * this object, in parallel, once through the shared notifier (best effort;
 * never throws; no retry pass). A `gone` subscription is deleted and recorded
 * as for an approval push; a `config` outcome (broken VAPID, a subscription
 * that cannot be encrypted to, or a 400, 403 or 413 from the push service)
 * writes a `push.config-fault` line, as the recovery notice does (Q1).
 */
export async function notifySuspension(
  state: UserState,
  p: { host: string; audience: SuspensionAudience },
  deps: ServiceDeps = {},
): Promise<{ notified: number }> {
  try {
    const kind = suspensionKind(p?.audience);
    const host = p?.host;
    if (kind === null || !isTenantHost(host)) return { notified: 0 };
    const subs = listSubscriptions(state);
    if (subs.length === 0) return { notified: 0 };
    const notifier = await createNotifier(state.env, { host, payload: kind, now: () => state.now(), ...(deps.fetch ? { fetch: deps.fetch } : {}) });
    const results = await Promise.all(subs.map((s) => notifyOne(notifier, s)));
    const fx = effects();
    state.storage.transactionSync(() => applyPushOutcomesInTx(state, subs.map((s, i) => [s, results[i]!] as const), fx, { configFault: true }));
    publish(state, fx, deps);
    return { notified: results.filter((r) => r.outcome === "ok").length };
  } catch {
    return { notified: 0 };
  }
}

// ---------------------------------------------------------------------------
// RPC surface (P1-13 delegates one line per method)

export interface ApproveServiceRpc {
  beginApproval(a: BeginApprovalInput): Promise<BeginApprovalResult>;
  approveWithAssertion(a: ApproveWithAssertionInput): Promise<DecideResult>;
  approveWithSession(a: SessionDecisionInput): Promise<DecideResult>;
  declineApproval(a: SessionDecisionInput): Promise<DecideResult>;
  notifySuspension(a: { host: string; audience: SuspensionAudience }): Promise<{ notified: number }>;
}

/** Every method checks the object binding (Q18) before anything else (decision 38). */
export function approveServiceRpc(state: UserState, deps: ServiceDeps = {}): ApproveServiceRpc {
  const bound =
    <A, R>(fn: (s: UserState, a: A, d: ServiceDeps) => R | Promise<R>) =>
    async (a: A): Promise<R> => {
      bindWho(state);
      return fn(state, a, deps);
    };
  return {
    beginApproval: bound(beginApproval),
    approveWithAssertion: bound(approveWithAssertion),
    approveWithSession: bound(approveWithSession),
    declineApproval: bound(declineApproval),
    notifySuspension: bound(notifySuspension),
  };
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * The configured standing approval ceremony of `/grants` (plan 2026-12-08
 * §4.3, S3, S5, S8, S13; Card G1), the user-object half.
 *
 *   beginStandingCreate({ identityRef, rpID, spec, policy })
 *     The current tenant policy's `standing` section (`resolveStandingPolicy`;
 *     malformed → `unavailable`; `enabled` false → `disabled`), then the
 *     posted raw spec through B1's `validateSpec` against those ceilings at
 *     the server clock (refused, never clamped → `invalid_spec`). Only a
 *     `configured` spec; a device spec must name this user's own active
 *     device. Then, in ONE `transactionSync`, `mint` a nonce for purpose
 *     `standing-create` bound to this identity and the spec digest, and
 *     `stageSpecInTx` the spec under it (D2). Answers the assertion options
 *     over `challengeFor` (the standing challenge: nonce, tenant, userId,
 *     spec digest) for this user's usable passkeys, user verification
 *     required (`authenticationOptions`, as every ceremony on this site).
 *
 *   finishStandingCreate({ identityRef, rpID, origin, nonce, assertion, policy, label, fromApprovalId? })
 *     D2's caller duties, in order: the policy again (disabled → nothing is
 *     spent); `d = stagedDigest(nonce, null)` (peek; null → `replay`); the
 *     binding `{ purpose: "standing-create", identityRef, bindingDigest: d }`
 *     must be exactly the nonce's (else `verifyUserAssertion` answers
 *     `replay`); the assertion is verified over `standingChallenge(nonce,
 *     tenant, userId, d)` by the site's one verification path
 *     (`verifyUserAssertion`: current ceremony, live nonce, own unsuspended
 *     credential, UP and UV, origin, counter rule). Then ONE transaction:
 *     `commitAssertionInTx` (ends the ceremony, consumes the nonce, stores the
 *     counter), `takeStagedSpecInTx(…, d)` (null → throw: nothing is
 *     created), `createStandingInTx` (validates the spec again against the
 *     CURRENT ceilings at the commit's `now`, the device rule, the 50-row
 *     cap) with the asserting credential's `ref12`, the policy version, the
 *     label and the optional `fromApprovalId` (this user's own approval, or
 *     refused). After the commit: `publish` and `armStandingAlarm`. The spec
 *     is never taken from the request at create: only the staged one.
 *     A refusal inside the transaction rolls everything back (`rejected`,
 *     no detail). A `fromApprovalId` whose script review is still running,
 *     or red or dangerous (`reviewBlocksStanding`, SR-D23), is refused the
 *     same way, and `standingPrefill` gives null for it.
 *
 *   standingPrefill(approvalId)
 *     `/grants?from=<approvalId>` (SA-R11): the form values from a past
 *     approval of this user's own object, every string field `eq`; null for
 *     an unknown approval or one that is not this user's (the route's one
 *     404). A device approval gives its device, the Display's `requestLine`
 *     and the stored entry set; `cwd`, `program` and `passEnv` only while the
 *     stored binding exists. A provider approval gives its deployment,
 *     principal, capability, category, target and release entry; a site
 *     release set approval (#72, SR10) its `site` target and each stored
 *     set entry as `standingSetHost<i>`, `standingSetRef<i>` and, when it
 *     has one, `standingSetVersion<i>` (i from 0, in stored order). Prefill
 *     binds nothing: the server validates whatever is posted.
 *
 * Signing rows (plan P10; SB17, SB19, SB20): a spec whose matcher is
 * `callerKind: "sign"` is validated, created and listed under SB20's
 * ceilings (`signCeilingsOf`: `sign.usesPerHour` with the standing
 * section's `maxDays` and `minNotify`), never the standing rate; it needs
 * `sign.enabled` (else `invalid_spec` at begin, `rejected` at finish) and
 * names this user's own active device, checked at begin like a device spec.
 *
 * `configuredSpecFromForm(form, { now, ceilings, signCeilings? })` is the pure, Worker-side
 * conversion of the posted `/grants` form into a raw configured spec (each
 * string field exact or regex per its toggle; conditions; the narrowing
 * controls; local times through B2's `localToUtc` with the posted zone,
 * refusing a malformed, out-of-range, gap or repeated time). A device form's
 * no-masking box (`standingNoMasking`, #77) gives `masking: "off"`; the box
 * on another kind, or a value other than a checkbox's, is `invalid`. A provider
 * form whose target kind is `site` (SR10) names a site release set in the
 * editor's repeated fields (`standingSetHost`, `standingSetRef`,
 * `standingSetRefMode`, `standingSetVersion`, each an array, one item per
 * row): the non-blank rows become `releases` in posted order, never sorted
 * (fewer than two rows is `out_of_range`, hosts not in strictly ascending
 * UTF-8 byte order `order`, both on `standingSetHost`; a version outside
 * the version grammar `invalid` on `standingSetVersion`), with no single
 * release and the site exact; a non-blank row under another target kind is
 * refused. A Signing form (`standingCallerKind` `sign`, only with
 * `signCeilings`) gives SB17's matcher: device, entry ref, key fingerprint
 * and purpose; for a login the user, the destination host keys one per line
 * (a set: sorted and made unique) and the hops one per line in order
 * (none: direct only); for git the repo root (absolute) and the origin when
 * given; its rate defaults to and is bounded by `sign.usesPerHour`. It reports
 * per-field problems by field NAME and fixed code only (a regex as
 * `invalid` or `too_complex` through `patternProblem`), never the value.
 * It decides nothing: `beginStandingCreate` validates its output again.
 *
 * Nothing here logs or audits request text (SA8): D1's `standing.created`
 * line is the only line this ceremony writes.
 */
import type { AuthenticationResponseJSON, PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { compareUtf8, isDeviceId, isReleaseVersion, PP_DEPLOYMENT, RELEASE_SET_LIMITS, SIGN_LIMITS, SITE_TARGET_KIND } from "@papers-please/contract";
import { readDeviceBinding } from "../device/binding-state";
import { isDigestHex } from "../passkeys/challenge";
import { authenticationOptions } from "../passkeys/webauthn";
import { patternProblem } from "../standing/engine";
import {
  ceilingsOf,
  effectiveLimits,
  HHMM,
  MAX_USES_MAX,
  MIN_INTERVAL_MAX_SECONDS,
  NOT_BEFORE_PAST_SLACK_SECONDS,
  NOTIFY_LEVELS,
  SIGN_DESTINATIONS_MAX,
  SIGN_HOPS_MAX,
  specDigest,
  validateSpec,
  WEEKDAYS,
  type StandingCeilings,
  type StandingSpec,
} from "../standing/spec";
import { stagedDigest, stageSpecInTx, takeStagedSpecInTx } from "../standing/staging";
import { isZoneName, localToUtc } from "../standing/time";
import { resolveSignPolicy, resolveStandingPolicy, type StandingPolicy, type TenantPolicy } from "../tenant/policy";
import { isRefusal, refusal } from "../util/errors";
import { isId, isToken } from "../util/ids";
import { ref12 } from "../util/lp";
import { deviceColumnsOf, effects, publish, rowById, type ServiceDeps } from "./approvals";
import { commitAssertionInTx, countUsable, usableCredentialIds, verifyUserAssertion, type AssertionRefusal } from "./credentials";
import { getDevice, isActive } from "./devices";
import { signCeilingsOf } from "./sign-service";
import { bindWho } from "./meta";
import { challengeFor, mint, type NonceBinding } from "./nonces";
import { armStandingAlarm, createStandingInTx, isLabel, liveCount, MAX_LIVE_STANDING } from "./standing";
import { listSubscriptions } from "./subscriptions";
import { ensureUserSchema } from "../storage/migrate";
import { readReview } from "./review-store";
import type { UserState } from "./state";

// ---------------------------------------------------------------------------
// Types

export interface BeginStandingInput {
  /** Q10 identityRef of the verified identity (from the Worker, never from a request body). */
  identityRef: string;
  /** The tenant host. */
  rpID: string;
  /** The raw configured spec (`configuredSpecFromForm`); validated here. */
  spec: unknown;
  /** The current tenant policy (the Worker's `currentPolicy()`). */
  policy: TenantPolicy;
}

export type BeginStandingResult =
  | { ok: true; nonce: string; options: PublicKeyCredentialRequestOptionsJSON; specDigest: string }
  | { ok: false; reason: "disabled" | "invalid_spec" | "no_passkey" | "unavailable" | "too_many" | "no_subscription" };

export interface FinishStandingInput {
  identityRef: string;
  rpID: string;
  /** Exactly `https://<rpID>`. */
  origin: string;
  nonce: string;
  assertion: AuthenticationResponseJSON;
  /** The current tenant policy, read again at create. */
  policy: TenantPolicy;
  /** The owner's label (≤ 60 units of clean text; D1 checks it). */
  label: string;
  /** The approval the form was prefilled from (`?from=`), this user's own. */
  fromApprovalId?: string;
}

export type FinishStandingResult =
  | { ok: true; standingId: string; notAfter: number }
  | { ok: false; reason: Exclude<AssertionRefusal, "counter"> | "rejected" | "disabled" | "too_many" | "unavailable" | "no_subscription" }
  | { ok: false; reason: "counter"; usable: number; credentialId: string };

/** The `/grants` New form's values prefilled from a past approval (SA-R11); every value a string. */
export type StandingPrefill = Record<string, string>;

export interface StandingCeremonyRpc {
  beginStandingCreate(p: BeginStandingInput): Promise<BeginStandingResult>;
  finishStandingCreate(p: FinishStandingInput): Promise<FinishStandingResult>;
  /** Null unless `approvalId` is an approval in this user's own object. */
  standingPrefill(approvalId: string): Promise<StandingPrefill | null>;
}

// ---------------------------------------------------------------------------
// Helpers

/** The `standing` section and its ceilings, or the refusal. */
function sectionOf(policy: unknown): { ok: true; section: StandingPolicy; version: number } | { ok: false; reason: "disabled" | "unavailable" } {
  let section: StandingPolicy;
  try {
    section = resolveStandingPolicy(policy as TenantPolicy);
  } catch {
    return { ok: false, reason: "unavailable" };
  }
  const version = (policy as { version?: unknown }).version;
  if (typeof version !== "number" || !Number.isSafeInteger(version) || version < 0) return { ok: false, reason: "unavailable" };
  if (section.enabled !== true) return { ok: false, reason: "disabled" };
  return { ok: true, section, version };
}

function bindingOf(identityRef: string, digest: string): NonceBinding {
  return { purpose: "standing-create", identityRef, bindingDigest: digest };
}

/**
 * S16 (owner decision, 2026-12-09): whether creating `spec` under the current
 * `ceilings` needs a stored push subscription this owner does not have. The
 * level in force is the louder of the spec's `notify` and the tenant's
 * `minNotify` (S7, `effectiveLimits`); `digest` and `push` need a push,
 * `history` does not. Ceilings that cannot be read count as needing one
 * (fail closed). Read from this user's own object, never from a request.
 * Both creation paths call it at begin and again inside the create
 * transaction.
 */
export function subscriptionNeeded(state: UserState, spec: StandingSpec, ceilings: StandingCeilings): boolean {
  let level: string;
  try {
    level = effectiveLimits(spec, ceilings).notify;
  } catch {
    return true;
  }
  if (level === "history") return false;
  return listSubscriptions(state).length === 0;
}

/**
 * A device or signing spec's device must be this user's own active device
 * (the store enforces it again at create); a provider spec names none.
 */
function deviceOk(state: UserState, spec: StandingSpec, now: number): boolean {
  const m = spec.matcher;
  if (m.callerKind !== "device" && m.callerKind !== "sign") return true;
  const d = getDevice(state, m.deviceId);
  return d !== null && isActive(d, now);
}

/** Whether the posted raw spec names a signing matcher (`matcher.callerKind === "sign"`), read without calling an accessor. */
function rawIsSign(raw: unknown): boolean {
  if (raw === null || typeof raw !== "object") return false;
  const d = Object.getOwnPropertyDescriptor(raw, "matcher");
  const m: unknown = d !== undefined && "value" in d ? d.value : undefined;
  if (m === null || typeof m !== "object") return false;
  const k = Object.getOwnPropertyDescriptor(m, "callerKind");
  return k !== undefined && "value" in k && k.value === "sign";
}

/**
 * The ceilings a spec is validated, created and listed under: the standing
 * section's (`ceilingsOf`), or for a signing spec SB20's (`signCeilingsOf`:
 * `sign.usesPerHour` with the standing section's `maxDays` and `minNotify`),
 * never the standing rate. A signing spec needs `sign.enabled`
 * (`disabled`); a sign section that does not validate is `unavailable`.
 */
function ceilingsFor(policy: unknown, section: StandingPolicy, sign: boolean): { ok: true; ceilings: StandingCeilings } | { ok: false; reason: "disabled" | "unavailable" } {
  if (!sign) return { ok: true, ceilings: ceilingsOf(section) };
  let enabled: boolean;
  try {
    enabled = resolveSignPolicy(policy as TenantPolicy).enabled === true;
  } catch {
    return { ok: false, reason: "unavailable" };
  }
  if (!enabled) return { ok: false, reason: "disabled" };
  const ceilings = signCeilingsOf(policy as TenantPolicy);
  return ceilings === null ? { ok: false, reason: "unavailable" } : { ok: true, ceilings };
}

// ---------------------------------------------------------------------------
// Begin

export async function beginStandingCreate(state: UserState, p: BeginStandingInput): Promise<BeginStandingResult> {
  if (p === null || typeof p !== "object" || !isDigestHex(p.identityRef)) throw refusal("invalid_request");
  const sec = sectionOf(p.policy);
  if (!sec.ok) return { ok: false, reason: sec.reason };
  const now = state.now();
  const sign = rawIsSign(p.spec);
  const limits = ceilingsFor(p.policy, sec.section, sign);
  // a signing spec with signing off is a spec the policy refuses (the route's "standing approvals are off" would mislead)
  if (!limits.ok) return { ok: false, reason: limits.reason === "disabled" ? "invalid_spec" : "unavailable" };
  let spec: StandingSpec;
  try {
    spec = validateSpec(p.spec, limits.ceilings, now);
  } catch {
    return { ok: false, reason: "invalid_spec" };
  }
  // the ceilings were chosen from the raw spec: the validated one must be of the same kind (fail closed)
  if ((spec.matcher.callerKind === "sign") !== sign) return { ok: false, reason: "invalid_spec" };
  if (spec.kind !== "configured" || !deviceOk(state, spec, now)) return { ok: false, reason: "invalid_spec" };
  const allow = usableCredentialIds(state);
  if (allow.length === 0) return { ok: false, reason: "no_passkey" };
  // S16: before any nonce or staging (create checks again in its transaction)
  if (subscriptionNeeded(state, spec, limits.ceilings)) return { ok: false, reason: "no_subscription" };
  // SA-R34: at the 50-row cap, refuse before any nonce or staging (create checks again in its transaction)
  ensureUserSchema(state.storage.sql);
  if (liveCount(state.storage.sql, now) >= MAX_LIVE_STANDING) return { ok: false, reason: "too_many" };
  const digest = await specDigest(spec);
  const binding = bindingOf(p.identityRef, digest);
  const sql = state.storage.sql;
  let nonce: string;
  try {
    // D2 duty: mint and stage in one transaction, with the same `now`
    nonce = state.storage.transactionSync(() => {
      const n = mint(sql, binding, now);
      stageSpecInTx(sql, n, null, spec, digest, now);
      return n;
    });
  } catch (e) {
    if (isRefusal(e)) return { ok: false, reason: "invalid_spec" };
    throw e;
  }
  const c = await challengeFor(state, binding, nonce);
  const options = await authenticationOptions({ rpID: p.rpID, challenge: c.bytes, allowCredentialIds: allow });
  return { ok: true, nonce, options, specDigest: digest };
}

// ---------------------------------------------------------------------------
// Script review (SR-D23)

/**
 * Whether `approvalId`'s review keeps any standing approval from being made
 * from it: still running, or finished red (`incomplete`, `contradicts`) or
 * dangerous. No review row: false. A row that cannot be read: true (fail
 * closed). The page hides the offer for the same states (`review-box.ts`).
 */
export function reviewBlocksStanding(sql: SqlStorage, approvalId: string): boolean {
  try {
    const r = readReview(sql, approvalId);
    if (r === null) return false;
    if (r.state === "reviewing") return true;
    if (r.state !== "done") return false;
    return r.dangerous === true || r.accuracy === "incomplete" || r.accuracy === "contradicts";
  } catch {
    return true;
  }
}

// ---------------------------------------------------------------------------
// Finish

const TOO_MANY = Symbol("too-many");
const NO_SUBSCRIPTION = Symbol("no-subscription");

export async function finishStandingCreate(state: UserState, p: FinishStandingInput, deps: ServiceDeps = {}): Promise<FinishStandingResult> {
  if (p === null || typeof p !== "object" || !isDigestHex(p.identityRef)) throw refusal("invalid_request");
  if (!isToken(p.nonce) || typeof p.assertion !== "object" || p.assertion === null) return { ok: false, reason: "malformed" };
  const sec = sectionOf(p.policy);
  if (!sec.ok) return { ok: false, reason: sec.reason };
  const sql = state.storage.sql;
  // D2 duty: peek the staged digest before the assertion check; it must be the nonce's own binding digest
  const d = stagedDigest(sql, p.nonce, null, state.now());
  if (d === null) return { ok: false, reason: "replay" };
  const binding = bindingOf(p.identityRef, d);
  const c = await challengeFor(state, binding, p.nonce);
  const v = await verifyUserAssertion(state, { response: p.assertion, challenge: c.b64url, origin: p.origin, rpID: p.rpID, nonce: p.nonce, expect: binding });
  if (!v.ok) {
    if (v.reason === "counter") {
      const id = (p.assertion as { id?: unknown }).id;
      return { ok: false, reason: "counter", usable: countUsable(state), credentialId: typeof id === "string" ? id : "" };
    }
    return { ok: false, reason: v.reason };
  }
  const credentialRef = await ref12(v.credentialId);
  const fromApprovalId = p.fromApprovalId;
  const fx = effects();
  let created: { standingId: string; notAfter: number };
  try {
    created = state.storage.transactionSync(() => {
      const now = state.now();
      commitAssertionInTx(sql, { nonce: p.nonce, expect: binding, credentialId: v.credentialId, newCounter: v.newCounter, now });
      // D2 duty: take with the digest the assertion was verified over; null after a non-null peek aborts
      const staged = takeStagedSpecInTx(sql, p.nonce, null, d, now);
      if (staged === null) throw refusal("invalid_request");
      if (fromApprovalId !== undefined) {
        const a = isId(fromApprovalId) ? rowById(sql, fromApprovalId) : null;
        // SA-R46: the owner's own approval, and only one that was approved; any other state is an unknown id
        if (a === null || a.approverUserId !== state.who.userId || a.state !== "approved") throw refusal("invalid_request");
        // SR-D23: never from an approval whose review is running, red or dangerous
        if (reviewBlocksStanding(sql, a.approvalId)) throw refusal("invalid_request");
      }
      // the CURRENT ceilings of the staged spec's kind: SB20's for a signing spec (signing off since begin: rejected)
      const c = ceilingsFor(p.policy, sec.section, staged.spec.matcher.callerKind === "sign");
      if (!c.ok) throw refusal("invalid_request");
      // S16: the subscription may have been removed since begin
      if (subscriptionNeeded(state, staged.spec, c.ceilings)) throw NO_SUBSCRIPTION;
      const r = createStandingInTx(state, fx, {
        spec: staged.spec,
        specDigest: staged.specDigest,
        ceilings: c.ceilings,
        now,
        credentialRef,
        policyVersion: sec.version,
        label: p.label,
        ...(fromApprovalId !== undefined ? { fromApprovalId } : {}),
      });
      if (!r.ok) throw TOO_MANY;
      return { standingId: r.standingId, notAfter: r.notAfter };
    });
  } catch (e) {
    if (e === TOO_MANY) return { ok: false, reason: "too_many" };
    if (e === NO_SUBSCRIPTION) return { ok: false, reason: "no_subscription" };
    if (isRefusal(e)) return { ok: false, reason: "rejected" };
    throw e;
  }
  publish(state, fx, deps);
  await armStandingAlarm(state);
  return { ok: true, ...created };
}

// ---------------------------------------------------------------------------
// Prefill (SA-R11)

interface EntryLike {
  name?: unknown;
  ref?: unknown;
  field?: unknown;
  version?: unknown;
}

/** One `NAME=ref[@version]#field` line per entry (the form's env grammar). */
export function envLines(entries: readonly EntryLike[]): string {
  return entries
    .filter((e) => typeof e.name === "string" && typeof e.ref === "string" && typeof e.field === "string")
    .map((e) => `${e.name as string}=${e.ref as string}${typeof e.version === "string" ? `@${e.version}` : ""}#${e.field as string}`)
    .join("\n");
}

export function standingPrefill(state: UserState, approvalId: string): StandingPrefill | null {
  if (typeof approvalId !== "string" || !isId(approvalId)) return null;
  try {
    const sql = state.storage.sql;
    const a = rowById(sql, approvalId);
    // SA-R46: "from a past approval": the owner's own, approved (an auto-approved one included); any other state is the one 404
    if (a === null || a.approverUserId !== state.who.userId || a.state !== "approved") return null;
    // SR-D23: nothing is prefilled from an approval whose review is running, red or dangerous (the same 404)
    if (reviewBlocksStanding(sql, approvalId)) return null;
    const cols = deviceColumnsOf(sql, approvalId);
    if (cols !== null) {
      const out: StandingPrefill = { standingCallerKind: "device", standingDeviceId: cols.deviceId, standingEnv: envLines(cols.entries) };
      const requestLine = (a.display as { requestLine?: unknown }).requestLine;
      if (typeof requestLine === "string") out.standingRequestLine = requestLine;
      const binding = readDeviceBinding(sql, approvalId) as { cwd?: unknown; program?: unknown; passEnv?: unknown; masking?: unknown } | null;
      if (binding !== null && typeof binding === "object") {
        if (typeof binding.cwd === "string") out.standingCwd = binding.cwd;
        // #77 NM9: only the one unmasked value checks the box, and only when the stored column (what the page showed) agrees
        if (Object.hasOwn(binding, "masking") && binding.masking === "off" && cols.masking === "off") out.standingNoMasking = "on";
        if (typeof binding.program === "string") out.standingProgram = binding.program;
        if (Array.isArray(binding.passEnv) && binding.passEnv.every((x) => typeof x === "string")) out.standingPassEnv = (binding.passEnv as string[]).join(" ");
      }
      return out;
    }
    if (a.deployment === PP_DEPLOYMENT) return null;
    const out: StandingPrefill = {
      standingCallerKind: "provider",
      standingDeployment: a.deployment,
      standingPrincipal: a.principal,
      standingCapability: a.capability,
      standingTargetKind: a.targetKind,
      standingTargetValue: a.targetValue,
    };
    if (typeof a.category === "string") out.standingCategory = a.category;
    // SR10: a set's entries as numbered string keys, in stored order (the page cleans each with `pre`)
    if (a.siteEntries !== undefined) {
      a.siteEntries.forEach((e, i) => {
        out[`standingSetHost${i}`] = e.host;
        out[`standingSetRef${i}`] = e.ref;
        if (typeof e.version === "string") out[`standingSetVersion${i}`] = e.version;
      });
    }
    if (a.releaseEntry !== undefined) {
      out.standingReleaseRef = a.releaseEntry.ref;
      if (typeof a.releaseEntry.version === "string") out.standingReleaseVersion = a.releaseEntry.version;
    }
    return out;
  } catch {
    // a damaged approval row prefills nothing (the same 404)
    return null;
  }
}

// ---------------------------------------------------------------------------
// The form (Worker side, pure)

/** A field's problem, by fixed code; never the value. */
export type FormProblem = "required" | "invalid" | "too_complex" | "out_of_range" | "malformed" | "gap" | "repeated" | "zone" | "order";

export type FormResult =
  | { ok: true; spec: Record<string, unknown>; label: string }
  | { ok: false; problems: Record<string, FormProblem> };

const DAY_MS = 86_400_000;
const MINUTE_MS = 60_000;
const DIGITS = /^[0-9]{1,6}$/;
const ENV_LINE = /^([^=]+)=([^@#]+)(?:@([^#]+))?#(.+)$/;

/** The string value of form field `k` ("" when absent); arrays and other types are not strings. */
function str(form: Record<string, unknown>, k: string): string | null {
  const v = Object.hasOwn(form, k) ? form[k] : undefined;
  if (v === undefined || v === null) return "";
  return typeof v === "string" ? v : null;
}

/** SR10: the set editor's four repeated fields, one item per rendered row (16, `RELEASE_SET_LIMITS.maxEntries`). */
const SET_HOST = "standingSetHost";
const SET_REF = "standingSetRef";
const SET_REF_MODE = "standingSetRefMode";
const SET_VERSION = "standingSetVersion";
const SET_FIELDS = [SET_HOST, SET_REF, SET_REF_MODE, SET_VERSION] as const;

interface SetRow {
  host: string;
  ref: string;
  mode: string;
  version: string;
  /** The row's first non-empty field of host, ref and version: where a row that may not be there is reported. */
  firstFilled: string;
}

/**
 * The set editor's non-blank rows, in posted order (never sorted), or null
 * after a problem: each of the four fields absent or an array of strings,
 * all four of one length, at most 16 (checked before any item is read). A
 * row with host, ref and version all empty is blank and skipped (its mode
 * is ignored). Whether the rows are complete is the caller's to check.
 */
function setRows(form: Record<string, unknown>, fail: (k: string, p: FormProblem) => undefined): SetRow[] | null {
  const lists: Record<string, readonly unknown[]> = {};
  let ok = true;
  for (const k of SET_FIELDS) {
    const v = Object.hasOwn(form, k) ? form[k] : undefined;
    if (v === undefined || v === null) lists[k] = [];
    else if (!Array.isArray(v)) {
      fail(k, "invalid");
      ok = false;
    } else lists[k] = v;
  }
  if (!ok) return null;
  const n = lists[SET_HOST]!.length;
  if (n > RELEASE_SET_LIMITS.maxEntries) {
    fail(SET_HOST, "out_of_range");
    return null;
  }
  for (const k of SET_FIELDS) {
    const list = lists[k]!;
    // an absent field counts as all rows empty; a present one must have one item per row
    if (list.length !== n && !(list.length === 0 && !Object.hasOwn(form, k))) {
      fail(k, "invalid");
      ok = false;
    }
  }
  if (!ok) return null;
  const item = (k: string, i: number): string | null => {
    const list = lists[k]!;
    if (list.length === 0) return "";
    const v: unknown = Object.hasOwn(list, i) ? list[i] : undefined;
    return typeof v === "string" ? v : null;
  };
  const rows: SetRow[] = [];
  for (let i = 0; i < n; i++) {
    const read = (k: string): string | null => {
      const v = item(k, i);
      if (v === null) {
        fail(k, "invalid");
        ok = false;
      }
      return v;
    };
    const host = read(SET_HOST);
    const ref = read(SET_REF);
    const mode = read(SET_REF_MODE);
    const version = read(SET_VERSION);
    if (!ok || host === null || ref === null || mode === null || version === null) continue;
    if (host === "" && ref === "" && version === "") continue;
    rows.push({ host, ref, mode, version, firstFilled: host !== "" ? SET_HOST : ref !== "" ? SET_REF : SET_VERSION });
  }
  return ok ? rows : null;
}

/** OpenSSH's fingerprint form (`SHA256:` and 43 characters of unpadded base64), as the spec requires. */
const SIGN_FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
/** The sign request's entry ref grammar (PROTOCOL.md §4.2), as the spec requires. */
const SIGN_ENTRY_REF = /^[A-Za-z0-9._~-]{1,128}$/;
/** C0 and C1 controls and DEL: never in a user name, repo root or origin. */
const SIGN_CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const SIGN_USER_MAX_BYTES = SIGN_LIMITS.user;
const SIGN_REPO_MAX_BYTES = SIGN_LIMITS.repoText;

function utf8Length(v: string): number {
  return new TextEncoder().encode(v).length;
}

/**
 * The signing matcher of the `/grants` form (plan SB17, SB19): device, entry
 * ref, key fingerprint, purpose; for a login the user, the destination host
 * keys (one per line: a set, sorted and made unique here, 1..16) and the hop
 * chain (one per line, in order; none: direct only); for git signing the
 * repo root (absolute) and the origin when given. Every problem is a field
 * name and a fixed code; `validateSpec` checks the result again.
 */
function signMatcherFromForm(
  form: Record<string, unknown>,
  required: (k: string) => string | undefined,
  optional: (k: string) => string | undefined,
  fail: (k: string, p: FormProblem) => undefined,
): Record<string, unknown> {
  const deviceId = required("standingSignDeviceId");
  if (deviceId !== undefined && !isDeviceId(deviceId)) fail("standingSignDeviceId", "invalid");
  const entryRef = required("standingSignEntryRef");
  if (entryRef !== undefined && (!SIGN_ENTRY_REF.test(entryRef) || entryRef === "." || entryRef === "..")) fail("standingSignEntryRef", "invalid");
  const keyFingerprint = required("standingSignKeyFingerprint");
  if (keyFingerprint !== undefined && !SIGN_FINGERPRINT.test(keyFingerprint)) fail("standingSignKeyFingerprint", "invalid");
  const lines = (k: string, v: string | undefined): string[] | undefined => {
    if (v === undefined) return undefined;
    const out = v.split(/\r?\n/).map((x) => x.trim()).filter((x) => x !== "");
    if (out.some((x) => !SIGN_FINGERPRINT.test(x))) return fail(k, "invalid");
    return out;
  };
  const purpose = required("standingSignPurpose");
  const base = { callerKind: "sign", deviceId, entryRef, keyFingerprint };
  if (purpose === "login") {
    const user = required("standingSignUser");
    if (user !== undefined && SIGN_CONTROL.test(user)) fail("standingSignUser", "invalid");
    else if (user !== undefined && utf8Length(user) > SIGN_USER_MAX_BYTES) fail("standingSignUser", "out_of_range");
    const dest = lines("standingSignDestinations", required("standingSignDestinations"));
    // a set: sorted (code-unit order is byte order for these ASCII names) and unique
    const destinations = dest === undefined ? undefined : [...new Set(dest)].sort();
    if (destinations !== undefined && destinations.length === 0) fail("standingSignDestinations", "required");
    else if (destinations !== undefined && destinations.length > SIGN_DESTINATIONS_MAX) fail("standingSignDestinations", "out_of_range");
    const hops = lines("standingSignHops", optional("standingSignHops") ?? "");
    if (hops !== undefined && hops.length > SIGN_HOPS_MAX) fail("standingSignHops", "out_of_range");
    return { ...base, purpose, login: { user, destinations, hops } };
  }
  if (purpose === "sshsig") {
    const root = required("standingSignRepoRoot");
    if (root !== undefined && (!root.startsWith("/") || SIGN_CONTROL.test(root))) fail("standingSignRepoRoot", "invalid");
    else if (root !== undefined && utf8Length(root) > SIGN_REPO_MAX_BYTES) fail("standingSignRepoRoot", "out_of_range");
    const origin = optional("standingSignRepoOrigin");
    if (origin !== undefined && SIGN_CONTROL.test(origin)) fail("standingSignRepoOrigin", "invalid");
    else if (origin !== undefined && utf8Length(origin) > SIGN_REPO_MAX_BYTES) fail("standingSignRepoOrigin", "out_of_range");
    return { ...base, purpose, sshsig: { namespace: "git", repo: { root, ...(origin !== undefined ? { origin } : {}) } } };
  }
  if (purpose !== undefined) fail("standingSignPurpose", "invalid");
  return base;
}

/**
 * The posted `/grants` form as a raw configured spec, or the problems by
 * field name. See the module comment. `now` is the server clock; `ceilings`
 * the current policy's (defaults: `usesPerHour` the ceiling, `notify` the
 * tenant minimum).
 */
export function configuredSpecFromForm(raw: unknown, ctx: { now: number; ceilings: StandingCeilings; signCeilings?: StandingCeilings | null }): FormResult {
  const problems: Record<string, FormProblem> = {};
  const form: Record<string, unknown> = raw !== null && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
  const fail = (k: string, p: FormProblem): undefined => {
    if (problems[k] === undefined) problems[k] = p;
    return undefined;
  };
  const required = (k: string): string | undefined => {
    const v = str(form, k);
    if (v === null) return fail(k, "invalid");
    if (v === "") return fail(k, "required");
    return v;
  };
  const optional = (k: string): string | undefined => {
    const v = str(form, k);
    if (v === null) return fail(k, "invalid");
    return v === "" ? undefined : v;
  };
  const count = (k: string, min: number, max: number): number | undefined => {
    const v = optional(k);
    if (v === undefined) return undefined;
    if (!DIGITS.test(v)) return fail(k, "invalid");
    const n = Number(v);
    if (n < min || n > max) return fail(k, "out_of_range");
    return n;
  };
  const pattern = (k: string, v: string): string | undefined => {
    const p = patternProblem(v);
    if (p === "ok") return v;
    return fail(k, p === "too_complex" ? "too_complex" : "invalid");
  };
  const field = (k: string, need: boolean): Record<string, string> | undefined => {
    const v = need ? required(k) : optional(k);
    if (v === undefined) return undefined;
    const mode = str(form, `${k}Mode`);
    if (mode === "regex") return pattern(k, v) === undefined ? undefined : { re: v };
    if (mode !== "" && mode !== "exact") return fail(`${k}Mode`, "invalid");
    return { eq: v };
  };

  // D1's own label rule, so a label the store would refuse fails here, before any nonce is minted (review finding 2)
  const label = required("standingLabel");
  if (label !== undefined && !isLabel(label)) fail("standingLabel", "invalid");
  const kind = str(form, "standingCallerKind");
  // #77 NM9: the no-masking box (a checkbox: "on" when ticked, the one spelling admin-js posts; absent, blank or "off"
  // when not; anything else is invalid, SEC N2), device rows only
  const noMasking = form.standingNoMasking;
  let unmasked = false;
  if (noMasking === "on") unmasked = true;
  else if (noMasking !== undefined && noMasking !== "" && noMasking !== "off") fail("standingNoMasking", "invalid");
  if (unmasked && kind !== "device") fail("standingNoMasking", "invalid");
  let matcher: Record<string, unknown> | undefined;
  if (kind === "device") {
    const deviceId = required("standingDeviceId");
    if (deviceId !== undefined && !isDeviceId(deviceId)) fail("standingDeviceId", "invalid");
    const cwd = field("standingCwd", true);
    const program = field("standingProgram", true);
    const requestLine = field("standingRequestLine", true);
    const env: Record<string, string>[] = [];
    for (const line of (required("standingEnv") ?? "").split(/\r?\n/)) {
      if (line.trim() === "") continue;
      const m = ENV_LINE.exec(line.trim());
      if (m === null) {
        fail("standingEnv", "invalid");
        continue;
      }
      env.push({ name: m[1]!, ref: m[2]!, field: m[4]!, ...(m[3] !== undefined ? { version: m[3] } : {}) });
    }
    const passEnv = (optional("standingPassEnv") ?? "").split(/[\s,]+/).filter((x) => x !== "");
    const conditions: { label: string; re: string }[] = [];
    for (const line of (optional("standingConditions") ?? "").split(/\r?\n/)) {
      if (line.trim() === "") continue;
      const at = line.indexOf(": ");
      if (at <= 0) {
        fail("standingConditions", "invalid");
        continue;
      }
      const re = line.slice(at + 2);
      // patterns are anchored (S8): a space at either end could never match, so it is refused, never trimmed (CR-3)
      if (re !== re.trim()) {
        fail("standingConditions", "invalid");
        continue;
      }
      if (pattern("standingConditions", re) !== undefined) conditions.push({ label: line.slice(0, at).trim(), re });
    }
    const git = form.standingGitClean;
    if (git === true || git === "on" || git === "true") {
      // a typed `git tree` condition and the box cannot both hold: refused, never one silently dropped (review finding 5)
      if (conditions.some((c) => c.label === "git tree")) fail("standingGitClean", "invalid");
      else conditions.push({ label: "git tree", re: "clean" });
    }
    matcher = { callerKind: "device", deviceId, cwd, program, requestLine, env, passEnv, conditions, ...(unmasked ? { masking: "off" } : {}) };
  } else if (kind === "provider") {
    const deployment = required("standingDeployment");
    const principal = required("standingPrincipal");
    const capability = field("standingCapability", true);
    const category = optional("standingCategory");
    const targetKind = required("standingTargetKind");
    const targetValue = field("standingTargetValue", true);
    const ref = field("standingReleaseRef", false);
    const version = optional("standingReleaseVersion");
    if (version !== undefined && ref === undefined) fail("standingReleaseVersion", "invalid");
    const rows = setRows(form, fail);
    let releases: Record<string, unknown>[] | undefined;
    if (targetKind === SITE_TARGET_KIND) {
      // SR10: a set spec names its hosts in the rows, never a single release, and its site exactly
      if (str(form, "standingReleaseRef") !== "") fail("standingReleaseRef", "invalid");
      if (str(form, "standingReleaseVersion") !== "") fail("standingReleaseVersion", "invalid");
      if (str(form, "standingTargetValueMode") === "regex") fail("standingTargetValueMode", "invalid");
      if (rows !== null && rows.length === 0) fail(SET_HOST, "required");
      else if (rows !== null && rows.length < RELEASE_SET_LIMITS.minEntries) fail(SET_HOST, "out_of_range");
      // posted order, never sorted: hosts out of strictly ascending byte order (or repeated) are the owner's to fix
      releases = [];
      let prevHost: string | undefined;
      for (const r of rows ?? []) {
        if (r.host === "") fail(SET_HOST, "required");
        else {
          if (prevHost !== undefined && compareUtf8(prevHost, r.host) >= 0) fail(SET_HOST, "order");
          prevHost = r.host;
        }
        if (r.ref === "") fail(SET_REF, "required");
        if (r.version !== "" && !isReleaseVersion(r.version)) fail(SET_VERSION, "invalid");
        let refMatcher: Record<string, string> | undefined;
        if (r.mode === "regex") refMatcher = r.ref === "" || pattern(SET_REF, r.ref) === undefined ? undefined : { re: r.ref };
        else if (r.mode === "" || r.mode === "exact") refMatcher = { eq: r.ref };
        else fail(SET_REF_MODE, "invalid");
        if (r.host !== "" && r.ref !== "" && refMatcher !== undefined) releases.push({ host: r.host, ref: refMatcher, ...(r.version !== "" ? { version: r.version } : {}) });
      }
    } else if (rows !== null && rows.length > 0) {
      fail(rows[0]!.firstFilled, "invalid");
    }
    matcher = {
      callerKind: "provider",
      deployment,
      principal,
      capability,
      ...(category !== undefined ? { category } : {}),
      targetKind,
      targetValue,
      ...(ref !== undefined ? { release: { ref, ...(version !== undefined ? { version } : {}) } } : {}),
      ...(releases !== undefined ? { releases } : {}),
    };
  } else if (kind === "sign") {
    // SB19: a signing row is offered only with SB20's ceilings (signing on and readable); otherwise the kind is refused
    if (ctx.signCeilings === undefined || ctx.signCeilings === null) fail("standingCallerKind", "invalid");
    matcher = signMatcherFromForm(form, required, optional, fail);
  } else {
    fail("standingCallerKind", "required");
  }

  // The narrowing controls (§3.5): defaults are the tenant's ceilings (a signing row's: SB20's); each only narrows.
  const c = kind === "sign" && ctx.signCeilings !== undefined && ctx.signCeilings !== null ? ctx.signCeilings : ctx.ceilings;
  const days = count("standingLifeDays", 1, c.maxDays);
  if (days === undefined && problems.standingLifeDays === undefined) fail("standingLifeDays", "required");
  // a signing row's rate is its own box (D16: sign.usesPerHour is its ceiling and default); the standing box,
  // which the page always posts, is not read for it
  const rateField = kind === "sign" ? "standingSignUsesPerHour" : "standingUsesPerHour";
  const usesPerHour = count(rateField, 1, c.usesPerHour) ?? c.usesPerHour;
  const maxUses = count("standingMaxUses", 1, MAX_USES_MAX);
  const minInterval = count("standingMinInterval", 1, MIN_INTERVAL_MAX_SECONDS);
  const notifyRaw = optional("standingNotify") ?? c.minNotify;
  const rank = (NOTIFY_LEVELS as readonly string[]).indexOf(notifyRaw);
  if (rank === -1) fail("standingNotify", "invalid");
  else if (rank < NOTIFY_LEVELS.indexOf(c.minNotify)) fail("standingNotify", "out_of_range");

  const tzRaw = str(form, "standingTz");
  const tz = tzRaw === null || tzRaw === "" ? undefined : tzRaw;
  const needZone = () => {
    if (tz === undefined) return fail("standingTz", "required");
    if (!isZoneName(tz)) return fail("standingTz", "zone");
    return tz;
  };

  let notBefore: number | undefined;
  const nb = optional("standingNotBefore");
  if (nb !== undefined) {
    const zone = needZone();
    if (zone !== undefined) {
      const r = localToUtc(nb, zone);
      if (!r.ok) fail("standingNotBefore", r.reason === "zone" ? "zone" : r.reason);
      else {
        const lo = ctx.now - NOT_BEFORE_PAST_SLACK_SECONDS * 1000;
        const hi = Math.min(ctx.now + c.maxDays * DAY_MS - MINUTE_MS, days !== undefined ? ctx.now + days * DAY_MS - MINUTE_MS : Infinity);
        if (r.ms < lo || r.ms > hi) fail("standingNotBefore", "out_of_range");
        else notBefore = r.ms;
      }
    }
  }

  let window: Record<string, unknown> | undefined;
  const start = optional("standingWindowStart");
  const end = optional("standingWindowEnd");
  const dayList = Object.hasOwn(form, "standingWindowDays") ? form.standingWindowDays : undefined;
  const daysPosted = dayList === undefined || dayList === null || dayList === "" ? [] : Array.isArray(dayList) ? dayList : [dayList];
  if (start !== undefined || end !== undefined || daysPosted.length > 0) {
    if (start === undefined) fail("standingWindowStart", "required");
    else if (!HHMM.test(start)) fail("standingWindowStart", "malformed");
    if (end === undefined) fail("standingWindowEnd", "required");
    else if (!HHMM.test(end)) fail("standingWindowEnd", "malformed");
    if (start !== undefined && end !== undefined && start === end) fail("standingWindowEnd", "invalid");
    const wdays: string[] = [];
    for (const d of daysPosted) {
      if (typeof d !== "string" || !(WEEKDAYS as readonly string[]).includes(d) || wdays.includes(d)) fail("standingWindowDays", "invalid");
      else wdays.push(d);
    }
    const zone = needZone();
    if (zone !== undefined && start !== undefined && end !== undefined) {
      window = { start, end, tz: zone, ...(wdays.length > 0 && wdays.length < WEEKDAYS.length ? { days: wdays } : {}) };
    }
  } else if (tz !== undefined && !isZoneName(tz)) {
    fail("standingTz", "zone");
  }

  if (Object.keys(problems).length > 0 || label === undefined || matcher === undefined || days === undefined) return { ok: false, problems };
  const limits: Record<string, unknown> = {
    usesPerHour,
    notify: notifyRaw,
    ...(maxUses !== undefined ? { maxUses } : {}),
    ...(notBefore !== undefined ? { notBefore } : {}),
    ...(window !== undefined ? { window } : {}),
    ...(minInterval !== undefined ? { minIntervalSeconds: minInterval } : {}),
  };
  return { ok: true, label, spec: { kind: "configured", matcher, life: { days }, limits } };
}

// ---------------------------------------------------------------------------
// RPC

/** Every method checks the object binding (Q18) first. */
export function standingCeremonyRpc(state: UserState, deps: ServiceDeps = {}): StandingCeremonyRpc {
  return {
    beginStandingCreate: async (p) => {
      bindWho(state);
      return beginStandingCreate(state, p);
    },
    finishStandingCreate: async (p) => {
      bindWho(state);
      return finishStandingCreate(state, p, deps);
    },
    standingPrefill: async (approvalId) => {
      bindWho(state);
      return standingPrefill(state, approvalId);
    },
  };
}

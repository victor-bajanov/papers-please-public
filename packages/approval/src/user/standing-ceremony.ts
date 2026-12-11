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
 *     no detail).
 *
 *   standingPrefill(approvalId)
 *     `/grants?from=<approvalId>` (SA-R11): the form values from a past
 *     approval of this user's own object, every string field `eq`; null for
 *     an unknown approval or one that is not this user's (the route's one
 *     404). A device approval gives its device, the Display's `requestLine`
 *     and the stored entry set; `cwd`, `program` and `passEnv` only while the
 *     stored binding exists. A provider approval gives its deployment,
 *     principal, capability, category, target and release entry. Prefill
 *     binds nothing: the server validates whatever is posted.
 *
 * `configuredSpecFromForm(form, { now, ceilings })` is the pure, Worker-side
 * conversion of the posted `/grants` form into a raw configured spec (each
 * string field exact or regex per its toggle; conditions; the narrowing
 * controls; local times through B2's `localToUtc` with the posted zone,
 * refusing a malformed, out-of-range, gap or repeated time). It reports
 * per-field problems by field NAME and fixed code only (a regex as
 * `invalid` or `too_complex` through `patternProblem`), never the value.
 * It decides nothing: `beginStandingCreate` validates its output again.
 *
 * Nothing here logs or audits request text (SA8): D1's `standing.created`
 * line is the only line this ceremony writes.
 */
import type { AuthenticationResponseJSON, PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { isDeviceId, PP_DEPLOYMENT } from "@papers-please/contract";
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
  specDigest,
  validateSpec,
  WEEKDAYS,
  type StandingCeilings,
  type StandingSpec,
} from "../standing/spec";
import { stagedDigest, stageSpecInTx, takeStagedSpecInTx } from "../standing/staging";
import { isZoneName, localToUtc } from "../standing/time";
import { resolveStandingPolicy, type StandingPolicy, type TenantPolicy } from "../tenant/policy";
import { isRefusal, refusal } from "../util/errors";
import { isId, isToken } from "../util/ids";
import { ref12 } from "../util/lp";
import { deviceColumnsOf, effects, publish, rowById, type ServiceDeps } from "./approvals";
import { commitAssertionInTx, countUsable, usableCredentialIds, verifyUserAssertion, type AssertionRefusal } from "./credentials";
import { getDevice, isActive } from "./devices";
import { bindWho } from "./meta";
import { challengeFor, mint, type NonceBinding } from "./nonces";
import { armStandingAlarm, createStandingInTx, isLabel, liveCount, MAX_LIVE_STANDING } from "./standing";
import { listSubscriptions } from "./subscriptions";
import { ensureUserSchema } from "../storage/migrate";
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

/** A device spec's device must be this user's own active device (the store enforces it again at create). */
function deviceOk(state: UserState, spec: StandingSpec, now: number): boolean {
  const m = spec.matcher;
  if (m.callerKind !== "device") return true;
  const d = getDevice(state, m.deviceId);
  return d !== null && isActive(d, now);
}

// ---------------------------------------------------------------------------
// Begin

export async function beginStandingCreate(state: UserState, p: BeginStandingInput): Promise<BeginStandingResult> {
  if (p === null || typeof p !== "object" || !isDigestHex(p.identityRef)) throw refusal("invalid_request");
  const sec = sectionOf(p.policy);
  if (!sec.ok) return { ok: false, reason: sec.reason };
  const now = state.now();
  let spec: StandingSpec;
  try {
    spec = validateSpec(p.spec, ceilingsOf(sec.section), now);
  } catch {
    return { ok: false, reason: "invalid_spec" };
  }
  if (spec.kind !== "configured" || !deviceOk(state, spec, now)) return { ok: false, reason: "invalid_spec" };
  const allow = usableCredentialIds(state);
  if (allow.length === 0) return { ok: false, reason: "no_passkey" };
  // S16: before any nonce or staging (create checks again in its transaction)
  if (subscriptionNeeded(state, spec, ceilingsOf(sec.section))) return { ok: false, reason: "no_subscription" };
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
      }
      // S16: the subscription may have been removed since begin
      if (subscriptionNeeded(state, staged.spec, ceilingsOf(sec.section))) throw NO_SUBSCRIPTION;
      const r = createStandingInTx(state, fx, {
        spec: staged.spec,
        specDigest: staged.specDigest,
        ceilings: ceilingsOf(sec.section),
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
    const cols = deviceColumnsOf(sql, approvalId);
    if (cols !== null) {
      const out: StandingPrefill = { standingCallerKind: "device", standingDeviceId: cols.deviceId, standingEnv: envLines(cols.entries) };
      const requestLine = (a.display as { requestLine?: unknown }).requestLine;
      if (typeof requestLine === "string") out.standingRequestLine = requestLine;
      const binding = readDeviceBinding(sql, approvalId) as { cwd?: unknown; program?: unknown; passEnv?: unknown } | null;
      if (binding !== null && typeof binding === "object") {
        if (typeof binding.cwd === "string") out.standingCwd = binding.cwd;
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
export type FormProblem = "required" | "invalid" | "too_complex" | "out_of_range" | "malformed" | "gap" | "repeated" | "zone";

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

/**
 * The posted `/grants` form as a raw configured spec, or the problems by
 * field name. See the module comment. `now` is the server clock; `ceilings`
 * the current policy's (defaults: `usesPerHour` the ceiling, `notify` the
 * tenant minimum).
 */
export function configuredSpecFromForm(raw: unknown, ctx: { now: number; ceilings: StandingCeilings }): FormResult {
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
    matcher = { callerKind: "device", deviceId, cwd, program, requestLine, env, passEnv, conditions };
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
    matcher = {
      callerKind: "provider",
      deployment,
      principal,
      capability,
      ...(category !== undefined ? { category } : {}),
      targetKind,
      targetValue,
      ...(ref !== undefined ? { release: { ref, ...(version !== undefined ? { version } : {}) } } : {}),
    };
  } else {
    fail("standingCallerKind", "required");
  }

  // The narrowing controls (§3.5): defaults are the tenant's ceilings; each only narrows.
  const c = ctx.ceilings;
  const days = count("standingLifeDays", 1, c.maxDays);
  if (days === undefined && problems.standingLifeDays === undefined) fail("standingLifeDays", "required");
  const usesPerHour = count("standingUsesPerHour", 1, c.usesPerHour) ?? c.usesPerHour;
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

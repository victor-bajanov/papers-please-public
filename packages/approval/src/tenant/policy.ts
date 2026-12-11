// SPDX-License-Identifier: BUSL-1.1
/**
 * Tenant policy (§3.5 plus the Q13 additions): the document, its validator,
 * the versioned `policy` table, and the pure `resolveTerms` that turns a
 * request into the terms an approval is created under (Q12, Q13).
 *
 * Validation is strict: unknown keys at any level are refused, so a typo
 * never silently becomes "no rule". A stored document that no longer
 * validates makes `currentPolicy` throw `unavailable` (fail closed, G2).
 */
import { VAULT_LIMITS, type Assurance, type GrantRequest, type MinTier, type Tier } from "@papers-please/contract";
import { MAX_DAYS_MAX, NOTIFY_LEVELS, USES_PER_HOUR_MAX, type NotifyLevel } from "../standing/spec";
import { isClean } from "../util/clean-text";
import { refusal } from "../util/errors";
import { isId } from "../util/ids";
// The grant-life terms have one definition, shared with writeGrant, createApproval and the retention guard.
import {
  MAX_REUSE_SECONDS,
  ONCE_GRANT_DEFAULT_SECONDS,
  ONCE_GRANT_MAX_SECONDS,
  ONCE_GRANT_MIN_SECONDS,
  RELEASE_WINDOW_DEFAULT_SECONDS,
  RELEASE_WINDOW_MAX_SECONDS,
  RELEASE_WINDOW_MIN_SECONDS,
} from "../user/grant-terms";
import { appendAudit, type AuditActor } from "./audit-chain";
import type { TenantState } from "./state";

export interface PolicyMatch {
  deployment?: string;
  /** Exact, or a prefix followed by a single trailing `*`. */
  capability?: string;
  category?: string;
}

export interface PolicyRule {
  match: PolicyMatch;
  /** May raise; may lower only to the request's `minTier`. */
  tier?: Tier;
  /** 30..900. */
  approvalTtlSeconds?: number;
  /** Reuse only where the request offers it (Q13). */
  grant?: "once" | { reuseSeconds: number };
  /** Forces "once", wins over everything. */
  alwaysAsk?: true;
  /** T3; in phase 1 a matching rule only forces `unsupported_tier` (Q12). */
  coApprover?: "any_admin" | { userIds: string[] };
}

export interface PolicyLimits {
  openPerUser: number;
  createdPer10Min: number;
  createdPerDay: number;
  denyCoolDownSeconds: number;
  sessionLockAfterDenials: number;
  sessionLockSeconds: number;
  createdPerDeploymentPer10Min: number;
  expiredStreakPause: number;
  expiredPauseSeconds: number;
}

export interface TenantPolicy {
  version: number;
  /**
   * `tier` is carried for §3.5 fidelity. Every request states its own tier,
   * so phase 1 resolution starts from the request's tier and rules, not
   * from this default (see `resolveTerms`).
   */
  defaults: { approvalTtlSeconds: number; tier: Tier; grant: "once" };
  rules: PolicyRule[];
  limits: PolicyLimits;
  linking: { byEmail: boolean };
  inBandFormAllowedForTier1: boolean;
  requireDeviceBoundCredential: boolean;
  staleAfterDays: number;
  /**
   * How long after approval a release grant may still release (Q29). The
   * window end (`approvedAt + releaseWindowSeconds`) is enforced only by
   * `verifyForRelease`; it never lengthens a grant's redeem/check life, so a
   * `once` grant keeps its own redeem/check life (`onceGrantSeconds`,
   * decision 93, CR#1). 60..900; a stored document without it (phase 1)
   * gets the default.
   */
  releaseWindowSeconds: number;
  /**
   * The redeem/check life of every `once` grant, release or not: it expires
   * `approvedAt + onceGrantSeconds` whether used or not (plan item 107,
   * option (a) of item 93). 60..900 and never above `releaseWindowSeconds`
   * (fail safe: a once grant never outlives its release window). A stored
   * document without it gets `min(300, releaseWindowSeconds)`.
   */
  onceGrantSeconds: number;
  /**
   * The `pp` device rules (phase 4b D23, §5.13 "Policy defaults for this
   * caller"). A stored document without it gets `DEFAULT_DEVICE_POLICY`.
   */
  device: DevicePolicy;
  /**
   * Standing approvals (plan §5): ceilings only, applied at creation and
   * again at every use (S6). A stored document without it gets
   * `DEFAULT_STANDING_POLICY` (disabled, S11).
   */
  standing: StandingPolicy;
}

/** The notification levels of a standing approval, quietest first (S7). */
export type StandingNotify = NotifyLevel;

/** `StandingNotify`, quietest first. */
export const STANDING_NOTIFY_ORDER: readonly StandingNotify[] = NOTIFY_LEVELS;

/**
 * The `standing` section of tenant policy (plan §5). Every value is a
 * ceiling: a standing approval may only be tighter, and the current values
 * are applied again at every use (S6).
 */
export interface StandingPolicy {
  /** S11: off unless the tenant turns it on. */
  enabled: boolean;
  /** 1..90: the longest life of a standing approval, in days. */
  maxDays: number;
  /** S7: the quietest notification a standing approval may use. */
  minNotify: StandingNotify;
  /** S10: the lowest device assurance a standing approval applies to. */
  minAssurance: Assurance;
  /** S12: 1..3600, the ceiling and the default of each row's rolling hourly rate. */
  usesPerHour: number;
  /** S10: entry refs (≤ 64, `VAULT_LIMITS` grammar, no duplicates) never auto-approved. */
  neverEntries: readonly string[];
}

/** The longest standing approval life, in days (§5). */
export const STANDING_MAX_DAYS = MAX_DAYS_MAX;
/** The highest `standing.usesPerHour` (§5). */
export const STANDING_MAX_USES_PER_HOUR = USES_PER_HOUR_MAX;
/** Most refs in `standing.neverEntries` (§5). */
export const MAX_NEVER_ENTRIES = 64;

/**
 * The `device` section of tenant policy (D23). Every rule is checked when a
 * device asks (`approvals`) and again at `release`.
 */
export interface DevicePolicy {
  /** The lowest self-reported key assurance a device may have (`software < tpm < enclave-app-bound`). Default `tpm` (D24). */
  minAssurance: Assurance;
  /**
   * A further minimum per entry ref (≤ 64 refs of the `VAULT_LIMITS` grammar).
   * It applies in addition to `minAssurance`: the stricter wins. A plain
   * object (Workers RPC cannot serialize a null-prototype one) built with
   * `Object.fromEntries`, so a ref such as `__proto__` is an ordinary own
   * key; read it only after `Object.hasOwn`.
   */
  entryMinAssurance: Readonly<Record<string, Assurance>>;
  /** D25: when false, a child that runs inline interpreter code is refused. */
  allowInlineInterpreters: boolean;
  /** E6 / D31: when false, a `passEnv` name on the PROTOCOL §14.1 list is refused. */
  allowCodeLoadingPassEnv: boolean;
  /**
   * D32, D65: when true, a request whose untracked contents are not bound
   * (`unbound-*`) or that names script files bound by size only
   * (`unbound-<k>`) is refused, at create and again at release.
   */
  refuseUnboundContext: boolean;
}

/** The assurance levels, lowest first (D23). */
export const ASSURANCE_ORDER: readonly Assurance[] = Object.freeze(["software", "tpm", "enclave-app-bound"] as const);

/** The rank of `a` in `ASSURANCE_ORDER` (0 = lowest), or -1 for anything else. Never throws. */
export function assuranceRank(a: unknown): number {
  return typeof a === "string" ? ASSURANCE_ORDER.indexOf(a as Assurance) : -1;
}

/**
 * Whether a device of assurance `device` meets the minimum `minimum`: both
 * must be levels and the device's at least as high. Anything else is false
 * (fail closed: an unknown minimum never reads as "no minimum").
 */
export function meetsAssurance(device: unknown, minimum: unknown): boolean {
  const have = assuranceRank(device);
  const need = assuranceRank(minimum);
  return have !== -1 && need !== -1 && have >= need;
}

/** Most entry minimums in one policy (D23). */
export const MAX_ENTRY_MIN_ASSURANCE = 64;

const VAULT_REF = new RegExp(VAULT_LIMITS.refPattern);

/**
 * A ref of the `VAULT_LIMITS` grammar: 1..128 of `[A-Za-z0-9._:-]`, not dots
 * only. Allow-lists and `entryMinAssurance` use this grammar; a binding's
 * ref uses pp's (`[A-Za-z0-9._~-]{1,128}`, not `.` or `..`). They differ on
 * purpose (review item 14): a binding ref with `~`, or made of three or more
 * dots, can never be listed or given its own minimum, so it is allowed only
 * under `["*"]` (and the vault refuses such refs anyway). Do not align the
 * two grammars.
 */
export function isVaultRef(s: unknown): s is string {
  return typeof s === "string" && VAULT_REF.test(s);
}

function deepFreeze<T>(v: T): T {
  if (v !== null && typeof v === "object") {
    for (const x of Object.values(v)) deepFreeze(x);
    Object.freeze(v);
  }
  return v;
}

/** Frozen at every depth; `currentPolicy` returns a mutable copy. */
export const DEFAULT_POLICY: TenantPolicy = deepFreeze<TenantPolicy>({
  version: 1,
  defaults: { approvalTtlSeconds: 120, tier: 2, grant: "once" },
  rules: [],
  limits: {
    openPerUser: 3,
    createdPer10Min: 10,
    createdPerDay: 60,
    denyCoolDownSeconds: 600,
    sessionLockAfterDenials: 3,
    sessionLockSeconds: 3600,
    createdPerDeploymentPer10Min: 6,
    expiredStreakPause: 3,
    expiredPauseSeconds: 900,
  },
  linking: { byEmail: false },
  inBandFormAllowedForTier1: true,
  requireDeviceBoundCredential: false,
  staleAfterDays: 30,
  releaseWindowSeconds: RELEASE_WINDOW_DEFAULT_SECONDS,
  onceGrantSeconds: ONCE_GRANT_DEFAULT_SECONDS,
  device: {
    minAssurance: "tpm",
    entryMinAssurance: {},
    allowInlineInterpreters: false,
    allowCodeLoadingPassEnv: false,
    refuseUnboundContext: false,
  },
  standing: {
    enabled: false,
    maxDays: STANDING_MAX_DAYS,
    minNotify: "push",
    minAssurance: "enclave-app-bound",
    usesPerHour: 30,
    neverEntries: [],
  },
});

/** D23's defaults, frozen at every depth: `DEFAULT_POLICY.device`. */
export const DEFAULT_DEVICE_POLICY: DevicePolicy = DEFAULT_POLICY.device;

/** §5's defaults (disabled, S11), frozen at every depth: `DEFAULT_POLICY.standing`. */
export const DEFAULT_STANDING_POLICY: StandingPolicy = DEFAULT_POLICY.standing;

/**
 * The grant-life bounds (`grant-terms.ts`, re-exported): the longest
 * `{ reuseSeconds }` a rule may grant, and the `releaseWindowSeconds` and
 * `onceGrantSeconds` (item 107) bounds and default. `onceGrantSeconds` is
 * never above `releaseWindowSeconds`.
 */
export {
  MAX_REUSE_SECONDS,
  ONCE_GRANT_DEFAULT_SECONDS,
  ONCE_GRANT_MAX_SECONDS,
  ONCE_GRANT_MIN_SECONDS,
  RELEASE_WINDOW_DEFAULT_SECONDS,
  RELEASE_WINDOW_MAX_SECONDS,
  RELEASE_WINDOW_MIN_SECONDS,
};

export const TTL_MIN_SECONDS = 30;
export const TTL_MAX_SECONDS = 900;
const MAX_RULES = 200;
const MAX_LIMIT = 1_000_000;
const MAX_MATCH_LEN = 256;
const MAX_CO_APPROVERS = 32;

// ---------------------------------------------------------------------------
// Validation

type Obj = Record<string, unknown>;

function bad(): never {
  throw refusal("invalid_request");
}

function obj(v: unknown, keys: readonly string[], required: readonly string[] = keys): Obj {
  if (v === null || typeof v !== "object" || Array.isArray(v)) bad();
  const o = v as Obj;
  for (const k of Object.keys(o)) if (!keys.includes(k)) bad();
  for (const k of required) if (!(k in o)) bad();
  return o;
}

function int(v: unknown, min: number, max: number): number {
  if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) bad();
  return v;
}

function bool(v: unknown): boolean {
  if (typeof v !== "boolean") bad();
  return v;
}

function tier(v: unknown): Tier {
  return int(v, 1, 3) as Tier;
}

function matchString(v: unknown, allowStar: boolean): string {
  if (typeof v !== "string" || v.length === 0 || v.length > MAX_MATCH_LEN || !isClean(v) || /[\s\p{Cs}]/u.test(v)) bad();
  const star = v.indexOf("*");
  if (star !== -1 && (!allowStar || star !== v.length - 1)) bad();
  return v;
}

function validateRule(v: unknown): PolicyRule {
  const o = obj(v, ["match", "tier", "approvalTtlSeconds", "grant", "alwaysAsk", "coApprover"], ["match"]);
  const m = obj(o.match, ["deployment", "capability", "category"], []);
  const match: PolicyMatch = {};
  if (m.deployment !== undefined) match.deployment = matchString(m.deployment, false);
  if (m.capability !== undefined) match.capability = matchString(m.capability, true);
  if (m.category !== undefined) match.category = matchString(m.category, false);
  const rule: PolicyRule = { match };
  if (o.tier !== undefined) rule.tier = tier(o.tier);
  if (o.approvalTtlSeconds !== undefined) rule.approvalTtlSeconds = int(o.approvalTtlSeconds, TTL_MIN_SECONDS, TTL_MAX_SECONDS);
  if (o.grant !== undefined) {
    if (o.grant === "once") rule.grant = "once";
    else rule.grant = { reuseSeconds: int(obj(o.grant, ["reuseSeconds"]).reuseSeconds, 1, MAX_REUSE_SECONDS) };
  }
  if (o.alwaysAsk !== undefined) {
    if (o.alwaysAsk !== true) bad();
    rule.alwaysAsk = true;
  }
  if (o.coApprover !== undefined) {
    if (o.coApprover === "any_admin") rule.coApprover = "any_admin";
    else {
      const ids = obj(o.coApprover, ["userIds"]).userIds;
      if (!Array.isArray(ids) || ids.length === 0 || ids.length > MAX_CO_APPROVERS || !ids.every(isId)) bad();
      rule.coApprover = { userIds: [...(ids as string[])] };
    }
  }
  return rule;
}

const LIMIT_KEYS = Object.keys(DEFAULT_POLICY.limits) as (keyof PolicyLimits)[];

const DEVICE_KEYS = ["minAssurance", "entryMinAssurance", "allowInlineInterpreters", "allowCodeLoadingPassEnv", "refuseUnboundContext"] as const;

function assurance(v: unknown): Assurance {
  if (assuranceRank(v) === -1) bad();
  return v as Assurance;
}

/**
 * A fresh copy of a `device` section (D23), or throws
 * `invalid_request`. Every key is required; unknown keys are refused. Each
 * member is read once.
 */
function validateDevicePolicy(v: unknown): DevicePolicy {
  const o = obj(v, DEVICE_KEYS);
  const { minAssurance, entryMinAssurance, allowInlineInterpreters, allowCodeLoadingPassEnv, refuseUnboundContext } = o;
  if (entryMinAssurance === null || typeof entryMinAssurance !== "object" || Array.isArray(entryMinAssurance)) bad();
  const entries = Object.entries(entryMinAssurance as Record<string, unknown>);
  if (entries.length > MAX_ENTRY_MIN_ASSURANCE) bad();
  const pairs: [string, Assurance][] = [];
  for (const [ref, level] of entries) {
    if (!isVaultRef(ref)) bad();
    pairs.push([ref, assurance(level)]);
  }
  // fromEntries defines own data properties: a ref named __proto__ stays an own key and never sets the prototype
  const perEntry: Record<string, Assurance> = Object.fromEntries(pairs);
  return {
    minAssurance: assurance(minAssurance),
    entryMinAssurance: perEntry,
    allowInlineInterpreters: bool(allowInlineInterpreters),
    allowCodeLoadingPassEnv: bool(allowCodeLoadingPassEnv),
    refuseUnboundContext: bool(refuseUnboundContext),
  };
}

/** A fresh copy of D23's defaults. */
function defaultDevicePolicy(): DevicePolicy {
  return validateDevicePolicy(DEFAULT_DEVICE_POLICY);
}

/**
 * The device section of `policy` (D23): a fresh, deeply frozen copy of it,
 * or of the defaults when the document has none (a document stored before
 * phase 4b). A section of the wrong shape, or a `policy` that is not an
 * object, throws `unavailable` (fail closed, as `currentPolicy` does for a
 * stored document that no longer validates).
 */
export function resolveDevicePolicy(policy: TenantPolicy): DevicePolicy {
  try {
    if (policy === null || typeof policy !== "object") bad();
    const section: unknown = (policy as { device?: unknown }).device;
    return deepFreeze(section === undefined ? defaultDevicePolicy() : validateDevicePolicy(section));
  } catch {
    throw refusal("unavailable");
  }
}

const STANDING_KEYS = ["enabled", "maxDays", "minNotify", "minAssurance", "usesPerHour", "neverEntries"] as const;

/**
 * A fresh copy of a `standing` section (plan §5), or throws
 * `invalid_request`. Every key is required; unknown keys are refused. Each
 * member is read once. `neverEntries` is at most 64 refs of the
 * `VAULT_LIMITS` grammar, with no duplicates.
 */
function validateStandingPolicy(v: unknown): StandingPolicy {
  const o = obj(v, STANDING_KEYS);
  const { enabled, maxDays, minNotify, minAssurance, usesPerHour, neverEntries } = o;
  if (!Array.isArray(neverEntries) || neverEntries.length > MAX_NEVER_ENTRIES) bad();
  const refs: string[] = [];
  // an index loop, so a hole in a sparse array reads as undefined and is refused
  for (let i = 0; i < neverEntries.length; i++) {
    const ref: unknown = neverEntries[i];
    if (!isVaultRef(ref) || refs.includes(ref)) bad();
    refs.push(ref);
  }
  if (typeof minNotify !== "string" || !(STANDING_NOTIFY_ORDER as readonly string[]).includes(minNotify)) bad();
  return {
    enabled: bool(enabled),
    maxDays: int(maxDays, 1, STANDING_MAX_DAYS),
    minNotify: minNotify as StandingNotify,
    minAssurance: assurance(minAssurance),
    usesPerHour: int(usesPerHour, 1, STANDING_MAX_USES_PER_HOUR),
    neverEntries: refs,
  };
}

/** A fresh copy of §5's defaults. */
function defaultStandingPolicy(): StandingPolicy {
  return validateStandingPolicy(DEFAULT_STANDING_POLICY);
}

/**
 * The standing section of `policy` (plan §5): a fresh, deeply frozen copy
 * of it, or of the defaults (disabled) when the document has none (a
 * document stored before standing approvals). A section of the wrong shape,
 * or a `policy` that is not an object, throws `unavailable` (fail closed,
 * SA1), as `resolveDevicePolicy` does.
 */
export function resolveStandingPolicy(policy: TenantPolicy): StandingPolicy {
  try {
    if (policy === null || typeof policy !== "object") bad();
    const section: unknown = (policy as { standing?: unknown }).standing;
    return deepFreeze(section === undefined ? defaultStandingPolicy() : validateStandingPolicy(section));
  } catch {
    throw refusal("unavailable");
  }
}

/**
 * Returns a fresh, validated copy of `doc` (only known keys survive), or
 * throws `invalid_request`. `version` may be absent (setPolicy assigns it).
 */
export function validatePolicy(doc: unknown): TenantPolicy {
  const o = obj(
    doc,
    [
      "version",
      "defaults",
      "rules",
      "limits",
      "linking",
      "inBandFormAllowedForTier1",
      "requireDeviceBoundCredential",
      "staleAfterDays",
      "releaseWindowSeconds",
      "onceGrantSeconds",
      "device",
      "standing",
    ],
    [
      "defaults",
      "rules",
      "limits",
      "linking",
      "inBandFormAllowedForTier1",
      "requireDeviceBoundCredential",
      "staleAfterDays",
    ],
  );
  const d = obj(o.defaults, ["approvalTtlSeconds", "tier", "grant"]);
  if (d.grant !== "once") bad();
  if (!Array.isArray(o.rules) || o.rules.length > MAX_RULES) bad();
  const l = obj(o.limits, LIMIT_KEYS);
  const limits = {} as PolicyLimits;
  for (const k of LIMIT_KEYS) limits[k] = int(l[k], 1, MAX_LIMIT);
  const linking = obj(o.linking, ["byEmail"]);
  const releaseWindowSeconds =
    o.releaseWindowSeconds === undefined
      ? RELEASE_WINDOW_DEFAULT_SECONDS
      : int(o.releaseWindowSeconds, RELEASE_WINDOW_MIN_SECONDS, RELEASE_WINDOW_MAX_SECONDS);
  // absent (an older stored document): the default, cut to the window so that document still validates
  const onceGrantSeconds =
    o.onceGrantSeconds === undefined
      ? Math.min(ONCE_GRANT_DEFAULT_SECONDS, releaseWindowSeconds)
      : int(o.onceGrantSeconds, ONCE_GRANT_MIN_SECONDS, Math.min(ONCE_GRANT_MAX_SECONDS, releaseWindowSeconds));
  return {
    version: o.version === undefined ? 1 : int(o.version, 1, Number.MAX_SAFE_INTEGER),
    defaults: { approvalTtlSeconds: int(d.approvalTtlSeconds, TTL_MIN_SECONDS, TTL_MAX_SECONDS), tier: tier(d.tier), grant: "once" },
    rules: (o.rules as unknown[]).map(validateRule),
    limits,
    linking: { byEmail: bool(linking.byEmail) },
    inBandFormAllowedForTier1: bool(o.inBandFormAllowedForTier1),
    requireDeviceBoundCredential: bool(o.requireDeviceBoundCredential),
    staleAfterDays: int(o.staleAfterDays, 1, 3650),
    releaseWindowSeconds,
    onceGrantSeconds,
    // absent (a document stored before phase 4b): D23's defaults
    device: o.device === undefined ? defaultDevicePolicy() : validateDevicePolicy(o.device),
    // absent (a document stored before standing approvals): §5's defaults, disabled (S11)
    standing: o.standing === undefined ? defaultStandingPolicy() : validateStandingPolicy(o.standing),
  };
}

// ---------------------------------------------------------------------------
// Resolution (Q12, Q13)

/** The request fields resolution reads. `deployment` comes from `ctx.props`, never from arguments. */
export interface TermsRequest {
  deployment: string;
  capability: string;
  category?: string;
  tier: Tier;
  minTier: MinTier;
  grant: GrantRequest;
}

export interface Terms {
  /** Tier 3 never resolves in phase 1 (Q12). */
  tier: 1 | 2;
  approvalTtlSeconds: number;
  grant: "once" | { reuseSeconds: number };
  policyVersion: number;
  /** The policy's release window (Q29); used only when the request carries `release`. */
  releaseWindowSeconds: number;
  /** The redeem/check life of a `once` grant (item 107); kept with the approval and used at grant mint. */
  onceGrantSeconds: number;
  /**
   * True when a matching rule sets `alwaysAsk` (SA-R1). It already forces
   * `grant: "once"`; it is reported separately so a standing approval never
   * decides such a request (S10).
   */
  alwaysAsk: boolean;
}

function ruleMatches(m: PolicyMatch, r: TermsRequest): boolean {
  if (m.deployment !== undefined && m.deployment !== r.deployment) return false;
  if (m.capability !== undefined) {
    if (m.capability.endsWith("*")) {
      if (!r.capability.startsWith(m.capability.slice(0, -1))) return false;
    } else if (m.capability !== r.capability) return false;
  }
  if (m.category !== undefined && m.category !== r.category) return false;
  return true;
}

/**
 * The terms `request` is created under (Q13):
 * - tier: start from the request's tier (never below its `minTier`); if any
 *   matching rule raises, take the highest raise; otherwise the lowest
 *   lowering rule wins, but never below `minTier`;
 * - an effective tier 3, or any matching `coApprover` rule, throws
 *   `unsupported_tier` (Q12);
 * - TTL: the minimum of the default and every matching rule, clamped 30..900;
 * - grant: `alwaysAsk` or any matching `"once"` rule forces once; otherwise
 *   reuse needs both the request's `maxReuseSeconds` and a rule's
 *   `reuseSeconds`, for the minimum of all of them;
 * - alwaysAsk: true when any matching rule sets it (SA-R1), else false.
 */
export function resolveTerms(policy: TenantPolicy, request: TermsRequest): Terms {
  const reqTier = request?.tier;
  const minTier = request?.minTier;
  if (
    !request ||
    typeof request.deployment !== "string" ||
    typeof request.capability !== "string" ||
    (request.category !== undefined && typeof request.category !== "string") ||
    ![1, 2, 3].includes(reqTier) ||
    ![1, 2].includes(minTier)
  ) {
    throw refusal("invalid_request");
  }
  const rules = policy.rules.filter((r) => ruleMatches(r.match, request));
  if (rules.some((r) => r.coApprover !== undefined)) throw refusal("unsupported_tier");

  const base = Math.max(reqTier, minTier);
  const raises = rules.filter((r) => r.tier !== undefined && r.tier > base).map((r) => r.tier!);
  const lowers = rules.filter((r) => r.tier !== undefined && r.tier < base).map((r) => r.tier!);
  let effective = base;
  if (raises.length > 0) effective = Math.max(...raises);
  else if (lowers.length > 0) effective = Math.max(minTier, Math.min(...lowers));
  if (effective >= 3) throw refusal("unsupported_tier");

  const ttl = Math.min(policy.defaults.approvalTtlSeconds, ...rules.flatMap((r) => (r.approvalTtlSeconds === undefined ? [] : [r.approvalTtlSeconds])));
  const approvalTtlSeconds = Math.min(TTL_MAX_SECONDS, Math.max(TTL_MIN_SECONDS, ttl));

  let grant: Terms["grant"] = "once";
  const alwaysAsk = rules.some((r) => r.alwaysAsk === true);
  const forcedOnce = alwaysAsk || rules.some((r) => r.grant === "once");
  const reuse = rules.flatMap((r) => (typeof r.grant === "object" ? [r.grant.reuseSeconds] : []));
  const offered = request.grant;
  if (!forcedOnce && reuse.length > 0 && typeof offered === "object" && offered !== null) {
    const max = offered.maxReuseSeconds;
    if (Number.isInteger(max) && max > 0) grant = { reuseSeconds: Math.min(max, ...reuse) };
  }
  return {
    tier: effective as 1 | 2,
    approvalTtlSeconds,
    grant,
    policyVersion: policy.version,
    releaseWindowSeconds: policy.releaseWindowSeconds,
    onceGrantSeconds: policy.onceGrantSeconds,
    alwaysAsk,
  };
}

// ---------------------------------------------------------------------------
// Storage

function ensureSchema(storage: DurableObjectStorage): void {
  storage.sql.exec(
    "CREATE TABLE IF NOT EXISTS policy (version INTEGER PRIMARY KEY, doc TEXT NOT NULL, author TEXT NOT NULL, createdAt INTEGER NOT NULL)",
  );
}

export interface PolicyVersion {
  version: number;
  policy: TenantPolicy;
  author: string;
  createdAt: number;
}

function parseStored(doc: string): TenantPolicy {
  try {
    return validatePolicy(JSON.parse(doc));
  } catch {
    throw refusal("unavailable");
  }
}

/** The no-row answer of `currentPolicyReadonly`: a copy of `DEFAULT_POLICY`, frozen at every depth. */
const DEFAULT_READONLY: Readonly<TenantPolicy> = deepFreeze(structuredClone(DEFAULT_POLICY));

/**
 * The last validated policy per object: the exact stored `doc` text and its validated value, frozen at every depth.
 * `validatePolicy` depends on the text alone (no clock, env or module state), so the same text always validates to the
 * same value; a different text (a new version, or a write rolled back to the old text) misses and is validated again.
 * Written only after `parseStored` returns, so a doc that fails is never stored. `setPolicy` does not write it.
 */
const validated = new WeakMap<DurableObjectStorage, { doc: string; policy: Readonly<TenantPolicy> }>();

/**
 * The newest stored policy, frozen at every depth, or a frozen `DEFAULT_POLICY` when none was ever set. Every call
 * reads the newest row first; only a row whose text is the memo's returns the memo. A stored doc that does not
 * validate throws `unavailable` on every call (G2). For readers that only read it (the stale flag); everything else
 * takes `currentPolicy`'s copy.
 */
export function currentPolicyReadonly(state: TenantState): Readonly<TenantPolicy> {
  ensureSchema(state.storage);
  const row = state.storage.sql.exec<{ doc: string }>("SELECT doc FROM policy ORDER BY version DESC LIMIT 1").toArray()[0];
  if (row === undefined) return DEFAULT_READONLY;
  const memo = validated.get(state.storage);
  if (memo !== undefined && memo.doc === row.doc) return memo.policy;
  const policy = deepFreeze(parseStored(row.doc));
  validated.set(state.storage, { doc: row.doc, policy });
  return policy;
}

/** The newest stored policy, or `DEFAULT_POLICY` when none was ever set: a fresh mutable copy on every call. */
export function currentPolicy(state: TenantState): TenantPolicy {
  return structuredClone(currentPolicyReadonly(state));
}

/**
 * Validates `doc`, stores it as the next version (the default is version 1,
 * so the first stored document is version 2) and appends `policy.changed`,
 * in one transaction. `author` is the admin's userId.
 */
export function setPolicy(state: TenantState, doc: unknown, author: string, now: number, actor?: AuditActor): TenantPolicy {
  ensureSchema(state.storage);
  if (typeof author !== "string" || author.length === 0 || author.length > 256) throw refusal("invalid_request");
  const valid = validatePolicy(doc);
  return state.storage.transactionSync(() => {
    const top = state.storage.sql.exec<{ v: number | null }>("SELECT MAX(version) AS v FROM policy").one().v;
    const version = (top ?? DEFAULT_POLICY.version) + 1;
    const policy: TenantPolicy = { ...valid, version };
    state.storage.sql.exec("INSERT INTO policy (version, doc, author, createdAt) VALUES (?, ?, ?, ?)", version, JSON.stringify(policy), author, now);
    appendAudit(state, { event: "policy.changed", ts: now, policyVersion: version, ...(actor ? { actor } : {}) });
    return policy;
  });
}

/** Stored versions, newest first. */
export function policyHistory(state: TenantState, limit = 50): PolicyVersion[] {
  ensureSchema(state.storage);
  const n = Number.isSafeInteger(limit) && limit > 0 ? Math.min(limit, 500) : 50;
  return state.storage.sql
    .exec<{ version: number; doc: string; author: string; createdAt: number }>(
      "SELECT version, doc, author, createdAt FROM policy ORDER BY version DESC LIMIT ?",
      n,
    )
    .toArray()
    .map((r) => ({ version: r.version, policy: parseStored(r.doc), author: r.author, createdAt: r.createdAt }));
}

export interface PolicyRpc {
  currentPolicy(): Promise<TenantPolicy>;
  setPolicy(doc: unknown, author: string, actor?: AuditActor): Promise<TenantPolicy>;
  policyHistory(limit?: number): Promise<PolicyVersion[]>;
}

export function policyRpc(state: TenantState): PolicyRpc {
  return {
    currentPolicy: async () => currentPolicy(state),
    setPolicy: async (doc, author, actor) => setPolicy(state, doc, author, state.now(), actor),
    policyHistory: async (limit) => policyHistory(state, limit),
  };
}

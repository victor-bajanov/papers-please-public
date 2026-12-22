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
import { SSH_SIGN_ALGORITHMS, VAULT_LIMITS, type Assurance, type GrantRequest, type MinTier, type SshSignAlgorithm, type Tier } from "@papers-please/contract";
import { MAX_DAYS_MAX, NOTIFY_LEVELS, USES_PER_HOUR_MAX, type NotifyLevel } from "../standing/spec";
import { isClean } from "../util/clean-text";
import { refusal } from "../util/errors";
import { isId } from "../util/ids";
import { isRecord } from "../util/record";
import { LIVE_HOSTS_DEFAULT, LIVE_HOSTS_MAX } from "../user/limits";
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
  /**
   * #70 D3: the most distinct hosts a provider session may hold live at once (1..`LIVE_HOSTS_MAX`). Optional on
   * input, so a document stored before it still validates; always present once validated (`LIVE_HOSTS_DEFAULT`).
   */
  liveReleasedHostsPerSession: number;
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
  /**
   * Signing with `pp ssh-agent` and `pp ssh-sign` (D18): ceilings only,
   * applied again at every sign (S6's model). A stored document without it
   * gets `DEFAULT_SIGN_POLICY` (disabled).
   */
  sign: SignPolicy;
  /**
   * Script review and stated intent (SR-D11, SR-D12, SR-D13). A stored
   * document without it gets `DEFAULT_REVIEW_POLICY` (off).
   */
  review: ReviewPolicy;
  /**
   * What admins may read (SR-D13, SR-D22). A stored document without it gets
   * `DEFAULT_AUDIT_POLICY` (no review text read by admins).
   */
  audit: AuditPolicy;
}

/** The `review` section of tenant policy (SR-D13). Every key is required when the section is present. */
export interface ReviewPolicy {
  /** Sending code and intents to the review Worker is a tenant opt-in (spec §5.7): off by default. */
  enabled: boolean;
  /** SR-D13, SR-D14: the standing gate of spec §6 applies only when true. Off by default. */
  standingGate: boolean;
  /** SR-D12: when `provider` is true, a provider request matching `providerCapabilities` without a usable `reason` is refused. */
  requireIntent: { provider: boolean };
  /**
   * SR-D11: the provider operations that are reviewed, as capability
   * patterns of the `PolicyMatch.capability` grammar (exact, or a prefix
   * followed by a single trailing `*`). 0..`MAX_REVIEW_CAPABILITIES`
   * distinct patterns, in the order given.
   */
  providerCapabilities: readonly string[];
  /** SR-D18: the review budgets the UserDO counts. */
  budget: ReviewBudget;
}

/** The `review.budget` section (SR-D13, SR-D18): each 1..`REVIEW_BUDGET_MAX[key]`. */
export interface ReviewBudget {
  /** Reviews per device in a rolling hour. */
  perDevicePerHour: number;
  /** Reviews per user in a rolling hour. */
  perUserPerHour: number;
  /** Review input bytes per user in a rolling day. */
  inputBytesPerUserPerDay: number;
}

/** The `audit` section of tenant policy (SR-D13). */
export interface AuditPolicy {
  /** SR-D22 (spec D30): whether an admin may read the text of a flagged review. Off by default. */
  adminCanReadReview: boolean;
}

/**
 * The `sign` section of tenant policy (D18). Lifetimes, `minNotify` and
 * `neverEntries` of signing standing approvals come from `standing`.
 */
export interface SignPolicy {
  /** Off unless the tenant turns it on, as `standing` (S11). */
  enabled: boolean;
  /** D8: a non-empty subset of the contract's `SSH_SIGN_ALGORITHMS`, no repeats, in the order given. Narrows, never widens. */
  algorithms: readonly SshSignAlgorithm[];
  /** D11, D16: 1..3600, the ceiling and the default of a signing standing approval's rolling hourly rate. */
  usesPerHour: number;
  /** D4: whether a forwarded login (more than one bind) may be signed at all. */
  allowForwarded: boolean;
  /** The lowest device assurance that may ask to sign. */
  minAssurance: Assurance;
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
  /**
   * `pp run --no-masking` (#77 NM5, NM6): an unmasked request is allowed only
   * when every entry ref is on `entries` (`["*"]` allows every ref, the rule
   * of `parseRefAllowList`) and the device meets `minAssurance`, on top of
   * `minAssurance` above and `entryMinAssurance`. Absent from a stored
   * document: `{ entries: [], minAssurance: "enclave-app-bound" }` (no entry
   * may be unmasked).
   */
  noMasking: NoMaskingPolicy;
}

/** The `device.noMasking` section of tenant policy (#77 NM5). */
export interface NoMaskingPolicy {
  /** `[]`, exactly `["*"]`, or 1..64 distinct refs of the `VAULT_LIMITS` grammar (`parseRefAllowList`). */
  entries: readonly string[];
  /** The lowest device assurance an unmasked request may come from. */
  minAssurance: Assurance;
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

/** Most refs in one ref allow-list (D23): a device's allow-list, `device.noMasking.entries`. */
export const MAX_ALLOWED_REFS = 64;
/** The ref allow-list that allows every ref, exactly `["*"]`. */
export const ALLOW_ALL = "*";

/**
 * A fresh copy of a ref allow-list (D18, #77 NM15): `[]`, exactly `["*"]`,
 * or 1..64 distinct refs of the `VAULT_LIMITS` grammar. `null` for anything
 * else (`*` beside a ref, a repeat, a ref outside the grammar, a hole, more
 * than 64). Each element is read once. The one parser of the device's
 * allow-list and of `device.noMasking.entries`.
 */
export function parseRefAllowList(v: unknown): string[] | null {
  if (!Array.isArray(v)) return null;
  const list = Array.from(v as unknown[]);
  if (list.length === 1 && list[0] === ALLOW_ALL) return [ALLOW_ALL];
  if (list.length > MAX_ALLOWED_REFS) return null;
  const seen = new Set<string>();
  for (const r of list) {
    if (!isVaultRef(r) || seen.has(r)) return null;
    seen.add(r);
  }
  return list as string[];
}

/**
 * Whether a parsed ref allow-list (`parseRefAllowList`'s answer) allows
 * `ref`: `["*"]` allows every ref, otherwise an exact, case-sensitive
 * match. Anything that is not an array allows nothing. Never throws. The one
 * resolver of the device's allow-list and of `device.noMasking.entries`.
 */
export function refListAllows(list: readonly string[], ref: string): boolean {
  if (!Array.isArray(list) || typeof ref !== "string") return false;
  if (list.length === 1 && list[0] === ALLOW_ALL) return true;
  return list.includes(ref);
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
    liveReleasedHostsPerSession: LIVE_HOSTS_DEFAULT,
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
    noMasking: { entries: [], minAssurance: "enclave-app-bound" },
  },
  standing: {
    enabled: false,
    maxDays: STANDING_MAX_DAYS,
    minNotify: "push",
    minAssurance: "enclave-app-bound",
    usesPerHour: 30,
    neverEntries: [],
  },
  sign: {
    enabled: false,
    algorithms: [...SSH_SIGN_ALGORITHMS],
    usesPerHour: 60,
    allowForwarded: true,
    minAssurance: "enclave-app-bound",
  },
  review: {
    enabled: false,
    standingGate: false,
    requireIntent: { provider: false },
    // SR-D11: outbound mail, and Xero writes that send invoices or carry bank details
    providerCapabilities: [
      "gmail:gmail.users.messages.send",
      "gmail:gmail.users.messages.send.media",
      "gmail:gmail.users.drafts.send",
      "xero:xero.accounting.createInvoices",
      "xero:xero.accounting.updateOrCreateInvoices",
      "xero:xero.accounting.updateInvoice",
      "xero:xero.accounting.emailInvoice",
      "xero:xero.accounting.createContacts",
      "xero:xero.accounting.updateOrCreateContacts",
      "xero:xero.accounting.updateContact",
      "xero:xero.accounting.createBankTransactions",
      "xero:xero.accounting.updateBankTransaction",
      "xero:xero.payroll.au.createEmployee",
      "xero:xero.payroll.au.updateEmployee",
    ],
    budget: { perDevicePerHour: 30, perUserPerHour: 60, inputBytesPerUserPerDay: 33_554_432 },
  },
  audit: { adminCanReadReview: false },
});

/** D23's defaults, frozen at every depth: `DEFAULT_POLICY.device`. */
export const DEFAULT_DEVICE_POLICY: DevicePolicy = DEFAULT_POLICY.device;

/** §5's defaults (disabled, S11), frozen at every depth: `DEFAULT_POLICY.standing`. */
export const DEFAULT_STANDING_POLICY: StandingPolicy = DEFAULT_POLICY.standing;

/** D18's defaults (disabled), frozen at every depth: `DEFAULT_POLICY.sign`. */
export const DEFAULT_SIGN_POLICY: SignPolicy = DEFAULT_POLICY.sign;

/** SR-D13's defaults (off), frozen at every depth: `DEFAULT_POLICY.review`. */
export const DEFAULT_REVIEW_POLICY: ReviewPolicy = DEFAULT_POLICY.review;

/** SR-D13's defaults, frozen at every depth: `DEFAULT_POLICY.audit`. */
export const DEFAULT_AUDIT_POLICY: AuditPolicy = DEFAULT_POLICY.audit;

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

/** The `PolicyMatch.capability` rule: `pattern` exact, or a prefix when it ends in its single `*`. */
function capabilityMatches(pattern: string, capability: string): boolean {
  return pattern.endsWith("*") ? capability.startsWith(pattern.slice(0, -1)) : pattern === capability;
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
/** The one optional limits key (RS19): a document stored before it validates and gets the default. */
const LIVE_HOSTS_KEY = "liveReleasedHostsPerSession" satisfies keyof PolicyLimits;

/**
 * The live-hosts cap of a tenant policy as read at use (RS19, RS20): `limits.liveReleasedHostsPerSession`, an integer
 * in 1..`LIVE_HOSTS_MAX`, read as own data properties only (an inherited or accessor member is not read). Anything
 * else throws `unavailable` (the policy validated when stored, so this is a fault). Used by the release verify and by
 * the create-time size check of a site release set (CR-PP finding 1).
 */
export function liveHostsCapOf(policy: unknown): number {
  const own = (o: unknown, key: string): unknown => {
    if (!isRecord(o)) return undefined;
    const d = Object.getOwnPropertyDescriptor(o, key);
    return d !== undefined && "value" in d ? d.value : undefined;
  };
  const cap = own(own(policy, "limits"), LIVE_HOSTS_KEY);
  if (typeof cap !== "number" || !Number.isSafeInteger(cap) || cap < 1 || cap > LIVE_HOSTS_MAX) throw refusal("unavailable");
  return cap;
}
/** The creation limits: every one required, 1..`MAX_LIMIT`. */
const REQUIRED_LIMIT_KEYS = LIMIT_KEYS.filter((k) => k !== LIVE_HOSTS_KEY);

const DEVICE_KEYS = ["minAssurance", "entryMinAssurance", "allowInlineInterpreters", "allowCodeLoadingPassEnv", "refuseUnboundContext", "noMasking"] as const;
/** Every device key but `noMasking` (#77 NM5): a document stored before it validates and gets the default. */
const REQUIRED_DEVICE_KEYS = DEVICE_KEYS.filter((k) => k !== "noMasking");
const NO_MASKING_KEYS = ["entries", "minAssurance"] as const;

function assurance(v: unknown): Assurance {
  if (assuranceRank(v) === -1) bad();
  return v as Assurance;
}

/**
 * A fresh copy of a `device.noMasking` section (#77 NM5), or throws
 * `invalid_request`. Both keys are required; unknown keys are refused.
 * `entries` follows `parseRefAllowList`.
 */
function validateNoMasking(v: unknown): NoMaskingPolicy {
  const o = obj(v, NO_MASKING_KEYS);
  const { entries, minAssurance } = o;
  const list = parseRefAllowList(entries);
  if (list === null) bad();
  return { entries: list, minAssurance: assurance(minAssurance) };
}

/**
 * A fresh copy of a `device` section (D23), or throws
 * `invalid_request`. Every key but `noMasking` is required (absent, it gets
 * the default); unknown keys are refused. Each member is read once.
 */
function validateDevicePolicy(v: unknown): DevicePolicy {
  const o = obj(v, DEVICE_KEYS, REQUIRED_DEVICE_KEYS);
  const { minAssurance, entryMinAssurance, allowInlineInterpreters, allowCodeLoadingPassEnv, refuseUnboundContext, noMasking } = o;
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
    // absent (a document stored before #77): no entry may be unmasked
    noMasking: validateNoMasking(noMasking === undefined ? DEFAULT_DEVICE_POLICY.noMasking : noMasking),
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

/** The keys of a `sign` section (D18), every one required. */
export const SIGN_KEYS = Object.freeze(["enabled", "algorithms", "usesPerHour", "allowForwarded", "minAssurance"] as const);

/**
 * A fresh copy of a `sign` section (D18), or throws `invalid_request`. Every
 * key is required; unknown keys are refused. Each member is read once.
 * `algorithms` is 1..`SSH_SIGN_ALGORITHMS.length` names of the contract's
 * list, without repeats, kept in the order given.
 */
export function validateSignPolicy(v: unknown): SignPolicy {
  const o = obj(v, SIGN_KEYS);
  const { enabled, algorithms, usesPerHour, allowForwarded, minAssurance } = o;
  if (!Array.isArray(algorithms) || algorithms.length === 0 || algorithms.length > SSH_SIGN_ALGORITHMS.length) bad();
  const names: SshSignAlgorithm[] = [];
  // an index loop, so a hole in a sparse array reads as undefined and is refused
  for (let i = 0; i < algorithms.length; i++) {
    const a: unknown = algorithms[i];
    if (typeof a !== "string" || !(SSH_SIGN_ALGORITHMS as readonly string[]).includes(a) || (names as string[]).includes(a)) bad();
    names.push(a as SshSignAlgorithm);
  }
  return {
    enabled: bool(enabled),
    algorithms: names,
    usesPerHour: int(usesPerHour, 1, USES_PER_HOUR_MAX),
    allowForwarded: bool(allowForwarded),
    minAssurance: assurance(minAssurance),
  };
}

/** A fresh copy of D18's defaults. */
function defaultSignPolicy(): SignPolicy {
  return validateSignPolicy(DEFAULT_SIGN_POLICY);
}

/**
 * The sign section of `policy` (D18): a fresh, deeply frozen copy of it, or
 * of the defaults (disabled) when the document has none (a document stored
 * before signing). A section of the wrong shape, or a `policy` that is not
 * an object, throws `unavailable` (fail closed), as `resolveStandingPolicy`.
 */
export function resolveSignPolicy(policy: TenantPolicy): SignPolicy {
  try {
    if (policy === null || typeof policy !== "object") bad();
    const section: unknown = (policy as { sign?: unknown }).sign;
    return deepFreeze(section === undefined ? defaultSignPolicy() : validateSignPolicy(section));
  } catch {
    throw refusal("unavailable");
  }
}

/** The keys of a `review` section (SR-D13), every one required. */
export const REVIEW_KEYS = Object.freeze(["enabled", "standingGate", "requireIntent", "providerCapabilities", "budget"] as const);
/** The keys of `review.budget` (SR-D13), every one required. */
export const REVIEW_BUDGET_KEYS = Object.freeze(["perDevicePerHour", "perUserPerHour", "inputBytesPerUserPerDay"] as const);
/** The keys of an `audit` section (SR-D13), every one required. */
export const AUDIT_KEYS = Object.freeze(["adminCanReadReview"] as const);
/** Most patterns in `review.providerCapabilities`. */
export const MAX_REVIEW_CAPABILITIES = 128;
/** The highest value of each `review.budget` key (the lowest is 1). */
export const REVIEW_BUDGET_MAX: Readonly<ReviewBudget> = Object.freeze({
  perDevicePerHour: USES_PER_HOUR_MAX,
  perUserPerHour: USES_PER_HOUR_MAX,
  inputBytesPerUserPerDay: 1_073_741_824,
});

/**
 * A fresh copy of a `review` section (SR-D13), or throws `invalid_request`.
 * Every key, at every level, is required; unknown keys are refused. Each
 * member is read once. `providerCapabilities` is 0..128 distinct patterns of
 * the `PolicyMatch.capability` grammar (≤ 256 code units, clean, no
 * whitespace, `*` only as the last character), kept in the order given.
 */
export function validateReviewPolicy(v: unknown): ReviewPolicy {
  const o = obj(v, REVIEW_KEYS);
  const { enabled, standingGate, requireIntent, providerCapabilities, budget } = o;
  const { provider } = obj(requireIntent, ["provider"]);
  if (!Array.isArray(providerCapabilities) || providerCapabilities.length > MAX_REVIEW_CAPABILITIES) bad();
  const patterns: string[] = [];
  // an index loop, so a hole in a sparse array reads as undefined and is refused
  for (let i = 0; i < providerCapabilities.length; i++) {
    const p = matchString(providerCapabilities[i], true);
    if (patterns.includes(p)) bad();
    patterns.push(p);
  }
  const b = obj(budget, REVIEW_BUDGET_KEYS);
  const { perDevicePerHour, perUserPerHour, inputBytesPerUserPerDay } = b;
  return {
    enabled: bool(enabled),
    standingGate: bool(standingGate),
    requireIntent: { provider: bool(provider) },
    providerCapabilities: patterns,
    budget: {
      perDevicePerHour: int(perDevicePerHour, 1, REVIEW_BUDGET_MAX.perDevicePerHour),
      perUserPerHour: int(perUserPerHour, 1, REVIEW_BUDGET_MAX.perUserPerHour),
      inputBytesPerUserPerDay: int(inputBytesPerUserPerDay, 1, REVIEW_BUDGET_MAX.inputBytesPerUserPerDay),
    },
  };
}

/** A fresh copy of an `audit` section (SR-D13), or throws `invalid_request`. The key is required; unknown keys are refused. */
export function validateAuditPolicy(v: unknown): AuditPolicy {
  const { adminCanReadReview } = obj(v, AUDIT_KEYS);
  return { adminCanReadReview: bool(adminCanReadReview) };
}

/**
 * The review section of `policy` (SR-D13): a fresh, deeply frozen copy of
 * it, or of the defaults (off) when the document has none (a document stored
 * before script review). A section of the wrong shape, or a `policy` that is
 * not an object, throws `unavailable` (fail closed), as `resolveSignPolicy`.
 */
export function resolveReviewPolicy(policy: TenantPolicy): ReviewPolicy {
  try {
    if (policy === null || typeof policy !== "object") bad();
    const section: unknown = (policy as { review?: unknown }).review;
    return deepFreeze(validateReviewPolicy(section === undefined ? DEFAULT_REVIEW_POLICY : section));
  } catch {
    throw refusal("unavailable");
  }
}

/** The audit section of `policy` (SR-D13), as `resolveReviewPolicy`: a fresh frozen copy, the defaults when absent, else `unavailable`. */
export function resolveAuditPolicy(policy: TenantPolicy): AuditPolicy {
  try {
    if (policy === null || typeof policy !== "object") bad();
    const section: unknown = (policy as { audit?: unknown }).audit;
    return deepFreeze(validateAuditPolicy(section === undefined ? DEFAULT_AUDIT_POLICY : section));
  } catch {
    throw refusal("unavailable");
  }
}

/**
 * Whether `capability` is one the review covers (SR-D11): some pattern of
 * `review.providerCapabilities` matches it by the `PolicyMatch.capability`
 * rule. `review` is the resolved section (`resolveReviewPolicy`), so a
 * malformed policy is refused there and never reads as "not reviewed". A
 * section without a list of strings throws `unavailable`, and a `capability`
 * that is not a string throws `invalid_request`: a fault here is a refusal,
 * never an answer that skips the review.
 */
export function reviewCapabilityMatches(review: ReviewPolicy, capability: string): boolean {
  const patterns: unknown = isRecord(review) ? (review as { providerCapabilities?: unknown }).providerCapabilities : undefined;
  if (!Array.isArray(patterns) || !patterns.every((p) => typeof p === "string")) throw refusal("unavailable");
  if (typeof capability !== "string") throw refusal("invalid_request");
  return (patterns as string[]).some((p) => capabilityMatches(p, capability));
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
      "sign",
      "review",
      "audit",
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
  const l = obj(o.limits, LIMIT_KEYS, REQUIRED_LIMIT_KEYS);
  const limits = {} as PolicyLimits;
  for (const k of REQUIRED_LIMIT_KEYS) limits[k] = int(l[k], 1, MAX_LIMIT);
  // absent (a document stored before the cap): the default
  limits[LIVE_HOSTS_KEY] = l[LIVE_HOSTS_KEY] === undefined ? LIVE_HOSTS_DEFAULT : int(l[LIVE_HOSTS_KEY], 1, LIVE_HOSTS_MAX);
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
    // absent (a document stored before signing): D18's defaults, disabled
    sign: o.sign === undefined ? defaultSignPolicy() : validateSignPolicy(o.sign),
    // absent (a document stored before script review): SR-D13's defaults, off
    review: validateReviewPolicy(o.review === undefined ? DEFAULT_REVIEW_POLICY : o.review),
    audit: validateAuditPolicy(o.audit === undefined ? DEFAULT_AUDIT_POLICY : o.audit),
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
  if (m.capability !== undefined && !capabilityMatches(m.capability, r.capability)) return false;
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

/** Whether a validated `device.noMasking` is the default (`[]`, `enclave-app-bound`). */
function isDefaultNoMasking(n: NoMaskingPolicy): boolean {
  return n.entries.length === 0 && n.minAssurance === DEFAULT_DEVICE_POLICY.noMasking.minAssurance;
}

/**
 * Whether a validated `review` section is SR-D13's default, key by key, with `providerCapabilities` compared as a set
 * (validated lists have no repeats, so the same length and every default member means the same set; order never
 * changes which operations are reviewed).
 */
function isDefaultReview(r: ReviewPolicy): boolean {
  const d = DEFAULT_REVIEW_POLICY;
  return (
    r.enabled === d.enabled &&
    r.standingGate === d.standingGate &&
    r.requireIntent.provider === d.requireIntent.provider &&
    r.providerCapabilities.length === d.providerCapabilities.length &&
    d.providerCapabilities.every((p) => r.providerCapabilities.includes(p)) &&
    REVIEW_BUDGET_KEYS.every((k) => r.budget[k] === d.budget[k])
  );
}

/**
 * The document `setPolicy` stores for a validated `policy`: the same, except that `limits.liveReleasedHostsPerSession`
 * is left out when it equals `LIVE_HOSTS_DEFAULT`, `device.noMasking` when it equals its default (#77 NM5), and the
 * `review` and `audit` sections each when it equals its default (SR-D13) (`validatePolicy` fills them in again on read). A build that predates a key refuses it as unknown, so a policy saved
 * at the default stays readable after a rollback; a tenant that sets another value cannot roll back to such a build
 * (CR-PP finding 4, CHANGELOG).
 */
function storedForm(policy: TenantPolicy): unknown {
  let doc: Record<string, unknown> = { ...policy };
  if (policy.limits[LIVE_HOSTS_KEY] === LIVE_HOSTS_DEFAULT) {
    const { [LIVE_HOSTS_KEY]: _default, ...limits } = policy.limits;
    doc = { ...doc, limits };
  }
  if (isDefaultNoMasking(policy.device.noMasking)) {
    const { noMasking: _default, ...device } = policy.device;
    doc = { ...doc, device };
  }
  if (isDefaultReview(policy.review)) {
    const { review: _default, ...rest } = doc;
    doc = rest;
  }
  if (policy.audit.adminCanReadReview === DEFAULT_AUDIT_POLICY.adminCanReadReview) {
    const { audit: _default, ...rest } = doc;
    doc = rest;
  }
  return doc;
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
    const doc = storedForm({ ...valid, version });
    // the answer is what a read of the stored row gives (a default capability list saved in another order reads back in the default order)
    const policy: TenantPolicy = validatePolicy(doc);
    state.storage.sql.exec("INSERT INTO policy (version, doc, author, createdAt) VALUES (?, ?, ?, ?)", version, JSON.stringify(doc), author, now);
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

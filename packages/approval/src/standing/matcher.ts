// SPDX-License-Identifier: BUSL-1.1
/**
 * Matching a request against standing approvals, and choosing the row that
 * decides (plan §3.2, §3.3, §3.5, §3.6, §4.1; rulings SA-R4, SA-R12,
 * SA-R21, SA-R23; Card B2). Pure: the row list, its counts, last-use times
 * and `now` (the server clock) all come in as arguments; nothing here reads
 * a clock, storage or a time from the request. Nothing throws out of this
 * module: every fault is "no match" or "no decision" (SA1).
 *
 * ## Inputs
 *
 * - `DeviceRequestFacts` (a `pp` request): `deviceId`, `cwd`, `program`,
 *   `env`, `passEnv` and `context` as in the validated binding, plus
 *   `requestLine`, which must be the **Display's** `requestLine` (PROTOCOL
 *   §8.1), and `callerKind: "device"`. A validated `Binding` spread with
 *   those two members fits; its `recipientKey` and each context entry's
 *   `digestInput` are never read, nor are `sessionRef`, `requestDigest` or
 *   `displayDigest`.
 * - `ProviderRequestFacts` (a Worker caller): `deployment` (from
 *   `ctx.props`), `principal`, `capability`, `category?`, `targetKind`,
 *   `targetValue`, `release?` and `callerKind: "provider"`. Digests and
 *   `sessionRef` are never read.
 * - `StandingRowInput` (one stored row, as D1 returns it): `standingId`,
 *   `callerKind` (the stored column), `createdAt`, `notAfter` (ms), `uses`
 *   (total auto-approved uses), `usesInLastHour` (rolling 60 min, counted by
 *   D1), `lastUsedAt` (ms of the last auto-approved use, or null), and either
 *   `spec` (what `parseStoredSpec` returned) or `damaged: true` (the stored
 *   spec no longer parses: SA-R12).
 * - `ChooseInput`: `rows`, `request`, `now`, `policy` (the **current**
 *   `StandingPolicy`, S6), `alwaysAsk` (`terms.alwaysAsk`, verbatim) and
 *   `assurance` (the device row's; unread for providers).
 *
 * ## Matching (`matchDevice`, `matchProvider` → boolean)
 *
 * Exact fields first, then patterns (SA-R23), stopping at the first miss:
 * device: `deviceId`, every `eq` field, the `env` set, the `passEnv` set and
 * the lookup of each condition's fact, then each `re` field and each
 * condition's pattern; provider: `deployment`, `principal`, `category` (when
 * the spec has one), `targetKind`, `release` presence and pinned `version`,
 * every `eq` field, then each `re` field. A pattern is compiled with
 * `compilePattern`, matched once with `fullMatch` and dropped: no handle is
 * kept anywhere. Sets are exact: same size, no duplicate in the request,
 * every spec member present with equal `ref` and `field`; `version` exact
 * when the spec pins it, else any. A provider spec without `release` matches
 * only a request without one, and the reverse. A condition needs exactly one
 * provider named by its label's first word in `context`, `collected`, holding
 * exactly one fact with that label, and no other provider holding that label;
 * a missing or `unavailable` provider, a duplicated provider or label, or a
 * label in two providers is no match. Request facts are read once, as own
 * members only (an inherited member is absent); any non-string request fact,
 * including a present non-string `category`, is no match.
 *
 * ## Choosing (`chooseRow(input)` → `StandingOutcome`)
 *
 * 1. The request-level exclusion (`exclusionOf`, exclusion.ts) is decided
 *    first and on its own (SA-R4).
 * 2. Rows of the request's caller kind, earliest `createdAt` first (ties by
 *    `standingId`); rows with `notAfter ≤ now` are ignored.
 * 3. A damaged row, a spec `parseStoredSpec` did not return, a spec of the
 *    other caller kind, bad or inconsistent counts or times, or a `notAfter`
 *    that is not the spec's life: `rowExcluded` `unavailable` (SA-R12), never matched; reported for
 *    every such row of the kind, whatever else happens.
 * 4. Each other row is matched. When the request is excluded, the first
 *    matching row is named in `excluded` and nothing else is evaluated or
 *    decided. Otherwise a matching row whose life outruns the current
 *    `maxDays` is `rowExcluded` `maxDays`; a matching row blocked by one of
 *    its own limits (checked in the order `notBefore`, `window`, `maxUses`,
 *    `usesPerHour`, `minIntervalSeconds`, effective values under the current
 *    policy) is `limited` with that limit and its value; the first matching
 *    row that passes is `chosen` and no later row is matched.
 * 5. Bad ceilings (`maxDays`, `usesPerHour`, `minNotify`) are a policy
 *    fault: a request-level exclusion `unavailable` (SA-R27), unless another
 *    reason was already found, which is kept; matching still names the
 *    earliest matching row for the one `standing.excluded` line.
 * 5a. `preExclusion` (Card E: SA-R30 `approverStale`, SA-R32
 *    `credentialChange`): when present (not `undefined`) the request is
 *    excluded with it, or with `unavailable` for any other value, unless
 *    another reason was already found, which is kept. Matching still runs only
 *    to name the earliest matching row; nothing can be chosen.
 * 6. Anything thrown, a bad clock or a malformed input or row list:
 *    `fault: true`, nothing chosen, no lines.
 *
 * The request is read once, at the top of `chooseRow`, as own members into
 * plain records; the exclusion's entry refs and every match use that
 * snapshot. A row is usable only when its counters agree (`uses > 0` exactly
 * when `lastUsedAt` is set, `usesInLastHour ≤ uses`) and its `notAfter`
 * column equals `notAfterOf(spec, createdAt)`, the life the passkey bound.
 */
import { compilePattern, fullMatch } from "./engine";
import { exclusionOf, PRE_EXCLUSIONS, rowExclusionOf, type RequestExclusion } from "./exclusion";
import { isRecord } from "../util/record";
import { isTime } from "./time";
import { NOTIFY_LEVELS, effectiveLimits, eqMatches, notAfterOf, type EffectiveLimits, type FieldMatcher, type StandingCeilings, type StandingSpec } from "./spec";
import { inWindow } from "./window";
import type { StandingPolicy } from "../tenant/policy";

// ---------------------------------------------------------------------------
// Types

/** One provider of a `pp` binding's `context` (its `digestInput` is never read). */
export type RequestContextEntry =
  | { readonly name: string; readonly status: "collected"; readonly facts: ReadonlyArray<readonly [string, string]> }
  | { readonly name: string; readonly status: "unavailable"; readonly reason: string };

/** A `pp` request, as matched (§3.2). */
export interface DeviceRequestFacts {
  readonly callerKind: "device";
  readonly deviceId: string;
  readonly cwd: string;
  readonly program: string;
  /** The Display's `requestLine` (PROTOCOL §8.1), as built by `buildDeviceDisplay`. */
  readonly requestLine: string;
  readonly env: ReadonlyArray<{ readonly name: string; readonly ref: string; readonly field: string; readonly version?: string }>;
  readonly passEnv: readonly string[];
  readonly context: readonly RequestContextEntry[];
}

/** A Worker caller's request, as matched (§3.3). */
export interface ProviderRequestFacts {
  readonly callerKind: "provider";
  /** From `ctx.props`, never from arguments. */
  readonly deployment: string;
  readonly principal: string;
  readonly capability: string;
  /** Absent, or own with value `undefined`: no category. Present with any non-string value: no match. */
  readonly category?: string;
  readonly targetKind: string;
  readonly targetValue: string;
  readonly release?: { readonly ref: string; readonly version?: string };
}

export type StandingRequest = DeviceRequestFacts | ProviderRequestFacts;

interface StandingRowBase {
  readonly standingId: string;
  /** The stored column: a damaged row still has one. */
  readonly callerKind: "device" | "provider";
  /** ms since the epoch. */
  readonly createdAt: number;
  readonly notAfter: number;
  /** Total auto-approved uses. */
  readonly uses: number;
  /** Auto-approved uses in the rolling 60 minutes before `now` (S12). */
  readonly usesInLastHour: number;
  /** ms of the last auto-approved use, or null. */
  readonly lastUsedAt: number | null;
}

/** One stored row: a usable spec, or damaged (SA-R12). */
export type StandingRowInput =
  | (StandingRowBase & { readonly spec: StandingSpec; readonly damaged?: false })
  | (StandingRowBase & { readonly damaged: true; readonly spec?: undefined });

export interface ChooseInput {
  /** Unrevoked rows of this owner (expired ones are ignored here too). */
  readonly rows: readonly StandingRowInput[];
  readonly request: StandingRequest;
  /** The server clock, ms. */
  readonly now: number;
  /** The current policy's `standing` section (S6). */
  readonly policy: StandingPolicy;
  /** `terms.alwaysAsk`, verbatim (SA-R21). */
  readonly alwaysAsk: unknown;
  /** The device row's assurance (devices only). */
  readonly assurance?: unknown;
  /** A request-level exclusion E computed (`approverStale`, `credentialChange`); any other present value is `unavailable`. */
  readonly preExclusion?: unknown;
}

/** A matching row skipped by one of its own limits (`standing.limited`). */
export type LimitedSkip =
  | { readonly standingId: string; readonly limit: "notBefore"; readonly notBefore: number }
  | { readonly standingId: string; readonly limit: "window"; readonly local: string | null; readonly weekday: string | null; readonly tz: string | null }
  | { readonly standingId: string; readonly limit: "maxUses"; readonly maxUses: number; readonly uses: number }
  | { readonly standingId: string; readonly limit: "usesPerHour"; readonly usesPerHour: number; readonly usesInLastHour: number }
  | { readonly standingId: string; readonly limit: "minIntervalSeconds"; readonly minIntervalSeconds: number; readonly nextAllowedAt: number };

export interface StandingOutcome {
  /** The row that decides, with its effective limits; null: no standing decision. */
  readonly chosen: { readonly standingId: string; readonly row: StandingRowInput; readonly limits: EffectiveLimits } | null;
  /**
   * The request-level exclusion (one `standing.excluded` line), against the
   * earliest-created matching row; `standingId` null when no row matched
   * (no line to write). Null when the request is not excluded.
   */
  readonly excluded: { readonly reason: RequestExclusion; readonly standingId: string | null } | null;
  /** Matching rows skipped by their own limits, in row order. */
  readonly limited: readonly LimitedSkip[];
  /** Rows excluded at row level: `maxDays` (matching rows) and `unavailable` (damaged rows, SA-R12). */
  readonly rowExcluded: ReadonlyArray<{ readonly standingId: string; readonly reason: "maxDays" | "unavailable" }>;
  /** True when a fault stopped the choice (SA1: bad clock, malformed input, a throw): nothing chosen, no lines. A policy fault is not one: it is `excluded` `unavailable`. */
  readonly fault: boolean;
}

// ---------------------------------------------------------------------------
// Readers

type Rec = Record<string, unknown>;

/** A copy of array `v`, or null. */
function arr(v: unknown): unknown[] | null {
  return Array.isArray(v) ? Array.from(v as unknown[]) : null;
}

/** The matcher of `spec` if it is of `kind`, else null. */
function matcherOf(spec: unknown, kind: "device" | "provider"): Rec | null {
  if (!isRecord(spec)) return null;
  const m: unknown = spec.matcher;
  if (!isRecord(m) || m.callerKind !== kind) return null;
  return m;
}

function isEq(m: FieldMatcher): m is { readonly eq: string } {
  return isRecord(m) && Object.hasOwn(m, "eq") && typeof (m as Rec).eq === "string";
}

function isRe(m: FieldMatcher): m is { readonly re: string } {
  return isRecord(m) && Object.hasOwn(m, "re") && typeof (m as Rec).re === "string";
}

/** Compile, match once, drop (SA-R23). Any fault is no match. */
function patternMatches(pattern: string, value: unknown): boolean {
  if (typeof value !== "string") return false;
  let handle;
  try {
    handle = compilePattern(pattern);
  } catch {
    return false;
  }
  return fullMatch(handle, value) === true;
}

/** An entry's own `version`: `undefined` when absent, `null` when present but not a string. */
function ownVersion(e: Rec): string | undefined | null {
  if (!Object.hasOwn(e, "version")) return undefined;
  const v: unknown = e.version;
  return typeof v === "string" ? v : null;
}

/** §3.2 `env`: the exact set of `(name, ref, field)`, `version` exact when pinned. */
function envSetMatches(specEnv: unknown, reqEnv: unknown): boolean {
  const want = arr(specEnv);
  const got = arr(reqEnv);
  if (want === null || got === null || want.length !== got.length) return false;
  const byName = new Map<string, { ref: unknown; field: unknown; version: string | undefined | null }>();
  for (const e of got) {
    if (!isRecord(e)) return false;
    const name: unknown = e.name;
    if (typeof name !== "string" || byName.has(name)) return false;
    byName.set(name, { ref: e.ref, field: e.field, version: ownVersion(e) });
  }
  for (const w of want) {
    if (!isRecord(w)) return false;
    const g = typeof w.name === "string" ? byName.get(w.name) : undefined;
    if (g === undefined) return false;
    if (!eqMatches({ eq: w.ref as string }, g.ref) || !eqMatches({ eq: w.field as string }, g.field)) return false;
    if (g.version === null) return false;
    const pinned = ownVersion(w);
    if (pinned === null) return false;
    if (pinned !== undefined && g.version !== pinned) return false;
  }
  return true;
}

/** §3.2 `passEnv`: the exact set. */
function nameSetMatches(specSet: unknown, reqSet: unknown): boolean {
  const want = arr(specSet);
  const got = arr(reqSet);
  if (want === null || got === null || want.length !== got.length) return false;
  if (!got.every((n) => typeof n === "string")) return false;
  const have = new Set(got as string[]);
  if (have.size !== got.length) return false;
  return want.every((n) => typeof n === "string" && have.has(n));
}

/**
 * The value of the fact `label` for an S9 condition, or null: the provider
 * named by the label's first word must be in `context` exactly once and
 * `collected`, hold the label exactly once, and no other provider may hold
 * the label.
 */
function conditionFact(label: string, context: unknown[]): string | null {
  const space = label.indexOf(" ");
  if (space <= 0) return null;
  const owner = label.slice(0, space);
  let found: string | null = null;
  let ownerSeen = 0;
  let holders = 0;
  for (const c of context) {
    if (!isRecord(c)) return null;
    const name: unknown = c.name;
    const status: unknown = c.status;
    if (typeof name !== "string") return null;
    if (name === owner) ownerSeen++;
    if (status === "unavailable") continue;
    if (status !== "collected") return null;
    const facts = arr(c.facts);
    if (facts === null) return null;
    for (const f of facts) {
      const pair = arr(f);
      if (pair === null || pair.length !== 2 || typeof pair[0] !== "string" || typeof pair[1] !== "string") return null;
      if (pair[0] !== label) continue;
      holders++;
      if (name === owner) found = pair[1];
    }
  }
  if (ownerSeen !== 1 || holders !== 1) return null;
  return found;
}

// ---------------------------------------------------------------------------
// Snapshots: the request read once, own members only, into fresh plain records

/** `o[k]` if `k` is an own member of `o`, else undefined (an inherited member never counts). */
function own(o: Rec, k: string): unknown {
  return Object.hasOwn(o, k) ? o[k] : undefined;
}

function freshRec(): Rec {
  return Object.create(null) as Rec;
}

/** A plain copy of a request member that is a list of records; other values are kept as they are (and miss). */
function copyList(v: unknown, copy: (e: Rec) => unknown): unknown {
  const a = arr(v);
  if (a === null) return v;
  return a.map((e) => (isRecord(e) ? copy(e) : e));
}

/**
 * A device request's matched members, each read once as an own member, into
 * plain records (env entries: `name`, `ref`, `field`, own `version`; context
 * entries: `name`, `status`, `facts`). `recipientKey`, `sessionRef`, the
 * digests and each entry's `digestInput` are never read.
 */
function deviceSnapshot(facts: unknown): Rec | null {
  if (!isRecord(facts)) return null;
  const o = freshRec();
  for (const k of ["callerKind", "deviceId", "cwd", "program", "requestLine"]) o[k] = own(facts, k);
  o.env = copyList(own(facts, "env"), (e) => {
    const c = freshRec();
    c.name = own(e, "name");
    c.ref = own(e, "ref");
    c.field = own(e, "field");
    if (Object.hasOwn(e, "version")) c.version = e.version;
    return c;
  });
  const passEnv = own(facts, "passEnv");
  o.passEnv = arr(passEnv) ?? passEnv;
  o.context = copyList(own(facts, "context"), (e) => {
    const c = freshRec();
    c.name = own(e, "name");
    c.status = own(e, "status");
    const f = own(e, "facts");
    const list = arr(f);
    c.facts = list === null ? f : list.map((pair) => arr(pair) ?? pair);
    return c;
  });
  return o;
}

/** A provider request's matched members, each read once as an own member, into plain records. */
function providerSnapshot(facts: unknown): Rec | null {
  if (!isRecord(facts)) return null;
  const o = freshRec();
  for (const k of ["callerKind", "deployment", "principal", "capability", "targetKind", "targetValue"]) o[k] = own(facts, k);
  if (Object.hasOwn(facts, "category")) {
    const category: unknown = facts.category;
    if (category !== undefined) o.category = category; // own but undefined: absent, as `release: undefined`
  }
  if (Object.hasOwn(facts, "release")) {
    const r: unknown = facts.release;
    if (isRecord(r)) {
      const c = freshRec();
      c.ref = own(r, "ref");
      if (Object.hasOwn(r, "version")) c.version = r.version;
      o.release = c;
    } else o.release = r;
  }
  return o;
}

// ---------------------------------------------------------------------------
// Matching

/**
 * Whether a device `spec` matches `facts` (§3.2). Never throws; any fault is
 * false. Only `chooseRow` checks that `spec` is one `parseStoredSpec` or
 * `validateSpec` returned; a direct caller (F1, G1) must pass only such specs.
 */
export function matchDevice(spec: StandingSpec, facts: DeviceRequestFacts): boolean {
  try {
    const snap = deviceSnapshot(facts);
    return snap !== null && matchDeviceSnapshot(spec, snap);
  } catch {
    return false;
  }
}

function matchDeviceSnapshot(spec: StandingSpec, facts: Rec): boolean {
  try {
    const m = matcherOf(spec, "device");
    if (m === null || facts.callerKind !== "device") return false;

    // exact fields, cheapest first; stop at the first miss
    if (typeof m.deviceId !== "string" || !eqMatches({ eq: m.deviceId }, facts.deviceId)) return false;
    const fields: [FieldMatcher, unknown][] = [
      [m.cwd as FieldMatcher, facts.cwd],
      [m.program as FieldMatcher, facts.program],
      [m.requestLine as FieldMatcher, facts.requestLine],
    ];
    for (const [fm, value] of fields) {
      if (isEq(fm)) {
        if (!eqMatches(fm, value)) return false;
      } else if (!isRe(fm) || typeof value !== "string") return false;
    }
    if (!envSetMatches(m.env, facts.env)) return false;
    if (!nameSetMatches(m.passEnv, facts.passEnv)) return false;
    const conditions = arr(m.conditions);
    if (conditions === null) return false;
    const conditionValues: [string, string][] = [];
    if (conditions.length > 0) {
      const context = arr(facts.context);
      if (context === null) return false;
      for (const c of conditions) {
        if (!isRecord(c) || typeof c.label !== "string" || typeof c.re !== "string") return false;
        const value = conditionFact(c.label, context);
        if (value === null) return false;
        conditionValues.push([c.re, value]);
      }
    }

    // patterns, one at a time: compile, match, drop
    for (const [fm, value] of fields) if (isRe(fm) && !patternMatches(fm.re, value)) return false;
    for (const [re, value] of conditionValues) if (!patternMatches(re, value)) return false;
    return true;
  } catch {
    return false;
  }
}

/**
 * Whether a provider `spec` matches `facts` (§3.3). Never throws; any fault
 * is false. Only `chooseRow` checks that `spec` is one `parseStoredSpec` or
 * `validateSpec` returned; a direct caller (F1, G1) must pass only such specs.
 */
export function matchProvider(spec: StandingSpec, facts: ProviderRequestFacts): boolean {
  try {
    const snap = providerSnapshot(facts);
    return snap !== null && matchProviderSnapshot(spec, snap);
  } catch {
    return false;
  }
}

function matchProviderSnapshot(spec: StandingSpec, facts: Rec): boolean {
  try {
    const m = matcherOf(spec, "provider");
    if (m === null || facts.callerKind !== "provider") return false;

    if (typeof m.deployment !== "string" || !eqMatches({ eq: m.deployment }, facts.deployment)) return false;
    if (typeof m.principal !== "string" || !eqMatches({ eq: m.principal }, facts.principal)) return false;
    // a present category must be a string, whether or not the spec names one
    if (Object.hasOwn(facts, "category") && typeof facts.category !== "string") return false;
    if (Object.hasOwn(m, "category")) {
      if (typeof m.category !== "string" || !eqMatches({ eq: m.category }, facts.category)) return false;
    }
    if (typeof m.targetKind !== "string" || !eqMatches({ eq: m.targetKind }, facts.targetKind)) return false;

    const fields: [FieldMatcher, unknown][] = [
      [m.capability as FieldMatcher, facts.capability],
      [m.targetValue as FieldMatcher, facts.targetValue],
    ];
    const release: unknown = facts.release;
    if (!Object.hasOwn(m, "release")) {
      if (release !== undefined) return false;
    } else {
      const want: unknown = m.release;
      if (!isRecord(want) || !isRecord(release)) return false;
      const version = ownVersion(release);
      if (version === null) return false;
      const pinned = ownVersion(want);
      if (pinned === null) return false;
      if (pinned !== undefined && version !== pinned) return false;
      fields.push([want.ref as FieldMatcher, release.ref]);
    }
    for (const [fm, value] of fields) {
      if (isEq(fm)) {
        if (!eqMatches(fm, value)) return false;
      } else if (!isRe(fm) || typeof value !== "string") return false;
    }

    for (const [fm, value] of fields) if (isRe(fm) && !patternMatches(fm.re, value)) return false;
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Choosing

const FAULT: StandingOutcome = Object.freeze({ chosen: null, excluded: null, limited: Object.freeze([]), rowExcluded: Object.freeze([]), fault: true });

/** The ceilings B1 needs, checked; null when any is off. */
function ceilingsOf(policy: unknown): StandingCeilings | null {
  if (!isRecord(policy)) return null;
  const maxDays: unknown = policy.maxDays;
  const usesPerHour: unknown = policy.usesPerHour;
  const minNotify: unknown = policy.minNotify;
  if (typeof maxDays !== "number" || !Number.isSafeInteger(maxDays) || maxDays < 1 || maxDays > 90) return null;
  if (typeof usesPerHour !== "number" || !Number.isSafeInteger(usesPerHour) || usesPerHour < 1 || usesPerHour > 3600) return null;
  if (typeof minNotify !== "string" || !(NOTIFY_LEVELS as readonly string[]).includes(minNotify)) return null;
  return { maxDays, usesPerHour, minNotify: minNotify as StandingCeilings["minNotify"] };
}

/** The refs `neverEntries` is checked against, or null when the request is malformed. */
function entryRefsOf(request: Rec, kind: "device" | "provider"): string[] | null {
  if (kind === "device") {
    const env = arr(request.env);
    if (env === null) return null;
    const refs: string[] = [];
    for (const e of env) {
      if (!isRecord(e) || typeof e.ref !== "string") return null;
      refs.push(e.ref);
    }
    return refs;
  }
  const release: unknown = request.release;
  if (release === undefined) return [];
  if (!isRecord(release) || typeof release.ref !== "string") return null;
  return [release.ref];
}

interface RowRead {
  readonly input: StandingRowInput;
  readonly standingId: string;
  readonly createdAt: number;
  /**
   * Null when the row is unusable: damaged, an unparsed spec or one of the other caller kind,
   * bad times or counts, counters that disagree (`uses > 0` must hold exactly when `lastUsedAt`
   * is set, and `usesInLastHour ≤ uses`), or a `notAfter` other than `notAfterOf(spec, createdAt)`.
   */
  readonly usable: {
    readonly spec: StandingSpec;
    readonly notAfter: number;
    readonly uses: number;
    readonly usesInLastHour: number;
    readonly lastUsedAt: number | null;
    /** Null only when the policy's ceilings are bad (then the request is excluded and nothing is chosen). */
    readonly limits: EffectiveLimits | null;
  } | null;
}

/** The first of the row's own limits that blocks a use at `now`, or null (§3.5, §3.6). */
function limitOf(standingId: string, spec: StandingSpec, eff: EffectiveLimits, u: NonNullable<RowRead["usable"]>, now: number): LimitedSkip | null {
  const l = spec.limits;
  if (l.notBefore !== undefined && now < l.notBefore) return { standingId, limit: "notBefore", notBefore: l.notBefore };
  if (l.window !== undefined) {
    const w = inWindow(l.window, now);
    if (!w.inside) return { standingId, limit: "window", local: w.local, weekday: w.weekday, tz: w.tz };
  }
  if (eff.maxUses !== null && u.uses >= eff.maxUses) return { standingId, limit: "maxUses", maxUses: eff.maxUses, uses: u.uses };
  if (u.usesInLastHour >= eff.usesPerHour) return { standingId, limit: "usesPerHour", usesPerHour: eff.usesPerHour, usesInLastHour: u.usesInLastHour };
  if (eff.minIntervalSeconds !== null && u.lastUsedAt !== null) {
    const nextAllowedAt = u.lastUsedAt + eff.minIntervalSeconds * 1000;
    if (now < nextAllowedAt) return { standingId, limit: "minIntervalSeconds", minIntervalSeconds: eff.minIntervalSeconds, nextAllowedAt };
  }
  return null;
}

/**
 * Which standing approval, if any, decides this request (§3.6, §4.1), and
 * what E must audit. Never throws (see the module comment).
 */
export function chooseRow(input: ChooseInput): StandingOutcome {
  try {
    if (!isRecord(input)) return FAULT;
    const now: unknown = input.now;
    const request: unknown = input.request;
    const policy: unknown = input.policy;
    const rows = arr(input.rows);
    if (!isTime(now) || !isRecord(request) || rows === null) return FAULT;
    const kind: unknown = request.callerKind;
    if (kind !== "device" && kind !== "provider") return FAULT;

    // the request, read once: the exclusion and every match use this snapshot
    const snap = kind === "device" ? deviceSnapshot(request) : providerSnapshot(request);
    if (snap === null || snap.callerKind !== kind) return FAULT;

    // 1. the request-level exclusion, on its own (SA-R4); a policy fault is one too (SA-R27)
    const entryRefs = entryRefsOf(snap, kind);
    let reason = exclusionOf(policy as StandingPolicy, {
      callerKind: kind,
      alwaysAsk: input.alwaysAsk,
      assurance: kind === "device" ? input.assurance : undefined,
      entryRefs: entryRefs as string[],
    });
    const ceilings = ceilingsOf(policy);
    if (ceilings === null) reason = reason ?? "unavailable";
    const pre: unknown = input.preExclusion;
    if (pre !== undefined) reason = reason ?? ((PRE_EXCLUSIONS as readonly unknown[]).includes(pre) ? (pre as RequestExclusion) : "unavailable");

    // 2. this kind's live rows, read once, earliest first
    const read: RowRead[] = [];
    for (const r of rows) {
      if (!isRecord(r)) return FAULT;
      const standingId: unknown = r.standingId;
      if (typeof standingId !== "string" || standingId.length === 0) return FAULT;
      if (r.callerKind !== kind) continue;
      const createdAt: unknown = r.createdAt;
      const notAfter: unknown = r.notAfter;
      if (isTime(notAfter) && notAfter <= now) continue; // expired: not this request's concern
      const damaged: unknown = r.damaged;
      const spec: unknown = r.spec;
      const uses: unknown = r.uses;
      const usesInLastHour: unknown = r.usesInLastHour;
      const lastUsedAt: unknown = r.lastUsedAt;
      const inputRow = r as unknown as StandingRowInput;
      const sortKey = isTime(createdAt) ? createdAt : -1;
      let usable: RowRead["usable"] = null;
      if (
        damaged !== true &&
        isTime(createdAt) &&
        isTime(notAfter) &&
        isTime(uses) &&
        isTime(usesInLastHour) &&
        (lastUsedAt === null || isTime(lastUsedAt)) &&
        // consistent counters (a damaged row must not lose a limit)
        uses > 0 === (lastUsedAt !== null) &&
        usesInLastHour <= uses &&
        matcherOf(spec, kind) !== null
      ) {
        // the column must be the life the spec binds; notAfterOf throws for a spec parseStoredSpec did not return
        let derived: number | null = null;
        try {
          derived = notAfterOf(spec as StandingSpec, createdAt);
        } catch {
          derived = null;
        }
        let limits: EffectiveLimits | null = null;
        if (derived === notAfter && ceilings !== null) {
          try {
            limits = effectiveLimits(spec as StandingSpec, ceilings);
          } catch {
            derived = null;
          }
        }
        if (derived === notAfter) {
          usable = { spec: spec as StandingSpec, notAfter, uses, usesInLastHour, lastUsedAt: lastUsedAt as number | null, limits };
        }
      }
      read.push({ input: inputRow, standingId, createdAt: sortKey, usable });
    }
    read.sort((a, b) => a.createdAt - b.createdAt || (a.standingId < b.standingId ? -1 : a.standingId > b.standingId ? 1 : 0));

    // 3–4. match in order
    const limited: LimitedSkip[] = [];
    const rowExcluded: { standingId: string; reason: "maxDays" | "unavailable" }[] = [];
    let chosen: StandingOutcome["chosen"] = null;
    let excludedRow: string | null = null;
    for (const r of read) {
      const u = r.usable;
      if (u === null) {
        rowExcluded.push({ standingId: r.standingId, reason: "unavailable" });
        continue;
      }
      if (chosen !== null) continue; // decided: later rows are not matched
      if (reason !== null && excludedRow !== null) continue;
      const matched = kind === "device" ? matchDeviceSnapshot(u.spec, snap) : matchProviderSnapshot(u.spec, snap);
      if (!matched) continue;
      if (reason !== null) {
        excludedRow = r.standingId;
        continue;
      }
      const rowReason = rowExclusionOf(policy as StandingPolicy, { createdAt: r.createdAt, notAfter: u.notAfter });
      if (rowReason !== null) {
        rowExcluded.push({ standingId: r.standingId, reason: rowReason });
        continue;
      }
      if (u.limits === null) continue; // unreachable: no ceilings means `reason` is set
      const skip = limitOf(r.standingId, u.spec, u.limits, u, now);
      if (skip !== null) {
        limited.push(skip);
        continue;
      }
      chosen = { standingId: r.standingId, row: r.input, limits: u.limits };
    }

    if (reason !== null) {
      return { chosen: null, excluded: { reason, standingId: excludedRow }, limited: [], rowExcluded, fault: false };
    }
    return { chosen, excluded: null, limited, rowExcluded, fault: false };
  } catch {
    return FAULT;
  }
}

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
 *   §8.1), `callerKind: "device"`, and `masking` (NM8: `"off"` for an
 *   unmasked binding, else `"on"`; required, read from its own data
 *   descriptor, and any other value, a missing or inherited one, or an
 *   accessor matches no device spec). A validated `Binding` spread with
 *   those three members fits; its `recipientKey` and each context entry's
 *   `digestInput` are never read, nor are `sessionRef`, `requestDigest` or
 *   `displayDigest`.
 * - `ProviderRequestFacts` (a Worker caller): `deployment` (from
 *   `ctx.props`), `principal`, `capability`, `category?`, `targetKind`,
 *   `targetValue`, `release?`, `releases?` (a site release set) and
 *   `callerKind: "provider"`. Digests and `sessionRef` are never read.
 * - `SignRequestFacts` (a `pp` signing request, SB17): the facts
 *   `checkSignRequest` derived from the bytes (contract `SignFacts`), plus
 *   `deviceId` and `callerKind: "sign"`. Read: `entryRef`, `key.fingerprint`,
 *   `purpose`; for a login `user`, `method`, `destination.fingerprint`,
 *   `hops[].fingerprint`, `forwarded`; for git `namespace`, `repo` (`root`,
 *   own `origin`) and `git.kind`. Every member is read from its own data
 *   property descriptor: an accessor is never called and never matches.
 * - `StandingRowInput` (one stored row, as D1 returns it): `standingId`,
 *   `callerKind` (the stored column; `"sign"` for a row stored as `device`
 *   with `matcherKind = 'sign'`, which the user layer maps), `createdAt`, `notAfter` (ms), `uses`
 *   (total auto-approved uses), `usesInLastHour` (rolling 60 min, counted by
 *   D1), `lastUsedAt` (ms of the last auto-approved use, or null), and either
 *   `spec` (what `parseStoredSpec` returned) or `damaged: true` (the stored
 *   spec no longer parses: SA-R12).
 * - `ChooseInput`: `rows`, `request`, `now`, `policy` (the **current**
 *   `StandingPolicy`, S6), `alwaysAsk` (`terms.alwaysAsk`, verbatim),
 *   `assurance` (the device row's; unread for providers) and `ceilings`
 *   (required for a sign request: the standing section's `maxDays` and
 *   `minNotify` with `sign.usesPerHour`, SB20; optional otherwise).
 *
 * ## Matching (`matchDevice`, `matchProvider` → boolean)
 *
 * Exact fields first, then patterns (SA-R23), stopping at the first miss:
 * device: `deviceId`, `masking` (a spec without it matches only `"on"`, one
 * with `"off"` only `"off"`), every `eq` field, the `env` set, the `passEnv` set and
 * the lookup of each condition's fact, then each `re` field and each
 * condition's pattern; provider: `deployment`, `principal`, `category` (when
 * the spec has one), `targetKind`, `release` presence and pinned `version`
 * (or, for a set, each entry's host and pinned `version`), every `eq` field,
 * then each `re` field; sign (`matchSign`, all exact, no pattern): `deviceId`,
 * `entryRef`, key fingerprint, `purpose` (and only that purpose's section
 * present), then for a login the user, the method (only
 * `publickey-hostbound-v00@openssh.com`, SB17a), the destination in the
 * row's set, the hop chain position by position, and `forwarded` exactly
 * when there are hops; for git the namespace `git`, a commit or tag message
 * (SB18), the repo `root` and `origin` (present in both or in neither). A pattern is compiled with
 * `compilePattern`, matched once with `fullMatch` and dropped: no handle is
 * kept anywhere. Sets are exact: same size, no duplicate in the request,
 * every spec member present with equal `ref` and `field`; `version` exact
 * when the spec pins it, else any. A provider spec without `release` matches
 * only a request without one, and the reverse. A site release set (SR3) is
 * matched as a list, not a set: the spec's `releases` must have the request's
 * length and, position by position, the same host exactly, the pinned
 * `version` when there is one, and a matching ref; a spec without `releases`
 * never matches a request that has one (any value but `undefined`), and a
 * spec with it never matches a request without one or with a `release`.
 * A condition needs exactly one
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
 *    `standingId`); rows with `notAfter ≤ now` are ignored. A sign request
 *    sees only `sign` rows; device and provider requests never see them.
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
 *    row that passes is `chosen` and no later row is matched. The chosen
 *    entry carries `reviewAlways` (SR-D14: the spec's own `review: "always"`),
 *    which the caller uses to ask for a review; it never changes the choice.
 * 5. The ceilings are `input.ceilings` when given (it must agree with the
 *    policy's `maxDays` and `minNotify`, and for any kind but sign also its
 *    `usesPerHour`), else the policy's; a sign request without them has none. Bad or missing ceilings (`maxDays`, `usesPerHour`, `minNotify`) are a policy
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
import type { SignFacts } from "@papers-please/contract";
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
  /**
   * NM8: `"off"` for an unmasked run (`pp run --no-masking`), else `"on"`.
   * Required: a missing, inherited, accessor or other value matches no
   * device spec (fail closed), so a builder that forgets it never lets an
   * unmasked request match a masked row.
   */
  readonly masking: "on" | "off";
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
  /** A site release set (SR3): never with `release`. Absent, or own with value `undefined`: no set. */
  readonly releases?: ReadonlyArray<{ readonly host: string; readonly ref: string; readonly version?: string }>;
}

/** A `pp` signing request, as matched (SB17): the contract's derived facts, with the device. */
export type SignRequestFacts = { readonly callerKind: "sign"; readonly deviceId: string } & SignFacts;

export type StandingRequest = DeviceRequestFacts | ProviderRequestFacts | SignRequestFacts;

/** The only userauth method a login row matches (SB17a): the signed data names the host key. */
export const HOSTBOUND_METHOD = "publickey-hostbound-v00@openssh.com";

interface StandingRowBase {
  readonly standingId: string;
  /** The stored column: a damaged row still has one. `"sign"` for a row stored as `device` with `matcherKind = 'sign'`. */
  readonly callerKind: "device" | "provider" | "sign";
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
  /** The device row's assurance (devices and sign requests). */
  readonly assurance?: unknown;
  /**
   * The ceilings in force for this request. Required for a sign request (SB20):
   * `standing.maxDays`, `standing.minNotify` and `sign.usesPerHour`. Optional
   * otherwise (absent: the policy's). When given, `maxDays` and `minNotify`
   * (and, for any kind but sign, `usesPerHour`) must equal the policy's, else
   * the request is excluded `unavailable`.
   */
  readonly ceilings?: StandingCeilings;
  /** A request-level exclusion E computed (`approverStale`, `credentialChange`); any other present value, `releaseSet` included (SR5), is `unavailable`. */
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
  /**
   * The row that decides, with its effective limits; null: no standing
   * decision. `reviewAlways` (SR-D14): the chosen spec's matcher has its own
   * `review: "always"` (read once, from its own data property); false when
   * absent, and always false for a provider or sign row.
   */
  readonly chosen: { readonly standingId: string; readonly row: StandingRowInput; readonly limits: EffectiveLimits; readonly reviewAlways: boolean } | null;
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

type Kind = "device" | "provider" | "sign";

/** The matcher of `spec` if it is of `kind`, else null. */
function matcherOf(spec: unknown, kind: Kind): Rec | null {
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

/**
 * SR3 `releases`: the same length, and position by position (no sorting, no
 * set semantics) the same host exactly and, when the spec pins one, the same
 * version; a request entry's own non-string version is no match. Each entry's
 * ref matcher and value are pushed onto `fields`, so every `eq` is compared
 * before any pattern is compiled (SA-R23).
 */
function setEntriesMatch(specSet: unknown, reqSet: unknown, fields: [FieldMatcher, unknown][]): boolean {
  const want = arr(specSet);
  const got = arr(reqSet);
  if (want === null || got === null || want.length !== got.length) return false;
  for (let i = 0; i < want.length; i++) {
    const w = want[i];
    const g = got[i];
    if (!isRecord(w) || !isRecord(g)) return false;
    if (typeof w.host !== "string" || !eqMatches({ eq: w.host }, g.host)) return false;
    const version = ownVersion(g);
    if (version === null) return false;
    const pinned = ownVersion(w);
    if (pinned === null) return false;
    if (pinned !== undefined && version !== pinned) return false;
    fields.push([w.ref as FieldMatcher, g.ref]);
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
  // NM8: read from its own data descriptor; an accessor is never called (it reads as UNREADABLE and misses)
  o.masking = ownData(facts, "masking");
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

/**
 * A provider request's matched members, each read once as an own member, into
 * plain records (`release`: `ref`, own `version`; `releases`: the list copied,
 * each entry's `host`, `ref` and own `version`).
 */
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
  if (Object.hasOwn(facts, "releases")) {
    // SR3: own but undefined is absent, as `release: undefined`; a set's entries: `host`, `ref`, own `version`
    const releases: unknown = facts.releases;
    if (releases !== undefined) {
      o.releases = copyList(releases, (e) => {
        const c = freshRec();
        c.host = own(e, "host");
        c.ref = own(e, "ref");
        if (Object.hasOwn(e, "version")) c.version = e.version;
        return c;
      });
    }
  }
  return o;
}

/** A member that is present but unreadable (an accessor, or a container that is not one): no matcher accepts it. */
const UNREADABLE: unique symbol = Symbol("unreadable");

/** `o[k]` from its own data descriptor: `undefined` when not own, `UNREADABLE` for an accessor. Never calls a getter. */
function ownData(o: Rec, k: string): unknown {
  const d = Object.getOwnPropertyDescriptor(o, k);
  if (d === undefined) return undefined;
  return "value" in d ? d.value : UNREADABLE;
}

/** The own data elements of a plain array (each read from its descriptor), or `UNREADABLE`. */
function ownList(v: unknown): unknown[] | typeof UNREADABLE {
  if (!Array.isArray(v)) return UNREADABLE;
  const n: unknown = Object.getOwnPropertyDescriptor(v, "length")?.value;
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0 || n > 64) return UNREADABLE;
  const out: unknown[] = [];
  for (let i = 0; i < n; i++) {
    const d = Object.getOwnPropertyDescriptor(v, String(i));
    if (d === undefined || !("value" in d)) return UNREADABLE;
    out.push(d.value);
  }
  return out;
}

/** The `fingerprint` of a key-facts record (`{ fingerprint, type }`), or `UNREADABLE`. */
function fingerprintOf(v: unknown): unknown {
  return isRecord(v) ? ownData(v, "fingerprint") : UNREADABLE;
}

/**
 * A sign request's matched members, each read once from its own data
 * descriptor, into plain records: `callerKind`, `deviceId`, `entryRef`,
 * `keyFingerprint`, `purpose`, and `login` (`user`, `method`, `destination`
 * and `hops` as fingerprints, `forwarded`) or `sshsig` (`namespace`, `repo`
 * with `root` and own `origin`, `gitKind`, and `hashOnly` when own, SB28a) when own. Present but unreadable
 * members are `UNREADABLE`. `data`, digests, the entry version, the algorithm
 * and every git detail but its kind are never read.
 */
function signSnapshot(facts: unknown): Rec | null {
  if (!isRecord(facts)) return null;
  const o = freshRec();
  for (const k of ["callerKind", "deviceId", "entryRef", "purpose"]) o[k] = ownData(facts, k);
  o.keyFingerprint = fingerprintOf(ownData(facts, "key"));
  if (Object.hasOwn(facts, "login")) {
    const l = ownData(facts, "login");
    if (isRecord(l)) {
      const c = freshRec();
      c.user = ownData(l, "user");
      c.method = ownData(l, "method");
      c.destination = fingerprintOf(ownData(l, "destination"));
      const hops = ownList(ownData(l, "hops"));
      c.hops = hops === UNREADABLE ? UNREADABLE : hops.map(fingerprintOf);
      c.forwarded = ownData(l, "forwarded");
      o.login = c;
    } else o.login = UNREADABLE;
  }
  if (Object.hasOwn(facts, "sshsig")) {
    const x = ownData(facts, "sshsig");
    if (isRecord(x)) {
      const c = freshRec();
      c.namespace = ownData(x, "namespace");
      if (Object.hasOwn(x, "repo")) {
        const r = ownData(x, "repo");
        if (isRecord(r)) {
          const repo = freshRec();
          repo.root = ownData(r, "root");
          if (Object.hasOwn(r, "origin")) repo.origin = ownData(r, "origin");
          c.repo = repo;
        } else c.repo = UNREADABLE;
      }
      const git = ownData(x, "git");
      c.gitKind = git === null ? null : isRecord(git) ? ownData(git, "kind") : UNREADABLE;
      // SB28a: a hash-only request is never matched; any own `hashOnly`, whatever its value, is carried so it refuses
      if (Object.hasOwn(x, "hashOnly")) c.hashOnly = ownData(x, "hashOnly");
      o.sshsig = c;
    } else o.sshsig = UNREADABLE;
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
    // NM8: a spec without masking matches only "on"; one with "off" only "off"; anything else misses
    let masking: unknown = "on";
    if (Object.hasOwn(m, "masking")) {
      masking = m.masking;
      if (masking !== "off") return false;
    }
    if (facts.masking !== masking) return false;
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
    if (Object.hasOwn(m, "releases")) {
      // SR3: a set spec matches only a set request without `release`, entry by entry in order
      if (Object.hasOwn(m, "release") || release !== undefined) return false;
      if (!setEntriesMatch(m.releases, facts.releases, fields)) return false;
    } else if (Object.hasOwn(facts, "releases")) {
      return false; // SR3: a spec without a set never matches a request with one, whatever its value
    } else if (!Object.hasOwn(m, "release")) {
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

/**
 * Whether a sign `spec` matches `facts` (SB17, SB17a, SB18). Never throws;
 * any fault is false. Only `chooseRow` checks that `spec` is one
 * `parseStoredSpec` or `validateSpec` returned; a direct caller must pass
 * only such specs.
 */
export function matchSign(spec: StandingSpec, facts: SignRequestFacts): boolean {
  try {
    const snap = signSnapshot(facts);
    return snap !== null && matchSignSnapshot(spec, snap);
  } catch {
    return false;
  }
}

/** Two lists of strings, equal position by position. */
function sameChain(want: unknown, got: unknown): boolean {
  const w = arr(want);
  const g = arr(got);
  if (w === null || g === null || w.length !== g.length) return false;
  for (let i = 0; i < w.length; i++) {
    const x: unknown = w[i];
    if (typeof x !== "string" || !eqMatches({ eq: x }, g[i])) return false;
  }
  return true;
}

function matchSignSnapshot(spec: StandingSpec, facts: Rec): boolean {
  try {
    const m = matcherOf(spec, "sign");
    if (m === null || facts.callerKind !== "sign") return false;
    if (typeof m.deviceId !== "string" || !eqMatches({ eq: m.deviceId }, facts.deviceId)) return false;
    if (typeof m.entryRef !== "string" || !eqMatches({ eq: m.entryRef }, facts.entryRef)) return false;
    if (typeof m.keyFingerprint !== "string" || !eqMatches({ eq: m.keyFingerprint }, facts.keyFingerprint)) return false;
    const purpose: unknown = m.purpose;
    if (purpose !== facts.purpose) return false;

    if (purpose === "login") {
      // only the purpose's own section
      if (Object.hasOwn(facts, "sshsig") || !Object.hasOwn(m, "login")) return false;
      const want: unknown = m.login;
      const got: unknown = facts.login;
      if (!isRecord(want) || !isRecord(got)) return false;
      if (typeof want.user !== "string" || !eqMatches({ eq: want.user }, got.user)) return false;
      // SB17a: a plain publickey signature names no host key, so no row vouches for it
      if (got.method !== HOSTBOUND_METHOD) return false;
      const destinations = arr(want.destinations);
      if (destinations === null || !destinations.some((d) => typeof d === "string" && eqMatches({ eq: d }, got.destination))) return false;
      if (!sameChain(want.hops, got.hops)) return false;
      // forwarded exactly when there are hops: inconsistent facts never match
      const hops = arr(got.hops);
      if (hops === null || got.forwarded !== hops.length > 0) return false;
      return true;
    }

    if (purpose === "sshsig") {
      if (Object.hasOwn(facts, "login") || !Object.hasOwn(m, "sshsig")) return false;
      const want: unknown = m.sshsig;
      const got: unknown = facts.sshsig;
      if (!isRecord(want) || !isRecord(got)) return false;
      // SB28a: only the hash of a hash-only request is known; no row vouches for it
      if (Object.hasOwn(got, "hashOnly")) return false;
      // SB18: git, with a repo, signing a commit or a tag
      if (want.namespace !== "git" || got.namespace !== "git") return false;
      if (got.gitKind !== "commit" && got.gitKind !== "tag") return false;
      const wantRepo: unknown = want.repo;
      const gotRepo: unknown = got.repo;
      if (!isRecord(wantRepo) || !isRecord(gotRepo)) return false;
      if (typeof wantRepo.root !== "string" || !eqMatches({ eq: wantRepo.root }, gotRepo.root)) return false;
      const wantOrigin = Object.hasOwn(wantRepo, "origin");
      if (wantOrigin !== Object.hasOwn(gotRepo, "origin")) return false;
      if (wantOrigin && (typeof wantRepo.origin !== "string" || !eqMatches({ eq: wantRepo.origin }, gotRepo.origin))) return false;
      return true;
    }
    return false;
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

/**
 * The ceilings in force (SB20): `given` when present, checked and agreeing
 * with the policy's `maxDays` and `minNotify`; else the policy's, except for
 * a sign request, which must be given them (its rate ceiling is
 * `sign.usesPerHour`, never `standing.usesPerHour`). Only a sign request
 * takes its `usesPerHour` from the caller: for any other kind a given one
 * must equal the policy's. Null when any is off.
 */
function ceilingsFor(policy: unknown, given: unknown, kind: Kind): StandingCeilings | null {
  const fromPolicy = ceilingsOf(policy);
  if (given === undefined) return kind === "sign" ? null : fromPolicy;
  const c = ceilingsOf(given);
  if (c === null || fromPolicy === null || c.maxDays !== fromPolicy.maxDays || c.minNotify !== fromPolicy.minNotify) return null;
  if (kind !== "sign" && c.usesPerHour !== fromPolicy.usesPerHour) return null;
  return c;
}

/** The refs `neverEntries` is checked against (a set: every ref, SR4), or null when the request is malformed. */
function entryRefsOf(request: Rec, kind: Kind): string[] | null {
  if (kind === "sign") return typeof request.entryRef === "string" ? [request.entryRef] : null;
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
  if (Object.hasOwn(request, "releases")) {
    // SR4: every ref of a set; a set with a release too, or one that is not a list of records with string refs, is malformed
    const set = arr(request.releases);
    if (release !== undefined || set === null) return null;
    const refs: string[] = [];
    for (const e of set) {
      if (!isRecord(e) || typeof e.ref !== "string") return null;
      refs.push(e.ref);
    }
    return refs;
  }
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

/**
 * SR-D14: whether a (parsed) spec's device matcher has its own `review` data
 * property equal to `"always"`; read once, never through the prototype or an
 * accessor. Anything else, a provider or sign matcher included, is false.
 */
function reviewAlwaysOf(spec: StandingSpec): boolean {
  const m: unknown = spec.matcher;
  if (!isRecord(m)) return false;
  const d = Object.getOwnPropertyDescriptor(m, "review");
  return d !== undefined && Object.hasOwn(d, "value") && m.callerKind === "device" && d.value === "always";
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
    const kind: unknown = Object.getOwnPropertyDescriptor(request, "callerKind")?.value;
    if (kind !== "device" && kind !== "provider" && kind !== "sign") return FAULT;

    // the request, read once: the exclusion and every match use this snapshot
    const snap = kind === "device" ? deviceSnapshot(request) : kind === "provider" ? providerSnapshot(request) : signSnapshot(request);
    if (snap === null || snap.callerKind !== kind) return FAULT;

    // 1. the request-level exclusion, on its own (SA-R4); a policy fault is one too (SA-R27)
    const entryRefs = entryRefsOf(snap, kind);
    let reason = exclusionOf(policy as StandingPolicy, {
      callerKind: kind,
      alwaysAsk: input.alwaysAsk,
      assurance: kind !== "provider" ? input.assurance : undefined,
      entryRefs: entryRefs as string[],
    });
    const ceilings = ceilingsFor(policy, Object.hasOwn(input, "ceilings") ? input.ceilings : undefined, kind);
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
      const matched =
        kind === "device" ? matchDeviceSnapshot(u.spec, snap) : kind === "provider" ? matchProviderSnapshot(u.spec, snap) : matchSignSnapshot(u.spec, snap);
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
      chosen = { standingId: r.standingId, row: r.input, limits: u.limits, reviewAlways: reviewAlwaysOf(u.spec) };
    }

    if (reason !== null) {
      return { chosen: null, excluded: { reason, standingId: excludedRow }, limited: [], rowExcluded, fault: false };
    }
    return { chosen, excluded: null, limited, rowExcluded, fault: false };
  } catch {
    return FAULT;
  }
}

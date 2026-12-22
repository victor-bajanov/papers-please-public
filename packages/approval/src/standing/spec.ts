// SPDX-License-Identifier: BUSL-1.1
/**
 * The standing approval spec (plan §3.2–§3.5, Card B1): its types, the
 * strict validator, the canonical encoding and `specDigest`.
 *
 * A spec is the matcher (device or provider) plus the narrowing controls
 * (S13), and nothing that changes per run. It is what the creating passkey
 * challenge binds (via `specDigest`) and what the `standing` row stores.
 *
 * - `parseStoredSpec(raw)` checks shape alone, for re-reading a stored row
 *   (D1/E), never for creation: unknown keys refused at every level, every
 *   member read once and only own members read, caps, grammars, every `re`
 *   compiles (engine.ts, once per parse), sets free of duplicates and put in canonical
 *   order. It returns a fresh, deeply frozen spec or throws `invalid_request`.
 * - `validateSpec(raw, ceilings, now)` is `parseStoredSpec` plus the checks at
 *   creation against the tenant ceilings and the server clock: `usesPerHour`
 *   ≤ ceiling, `notify` ≥ the tenant minimum, the span from creation to
 *   `notAfter` ≤ `maxDays`, `notBefore` inside the life. A spec carries no
 *   `notAfter`: it is derived from the life (`notAfterOf`), so a caller can
 *   never supply one.
 *
 * `notAfterOf`, `effectiveLimits`, `canonicalSpec` and `specDigest` accept
 * only an object one of those two returned (a module-private set): anything
 * else, such as a damaged row passed straight from `JSON.parse`, throws
 * `unavailable` (SA1).
 *
 * A sign spec (`callerKind: "sign"`, SB17, SB17a, SB18) is all exact
 * values, never a pattern: device, entry ref and key fingerprint, then for
 * a login the SSH user, a set of destination host-key fingerprints (strictly
 * ascending, 1..16; a timed spec exactly one) and the hop chain in order
 * (`[]`: direct only); for git signing the namespace `git` and the repo
 * (`root`, `origin` when there is one). Its stored column is `device` with
 * `matcherKind = 'sign'` (the user layer's concern).
 *
 * A provider spec may name a site release set (`releases`, SR1, SR2): then,
 * and only then, its target kind is `site`; its target value is the site as
 * an `eq`; the entries keep the given order and must already be in strictly
 * ascending host byte order (never re-sorted). A spec without `releases` has
 * the canonical form and digest it had before sets existed (SR9).
 *
 * A device spec may carry `masking: "off"` (NM7), timed or configured: it
 * then matches only an unmasked run (`pp run --no-masking`). The member is
 * exactly `"off"` when present; `"on"` and every other value are refused.
 * Absent means masked and adds no key, so a spec without it has the
 * canonical form and digest it had before the member existed.
 *
 * A device spec may carry `review: "always"` (script review SR-D14, spec
 * §4.4), timed or configured: every match is then reviewed whatever the
 * trigger says. The member is exactly `"always"` when present; every other
 * value is refused, and it is an unknown key on a provider or sign spec.
 * Absent means automatic (the trigger decides) and adds no key, so a spec
 * without it keeps its canonical form and digest.
 *
 * Every function here is pure: the clock is passed in.
 */
import {
  SIGN_LIMITS,
  checkSiteReleaseSet,
  isAllowListedEnvName,
  isDeviceId,
  isEnvName,
  isRefusedEnvName,
  isReleaseRef,
  isReleaseVersion,
  LIMITS,
  PP_DEPLOYMENT,
  RELEASE_SET_LIMITS,
  RESERVED_PROVIDER_NAMES,
  SITE_TARGET_KIND,
  type SiteReleaseEntry,
} from "@papers-please/contract";
import { isDeploymentName } from "../naming";
import { registrableDomain } from "../psl";
import { canonicalJson } from "../util/canonical-json";
import { refusal } from "../util/errors";
import { concatBytes } from "../util/bytes";
import { lp, sha256Hex, sha256HexSync } from "../util/lp";
import { isPlainRecord } from "../util/record";
import { INPUT_MAX_UNITS, compilePattern } from "./engine";
import { isZoneName } from "./time";

// ---------------------------------------------------------------------------
// Types

/** `eq` compares exactly; `re` is an RE2 pattern, matched whole (S8). */
export type FieldMatcher = { readonly eq: string } | { readonly re: string };

/** S9: the request's collected fact with this label must match `re`. */
export interface StandingCondition {
  readonly label: string;
  readonly re: string;
}

/** One variable of the exact env set: `version` exact when pinned, else any (§3.2). */
export interface StandingEnvEntry {
  readonly name: string;
  readonly ref: string;
  readonly field: string;
  readonly version?: string;
}

/** §3.2: a `pp` device's request. */
export interface DeviceMatcher {
  readonly callerKind: "device";
  readonly deviceId: string;
  readonly cwd: FieldMatcher;
  readonly program: FieldMatcher;
  readonly requestLine: FieldMatcher;
  /** Sorted by name, names unique. */
  readonly env: readonly StandingEnvEntry[];
  /** Sorted, unique. */
  readonly passEnv: readonly string[];
  /** Sorted by label, labels unique. */
  readonly conditions: readonly StandingCondition[];
  /**
   * NM7: `"off"` matches only an unmasked run (`pp run --no-masking`). Absent
   * means masked and adds no key, so a spec without it keeps the canonical
   * form and digest it had before the member existed.
   */
  readonly masking?: "off";
  /**
   * SR-D14, spec §4.4: `"always"` reviews every match, whatever the trigger
   * says. Absent means automatic and adds no key, so a spec without it keeps
   * the canonical form and digest it had before the member existed.
   */
  readonly review?: "always";
}

/** One entry of a site release set spec (SR1): `host` exact, `ref` by its matcher, `version` exact when pinned, else any. */
export interface StandingReleaseEntry {
  readonly host: string;
  readonly ref: FieldMatcher;
  readonly version?: string;
}

/**
 * §3.3: a Worker caller's request. `release` absent: the request must have
 * none. `releases` (a site release set, SR1): never with `release`; the
 * target kind is then `site`, the target value `{ eq: <site> }`, and the
 * entries are in the request's order (hosts in strictly ascending byte order).
 */
export interface ProviderMatcher {
  readonly callerKind: "provider";
  readonly deployment: string;
  readonly principal: string;
  readonly capability: FieldMatcher;
  readonly category?: string;
  readonly targetKind: string;
  readonly targetValue: FieldMatcher;
  readonly release?: { readonly ref: FieldMatcher; readonly version?: string };
  readonly releases?: readonly StandingReleaseEntry[];
}

/** SB17, SB17a: a login row: the SSH user exactly, a destination in the set, and exactly this hop chain. */
export interface SignLoginMatcher {
  readonly user: string;
  /** Host-key fingerprints, strictly ascending, 1..`SIGN_DESTINATIONS_MAX`; a timed spec has exactly one. */
  readonly destinations: readonly string[];
  /** The forwarding hops' host-key fingerprints, in order, 0..`SIGN_HOPS_MAX`; `[]` is "direct only". */
  readonly hops: readonly string[];
}

/** SB18: git signing in one repo; `origin` exact when given, else the request must have none. */
export interface SignSshsigMatcher {
  readonly namespace: "git";
  readonly repo: { readonly root: string; readonly origin?: string };
}

interface SignMatcherBase {
  readonly callerKind: "sign";
  readonly deviceId: string;
  /** The `vault://` ref grammar of the sign request (PROTOCOL.md §4.2). */
  readonly entryRef: string;
  /** OpenSSH's form: `SHA256:` and 43 characters of unpadded base64. */
  readonly keyFingerprint: string;
}

/** SB17: a `pp` signing request; every member exact, no pattern. */
export type SignMatcher =
  | (SignMatcherBase & { readonly purpose: "login"; readonly login: SignLoginMatcher })
  | (SignMatcherBase & { readonly purpose: "sshsig"; readonly sshsig: SignSshsigMatcher });

export type StandingMatcher = DeviceMatcher | ProviderMatcher | SignMatcher;

export const NOTIFY_LEVELS = Object.freeze(["history", "digest", "push"] as const);
/** `history` < `digest` < `push` (S7). */
export type NotifyLevel = (typeof NOTIFY_LEVELS)[number];

export const WEEKDAYS = Object.freeze(["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"] as const);
export type Weekday = (typeof WEEKDAYS)[number];

/** A daily window on the wall clock of `tz` (§3.5); `days` are the days of the window's start. */
export interface StandingWindow {
  readonly start: string;
  readonly end: string;
  /** In week order, unique, non-empty; absent: every day. */
  readonly days?: readonly Weekday[];
  readonly tz: string;
}

/** The narrowing controls (§3.5) other than life. Absent optional members mean "none". */
export interface StandingLimits {
  readonly usesPerHour: number;
  readonly maxUses?: number;
  readonly notify: NotifyLevel;
  /** ms since the epoch. */
  readonly notBefore?: number;
  readonly window?: StandingWindow;
  readonly minIntervalSeconds?: number;
}

interface SpecBase<K, L> {
  readonly kind: K;
  readonly matcher: StandingMatcher;
  readonly life: L;
  readonly limits: StandingLimits;
}

/** Timed (approval page): only `eq` fields; life one of `TIMED_PRESET_MINUTES`. */
export type TimedSpec = SpecBase<"timed", { readonly minutes: number }>;
/** Configured (`/grants`): `eq` or `re` fields; life 1..90 whole days. */
export type ConfiguredSpec = SpecBase<"configured", { readonly days: number }>;
export type StandingSpec = TimedSpec | ConfiguredSpec;

/** The tenant ceilings B1 needs: structurally Card C's `standing` section (whose bounds `tenant/policy.ts` takes from here). */
export interface StandingCeilings {
  readonly maxDays: number;
  readonly minNotify: NotifyLevel;
  readonly usesPerHour: number;
}

/** Just the ceilings of `s` (a tenant `standing` section, say), as a new object. */
export function ceilingsOf(s: StandingCeilings): StandingCeilings {
  return { maxDays: s.maxDays, minNotify: s.minNotify, usesPerHour: s.usesPerHour };
}

/** The limits in force at a use: the stricter of the row and the current ceilings (S6). */
export interface EffectiveLimits {
  readonly usesPerHour: number;
  readonly maxUses: number | null;
  readonly notify: NotifyLevel;
  readonly minIntervalSeconds: number | null;
}

// ---------------------------------------------------------------------------
// Bounds

/** A field value (`eq`), in UTF-16 code units (§3.4). Patterns: `PATTERN_MAX_UNITS` (engine.ts). */
export const FIELD_MAX_UNITS = INPUT_MAX_UNITS;
export const CONDITIONS_MAX = 8;
/** SR14: at most this many `re` refs in one site release set spec (each is compiled on every re-read and tried on every match). */
export const SET_RE_REFS_MAX = 8;
export const ENV_MAX = 25;
/** As the binding (`BINDING_LIMITS.passEnv`). */
export const PASS_ENV_MAX = 16;
export const MAX_USES_MAX = 10_000;
export const MAX_DAYS_MAX = 90;
/** The absolute ceiling of `usesPerHour` (Card C's range). */
export const USES_PER_HOUR_MAX = 3600;
export const MIN_INTERVAL_MAX_SECONDS = 86_400;
/** SB17: the most destination host keys one configured login row names. */
export const SIGN_DESTINATIONS_MAX = 16;
/** The most forwarding hops: every bind but the last (SB11). */
export const SIGN_HOPS_MAX = SIGN_LIMITS.binds - 1;
export const TIMED_PRESET_MINUTES: readonly number[] = Object.freeze([15, 60, 240, 720, 1440]);
/**
 * How far before `now` a `notBefore` may lie: the picker has minute
 * resolution and the ceremony (begin → assertion → create) takes up to a
 * minute, and an earlier start never lengthens the life (it is measured from
 * creation; a timed preset counted from an earlier `notBefore` ends sooner).
 */
export const NOT_BEFORE_PAST_SLACK_SECONDS = 300;
/** The domain of `specDigest` (§3.4). */
export const SPEC_DIGEST_DOMAIN = "papers-please-standing-spec-v1";

const DAY_MS = 86_400_000;
const MINUTE_MS = 60_000;
const CATEGORY_MAX = 64;

/** The device grammars, as `validateBinding` (contract `pp/binding.ts`) states them. */
const BINDING_REF = /^[A-Za-z0-9._~-]{1,128}$/;
const BINDING_VERSION = /^[A-Za-z0-9._-]{1,64}$/;
const BINDING_FIELD_BYTES = 128;
const BINDING_CONTROL = /[\u0000-\u0008\u000a-\u001f\u007f-\u009f]/;
const PROVIDER_NAME = /^[a-z][a-z0-9-]{0,31}$/;
const CLEAN_ASCII = /^[\x21-\x7e]+(?: [\x21-\x7e]+)*$/;
const FACT_LABEL_MAX = 40;
/** A wall-clock time `HH:MM` (24-hour). */
export const HHMM = /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/;
const LONE_SURROGATE = /\p{Cs}/u;
/** OpenSSH's SHA-256 fingerprint of 32 bytes: the last of 43 characters carries 4 bits, so its two low bits are zero. */
const SSH_FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]$/;
/** The SSH user name as `parseUserauthRequest` accepts it: no control or format character, no line or paragraph separator. */
const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
/** C0 and C1 controls and DEL, refused in a repo path or origin (as the sign request's reader). */
const C0_C1 = /[\u0000-\u001f\u007f-\u009f]/;

/** The timed checkbox of S9: "only while the git tree is clean". */
const GIT_CLEAN = Object.freeze({ label: "git tree", re: "clean" });

const encoder = new TextEncoder();

// ---------------------------------------------------------------------------
// Readers: each member read once, own members only, unknown keys refused

type Obj = Record<string, unknown>;

function bad(): never {
  throw refusal("invalid_request");
}

/**
 * The own members of plain record `v` named in `keys`, each read once into a
 * fresh null-prototype object; throws when `v` is not a plain record, has a
 * key outside `keys` (`__proto__` and `constructor` included), or lacks one
 * of `required`.
 */
function members(v: unknown, keys: readonly string[], required: readonly string[] = keys): Obj {
  if (!isPlainRecord(v)) bad();
  const out: Obj = Object.create(null) as Obj;
  for (const k of Object.keys(v)) {
    if (!keys.includes(k)) bad();
    out[k] = v[k];
  }
  for (const k of required) if (!Object.hasOwn(out, k)) bad();
  return out;
}

/** A fresh copy of array `v` (each element read once). */
function list(v: unknown, min: number, max: number): unknown[] {
  if (!Array.isArray(v)) bad();
  const a = Array.from(v as unknown[]);
  if (a.length < min || a.length > max) bad();
  return a;
}

function int(v: unknown, min: number, max: number): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max) bad();
  return v;
}

/** 1..max UTF-16 code units, no lone surrogate. */
function text(v: unknown, max: number): string {
  if (typeof v !== "string" || v.length === 0 || v.length > max || LONE_SURROGATE.test(v)) bad();
  return v;
}

function notifyRank(v: unknown): number {
  return typeof v === "string" ? (NOTIFY_LEVELS as readonly string[]).indexOf(v) : -1;
}

function notify(v: unknown): NotifyLevel {
  if (notifyRank(v) === -1) bad();
  return v as NotifyLevel;
}

/** Code-unit order: deterministic, which is all canonical order needs. */
function byUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// ---------------------------------------------------------------------------
// Matchers

function fieldMatcher(v: unknown, eqOnly: boolean): FieldMatcher {
  if (!isPlainRecord(v)) bad();
  const keys = Object.keys(v);
  if (keys.length !== 1) bad();
  const o = members(v, ["eq", "re"], []);
  if (Object.hasOwn(o, "eq")) return { eq: text(o.eq, FIELD_MAX_UNITS) };
  if (eqOnly) bad();
  const re = o.re;
  compilePattern(re); // throws invalid_request for a bad pattern; the handle is dropped
  return { re: re as string };
}

function isDecodedField(s: unknown): s is string {
  if (typeof s !== "string" || LONE_SURROGATE.test(s) || s === "." || s === ".." || BINDING_CONTROL.test(s) || s.includes("\t") || s.includes("/")) {
    return false;
  }
  const n = encoder.encode(s).length;
  return n >= 1 && n <= BINDING_FIELD_BYTES;
}

function envEntry(v: unknown): StandingEnvEntry {
  const o = members(v, ["name", "ref", "field", "version"], ["name", "ref", "field"]);
  const { name, ref, field } = o;
  if (typeof name !== "string" || !isEnvName(name) || name === "PATH" || isRefusedEnvName(name)) bad();
  if (typeof ref !== "string" || !BINDING_REF.test(ref) || ref === "." || ref === "..") bad();
  if (!isDecodedField(field)) bad();
  if (!Object.hasOwn(o, "version")) return { name, ref, field };
  const version = o.version;
  if (typeof version !== "string" || !BINDING_VERSION.test(version)) bad();
  return { name, ref, field, version };
}

function factLabel(v: unknown): string {
  if (typeof v !== "string" || v.length > FACT_LABEL_MAX || !CLEAN_ASCII.test(v)) bad();
  const space = v.indexOf(" ");
  if (space === -1) bad();
  const provider = v.slice(0, space);
  if (!PROVIDER_NAME.test(provider) || (RESERVED_PROVIDER_NAMES as readonly string[]).includes(provider)) bad();
  return v;
}

function condition(v: unknown): StandingCondition {
  const o = members(v, ["label", "re"]);
  const label = factLabel(o.label);
  compilePattern(o.re);
  return { label, re: o.re as string };
}

const DEVICE_KEYS = ["callerKind", "deviceId", "cwd", "program", "requestLine", "env", "passEnv", "conditions", "masking", "review"] as const;
const DEVICE_REQUIRED = ["callerKind", "deviceId", "cwd", "program", "requestLine", "env", "passEnv", "conditions"] as const;
const PROVIDER_KEYS = ["callerKind", "deployment", "principal", "capability", "category", "targetKind", "targetValue", "release", "releases"] as const;
const PROVIDER_REQUIRED = ["callerKind", "deployment", "principal", "capability", "targetKind", "targetValue"] as const;

function deviceMatcher(o: Obj, timed: boolean): DeviceMatcher {
  const { deviceId } = o;
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) bad();
  const cwd = fieldMatcher(o.cwd, timed);
  const program = fieldMatcher(o.program, timed);
  const requestLine = fieldMatcher(o.requestLine, timed);

  const env = list(o.env, 1, ENV_MAX).map(envEntry);
  const names = new Set(env.map((e) => e.name));
  if (names.size !== env.length) bad();
  env.sort((a, b) => byUnits(a.name, b.name));

  const passEnv = list(o.passEnv, 0, PASS_ENV_MAX).map((n) => {
    if (typeof n !== "string" || !isEnvName(n) || n === "PATH" || isAllowListedEnvName(n) || names.has(n)) bad();
    return n;
  });
  if (new Set(passEnv).size !== passEnv.length) bad();
  passEnv.sort(byUnits);

  const conditions = list(o.conditions, 0, CONDITIONS_MAX).map(condition);
  if (new Set(conditions.map((c) => c.label)).size !== conditions.length) bad();
  conditions.sort((a, b) => byUnits(a.label, b.label));
  if (timed && !conditions.every((c) => c.label === GIT_CLEAN.label && c.re === GIT_CLEAN.re)) bad();

  const out: {
    callerKind: "device";
    deviceId: string;
    cwd: FieldMatcher;
    program: FieldMatcher;
    requestLine: FieldMatcher;
    env: StandingEnvEntry[];
    passEnv: string[];
    conditions: StandingCondition[];
    masking?: "off";
    review?: "always";
  } = { callerKind: "device", deviceId, cwd, program, requestLine, env, passEnv, conditions };
  // NM7: present only as exactly "off"; "on" and every other value are refused
  if (Object.hasOwn(o, "masking")) {
    if (o.masking !== "off") bad();
    out.masking = "off";
  }
  // SR-D14: present only as exactly "always"; every other value is refused; absent adds no key
  if (Object.hasOwn(o, "review")) {
    if (o.review !== "always") bad();
    out.review = "always";
  }
  return out;
}

function providerMatcher(o: Obj, timed: boolean): ProviderMatcher {
  const { deployment, principal, targetKind } = o;
  if (!isDeploymentName(deployment) || deployment === PP_DEPLOYMENT) bad();
  const out: {
    callerKind: "provider";
    deployment: string;
    principal: string;
    capability: FieldMatcher;
    category?: string;
    targetKind: string;
    targetValue: FieldMatcher;
    release?: { ref: FieldMatcher; version?: string };
    releases?: StandingReleaseEntry[];
  } = {
    callerKind: "provider",
    deployment,
    principal: text(principal, LIMITS.principal),
    capability: fieldMatcher(o.capability, timed),
    targetKind: text(targetKind, LIMITS.targetKind),
    targetValue: fieldMatcher(o.targetValue, timed),
  };
  // SR1, SR2: the site kind exactly when there is a set, and never a set with a single release
  const hasSet = Object.hasOwn(o, "releases");
  if (hasSet !== (out.targetKind === SITE_TARGET_KIND)) bad();
  if (hasSet && Object.hasOwn(o, "release")) bad();
  if (hasSet) out.releases = siteReleases(o.releases, out.targetValue, timed);
  if (Object.hasOwn(o, "category")) out.category = text(o.category, CATEGORY_MAX);
  if (Object.hasOwn(o, "release")) {
    const r = members(o.release, ["ref", "version"], ["ref"]);
    const release: { ref: FieldMatcher; version?: string } = { ref: fieldMatcher(r.ref, timed) };
    if (Object.hasOwn(r, "version")) {
      const version = r.version;
      if (typeof version !== "string" || !isReleaseVersion(version)) bad();
      release.version = version;
    }
    out.release = release;
  }
  return out;
}

/** Stands in for an `re` ref when the set rules are checked: they are about hosts, order, count and versions, and an `re` ref is not held to the ref grammar. */
const PROBE_REF = "standing-probe";

/**
 * SR2, SR2a: a site release set spec's entries, in the given order (never
 * re-sorted: an out-of-order list is refused). The site is the `eq` target
 * value; the set rules are the contract's (`checkSiteReleaseSet`) and each
 * host's registrable domain must be the site, as a request's is at arrival.
 */
function siteReleases(v: unknown, targetValue: FieldMatcher, timed: boolean): StandingReleaseEntry[] {
  if (!Object.hasOwn(targetValue, "eq")) bad();
  const site = (targetValue as { readonly eq: string }).eq;
  const entries = list(v, RELEASE_SET_LIMITS.minEntries, RELEASE_SET_LIMITS.maxEntries).map((e): StandingReleaseEntry => {
    const r = members(e, ["host", "ref", "version"], ["host", "ref"]);
    const host = r.host;
    if (typeof host !== "string") bad();
    const ref = fieldMatcher(r.ref, timed);
    if (Object.hasOwn(ref, "eq") && !isReleaseRef((ref as { readonly eq: string }).eq)) bad();
    if (!Object.hasOwn(r, "version")) return { host, ref };
    const version = r.version;
    if (typeof version !== "string" || !isReleaseVersion(version)) bad();
    return { host, ref, version };
  });
  // SR14: a bounded number of pattern refs, so a set row costs about what a row with its own patterns does
  if (entries.filter((e) => Object.hasOwn(e.ref, "re")).length > SET_RE_REFS_MAX) bad();
  const probe: SiteReleaseEntry[] = entries.map((e) => {
    const ref = Object.hasOwn(e.ref, "eq") ? (e.ref as { readonly eq: string }).eq : PROBE_REF;
    return e.version === undefined ? { host: e.host, ref } : { host: e.host, ref, version: e.version };
  });
  if (!checkSiteReleaseSet(site, probe).ok) bad();
  for (const e of entries) if (registrableDomain(e.host) !== site) bad();
  return entries;
}

const SIGN_KEYS = ["callerKind", "deviceId", "entryRef", "keyFingerprint", "purpose", "login", "sshsig"] as const;
const SIGN_REQUIRED = ["callerKind", "deviceId", "entryRef", "keyFingerprint", "purpose"] as const;

function fingerprint(v: unknown): string {
  if (typeof v !== "string" || !SSH_FINGERPRINT.test(v)) bad();
  return v;
}

/** 1..`max` UTF-8 bytes of well-formed text. */
function utf8Text(v: unknown, max: number): string {
  if (typeof v !== "string" || v.length === 0 || v.length > max || LONE_SURROGATE.test(v)) bad();
  const n = encoder.encode(v).length;
  if (n < 1 || n > max) bad();
  return v;
}

function repoText(v: unknown): string {
  const t = utf8Text(v, SIGN_LIMITS.repoText);
  if (C0_C1.test(t)) bad();
  return t;
}

function signLogin(v: unknown, timed: boolean): SignLoginMatcher {
  const o = members(v, ["user", "destinations", "hops"]);
  const user = utf8Text(o.user, SIGN_LIMITS.user);
  if (UNPRINTABLE.test(user)) bad();
  // strictly ascending (code-unit order, which is byte order for these ASCII names): sorted and unique, never re-sorted
  const destinations = list(o.destinations, 1, timed ? 1 : SIGN_DESTINATIONS_MAX).map(fingerprint);
  for (let i = 1; i < destinations.length; i++) if (!(destinations[i - 1]! < destinations[i]!)) bad();
  // a chain, in order; the same host may appear twice in it
  const hops = list(o.hops, 0, SIGN_HOPS_MAX).map(fingerprint);
  return { user, destinations, hops };
}

function signSshsig(v: unknown): SignSshsigMatcher {
  const o = members(v, ["namespace", "repo"]);
  if (o.namespace !== "git") bad(); // SB18: git with a repo only
  const r = members(o.repo, ["root", "origin"], ["root"]);
  const root = repoText(r.root);
  if (!root.startsWith("/")) bad();
  if (!Object.hasOwn(r, "origin")) return { namespace: "git", repo: { root } };
  return { namespace: "git", repo: { root, origin: repoText(r.origin) } };
}

function signMatcher(o: Obj, timed: boolean): SignMatcher {
  const { deviceId, entryRef, purpose } = o;
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) bad();
  if (typeof entryRef !== "string" || !BINDING_REF.test(entryRef) || entryRef === "." || entryRef === "..") bad();
  const keyFingerprint = fingerprint(o.keyFingerprint);
  const hasLogin = Object.hasOwn(o, "login");
  const hasSshsig = Object.hasOwn(o, "sshsig");
  // exactly the section of the purpose
  if (purpose === "login" && hasLogin && !hasSshsig) {
    return { callerKind: "sign", deviceId, entryRef, keyFingerprint, purpose, login: signLogin(o.login, timed) };
  }
  if (purpose === "sshsig" && hasSshsig && !hasLogin) {
    return { callerKind: "sign", deviceId, entryRef, keyFingerprint, purpose, sshsig: signSshsig(o.sshsig) };
  }
  return bad();
}

function matcher(v: unknown, timed: boolean): StandingMatcher {
  if (!isPlainRecord(v)) bad();
  const kind: unknown = Object.hasOwn(v, "callerKind") ? v.callerKind : undefined;
  if (kind === "device") return deviceMatcher(members(v, DEVICE_KEYS, DEVICE_REQUIRED), timed);
  if (kind === "provider") return providerMatcher(members(v, PROVIDER_KEYS, PROVIDER_REQUIRED), timed);
  if (kind === "sign") return signMatcher(members(v, SIGN_KEYS, SIGN_REQUIRED), timed);
  return bad();
}

// ---------------------------------------------------------------------------
// Narrowing controls

function dailyWindow(v: unknown): StandingWindow {
  const o = members(v, ["start", "end", "days", "tz"], ["start", "end", "tz"]);
  const { start, end, tz } = o;
  if (typeof start !== "string" || !HHMM.test(start) || typeof end !== "string" || !HHMM.test(end) || start === end) bad();
  if (!isZoneName(tz)) bad();
  if (!Object.hasOwn(o, "days")) return { start, end, tz };
  const days = list(o.days, 1, WEEKDAYS.length).map((d) => {
    if (typeof d !== "string" || !(WEEKDAYS as readonly string[]).includes(d)) bad();
    return d as Weekday;
  });
  if (new Set(days).size !== days.length) bad();
  days.sort((a, b) => WEEKDAYS.indexOf(a) - WEEKDAYS.indexOf(b));
  return { start, end, days, tz };
}

function limits(v: unknown): StandingLimits {
  const o = members(v, ["usesPerHour", "maxUses", "notify", "notBefore", "window", "minIntervalSeconds"], ["usesPerHour", "notify"]);
  const out: {
    usesPerHour: number;
    maxUses?: number;
    notify: NotifyLevel;
    notBefore?: number;
    window?: StandingWindow;
    minIntervalSeconds?: number;
  } = { usesPerHour: int(o.usesPerHour, 1, USES_PER_HOUR_MAX), notify: notify(o.notify) };
  if (Object.hasOwn(o, "maxUses")) out.maxUses = int(o.maxUses, 1, MAX_USES_MAX);
  if (Object.hasOwn(o, "notBefore")) out.notBefore = int(o.notBefore, 0, Number.MAX_SAFE_INTEGER);
  if (Object.hasOwn(o, "window")) out.window = dailyWindow(o.window);
  if (Object.hasOwn(o, "minIntervalSeconds")) out.minIntervalSeconds = int(o.minIntervalSeconds, 1, MIN_INTERVAL_MAX_SECONDS);
  return out;
}

// ---------------------------------------------------------------------------
// The spec

function deepFreeze<T>(v: T): T {
  if (v !== null && typeof v === "object") {
    for (const x of Object.values(v)) deepFreeze(x);
    Object.freeze(v);
  }
  return v;
}

/** The specs `parseStoredSpec` and `validateSpec` returned: the only ones the other exports trust. */
const PARSED = new WeakSet<object>();

/** `spec`, if one of ours; else `unavailable` (SA1). */
function parsed(spec: StandingSpec): StandingSpec {
  if (spec === null || typeof spec !== "object" || !PARSED.has(spec)) throw refusal("unavailable");
  return spec;
}

/**
 * Shape only, for re-reading a stored row (D1/E); never for creation, which
 * is `validateSpec`. A fresh, deeply frozen spec in canonical order, or
 * throws `invalid_request`. No ceiling and no clock: only the absolute
 * bounds.
 */
export function parseStoredSpec(raw: unknown): StandingSpec {
  const o = members(raw, ["kind", "matcher", "life", "limits"]);
  const { kind } = o;
  if (kind !== "timed" && kind !== "configured") bad();
  const timed = kind === "timed";
  const m = matcher(o.matcher, timed);
  const lim = limits(o.limits);
  let spec: StandingSpec;
  if (timed) {
    const life = members(o.life, ["minutes"]);
    const minutes = life.minutes;
    if (typeof minutes !== "number" || !TIMED_PRESET_MINUTES.includes(minutes)) bad();
    spec = { kind: "timed", matcher: m, life: { minutes }, limits: lim };
  } else {
    const life = members(o.life, ["days"]);
    spec = { kind: "configured", matcher: m, life: { days: int(life.days, 1, MAX_DAYS_MAX) }, limits: lim };
  }
  deepFreeze(spec);
  PARSED.add(spec);
  return spec;
}

/** The ceilings, checked (fail closed: a bad one is `unavailable`, never a wider limit). */
function checkCeilings(c: StandingCeilings): StandingCeilings {
  if (c === null || typeof c !== "object") throw refusal("unavailable");
  const { maxDays, minNotify, usesPerHour } = c;
  if (typeof maxDays !== "number" || !Number.isSafeInteger(maxDays) || maxDays < 1 || maxDays > MAX_DAYS_MAX) throw refusal("unavailable");
  if (typeof usesPerHour !== "number" || !Number.isSafeInteger(usesPerHour) || usesPerHour < 1 || usesPerHour > USES_PER_HOUR_MAX) {
    throw refusal("unavailable");
  }
  if (notifyRank(minNotify) === -1) throw refusal("unavailable");
  return { maxDays, minNotify, usesPerHour };
}

/**
 * When a spec created at `createdAt` (ms) stops deciding: configured,
 * `createdAt` + days; timed, the preset counted from `notBefore` when set,
 * else from `createdAt` (§3.5).
 */
export function notAfterOf(spec: StandingSpec, createdAt: number): number {
  parsed(spec);
  if (typeof createdAt !== "number" || !Number.isSafeInteger(createdAt) || createdAt < 0) throw refusal("unavailable");
  if (spec.kind === "configured") return createdAt + spec.life.days * DAY_MS;
  const from = spec.limits.notBefore ?? createdAt;
  return from + spec.life.minutes * MINUTE_MS;
}

/**
 * A spec being created at `now` (ms, the server clock), checked against the
 * current tenant `ceilings` (§3.4, §3.5): a fresh, deeply frozen spec, or
 * throws `invalid_request` (`unavailable` for bad ceilings or clock).
 */
export function validateSpec(raw: unknown, ceilings: StandingCeilings, now: number): StandingSpec {
  const c = checkCeilings(ceilings);
  if (typeof now !== "number" || !Number.isSafeInteger(now) || now < 0) throw refusal("unavailable");
  const spec = parseStoredSpec(raw);
  const l = spec.limits;
  if (l.usesPerHour > c.usesPerHour) bad();
  if (notifyRank(l.notify) < notifyRank(c.minNotify)) bad();
  const notAfter = notAfterOf(spec, now);
  if (!(notAfter > now) || notAfter - now > c.maxDays * DAY_MS) bad();
  if (l.notBefore !== undefined && (l.notBefore < now - NOT_BEFORE_PAST_SLACK_SECONDS * 1000 || l.notBefore >= notAfter)) bad();
  return spec;
}

// ---------------------------------------------------------------------------
// Encoding and digest

/** Canonical JSON (sorted keys, the house `canonicalJson`) of a parsed spec (already in canonical order). */
export function canonicalSpec(spec: StandingSpec): string {
  return canonicalJson(parsed(spec));
}

/** Hex SHA-256 of `LP("papers-please-standing-spec-v1") ‖ LP(canonicalSpec)` (§3.4). */
export async function specDigest(spec: StandingSpec): Promise<string> {
  const c = canonicalSpec(spec);
  return sha256Hex(lp(SPEC_DIGEST_DOMAIN), lp(c));
}

/** `specDigest`, synchronously (for use inside a transaction). */
export function specDigestSync(spec: StandingSpec): string {
  return sha256HexSync(concatBytes(lp(SPEC_DIGEST_DOMAIN), lp(canonicalSpec(spec))));
}

// ---------------------------------------------------------------------------
// Use-time helpers

/** `eq` (§3.4): the same string exactly, which for well-formed text is the same UTF-8 bytes. */
export function eqMatches(m: { readonly eq: string }, s: unknown): boolean {
  return typeof s === "string" && typeof m?.eq === "string" && !LONE_SURROGATE.test(s) && s === m.eq;
}

/**
 * The limits in force at a use (S6, S7, S12): `usesPerHour` the smaller of
 * the row's and the current ceiling, `notify` the louder of the row's and the
 * tenant minimum, `maxUses` and `minIntervalSeconds` the row's (no tenant
 * bound; `null` when absent). Bad ceilings throw `unavailable`.
 */
export function effectiveLimits(spec: StandingSpec, ceilings: StandingCeilings): EffectiveLimits {
  const l = parsed(spec).limits;
  const c = checkCeilings(ceilings);
  const notify = notifyRank(l.notify) >= notifyRank(c.minNotify) ? l.notify : c.minNotify;
  if (notifyRank(notify) === -1) throw refusal("unavailable");
  return Object.freeze({
    usesPerHour: Math.min(l.usesPerHour, c.usesPerHour),
    maxUses: l.maxUses ?? null,
    notify,
    minIntervalSeconds: l.minIntervalSeconds ?? null,
  });
}

/**
 * The timed presets (minutes) whose span fits `maxDays` when the life starts
 * `startOffsetSeconds` after creation (a `notBefore`; 0 for now). Bad
 * ceilings or offset: none (fail closed).
 */
export function timedPresets(ceilings: StandingCeilings, startOffsetSeconds = 0): readonly number[] {
  let c: StandingCeilings;
  try {
    c = checkCeilings(ceilings);
  } catch {
    return Object.freeze([]);
  }
  if (typeof startOffsetSeconds !== "number" || !Number.isSafeInteger(startOffsetSeconds) || startOffsetSeconds < 0) {
    return Object.freeze([]);
  }
  const budget = c.maxDays * 86_400 - startOffsetSeconds;
  return Object.freeze(TIMED_PRESET_MINUTES.filter((m) => m * 60 <= budget));
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * Arrival checks of `ConsumerApi` arguments (plan Q32 step 2, V7).
 *
 * Each validator builds a fresh object from the contract's known fields
 * only. A field is read as an own data property by name; an unknown key
 * (`tenant`, `deployment`, `provider`, a second `principal`, ...) is never
 * listed, read or copied, so identity can come only from the binding's
 * props. An accessor is refused without being invoked. Any failure throws
 * `invalid_request` and nothing else (the message never carries the input).
 *
 * Hosts: `listEntries.host` is normalised with the contract's
 * `normaliseHost`; a release `target.value` must already be in normal form
 * (it is the value the grant was approved for, passed to the verifier as is
 * and matched against the entry's locators, so the two must be one string).
 *
 * A release set (RS-11, plan RS4, RS5, RS9): the site and every entry host
 * must already be in normal form, the entries in strictly ascending host
 * byte order (never re-sorted, so a reordered set is refused, not
 * canonicalised), 2..16 of them, each host the site or under it, each entry
 * exactly `{ host, ref, version? }`. The suffix rule is the vault's only site
 * check; the approvals Worker holds the public-suffix list.
 */
import {
  checkSiteReleaseSet,
  isReleaseRef,
  isReleaseVersion,
  LIMITS,
  normaliseHost,
  RELEASE_SET_LIMITS,
  SITE_TARGET_KIND,
  VAULT_LIMITS,
  type Caller,
  type SiteReleaseEntry,
} from "@papers-please/contract";
import { vaultRefusal } from "../util/errors";
import { ownData } from "../util/own";
import { isCleanText } from "../util/text";

export interface ValidListArgs {
  caller: Caller;
  /** Normalised (`normaliseHost`). */
  host: string;
  cursor?: string;
}

export interface ValidReleaseArgs {
  caller: Caller;
  grantId: string;
  capability: string;
  /** `value` is a normalised host. */
  target: { kind: "host"; value: string };
  ref: string;
  version?: string;
}

export interface ValidReleaseSetArgs {
  caller: Caller;
  grantId: string;
  capability: string;
  /** `value` is the normalised site. */
  target: { kind: "site"; value: string };
  /** Fresh copies, in the request's (strictly ascending host) order. */
  entries: SiteReleaseEntry[];
}

/** The keys an entry may carry (RS9). */
const ENTRY_KEYS: ReadonlySet<string> = new Set(["host", "ref", "version"]);

/** 16 random bytes as 22 base64url characters (the approvals Worker's id form). */
const GRANT_ID = /^[A-Za-z0-9_-]{22}$/;
const SESSION_REF = new RegExp(`^[0-9a-f]{${LIMITS.sessionRefHex}}$`);

function bad(): never {
  throw vaultRefusal("invalid_request");
}

/** A non-null, non-array object (RPC arguments are structured-cloned, so plain). */
function record(x: unknown): object {
  if (typeof x !== "object" || x === null || Array.isArray(x)) bad();
  return x;
}

/** Own data property `key` of `o`, `undefined` when absent; an accessor is refused, never called. */
function field(o: object, key: string): unknown {
  return ownData(o, key, bad);
}

/** Non-empty text of at most `max` code units that dialog cleaning would not change (the approvals Worker's rule). */
function text(x: unknown, max: number): string {
  if (!isCleanText(x, max)) bad();
  return x;
}

/** `Caller` (§4.2): principal ≤ 256, sessionRef 16 hex, optional clientLabel ≤ 64; all clean. */
function validateCaller(raw: unknown): Caller {
  const o = record(raw);
  const principal = text(field(o, "principal"), LIMITS.principal);
  const sessionRef = field(o, "sessionRef");
  if (typeof sessionRef !== "string" || !SESSION_REF.test(sessionRef)) bad();
  const label = field(o, "clientLabel");
  if (label === undefined) return { principal, sessionRef };
  return { principal, sessionRef, clientLabel: text(label, LIMITS.clientLabel) };
}

export function validateListArgs(raw: unknown): ValidListArgs {
  const o = record(raw);
  const caller = validateCaller(field(o, "caller"));
  const rawHost = field(o, "host");
  if (typeof rawHost !== "string") bad();
  const host = normaliseHost(rawHost);
  if (host === null) bad();
  const cursor = field(o, "cursor");
  if (cursor === undefined) return { caller, host };
  if (typeof cursor !== "string" || cursor === "" || cursor.length > VAULT_LIMITS.cursor) bad();
  return { caller, host, cursor };
}

/** The caller, grant id and capability every release carries. */
function releaseCommon(o: object): { caller: Caller; grantId: string; capability: string } {
  const caller = validateCaller(field(o, "caller"));
  const grantId = field(o, "grantId");
  if (typeof grantId !== "string" || !GRANT_ID.test(grantId)) bad();
  const capability = text(field(o, "capability"), LIMITS.capability);
  return { caller, grantId, capability };
}

export function validateReleaseArgs(raw: unknown): ValidReleaseArgs {
  const o = record(raw);
  const { caller, grantId, capability } = releaseCommon(o);
  const t = record(field(o, "target"));
  const kind = field(t, "kind");
  const value = field(t, "value");
  if (kind !== "host" || typeof value !== "string" || normaliseHost(value) !== value) bad();
  const ref = field(o, "ref");
  if (typeof ref !== "string" || !isReleaseRef(ref)) bad();
  const version = field(o, "version");
  const out: ValidReleaseArgs = { caller, grantId, capability, target: { kind: "host", value }, ref };
  if (version === undefined) return out;
  if (typeof version !== "string" || !isReleaseVersion(version)) bad();
  out.version = version;
  return out;
}

/** One set entry, copied from own data properties; any other key is refused (RS9). */
function validateEntry(raw: unknown): SiteReleaseEntry {
  const e = record(raw);
  for (const k of Object.keys(e)) if (!ENTRY_KEYS.has(k)) bad();
  const host = field(e, "host");
  const ref = field(e, "ref");
  // the length caps first, so no oversized string reaches a normalisation or a pattern (review F6)
  if (typeof host !== "string" || host.length > VAULT_LIMITS.host) bad();
  if (typeof ref !== "string" || ref.length > VAULT_LIMITS.ref) bad();
  if (!Object.hasOwn(e, "version")) return { host, ref };
  // a present version must be a string; `{ version: undefined }` is refused, never read as absent
  const version = field(e, "version");
  if (typeof version !== "string" || version.length > VAULT_LIMITS.version) bad();
  return { host, ref, version };
}

export function validateReleaseSetArgs(raw: unknown): ValidReleaseSetArgs {
  const o = record(raw);
  const { caller, grantId, capability } = releaseCommon(o);
  const t = record(field(o, "target"));
  const kind = field(t, "kind");
  const site = field(t, "value");
  if (kind !== SITE_TARGET_KIND || typeof site !== "string" || site.length > LIMITS.targetValue) bad();
  const list = field(o, "entries");
  if (!Array.isArray(list)) bad();
  // the length first, so a huge or sparse array is never walked
  const length = list.length;
  if (length < RELEASE_SET_LIMITS.minEntries || length > RELEASE_SET_LIMITS.maxEntries) bad();
  const entries: SiteReleaseEntry[] = [];
  for (let i = 0; i < length; i++) {
    if (!Object.hasOwn(list, i)) bad();
    entries.push(validateEntry(field(list, String(i))));
  }
  // RS4 on the copies: normalised site and hosts, each under the site, strict order, ref and version grammar
  if (!checkSiteReleaseSet(site, entries).ok) bad();
  return { caller, grantId, capability, target: { kind: SITE_TARGET_KIND, value: site }, entries };
}

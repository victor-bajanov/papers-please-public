// SPDX-License-Identifier: BUSL-1.1
/**
 * Arrival checks of every ProviderApi argument (§4.2, §4.8; G5, G7; I6, C6,
 * Q9, Q10, Q11).
 *
 * Each validator builds a fresh object from the contract's known fields
 * only. A field is read as an own data property by name; an unknown key is
 * never listed, read or copied (I6), so `tenant`, `provider` or `deployment`
 * in an argument cannot reach anything. An accessor is refused without being
 * invoked. Any failure throws `invalid_request` and nothing else.
 *
 * Display content and `action` must already be clean and within bounds, and
 * `displayDigest` is recomputed (P1-02 `validateDisplay`): what is shown is
 * what is hashed. The model's `reason` is not part of either digest, so it is
 * sanitised here instead (`cleanDialogText`, trimmed; dropped when empty),
 * as threat 1 of §7.2 describes; it is still refused above 500 units or
 * with a lone surrogate.
 */
import {
  checkSiteReleaseSet,
  isReleaseRef,
  isReleaseVersion,
  LIMITS,
  RELEASE_SET_LIMITS,
  SITE_TARGET_KIND,
  VAULT_LIMITS,
  type ApprovalRequest,
  type Caller,
  type Display,
  type GrantRequest,
  type SiteReleaseEntry,
} from "@papers-please/contract";
import { isBoundedCleanText, validateDisplay } from "../display/validate";
import { targetKey, validateTarget, type Target } from "../display/target";
import { registrableDomain } from "../psl";
import { MAX_WAIT_MS } from "../user/waiters";
import { cleanDialogText } from "../util/clean-text";
import { refusal } from "../util/errors";
import { isId } from "../util/ids";
import { isRecord } from "../util/record";

/**
 * The request fields `createApproval` uses (P1-09's validated copy; `release` is validated against `VAULT_LIMITS` before
 * here, P3-03). `releases` is a site release set (#70 RS8): fresh entry copies, present only with target kind `site`.
 */
export type ValidatedRequest = Omit<ApprovalRequest, "channel"> & { channel: "push"; releases?: SiteReleaseEntry[] };

/** At most this many `grantIds` in one `releaseGrants`. */
export const MAX_RELEASE_IDS = 100;
/** `category` is a short SurfaceReviewCategory name. */
export const CATEGORY_MAX = 64;

const DIGEST = new RegExp(`^[0-9a-f]{${LIMITS.digestHex}}$`);
/** A caller's `sessionRef`: `LIMITS.sessionRefHex` lower-case hex (also checked by `GrantVerifierApi`). */
export const SESSION_REF = new RegExp(`^[0-9a-f]{${LIMITS.sessionRefHex}}$`);
const LONE_SURROGATE = /\p{Cs}/u;

function bad(): never {
  throw refusal("invalid_request");
}

// a non-null, non-array object (an RPC argument is structured-cloned, so plain); one definition, in util/record
export { isRecord };

function record(x: unknown): object {
  if (!isRecord(x)) bad();
  return x;
}

/**
 * Own data property `key` of `o`, `undefined` when absent; an accessor is
 * refused (`invalid_request`), never called. The arrival checks of
 * `ProviderApi` and `GrantVerifierApi` both read arguments only through it.
 */
export function field(o: object, key: string): unknown {
  const d = Object.getOwnPropertyDescriptor(o, key);
  if (d === undefined) return undefined;
  if (!("value" in d)) bad();
  return d.value;
}

/** Non-empty clean text of at most `max` units, else `invalid_request`. */
export function text(x: unknown, max: number): string {
  if (!isBoundedCleanText(x, max) || x === "") bad();
  return x;
}

function digest(x: unknown): string {
  if (typeof x !== "string" || !DIGEST.test(x)) bad();
  return x;
}

function id(x: unknown): string {
  if (!isId(x)) bad();
  return x;
}

/** `Caller` (§4.2): principal ≤ 256, sessionRef 16 hex, optional clientLabel ≤ 64; all clean. */
export function validateCaller(raw: unknown): Caller {
  const o = record(raw);
  const principal = text(field(o, "principal"), LIMITS.principal);
  const sessionRef = field(o, "sessionRef");
  if (typeof sessionRef !== "string" || !SESSION_REF.test(sessionRef)) bad();
  const label = field(o, "clientLabel");
  if (label === undefined) return { principal, sessionRef };
  return { principal, sessionRef, clientLabel: text(label, LIMITS.clientLabel) };
}

function grantRequest(x: unknown): GrantRequest {
  if (x === "once") return "once";
  const o = record(x);
  const max = field(o, "maxReuseSeconds");
  if (typeof max !== "number" || !Number.isSafeInteger(max) || max <= 0) bad();
  return { maxReuseSeconds: max };
}

/** The model's reason: well-formed and ≤ 500, then cleaned and trimmed; `undefined` when absent or empty. */
function reasonOf(x: unknown): string | undefined {
  if (x === undefined) return undefined;
  if (typeof x !== "string" || x.length > LIMITS.reason || LONE_SURROGATE.test(x)) bad();
  const cleaned = cleanDialogText(x).trim();
  return cleaned === "" ? undefined : cleaned;
}

/** The keys a `release` may carry. */
const RELEASE_KEYS: ReadonlySet<string> = new Set(["ref", "version"]);

/**
 * `ApprovalRequest.release` (§5.10, P3-03): a fresh `{ ref, version? }` with
 * `ref` and `version` per `VAULT_LIMITS` (`isReleaseRef`, `isReleaseVersion`).
 * Any other key, an accessor, or a value out of bounds is `invalid_request`.
 * Also used by `GrantVerifierApi` for its `ref`/`version` arguments.
 */
export function validateRelease(raw: unknown): { ref: string; version?: string } {
  const o = record(raw);
  for (const k of Reflect.ownKeys(o)) if (typeof k !== "string" || !RELEASE_KEYS.has(k)) bad();
  const ref = field(o, "ref");
  const version = field(o, "version");
  if (typeof ref !== "string" || !isReleaseRef(ref)) bad();
  if (version === undefined) return { ref };
  if (typeof version !== "string" || !isReleaseVersion(version)) bad();
  return { ref, version };
}

/** The keys a site release set entry may carry (RS9); one definition for every reader of a set entry. */
export const RELEASE_ENTRY_KEYS: ReadonlySet<string> = new Set(["host", "ref", "version"]);

/** RS10: a Display item names `host` when it is `host` itself or starts with `host` and a space. */
export function itemNamesHost(item: unknown, host: string): boolean {
  return typeof item === "string" && (item === host || item.startsWith(`${host} `));
}

/**
 * `releases` of a site release set (#70; RS5, RS6, RS8–RS10), for a request
 * whose `target` and `display` are already validated. Refused with
 * `invalid_request`:
 *
 * - not an array of `RELEASE_SET_LIMITS` entries (the length is read before
 *   any entry; a hole is refused);
 * - a host, ref or version over its `VAULT_LIMITS` length, checked before
 *   any parsing;
 * - a target kind other than `site`;
 * - an entry that is not a record of exactly `{ host, ref, version? }` own
 *   data properties (an own `version: undefined` is refused, as in the
 *   contract);
 * - anything `checkSiteReleaseSet` refuses: a site or host that is not
 *   `normaliseHost`-stable, a host outside the site, hosts not in strict
 *   byte order, a ref or version outside `VAULT_LIMITS`;
 * - a host whose registrable domain (public-suffix list) is not the site, so
 *   a public suffix (`github.io`) and hosts under different private suffixes
 *   (`a.github.io` + `b.github.io`) are never in one set;
 * - a Display without exactly one item per entry, in entry order, each the
 *   entry's host or the host and a space, so the approver sees every host
 *   in full (RS10).
 *
 * Returns fresh entry copies in the request's order.
 */
export function validateReleases(raw: unknown, target: Target, display: Display): SiteReleaseEntry[] {
  if (target.kind !== SITE_TARGET_KIND) bad();
  if (!Array.isArray(raw)) bad();
  const length = field(raw, "length");
  if (typeof length !== "number" || length < RELEASE_SET_LIMITS.minEntries || length > RELEASE_SET_LIMITS.maxEntries) bad();
  const entries: SiteReleaseEntry[] = [];
  for (let i = 0; i < length; i++) {
    const e = record(field(raw, String(i)));
    for (const k of Reflect.ownKeys(e)) if (typeof k !== "string" || !RELEASE_ENTRY_KEYS.has(k)) bad();
    const host = field(e, "host");
    const ref = field(e, "ref");
    // the length caps come before any parsing, so an oversized string costs nothing (a normalised host is ASCII)
    if (typeof host !== "string" || host.length > VAULT_LIMITS.host) bad();
    if (typeof ref !== "string" || ref.length > VAULT_LIMITS.ref) bad();
    if (!Object.hasOwn(e, "version")) {
      entries.push({ host, ref });
      continue;
    }
    const version = field(e, "version");
    if (typeof version !== "string" || version.length > VAULT_LIMITS.version) bad();
    entries.push({ host, ref, version });
  }
  const site = target.value;
  if (!checkSiteReleaseSet(site, entries).ok) bad();
  // RS5: the approvals Worker is the public-suffix authority; the suffix rule above is only what every party can check
  for (const e of entries) if (registrableDomain(e.host) !== site) bad();
  const items = display.items;
  if (items === undefined || items.length !== entries.length) bad();
  entries.forEach((e, i) => {
    if (!itemNamesHost(items[i], e.host)) bad();
  });
  return entries;
}

/**
 * `requestApproval`'s argument. Refuses `channel !== "push"` (C6), a
 * malformed `release` (`validateRelease`; announced by `hello().features`
 * since P3-03, replacing Q11's refusal), an idempotency key other
 * than `requestDigest ‖ displayDigest ‖ sessionRef` (Q10), tier outside
 * {1,2,3}, minTier outside {1,2} or above tier, and any display or bound
 * failure (Q9). A site release set (`releases`, #70) is checked by
 * `validateReleases`; `release` and `releases` together are refused before
 * either is read, and a `site` target needs `releases` (RS8). Callers arrive
 * over RPC untyped, so the contract's exclusive union is enforced here.
 */
export async function validateRequest(raw: unknown): Promise<ValidatedRequest> {
  const o = record(raw);
  if (field(o, "channel") !== "push") bad();
  const rawRelease = field(o, "release");
  const rawReleases = field(o, "releases");
  if (rawRelease !== undefined && rawReleases !== undefined) bad();
  const release = rawRelease === undefined ? undefined : validateRelease(rawRelease);
  const caller = validateCaller(field(o, "caller"));
  const capability = text(field(o, "capability"), LIMITS.capability);
  const rawCategory = field(o, "category");
  const category = rawCategory === undefined ? undefined : text(rawCategory, CATEGORY_MAX);
  const target = validateTarget(field(o, "target"));
  const requestDigest = digest(field(o, "requestDigest"));
  const displayDigest = digest(field(o, "displayDigest"));
  const tier = field(o, "tier");
  const minTier = field(o, "minTier");
  if (tier !== 1 && tier !== 2 && tier !== 3) bad();
  if (minTier !== 1 && minTier !== 2) bad();
  if (minTier > tier) bad();
  const grant = grantRequest(field(o, "grant"));
  const idempotencyKey = field(o, "idempotencyKey");
  if (idempotencyKey !== requestDigest + displayDigest + caller.sessionRef) bad();
  const reason = reasonOf(field(o, "reason"));
  const { display, action } = await validateDisplay(field(o, "display"), field(o, "action"), displayDigest);
  const releases = rawReleases === undefined ? undefined : validateReleases(rawReleases, target, display);
  if (releases === undefined && target.kind === SITE_TARGET_KIND) bad();
  return {
    caller,
    capability,
    ...(category !== undefined ? { category } : {}),
    target,
    display,
    ...(reason !== undefined ? { reason } : {}),
    requestDigest,
    displayDigest,
    tier,
    minTier,
    grant,
    channel: "push",
    action,
    idempotencyKey,
    ...(release !== undefined ? { release } : {}),
    ...(releases !== undefined ? { releases } : {}),
  };
}

export interface GetArgs {
  caller: Caller;
  approvalId: string;
  waitMs?: number;
}

/** `getApproval`: caller, approval id, optional `waitMs` (finite, ≥ 0, clamped to 25 s). */
export function validateGetArgs(raw: unknown): GetArgs {
  const o = record(raw);
  const caller = validateCaller(field(o, "caller"));
  const approvalId = id(field(o, "approvalId"));
  const waitMs = field(o, "waitMs");
  if (waitMs === undefined) return { caller, approvalId };
  if (typeof waitMs !== "number" || !Number.isFinite(waitMs) || waitMs < 0) bad();
  return { caller, approvalId, waitMs: Math.min(Math.floor(waitMs), MAX_WAIT_MS) };
}

/** `cancelApproval`: caller and approval id. */
export function validateCancelArgs(raw: unknown): { caller: Caller; approvalId: string } {
  const o = record(raw);
  return { caller: validateCaller(field(o, "caller")), approvalId: id(field(o, "approvalId")) };
}

export interface RedeemArgs {
  caller: Caller;
  capability: string;
  /** Q10's key of the checked target; the grant is indexed by it. */
  targetKey: string;
  requestDigest: string;
  displayDigest: string;
}

/** `redeemGrant`: caller, capability, target (as its key) and both digests. */
export async function validateRedeemArgs(raw: unknown): Promise<RedeemArgs> {
  const o = record(raw);
  const caller = validateCaller(field(o, "caller"));
  const capability = text(field(o, "capability"), LIMITS.capability);
  const target = validateTarget(field(o, "target"));
  const requestDigest = digest(field(o, "requestDigest"));
  const displayDigest = digest(field(o, "displayDigest"));
  return { caller, capability, targetKey: await targetKey(target), requestDigest, displayDigest };
}

/** `checkGrant`: caller and grant id. */
export function validateCheckArgs(raw: unknown): { caller: Caller; grantId: string } {
  const o = record(raw);
  return { caller: validateCaller(field(o, "caller")), grantId: id(field(o, "grantId")) };
}

/** `releaseGrants`: caller and, optionally, at most 100 grant ids. */
export function validateReleaseArgs(raw: unknown): { caller: Caller; grantIds?: string[] } {
  const o = record(raw);
  const caller = validateCaller(field(o, "caller"));
  const ids = field(o, "grantIds");
  if (ids === undefined) return { caller };
  if (!Array.isArray(ids) || ids.length > MAX_RELEASE_IDS) bad();
  return { caller, grantIds: ids.map(id) };
}

export interface OutcomeArgs {
  caller: Caller;
  grantId: string;
  outcome: "executed" | "failed";
  upstreamStatus?: number;
}

/** `reportOutcome`: caller, grant id, outcome, optional HTTP status 100..599. */
export function validateOutcomeArgs(raw: unknown): OutcomeArgs {
  const o = record(raw);
  const caller = validateCaller(field(o, "caller"));
  const grantId = id(field(o, "grantId"));
  const outcome = field(o, "outcome");
  if (outcome !== "executed" && outcome !== "failed") bad();
  const status = field(o, "upstreamStatus");
  if (status === undefined) return { caller, grantId, outcome };
  if (typeof status !== "number" || !Number.isInteger(status) || status < 100 || status > 599) bad();
  return { caller, grantId, outcome, upstreamStatus: status };
}

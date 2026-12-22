// SPDX-License-Identifier: Apache-2.0
/**
 * Site release sets on the provider API (papers-please #70; plan
 * 2026-12-13-provider-release-set RS1, RS3, RS4, RS5): one approval releases
 * the sign-in entries of several hosts on one site (one registrable domain).
 *
 *   setRef = hex(SHA-256(LP("papers-please-site-release-set-v1") ‖ LP(site) ‖ U32(n)
 *              ‖ (LP(host) ‖ LP(ref) ‖ OPT(version))…))          entries in strict host byte order
 *
 * The request type extends the frozen `ApprovalRequest` instead of changing
 * it (RS1). The approvals Worker decides site membership with the
 * public-suffix list; this module carries only the suffix rule every party
 * can check without one (RS5). Hosts must already be in strict byte order:
 * a set is never re-sorted, so a reordered set is refused rather than
 * silently canonicalised (RS4). Refusals throw `papers-please: invalid_request`.
 */
import { normaliseHost } from "./host.js";
import type { ApprovalRequest } from "./provider.js";
import { compareUtf8, concat, hex, invalid, lp, opt, sha256, u32 } from "./pp/bytes.js";
import { isReleaseRef, isReleaseVersion } from "./vault.js";

/** The `hello().features` flag that announces `releases` and `ConsumerApi.releaseSet` (RS11). */
export const RELEASE_SET_FEATURE = "release-set";

/** The `Target.kind` of a site release set; `Target.value` is the site (RS3). */
export const SITE_TARGET_KIND = "site";

/** The set ref's domain label, apart from the single release's and the device set's (RS3). */
export const SITE_RELEASE_SET_DOMAIN = "papers-please-site-release-set-v1";

/**
 * Entry bounds of a set (RS3). A set of one is a single-host release. 16 is
 * below the approval page's item count, so a set is never truncated, and
 * equals `VAULT_LIMITS.fieldsPerRelease`.
 */
export const RELEASE_SET_LIMITS = Object.freeze({ minEntries: 2, maxEntries: 16 } as const);

/** One entry of a site release set: the host it signs in to and the vault entry. */
export interface SiteReleaseEntry {
  /** `normaliseHost`-stable, and the site or a subdomain of it. */
  host: string;
  /** `VAULT_LIMITS.refPattern`. */
  ref: string;
  /**
   * `VAULT_LIMITS.versionPattern`. Absent when there is none: never empty and
   * never an own `undefined` (`{ version: undefined }` is refused, so build
   * the entry without the key rather than copying an optional value across).
   */
  version?: string;
}

/**
 * An approval request that may carry a site release set (RS1, RS8): either a
 * plain `ApprovalRequest` without `releases`, or a set, whose `target` is
 * `{ kind: "site", value: <site> }`, which has no `release`, and whose
 * `display.items` list every entry's host in entry order (RS10). Both arms
 * are `ApprovalRequest`s, so `ProviderApi.requestApproval` takes either; the
 * approvals Worker still refuses a mixed request at run time. Send
 * `releases` only after `hello().features` lists `RELEASE_SET_FEATURE`.
 */
export type SiteReleaseApprovalRequest =
  | (ApprovalRequest & { releases?: never })
  | (Omit<ApprovalRequest, "release" | "target"> & {
      release?: never;
      target: { kind: typeof SITE_TARGET_KIND; value: string };
      releases: SiteReleaseEntry[];
    });

/** Why `checkSiteReleaseSet` refused a set. */
export type SiteReleaseSetRefusal = "count" | "host" | "order" | "site" | "ref" | "version";

export type SiteReleaseSetCheck = { ok: true } | { ok: false; reason: SiteReleaseSetRefusal };

const isNormalised = (s: unknown): s is string => typeof s === "string" && s !== "" && normaliseHost(s) === s;

/**
 * Whether `host` is `site` or a subdomain of it, on a label boundary (RS5).
 * Both must be `normaliseHost`-stable. A single-label site (`com`) is never a
 * site: no registrable domain has one label, so it never matches. This is
 * the suffix rule only; the approvals Worker also checks the public-suffix
 * list.
 */
export function isHostUnderSite(host: string, site: string): boolean {
  if (!isNormalised(host) || !isNormalised(site) || !site.includes(".")) return false;
  return host === site || host.endsWith(`.${site}`);
}

/**
 * The RS4 checks of a set, without hashing: the site is normalised and has
 * more than one label; 2..16 entries; each host normalised and under the site;
 * each ref and present version in the `VAULT_LIMITS` grammar; hosts in strictly
 * ascending UTF-8 byte order (so no duplicate). Only own properties are read.
 */
export function checkSiteReleaseSet(site: string, entries: ReadonlyArray<SiteReleaseEntry>): SiteReleaseSetCheck {
  return copyOf(site, entries).check;
}

/**
 * The set ref of `entries` on `site` (RS4): lower-case hex SHA-256. Rejects
 * with `papers-please: invalid_request` whenever `checkSiteReleaseSet` refuses.
 */
export async function siteReleaseSetRefOf(site: string, entries: ReadonlyArray<SiteReleaseEntry>): Promise<string> {
  const { check, copies } = copyOf(site, entries);
  if (!check.ok) throw invalid();
  const parts: Uint8Array[] = [lp(SITE_RELEASE_SET_DOMAIN), lp(site), u32(copies.length)];
  for (const e of copies) parts.push(lp(e.host), lp(e.ref), opt(e.version));
  return hex(await sha256(concat(...parts)));
}

const refused = (reason: SiteReleaseSetRefusal) => ({ check: { ok: false, reason } as SiteReleaseSetCheck, copies: [] });

/** Each entry copied to a plain object first (every member read once); only the copies are checked and hashed. */
function copyOf(site: string, entries: ReadonlyArray<SiteReleaseEntry>): { check: SiteReleaseSetCheck; copies: SiteReleaseEntry[] } {
  if (!isNormalised(site) || !site.includes(".")) return refused("site");
  if (!Array.isArray(entries)) return refused("count");
  // The length is read once and checked before the copy, so a huge sparse array is never materialised. The entries
  // are then read by index over 0..length-1, never through `Symbol.iterator`, which a caller can override, and never
  // with a second read of `length`, which a Proxy can change; a hole is refused.
  const length = entries.length;
  if (length < RELEASE_SET_LIMITS.minEntries || length > RELEASE_SET_LIMITS.maxEntries) return refused("count");
  const copies: SiteReleaseEntry[] = [];
  for (let i = 0; i < length; i++) {
    if (!Object.hasOwn(entries, i)) return refused("host");
    const e = entries[i] as Partial<SiteReleaseEntry> | null | undefined;
    if (typeof e !== "object" || e === null) return refused("host");
    const host: unknown = Object.hasOwn(e, "host") ? e.host : undefined;
    const ref: unknown = Object.hasOwn(e, "ref") ? e.ref : undefined;
    const hasVersion = Object.hasOwn(e, "version");
    const version: unknown = hasVersion ? e.version : undefined;
    if (!isNormalised(host)) return refused("host");
    if (!isHostUnderSite(host, site)) return refused("site");
    if (typeof ref !== "string" || !isReleaseRef(ref)) return refused("ref");
    // A present version must be valid: an explicit `undefined` or `""` is refused, never read as absent.
    if (hasVersion && (typeof version !== "string" || !isReleaseVersion(version))) return refused("version");
    copies.push(hasVersion ? { host, ref, version: version as string } : { host, ref });
  }
  for (let i = 1; i < copies.length; i++) if (compareUtf8(copies[i - 1]!.host, copies[i]!.host) >= 0) return refused("order");
  return { check: { ok: true }, copies };
}

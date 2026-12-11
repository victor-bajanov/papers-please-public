// SPDX-License-Identifier: BUSL-1.1
/**
 * The URL index (design §5.10 "URL index", plan Q32, Q33, S5): which listed
 * entries a consumer may see for a host. Matching is the contract's host rule
 * (`normaliseHost`, `matchesNormalised`), never a local copy, so the vault
 * Worker and every consumer decide alike. The list is a hint; the fetch is
 * the decision (V12), and `release` re-checks the locators read with the
 * value, ordered by the same `orderedLocators`.
 */
import {
  VAULT_LIMITS,
  isReleaseRef,
  isReleaseVersion,
  matchesNormalised,
  normaliseHost,
  type ConsumerEntry,
  type EntryMeta,
  type Locator,
} from "@papers-please/contract";
import { cleanLabel } from "../util/clean-label";
import { ownValue } from "../util/own";

/** Whether `meta` is enabled and `now` is inside `[notBefore, notAfter)`. Anything malformed is inactive. */
export function activeAt(meta: EntryMeta, now: number): boolean {
  if (typeof meta !== "object" || meta === null || !Number.isFinite(now)) return false;
  if (meta.enabled !== true) return false;
  const { notBefore, notAfter } = meta;
  if (notBefore !== undefined && !(typeof notBefore === "number" && Number.isFinite(notBefore) && now >= notBefore)) return false;
  if (notAfter !== undefined && !(typeof notAfter === "number" && Number.isFinite(notAfter) && now < notAfter)) return false;
  return true;
}

/**
 * The valid locators of `raw` for the normalised host `h`, as both `listEntries`
 * and `release` give them: `host` and `match` read as own data properties
 * (an accessor is never invoked), each host normalised once, invalid ones
 * dropped, de-duplicated on match and host, those matching `h` first (each
 * group in its original order), at most `VAULT_LIMITS.locatorsPerEntry`. So
 * when any locator matches `h`, the first one does.
 */
export function orderedLocators(raw: unknown, h: string): Locator[] {
  if (!Array.isArray(raw)) return [];
  const matching: Locator[] = [];
  const others: Locator[] = [];
  const seen = new Set<string>();
  for (const l of raw as unknown[]) {
    const host = ownValue(l, "host");
    const match = ownValue(l, "match");
    if (typeof host !== "string" || (match !== "exact" && match !== "subdomains")) continue;
    const n = normaliseHost(host);
    if (n === null || seen.has(`${match} ${n}`)) continue;
    seen.add(`${match} ${n}`);
    const locator: Locator = { host: n, match };
    (matchesNormalised(locator, h) ? matching : others).push(locator);
  }
  return [...matching, ...others].slice(0, VAULT_LIMITS.locatorsPerEntry);
}

/** A listable copy of `meta` for host `h` (normalised), or null when it is not one a consumer may see. */
function listable(meta: EntryMeta, h: string, now: number): ConsumerEntry | null {
  if (!activeAt(meta, now)) return null;
  if (!isReleaseRef(meta.ref)) return null;
  if (meta.version !== undefined && !isReleaseVersion(meta.version)) return null;
  if (typeof meta.label !== "string") return null;
  const ordered = orderedLocators(meta.locators, h);
  // matching locators come first, so none match unless the first does
  if (ordered.length === 0 || !matchesNormalised(ordered[0]!, h)) return null;
  const entry: ConsumerEntry = { ref: meta.ref, label: cleanLabel(meta.label), locators: ordered };
  if (meta.version !== undefined) entry.version = meta.version;
  return entry;
}

/**
 * The entries a consumer may see for `host` at `now`, scanning `entries` from
 * index `start`: active, with a valid `ref` (and `version`, when present), a
 * string label, and at least one valid locator that matches `host`. Each
 * result is a fresh object with a cleaned label and normalised locators, the
 * matching ones first, at most `VAULT_LIMITS.locatorsPerEntry`. At most
 * `VAULT_LIMITS.entriesPerPage` results; when more would match, `next` is the
 * index of the first one left out (CR#3: the caller resumes there, nothing is
 * dropped). An invalid `host` matches nothing.
 */
export function matchEntriesFrom(entries: readonly EntryMeta[], host: string, now: number, start = 0): { entries: ConsumerEntry[]; next?: number } {
  if (!Array.isArray(entries) || !Number.isSafeInteger(start) || start < 0) return { entries: [] };
  const h = normaliseHost(host);
  if (h === null) return { entries: [] };
  const out: ConsumerEntry[] = [];
  for (let i = start; i < entries.length; i++) {
    const entry = listable(entries[i]!, h, now);
    if (entry === null) continue;
    if (out.length >= VAULT_LIMITS.entriesPerPage) return { entries: out, next: i };
    out.push(entry);
  }
  return { entries: out };
}

/** The first page of `matchEntriesFrom` (at most `VAULT_LIMITS.entriesPerPage` entries). */
export function matchEntries(entries: readonly EntryMeta[], host: string, now: number): ConsumerEntry[] {
  return matchEntriesFrom(entries, host, now).entries;
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * Pure mapping of 1Password Connect API v1 item JSON (plan Q34, design §5.10
 * "First adapter", "URL index") to the contract's `EntryMeta` (list) and
 * `SecretMaterial` (fetch, plus the item title as `label`), with shape checks. No I/O.
 *
 * Connect fields read (E5: the owner checks these against a live Connect):
 * - item summary (list): `id`, `title`, `vault.id`, `state`, `version`,
 *   `updatedAt`, `urls[].href`, `urls[].label` (`urls[].primary` is not used);
 * - full item (fetch): the same plus `fields[].label`, `.value`, `.type`, `.purpose`.
 *
 * Released fields (decision 65): a field is releasable only when it is
 * `type: "CONCEALED"` (an allow-list on type), has a non-empty value and its
 * purpose is not USERNAME or NOTES (purposes compare without case). Among those, a `cookie:<token>` or
 * `header:<token>` label (prefix in any case) gives that kind and name (and
 * wins over the password purpose, being the explicit tag); a password-purpose
 * field is `password`, named by its label or `password`; any other is `text`,
 * named by its label (a nameless one is not released). A cookie or header
 * value that is not printable ASCII (0x20-0x7e) is `malformed_entry`
 * (MYTHOS L2, R1); its name is already a token. Usernames, notes and
 * every other visible field never leave this file. Duplicate names, compared
 * without case for every kind, are `malformed_entry`.
 *
 * Errors are the contract's fixed-text `VaultError`, never vault output.
 */
import { isReleaseRef, normaliseHost, VAULT_LIMITS, VaultError } from "@papers-please/contract";
import type { EntryMeta, SecretMaterial } from "@papers-please/contract";
import { isPlainObject } from "../../config/shared";
import { utf8ByteLength } from "../../util/bytes";
import { ownValue } from "../../util/own";

/** A Connect vault or item id (also the fake Connect's `TOKEN_DIGESTS` rule). */
const CONNECT_ID = /^[a-z0-9]{26}$/;
/** The URL label that marks an item's URL as covering its subdomains (design §5.10 URL index). */
export const SUBDOMAINS_LABEL = "papers-please:subdomains";
/** RFC 7230 (now RFC 9110 §5.6.2) `token`. */
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const TAGGED = /^(cookie|header):/i;
const CONTROL = /[\p{Cc}\p{Cf}]/u;
/** A cookie or header value: printable ASCII only, an allow-list (MYTHOS L2, R1). Empty values never get here (not released). */
const HEADER_VALUE = /^[\x20-\x7e]*$/;
const INACTIVE_STATES: ReadonlySet<string> = new Set(["ARCHIVED", "DELETED"]);
const NEVER_RELEASED_PURPOSES: ReadonlySet<string> = new Set(["USERNAME", "NOTES"]);
const MAX_UPDATED_AT = 64;

type Locators = EntryMeta["locators"];
type Field = SecretMaterial["fields"][number];

/** Whether `s` is a Connect id: a valid release ref and exactly 26 lower-case letters and digits. */
export function isConnectId(s: unknown): s is string {
  return typeof s === "string" && isReleaseRef(s) && CONNECT_ID.test(s);
}

/** A URL scheme at the start of an href (RFC 3986 `scheme ":"`). */
const SCHEME = /^[A-Za-z][A-Za-z0-9+.-]*:/;

/**
 * The normalised host of an item URL, or null.
 * - With a scheme: it must be `https:` or `http:`; the URL's host is used.
 * - Without one (CR#4; 1Password lets a user type `example.com`): read as
 *   `https://` + href, accepted only when the authority written in the href
 *   (everything before the first `/`, `?` or `#`) is itself a plain host that
 *   `normaliseHost` accepts and equals the parsed host. So userinfo
 *   (`user@evil.com`), a port, a leading `//`, a backslash or an empty
 *   authority never yield a locator.
 */
function hrefHost(href: string): string | null {
  if (SCHEME.test(href)) {
    let url: URL;
    try {
      url = new URL(href);
    } catch {
      return null;
    }
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    return normaliseHost(url.hostname);
  }
  if (href.includes("\\")) return null;
  const authority = href.split(/[/?#]/, 1)[0] ?? "";
  const host = normaliseHost(authority);
  if (host === null) return null;
  let url: URL;
  try {
    url = new URL(`https://${href}`);
  } catch {
    return null;
  }
  if (url.username !== "" || url.password !== "" || url.port !== "") return null;
  return normaliseHost(url.hostname) === host ? host : null;
}

function locatorsOf(urls: unknown): Locators | null {
  if (urls === undefined) return [];
  if (!Array.isArray(urls)) return null;
  const out: Locators = [];
  const seen = new Set<string>();
  for (const u of urls) {
    if (!isPlainObject(u)) continue;
    const href = ownValue(u, "href");
    if (typeof href !== "string") continue;
    const host = hrefHost(href);
    if (host === null) continue;
    const match = ownValue(u, "label") === SUBDOMAINS_LABEL ? "subdomains" : "exact";
    const key = `${host}|${match}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ host, match });
  }
  return out;
}

interface Common {
  ref: string;
  vaultId: string;
  label: string;
  version: string;
  enabled: boolean;
  updatedAt?: string;
  locators: Locators;
}

/** The fields list and fetch share, or `null` when the item does not have the Connect shape. */
function common(item: unknown): Common | null {
  if (!isPlainObject(item)) return null;
  const id = ownValue(item, "id");
  const title = ownValue(item, "title");
  const vault = ownValue(item, "vault");
  const version = ownValue(item, "version");
  const state = ownValue(item, "state");
  if (!isConnectId(id) || typeof title !== "string" || !isPlainObject(vault)) return null;
  const vaultId = ownValue(vault, "id");
  if (typeof vaultId !== "string") return null;
  if (typeof version !== "number" || !Number.isSafeInteger(version) || version < 0) return null;
  if (state !== undefined && (typeof state !== "string" || !INACTIVE_STATES.has(state))) return null;
  const locators = locatorsOf(ownValue(item, "urls"));
  if (locators === null) return null;
  const updatedAt = ownValue(item, "updatedAt");
  return {
    ref: id,
    vaultId,
    label: title,
    version: String(version),
    enabled: state === undefined,
    ...(typeof updatedAt === "string" && updatedAt.length <= MAX_UPDATED_AT ? { updatedAt } : {}),
    locators,
  };
}

/**
 * The list entry for one Connect item summary, or `null` (dropped) when its
 * id is not a Connect id, it is not in `vaultId` (rule 3), or its shape is
 * wrong. Never carries a field or value, even if the vault sent fields.
 */
export function itemToEntryMeta(item: unknown, vaultId: string): EntryMeta | null {
  const c = common(item);
  if (c === null || c.vaultId !== vaultId) return null;
  return {
    ref: c.ref,
    label: c.label,
    version: c.version,
    ...(c.updatedAt !== undefined ? { updatedAt: c.updatedAt } : {}),
    locators: c.locators,
    enabled: c.enabled,
  };
}

/** The entries of a Connect item list body. A body that is not an array is `malformed_entry`; bad items are dropped. */
export function parseItemList(body: unknown, vaultId: string): EntryMeta[] {
  if (!Array.isArray(body)) throw new VaultError("malformed_entry");
  const out: EntryMeta[] = [];
  for (const item of body) {
    const m = itemToEntryMeta(item, vaultId);
    if (m !== null) out.push(m);
  }
  return out;
}

function releasedField(f: unknown): Field | null {
  if (!isPlainObject(f)) throw new VaultError("malformed_entry");
  const value = ownValue(f, "value");
  const type = ownValue(f, "type");
  const purpose = ownValue(f, "purpose");
  const label = ownValue(f, "label");
  if (typeof value !== "string" || value === "") return null;
  // An allow-list on type: only concealed fields are ever released.
  if (type !== "CONCEALED") return null;
  const p = typeof purpose === "string" ? purpose.toUpperCase() : "";
  if (NEVER_RELEASED_PURPOSES.has(p)) return null;
  const isPassword = p === "PASSWORD";
  const name = typeof label === "string" ? label : "";
  let out: Field;
  const tag = TAGGED.exec(name);
  if (tag) {
    const token = name.slice(tag[0].length);
    if (!TOKEN.test(token) || token.length > VAULT_LIMITS.fieldName) throw new VaultError("malformed_entry");
    // printable ASCII only: no CR/LF, directly or by Latin-1 truncation (`čĊ`), can ride a header or cookie value (MYTHOS L2, R1)
    if (!HEADER_VALUE.test(value)) throw new VaultError("malformed_entry");
    out = { name: token, value, kind: tag[1]!.toLowerCase() as "cookie" | "header" };
  } else if (isPassword) {
    out = { name: name === "" ? "password" : name, value, kind: "password" };
  } else {
    if (name === "") return null;
    out = { name, value, kind: "text" };
  }
  if (out.name.length > VAULT_LIMITS.fieldName || CONTROL.test(out.name)) throw new VaultError("malformed_entry");
  if (utf8ByteLength(value) > VAULT_LIMITS.maxValueBytes) throw new VaultError("malformed_entry");
  return out;
}

/**
 * The releasable material of a full Connect item fetched as `ref` from
 * `vaultId`, pinned to `version` when given. An item of another vault or with
 * another id, or of another version (Connect cannot read old versions), is
 * `not_found`; an archived or deleted item is `expired`; a wrong shape,
 * duplicate names or no releasable field is `malformed_entry`.
 */
export function itemToSecretMaterial(item: unknown, vaultId: string, ref: string, version?: string): SecretMaterial & { label: string } {
  const c = common(item);
  if (c === null) throw new VaultError("malformed_entry");
  const fields = ownValue(item, "fields");
  if (!Array.isArray(fields)) throw new VaultError("malformed_entry");
  if (c.vaultId !== vaultId || c.ref !== ref) throw new VaultError("not_found");
  if (!c.enabled) throw new VaultError("expired");
  if (version !== undefined && version !== c.version) throw new VaultError("not_found");
  const out: Field[] = [];
  const names = new Set<string>();
  for (const f of fields) {
    const r = releasedField(f);
    if (r === null) continue;
    // Names compare without case for every kind (header names are case-insensitive; the stricter rule for all).
    const key = r.name.toLowerCase();
    if (names.has(key)) throw new VaultError("malformed_entry");
    names.add(key);
    out.push(r);
  }
  if (out.length === 0) throw new VaultError("malformed_entry");
  // the item title, as written: display-only, cleaned by the device route before it leaves the vault (card B)
  return { fields: out, version: c.version, locators: c.locators, label: c.label };
}

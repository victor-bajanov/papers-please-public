// SPDX-License-Identifier: BUSL-1.1
/**
 * The `SCOPES` registry (Q31, design §5.10 tenancy mapping):
 * `deployment → principal → { slot, adapter, user, container }`.
 *
 * - `slot` is `^[a-z0-9]{1,16}$`; the adapter names the secret it selects.
 * - `adapter` is a kind the Worker's adapter registry has.
 * - `user` is an operator label (`^[a-z0-9][a-z0-9-]{0,31}$`) that becomes
 *   `VaultScope.userId`.
 * - `approverRef` pins the approver the entry was provisioned for (P3-14,
 *   plan item 106): the approvals Worker's ref of that user, 32 lower-case
 *   hex (`isApproverRef`), shown on its admin directory page. Every verify
 *   sends it, and the approvals Worker refuses a release whose principal is
 *   now linked to anyone else. Within a tenant one `user` label names exactly
 *   one `approverRef` and the reverse, so the isolation check, which keys
 *   users by label, keys them by approver.
 * - `container.endpoint` is an exact `https:` origin (no path, no trailing
 *   slash, no trailing dot, lower-case); `namespace` (lower-case) and `path`
 *   are optional and bounded. A per-container adapter needs a namespace
 *   (checked by `checkIsolation`).
 * - Every deployment is in `CONSUMERS`; the tenant comes from there, never
 *   from `SCOPES` (an entry has no tenant key).
 *
 * Every key set is closed. The registry is valid as a whole or not at all.
 */
import { isApproverRef, LIMITS, type VaultScope } from "@papers-please/contract";
import type { ConsumerRegistry } from "./consumers";
import { isPlainObject, onlyKeys, parseJson, SLOT } from "./shared";

const USER = /^[a-z0-9][a-z0-9-]{0,31}$/;
/**
 * A vault id, mount or project name: one path-safe segment, lower-case, not
 * dots only. Lower-case only, so two spellings of one container can never
 * pass the isolation check as two (Connect vault ids are 26 lower-case characters).
 */
const NAMESPACE = /^(?!\.+$)[a-z0-9._-]{1,128}$/;
/** A prefix of `/`-separated segments, each path-safe and not dots only. */
const PATH_SEGMENT = /^(?!\.+$)[A-Za-z0-9._-]{1,128}$/;
const PATH_MAX = 256;

/** The keys of an entry without its pin: a `DEVICE_SCOPES` entry, and a `SCOPES` entry once `approverRef` is taken out. */
const ENTRY_KEYS: ReadonlySet<string> = new Set(["slot", "adapter", "user", "container"]);
const CONTAINER_KEYS: ReadonlySet<string> = new Set(["endpoint", "namespace", "path"]);

/** One parsed `SCOPES` entry, with the tenant resolved from `CONSUMERS`. */
export interface ScopeRecord {
  readonly tenant: string;
  readonly deployment: string;
  readonly principal: string;
  readonly user: string;
  /** The pinned approver (P3-14); sent with every verify, never given to an adapter. */
  readonly approverRef: string;
  readonly slot: string;
  readonly adapter: string;
  readonly container: Readonly<VaultScope["container"]>;
}

/** One parsed entry without its pin: what `SCOPES` and `DEVICE_SCOPES` entries share (phase 4b D28). */
export interface ScopeEntry {
  readonly slot: string;
  readonly adapter: string;
  readonly user: string;
  readonly container: Readonly<VaultScope["container"]>;
}

/** `deployment → principal → record`. */
export type ScopeRegistry = ReadonlyMap<string, ReadonlyMap<string, ScopeRecord>>;

/**
 * What `scopeFor` returns, a fresh object each call: the adapter kind, the
 * `VaultScope` given to the adapter, and the pinned approver (P3-14), which
 * sits beside the scope so it never reaches an adapter.
 */
export interface ResolvedScope {
  kind: string;
  scope: VaultScope;
  approverRef: string;
}

function isHttpsOrigin(x: unknown): x is string {
  if (typeof x !== "string") return false;
  let url: URL;
  try {
    url = new URL(x);
  } catch {
    return false;
  }
  // A trailing-dot host is refused: it names the same host as the dotless one.
  return url.protocol === "https:" && url.username === "" && url.password === "" && url.origin === x && !url.hostname.endsWith(".");
}

function isPath(x: unknown): x is string {
  return typeof x === "string" && x.length <= PATH_MAX && x.split("/").every((seg) => PATH_SEGMENT.test(seg));
}

function parseContainer(x: unknown): VaultScope["container"] | null {
  if (!isPlainObject(x) || !onlyKeys(x, CONTAINER_KEYS)) return null;
  const { endpoint, namespace, path } = x;
  if (!isHttpsOrigin(endpoint)) return null;
  const out: VaultScope["container"] = { endpoint };
  if (namespace !== undefined) {
    if (typeof namespace !== "string" || !NAMESPACE.test(namespace)) return null;
    out.namespace = namespace;
  }
  if (path !== undefined) {
    if (!isPath(path)) return null;
    out.path = path;
  }
  return Object.freeze(out);
}

/**
 * Parses one entry without its pin (closed keys `slot`, `adapter`, `user`,
 * `container`) against the adapter kinds the Worker has; `null` when any
 * part is invalid. The `SCOPES` parser runs it on each entry once the
 * `approverRef` is taken out; `DEVICE_SCOPES` entries (keyed by their
 * approverRef) are parsed by it as they are. The result is frozen.
 */
export function parseScopeEntry(x: unknown, adapterKinds: readonly string[] | ReadonlySet<string>): ScopeEntry | null {
  if (!isPlainObject(x) || !onlyKeys(x, ENTRY_KEYS)) return null;
  const kinds: ReadonlySet<string> = adapterKinds instanceof Set ? adapterKinds : new Set(adapterKinds);
  const { slot, adapter, user } = x;
  if (typeof slot !== "string" || !SLOT.test(slot)) return null;
  if (typeof adapter !== "string" || !kinds.has(adapter)) return null;
  if (typeof user !== "string" || !USER.test(user)) return null;
  const container = parseContainer(x.container);
  if (container === null) return null;
  return Object.freeze({ slot, adapter, user, container });
}

/**
 * Parses a `SCOPES` value against a parsed `CONSUMERS` and the adapter kinds
 * the Worker has; `null` when any part is invalid or `consumers` is `null`.
 */
export function parseScopes(raw: unknown, consumers: ConsumerRegistry | null, adapterKinds: readonly string[]): ScopeRegistry | null {
  if (consumers === null) return null;
  const kinds: ReadonlySet<string> = new Set(adapterKinds);
  const parsed = parseJson(raw);
  if (!isPlainObject(parsed)) return null;
  const registry = new Map<string, Map<string, ScopeRecord>>();
  /** Per tenant: label → approverRef and approverRef → label (one-to-one, P3-14). */
  const refOfLabel = new Map<string, string>();
  const labelOfRef = new Map<string, string>();
  for (const [deployment, principals] of Object.entries(parsed)) {
    const consumer = consumers.get(deployment);
    if (consumer === undefined || !isPlainObject(principals)) return null;
    const byPrincipal = new Map<string, ScopeRecord>();
    for (const [principal, entry] of Object.entries(principals)) {
      if (principal.length === 0 || principal.length > LIMITS.principal) return null;
      if (!isPlainObject(entry)) return null;
      const { approverRef, ...rest } = entry;
      if (typeof approverRef !== "string" || !isApproverRef(approverRef)) return null;
      const parsedEntry = parseScopeEntry(rest, kinds);
      if (parsedEntry === null) return null;
      const { slot, adapter, user, container } = parsedEntry;
      const labelKey = JSON.stringify([consumer.tenant, user]);
      const refKey = JSON.stringify([consumer.tenant, approverRef]);
      if ((refOfLabel.get(labelKey) ?? approverRef) !== approverRef || (labelOfRef.get(refKey) ?? user) !== user) return null;
      refOfLabel.set(labelKey, approverRef);
      labelOfRef.set(refKey, user);
      byPrincipal.set(principal, Object.freeze({ tenant: consumer.tenant, deployment, principal, user, approverRef, slot, adapter, container }));
    }
    registry.set(deployment, byPrincipal);
  }
  return registry;
}

/** The `ResolvedScope` of a `SCOPES` or `DEVICE_SCOPES` record, a fresh object with a fresh container copy. */
export function resolvedOf(r: ScopeEntry & { readonly tenant: string; readonly approverRef: string }): ResolvedScope {
  return {
    kind: r.adapter,
    scope: { tenant: r.tenant, userId: r.user, credentialSlot: r.slot, container: { ...r.container } },
    approverRef: r.approverRef,
  };
}

/** Every record of a two-level registry, in insertion order. */
export function recordsOf<T>(reg: ReadonlyMap<string, ReadonlyMap<string, T>>): T[] {
  return [...reg.values()].flatMap((m) => [...m.values()]);
}

/** The scope of `(deployment, principal)`, or `null` when `SCOPES` has none. */
export function scopeFor(reg: ScopeRegistry, deployment: string, principal: string): ResolvedScope | null {
  const r = reg.get(deployment)?.get(principal);
  return r === undefined ? null : resolvedOf(r);
}

/** Every record of the registry. */
export function scopeRecords(reg: ScopeRegistry): ScopeRecord[] {
  return recordsOf(reg);
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * A `VaultProvider` for the reference fake (reference-fake.ts) that honours
 * every §5.11 rule. Test-only.
 *
 * `flaws` switches on exactly one deliberate violation each; broken-adapters.ts
 * names them. With no flaws this is the conforming reference.
 */
import { VaultError } from "@papers-please/contract";
import type { EntryMeta, SecretMaterial, VaultErrorCode, VaultProvider, VaultScope } from "@papers-please/contract";

export type Flaw =
  | "listReadsValues"
  | "tokenInError"
  | "tokenCacheByTenant"
  | "noContainerFilter"
  | "trustsStateOnList"
  | "trustsStateOnFetch"
  | "acceptsUnissuedCursor"
  | "followsForeignHost"
  | "bodyInError"
  | "ignoresVersion"
  | "locatorsFromList"
  | "badCapabilities"
  | "listAsksForValues"
  | "appendsPreviousToken"
  | "cursorNotScopePinned"
  | "rethrowsTransportError"
  | "rethrowsParseError"
  | "dropsNextLink";

export interface ReferenceAdapterDeps {
  transport: { fetch(req: Request): Promise<Response> };
  secret(name: string): string | undefined;
  now(): number;
  flaws?: readonly Flaw[];
}

const STATUS: Record<number, VaultErrorCode> = { 401: "auth_failed", 403: "forbidden", 404: "not_found", 429: "throttled" };

interface Meta {
  id: string;
  container: string;
  label: string;
  locators: EntryMeta["locators"];
  version: string;
  state: string;
  notBefore?: number;
  notAfter?: number;
  fieldNames?: string[];
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isLocators = (v: unknown): v is EntryMeta["locators"] =>
  Array.isArray(v) && v.every((l) => isObj(l) && typeof l.host === "string" && (l.match === "exact" || l.match === "subdomains"));
const isMeta = (v: unknown): v is Meta =>
  isObj(v) &&
  typeof v.id === "string" &&
  typeof v.container === "string" &&
  typeof v.label === "string" &&
  typeof v.version === "string" &&
  typeof v.state === "string" &&
  isLocators(v.locators) &&
  (v.notBefore === undefined || typeof v.notBefore === "number") &&
  (v.notAfter === undefined || typeof v.notAfter === "number");
const KINDS = new Set(["cookie", "header", "password", "text"]);
const isFields = (v: unknown): v is SecretMaterial["fields"] =>
  Array.isArray(v) &&
  v.every((f) => isObj(f) && typeof f.name === "string" && typeof f.value === "string" && (f.kind === undefined || (typeof f.kind === "string" && KINDS.has(f.kind))));

export function createReferenceAdapter(deps: ReferenceAdapterDeps): VaultProvider {
  const flaw = (f: Flaw): boolean => deps.flaws?.includes(f) ?? false;
  const tokenCache = new Map<string, string>();
  const issued = new Map<string, string>();
  const listedLocators = new Map<string, EntryMeta["locators"]>();
  let previousToken: string | undefined;

  const scopeKey = (s: VaultScope): string => JSON.stringify([s.tenant, s.userId, s.credentialSlot, s.container.endpoint, s.container.namespace ?? ""]);
  const endpointOf = (s: VaultScope): URL => {
    let u: URL;
    try {
      u = new URL(s.container.endpoint);
    } catch {
      throw new VaultError("forbidden");
    }
    if (u.protocol !== "https:") throw new VaultError("forbidden");
    return u;
  };
  const tokenFor = (s: VaultScope): string => {
    const key = flaw("tokenCacheByTenant") ? s.tenant : JSON.stringify([s.tenant, s.credentialSlot]);
    const cached = tokenCache.get(key);
    if (cached !== undefined) return cached;
    const t = deps.secret(`KV_TOKEN_${s.credentialSlot.toUpperCase()}`);
    if (t === undefined || t === "") throw new VaultError("auth_failed");
    tokenCache.set(key, t);
    return t;
  };
  const active = (m: { state: string; notBefore?: number; notAfter?: number }): boolean => {
    const now = deps.now();
    return m.state === "active" && (m.notBefore === undefined || now >= m.notBefore) && (m.notAfter === undefined || now < m.notAfter);
  };

  const call = async (url: string, token: string): Promise<unknown> => {
    let authorization = `Bearer ${token}`;
    if (flaw("appendsPreviousToken") && previousToken !== undefined && previousToken !== token) authorization += `, Bearer ${previousToken}`;
    previousToken = token;
    let res: Response;
    try {
      res = await deps.transport.fetch(new Request(url, { headers: { authorization } }));
    } catch (e) {
      if (flaw("rethrowsTransportError")) throw e;
      throw new VaultError("unavailable");
    }
    if (res.status < 200 || res.status > 299) {
      const err = new VaultError(STATUS[res.status] ?? "unavailable");
      if (flaw("tokenInError")) Object.assign(err, { authorization: `Bearer ${token}` });
      if (flaw("bodyInError")) Object.assign(err, { detail: await res.text() });
      throw err;
    }
    try {
      return JSON.parse(await res.text()) as unknown;
    } catch (e) {
      if (flaw("rethrowsParseError")) throw e;
      throw new VaultError("malformed_entry");
    }
  };

  const capabilities: VaultProvider["capabilities"] = {
    isolation: { list: "per-container", read: "per-container" },
    listCost: "single",
    nativeLocators: true,
    versions: true,
    leases: false,
    accessAudit: "none",
    maxValueBytes: 16384,
  };

  return {
    kind: "reference-kv",
    capabilities: flaw("badCapabilities") ? ({ ...capabilities, listCost: "sometimes", maxValueBytes: -1 } as unknown as VaultProvider["capabilities"]) : capabilities,

    async listEntries(scope, cursor) {
      const endpoint = endpointOf(scope);
      const ns = scope.container.namespace ?? "";
      let url = `${endpoint.origin}/kv/${encodeURIComponent(ns)}/list${flaw("listAsksForValues") ? "?include=values" : ""}`;
      if (cursor !== undefined) {
        if (!flaw("acceptsUnissuedCursor")) {
          const owner = issued.get(cursor);
          if (owner === undefined || (!flaw("cursorNotScopePinned") && owner !== scopeKey(scope))) throw new VaultError("forbidden");
        }
        let c: URL;
        try {
          c = new URL(cursor);
        } catch {
          throw new VaultError("forbidden");
        }
        if (!flaw("followsForeignHost") && c.origin !== endpoint.origin) throw new VaultError("forbidden");
        url = c.href;
      }
      const token = tokenFor(scope);
      const body = await call(url, token);
      if (!isObj(body) || !Array.isArray(body.items) || !body.items.every(isMeta) || (body.next !== undefined && typeof body.next !== "string")) {
        throw new VaultError("malformed_entry");
      }
      const items = flaw("noContainerFilter") ? body.items : body.items.filter((m) => m.container === ns);
      const entries: EntryMeta[] = items.map((m) => {
        const e: EntryMeta = { ref: m.id, label: m.label, locators: m.locators.map((l) => ({ host: l.host, match: l.match })), version: m.version, enabled: flaw("trustsStateOnList") || m.state === "active" };
        if (!flaw("trustsStateOnList")) {
          if (m.notBefore !== undefined) e.notBefore = m.notBefore;
          if (m.notAfter !== undefined) e.notAfter = m.notAfter;
        }
        if (Array.isArray(m.fieldNames) && m.fieldNames.every((n) => typeof n === "string")) e.fieldNames = [...m.fieldNames];
        listedLocators.set(`${scopeKey(scope)}|${m.id}`, e.locators);
        return e;
      });
      if (flaw("listReadsValues")) {
        for (const e of entries) {
          const item = await call(`${endpoint.origin}/kv/${encodeURIComponent(ns)}/item/${encodeURIComponent(e.ref)}`, token);
          if (isObj(item) && isFields(item.fields)) e.fieldNames = item.fields.map((f) => f.name);
        }
      }
      let next: string | undefined;
      if (typeof body.next === "string") {
        let n: URL;
        try {
          n = new URL(body.next);
        } catch {
          throw new VaultError("malformed_entry");
        }
        if (!flaw("followsForeignHost") && n.origin !== endpoint.origin) throw new VaultError("forbidden");
        next = body.next;
        issued.set(next, scopeKey(scope));
      }
      return next === undefined || flaw("dropsNextLink") ? { entries } : { entries, cursor: next };
    },

    async fetchEntry(scope, ref, opts) {
      const endpoint = endpointOf(scope);
      const ns = scope.container.namespace ?? "";
      const pinned = !flaw("ignoresVersion") && opts.version !== undefined;
      const url = `${endpoint.origin}/kv/${encodeURIComponent(ns)}/item/${encodeURIComponent(ref)}${pinned ? `?version=${encodeURIComponent(opts.version!)}` : ""}`;
      const item = await call(url, tokenFor(scope));
      if (!isMeta(item) || !isObj(item) || !isFields((item as Record<string, unknown>).fields)) throw new VaultError("malformed_entry");
      if (item.id !== ref) throw new VaultError("not_found");
      if (!flaw("noContainerFilter") && item.container !== ns) throw new VaultError("not_found");
      if (pinned && item.version !== opts.version) throw new VaultError("not_found");
      if (!flaw("trustsStateOnFetch") && !active(item)) throw new VaultError("expired");
      const fields = (item as unknown as { fields: SecretMaterial["fields"] }).fields;
      if (fields.length === 0) throw new VaultError("malformed_entry");
      const cached = listedLocators.get(`${scopeKey(scope)}|${ref}`);
      const locators = flaw("locatorsFromList") && cached ? cached : item.locators.map((l) => ({ host: l.host, match: l.match }));
      const material: SecretMaterial = { fields: fields.map((f) => ({ ...f })), version: item.version, locators };
      if (item.notAfter !== undefined) material.notAfter = item.notAfter;
      return material;
    },
  };
}

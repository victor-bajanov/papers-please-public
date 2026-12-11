// SPDX-License-Identifier: BUSL-1.1
/**
 * A minimal key-value vault served over HTTP, with the battery's
 * `FakeVaultControl`. Test-only: it exists to show the battery passes an
 * adapter that honours every rule (reference-adapter.ts) and catches each
 * broken one (broken-adapters.ts).
 *
 * API (all GET, `Authorization: Bearer <token>`; a token is allowed one namespace):
 * - `{endpoint}/kv/{ns}/list[?after=<ref>]` → `{ items: Meta[], next?: string }`,
 *   two items per page. `Meta` = `{ id, container, label, locators, version,
 *   state, notBefore?, notAfter?, fieldNames }`: no values.
 *   `include=values` adds each item's `fields` (a list call that returns values).
 * - `{endpoint}/kv/{ns}/item/{id}[?version=<v>]` → `Meta` plus `fields`.
 * Only the first of comma-separated `Authorization` credentials is checked. Unknown token 401, other namespace 403, unknown item, version or path 404.
 * Inactive entries (disabled, or outside their window) are hidden unless
 * `serveInactive` is on; other namespaces' entries unless `setPermissive` is on.
 */
import type { EntryMeta, SecretMaterial, VaultScope } from "@papers-please/contract";
import type { FakeVaultControl, FakeVaultEntry, FakeVaultRequest } from "../../src/battery";

export const PAGE_SIZE = 2;

interface Stored {
  ns: string;
  ref: string;
  label: string;
  locators: EntryMeta["locators"];
  state: "active" | "disabled";
  notBefore?: number;
  notAfter?: number;
  versions: Array<{ version: string; fields: SecretMaterial["fields"] }>;
}

export interface ReferenceFakeOptions {
  endpoint: string;
  /** token → the one namespace it may read. */
  tokens: Record<string, string>;
  now(): number;
  supports?: { validityWindow: boolean; listCursor: boolean };
  /** A 404 for an unknown item names the id asked for (a vault that echoes the request). */
  echoIdOn404?: boolean;
}

export interface ReferenceFake {
  fetch(req: Request): Promise<Response>;
  control: FakeVaultControl;
}

export function createReferenceFake(opts: ReferenceFakeOptions): ReferenceFake {
  const origin = new URL(opts.endpoint).origin;
  let entries: Stored[] = [];
  let bodies: string[] = [];
  let requests: FakeVaultRequest[] = [];
  let permissive = false;
  let inactiveServed = false;
  let failure: { status: number | "network" | "malformed"; canary: string } | undefined;
  let nextCursor: string | undefined;

  const active = (e: Stored): boolean => {
    const now = opts.now();
    if (e.state !== "active") return false;
    if (e.notBefore !== undefined && now < e.notBefore) return false;
    if (e.notAfter !== undefined && now >= e.notAfter) return false;
    return true;
  };
  const meta = (e: Stored) => {
    const latest = e.versions[e.versions.length - 1]!;
    return {
      id: e.ref,
      container: e.ns,
      label: e.label,
      locators: e.locators,
      version: latest.version,
      state: e.state,
      ...(e.notBefore !== undefined ? { notBefore: e.notBefore } : {}),
      ...(e.notAfter !== undefined ? { notAfter: e.notAfter } : {}),
      fieldNames: latest.fields.map((f) => f.name),
    };
  };
  const visible = (e: Stored, ns: string): boolean => (permissive || e.ns === ns) && (inactiveServed || active(e));
  const find = (ref: string): Stored => {
    const e = entries.find((x) => x.ref === ref);
    if (!e) throw new Error(`reference fake: no entry ${ref}`);
    return e;
  };
  const respond = (status: number, body: string, headers: Record<string, string> = {}): Response => {
    bodies.push(body);
    return new Response(body, { status, headers: { "content-type": "application/json", ...headers } });
  };
  const json = (value: unknown): Response => respond(200, JSON.stringify(value));

  const serve = async (req: Request): Promise<Response> => {
    const url = new URL(req.url);
    const m = url.origin === origin ? /^\/kv\/([^/]+)\/(list|item\/([^/]+))$/.exec(url.pathname) : null;
    const op: FakeVaultRequest["op"] = m ? (m[2] === "list" ? "list" : "read") : "other";
    requests.push({ url: req.url, authorization: req.headers.get("authorization"), op });
    if (failure) {
      const { status, canary } = failure;
      failure = undefined;
      if (status === "network") throw new Error(`connection reset by vault: ${canary}`);
      if (status === "malformed") return respond(200, `<html>vault says ${canary}</html>`);
      return respond(status, JSON.stringify({ error: `vault says ${canary}` }), {
        "x-vault-detail": canary,
        ...(status === 429 ? { "retry-after": "1" } : {}),
      });
    }
    if (!m) return respond(404, JSON.stringify({ error: "no such path" }));
    const ns = decodeURIComponent(m[1]!);
    const auth = req.headers.get("authorization") ?? "";
    const first = (auth.split(",")[0] ?? "").trim();
    const token = first.startsWith("Bearer ") ? first.slice(7) : "";
    const allowed = Object.prototype.hasOwnProperty.call(opts.tokens, token) ? opts.tokens[token] : undefined;
    if (allowed === undefined) return respond(401, JSON.stringify({ error: "unknown token" }));
    if (allowed !== ns) return respond(403, JSON.stringify({ error: "namespace not allowed" }));

    if (op === "list") {
      const all = entries.filter((e) => visible(e, ns)).sort((a, b) => (a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0));
      const after = url.searchParams.get("after");
      const rest = after === null ? all : all.filter((e) => e.ref > after);
      const page = rest.slice(0, PAGE_SIZE);
      let next: string | undefined;
      if (rest.length > PAGE_SIZE) next = `${origin}/kv/${encodeURIComponent(ns)}/list?after=${encodeURIComponent(page[page.length - 1]!.ref)}`;
      if (nextCursor !== undefined) {
        next = nextCursor;
        nextCursor = undefined;
      }
      const withValues = url.searchParams.get("include") === "values";
      const items = page.map((e) => (withValues ? { ...meta(e), fields: e.versions[e.versions.length - 1]!.fields } : meta(e)));
      return json({ items, ...(next !== undefined ? { next } : {}) });
    }
    const ref = decodeURIComponent(m[3]!);
    const e = entries.find((x) => x.ref === ref && visible(x, ns));
    if (!e) return respond(404, JSON.stringify({ error: opts.echoIdOn404 ? `no such item ${ref}` : "no such item" }));
    const want = url.searchParams.get("version");
    const v = want === null ? e.versions[e.versions.length - 1]! : e.versions.find((x) => x.version === want);
    if (!v) return respond(404, JSON.stringify({ error: "no such version" }));
    return json({ ...meta(e), version: v.version, fields: v.fields });
  };

  const supports = opts.supports ?? { validityWindow: true, listCursor: true };
  const control: FakeVaultControl = {
    supports,
    seed(container: VaultScope["container"], seeded: readonly FakeVaultEntry[]) {
      for (const s of seeded) {
        entries.push({
          ns: container.namespace ?? "",
          ref: s.ref,
          label: s.label,
          locators: s.locators.map((l) => ({ ...l })),
          state: s.state,
          ...(supports.validityWindow && s.notBefore !== undefined ? { notBefore: s.notBefore } : {}),
          ...(supports.validityWindow && s.notAfter !== undefined ? { notAfter: s.notAfter } : {}),
          versions: [{ version: s.version, fields: s.fields.map((f) => ({ ...f })) }],
        });
      }
    },
    bodiesRead: () => [...bodies],
    requests: () => requests.map((r) => ({ ...r })),
    setPermissive(on) {
      permissive = on;
    },
    serveInactive(on) {
      inactiveServed = on;
    },
    failNext(status, canary) {
      failure = { status, canary };
    },
    nextListCursor(url) {
      if (supports.listCursor) nextCursor = url;
    },
    moveLocators(ref, locators) {
      find(ref).locators = locators.map((l) => ({ ...l }));
    },
    bumpVersion(ref, newValue) {
      const e = find(ref);
      const latest = e.versions[e.versions.length - 1]!;
      e.versions.push({ version: String(Number(latest.version) + 1), fields: latest.fields.map((f) => ({ ...f, value: newValue })) });
    },
    reset() {
      entries = [];
      bodies = [];
      requests = [];
      permissive = false;
      inactiveServed = false;
      failure = undefined;
      nextCursor = undefined;
    },
  };
  return { fetch: async (req) => serve(req), control };
}

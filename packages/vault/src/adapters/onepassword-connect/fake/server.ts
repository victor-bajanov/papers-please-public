// SPDX-License-Identifier: BUSL-1.1
/**
 * A fake 1Password Connect server (P3-07; plan Q34, Q36, E5). Test and dev
 * only: it never ships in the vault Worker (V15) and holds no real secret.
 *
 * It serves exactly what the adapter relies on, and nothing more:
 * - `GET /v1/vaults/{vault}/items` → item summaries: `id`, `title`,
 *   `vault.id`, `state` (only when ARCHIVED or DELETED), `version`,
 *   `updatedAt`, `urls[]` (`href`, `primary`, `label` when set). No `fields`.
 * - `GET /v1/vaults/{vault}/items/{id}` → the full item: the same plus
 *   `fields[]` (`id`, `type`, `purpose` when set, `label`, `value`).
 * - `GET /v1/vaults` → the vaults the token may read (`id`, `name`; the
 *   name carries the fake canary, so a test can see whether this body ever
 *   leaves the Durable Object). The vault Worker's priming request (R27).
 * - `GET /heartbeat` → 200, and `GET /health` → 200 with Connect's
 *   dependency list, both without a token. As the real Connect does
 *   (plan §16 R19), `/health` reports `sync` TOKEN_NEEDED and
 *   `account_data` NOT_SYNCED until a request with a valid bearer token
 *   has arrived (any path), and only then (after `syncAfterPolls` further
 *   `/health` polls, default 0) ACTIVE / AVAILABLE. `syncedAtStart` starts
 *   it synced. These two probes are counted in `probes()`, not recorded as
 *   vault requests, and do not start the sync themselves (whether a
 *   token-bearing `/health` does on the real Connect is open, R19).
 * - `Authorization: Bearer <token>`, checked by SHA-256 against
 *   `tokenDigests` (`{ hex digest: vault ids[] }`): unknown or absent 401, a
 *   vault the token may not read 403, an unknown item, path, query or method
 *   404. 429 and other statuses only through `failNext`.
 * Error bodies are fixed text and never echo the request (so a foreign id
 * can only appear in a body the fake really served; battery rule 3 control).
 * Archived items are hidden unless `serveInactive` is on; other vaults'
 * items unless `setPermissive` is on. Connect keeps no old versions, so
 * `bumpVersion` replaces the values and increments the version.
 *
 * It records every request and every response body when `record` is on (the
 * default; the dev Worker turns it off so memory does not grow).
 */
import type { EntryMeta, VaultScope } from "@papers-please/contract";
import type { FakeVaultControl, FakeVaultEntry, FakeVaultRequest } from "../../../battery";
import { sha256Hex, utf8 } from "../../../util/bytes";

/** Kept in the fake so a bundle can be checked for it (V15): papers-please-fake-vault-canary. */
export const FAKE_VAULT_CANARY = "papers-please-fake-vault-canary";
const CANARY_HEADER = "x-papers-please-fake";
const SUBDOMAINS_LABEL = "papers-please:subdomains";
const UPDATED_AT = "2026-11-23T00:00:00Z";
/** The username every battery-seeded item carries: a visible field the adapter must never release. */
const SEED_USERNAME = "battery-user@example.com";

export interface ConnectUrl {
  href: string;
  primary?: boolean;
  label?: string;
}

export interface ConnectField {
  id: string;
  /** `SSHKEY`: an SSH Key item's private key (spike `ssh-agent-entry-format`, finding 1). */
  type: "STRING" | "CONCEALED" | "EMAIL" | "URL" | "SSHKEY";
  purpose?: "USERNAME" | "PASSWORD" | "NOTES";
  label: string;
  value?: string;
  /** The custom section a field sits in (Connect's `section.id`); the adapter does not read it. */
  section?: { id: string };
}

/** A Connect item, limited to the fields Q34 lists. */
export interface ConnectItem {
  id: string;
  title: string;
  /** Connect's item category; the adapter does not read it. */
  category?: "LOGIN" | "PASSWORD" | "SSH_KEY";
  vault: { id: string };
  state?: "ARCHIVED" | "DELETED";
  version: number;
  updatedAt: string;
  urls?: ConnectUrl[];
  fields: ConnectField[];
}

export interface FakeConnectOptions {
  /** `{ lower-case hex SHA-256 of a token: the vault ids it may read }`. */
  tokenDigests: Readonly<Record<string, readonly string[]>>;
  /** Serve only this origin; any other is 404 and recorded as `other`. Default: any origin. */
  origin?: string;
  /** Record requests and bodies (default true). */
  record?: boolean;
  /** `/health` polls answered unsynced after the first valid-token request, before it reports ready (default 0). */
  syncAfterPolls?: number;
  /** Start synced, as if a token request had already arrived (default false: a real cold start). */
  syncedAtStart?: boolean;
}

export interface FakeConnectControl extends FakeVaultControl {
  /** Adds Connect items as they are (the dev seed, hand-made shapes). */
  seedItems(items: readonly ConnectItem[]): void;
  /** Whether `/health` now reports Connect synced. */
  synced(): boolean;
  /** The paths of the token-less probes served (`/heartbeat`, `/health`), in order. */
  probes(): string[];
}

export interface FakeConnect {
  fetch(request: Request): Promise<Response>;
  control: FakeConnectControl;
}

/** The lower-case hex SHA-256 of a token, as `tokenDigests` keys it. */
export function tokenDigest(token: string): Promise<string> {
  return sha256Hex(utf8(token));
}

const VAULTS = "/v1/vaults";
const LIST = /^\/v1\/vaults\/([^/]+)\/items$/;
const ITEM = /^\/v1\/vaults\/([^/]+)\/items\/([^/]+)$/;
const BODY_401 = JSON.stringify({ status: 401, message: "Invalid token" });
const BODY_403 = JSON.stringify({ status: 403, message: "Authorization denied" });
const BODY_404 = JSON.stringify({ status: 404, message: "Not found" });

/** Connect 1.8.4's `/health` before and after its sync (the vendor-named dependency renamed). */
const HEALTH_UNSYNCED = JSON.stringify({
  name: "Connect API",
  version: "1.8.4",
  dependencies: [
    { service: "sqlite", status: "ACTIVE", message: "Connected" },
    { service: "account_data", status: "NOT_SYNCED", message: "Account data is not available because synchronization has not yet started" },
    { service: "sync", status: "TOKEN_NEEDED" },
  ],
});
const HEALTH_SYNCED = JSON.stringify({
  name: "Connect API",
  version: "1.8.4",
  dependencies: [
    { service: "sqlite", status: "ACTIVE", message: "Connected" },
    { service: "account_data", status: "AVAILABLE" },
    { service: "sync", status: "ACTIVE" },
  ],
});

const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;

function urlsOf(locators: EntryMeta["locators"]): ConnectUrl[] {
  return locators.map((l, i) => ({ href: `https://${l.host}/`, primary: i === 0, ...(l.match === "subdomains" ? { label: SUBDOMAINS_LABEL } : {}) }));
}

function itemOf(vaultId: string, e: FakeVaultEntry): ConnectItem {
  const fields: ConnectField[] = [{ id: "username", type: "STRING", purpose: "USERNAME", label: "username", value: SEED_USERNAME }];
  e.fields.forEach((f, i) => {
    if (f.kind === "password") fields.push({ id: i === 0 ? "password" : `password${i}`, type: "CONCEALED", purpose: "PASSWORD", label: f.name, value: f.value });
    else if (f.kind === "cookie" || f.kind === "header") fields.push({ id: `field${i}`, type: "CONCEALED", label: `${f.kind}:${f.name}`, value: f.value });
    else fields.push({ id: `field${i}`, type: "CONCEALED", label: f.name, value: f.value });
  });
  const urls = urlsOf(e.locators);
  return {
    id: e.ref,
    title: e.label,
    vault: { id: vaultId },
    ...(e.state === "disabled" ? { state: "ARCHIVED" as const } : {}),
    version: Number(e.version),
    updatedAt: UPDATED_AT,
    ...(urls.length > 0 ? { urls } : {}),
    fields,
  };
}

function summaryOf(item: ConnectItem): Omit<ConnectItem, "fields"> {
  const { fields: _fields, ...rest } = item;
  return rest;
}

export function createFakeConnect(opts: FakeConnectOptions): FakeConnect {
  const record = opts.record !== false;
  const origin = opts.origin === undefined ? undefined : new URL(opts.origin).origin;
  let items: ConnectItem[] = [];
  let bodies: string[] = [];
  let requests: FakeVaultRequest[] = [];
  let permissive = false;
  let inactiveServed = false;
  let failure: { status: number | "network" | "malformed"; canary: string } | undefined;
  const syncAfterPolls = Math.max(0, Math.floor(opts.syncAfterPolls ?? 0));
  let tokenSeen = opts.syncedAtStart === true;
  let pollsAfterToken = opts.syncedAtStart === true ? syncAfterPolls : 0;
  let probes: string[] = [];
  const isSynced = (): boolean => tokenSeen && pollsAfterToken >= syncAfterPolls;

  const respond = (status: number, body: string, headers: Record<string, string> = {}): Response => {
    if (record) bodies.push(body);
    return new Response(body, { status, headers: { "content-type": "application/json", [CANARY_HEADER]: FAKE_VAULT_CANARY, ...headers } });
  };
  const visible = (item: ConnectItem, vaultId: string): boolean => (permissive || item.vault.id === vaultId) && (inactiveServed || item.state === undefined);
  const vaultsOf = async (authorization: string | null): Promise<readonly string[] | undefined> => {
    if (authorization === null || !authorization.startsWith("Bearer ")) return undefined;
    const digest = await tokenDigest(authorization.slice("Bearer ".length));
    const d = Object.getOwnPropertyDescriptor(opts.tokenDigests, digest);
    return d !== undefined && Array.isArray(d.value) ? (d.value as readonly string[]) : undefined;
  };
  const find = (ref: string): ConnectItem => {
    const item = items.find((x) => x.id === ref);
    if (!item) throw new Error("fake Connect: no such seeded item");
    return item;
  };

  async function serve(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const onOrigin = origin === undefined || url.origin === origin;
    const isGet = request.method === "GET" && url.search === "";
    // the token-less probes: served on any origin (the container's own), counted, never recorded as vault requests
    if (isGet && (url.pathname === "/heartbeat" || url.pathname === "/health")) {
      if (record) probes.push(url.pathname);
      if (url.pathname === "/heartbeat") return new Response(".", { status: 200, headers: { [CANARY_HEADER]: FAKE_VAULT_CANARY } });
      const synced = isSynced();
      if (tokenSeen && !synced) pollsAfterToken++;
      return new Response(synced ? HEALTH_SYNCED : HEALTH_UNSYNCED, { status: 200, headers: { "content-type": "application/json", [CANARY_HEADER]: FAKE_VAULT_CANARY } });
    }
    const list = onOrigin && isGet ? LIST.exec(url.pathname) : null;
    const one = onOrigin && isGet ? ITEM.exec(url.pathname) : null;
    const authorization = request.headers.get("authorization");
    if (record) requests.push({ url: request.url, authorization, op: list ? "list" : one ? "read" : "other" });
    if (failure) {
      const { status, canary } = failure;
      failure = undefined;
      if (status === "network") throw new Error(`fake Connect connection reset: ${canary}`);
      if (status === "malformed") return respond(200, `<html>fake Connect says ${canary}</html>`);
      return respond(status, JSON.stringify({ status, message: `fake Connect says ${canary}` }), { "x-fake-detail": canary, ...(status === 429 ? { "retry-after": "1" } : {}) });
    }
    if (!onOrigin) return respond(404, BODY_404);
    const allowed = await vaultsOf(authorization);
    if (allowed === undefined) return respond(401, BODY_401);
    // any request with a valid token starts the sync, as on the real Connect
    tokenSeen = true;
    if (isGet && url.pathname === VAULTS) return respond(200, JSON.stringify(allowed.map((id) => ({ id, name: `${FAKE_VAULT_CANARY} vault ${id}` }))));
    const m = list ?? one;
    if (!m) return respond(404, BODY_404);
    const vaultId = m[1]!;
    if (!allowed.includes(vaultId)) return respond(403, BODY_403);
    if (list) return respond(200, JSON.stringify(items.filter((i) => visible(i, vaultId)).map(summaryOf)));
    const item = items.find((i) => i.id === m[2] && visible(i, vaultId));
    if (!item) return respond(404, BODY_404);
    return respond(200, JSON.stringify(item));
  }

  const control: FakeConnectControl = {
    supports: { validityWindow: false, listCursor: false },
    seed(container: VaultScope["container"], entries: readonly FakeVaultEntry[]) {
      const vaultId = container.namespace ?? "";
      for (const e of entries) items.push(itemOf(vaultId, e));
    },
    seedItems(seeded) {
      for (const i of seeded) items.push(clone(i));
    },
    bodiesRead: () => [...bodies],
    synced: () => isSynced(),
    probes: () => [...probes],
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
    nextListCursor() {
      // Connect does not paginate (Q34): there is no next-page link to plant.
    },
    moveLocators(ref, locators) {
      const item = find(ref);
      const urls = urlsOf(locators);
      if (urls.length > 0) item.urls = urls;
      else delete item.urls;
      item.version += 1;
    },
    bumpVersion(ref, newValue) {
      const item = find(ref);
      for (const f of item.fields) if (f.purpose !== "USERNAME") f.value = newValue;
      item.version += 1;
    },
    reset() {
      items = [];
      bodies = [];
      requests = [];
      permissive = false;
      inactiveServed = false;
      failure = undefined;
      tokenSeen = opts.syncedAtStart === true;
      pollsAfterToken = opts.syncedAtStart === true ? syncAfterPolls : 0;
      probes = [];
    },
  };
  return { fetch: (request) => serve(request), control };
}

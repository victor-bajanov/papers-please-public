// SPDX-License-Identifier: BUSL-1.1
/**
 * Helpers for the integration suite (P1-13): stub-caller calls over the real
 * service bindings (Q6), site requests through the real entry module, and a
 * fake outbound `fetch` for the Access certs and the push services.
 *
 * The pool runs the entry module, its Durable Objects and the tests in one
 * isolate (`singleWorker`), so replacing `globalThis.fetch` here also
 * replaces it for the Worker and its objects.
 */
import { env, SELF } from "cloudflare:test";
import { afterEach, beforeEach } from "vitest";
import { tenantObject, type TenantApi } from "../../src/tenant/tenant-do";
import { b64urlDecode } from "../../src/util/bytes";
import { UA } from "../support/push-receiver";
import { SoftAuthenticator } from "../support/softauth";
import { ACCESS_HEADER, certsJson, defaultClaims, mintAccessJwt, SESSION_CLAIM, testKey, TEST_AUD, TEST_TEAM_DOMAIN, BETA_AUD, BETA_TEAM_DOMAIN } from "../support/access-jwt";

export const ACME_HOST = "approve-acme.example.test";
export const BETA_HOST = "approve-beta.example.test";
export const ACME_ORIGIN = `https://${ACME_HOST}`;

export type StubName = "STUB_GMAIL" | "STUB_XERO" | "STUB_BETA" | "STUB_MISMATCH" | "STUB_UNREGISTERED" | "STUB_OLDCONTRACT";

export type CallResult = { ok: true; value: unknown } | { ok: false; error: string };

/** Calls ProviderApi `method` through a stub caller's real service binding. */
export async function call(stub: StubName, method: string, args?: unknown): Promise<CallResult> {
  const res = await (env as unknown as Record<StubName, Fetcher>)[stub].fetch("https://stub/call", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ method, args }),
  });
  return (await res.json()) as CallResult;
}

/** The value of a successful call; throws with the error otherwise. */
export async function callOk<T = Record<string, unknown>>(stub: StubName, method: string, args?: unknown): Promise<T> {
  const r = await call(stub, method, args);
  if (!r.ok) throw new Error(`call ${method} failed: ${r.error}`);
  return r.value as T;
}

// ---------------------------------------------------------------------------
// Outbound fetch

export interface CapturedPush {
  url: string;
  headers: Record<string, string>;
  body: Uint8Array;
  /** A fresh request with the captured bytes (for `decryptJson`). */
  request(): Request;
}

export interface FakeNet {
  pushes: CapturedPush[];
  /** Every outbound URL, in order. */
  urls: string[];
}

const PUSH_HOST = /^https:\/\/(fcm\.googleapis\.com|web\.push\.apple\.com|updates\.push\.services\.mozilla\.com)\//;

/** Installs the fake network for each test: the identity provider's signing keys for both test teams, 201 from push services. */
export function useFakeNet(): FakeNet {
  const net: FakeNet = { pushes: [], urls: [] };
  let original: typeof fetch;
  beforeEach(async () => {
    net.pushes.length = 0;
    net.urls.length = 0;
    const certs = JSON.stringify(certsJson([await testKey()]));
    original = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = new Request(input, init);
      net.urls.push(req.url);
      if (req.url.startsWith(`${TEST_TEAM_DOMAIN}/`) || req.url.startsWith(`${BETA_TEAM_DOMAIN}/`)) {
        return new Response(certs, { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (PUSH_HOST.test(req.url)) {
        // Read the body here: an I/O object of one Durable Object cannot be read from another context.
        const body = new Uint8Array(await req.arrayBuffer());
        const headers = Object.fromEntries(req.headers);
        net.pushes.push({ url: req.url, headers, body, request: () => new Request(req.url, { method: "POST", headers, body: body.slice() }) });
        return new Response(null, { status: 201 });
      }
      return new Response("blocked by test", { status: 599 });
    }) as typeof fetch;
  });
  afterEach(() => {
    globalThis.fetch = original;
  });
  return net;
}

// ---------------------------------------------------------------------------
// Site requests

export interface Who {
  subject: string;
  email?: string;
  session?: string;
  tenant?: "acme" | "beta";
}

/** A fresh Access token for `who` on its tenant (acme by default), valid now. */
export async function token(who: Who): Promise<string> {
  const beta = who.tenant === "beta";
  const now = Math.floor(Date.now() / 1000);
  return mintAccessJwt(
    {
      ...defaultClaims(now),
      iss: beta ? BETA_TEAM_DOMAIN : TEST_TEAM_DOMAIN,
      aud: [beta ? BETA_AUD : TEST_AUD],
      sub: who.subject,
      ...(who.email !== undefined ? { email: who.email } : {}),
      [SESSION_CLAIM]: who.session ?? `sess-${who.subject}`,
    },
    {},
  );
}

let ipCounter = 0;
/** A distinct client address per request, so the site rate limit never interferes. */
function nextIp(): string {
  ipCounter = (ipCounter + 1) % 250;
  return `198.51.100.${ipCounter + 1}`;
}

export interface SiteInit {
  method?: string;
  host?: string;
  token?: string | null;
  json?: unknown;
  headers?: Record<string, string>;
  sameOrigin?: boolean;
}

/** A request to the real entry module's default `fetch`. */
export async function site(path: string, init: SiteInit = {}): Promise<Response> {
  const host = init.host ?? ACME_HOST;
  const headers = new Headers(init.headers ?? {});
  headers.set("CF-Connecting-IP", nextIp());
  if (init.token) headers.set(ACCESS_HEADER, init.token);
  let body: string | undefined;
  if (init.json !== undefined) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(init.json);
  }
  if (init.sameOrigin !== false && (init.method ?? "GET") === "POST") {
    if (!headers.has("Origin")) headers.set("Origin", `https://${host}`);
    if (!headers.has("Sec-Fetch-Site")) headers.set("Sec-Fetch-Site", "same-origin");
  }
  return SELF.fetch(`https://${host}${path}`, { method: init.method ?? "GET", headers, body: body ?? null, redirect: "manual" });
}

// ---------------------------------------------------------------------------
// Directory, enrolment and linking through the real routes

/** The acme tenant object, typed (tests may address it; G1 binds production code). */
export function acmeTenant(): TenantApi {
  return tenantObject(env as never, "acme");
}

/** `data-<name>="…"` from a page. */
export function attr(html: string, name: string): string {
  const m = new RegExp(`data-${name}="([^"]*)"`).exec(html);
  if (m === null) throw new Error(`no data-${name} in page`);
  return m[1]!;
}

/** GETs `path` as `tok` and returns the page's `data-csrf`. */
export async function csrfOf(path: string, tok: string, name = "csrf"): Promise<string> {
  const res = await site(path, { token: tok });
  if (res.status !== 200) throw new Error(`GET ${path}: ${res.status}`);
  return attr(await res.text(), name);
}

export interface Enrolled {
  userId: string;
  tok: string;
  auth: SoftAuthenticator;
}

/** Creates a directory user and enrols `who` with a soft passkey through /enrol (as the browser would). */
export async function enrolThroughSite(who: Who & { email: string }, role: "user" | "tenant_admin" = "user"): Promise<Enrolled> {
  const t = acmeTenant();
  const { userId } = await t.createUser({ email: who.email, role });
  const { secret } = await t.issueTicket({ userId, kind: "enrol", issuedBy: "admin" });
  const tok = await token(who);
  const csrf = await csrfOf("/enrol", tok);
  const begin = await site("/enrol/begin", { method: "POST", token: tok, json: { csrf, ticket: secret } });
  if (begin.status !== 200) throw new Error(`enrol begin: ${begin.status}`);
  const b = (await begin.json()) as { nonce: string; options: { challenge: string; user: { id: string } } };
  const auth = await SoftAuthenticator.create(ACME_HOST);
  const response = await auth.register({ challenge: b.options.challenge, origin: ACME_ORIGIN, userId: b64urlDecode(b.options.user.id), uv: true, fmt: "none" });
  const finish = await site("/enrol/finish", { method: "POST", token: tok, json: { csrf, ticket: secret, nonce: b.nonce, response } });
  if (finish.status !== 200) throw new Error(`enrol finish: ${finish.status} ${await finish.text()}`);
  return { userId, tok, auth };
}

/** Subscribes the signed-in user to push with the RFC 8291 test keys (decryptable by `decryptJson`). */
export async function subscribeThroughSite(tok: string, endpoint = "https://fcm.googleapis.com/fcm/send/integration"): Promise<void> {
  const csrf = await csrfOf("/devices", tok);
  const res = await site("/devices/push/subscribe", {
    method: "POST",
    token: tok,
    json: { csrf, subscription: { endpoint, expirationTime: null, keys: { p256dh: UA.publicKey, auth: UA.auth } } },
  });
  if (res.status !== 200) throw new Error(`subscribe: ${res.status} ${await res.text()}`);
}

/** Confirms a link code through /link with the user's soft passkey. */
export async function linkThroughSite(e: Enrolled, code: string): Promise<Response> {
  const csrf = await csrfOf("/link", e.tok);
  const lookup = await site("/link/lookup", { method: "POST", token: e.tok, json: { csrf, code } });
  if (lookup.status !== 200) throw new Error(`link lookup: ${lookup.status}`);
  const begin = await site("/link/begin", { method: "POST", token: e.tok, json: { csrf, code } });
  if (begin.status !== 200) throw new Error(`link begin: ${begin.status}`);
  const b = (await begin.json()) as { nonce: string; options: { challenge: string }; binding: Record<string, string> };
  const assertion = await e.auth.assert({ challenge: b.options.challenge, origin: ACME_ORIGIN, uv: true });
  return site("/link/finish", { method: "POST", token: e.tok, json: { csrf, code, nonce: b.nonce, assertion, ...b.binding } });
}

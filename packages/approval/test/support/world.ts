// SPDX-License-Identifier: BUSL-1.1
/**
 * Shared test helpers (P1-16, P1-17), used by the chain suite and other
 * suites: the integration pool's stub callers and site requests
 * (test/integration/support.ts), generalised to both test tenants, plus the
 * ceremony steps (begin, sign, approve, decline), direct reads of the
 * objects' SQLite tables, a namespace spy that records every Durable Object
 * addressed, and identity/CSRF forging as a caller with a valid sign-in.
 *
 * Nothing here weakens a control: every helper goes through the real entry
 * module or reads storage the test already owns. Keep this surface stable;
 * P1-17 imports from it.
 */
import { env, runInDurableObject, SELF } from "cloudflare:test";
import type { ApprovalRequest } from "@papers-please/contract";
import type { VerifiedIdentity } from "@papers-please/contract";
import type { Env } from "../../src/env";
import { tenantStub, userStub } from "../../src/naming";
import { tenantObject, type TenantApi } from "../../src/tenant/tenant-do";
import { b64urlDecode, hexOf, utf8 } from "../../src/util/bytes";
import { sha256 } from "../../src/util/lp";
import { ACCESS_HEADER, BETA_TEAM_DOMAIN, TEST_TEAM_DOMAIN } from "./access-jwt";
import { UA } from "./push-receiver";
import { SoftAuthenticator } from "./softauth";
import { ACME_HOST, attr, BETA_HOST, site, token, type CallResult, type StubName, type Who } from "../integration/support";

export { ACME_HOST, ACME_ORIGIN, acmeTenant, attr, call, callOk, csrfOf, enrolThroughSite, linkThroughSite, site, subscribeThroughSite, token, useFakeNet } from "../integration/support";
export type { CallResult, Enrolled, StubName, Who } from "../integration/support";
export { ACTION, DISPLAY, PRINCIPAL, request, SESSION } from "../rpc/support";

export type Tenant = "acme" | "beta";

/** Every stub caller binding (Q6, plus a second gmail-test caller where a pool adds one). */
export type PocStub = StubName | "STUB_GMAIL_2";

export const HOSTS: Readonly<Record<Tenant, string>> = Object.freeze({ acme: ACME_HOST, beta: BETA_HOST });
export const ISSUERS: Readonly<Record<Tenant, string>> = Object.freeze({ acme: TEST_TEAM_DOMAIN, beta: BETA_TEAM_DOMAIN });

export const originOf = (t: Tenant): string => `https://${HOSTS[t]}`;

/** A deliberately unknown but well-formed approval id. */
export const UNKNOWN_ID = "zzzzzzzzzzzzzzzzzzzzzz";

// ---------------------------------------------------------------------------
// Callers

/** `call` for any stub binding (the integration helper's union lacks the second gmail stub). */
export async function callAs(stub: PocStub, method: string, args?: unknown): Promise<CallResult> {
  const res = await (env as unknown as Record<string, Fetcher>)[stub]!.fetch("https://stub/call", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ method, args }),
  });
  return (await res.json()) as CallResult;
}

/** The value of a successful call through any stub; throws otherwise. */
export async function okAs<T = Record<string, unknown>>(stub: PocStub, method: string, args?: unknown): Promise<T> {
  const r = await callAs(stub, method, args);
  if (!r.ok) throw new Error(`call ${method} failed: ${r.error}`);
  return r.value as T;
}

export type Pending = { status: "pending"; approvalId: string; url: string; notified: number; tier: number; action: string; expiresAt: string };

/** `requestApproval` that must come back `pending`. */
export async function pendingVia(stub: PocStub, req: ApprovalRequest): Promise<Pending> {
  const r = await okAs<Pending>(stub, "requestApproval", req);
  if (r.status !== "pending") throw new Error(`expected pending, got ${JSON.stringify(r)}`);
  return r;
}

/** The `redeemGrant` arguments that match `req` exactly; override any field. */
export function redeemArgs(req: ApprovalRequest, over: Partial<{ principal: string; sessionRef: string; capability: string; target: ApprovalRequest["target"]; requestDigest: string; displayDigest: string }> = {}) {
  return {
    caller: { principal: over.principal ?? req.caller.principal, sessionRef: over.sessionRef ?? req.caller.sessionRef },
    capability: over.capability ?? req.capability,
    target: over.target ?? req.target,
    requestDigest: over.requestDigest ?? req.requestDigest,
    displayDigest: over.displayDigest ?? req.displayDigest,
  };
}

// ---------------------------------------------------------------------------
// Users on either tenant

export interface User {
  tenant: Tenant;
  userId: string;
  tok: string;
  auth: SoftAuthenticator;
  who: Who;
}

/** The tenant object of `t`, typed (tests may address it; G1 binds production code). */
export function tenantOf(t: Tenant): TenantApi {
  return tenantObject(env as never, t);
}

/**
 * `enrolThroughSite` for either tenant: directory user, enrolment ticket, /enrol with a soft passkey.
 * `fixedUserId` (the chain suite, P3-14) renames the new directory row before anything refers to it, so a
 * deploy-time vault scope can pin the user; storage is reset between tests, so the id is free each time.
 */
export async function enrol(
  t: Tenant,
  who: Who & { email: string },
  role: "user" | "tenant_admin" = "user",
  auth?: SoftAuthenticator,
  fixedUserId?: string,
): Promise<User> {
  const host = HOSTS[t];
  const td = tenantOf(t);
  let { userId } = await td.createUser({ email: who.email, role });
  if (fixedUserId !== undefined) {
    const created = userId;
    await runInDurableObject(tenantStub(env as never, t), async (_o, ctx) => {
      ctx.storage.sql.exec("UPDATE user SET userId = ? WHERE userId = ?", fixedUserId, created);
    });
    userId = fixedUserId;
  }
  const { secret } = await td.issueTicket({ userId, kind: "enrol", issuedBy: "admin" });
  const w: Who = { ...who, tenant: t };
  const tok = await token(w);
  const csrf = attr(await (await site("/enrol", { token: tok, host })).text(), "csrf");
  const begin = await site("/enrol/begin", { method: "POST", host, token: tok, json: { csrf, ticket: secret } });
  if (begin.status !== 200) throw new Error(`enrol begin on ${t}: ${begin.status}`);
  const b = (await begin.json()) as { nonce: string; options: { challenge: string; user: { id: string } } };
  const a = auth ?? (await SoftAuthenticator.create(host));
  const response = await a.register({ challenge: b.options.challenge, origin: originOf(t), userId: b64urlDecode(b.options.user.id), uv: true, fmt: "none" });
  const finish = await site("/enrol/finish", { method: "POST", host, token: tok, json: { csrf, ticket: secret, nonce: b.nonce, response } });
  if (finish.status !== 200) throw new Error(`enrol finish on ${t}: ${finish.status} ${await finish.text()}`);
  return { tenant: t, userId, tok, auth: a, who: w };
}

/** Subscribes `u` to push on its tenant (the RFC 8291 test keys). */
export async function subscribe(u: User, endpoint = `https://fcm.googleapis.com/fcm/send/${u.userId}`): Promise<void> {
  const host = HOSTS[u.tenant];
  const csrf = attr(await (await site("/devices", { token: u.tok, host })).text(), "csrf");
  const res = await site("/devices/push/subscribe", {
    method: "POST",
    host,
    token: u.tok,
    json: { csrf, subscription: { endpoint, expirationTime: null, keys: { p256dh: UA.publicKey, auth: UA.auth } } },
  });
  if (res.status !== 200) throw new Error(`subscribe on ${u.tenant}: ${res.status}`);
}

/** The eight-character code a caller gets for an unlinked principal. */
export async function linkCodeFor(stub: PocStub, req: ApprovalRequest): Promise<string> {
  const r = await okAs<{ status: string; userCode: string }>(stub, "requestApproval", req);
  if (r.status !== "link_required") throw new Error(`expected link_required, got ${r.status}`);
  return r.userCode;
}

/** The /link ceremony for `u` on its own tenant's host; returns the finish response. */
export async function linkOnSite(u: User, code: string): Promise<Response> {
  const host = HOSTS[u.tenant];
  const csrf = attr(await (await site("/link", { token: u.tok, host })).text(), "csrf");
  const lookup = await site("/link/lookup", { method: "POST", host, token: u.tok, json: { csrf, code } });
  if (lookup.status !== 200) return lookup;
  const begin = await site("/link/begin", { method: "POST", host, token: u.tok, json: { csrf, code } });
  if (begin.status !== 200) return begin;
  const b = (await begin.json()) as { nonce: string; options: { challenge: string }; binding: Record<string, string> };
  const assertion = await u.auth.assert({ challenge: b.options.challenge, origin: originOf(u.tenant), uv: true });
  return site("/link/finish", { method: "POST", host, token: u.tok, json: { csrf, code, nonce: b.nonce, assertion, ...b.binding } });
}

/** Enrols, subscribes and links `req.caller.principal` (through `stub`) to a new user of `t`. */
export async function linkedUser(t: Tenant, who: Who & { email: string }, stub: PocStub, req: ApprovalRequest, role: "user" | "tenant_admin" = "user"): Promise<User> {
  const u = await enrol(t, who, role);
  await subscribe(u);
  const code = await linkCodeFor(stub, req);
  const linked = await linkOnSite(u, code);
  if (linked.status !== 200) throw new Error(`link on ${t}: ${linked.status} ${await linked.text()}`);
  return u;
}

// ---------------------------------------------------------------------------
// The approval ceremony, step by step (what a browser does, and what an attacker replays)

export interface Begun {
  html: string;
  csrf: { begin: string; approve: string; decline: string };
  nonce: string;
  challenge: string;
}

/** GET /r/<id> as `u` and run `begin`; throws on anything but 200. */
export async function beginOnSite(u: User, approvalId: string): Promise<Begun> {
  const host = HOSTS[u.tenant];
  const page = await site(`/r/${approvalId}`, { token: u.tok, host });
  if (page.status !== 200) throw new Error(`GET /r/${approvalId} on ${u.tenant}: ${page.status}`);
  const html = await page.text();
  const csrf = { begin: attr(html, "csrf-begin"), approve: attr(html, "csrf-approve"), decline: attr(html, "csrf-decline") };
  const begin = await site(`/r/${approvalId}/begin`, { method: "POST", host, token: u.tok, json: { csrf: csrf.begin } });
  if (begin.status !== 200) throw new Error(`begin: ${begin.status} ${await begin.text()}`);
  const b = (await begin.json()) as { nonce: string; options: { challenge: string } };
  return { html, csrf, nonce: b.nonce, challenge: b.options.challenge };
}

/** POST /r/<id>/approve as `u` with `body` (the page's approve token unless overridden). */
export function postApprove(u: User, approvalId: string, begun: Begun, body: Record<string, unknown>): Promise<Response> {
  return site(`/r/${approvalId}/approve`, { method: "POST", host: HOSTS[u.tenant], token: u.tok, json: { csrf: begun.csrf.approve, ...body } });
}

/** POST /r/<id>/decline as `u` with the page's decline token. */
export function postDecline(u: User, approvalId: string, csrf: string): Promise<Response> {
  return site(`/r/${approvalId}/decline`, { method: "POST", host: HOSTS[u.tenant], token: u.tok, json: { csrf } });
}

/** The whole T2 ceremony as the approver's own browser would run it. */
export async function approveOnSite(u: User, approvalId: string): Promise<Response> {
  const begun = await beginOnSite(u, approvalId);
  const response = await u.auth.assert({ challenge: begun.challenge, origin: originOf(u.tenant), uv: true });
  return postApprove(u, approvalId, begun, { nonce: begun.nonce, response });
}

/** GET /r/<id> as `u` and decline it. */
export async function declineOnSite(u: User, approvalId: string): Promise<Response> {
  const page = await site(`/r/${approvalId}`, { token: u.tok, host: HOSTS[u.tenant] });
  if (page.status !== 200) throw new Error(`GET /r/${approvalId}: ${page.status}`);
  return postDecline(u, approvalId, attr(await page.text(), "csrf-decline"));
}

// ---------------------------------------------------------------------------
// Looking inside the objects (the test owns this storage)

export function userStubOf(u: Pick<User, "tenant" | "userId">): DurableObjectStub {
  return userStub(env as never, u.tenant, u.userId);
}

/** Rows of `table` in `u`'s object (empty when the table does not exist yet). */
export async function userRows<T extends Record<string, SqlStorageValue>>(u: Pick<User, "tenant" | "userId">, table: string, where = "1 = 1", ...bindings: SqlStorageValue[]): Promise<T[]> {
  return runInDurableObject(userStubOf(u), async (_o, ctx) => {
    const exists = ctx.storage.sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", table).toArray().length === 1;
    if (!exists) return [] as T[];
    return ctx.storage.sql.exec<T>(`SELECT * FROM "${table}" WHERE ${where}`, ...bindings).toArray();
  });
}

/** Rows of `table` in tenant `t`'s object (empty when the table does not exist yet). */
export async function tenantRows<T extends Record<string, SqlStorageValue>>(t: Tenant, table: string): Promise<T[]> {
  return runInDurableObject(tenantStub(env as never, t), async (_o, ctx) => {
    const exists = ctx.storage.sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", table).toArray().length === 1;
    if (!exists) return [] as T[];
    return ctx.storage.sql.exec<T>(`SELECT * FROM "${table}"`).toArray();
  });
}

export interface ApprovalRowView extends Record<string, SqlStorageValue> {
  approvalId: string;
  state: string;
  deployment: string;
  provider: string;
  principal: string;
  sessionRef: string;
  expiresAt: number;
  decidedAt: number | null;
}

/** The stored approval row, or null. */
export async function approvalRow(u: Pick<User, "tenant" | "userId">, approvalId: string): Promise<ApprovalRowView | null> {
  return (await userRows<ApprovalRowView>(u, "approval", "approvalId = ?", approvalId))[0] ?? null;
}

export interface GrantRowView extends Record<string, SqlStorageValue> {
  grantId: string;
  approvalId: string;
  mode: string;
  consumedAt: number | null;
  revokedAt: number | null;
}

/** Every grant row of `u`'s object. */
export function grantRows(u: Pick<User, "tenant" | "userId">): Promise<GrantRowView[]> {
  return userRows<GrantRowView>(u, "grant");
}

/** Runs `sql` in `u`'s object (test-owned storage: setting a clock the production code then reads). */
export async function execInUser(u: Pick<User, "tenant" | "userId">, sql: string, ...bindings: SqlStorageValue[]): Promise<void> {
  await runInDurableObject(userStubOf(u), async (_o, ctx) => {
    ctx.storage.sql.exec(sql, ...bindings);
  });
}

// ---------------------------------------------------------------------------
// Identity and CSRF as an attacker with a valid sign-in could forge them

const SESSION_DOMAIN = "papers-please-session";

/** The `VerifiedIdentity` the Access adapter derives from `who`'s token (same claims as `token(who)`). */
export async function identityOf(who: Who): Promise<VerifiedIdentity> {
  const tenant: Tenant = who.tenant === "beta" ? "beta" : "acme";
  const nonce = who.session ?? `sess-${who.subject}`;
  const sessionRef = hexOf(await sha256(utf8(SESSION_DOMAIN), utf8(nonce))).slice(0, 16);
  return { issuer: ISSUERS[tenant], subject: who.subject, authTime: Math.floor(Date.now() / 1000) - 60, sessionRef };
}

// ---------------------------------------------------------------------------
// A namespace spy: which Durable Objects a request addressed

export interface SpiedEnv {
  env: Env;
  /** Every property read on USER_DO / TENANT_DO, in order (`USER_DO.idFromName`, `USER_DO.get`, …). */
  uses: string[];
}

/** `env` with both namespaces wrapped so every use is recorded. */
export function spyEnv(over: Partial<Env> = {}): SpiedEnv {
  const uses: string[] = [];
  const wrap = (name: "USER_DO" | "TENANT_DO") => {
    const ns = (env as unknown as Record<string, DurableObjectNamespace>)[name]!;
    return new Proxy(ns, {
      get(t, p) {
        uses.push(`${name}.${String(p)}`);
        const v = Reflect.get(t, p) as unknown;
        return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(t) : v;
      },
    });
  };
  return { env: { ...(env as unknown as Env), USER_DO: wrap("USER_DO"), TENANT_DO: wrap("TENANT_DO"), ...over } as Env, uses };
}

/** A request to the real entry module through `SELF`, with a fixed client address and the same-origin headers on POST. */
export async function raw(path: string, host: string, init: RequestInit & { token?: string | null } = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("CF-Connecting-IP", "203.0.113.77");
  if (init.token) headers.set(ACCESS_HEADER, init.token);
  return SELF.fetch(`https://${host}${path}`, { ...init, headers, redirect: "manual" });
}

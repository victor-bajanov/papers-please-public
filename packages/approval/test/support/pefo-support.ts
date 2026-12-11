// SPDX-License-Identifier: BUSL-1.1
/**
 * Shared test helpers (P1-17), used by the chain suite and other suites. Everything here
 * drives the real entry module the way a browser or a provider Worker would:
 * site requests through `handleSite` or `SELF.fetch`, ProviderApi through the
 * stub callers' real service bindings (Q6), passkeys from the soft
 * authenticator. Test data only: no deployment value, host or operator
 * identity appears here (every host is on `.example.test`).
 */
import { env } from "cloudflare:test";
import { vi } from "vitest";
import type { Env } from "../../src/env";
import { handleSite } from "../../src/site/router";
import { request } from "../rpc/support";
import { ACCESS_HEADER } from "./access-jwt";
import type { AssertOptions } from "./softauth";
import {
  ACME_HOST,
  ACME_ORIGIN,
  attr,
  callOk,
  csrfOf,
  enrolThroughSite,
  linkThroughSite,
  site,
  subscribeThroughSite,
  type Enrolled,
  type SiteInit,
  type StubName,
  type Who,
} from "../integration/support";

export const PRINCIPAL = "alice@example.com";
export const SESSION = "0123456789abcdef";
export const OTHER_SESSION = "fedcba9876543210";
export const caller = { principal: PRINCIPAL, sessionRef: SESSION };

export type Pending = { status: "pending"; approvalId: string; url: string; notified: number; tier: number };
export type Refused = { status: "rate_limited" | "cooling_down" | "session_locked"; retryAfterSeconds: number };

// ---------------------------------------------------------------------------
// Users

export interface LinkOptions {
  stub?: StubName;
  principal?: string;
  sessionRef?: string;
  role?: "user" | "tenant_admin";
  /** Skip the push subscription (a user with no device). */
  noPush?: boolean;
}

/** Enrols `who` through /enrol, subscribes them to push and links `principal` on `stub`'s deployment through /link. */
export async function linkedUser(who: Who & { email: string }, o: LinkOptions = {}): Promise<Enrolled> {
  const e = await enrolThroughSite(who, o.role ?? "user");
  if (o.noPush !== true) await subscribeThroughSite(e.tok);
  await linkPrincipal(e, o);
  return e;
}

/** Links `principal` (default alice's) on `stub`'s deployment to an already enrolled user. */
export async function linkPrincipal(e: Enrolled, o: Pick<LinkOptions, "stub" | "principal" | "sessionRef"> = {}): Promise<void> {
  const first = await callOk<{ status: string; userCode: string }>(
    o.stub ?? "STUB_GMAIL",
    "requestApproval",
    await request({ principal: o.principal ?? PRINCIPAL, sessionRef: o.sessionRef ?? SESSION }),
  );
  if (first.status !== "link_required") throw new Error(`expected link_required, got ${first.status}`);
  const linked = await linkThroughSite(e, first.userCode);
  if (linked.status !== 200) throw new Error(`link: ${linked.status} ${await linked.text()}`);
}

// ---------------------------------------------------------------------------
// The approval page and its three POSTs

export async function pageOf(e: Enrolled, approvalId: string): Promise<{ res: Response; html: string }> {
  const res = await site(`/r/${approvalId}`, { token: e.tok });
  return { res, html: await res.text() };
}

export async function beginOnSite(e: Enrolled, approvalId: string, html?: string): Promise<{ res: Response; nonce: string; options: { challenge: string } }> {
  const page = html ?? (await pageOf(e, approvalId)).html;
  const res = await site(`/r/${approvalId}/begin`, { method: "POST", token: e.tok, json: { csrf: attr(page, "csrf-begin") } });
  if (res.status !== 200) return { res, nonce: "", options: { challenge: "" } };
  const b = (await res.json()) as { nonce: string; options: { challenge: string } };
  return { res, ...b };
}

/** GET the page, begin, sign (with `assert` overrides) and POST approve. */
export async function approveOnSite(e: Enrolled, approvalId: string, assert: Partial<AssertOptions> = {}): Promise<Response> {
  const { html } = await pageOf(e, approvalId);
  const b = await beginOnSite(e, approvalId, html);
  if (b.res.status !== 200) return b.res;
  const response = await e.auth.assert({ challenge: b.options.challenge, origin: ACME_ORIGIN, uv: true, ...assert });
  return site(`/r/${approvalId}/approve`, { method: "POST", token: e.tok, json: { csrf: attr(html, "csrf-approve"), nonce: b.nonce, response } });
}

export async function declineOnSite(e: Enrolled, approvalId: string): Promise<Response> {
  const { html } = await pageOf(e, approvalId);
  return site(`/r/${approvalId}/decline`, { method: "POST", token: e.tok, json: { csrf: attr(html, "csrf-decline") } });
}

// ---------------------------------------------------------------------------
// Admin actions through the real gate (begin → sign → finish)

export interface AdminRun {
  begin: Response;
  finish: Response | null;
  /** The exact JSON body the finish was sent with (so a probe can replay it); null when begin failed. */
  finishBody: Record<string, unknown> | null;
}

/** Runs `/admin/<action>/begin` and `/finish` for `admin` with `body`; `assert` overrides the signature. */
export async function adminAction(admin: Enrolled, action: string, body: Record<string, unknown>, assert: Partial<AssertOptions> = {}): Promise<AdminRun> {
  const csrf = await csrfOf("/admin", admin.tok);
  const begin = await site(`/admin/${action}/begin`, { method: "POST", token: admin.tok, json: { csrf, body } });
  if (begin.status !== 200) return { begin, finish: null, finishBody: null };
  const b = (await begin.json()) as { nonce: string; options: { challenge: string } };
  const response = await admin.auth.assert({ challenge: b.options.challenge, origin: ACME_ORIGIN, uv: true, ...assert });
  const finishBody = { csrf, body, nonce: b.nonce, response };
  const finish = await site(`/admin/${action}/finish`, { method: "POST", token: admin.tok, json: finishBody });
  return { begin, finish, finishBody };
}

// ---------------------------------------------------------------------------
// The router with a modified env, and a spy on which objects are addressed

let ipCounter = 0;
function nextIp(): string {
  ipCounter = (ipCounter + 1) % 250;
  return `203.0.113.${ipCounter + 1}`;
}

/** A request shaped exactly as `site()` builds it, for `handleSite` with another env. */
export function siteRequest(path: string, init: SiteInit = {}): Request {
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
  return new Request(`https://${host}${path}`, { method: init.method ?? "GET", headers, body: body ?? null, redirect: "manual" });
}

/** The real router over `over`-modified env (same objects, different vars or secrets). */
export function siteWith(over: Partial<Env>, path: string, init: SiteInit = {}): Promise<Response> {
  return handleSite(siteRequest(path, init), { ...(env as unknown as Env), ...over } as Env);
}

export interface NamespaceSpy {
  env: Env;
  /** Every Durable Object name asked for, as `USER_DO:u:<tenant>:<userId>` or `TENANT_DO:t:<tenant>`. */
  names: string[];
  /** Every property touched on either namespace. */
  uses: string[];
}

/** `env` with both namespaces wrapped so every object name they are asked for is recorded. */
export function spyNamespaces(over: Partial<Env> = {}): NamespaceSpy {
  const names: string[] = [];
  const uses: string[] = [];
  const wrap = (binding: "USER_DO" | "TENANT_DO") => {
    const ns = (env as unknown as Record<string, DurableObjectNamespace>)[binding]!;
    return new Proxy(ns, {
      get(t, p) {
        uses.push(`${binding}.${String(p)}`);
        const v = Reflect.get(t, p) as unknown;
        if (p === "idFromName") {
          return (name: string) => {
            names.push(`${binding}:${name}`);
            return t.idFromName(name);
          };
        }
        return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(t) : v;
      },
    });
  };
  return { env: { ...(env as unknown as Env), USER_DO: wrap("USER_DO"), TENANT_DO: wrap("TENANT_DO"), ...over } as Env, names, uses };
}

// ---------------------------------------------------------------------------
// AUDIT lines

/** Collects the parsed `AUDIT` lines written through `console.log` until `restore`. */
export function captureAudit(): { lines: Record<string, unknown>[]; raw: string[]; restore(): void } {
  const lines: Record<string, unknown>[] = [];
  const raw: string[] = [];
  const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => {
    const s = String(l);
    raw.push(s);
    if (s.startsWith("AUDIT ")) lines.push(JSON.parse(s.slice(6)) as Record<string, unknown>);
  });
  return { lines, raw, restore: () => spy.mockRestore() };
}

/** Every URL-ish resource reference in a page: `src`, `href`, `action`, `srcset`, `url(...)` and `@import`. */
export function resourceReferences(html: string): string[] {
  const out: string[] = [];
  for (const m of html.matchAll(/\s(?:src|href|action|srcset|poster|data|formaction)\s*=\s*["']([^"']*)["']/gi)) out.push(m[1]!);
  for (const m of html.matchAll(/url\(\s*["']?([^"')]*)["']?\s*\)/gi)) out.push(m[1]!);
  for (const m of html.matchAll(/@import\s+["']([^"']*)["']/gi)) out.push(m[1]!);
  return out;
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * approvals-test-caller-dev: the dev-only test RPC client for the phase-1
 * phone check (plan Q7, P1-15). It is a caller like any provider Worker: the
 * APPROVALS service binding reaches approvals-dev's ProviderApi with fixed
 * props, so the tenant, provider and deployment come from the binding, never
 * from a request.
 *
 * Every request needs `Authorization: Bearer <TEST_CALLER_KEY>`, compared in
 * constant time with the Worker secret the harness sets to a fresh random
 * value on each run (scripts/harnesses/phone-check.sh). With no secret (or
 * one shorter than 32 characters) everything is refused.
 *
 *   POST /request { session }               → requestApproval
 *   POST /await   { session, approvalId, waitMs? } → getApproval (waitMs ≤ 25000)
 *   POST /redeem  { session }               → redeemGrant
 *   POST /cancel  { session, approvalId }   → cancelApproval
 *
 * `session` stands in for an MCP session id: it only picks the sessionRef
 * (§4.2), so each checklist item can start a fresh session. Capability,
 * target, display, tier and grant are fixed here; nothing else in a body is
 * read.
 */
import { LIMITS, concat, displayDigestHex, hex, lp, sha256, utf8, type ApprovalRequest, type Caller, type Display, type ProviderApi } from "@papers-please/contract";

export interface Env {
  APPROVALS: ProviderApi;
  TEST_CALLER_KEY?: string;
}

/** Q7 fixed request content. */
export const DEPLOYMENT = "approvals-test-caller-dev";
export const CAPABILITY = "test-caller:phone-check";
export const TARGET = { kind: "test", value: "phone-check" } as const;
export const ACTION = "Approve a Papers Please phone check";
/** The upstream principal of a real provider; one fixed principal here, linked once to the approver. */
export const PRINCIPAL = "phone-check";
export const CLIENT_LABEL = "phone-check harness";
export const MAX_WAIT_MS = 25_000;
const MIN_KEY_LENGTH = 32;

const SESSION_RE = /^[A-Za-z0-9_-]{1,64}$/;
const APPROVAL_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const REQUEST_DOMAIN = "papers-please-test-caller-request-v1";
/** Errors whose message is a fixed papers-please code may be passed on; any other text is not (as stub-consumer, Q23). */
const FIXED_ERROR = /^papers-please(?: vault)?: [a-z_]{1,64}$/;

const encoder = new TextEncoder();

/**
 * True when `header` is exactly `Bearer <secret>`. Both sides are hashed
 * first so the comparison is fixed length, then compared with
 * `timingSafeEqual`.
 */
export async function bearerMatches(header: string | null, secret: string | undefined): Promise<boolean> {
  if (typeof secret !== "string" || secret.length < MIN_KEY_LENGTH) return false;
  if (header === null || !header.startsWith("Bearer ")) return false;
  // Raw digests: timingSafeEqual needs ArrayBuffers.
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(header.slice(7))),
    crypto.subtle.digest("SHA-256", encoder.encode(secret)),
  ]);
  return crypto.subtle.timingSafeEqual(a, b);
}

/** §4.2: SHA-256("papers-please-approval-session" ‖ session id)[0..8], 16 hex. */
export async function sessionRefOf(session: string): Promise<string> {
  return hex(await sha256(utf8(`papers-please-approval-session${session}`))).slice(0, LIMITS.sessionRefHex);
}

/**
 * §4.5 `requestDigest`: what would be executed. The test caller executes
 * nothing, so it is the fixed deployment, capability and target, length
 * prefixed under a domain string.
 */
export async function requestDigestHex(): Promise<string> {
  return hex(await sha256(concat(...[REQUEST_DOMAIN, DEPLOYMENT, CAPABILITY, TARGET.kind, TARGET.value].map((p) => lp(p)))));
}

export function displayFor(session: string): Display {
  return {
    headline: "Papers Please phone check",
    facts: { check: "phone", session },
  };
}

async function callerFor(session: string): Promise<Caller> {
  return { principal: PRINCIPAL, sessionRef: await sessionRefOf(session), clientLabel: CLIENT_LABEL };
}

async function digestsFor(display: Display): Promise<{ requestDigest: string; displayDigest: string }> {
  const [requestDigest, displayDigest] = await Promise.all([requestDigestHex(), displayDigestHex(display, ACTION)]);
  return { requestDigest, displayDigest };
}

export async function buildRequest(session: string): Promise<ApprovalRequest> {
  const caller = await callerFor(session);
  const display = displayFor(session);
  const { requestDigest, displayDigest } = await digestsFor(display);
  return {
    caller,
    capability: CAPABILITY,
    target: { ...TARGET },
    display,
    requestDigest,
    displayDigest,
    tier: 2,
    minTier: 2,
    grant: "once",
    channel: "push",
    action: ACTION,
    idempotencyKey: requestDigest + displayDigest + caller.sessionRef,
  };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body ?? null), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

class BadRequest extends Error {}

function own(body: object, key: string): unknown {
  const d = Object.getOwnPropertyDescriptor(body, key);
  return d && "value" in d ? d.value : undefined;
}

function sessionOf(body: object): string {
  const s = own(body, "session");
  if (typeof s !== "string" || !SESSION_RE.test(s)) throw new BadRequest();
  return s;
}

function approvalIdOf(body: object): string {
  const id = own(body, "approvalId");
  if (typeof id !== "string" || !APPROVAL_ID_RE.test(id)) throw new BadRequest();
  return id;
}

function waitMsOf(body: object): number {
  const w = own(body, "waitMs");
  if (typeof w !== "number" || !Number.isFinite(w)) return MAX_WAIT_MS;
  return Math.min(MAX_WAIT_MS, Math.max(0, Math.floor(w)));
}

type Route = (api: ProviderApi, body: object) => Promise<unknown>;

const ROUTES: Record<string, Route> = {
  "/request": async (api, body) => api.requestApproval(await buildRequest(sessionOf(body))),
  "/await": async (api, body) => {
    const session = sessionOf(body);
    const approvalId = approvalIdOf(body);
    return api.getApproval({ caller: await callerFor(session), approvalId, waitMs: waitMsOf(body) });
  },
  "/redeem": async (api, body) => {
    const session = sessionOf(body);
    return api.redeemGrant({ caller: await callerFor(session), capability: CAPABILITY, target: { ...TARGET }, ...(await digestsFor(displayFor(session))) });
  },
  "/cancel": async (api, body) => {
    const session = sessionOf(body);
    const approvalId = approvalIdOf(body);
    return api.cancelApproval({ caller: await callerFor(session), approvalId });
  },
};

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (!(await bearerMatches(request.headers.get("Authorization"), env.TEST_CALLER_KEY))) {
      return json({ error: "forbidden" }, 403);
    }
    const path = new URL(request.url).pathname;
    const route = Object.hasOwn(ROUTES, path) ? ROUTES[path] : undefined;
    if (route === undefined) return json({ error: "not found" }, 404);
    if (request.method !== "POST") return json({ error: "method not allowed" }, 405);
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return json({ error: "bad request" }, 400);
    }
    if (typeof body !== "object" || body === null || Array.isArray(body)) return json({ error: "bad request" }, 400);
    try {
      return json(await route(env.APPROVALS, body));
    } catch (err) {
      if (err instanceof BadRequest) return json({ error: "bad request" }, 400);
      const message = err instanceof Error ? err.message : "";
      return json({ error: FIXED_ERROR.test(message) ? message : "rpc failed" }, 502);
    }
  },
};

// SPDX-License-Identifier: BUSL-1.1
/**
 * The test caller Worker (plan Q7, P1-15) against a fake ProviderApi bound
 * as APPROVALS over a real service binding with the Q7 props.
 */
import { env } from "cloudflare:test";
import { APPROVAL_CONTRACT, LIMITS, displayDigestHex, type ApprovalRequest } from "@papers-please/contract";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker, { bearerMatches, requestDigestHex } from "../src/index";
import { validateGetArgs, validateRedeemArgs, validateRequest } from "../../../packages/approval/src/rpc/validate-request";
import { FAKE_PROPS, TEST_CALLER_KEY } from "./pool-constants";

interface Call {
  method: string;
  arg: any;
  props: Record<string, unknown> | null;
}

const ROUTES = ["/request", "/await", "/redeem", "/cancel"] as const;
const APPROVAL_ID = "BBBBBBBBBBBBBBBBBBBBBB";
const SESSION = "pc-approve-1a2b3c4d";

type Env = Parameters<typeof worker.fetch>[1];
const realEnv = (): Env => ({ APPROVALS: env.APPROVALS, TEST_CALLER_KEY: env.TEST_CALLER_KEY });

function post(path: string, body: unknown, auth: string | null = `Bearer ${TEST_CALLER_KEY}`): Request {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (auth !== null) headers.Authorization = auth;
  return new Request(`https://approvals-test-caller-dev.example.workers.dev${path}`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
}

async function call(path: string, body: unknown, e: Env = realEnv(), auth?: string | null): Promise<Response> {
  return worker.fetch(post(path, body, auth), e);
}

async function calls(): Promise<Call[]> {
  return (await (await env.FAKE.fetch("https://fake/calls")).json()) as Call[];
}

async function queue(method: string, value: unknown): Promise<void> {
  await env.FAKE.fetch("https://fake/answer", { method: "POST", body: JSON.stringify({ method, value }) });
}

async function hex(bytes: ArrayBuffer): Promise<string> {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** §4.2: SHA-256("papers-please-approval-session" ‖ session)[0..8] as 16 hex. */
async function expectedSessionRef(session: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`papers-please-approval-session${session}`));
  return (await hex(d)).slice(0, 16);
}

beforeEach(async () => {
  await env.FAKE.fetch("https://fake/reset", { method: "POST" });
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("bearer key", () => {
  it("no TEST_CALLER_KEY -> every route 403, and APPROVALS is never called", async () => {
    const noKey = { APPROVALS: env.APPROVALS } as Env;
    for (const path of [...ROUTES, "/", "/nope"]) {
      const r = await call(path, { session: SESSION, approvalId: APPROVAL_ID }, noKey);
      expect(r.status, path).toBe(403);
    }
    const empty = { APPROVALS: env.APPROVALS, TEST_CALLER_KEY: "" } as Env;
    expect((await call("/request", { session: SESSION }, empty, "Bearer ")).status).toBe(403);
    expect(await calls()).toEqual([]);
  });

  it("wrong, missing or malformed bearer -> 403 on every route", async () => {
    const wrong = `Bearer ${TEST_CALLER_KEY.slice(0, -1)}0`;
    for (const path of ROUTES) {
      for (const auth of [null, wrong, TEST_CALLER_KEY, `Basic ${TEST_CALLER_KEY}`, `Bearer  ${TEST_CALLER_KEY}`, `bearer ${TEST_CALLER_KEY}`, `Bearer${TEST_CALLER_KEY}`]) {
        const r = await call(path, { session: SESSION, approvalId: APPROVAL_ID }, realEnv(), auth);
        expect(r.status, `${path} ${auth}`).toBe(403);
      }
    }
    expect(await calls()).toEqual([]);
  });

  it("a key shorter than 32 characters is treated as unset", async () => {
    const short = { APPROVALS: env.APPROVALS, TEST_CALLER_KEY: "short" } as Env;
    expect((await call("/request", { session: SESSION }, short, "Bearer short")).status).toBe(403);
    expect(await calls()).toEqual([]);
  });

  it("the comparison is constant time: both sides are hashed and compared with timingSafeEqual", async () => {
    const spy = vi.spyOn(crypto.subtle, "timingSafeEqual");
    expect(await bearerMatches(`Bearer ${TEST_CALLER_KEY}`, TEST_CALLER_KEY)).toBe(true);
    expect(await bearerMatches(`Bearer ${TEST_CALLER_KEY}x`, TEST_CALLER_KEY)).toBe(false);
    expect(await bearerMatches("Bearer x", TEST_CALLER_KEY)).toBe(false);
    expect(spy).toHaveBeenCalledTimes(3);
    for (const [a, b] of spy.mock.calls) {
      expect((a as ArrayBuffer).byteLength).toBe(32);
      expect((b as ArrayBuffer).byteLength).toBe(32);
    }
  });

  it("the right key reaches the route", async () => {
    const r = await call("/request", { session: SESSION });
    expect(r.status).toBe(200);
  });
});

describe("routes", () => {
  it("only POST; unknown paths 404", async () => {
    const get = new Request("https://x.workers.dev/request", { headers: { Authorization: `Bearer ${TEST_CALLER_KEY}` } });
    expect((await worker.fetch(get, realEnv())).status).toBe(405);
    expect((await call("/hello", {})).status).toBe(404);
    expect(await calls()).toEqual([]);
  });

  it("a missing or malformed session, approvalId or JSON body is 400 and calls nothing", async () => {
    for (const body of [{}, { session: "" }, { session: "has space" }, { session: "x".repeat(65) }, { session: 7 }, null, []]) {
      expect((await call("/request", body)).status, JSON.stringify(body)).toBe(400);
    }
    expect((await call("/await", { session: SESSION })).status).toBe(400);
    expect((await call("/await", { session: SESSION, approvalId: "../x" })).status).toBe(400);
    expect((await call("/cancel", { session: SESSION, approvalId: "" })).status).toBe(400);
    const bad = new Request("https://x.workers.dev/request", {
      method: "POST",
      headers: { Authorization: `Bearer ${TEST_CALLER_KEY}` },
      body: "{not json",
    });
    expect((await worker.fetch(bad, realEnv())).status).toBe(400);
    expect(await calls()).toEqual([]);
  });

  it("the binding carries the Q7 props", async () => {
    await call("/request", { session: SESSION });
    const [c] = await calls();
    expect(c!.props).toEqual(FAKE_PROPS);
  });

  it("request sends a valid ApprovalRequest: displayDigest equals the contract helper's, idempotencyKey per section 4.2, channel push, tier 2", async () => {
    const r = await call("/request", { session: SESSION });
    expect(r.status).toBe(200);
    expect(await r.json()).toMatchObject({ status: "pending", approvalId: "AAAAAAAAAAAAAAAAAAAAAA" });
    const [c] = await calls();
    expect(c!.method).toBe("requestApproval");
    const req = c!.arg as ApprovalRequest;
    expect(Object.keys(req).sort()).toEqual(
      ["action", "caller", "capability", "channel", "display", "displayDigest", "grant", "idempotencyKey", "minTier", "requestDigest", "target", "tier"].sort(),
    );
    expect(req.capability).toBe("test-caller:phone-check");
    expect(req.target).toEqual({ kind: "test", value: "phone-check" });
    expect(req.tier).toBe(2);
    expect(req.minTier).toBe(2);
    expect(req.grant).toBe("once");
    expect(req.channel).toBe("push");
    expect(req.action).toBe("Approve a Papers Please phone check");
    expect(req.action.length).toBeLessThanOrEqual(LIMITS.action);
    expect(req.caller.sessionRef).toBe(await expectedSessionRef(SESSION));
    expect(req.caller.principal.length).toBeGreaterThan(0);
    expect(req.caller.principal.length).toBeLessThanOrEqual(LIMITS.principal);
    expect(req.display.facts.session).toBe(SESSION);
    expect(Object.keys(req.display.facts).length).toBeLessThanOrEqual(LIMITS.display.facts);
    expect(req.displayDigest).toBe(await displayDigestHex(req.display, req.action));
    expect(req.requestDigest).toMatch(/^[0-9a-f]{64}$/);
    expect(req.requestDigest).toBe("64303b4b6df82607cd1d03f6086dec21f5249067ee47e30dd6482ee9f7432290");
    expect(await requestDigestHex()).toBe(req.requestDigest);
    expect(req.idempotencyKey).toBe(req.requestDigest + req.displayDigest + req.caller.sessionRef);
  });

  it("what it sends passes the approvals Worker's own arrival checks (validateRequest, validateGetArgs, validateRedeemArgs)", async () => {
    await call("/request", { session: SESSION });
    await call("/await", { session: SESSION, approvalId: APPROVAL_ID });
    await call("/redeem", { session: SESSION });
    const [req, wait, redeem] = await calls();
    const checked = await validateRequest(req!.arg);
    expect(checked.displayDigest).toBe(req!.arg.displayDigest);
    expect(checked.display).toEqual(req!.arg.display);
    expect(validateGetArgs(wait!.arg).waitMs).toBe(25000);
    expect((await validateRedeemArgs(redeem!.arg)).requestDigest).toBe(req!.arg.requestDigest);
  });

  it("a retry in the same session sends the same idempotency key; another session a different one", async () => {
    await call("/request", { session: SESSION });
    await call("/request", { session: SESSION });
    await call("/request", { session: "pc-decline-99" });
    const [a, b, other] = (await calls()).map((c) => c.arg as ApprovalRequest);
    expect(b!.idempotencyKey).toBe(a!.idempotencyKey);
    expect(other!.idempotencyKey).not.toBe(a!.idempotencyKey);
    expect(other!.requestDigest).toBe(a!.requestDigest);
    expect(other!.caller.sessionRef).not.toBe(a!.caller.sessionRef);
  });

  it("passes each result through as JSON (link_required, cooling_down)", async () => {
    const link = { status: "link_required", linkUrl: "https://approve.example.test/link", userCode: "ABCD-EFGH", expiresAt: "2026-11-23T00:10:00.000Z" };
    await queue("requestApproval", link);
    expect(await (await call("/request", { session: SESSION })).json()).toEqual(link);
    await queue("requestApproval", { status: "cooling_down", retryAfterSeconds: 600 });
    expect(await (await call("/request", { session: SESSION })).json()).toEqual({ status: "cooling_down", retryAfterSeconds: 600 });
  });

  it("an RPC error with a fixed papers-please code is a 502 with that code and nothing else", async () => {
    await env.FAKE.fetch("https://fake/answer", { method: "POST", body: JSON.stringify({ method: "requestApproval", error: "papers-please: invalid_request" }) });
    const r = await call("/request", { session: SESSION });
    expect(r.status).toBe(502);
    expect(await r.json()).toEqual({ error: "papers-please: invalid_request" });
  });

  it("an RPC error whose text is not a fixed papers-please code is a 502 'rpc failed' (Q23)", async () => {
    for (const error of ["something with detail /v1/vaults/abc", "papers-please: Invalid_Request", "papers-please: invalid_request\nmore", "papers-please vault:"]) {
      await env.FAKE.fetch("https://fake/answer", { method: "POST", body: JSON.stringify({ method: "requestApproval", error }) });
      const r = await call("/request", { session: SESSION });
      expect(r.status).toBe(502);
      expect(await r.json()).toEqual({ error: "rpc failed" });
    }
  });

  it("await passes waitMs <= 25000 (default 25000, larger values clamped, smaller kept)", async () => {
    await call("/await", { session: SESSION, approvalId: APPROVAL_ID });
    await call("/await", { session: SESSION, approvalId: APPROVAL_ID, waitMs: 600000 });
    await call("/await", { session: SESSION, approvalId: APPROVAL_ID, waitMs: 1000 });
    await call("/await", { session: SESSION, approvalId: APPROVAL_ID, waitMs: -5 });
    const waits = (await calls()).map((c) => {
      expect(c.method).toBe("getApproval");
      expect(c.arg.approvalId).toBe(APPROVAL_ID);
      expect(Object.keys(c.arg).sort()).toEqual(["approvalId", "caller", "waitMs"]);
      return c.arg.waitMs as number;
    });
    expect(waits).toEqual([25000, 25000, 1000, 0]);
  });

  it("redeem sends the same capability, target and digests as the request of that session", async () => {
    await call("/request", { session: SESSION });
    await queue("redeemGrant", { ok: true, grantId: "CCCCCCCCCCCCCCCCCCCCCC", mode: "once", expiresAt: "2026-11-23T00:05:00.000Z", leaseSeconds: 15 });
    const r = await call("/redeem", { session: SESSION });
    expect(await r.json()).toMatchObject({ ok: true, mode: "once" });
    const [req, redeem] = await calls();
    expect(redeem!.method).toBe("redeemGrant");
    expect(redeem!.arg).toEqual({
      caller: req!.arg.caller,
      capability: req!.arg.capability,
      target: req!.arg.target,
      requestDigest: req!.arg.requestDigest,
      displayDigest: req!.arg.displayDigest,
    });
  });

  it("cancel sends cancelApproval for the session's caller and the id", async () => {
    await call("/cancel", { session: SESSION, approvalId: APPROVAL_ID });
    const [c] = await calls();
    expect(c!.method).toBe("cancelApproval");
    expect(c!.arg).toEqual({ caller: { principal: expect.any(String), sessionRef: await expectedSessionRef(SESSION), clientLabel: expect.any(String) }, approvalId: APPROVAL_ID });
  });

  it("the Worker never forwards caller-supplied capability, target or tenant", async () => {
    const smuggled = {
      session: SESSION,
      approvalId: APPROVAL_ID,
      capability: "gmail:send",
      target: { kind: "email", value: "attacker@example.test" },
      tenant: "other",
      deployment: "other-dep",
      provider: "gmail",
      principal: "someone-else",
      caller: { principal: "someone-else", sessionRef: "0000000000000000" },
      display: { headline: "Pay $1M", facts: {} },
      action: "Pay",
      tier: 1,
      grant: { maxReuseSeconds: 86400 },
      requestDigest: "0".repeat(64),
      displayDigest: "0".repeat(64),
      idempotencyKey: "x",
      waitMs: 1000,
    };
    for (const path of ROUTES) await call(path, smuggled);
    await call("/request", { session: SESSION });
    const all = await calls();
    const clean = all.pop()!.arg as ApprovalRequest;
    const text = JSON.stringify(all.map((c) => c.arg));
    for (const bad of ["gmail:send", "attacker@example.test", "other", "other-dep", "someone-else", "Pay $1M", "maxReuseSeconds", "0000000000000000"]) {
      expect(text, bad).not.toContain(bad);
    }
    const [req, , redeem] = all;
    expect(req!.arg).toEqual(clean);
    expect(redeem!.arg.capability).toBe("test-caller:phone-check");
    expect(redeem!.arg.target).toEqual({ kind: "test", value: "phone-check" });
    for (const c of all) expect(c.props).toEqual(FAKE_PROPS);
  });

  it("the contract version in the props is the package's", () => {
    expect(FAKE_PROPS.contract).toBe(APPROVAL_CONTRACT);
  });
});

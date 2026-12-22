// SPDX-License-Identifier: BUSL-1.1
/**
 * P6: `POST /device/v1/approvals/sign` in the approvals Worker's DeviceApi
 * (plan SB7, SB8; card D13, D14). The D15 pipeline runs in workerd with the
 * real contract verifier and fake object ports, as in handler.test.ts (whose
 * helpers are copied here: a test file cannot import another).
 */
import { env } from "cloudflare:test";
import {
  b64Encode,
  b64urlEncode,
  contentDigestOf,
  deviceIdOf,
  P256_ORDER,
  REQUEST_MAX,
  SIGN_REQUEST_MAX,
  signatureBase,
  signatureParams,
  utf8,
  type TenantConfig,
} from "@papers-please/contract";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  DEVICE_HANDLER_TENANT_METHODS,
  DEVICE_HANDLER_USER_METHODS,
  handleDevice,
  type DeviceHandlerDeps,
  type DeviceTenantPort,
  type DeviceUserPort,
} from "../../src/device/handler";
import type { Env } from "../../src/env";
import { DEFAULT_POLICY } from "../../src/tenant/policy";

// A test device client: WebCrypto keys, low-S signatures (PROTOCOL 9)

const HOST = "approve-acme.example.test";
const NOW = Date.UTC(2026, 10, 24, 9, 0, 0);
const NOW_S = Math.floor(NOW / 1000);
const OWNER = "AAAAAAAAAAAAAAAAAAAAAA";
const APPROVAL_ID = "s4sjL-9Cycp7mqG-tLJbtQ";

interface Key {
  deviceId: string;
  publicKey: string;
  point: Uint8Array;
  privateKey: CryptoKey;
}

async function newKey(): Promise<Key> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point), point, privateKey: kp.privateKey };
}

function bigOf(b: Uint8Array): bigint {
  let n = 0n;
  for (const x of b) n = (n << 8n) | BigInt(x);
  return n;
}

function bytesOf(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

let nonceCounter = 0;
function newNonce(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[0] = nonceCounter++ & 0xff;
  return b64urlEncode(b);
}

interface SignOpts {
  authority?: string;
  path?: string;
  created?: number;
  nonce?: string;
  keyid?: string;
}

/** The three signature headers for `body` on `path`, signed by `key` (low-S). */
async function sign(key: Key, body: string, o: SignOpts = {}): Promise<Record<string, string>> {
  const digest = await contentDigestOf(utf8(body));
  const params = signatureParams(o.created ?? NOW_S, o.nonce ?? newNonce(), o.keyid ?? key.deviceId);
  const base = signatureBase("POST", o.authority ?? HOST, o.path ?? "/device/v1/approvals/get", digest, params);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, utf8(base)));
  let s = bigOf(raw.subarray(32));
  if (s > (P256_ORDER - 1n) / 2n) s = P256_ORDER - s;
  const sig = new Uint8Array(64);
  sig.set(raw.subarray(0, 32), 0);
  sig.set(bytesOf(s), 32);
  return { "content-digest": digest, "signature-input": `pp=${params}`, signature: `pp=:${b64Encode(sig)}:` };
}

let ipCounter = 0;
interface ReqOpts {
  host?: string;
  method?: string;
  headers?: Record<string, string>;
  ip?: string;
  query?: string;
}

function req(path: string, body: string | Uint8Array | null, o: ReqOpts = {}): Request {
  const headers = new Headers({ "content-type": "application/json", ...(o.headers ?? {}) });
  headers.set("CF-Connecting-IP", o.ip ?? `198.51.100.${(ipCounter++ % 250) + 1}`);
  const method = o.method ?? "POST";
  return new Request(`https://${o.host ?? HOST}${path}${o.query ?? ""}`, { method, headers, body: method === "GET" || method === "HEAD" ? null : body });
}

async function signedReq(key: Key, path: string, body: string, o: SignOpts & ReqOpts = {}): Promise<Request> {
  return req(path, body, { ...o, headers: { ...(await sign(key, body, { path, ...o })), ...(o.headers ?? {}) } });
}

// ---------------------------------------------------------------------------
// Fake objects

interface Calls {
  tenant: { method: string; args: unknown[] }[];
  user: { method: string; who: string; args: unknown[] }[];
}

interface World {
  calls: Calls;
  devices: Map<string, unknown>;
  tenant: Partial<Record<keyof DeviceTenantPort, (...a: unknown[]) => Promise<unknown>>>;
  user: Partial<Record<keyof DeviceUserPort, (...a: unknown[]) => Promise<unknown>>>;
  limited: string[];
  limitOk: boolean;
  tenantFor?: (host: string) => TenantConfig | null;
}

function activeDevice(key: Key, o: Record<string, unknown> = {}): unknown {
  return { status: "active", userId: OWNER, publicKey: key.publicKey, expiresAt: null, expired: false, ...o };
}

const OWNER_ROW = {
  userId: OWNER,
  email: "owner@example.test",
  role: "user",
  status: "active",
  createdAt: NOW - 1000,
  lastSeenAt: NOW - 1000,
  identityLastSeen: NOW - 1000,
  enrolled: true,
  credentialCount: 1,
};

function newWorld(): World {
  const w: World = {
    calls: { tenant: [], user: [] },
    devices: new Map(),
    tenant: {},
    user: {},
    limited: [],
    limitOk: true,
  };
  return w;
}

function depsOf(w: World): Partial<DeviceHandlerDeps> {
  const tenantPort = (slug: string): DeviceTenantPort => {
    const out: Record<string, (...a: unknown[]) => Promise<unknown>> = {};
    for (const m of DEVICE_HANDLER_TENANT_METHODS) {
      out[m] = async (...a: unknown[]) => {
        w.calls.tenant.push({ method: m, args: [slug, ...a] });
        const f = w.tenant[m];
        if (f !== undefined) return f(...a);
        if (m === "lookupDevice") return w.devices.get(a[0] as string) ?? null;
        if (m === "currentPolicy") return structuredClone(DEFAULT_POLICY);
        if (m === "getUser") return a[0] === OWNER ? { ...OWNER_ROW } : null;
        throw new Error(`unexpected tenant call ${m}`);
      };
    }
    return out as unknown as DeviceTenantPort;
  };
  const userPort = (slug: string, userId: string): DeviceUserPort => {
    const out: Record<string, (...a: unknown[]) => Promise<unknown>> = {};
    for (const m of DEVICE_HANDLER_USER_METHODS) {
      out[m] = async (...a: unknown[]) => {
        w.calls.user.push({ method: m, who: `${slug}/${userId}`, args: a });
        const f = w.user[m];
        if (f !== undefined) return f(...a);
        throw new Error(`unexpected user call ${m}`);
      };
    }
    return out as unknown as DeviceUserPort;
  };
  return { tenantDo: tenantPort, userDo: userPort, ...(w.tenantFor !== undefined ? { tenantByHost: w.tenantFor } : {}) };
}

function envOf(w: World, overrides: Partial<Env> = {}): Env {
  const limiter = {
    limit: async ({ key }: { key: string }) => {
      w.limited.push(key);
      return { success: w.limitOk };
    },
  };
  return { ...(env as unknown as Env), SITE_RATE_LIMIT: limiter as unknown as RateLimit, ...overrides };
}

async function run(w: World, request: Request, overrides: Partial<Env> = {}, now = NOW): Promise<{ status: number; body: unknown; headers: Headers }> {
  const res = await handleDevice(request, envOf(w, overrides), () => now, depsOf(w));
  const text = await res.text();
  return { status: res.status, body: text === "" ? null : JSON.parse(text), headers: res.headers };
}

// ---------------------------------------------------------------------------
// Audit capture

let lines: string[] = [];
beforeEach(() => {
  lines = [];
  vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
});
afterEach(() => vi.restoreAllMocks());

function refusedLines(): Record<string, unknown>[] {
  return lines
    .filter((l) => l.startsWith("AUDIT "))
    .map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>)
    .filter((e) => e.event === "device.request-refused");
}

const SIGN_PATH = "/device/v1/approvals/sign";
const DIGEST = "b".repeat(64);
const SIGN = { entryRef: "op://YourVault/i", publicKey: "AAAA", algorithm: "ssh-ed25519", purpose: "login", data: "AAAA", login: { binds: [] }, kept: ["as", { is: 1 }] };
const SIGN_BODY = JSON.stringify({ sign: SIGN, requestDigest: DIGEST });
const PENDING = { status: "pending", approvalId: APPROVAL_ID, action: "Sign in to a host", expiresAt: "2026-11-24T09:05:00.000Z", tier: 2, url: `https://${HOST}/r/${APPROVAL_ID}`, notified: 1 };
const DOWN = { error: "unavailable", retryAfterSeconds: 30 };

function stream(n: number): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(c) {
      for (let i = 0; i < n; i += 65_536) c.enqueue(new Uint8Array(Math.min(65_536, n - i)).fill(0x20));
      c.close();
    },
  });
}

describe("approvals/sign: routing and the body cap (SB7, SB8)", () => {
  it("the owner's object port adds createSignApproval and nothing else", () => {
    expect([...DEVICE_HANDLER_USER_METHODS].sort()).toEqual(["createDeviceApproval", "createSignApproval", "deviceCancelApproval", "deviceGetApproval"]);
  });

  it("approvals/sign is answered (an unsigned request is 401, not 404); /device/v1/sign stays the vault's (404)", async () => {
    const w = newWorld();
    const unsigned = await run(w, req(SIGN_PATH, SIGN_BODY));
    expect(unsigned).toMatchObject({ status: 401, body: { error: "unauthorized" } });
    for (const path of ["/device/v1/sign", "/device/v1/release", "/device/v1/approvals/sign/", "/device/v1/approvals/Sign"]) {
      expect(await run(newWorld(), req(path, SIGN_BODY)), path).toMatchObject({ status: 404, body: { error: "not_found" } });
    }
    expect(await run(newWorld(), req(SIGN_PATH, SIGN_BODY, { method: "GET" }))).toMatchObject({ status: 405 });
    expect(await run(newWorld(), req(SIGN_PATH, SIGN_BODY, { query: "?x" }))).toMatchObject({ status: 400 });
  });

  it("a body over SIGN_REQUEST_MAX is 413 before the rate limit or any object call; SIGN_REQUEST_MAX bytes pass the size step", async () => {
    expect(SIGN_REQUEST_MAX).toBe(1_835_008);
    const w = newWorld();
    const over = new Request(`https://${HOST}${SIGN_PATH}`, { method: "POST", headers: { "content-length": "2" }, body: stream(SIGN_REQUEST_MAX + 1), duplex: "half" } as RequestInit);
    expect(await run(w, over)).toMatchObject({ status: 413, body: { error: "too_large" } });
    expect(await run(w, req(SIGN_PATH, new Uint8Array(SIGN_REQUEST_MAX + 1).fill(0x20)))).toMatchObject({ status: 413, body: { error: "too_large" } });
    expect(w.limited).toEqual([]);
    expect(w.calls).toEqual({ tenant: [], user: [] });
    expect(refusedLines().map((e) => [e.http, e.step])).toEqual([
      [413, 4],
      [413, 4],
    ]);
    // exactly the cap reads, then the pipeline goes on (unsigned: 401 at verification)
    const atCap = await run(w, req(SIGN_PATH, new Uint8Array(SIGN_REQUEST_MAX).fill(0x20)));
    expect(atCap.status).toBe(401);
    expect(w.limited).toHaveLength(1);
  });

  it("the other targets keep REQUEST_MAX (approvals has its own APPROVALS_REQUEST_MAX, SR-D5)", async () => {
    expect(REQUEST_MAX).toBe(65_536);
    const w = newWorld();
    for (const path of ["/device/v1/approvals/get", "/device/v1/hello", "/device/v1/enrol"]) {
      expect(await run(w, req(path, new Uint8Array(REQUEST_MAX + 1).fill(0x20))), path).toMatchObject({ status: 413, body: { error: "too_large" } });
    }
    expect(w.limited).toEqual([]);
  });
});

describe("approvals/sign: dispatch and answers (SB7, PROTOCOL 13.10)", () => {
  it("reads the policy and the owner's row first and passes the raw parsed body to the owner's createSignApproval", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    w.user.createSignApproval = async () => ({ ...PENDING, extra: "dropped" });
    const nonce = newNonce();
    const r = await run(w, await signedReq(key, SIGN_PATH, SIGN_BODY, { nonce }));
    expect(r).toMatchObject({ status: 200 });
    expect(r.body).toEqual(PENDING);
    expect(w.calls.tenant.map((c) => c.method).sort()).toEqual(["currentPolicy", "getUser", "lookupDevice"]);
    expect(w.calls.user.map((c) => c.method)).toEqual(["createSignApproval"]);
    const call = w.calls.user[0]!;
    expect(call.who).toBe(`acme/${OWNER}`);
    const a = call.args[0] as Record<string, unknown>;
    expect(Object.keys(a).sort()).toEqual(["approver", "approverStale", "body", "policy", "tenant", "verified"]);
    expect(a.verified).toEqual({ keyid: key.deviceId, nonce, created: NOW_S });
    expect(a.body).toEqual(JSON.parse(SIGN_BODY));
    expect(a.tenant).toEqual({ slug: "acme", host: HOST });
    expect(a.policy).toEqual(DEFAULT_POLICY);
    expect(a.approverStale).toBe(false);
    expect(refusedLines()).toEqual([]);
  });

  it("a signature over another path does not verify here (the path is signed)", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    w.user.createSignApproval = async () => PENDING;
    const r = await run(w, req(SIGN_PATH, SIGN_BODY, { headers: await sign(key, SIGN_BODY, { path: "/device/v1/approvals" }) }));
    expect(r).toMatchObject({ status: 401, body: { reason: "invalid_signature" } });
    expect(w.calls.user).toEqual([]);
  });

  it("an inactive owner is 403 and the owner's object is not called", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    w.tenant.getUser = async () => ({ ...OWNER_ROW, status: "suspended" });
    expect(await run(w, await signedReq(key, SIGN_PATH, SIGN_BODY))).toMatchObject({ status: 403, body: { error: "revoked" } });
    expect(w.calls.user).toEqual([]);
  });

  it("the owner's answers map to PROTOCOL 13.10 and 13.9: refused codes include bad_data and algorithm_not_allowed", async () => {
    const key = await newKey();
    const cases: [unknown, number, unknown][] = [
      [PENDING, 200, PENDING],
      [{ status: "not_enrolled", enrolUrl: `https://${HOST}/enrol` }, 200, { status: "not_enrolled", enrolUrl: `https://${HOST}/enrol` }],
      [{ status: "cooling_down", retryAfterSeconds: 30 }, 200, { status: "cooling_down", retryAfterSeconds: 30 }],
      [{ status: "rate_limited", retryAfterSeconds: 3600 }, 200, { status: "rate_limited", retryAfterSeconds: 3600 }],
      [{ status: "session_locked", retryAfterSeconds: 300 }, 200, { status: "session_locked", retryAfterSeconds: 300 }],
      ...(["invalid_request", "policy", "digest_mismatch", "bad_data", "algorithm_not_allowed"] as const).map((code): [unknown, number, unknown] => [{ status: "refused", code }, 200, { status: "refused", code }]),
      [{ status: "refused", code: "no_grant" }, 503, DOWN],
      [{ status: "refused", code: "key_mismatch" }, 503, DOWN],
      [{ status: "refused" }, 503, DOWN],
      [{ http: 401, reason: "invalid_signature" }, 401, { error: "unauthorized", reason: "invalid_signature" }],
      [{ http: 401, reason: "stale" }, 401, { error: "unauthorized", reason: "stale" }],
      [{ http: 403 }, 403, { error: "revoked" }],
      [{ http: 401, reason: "other" }, 503, DOWN],
      [{ status: "link_required", linkUrl: "x", userCode: "K7MX2PQR", expiresAt: "x" }, 503, DOWN],
      [{ status: "pending", approvalId: "bad id", action: "a", expiresAt: "x", tier: 2, url: "u", notified: 1 }, 503, DOWN],
      [null, 503, DOWN],
    ];
    for (const [answer, status, body] of cases) {
      const w = newWorld();
      w.devices.set(key.deviceId, activeDevice(key));
      w.user.createSignApproval = async () => answer;
      const r = await run(w, await signedReq(key, SIGN_PATH, SIGN_BODY));
      expect(r, JSON.stringify(answer)).toMatchObject({ status });
      expect(r.body, JSON.stringify(answer)).toEqual(body);
    }
    const w = newWorld();
    w.devices.set(key.deviceId, activeDevice(key));
    w.user.createSignApproval = async () => {
      throw new Error("papers-please: unavailable sign-marker");
    };
    const thrown = await run(w, await signedReq(key, SIGN_PATH, SIGN_BODY));
    expect(thrown).toMatchObject({ status: 503, body: { error: "unavailable" } });
    expect(JSON.stringify(thrown.body) + lines.join("\n")).not.toContain("sign-marker");
  });

  it("a body that is not exactly { sign: object, requestDigest: string } is 400 after verification, before any object call", async () => {
    const key = await newKey();
    const bad = [
      "{",
      "[]",
      "null",
      JSON.stringify({ sign: SIGN }),
      JSON.stringify({ requestDigest: DIGEST }),
      JSON.stringify({ sign: SIGN, requestDigest: DIGEST, more: 1 }),
      JSON.stringify({ binding: SIGN, requestDigest: DIGEST }),
      JSON.stringify({ sign: [SIGN], requestDigest: DIGEST }),
      JSON.stringify({ sign: null, requestDigest: DIGEST }),
      JSON.stringify({ sign: "x", requestDigest: DIGEST }),
      JSON.stringify({ sign: SIGN, requestDigest: 7 }),
      `{"sign":{},"sign":{},"requestDigest":"${DIGEST}"}`,
    ];
    for (const b of bad) {
      const w = newWorld();
      w.devices.set(key.deviceId, activeDevice(key));
      const r = await run(w, await signedReq(key, SIGN_PATH, b));
      expect(r, b).toMatchObject({ status: 400, body: { error: "invalid_request" } });
      expect(w.calls.user).toEqual([]);
      expect(refusedLines().at(-1)).toMatchObject({ http: 400, step: 10, code: "invalid_request", deviceRef: expect.any(String) });
    }
  });

  it("a refusal's line carries refs only: nothing from the sign body", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    w.user.createSignApproval = async () => ({ http: 403 });
    const marked = JSON.stringify({ sign: { ...SIGN, entryRef: "op://YourVault/marker-item", user: "marker-user" }, requestDigest: DIGEST });
    expect(await run(w, await signedReq(key, SIGN_PATH, marked))).toMatchObject({ status: 403 });
    expect(refusedLines()).toEqual([expect.objectContaining({ http: 403, step: 11, code: "revoked", deviceRef: expect.any(String), userRef: expect.any(String) })]);
    expect(lines.join("\n")).not.toContain(key.deviceId);
    expect(lines.join("\n")).not.toContain("marker");
  });
});

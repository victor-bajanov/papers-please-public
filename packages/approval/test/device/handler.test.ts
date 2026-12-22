// SPDX-License-Identifier: BUSL-1.1
/**
 * P4B-10: the approvals Worker's DeviceApi handler (plan D1, D13-D17, D21,
 * D44, D46-D48; PROTOCOL 9.3, 13; B3-B5, B7). The D15 pipeline runs in
 * workerd with the real contract verifier and fake object ports, so each
 * step's order and each object answer's mapping is observable.
 */
import { env } from "cloudflare:test";
import {
  APPROVALS_REQUEST_MAX,
  b64Encode,
  b64urlEncode,
  contentDigestOf,
  deviceIdOf,
  P256_ORDER,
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
  isDevicePath,
  type DeviceHandlerDeps,
  type DeviceTenantPort,
  type DeviceUserPort,
} from "../../src/device/handler";
import type { Env } from "../../src/env";
import worker from "../../src/site/worker";
import { ACCESS_HEADER } from "../support/access-jwt";
import { DEFAULT_POLICY } from "../../src/tenant/policy";

// ---------------------------------------------------------------------------
// A test device client: WebCrypto keys, low-S signatures (PROTOCOL 9)

const HOST = "approve-acme.example.test";
const BETA_HOST = "approve-beta.example.test";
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

const GET_BODY = JSON.stringify({ approvalId: APPROVAL_ID, waitMs: 0 });

// ---------------------------------------------------------------------------

describe("routing", () => {
  it("isDevicePath is true exactly for raw paths under /device/v1/", () => {
    expect(isDevicePath(`https://${HOST}/device/v1/hello`)).toBe(true);
    expect(isDevicePath(`https://${HOST}/device/v1/`)).toBe(true);
    expect(isDevicePath(`https://${HOST}/device/v1/nothing/here`)).toBe(true);
    expect(isDevicePath(`https://${HOST}/device/v1`)).toBe(false);
    expect(isDevicePath(`https://${HOST}/device/v2/hello`)).toBe(false);
    expect(isDevicePath(`https://${HOST}/devices`)).toBe(false);
    expect(isDevicePath(`https://${HOST}/Device/v1/hello`)).toBe(false);
    expect(isDevicePath(`https://${HOST}/`)).toBe(false);
  });

  it("the object ports expose only the methods the device API needs", () => {
    expect([...DEVICE_HANDLER_TENANT_METHODS].sort()).toEqual(["currentPolicy", "enrolmentStatus", "getUser", "lookupDevice", "startEnrolment"]);
    expect([...DEVICE_HANDLER_USER_METHODS].sort()).toEqual(["createDeviceApproval", "createSignApproval", "deviceCancelApproval", "deviceGetApproval"]);
  });

  it("no device route reaches the Access identity adapter, and no site route is reachable under /device/v1/", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const e = envOf(newWorld());
    const hello = await worker.fetch(req("/device/v1/hello", "{}"), e);
    expect(hello.status).toBe(200);
    expect(await hello.json()).toEqual({ contract: 3, minContract: 1, features: ["pp-v1"] });
    for (const path of ["/device/v1/devices", "/device/v1/r/x", "/device/v1/enrol/begin", "/device/v1/admin", "/device/v1/assets/app.css", "/device/v1/sw.js", "/device/v1/"]) {
      for (const method of ["GET", "POST"]) {
        const res = await worker.fetch(req(path, method === "POST" ? "{}" : null, { method, headers: { [ACCESS_HEADER]: "x.y.z" } }), e);
        expect(res.status, `${method} ${path}`).toBe(404);
        expect(await res.json()).toEqual({ error: "not_found" });
        expect(res.headers.get("cache-control")).toBe("no-store");
      }
    }
    // the Access adapter fetches its certs; it was never asked
    expect(fetchSpy).not.toHaveBeenCalled();
    // the site still answers outside /device/v1/ (an unauthenticated request gets no 2xx)
    const site = await worker.fetch(req("/devices", null, { method: "GET" }), e);
    expect(site.status).not.toBe(200);
    expect(site.headers.get("content-type") ?? "").not.toContain("application/json");
  });
});

describe("D15 steps 0 to 5", () => {
  it("an unknown host or a failed config gate is 404 before anything else", async () => {
    const w = newWorld();
    const r1 = await run(w, req("/device/v1/hello", "{}", { host: "approve-ghost.example.test" }));
    expect(r1).toMatchObject({ status: 404, body: { error: "not_found" } });
    const r2 = await run(w, req("/device/v1/hello", "{}"), { TENANTS: "not json" });
    expect(r2).toMatchObject({ status: 404, body: { error: "not_found" } });
    const r3 = await run(w, req("/device/v1/hello", "{}"), { DEVICE_SERVER_KEYS: "{bad" });
    expect(r3.status).toBe(404);
    expect(w.limited).toEqual([]);
  });

  it("a non-canonical TENANTS host refuses every device request with 404 and one config.invalid line", async () => {
    for (const bad of ["approve-acme.example.test:8443", "Approve-Acme.example.test", "approve-acme.example.test.", " approve-acme.example.test"]) {
      const w = newWorld();
      w.tenantFor = () => ({ tenant: "acme", host: bad, identity: { kind: "access" } }) as unknown as TenantConfig;
      lines = [];
      const key = await newKey();
      w.devices.set(key.deviceId, activeDevice(key));
      for (const path of ["/device/v1/hello", "/device/v1/approvals/get", "/device/v1/enrol"]) {
        const r = await run(w, await signedReq(key, path, GET_BODY, { authority: bad }));
        expect(r, `${bad} ${path}`).toMatchObject({ status: 404, body: { error: "not_found" } });
      }
      const invalid = lines.filter((l) => l.includes('"config.invalid"'));
      // each bad host is new to this isolate: exactly one line for its three requests
      expect(invalid.length, bad).toBe(1);
      expect(lines.join("\n")).not.toContain(bad.trim());
      expect(w.calls.tenant).toEqual([]);
      expect(w.limited).toEqual([]);
    }
    // the first bad host of this isolate wrote exactly one line
    const w = newWorld();
    w.tenantFor = () => ({ tenant: "acme", host: "fresh-bad.example.test:1", identity: { kind: "access" } }) as unknown as TenantConfig;
    lines = [];
    await run(w, req("/device/v1/hello", "{}"));
    await run(w, req("/device/v1/hello", "{}"));
    expect(lines.filter((l) => l.includes('"config.invalid"'))).toHaveLength(1);
  });

  it("the accepted and refused request targets of wire/errors.json behave as listed, and release is 404 here", async () => {
    const w = newWorld();
    for (const t of ["/device/v1//approvals", "/device/v1/%61pprovals", "/device/v1/approvals/", "/device/v1/Approvals", "/device/v1/release", "/device/v1/hello/", "/device/v1/enrol/status/x"]) {
      const r = await run(w, req(t, "{}"));
      expect(r, t).toMatchObject({ status: 404, body: { error: "not_found" } });
    }
    expect(w.limited).toEqual([]);
  });

  it("another method on a target is 405 with Allow: POST; on an unknown target it is 404", async () => {
    const w = newWorld();
    for (const method of ["GET", "PUT", "DELETE", "PATCH", "HEAD"]) {
      const r = await handleDevice(req("/device/v1/approvals/get", "{}", { method }), envOf(w), () => NOW, depsOf(w));
      expect(r.status, method).toBe(405);
      expect(r.headers.get("allow")).toBe("POST");
      if (method !== "HEAD") expect(await r.json()).toEqual({ error: "method_not_allowed" });
    }
    expect((await run(w, req("/device/v1/nope", null, { method: "GET" }))).status).toBe(404);
    // 405 comes before the query check
    expect((await run(w, req("/device/v1/hello", null, { method: "GET", query: "?x" }))).status).toBe(405);
  });

  it("any ? after the origin is 400 invalid_request before the body is read", async () => {
    const w = newWorld();
    for (const q of ["?", "?a=1", "??"]) {
      const r = await run(w, req("/device/v1/hello", "x".repeat(70_000), { query: q }));
      expect(r, q).toMatchObject({ status: 400, body: { error: "invalid_request" } });
    }
    expect(w.limited).toEqual([]);
  });

  it("a body of 65 537 bytes is 413 whatever Content-Length says, and 65 536 bytes passes the size step", async () => {
    const w = newWorld();
    const big = new Uint8Array(65_537).fill(0x20);
    const stream = (n: number) =>
      new ReadableStream<Uint8Array>({
        start(c) {
          for (let i = 0; i < n; i += 4096) c.enqueue(new Uint8Array(Math.min(4096, n - i)).fill(0x20));
          c.close();
        },
      });
    expect(await run(w, req("/device/v1/hello", big))).toMatchObject({ status: 413, body: { error: "too_large" } });
    const lying = new Request(`https://${HOST}/device/v1/hello`, { method: "POST", headers: { "content-length": "2" }, body: stream(65_537), duplex: "half" } as RequestInit);
    expect(await run(w, lying)).toMatchObject({ status: 413, body: { error: "too_large" } });
    // approvals' own cap is APPROVALS_REQUEST_MAX (SR-D5); approvals/get keeps 65 536
    const unsized = new Request(`https://${HOST}/device/v1/approvals/get`, { method: "POST", body: stream(200_000), duplex: "half" } as RequestInit);
    expect(await run(w, unsized)).toMatchObject({ status: 413, body: { error: "too_large" } });
    expect(w.limited).toEqual([]);
    const ok = await run(w, req("/device/v1/hello", new Uint8Array(65_536).fill(0x20)));
    expect(ok.status).toBe(200);
    expect(w.limited).toHaveLength(1);
  });

  it("the rate limit applies before key lookup, keyed device:<client address>, and answers 429 with retryAfterSeconds 60", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    w.limitOk = false;
    const r = await run(w, await signedReq(key, "/device/v1/approvals/get", GET_BODY, { ip: "203.0.113.7" }));
    expect(r).toMatchObject({ status: 429, body: { error: "rate_limited", retryAfterSeconds: 60 } });
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(w.limited).toEqual(["device:ip4:203.0.113.7"]);
    expect(w.calls.tenant).toEqual([]);
    // hello is limited too, and an IPv6 client by its /64
    await run(w, req("/device/v1/hello", "{}", { ip: "2001:db8:1:2:aaaa::1" }));
    expect(w.limited[1]).toBe("device:ip6:2001:db8:1:2::/64");
    // a limiter that throws refuses
    const w2 = newWorld();
    const throwing = { limit: async () => { throw new Error("down"); } } as unknown as RateLimit;
    const r2 = await run(w2, req("/device/v1/hello", "{}"), { SITE_RATE_LIMIT: throwing });
    expect(r2.status).toBe(429);
  });

  it("each of the three signature headers is capped at 4 096 characters (400) before any key lookup", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    for (const name of ["content-digest", "signature-input", "signature"]) {
      const r = await run(w, await signedReq(key, "/device/v1/approvals/get", GET_BODY, { headers: { [name]: "a".repeat(4097) } }));
      expect(r, name).toMatchObject({ status: 400, body: { error: "invalid_request" } });
    }
    expect(w.calls.tenant).toEqual([]);
    // 4 096 is not refused by the cap (it fails verification instead)
    const r = await run(w, await signedReq(key, "/device/v1/approvals/get", GET_BODY, { headers: { signature: "a".repeat(4096) } }));
    expect(r).toMatchObject({ status: 401, body: { error: "unauthorized", reason: "invalid_signature" } });
  });
});

describe("hello (D21)", () => {
  it("SR-D5: approvals accepts a body up to APPROVALS_REQUEST_MAX; every other target but approvals/sign keeps 65 536", async () => {
    const w = newWorld();
    const over = (path: string, n: number) => run(w, req(path, new Uint8Array(n).fill(0x20)));
    expect(APPROVALS_REQUEST_MAX).toBe(1_835_008);
    expect((await over("/device/v1/approvals", APPROVALS_REQUEST_MAX + 1)).status).toBe(413);
    // at the cap the size step passes: the request goes on to the signature (401 here, unsigned)
    expect((await over("/device/v1/approvals", APPROVALS_REQUEST_MAX)).status).toBe(401);
    for (const path of ["/device/v1/hello", "/device/v1/enrol", "/device/v1/enrol/status", "/device/v1/approvals/get", "/device/v1/approvals/cancel"]) {
      expect((await over(path, 65_537)).status, path).toBe(413);
      expect((await over(path, 65_536)).status, path).not.toBe(413);
    }
  });

  it("hello answers contract 3, minContract 1, features [pp-v1] when served (NM12, SR-D3: revision 3 accepts revision-1 and -2 clients)", async () => {
    const w = newWorld();
    const r = await run(w, req("/device/v1/hello", "{}"));
    expect(r.status).toBe(200);
    expect(r.body).toStrictEqual({ contract: 3, minContract: 1, features: ["pp-v1"] });
    // a revision-1 or -2 pp's enrol check (minContract <= n <= contract) still accepts it
    const { contract, minContract } = r.body as { contract: number; minContract: number };
    expect(minContract <= 1 && 1 <= contract).toBe(true);
    expect(minContract <= 2 && 2 <= contract).toBe(true);
  });

  it("hello is unsigned and lists pp-v1 only for a served tenant", async () => {
    const w = newWorld();
    const acme = await run(w, req("/device/v1/hello", "{}"));
    expect(acme).toMatchObject({ status: 200, body: { contract: 3, minContract: 1, features: ["pp-v1"] } });
    // beta: VERIFIERS serves it, DEVICE_SERVER_KEYS does not name it
    expect((await run(w, req("/device/v1/hello", "{}", { host: BETA_HOST }))).body).toEqual({ contract: 3, minContract: 1, features: [] });
    // acme with no verifier serving it
    const noVerifier = await run(w, req("/device/v1/hello", "{}"), { VERIFIERS: JSON.stringify({ "vault-beta": { tenants: ["beta"] } }) });
    expect(noVerifier.body).toEqual({ contract: 3, minContract: 1, features: [] });
    // signature headers (even garbage or oversized) and the body are ignored
    const garbage = await run(w, req("/device/v1/hello", "not json at all", { headers: { signature: "x".repeat(5000), "signature-input": "nope", "content-digest": "nope" } }));
    expect(garbage).toMatchObject({ status: 200, body: { features: ["pp-v1"] } });
    expect(w.calls.tenant).toEqual([]);
    expect(refusedLines()).toEqual([]);
  });
});

describe("a tenant that serves no pp (D53)", () => {
  const SIGNED = ["/device/v1/enrol", "/device/v1/enrol/status", "/device/v1/approvals", "/device/v1/approvals/get", "/device/v1/approvals/cancel"];

  it("a tenant that serves no pp answers 404 on every signed target and asks no object", async () => {
    const key = await newKey();
    const enrolText = JSON.stringify({ publicKey: key.publicKey, name: "build-box", assurance: "tpm", platform: "linux" });
    for (const [cause, overrides, host] of [
      ["no server key (beta)", {}, BETA_HOST],
      ["no server key (acme, '{}')", { DEVICE_SERVER_KEYS: "{}" }, HOST],
      ["no verifier serves acme", { VERIFIERS: JSON.stringify({ "vault-beta": { tenants: ["beta"] } }) }, HOST],
    ] as const) {
      const w = newWorld();
      w.devices.set(key.deviceId, activeDevice(key));
      lines = [];
      for (const path of SIGNED) {
        const body = path === "/device/v1/enrol" ? enrolText : path === "/device/v1/enrol/status" ? "{}" : GET_BODY;
        const r = await run(w, await signedReq(key, path, body, { path, host, authority: host }), overrides);
        expect(r, `${cause} ${path}`).toMatchObject({ status: 404, body: { error: "not_found" } });
      }
      expect(w.calls.tenant, cause).toEqual([]);
      expect(w.calls.user, cause).toEqual([]);
      // decided before the body is read and before the rate limit
      expect(w.limited, cause).toEqual([]);
      const got = refusedLines();
      expect(got.map((e) => [e.http, e.code, e.step]), cause).toEqual(SIGNED.map(() => [404, "not_found", 1]));
      // hello still answers, with no features
      expect((await run(w, req("/device/v1/hello", "{}", { host }), overrides)).body).toEqual({ contract: 3, minContract: 1, features: [] });
    }
  });
});

describe("verification (PROTOCOL 9.3, 13.9)", () => {
  it("each 9.3 failure maps to its HTTP status and reason", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    const path = "/device/v1/approvals/get";
    const good = await sign(key, GET_BODY, { path });
    const cases: [string, Request, number, unknown][] = [
      ["missing content-digest", req(path, GET_BODY, { headers: { "signature-input": good["signature-input"]!, signature: good.signature! } }), 401, "invalid_signature"],
      ["missing signature", req(path, GET_BODY, { headers: { "content-digest": good["content-digest"]!, "signature-input": good["signature-input"]! } }), 401, "invalid_signature"],
      ["bad signature-input", req(path, GET_BODY, { headers: { ...good, "signature-input": good["signature-input"]!.replace("ecdsa", "rsa") } }), 401, "invalid_signature"],
      ["stale (61 s old)", await signedReq(key, path, GET_BODY, { created: NOW_S - 61 }), 401, "stale"],
      ["stale (61 s ahead)", await signedReq(key, path, GET_BODY, { created: NOW_S + 61 }), 401, "stale"],
      ["unknown key", await signedReq(await newKey(), path, GET_BODY), 401, "unknown_device"],
      ["body tampered", req(path, GET_BODY.replace("0", "1"), { headers: good }), 401, "invalid_signature"],
      ["path tampered", req("/device/v1/approvals/cancel", GET_BODY, { headers: good }), 401, "invalid_signature"],
      ["signed by another key", await signedReq(await newKey(), path, GET_BODY, { keyid: key.deviceId }), 401, "invalid_signature"],
    ];
    for (const [name, r, status, reason] of cases) {
      const res = await run(w, r);
      expect(res, name).toMatchObject({ status, body: { error: "unauthorized", reason } });
    }
    expect(w.calls.user).toEqual([]);
  });

  it("a request signed for another tenant's authority is refused", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    // signed for beta, sent to acme
    const r = await run(w, await signedReq(key, "/device/v1/approvals/get", GET_BODY, { authority: BETA_HOST }));
    expect(r).toMatchObject({ status: 401, body: { error: "unauthorized", reason: "invalid_signature" } });
    // signed for acme with an explicit :443
    const r2 = await run(w, await signedReq(key, "/device/v1/approvals/get", GET_BODY, { authority: `${HOST}:443` }));
    expect(r2.status).toBe(401);
    // the Host header never selects the authority
    const r3 = await run(w, await signedReq(key, "/device/v1/approvals/get", GET_BODY, { authority: BETA_HOST, headers: { host: BETA_HOST } }));
    expect(r3.status).toBe(401);
    expect(w.calls.user).toEqual([]);
  });

  it("a lookup that throws or answers garbage is 503 unavailable, never unknown_device", async () => {
    const key = await newKey();
    for (const bad of [
      async () => {
        throw new Error("object down");
      },
      async () => ({ status: "active", userId: OWNER, publicKey: 12, expiresAt: null, expired: false }),
      async () => ({ status: "weird" }),
      async () => "nope",
    ]) {
      const w = newWorld();
      w.tenant.lookupDevice = bad;
      const r = await run(w, await signedReq(key, "/device/v1/approvals/get", GET_BODY));
      expect(r).toMatchObject({ status: 503, body: { error: "unavailable" } });
      expect(w.calls.user).toEqual([]);
    }
  });

  it("a device-index row whose key does not hash to the keyid is 503 unavailable on approvals, approvals/get and approvals/cancel, and asks no user object", async () => {
    const key = await newKey();
    const other = await newKey();
    for (const status of ["active", "revoked", "pending-claim"] as const) {
      const w = newWorld();
      // the row under key's id holds another key: a damaged row, never an unknown device
      w.devices.set(key.deviceId, activeDevice(other, { status, ...(status === "pending-claim" ? { userId: null } : {}) }));
      for (const path of ["/device/v1/approvals", "/device/v1/approvals/get", "/device/v1/approvals/cancel", "/device/v1/enrol/status"]) {
        const r = await run(w, await signedReq(other, path, GET_BODY, { keyid: key.deviceId }));
        expect(r, `${status} ${path}`).toMatchObject({ status: 503, body: { error: "unavailable" } });
      }
      expect(w.calls.user).toEqual([]);
      expect(w.calls.tenant.map((c) => c.method).every((m) => m === "lookupDevice")).toBe(true);
    }
  });

  it("a revoked row with a malformed userId is 503 unavailable", async () => {
    const key = await newKey();
    for (const userId of ["", "short", "AAAAAAAAAAAAAAAAAAAAA!", null, 7]) {
      const w = newWorld();
      w.devices.set(key.deviceId, activeDevice(key, { status: "revoked", userId }));
      for (const path of ["/device/v1/approvals/get", "/device/v1/enrol/status"]) {
        const r = await run(w, await signedReq(key, path, path.endsWith("status") ? "{}" : GET_BODY));
        expect(r, `${JSON.stringify(userId)} ${path}`).toMatchObject({ status: 503, body: { error: "unavailable" } });
      }
      expect(w.calls.user).toEqual([]);
    }
    // a well-formed revoked row is still 403
    const w = newWorld();
    w.devices.set(key.deviceId, activeDevice(key, { status: "revoked" }));
    expect((await run(w, await signedReq(key, "/device/v1/approvals/get", GET_BODY))).status).toBe(403);
  });

  it("a revoked or expired device is 403 revoked once its signature verifies; a pending key reaches no approvals target", async () => {
    const key = await newKey();
    for (const [dev, status, body] of [
      [activeDevice(key, { status: "revoked" }), 403, { error: "revoked" }],
      [activeDevice(key, { expired: true, expiresAt: NOW - 1 }), 403, { error: "revoked" }],
      [activeDevice(key, { status: "pending-claim", userId: null }), 401, { error: "unauthorized", reason: "unknown_device" }],
      [activeDevice(key, { userId: null }), 503, { error: "unavailable" }],
    ] as const) {
      const w = newWorld();
      w.devices.set(key.deviceId, dev);
      for (const path of ["/device/v1/approvals", "/device/v1/approvals/get", "/device/v1/approvals/cancel"]) {
        const r = await run(w, await signedReq(key, path, GET_BODY));
        expect(r, `${JSON.stringify(dev)} ${path}`).toMatchObject({ status, body });
      }
      expect(w.calls.user).toEqual([]);
    }
    // a revoked key whose signature fails is a 401, not a 403
    const w = newWorld();
    w.devices.set(key.deviceId, activeDevice(key, { status: "revoked" }));
    const r = await run(w, await signedReq(key, "/device/v1/approvals/get", GET_BODY, { created: NOW_S - 120 }));
    expect(r.status).toBe(401);
  });

  it("the handler maps the owning object's replay answer to 401 invalid_signature (the real nonce store is exercised in the vectors and integration tests)", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    const seen = new Set<string>();
    w.user.deviceGetApproval = async (a) => {
      const v = (a as { verified: { keyid: string; nonce: string } }).verified;
      const k = `${v.keyid}/${v.nonce}`;
      if (seen.has(k)) return { http: 401, reason: "invalid_signature" };
      seen.add(k);
      return { status: "pending", expiresAt: "2026-11-24T09:05:00.000Z" };
    };
    const signed = await sign(key, GET_BODY);
    expect((await run(w, req("/device/v1/approvals/get", GET_BODY, { headers: signed }))).status).toBe(200);
    const again = await run(w, req("/device/v1/approvals/get", GET_BODY, { headers: signed }));
    expect(again).toMatchObject({ status: 401, body: { error: "unauthorized", reason: "invalid_signature" } });
  });

  it("a signature header repeated by the client is joined with ', ' and refused", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    const signed = await sign(key, GET_BODY);
    const headers = new Headers(signed);
    headers.append("signature", signed.signature!);
    expect(headers.get("signature")).toBe(`${signed.signature!}, ${signed.signature!}`);
    const r = new Request(`https://${HOST}/device/v1/approvals/get`, { method: "POST", headers, body: GET_BODY });
    expect(await run(w, r)).toMatchObject({ status: 401, body: { error: "unauthorized", reason: "invalid_signature" } });
    expect(w.calls.user).toEqual([]);
  });
});

describe("enrol and enrol/status", () => {
  const enrolBody = (key: Key, o: Record<string, unknown> = {}) => JSON.stringify({ publicKey: key.publicKey, name: "build-box", assurance: "tpm", platform: "linux", ...o });

  it("enrol verifies with the body's key and passes only verified values to the directory", async () => {
    const w = newWorld();
    const key = await newKey();
    const expiresAt = NOW + 600_000;
    w.tenant.startEnrolment = async () => ({ status: "pending", userCode: "K7MX2PQR", expiresAt, pollAfterSeconds: 5 });
    const body = enrolBody(key);
    const nonce = newNonce();
    const r = await run(w, await signedReq(key, "/device/v1/enrol", body, { nonce, ip: "203.0.113.9" }));
    expect(r).toMatchObject({ status: 200, body: { status: "pending", userCode: "K7MX2PQR", expiresAt: new Date(expiresAt).toISOString(), pollAfterSeconds: 5 } });
    expect(w.calls.tenant.map((c) => c.method)).toEqual(["startEnrolment"]);
    expect(w.calls.tenant[0]!.args).toEqual([
      "acme",
      { deviceId: key.deviceId, publicKey: key.publicKey, name: "build-box", assurance: "tpm", platform: "linux", keyid: key.deviceId, nonce, created: NOW_S, source: "ip4:203.0.113.9" },
    ]);
  });

  it("the handler passes the request's client key to startEnrolment", async () => {
    const key = await newKey();
    const sources: unknown[] = [];
    const limited: string[] = [];
    for (const ip of ["198.51.100.7", "::ffff:198.51.100.7", "2001:db8:1:2:3:4:5:6", "", "not-an-address"]) {
      const w = newWorld();
      w.tenant.startEnrolment = async (a: unknown) => {
        sources.push((a as Record<string, unknown>).source);
        return { status: "rate_limited", retryAfterSeconds: 30 };
      };
      const request = await signedReq(key, "/device/v1/enrol", enrolBody(key), { ip });
      if (ip === "") request.headers.delete("CF-Connecting-IP");
      expect((await run(w, request)).body).toEqual({ status: "rate_limited", retryAfterSeconds: 30 });
      limited.push(...w.limited);
    }
    // the same value as the rate-limit key's address part; no address is the shared unknown key
    expect(sources).toEqual(["ip4:198.51.100.7", "ip4:198.51.100.7", "ip6:2001:db8:1:2::/64", "ip:unknown", "ip:unknown"]);
    expect(limited).toEqual(sources.map((x) => `device:${String(x)}`));
  });

  it("enrol: keyid other than deviceId(publicKey) is 401 invalid_signature and the directory is never called", async () => {
    const w = newWorld();
    const key = await newKey();
    const other = await newKey();
    const r = await run(w, await signedReq(other, "/device/v1/enrol", enrolBody(key)));
    expect(r).toMatchObject({ status: 401, body: { error: "unauthorized", reason: "invalid_signature" } });
    expect(w.calls.tenant).toEqual([]);
  });

  it("enrol: malformed JSON, a duplicate or unknown member, a missing member or a bad publicKey is 400 before verification", async () => {
    const w = newWorld();
    const key = await newKey();
    const bodies = [
      "{",
      `{"publicKey":"${key.publicKey}","publicKey":"${key.publicKey}","name":"a","assurance":"tpm","platform":"linux"}`,
      enrolBody(key, { extra: 1 }),
      JSON.stringify({ publicKey: key.publicKey, name: "a", assurance: "tpm" }),
      enrolBody(key, { publicKey: "AAAA" }),
      enrolBody(key, { publicKey: `${key.publicKey}=` }),
      enrolBody(key, { publicKey: 7 }),
      "[]",
      "﻿" + enrolBody(key),
    ];
    for (const b of bodies) {
      // signed with no valid signature at all: the 400 comes first
      const r = await run(w, req("/device/v1/enrol", b));
      expect(r, b).toMatchObject({ status: 400, body: { error: "invalid_request" } });
    }
    const bad = new Uint8Array([0x7b, 0xff, 0x7d]);
    expect((await run(w, req("/device/v1/enrol", bad))).status).toBe(400);
    expect(w.calls.tenant).toEqual([]);
  });

  it("enrol: the directory's answers map to PROTOCOL 13.3 and its nonce results to 401", async () => {
    const key = await newKey();
    const cases: [unknown, number, unknown][] = [
      [{ status: "rate_limited", retryAfterSeconds: 600 }, 200, { status: "rate_limited", retryAfterSeconds: 60 }],
      [{ status: "refused", code: "policy" }, 200, { status: "refused", code: "policy" }],
      [{ status: "refused", code: "invalid_request" }, 200, { status: "refused", code: "invalid_request" }],
      [{ status: "nonce", reason: "replayed" }, 401, { error: "unauthorized", reason: "invalid_signature" }],
      [{ status: "nonce", reason: "full" }, 401, { error: "unauthorized", reason: "invalid_signature" }],
      [{ status: "nonce", reason: "stale" }, 401, { error: "unauthorized", reason: "stale" }],
      [{ status: "pending", userCode: "bad", expiresAt: NOW, pollAfterSeconds: 5 }, 503, { error: "unavailable" }],
      [{ status: "pending", userCode: "K7MX2PQR", expiresAt: NOW, pollAfterSeconds: 0 }, 200, { status: "pending", userCode: "K7MX2PQR", expiresAt: new Date(NOW).toISOString(), pollAfterSeconds: 1 }],
      [{ status: "refused", code: "other" }, 503, { error: "unavailable" }],
      [{ status: "what" }, 503, { error: "unavailable" }],
    ];
    for (const [answer, status, body] of cases) {
      const w = newWorld();
      w.tenant.startEnrolment = async () => answer;
      const r = await run(w, await signedReq(key, "/device/v1/enrol", enrolBody(key)));
      expect(r, JSON.stringify(answer)).toMatchObject({ status, body });
    }
    const w = newWorld();
    w.tenant.startEnrolment = async () => {
      throw new Error("papers-please: invalid_request secret-text");
    };
    const thrown = await run(w, await signedReq(key, "/device/v1/enrol", enrolBody(key)));
    expect(thrown).toMatchObject({ status: 503, body: { error: "unavailable" } });
    expect(JSON.stringify(thrown.body)).not.toContain("secret-text");
  });

  it("enrol/status verifies with the pending or enrolled key and enrolled carries the tenant's serverKey and id", async () => {
    const key = await newKey();
    const serverKeys = JSON.parse(env.DEVICE_SERVER_KEYS!) as Record<string, { serverKey: string; serverKeyId: string }>;
    for (const [dev, answer, status, body] of [
      [activeDevice(key, { status: "pending-claim", userId: null }), { status: "pending" }, 200, { status: "pending" }],
      [activeDevice(key, { status: "pending-claim", userId: null, expired: true }), { status: "expired" }, 200, { status: "expired" }],
      [activeDevice(key), { status: "enrolled" }, 200, { status: "enrolled", serverKey: serverKeys.acme!.serverKey, serverKeyId: serverKeys.acme!.serverKeyId }],
      [activeDevice(key, { status: "pending-claim", userId: null }), { status: "unknown" }, 401, { error: "unauthorized", reason: "unknown_device" }],
      [activeDevice(key, { status: "pending-claim", userId: null }), { status: "nonce", reason: "full" }, 401, { error: "unauthorized", reason: "invalid_signature" }],
      [activeDevice(key, { status: "pending-claim", userId: null }), { status: "nonce", reason: "stale" }, 401, { error: "unauthorized", reason: "stale" }],
      [activeDevice(key, { status: "revoked" }), null, 403, { error: "revoked" }],
      [activeDevice(key, { expired: true }), null, 403, { error: "revoked" }],
    ] as const) {
      const w = newWorld();
      w.devices.set(key.deviceId, dev);
      w.tenant.enrolmentStatus = async () => answer;
      const nonce = newNonce();
      const r = await run(w, await signedReq(key, "/device/v1/enrol/status", "{}", { nonce }));
      expect(r, JSON.stringify([dev, answer])).toMatchObject({ status, body });
      if (answer !== null) {
        const call = w.calls.tenant.find((c) => c.method === "enrolmentStatus");
        expect(call?.args).toEqual(["acme", { deviceId: key.deviceId, nonce, created: NOW_S }]);
      } else {
        expect(w.calls.tenant.map((c) => c.method)).toEqual(["lookupDevice"]);
      }
    }
  });

  it("an unknown key on enrol/status is 401 unknown_device", async () => {
    const key = await newKey();
    const w2 = newWorld();
    const r2 = await run(w2, await signedReq(key, "/device/v1/enrol/status", "{}"));
    expect(r2).toMatchObject({ status: 401, body: { error: "unauthorized", reason: "unknown_device" } });
    expect(w2.calls.tenant.map((c) => c.method)).toEqual(["lookupDevice"]);
  });

  it("enrol/status: a body other than {} is 400 after verification, and the directory is not asked", async () => {
    const key = await newKey();
    for (const b of ['{"a":1}', "[]", "", "{", '{} ']) {
      const w = newWorld();
      w.devices.set(key.deviceId, activeDevice(key, { status: "pending-claim", userId: null }));
      const r = await run(w, await signedReq(key, "/device/v1/enrol/status", b));
      if (b === "{} ") {
        // whitespace around the object is JSON
        expect(r.status).not.toBe(400);
        continue;
      }
      expect(r, b).toMatchObject({ status: 400, body: { error: "invalid_request" } });
      expect(w.calls.tenant.map((c) => c.method)).toEqual(["lookupDevice"]);
    }
  });
});

describe("approvals, approvals/get, approvals/cancel", () => {
  async function approvalsBody(key: Key): Promise<string> {
    return JSON.stringify({ binding: { deviceId: key.deviceId, raw: ["kept", { as: "is" }] }, requestDigest: "a".repeat(64) });
  }

  it("approvals reads the policy and the owner's directory row first and passes the raw body to the owner's object", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    const pending = { status: "pending", approvalId: APPROVAL_ID, action: "Run `x`", expiresAt: "2026-11-24T09:05:00.000Z", tier: 2, url: `https://${HOST}/r/${APPROVAL_ID}`, notified: 1 };
    w.user.createDeviceApproval = async () => ({ ...pending, extra: "dropped" });
    const body = await approvalsBody(key);
    const nonce = newNonce();
    const r = await run(w, await signedReq(key, "/device/v1/approvals", body, { nonce }));
    expect(r).toMatchObject({ status: 200 });
    expect(r.body).toEqual(pending);
    expect(w.calls.tenant.map((c) => c.method).sort()).toEqual(["currentPolicy", "getUser", "lookupDevice"]);
    expect(w.calls.user).toHaveLength(1);
    const call = w.calls.user[0]!;
    expect(call.who).toBe(`acme/${OWNER}`);
    expect(call.method).toBe("createDeviceApproval");
    const a = call.args[0] as Record<string, unknown>;
    expect(a.verified).toEqual({ keyid: key.deviceId, nonce, created: NOW_S });
    expect(a.body).toEqual(JSON.parse(body));
    expect(a.tenant).toEqual({ slug: "acme", host: HOST });
    expect(a.policy).toEqual(DEFAULT_POLICY);
    expect(a.approver).toEqual({ userId: OWNER, email: OWNER_ROW.email, role: "user", status: "active", createdAt: OWNER_ROW.createdAt, lastSeenAt: OWNER_ROW.lastSeenAt });
    expect(a.approverStale).toBe(false);
  });

  it("approvals: an inactive or missing owner is 403 and the owner's object is not called", async () => {
    const key = await newKey();
    for (const row of [{ ...OWNER_ROW, status: "suspended" }, null, { ...OWNER_ROW, userId: "BBBBBBBBBBBBBBBBBBBBBB" }]) {
      const w = newWorld();
      w.devices.set(key.deviceId, activeDevice(key));
      w.tenant.getUser = async () => row;
      const r = await run(w, await signedReq(key, "/device/v1/approvals", await approvalsBody(key)));
      expect(r, JSON.stringify(row)).toMatchObject({ status: 403, body: { error: "revoked" } });
      expect(w.calls.user).toEqual([]);
    }
    // a stale owner is passed as stale
    const w = newWorld();
    w.devices.set(key.deviceId, activeDevice(key));
    w.tenant.getUser = async () => ({ ...OWNER_ROW, identityLastSeen: NOW - 400 * 86_400_000, createdAt: NOW - 400 * 86_400_000 });
    w.user.createDeviceApproval = async () => ({ status: "refused", code: "policy" });
    await run(w, await signedReq(key, "/device/v1/approvals", await approvalsBody(key)));
    expect((w.calls.user[0]!.args[0] as { approverStale: boolean }).approverStale).toBe(true);
  });

  it("approvals: the owner's answers map to PROTOCOL 13.5 and 13.9", async () => {
    const key = await newKey();
    const cases: [unknown, number, unknown][] = [
      [{ status: "not_enrolled", enrolUrl: `https://${HOST}/enrol` }, 200, { status: "not_enrolled", enrolUrl: `https://${HOST}/enrol` }],
      [{ status: "cooling_down", retryAfterSeconds: 30 }, 200, { status: "cooling_down", retryAfterSeconds: 30 }],
      // create-time refusals carry the real wait, not the 60 s poll cap (#56); at most a day
      [{ status: "cooling_down", retryAfterSeconds: 600 }, 200, { status: "cooling_down", retryAfterSeconds: 600 }],
      [{ status: "rate_limited", retryAfterSeconds: 3600 }, 200, { status: "rate_limited", retryAfterSeconds: 3600 }],
      [{ status: "rate_limited", retryAfterSeconds: 154.2 }, 200, { status: "rate_limited", retryAfterSeconds: 155 }],
      [{ status: "rate_limited", retryAfterSeconds: 200_000 }, 200, { status: "rate_limited", retryAfterSeconds: 86_400 }],
      [{ status: "session_locked", retryAfterSeconds: 300 }, 200, { status: "session_locked", retryAfterSeconds: 300 }],
      [{ status: "refused", code: "digest_mismatch" }, 200, { status: "refused", code: "digest_mismatch" }],
      [{ status: "refused", code: "policy" }, 200, { status: "refused", code: "policy" }],
      [{ status: "refused", code: "invalid_request" }, 200, { status: "refused", code: "invalid_request" }],
      [{ http: 401, reason: "invalid_signature" }, 401, { error: "unauthorized", reason: "invalid_signature" }],
      [{ http: 401, reason: "stale" }, 401, { error: "unauthorized", reason: "stale" }],
      [{ http: 403 }, 403, { error: "revoked" }],
      [{ status: "link_required", linkUrl: "x", userCode: "K7MX2PQR", expiresAt: "x" }, 503, { error: "unavailable", retryAfterSeconds: 30 }],
      [{ status: "pending", approvalId: "bad id", action: "a", expiresAt: "x", tier: 2, url: "u", notified: 1 }, 503, { error: "unavailable", retryAfterSeconds: 30 }],
      [{ status: "cooling_down" }, 503, { error: "unavailable", retryAfterSeconds: 30 }],
      [{ http: 401, reason: "other" }, 503, { error: "unavailable", retryAfterSeconds: 30 }],
      [null, 503, { error: "unavailable", retryAfterSeconds: 30 }],
    ];
    for (const [answer, status, body] of cases) {
      const w = newWorld();
      w.devices.set(key.deviceId, activeDevice(key));
      w.user.createDeviceApproval = async () => answer;
      const r = await run(w, await signedReq(key, "/device/v1/approvals", await approvalsBody(key)));
      expect(r, JSON.stringify(answer)).toMatchObject({ status, body });
      expect(r.body).toEqual(body);
    }
    const w = newWorld();
    w.devices.set(key.deviceId, activeDevice(key));
    w.user.createDeviceApproval = async () => {
      throw new Error("papers-please: unavailable argv-marker");
    };
    const thrown = await run(w, await signedReq(key, "/device/v1/approvals", await approvalsBody(key)));
    expect(thrown).toMatchObject({ status: 503, body: { error: "unavailable" } });
    expect(JSON.stringify(thrown.body) + lines.join("\n")).not.toContain("argv-marker");
  });

  it("approvals: a body that is not exactly { binding, requestDigest } (plus an optional review, SR-D3) is 400 after verification", async () => {
    const key = await newKey();
    for (const b of ["{", "[]", '{"binding":{},"requestDigest":"x","more":1}', '{"binding":{},"requestDigest":"x","review":{},"more":1}', '{"binding":{},"review":{}}', '{"binding":{},"requestDigest":"x","review":{},"review":{}}', '{"binding":{}}', '{"binding":{},"binding":{},"requestDigest":"x"}', "null"]) {
      const w = newWorld();
      w.devices.set(key.deviceId, activeDevice(key));
      const r = await run(w, await signedReq(key, "/device/v1/approvals", b));
      expect(r, b).toMatchObject({ status: 400, body: { error: "invalid_request" } });
      expect(w.calls.user).toEqual([]);
    }
  });

  it("approvals/get: approvalId grammar and waitMs an integer 0..25 000 are checked here (400)", async () => {
    const key = await newKey();
    const bad = [
      { approvalId: "apr_TEST_0001", waitMs: 0 },
      { approvalId: APPROVAL_ID, waitMs: -1 },
      { approvalId: APPROVAL_ID, waitMs: 25_001 },
      { approvalId: APPROVAL_ID, waitMs: 1.5 },
      { approvalId: APPROVAL_ID, waitMs: "5" },
      { approvalId: APPROVAL_ID, waitMs: 1e400 },
      { approvalId: APPROVAL_ID },
      { approvalId: APPROVAL_ID, waitMs: 0, x: 1 },
    ];
    for (const b of bad) {
      const w = newWorld();
      w.devices.set(key.deviceId, activeDevice(key));
      const text = JSON.stringify(b).replace("null", "1e400");
      const r = await run(w, await signedReq(key, "/device/v1/approvals/get", text));
      expect(r, text).toMatchObject({ status: 400, body: { error: "invalid_request" } });
      expect(w.calls.user).toEqual([]);
    }
    const dup = `{"approvalId":"${APPROVAL_ID}","approvalId":"_-voY4YxIPExoiHAJ3BuHw","waitMs":25000}`;
    const w = newWorld();
    w.devices.set(key.deviceId, activeDevice(key));
    expect((await run(w, await signedReq(key, "/device/v1/approvals/get", dup))).status).toBe(400);
  });

  it("approvals/get and approvals/cancel pass the verified call and the parsed members, and map the answers", async () => {
    const key = await newKey();
    const w = newWorld();
    w.devices.set(key.deviceId, activeDevice(key));
    w.user.deviceGetApproval = async () => ({ status: "pending", expiresAt: "2026-11-24T09:05:00.000Z", junk: 1 });
    w.user.deviceCancelApproval = async () => ({ status: "cancelled" });
    const nonce = newNonce();
    const g = await run(w, await signedReq(key, "/device/v1/approvals/get", JSON.stringify({ approvalId: APPROVAL_ID, waitMs: 25_000 }), { nonce }));
    expect(g).toMatchObject({ status: 200 });
    expect(g.body).toEqual({ status: "pending", expiresAt: "2026-11-24T09:05:00.000Z" });
    expect(w.calls.user[0]).toEqual({ method: "deviceGetApproval", who: `acme/${OWNER}`, args: [{ verified: { keyid: key.deviceId, nonce, created: NOW_S }, approvalId: APPROVAL_ID, waitMs: 25_000 }] });
    const c = await run(w, await signedReq(key, "/device/v1/approvals/cancel", JSON.stringify({ approvalId: APPROVAL_ID }), { path: "/device/v1/approvals/cancel" }));
    expect(c.body).toEqual({ status: "cancelled" });
    expect((w.calls.user[1]!.args[0] as Record<string, unknown>).approvalId).toBe(APPROVAL_ID);
    expect(Object.keys(w.calls.user[1]!.args[0] as object).sort()).toEqual(["approvalId", "verified"]);
    // the policy and directory are read only for approvals
    expect(w.calls.tenant.map((x) => x.method)).toEqual(["lookupDevice", "lookupDevice"]);

    for (const [answer, status, body] of [
      [{ status: "not_found" }, 200, { status: "not_found" }],
      [{ status: "approved", expiresAt: "2026-11-24T09:05:00.000Z" }, 200, { status: "approved", expiresAt: "2026-11-24T09:05:00.000Z" }],
      [{ http: 403 }, 403, { error: "revoked" }],
      [{ http: 401, reason: "stale" }, 401, { error: "unauthorized", reason: "stale" }],
      [{ status: "weird" }, 503, { error: "unavailable", retryAfterSeconds: 30 }],
      [{ status: "pending", expiresAt: 5 }, 503, { error: "unavailable", retryAfterSeconds: 30 }],
    ] as const) {
      const w2 = newWorld();
      w2.devices.set(key.deviceId, activeDevice(key));
      w2.user.deviceGetApproval = async () => answer;
      w2.user.deviceCancelApproval = async () => answer;
      const r1 = await run(w2, await signedReq(key, "/device/v1/approvals/get", JSON.stringify({ approvalId: APPROVAL_ID, waitMs: 0 })));
      expect(r1.status, JSON.stringify(answer)).toBe(status);
      expect(r1.body).toEqual(body);
      const r2 = await run(w2, await signedReq(key, "/device/v1/approvals/cancel", JSON.stringify({ approvalId: APPROVAL_ID }), { path: "/device/v1/approvals/cancel" }));
      if (answer === null || !("expiresAt" in answer)) {
        expect(r2.status).toBe(status);
        expect(r2.body).toEqual(body);
      }
    }
  });
});

describe("body shapes before any object call (review finding 2)", () => {
  const deep = (n: number): string => "[".repeat(n) + "]".repeat(n);

  it("a body nested past the bound is 400, never 503, and no object is asked", async () => {
    const key = await newKey();
    const w = newWorld();
    w.devices.set(key.deviceId, activeDevice(key));
    const enrolText = (name: string) => `{"publicKey":"${key.publicKey}","name":${name},"assurance":"tpm","platform":"linux"}`;
    for (const name of [deep(5000), deep(17)]) {
      const r = await run(w, await signedReq(key, "/device/v1/enrol", enrolText(name), { path: "/device/v1/enrol" }));
      expect(r, `enrol depth ${name.length / 2}`).toMatchObject({ status: 400, body: { error: "invalid_request" } });
    }
    for (const binding of [`{"deviceId":"${key.deviceId}","argv":${deep(5000)}}`, `{"x":${deep(16)}}`]) {
      const text = `{"binding":${binding},"requestDigest":"${"a".repeat(64)}"}`;
      const r = await run(w, await signedReq(key, "/device/v1/approvals", text, { path: "/device/v1/approvals" }));
      expect(r, "approvals").toMatchObject({ status: 400, body: { error: "invalid_request" } });
    }
    expect(w.calls.user).toEqual([]);
    expect(w.calls.tenant.map((c) => c.method).filter((m) => m !== "lookupDevice")).toEqual([]);
    // the real binding's depth passes the bound
    w.user.createDeviceApproval = async () => ({ status: "refused", code: "invalid_request" });
    const ok = `{"binding":{"deviceId":"${key.deviceId}","context":[{"facts":[["a","b"]]}]},"requestDigest":"${"a".repeat(64)}"}`;
    expect((await run(w, await signedReq(key, "/device/v1/approvals", ok, { path: "/device/v1/approvals" }))).status).toBe(200);
  });

  it("enrol's name, assurance and platform must be strings, approvals' binding an object and requestDigest a string (400)", async () => {
    const key = await newKey();
    const w = newWorld();
    w.devices.set(key.deviceId, activeDevice(key));
    for (const o of [{ name: 7 }, { name: null }, { assurance: {} }, { platform: ["linux"] }]) {
      const text = JSON.stringify({ publicKey: key.publicKey, name: "build-box", assurance: "tpm", platform: "linux", ...o });
      const r = await run(w, await signedReq(key, "/device/v1/enrol", text, { path: "/device/v1/enrol" }));
      expect(r, JSON.stringify(o)).toMatchObject({ status: 400, body: { error: "invalid_request" } });
    }
    for (const text of [`{"binding":[],"requestDigest":"${"a".repeat(64)}"}`, `{"binding":"x","requestDigest":"a"}`, `{"binding":{},"requestDigest":5}`]) {
      const r = await run(w, await signedReq(key, "/device/v1/approvals", text, { path: "/device/v1/approvals" }));
      expect(r, text).toMatchObject({ status: 400, body: { error: "invalid_request" } });
    }
    expect(w.calls.user).toEqual([]);
  });
});

describe("audit (D34, B7)", () => {
  it("every refusal writes one device.request-refused line with its status, and deviceRef only once the key verified", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key, { status: "revoked" }));
    lines = [];
    await run(w, req("/device/v1/nope", "{}"));
    await run(w, req("/device/v1/hello", "{}", { method: "GET" }));
    await run(w, await signedReq(await newKey(), "/device/v1/approvals/get", GET_BODY));
    await run(w, await signedReq(key, "/device/v1/approvals/get", GET_BODY));
    const got = refusedLines();
    expect(got.map((e) => [e.http, e.code, e.step])).toEqual([
      [404, "not_found", 1],
      [405, "method_not_allowed", 2],
      [401, "unknown_device", 6],
      [403, "revoked", 8],
    ]);
    expect(got.map((e) => e.tenant)).toEqual(["acme", "acme", "acme", "acme"]);
    expect(got.slice(0, 3).every((e) => !("deviceRef" in e))).toBe(true);
    expect(got[3]!.deviceRef).toMatch(/^[0-9a-f]{12}$/);
    // a 200 answer writes none
    lines = [];
    await run(w, req("/device/v1/hello", "{}"));
    expect(refusedLines()).toEqual([]);
  });

  it("a missing header and a replay write different steps (the verifier's 3; the object's nonce, 9)", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    w.user.deviceGetApproval = async () => ({ http: 401, reason: "invalid_signature" });
    const good = await sign(key, GET_BODY);
    lines = [];
    await run(w, req("/device/v1/approvals/get", GET_BODY, { headers: { "signature-input": good["signature-input"]!, signature: good.signature! } }));
    await run(w, req("/device/v1/approvals/get", GET_BODY, { headers: good }));
    expect(refusedLines().map((e) => [e.http, e.code, e.step])).toEqual([
      [401, "invalid_signature", 3],
      [401, "invalid_signature", 9],
    ]);
    // and the other pipeline steps
    lines = [];
    await run(w, req("/device/v1/hello", "{}", { query: "?x" }));
    await run(w, req("/device/v1/hello", new Uint8Array(65_537)));
    await run(w, await signedReq(key, "/device/v1/approvals/get", GET_BODY, { headers: { signature: "a".repeat(4097) } }));
    await run(w, req("/device/v1/enrol", "{"));
    await run(w, await signedReq(key, "/device/v1/approvals/get", "{}"));
    await run(w, await signedReq(key, "/device/v1/approvals/get", GET_BODY, { created: NOW_S - 100 }));
    w.limitOk = false;
    await run(w, req("/device/v1/hello", "{}"));
    expect(refusedLines().map((e) => [e.http, e.step])).toEqual([
      [400, 3],
      [413, 4],
      [400, 6],
      [400, 7],
      [400, 10],
      [401, 5],
      [429, 5],
    ]);
  });

  it("no key, device id, body, header or nonce text reaches a line or an error body", async () => {
    const w = newWorld();
    const key = await newKey();
    w.devices.set(key.deviceId, activeDevice(key));
    w.user.createDeviceApproval = async () => ({ http: 403 });
    const body = JSON.stringify({ binding: { deviceId: key.deviceId, argv: ["secret-argv-marker"] }, requestDigest: "b".repeat(64) });
    const nonce = newNonce();
    lines = [];
    const outs: string[] = [];
    for (const r of [
      await signedReq(key, "/device/v1/approvals", body, { nonce }),
      await signedReq(key, "/device/v1/approvals", body, { nonce, created: NOW_S - 500 }),
      req("/device/v1/enrol", JSON.stringify({ publicKey: key.publicKey, name: "secret-name-marker", assurance: "x", platform: "y", z: 1 })),
    ]) {
      const res = await handleDevice(r, envOf(w), () => NOW, depsOf(w));
      outs.push(await res.text());
    }
    const all = lines.join("\n") + outs.join("\n");
    for (const s of [key.deviceId, key.publicKey, nonce, "secret-argv-marker", "secret-name-marker", "b".repeat(64)]) expect(all).not.toContain(s);
    expect(refusedLines()).toHaveLength(3);
  });
});

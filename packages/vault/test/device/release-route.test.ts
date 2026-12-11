// SPDX-License-Identifier: BUSL-1.1
/**
 * device/release-route.ts (phase 4b P4B-08; D2, D3, D15, D27–D30, D43, D45,
 * D46; B3, B7, B9; P3 V5). The handler runs in workerd with injected
 * dependencies: the real config loader and adapter port over test env
 * strings, a stub adapter that records every fetch, and a stub verifier.
 *
 * VB-05 (plan C6, C7, C13, N5; R5-R7): the route's `adapterFor` is the
 * adapter port, whose `ready` it awaits once after its last pre-verifier
 * check. `harness({ ready })` puts a fake namespace (test/harness) behind
 * `CONNECT`, and one shared log records `ready`, its settling, the verify
 * and every fetch in order.
 */
import { env as testEnv } from "cloudflare:test";
import { b64urlDecode, b64urlEncode, VAULT_LIMITS, VaultError, type VaultScope } from "@papers-please/contract";
import { afterEach, describe, expect, it, vi } from "vitest";
import { adapterPort, type AdapterPort } from "../../src/consumer/adapter-port";
import { COLD_RETRY_DELAY_MS, COLD_RETRY_MIN_BUDGET_MS, CONNECT_READY_MS, CONNECT_READY_RETRY_AFTER_S } from "../../src/consumer/connect-port";
import { createFakeNamespace, type FakeNamespace, type FakeReady } from "../harness/fake-namespace";
import { ADAPTER_KINDS, CAPABILITIES_BY_KIND, type ServingAdapter } from "../../src/adapters/registry";
import { loadConfig, type VaultConfig } from "../../src/config/load";
import {
  ADAPTER_TIMEOUT_MS,
  DEVICE_RELEASE_PATH,
  handleDeviceRelease,
  POST_VERIFY_BUDGET_MS,
  POST_READY_RESERVE_MS,
  REQUEST_BUDGET_MS,
  VERIFY_TIMEOUT_MS,
  type DeviceReleaseDeps,
} from "../../src/device/release-route";
import { cachedReleaseKey, releaseKeyMemoHoldsText } from "../../src/device/release-key";
import { checkRelease, H, R, testServerKeyJwk, testServerPoint, vectorRecipient, type MappingEntry } from "../harness/pp-client";
import { TEST_APPROVER_REFS, TEST_NAMESPACES } from "../harness/pool";

const HOST = "approve.acme.example";
const URL_OK = `https://${HOST}${DEVICE_RELEASE_PATH}`;
const ALICE_REF = TEST_APPROVER_REFS.alice;
const BOB_REF = TEST_APPROVER_REFS.bob;
const ENDPOINT = "https://connect.internal";
const KEY_JWK = JSON.stringify(testServerKeyJwk());

const DEVICE_RELEASE = JSON.stringify({ acme: { host: HOST, keySecret: "PP_RELEASE_KEY_ACME", serverKeyId: R.serverKey.serverKeyId } });
const DEVICE_SCOPES = JSON.stringify({
  acme: { [ALICE_REF]: { slot: "a", adapter: "onepassword-connect", user: "alice", container: { endpoint: ENDPOINT, namespace: TEST_NAMESPACES.alice } } },
});

type Vars = Record<string, unknown>;

function baseEnv(over: Vars = {}): Vars {
  return {
    DEPLOYMENT_NAME: "vault-test",
    CONSUMERS: testEnv.CONSUMERS,
    SCOPES: testEnv.SCOPES,
    ISOLATION_POLICY: testEnv.ISOLATION_POLICY,
    DEVICE_RELEASE,
    DEVICE_SCOPES,
    PP_RELEASE_KEY_ACME: KEY_JWK,
    OP_TOKEN_A: testEnv.OP_TOKEN_A,
    OP_TOKEN_B: testEnv.OP_TOKEN_B,
    CONNECT: { fetch: () => Promise.reject(new Error("the stub adapter is used instead")) },
    ...over,
  };
}

/** The values the stub vault holds, by ref; each entry is a full `SecretMaterial`. */
type Material = { version: string; fields: Array<{ name: string; value: string; kind?: string }>; locators: unknown[]; notAfter?: number; label?: unknown };

const VALUE_TOKEN = H.values[0].plaintextText as string;
const VALUE_ACCOUNT = H.values[1].plaintextText as string;
const VAULT: Record<string, Material> = {
  "cf-prod": { version: "1", fields: [{ name: "credential", value: VALUE_TOKEN }, { name: "account id", value: VALUE_ACCOUNT }], locators: [] },
};

interface Stub {
  adapter: ServingAdapter;
  fetches: Array<{ scope: VaultScope; ref: string; opts: unknown }>;
  /** Every scope the stub adapter's `prime` was called with (R27). */
  primes: VaultScope[];
}

function stubAdapter(vault: Record<string, Material | (() => unknown)> = VAULT): Stub {
  const fetches: Stub["fetches"] = [];
  const primes: VaultScope[] = [];
  const adapter: ServingAdapter = {
    kind: "onepassword-connect",
    capabilities: CAPABILITIES_BY_KIND.get("onepassword-connect")!,
    canServe: () => true,
    prime: async (scope) => (primes.push(structuredClone(scope)), 200),
    listEntries: () => Promise.reject(new Error("never listed")),
    async fetchEntry(scope, ref, opts) {
      fetches.push({ scope: structuredClone(scope), ref, opts: structuredClone(opts) });
      const m = vault[ref];
      if (m === undefined) throw new VaultError("not_found");
      return (typeof m === "function" ? m() : structuredClone(m)) as never;
    },
  };
  return { adapter, fetches, primes };
}

/** A verifier answer for the main scenario, entries from the vector mapping. */
function okAnswer(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ok: true,
    tenant: "acme",
    deviceId: H.deviceId,
    approvalId: H.approvalId,
    requestDigest: H.requestDigest,
    recipientKey: H.recipient.pkRBase64url,
    approverRef: ALICE_REF,
    entries: structuredClone(H.mapping),
    ...over,
  };
}

const BODY = JSON.stringify({ approvalId: H.approvalId, requestDigest: H.requestDigest, recipientKey: H.recipient.pkRBase64url });
const SIG_HEADERS = { "content-digest": "sha-256=:AAAA:", "signature-input": 'pp=("@method");keyid="x"', signature: "pp=:AAAA:" };

function req(over: { url?: string; method?: string; body?: BodyInit | null; headers?: Record<string, string> } = {}): Request {
  const method = over.method ?? "POST";
  const init: RequestInit = { method, headers: { "content-type": "application/json", ...SIG_HEADERS, "cf-connecting-ip": "203.0.113.7", ...(over.headers ?? {}) } };
  if (method !== "GET" && method !== "HEAD") init.body = over.body === undefined ? BODY : over.body;
  return new Request(over.url ?? URL_OK, init);
}

interface Harness {
  deps: DeviceReleaseDeps;
  verify: ReturnType<typeof vi.fn>;
  /** The verifier's read-only `checkDeviceRequest` (C6 middle order); `{ ok: true }` unless `check` says otherwise. */
  check: ReturnType<typeof vi.fn>;
  stub: Stub;
  keyCalls: () => number;
  waited: Promise<unknown>[];
  /** Every `ready(limitMs)` the route asked of its adapter port, by limit. */
  readyCalls: number[];
  /** The `prime` each of those calls carried (R27). */
  readyPrimes: unknown[];
  /** The fake namespace behind `CONNECT` when `ready` was given. */
  ns: FakeNamespace;
  /** One ordered log: `check`, `ready`, `ready-settled:<outcome>`, `verify`, `fetch:<ref>`. */
  log: string[];
}

/** A transport the stub adapter makes unused: nothing may reach Connect through it. */
const UNUSED_TRANSPORT = { fetch: () => Promise.reject(new Error("the stub adapter is used instead")) };

/** One ready call, whose limit is CONNECT_READY_MS less the few ms the request took before it (C6: `min(CONNECT_READY_MS, REQUEST_BUDGET_MS - elapsed - VERIFY_TIMEOUT_MS - POST_READY_RESERVE_MS)`). */
function expectOneReady(calls: number[], name = ""): void {
  expect(calls.length, name).toBe(1);
  expect(calls[0]!, name).toBeLessThanOrEqual(CONNECT_READY_MS);
  expect(calls[0]!, name).toBeGreaterThan(CONNECT_READY_MS - 250);
}

/** `build` as the route's adapter port, whose `ready` is `ready` (R5: one object builds the adapters and answers ready). */
function withReady(build: (kind: string, scope: VaultScope) => ServingAdapter | undefined, ready: AdapterPort["ready"]): AdapterPort {
  return Object.assign(build, { ready });
}

function harness(
  opts: {
    env?: Vars;
    answer?: unknown;
    verifier?: unknown;
    adapter?: Stub | "port";
    timeouts?: DeviceReleaseDeps["timeouts"];
    releaseKey?: () => Promise<CryptoKey | null>;
    /** Puts a fake namespace answering `ready()` so behind `CONNECT` (unless `env` sets `CONNECT` itself). */
    ready?: FakeReady;
    config?: () => VaultConfig | null;
    adapterFor?: (kind: string, scope: VaultScope) => ServingAdapter | undefined;
    /** What `checkDeviceRequest` answers (default `{ ok: true }`), or a function that answers, throws or hangs. */
    check?: unknown;
    /** A custom `verifier` gets a passing `checkDeviceRequest` added unless this is set (or it has its own). */
    bareVerifier?: true;
    /** What the fake namespace wraps (default: a transport nothing may reach). */
    transport?: { fetch(request: Request): Promise<Response> };
    /** The port's `ready` is asked without the route's prime (a regression to token-less readiness). */
    dropPrime?: true;
    /** The fake namespace's "connect"-mode bound (default 8000). */
    connectMaxMs?: number;
  } = {},
): Harness {
  const log: string[] = [];
  const ns = createFakeNamespace(opts.transport ?? UNUSED_TRANSPORT, {
    ready: opts.ready ?? "warm",
    ...(opts.connectMaxMs === undefined ? {} : { connectMaxMs: opts.connectMaxMs }),
    onEvent: (c) => {
      if (c.op === "ready") log.push("ready");
      else if (c.op === "ready-settled") log.push(`ready-settled:${c.outcome}`);
    },
  });
  let env = opts.env ?? baseEnv();
  // an env that removes CONNECT keeps it removed
  if (opts.ready !== undefined && !(opts.env !== undefined && Object.hasOwn(opts.env, "CONNECT") && opts.env.CONNECT === undefined)) env = { ...env, CONNECT: ns.binding };
  const verify = vi.fn(async () => {
    log.push("verify");
    return structuredClone(opts.answer === undefined ? okAnswer() : opts.answer);
  });
  const check = vi.fn(async (a: unknown) => {
    log.push("check");
    const c = opts.check;
    return typeof c === "function" ? (c as (a: unknown) => unknown)(a) : structuredClone(c === undefined ? { ok: true } : c);
  });
  // a custom verifier keeps its verifyDeviceRelease as given, behind a passing pre-check, so its test still reaches that method
  const custom = opts.verifier;
  const verifier =
    custom === undefined
      ? { checkDeviceRequest: check, verifyDeviceRelease: verify }
      : opts.bareVerifier === true || typeof custom !== "object" || custom === null || Object.hasOwn(custom, "checkDeviceRequest")
        ? custom
        : Object.assign(Object.create(Object.getPrototypeOf(custom) as object | null) as object, custom, { checkDeviceRequest: check });
  const stub = opts.adapter === "port" || opts.adapter === undefined ? stubAdapter() : opts.adapter;
  const logged: ServingAdapter = {
    ...stub.adapter,
    fetchEntry: (scope, ref, o) => {
      log.push(`fetch:${ref}`);
      return stub.adapter.fetchEntry(scope, ref, o);
    },
  };
  const port = adapterPort(env as never);
  const readyCalls: number[] = [];
  const readyPrimes: unknown[] = [];
  let keyCalls = 0;
  const waited: Promise<unknown>[] = [];
  // the real port decides whether an adapter can be built (CONNECT, token); the stub serves the fetches
  const build = opts.adapterFor ?? ((kind: string, scope: VaultScope) => (port(kind, scope) === undefined ? undefined : opts.adapter === "port" ? port(kind, scope) : logged));
  const deps: DeviceReleaseDeps = {
    env: env as never,
    config: opts.config ?? (() => loadConfig(env as never, ADAPTER_KINDS, CAPABILITIES_BY_KIND)),
    adapterFor: withReady(build, (limitMs, prime) => {
      readyCalls.push(limitMs);
      readyPrimes.push(prime);
      return opts.dropPrime === true ? port.ready(limitMs) : port.ready(limitMs, prime);
    }),
    verifier: () => verifier,
    releaseKey: (config: VaultConfig, tenant: string) => {
      keyCalls++;
      return opts.releaseKey === undefined ? cachedReleaseKey(env, config, tenant) : opts.releaseKey();
    },
    now: () => Date.now(),
    waitUntil: (p) => {
      waited.push(p);
    },
    ...(opts.timeouts === undefined ? {} : { timeouts: opts.timeouts }),
  };
  return { deps, verify, check, stub, keyCalls: () => keyCalls, waited, readyCalls, readyPrimes, ns, log };
}

async function answer(res: Response): Promise<{ status: number; body: unknown; text: string }> {
  const text = await res.text();
  let body: unknown = null;
  try {
    body = text === "" ? null : JSON.parse(text);
  } catch {
    body = "<not json>";
  }
  return { status: res.status, body, text };
}

const UNAVAILABLE = { status: 200, body: { ok: false, code: "unavailable", retryAfterSeconds: 30 } };

/** Every console line written during `fn`. */
async function capture<T>(fn: () => Promise<T>): Promise<{ value: T; lines: string[] }> {
  const lines: string[] = [];
  const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) =>
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => {
      lines.push(a.map(String).join(" "));
    }),
  );
  try {
    return { value: await fn(), lines };
  } finally {
    for (const s of spies) s.mockRestore();
  }
}

afterEach(() => vi.restoreAllMocks());

describe("device/release-route: before the verifier", () => {
  it("every path, method, query and size refusal answers its status before any verifier call", async () => {
    const h = harness();
    const cases: Array<[Request, number, unknown]> = [
      [req({ url: `https://${HOST}/device/v1//release` }), 404, { error: "not_found" }],
      [req({ url: `https://${HOST}/device/v1/%72elease` }), 404, { error: "not_found" }],
      [req({ url: `https://${HOST}/device/v1/release/` }), 404, { error: "not_found" }],
      [req({ url: `https://${HOST}/device/v1/RELEASE` }), 404, { error: "not_found" }],
      [req({ url: `https://${HOST}/device/v1/hello` }), 404, { error: "not_found" }],
      [req({ url: `https://${HOST}/device/v1/approvals` }), 404, { error: "not_found" }],
      [req({ url: `https://${HOST}/` }), 404, { error: "not_found" }],
      [req({ url: `https://${HOST}/device/v1/release#frag`, method: "PUT" }), 405, { error: "method_not_allowed" }],
      [req({ method: "GET" }), 405, { error: "method_not_allowed" }],
      [req({ method: "PUT" }), 405, { error: "method_not_allowed" }],
      [req({ method: "DELETE" }), 405, { error: "method_not_allowed" }],
      [req({ url: `${URL_OK}?x=1` }), 400, { error: "invalid_request" }],
      [req({ url: `${URL_OK}?` }), 400, { error: "invalid_request" }],
      [req({ url: `${URL_OK}#?x=1` }), 400, { error: "invalid_request" }],
      [req({ url: `${URL_OK}#a?` }), 400, { error: "invalid_request" }],
      [req({ body: new Uint8Array(65537) }), 413, { error: "too_large" }],
      [req({ body: new Uint8Array(200_000) }), 413, { error: "too_large" }],
    ];
    for (const [r, status, body] of cases) {
      const res = await handleDeviceRelease(r, h.deps);
      expect(res.headers.get("cache-control"), `${r.method} ${r.url}`).toBe("no-store");
      const got = await answer(res);
      expect(got, `${r.method} ${r.url}`).toMatchObject({ status, body });
    }
    expect(h.verify).not.toHaveBeenCalled();
    expect(h.stub.fetches).toEqual([]);
    expect(h.keyCalls()).toBe(0);
    // the size limit is on the bytes read, whatever the stream: 65 536 bytes reach the verifier
    const atLimit = await answer(await handleDeviceRelease(req({ body: new Uint8Array(65536) }), harness({ answer: { ok: false, code: "no_grant" } }).deps));
    expect(atLimit).toMatchObject({ status: 200, body: { ok: false, code: "no_grant" } });
  });

  it("a body that cannot be read (already locked, or a chunk that is not bytes) is 400 before any verifier call (S6 reuse-2)", async () => {
    const h = harness();
    const locked = req();
    locked.body!.getReader();
    const notBytes = req({ body: new ReadableStream({ start: (c) => (c.enqueue("not bytes" as never), c.close()) }) as never });
    for (const [name, r] of [
      ["a locked body", locked],
      ["a string chunk", notBytes],
    ] as Array<[string, Request]>) {
      const { value, lines } = await capture(async () => answer(await handleDeviceRelease(r, h.deps)));
      expect(value, name).toMatchObject({ status: 400, body: { error: "invalid_request" } });
      expect(auditOf(lines).map((l) => l.code), name).toEqual(["invalid_request"]);
    }
    expect(h.check).not.toHaveBeenCalled();
    expect(h.verify).not.toHaveBeenCalled();
  });

  it("a host DEVICE_RELEASE does not name, with a port, or in another case is 404 with an empty body", async () => {
    const h = harness();
    for (const url of ["https://approve.beta.example/device/v1/release", `https://${HOST}:8443/device/v1/release`, "https://vault.example.test/device/v1/release", "https://APPROVE.acme.example/x"]) {
      const got = await answer(await handleDeviceRelease(req({ url }), h.deps));
      // a non-canonical host in the URL is lower-cased by the URL parser; only a host DEVICE_RELEASE names is served
      if (url.startsWith("https://APPROVE")) {
        expect(got, url).toMatchObject({ status: 404, body: { error: "not_found" } });
        continue;
      }
      expect(got, url).toEqual({ status: 404, body: null, text: "" });
    }
    expect(h.verify).not.toHaveBeenCalled();
  });

  it("absent DEVICE_RELEASE and DEVICE_SCOPES serve no host: every path is 404 with an empty body (D45)", async () => {
    for (const env of [baseEnv({ DEVICE_RELEASE: undefined, DEVICE_SCOPES: undefined }), baseEnv({ DEVICE_RELEASE: "{}", DEVICE_SCOPES: "{}" }), baseEnv({ DEVICE_RELEASE: "not json" })]) {
      const h = harness({ env });
      for (const r of [req(), req({ method: "GET" }), req({ url: `${URL_OK}?x` }), req({ url: `https://${HOST}/` })]) {
        expect(await answer(await handleDeviceRelease(r, h.deps)), `${String(env.DEVICE_RELEASE)} ${r.method} ${r.url}`).toEqual({ status: 404, body: null, text: "" });
      }
      expect(h.verify).not.toHaveBeenCalled();
    }
  });

  it("no CONNECT, no token, no key or no DEVICE_SCOPES is unavailable and the verifier is never called", async () => {
    const envs: Array<[string, Vars]> = [
      ["no CONNECT", baseEnv({ CONNECT: undefined })],
      ["no token", baseEnv({ OP_TOKEN_A: undefined })],
      ["no key", baseEnv({ PP_RELEASE_KEY_ACME: undefined })],
      ["a key of another point", baseEnv({ PP_RELEASE_KEY_ACME: JSON.stringify(testServerKeyJwk("otherServerKey")) })],
      ["no DEVICE_SCOPES", baseEnv({ DEVICE_SCOPES: undefined })],
      ["no DEVICE_SCOPES for the tenant", baseEnv({ DEVICE_SCOPES: "{}" })],
      ["an invalid whole config", baseEnv({ SCOPES: "{" })],
    ];
    for (const [name, env] of envs) {
      const h = harness({ env });
      const got = await answer(await handleDeviceRelease(req(), h.deps));
      expect(got, name).toMatchObject(UNAVAILABLE);
      expect(h.verify, name).not.toHaveBeenCalled();
      expect(h.stub.fetches, name).toEqual([]);
    }
    // an invalid whole config never loads the key
    const bad = harness({ env: baseEnv({ SCOPES: "{" }) });
    await handleDeviceRelease(req(), bad.deps);
    expect(bad.keyCalls()).toBe(0);
  });

  it("the verifier gets the raw request: host, method, rawPath, query, the three headers, the exact body bytes and the client address, in a fresh object", async () => {
    const h = harness({ answer: { ok: false, code: "no_grant" } });
    const body = new TextEncoder().encode(`${BODY}  \n`);
    await handleDeviceRelease(req({ body }), h.deps);
    expect(h.verify).toHaveBeenCalledTimes(1);
    const args = h.verify.mock.calls[0]![0] as Record<string, unknown>;
    expect(args).toEqual({
      host: HOST,
      method: "POST",
      rawPath: DEVICE_RELEASE_PATH,
      query: "",
      contentDigest: SIG_HEADERS["content-digest"],
      signatureInput: SIG_HEADERS["signature-input"],
      signature: SIG_HEADERS.signature,
      body: b64urlEncode(body),
      clientAddress: "203.0.113.7",
    });
    expect(Object.keys(args)).toEqual(["host", "method", "rawPath", "query", "contentDigest", "signatureInput", "signature", "body", "clientAddress"]);
    // the pre-check got the same argument object's contents, once, before the verify
    expect(h.check).toHaveBeenCalledTimes(1);
    expect(h.check.mock.calls[0]![0]).toEqual(args);
    expect(Object.keys(h.check.mock.calls[0]![0] as object)).toEqual(Object.keys(args));
    expect(h.log.slice(0, 1)).toEqual(["check"]);
  });

  it("a signature header over 4096 characters is 400 invalid_request before the verifier; 4096 passes", async () => {
    for (const name of ["content-digest", "signature-input", "signature"]) {
      const h = harness({ answer: { ok: false, code: "no_grant" } });
      const res = await handleDeviceRelease(req({ headers: { [name]: "x".repeat(4097) } }), h.deps);
      expect(res.headers.get("cache-control"), name).toBe("no-store");
      expect(await answer(res), name).toMatchObject({ status: 400, body: { error: "invalid_request" } });
      expect(h.verify, name).not.toHaveBeenCalled();
      expect(h.keyCalls(), name).toBe(0);
      const ok = harness({ answer: { ok: false, code: "no_grant" } });
      expect(await answer(await handleDeviceRelease(req({ headers: { [name]: "x".repeat(4096) } }), ok.deps)), name).toMatchObject({ status: 200, body: { ok: false, code: "no_grant" } });
      expect(ok.verify, name).toHaveBeenCalledTimes(1);
    }
  });

  it("an absent header is left out, and an absent or malformed client address is unknown", async () => {
    for (const [headers, address] of [
      [{ "cf-connecting-ip": "" }, "unknown"],
      [{ "cf-connecting-ip": "203.0.113.7, 198.51.100.1" }, "unknown"],
      [{ "cf-connecting-ip": "2001:db8::1" }, "2001:db8::1"],
      [{ "cf-connecting-ip": "x".repeat(46) }, "unknown"],
    ] as const) {
      const h = harness({ answer: { ok: false, code: "no_grant" } });
      const r = new Request(URL_OK, { method: "POST", body: BODY, headers: headers.valueOf() as Record<string, string> });
      await handleDeviceRelease(r, h.deps);
      const args = h.verify.mock.calls[0]![0] as Record<string, unknown>;
      expect(args.clientAddress, JSON.stringify(headers)).toBe(address);
      expect(Object.keys(args)).toEqual(["host", "method", "rawPath", "query", "body", "clientAddress"]);
    }
  });
});

describe("device/release-route: the verifier's answer (D43)", () => {
  it("a verifier lacking the method, throwing, hanging or resolving undefined is unavailable and Connect saw no fetch", async () => {
    expect(VERIFY_TIMEOUT_MS).toBe(2000);
    expect(ADAPTER_TIMEOUT_MS).toBe(4000);
    const verifiers: Array<[string, unknown]> = [
      ["no method", {}],
      ["a method that is not a function", { verifyDeviceRelease: "yes" }],
      ["a null binding", null],
      ["a throw", { verifyDeviceRelease: () => Promise.reject(new Error("SECRET-canary-throw")) }],
      ["a synchronous throw", { verifyDeviceRelease: () => { throw new Error("SECRET-canary-sync"); } }],
      ["a hang", { verifyDeviceRelease: () => new Promise(() => undefined) }],
      ["undefined", { verifyDeviceRelease: async () => undefined }],
    ];
    for (const [name, verifier] of verifiers) {
      const h = harness({ verifier, timeouts: { verifyMs: 50 } });
      const { value, lines } = await capture(async () => answer(await handleDeviceRelease(req(), h.deps)));
      expect(value, name).toMatchObject(UNAVAILABLE);
      expect(h.stub.fetches, name).toEqual([]);
      expect(lines.join("\n"), name).not.toContain("canary");
    }
  });

  it("each malformed answer is unavailable and Connect saw no fetch", async () => {
    const entry = H.mapping[0];
    const answers: Array<[string, unknown]> = [
      ["null", null],
      ["a string", "ok"],
      ["an array", [okAnswer()]],
      ["ok not boolean", okAnswer({ ok: "true" })],
      ["ok missing", { ...okAnswer(), ok: undefined }],
      ["another tenant", okAnswer({ tenant: "beta" })],
      ["no tenant", okAnswer({ tenant: undefined })],
      ["a bad deviceId", okAnswer({ deviceId: "ppd_short" })],
      ["a bad approvalId", okAnswer({ approvalId: "s4sjL-9Cycp7mqG-tLJbtZ" })],
      ["an upper-case requestDigest", okAnswer({ requestDigest: H.requestDigest.toUpperCase() })],
      ["a short requestDigest", okAnswer({ requestDigest: H.requestDigest.slice(1) })],
      ["a recipientKey off the curve", okAnswer({ recipientKey: b64urlEncode(new Uint8Array(65).fill(4)) })],
      ["a recipientKey of 64 bytes", okAnswer({ recipientKey: b64urlEncode(b64urlDecode(H.recipient.pkRBase64url)!.subarray(0, 64)) })],
      ["a padded recipientKey", okAnswer({ recipientKey: `${H.recipient.pkRBase64url}=` })],
      ["a bad approverRef", okAnswer({ approverRef: "A11CE000000000000000000000000001" })],
      ["entries not an array", okAnswer({ entries: { 0: entry } })],
      ["no entries", okAnswer({ entries: [] })],
      ["26 entries", okAnswer({ entries: Array.from({ length: 26 }, (_, i) => ({ ...entry, name: `N${i}` })) })],
      ["a repeated name", okAnswer({ entries: [entry, { ...entry, field: "other" }] })],
      ["a name that is not an env name", okAnswer({ entries: [{ ...entry, name: "1BAD" }] })],
      ["PATH", okAnswer({ entries: [{ ...entry, name: "PATH" }] })],
      ["a refused child-env name", okAnswer({ entries: [{ ...entry, name: "LD_PRELOAD" }] })],
      ["a bad ref", okAnswer({ entries: [{ ...entry, ref: "a/b" }] })],
      ["a ref of dots", okAnswer({ entries: [{ ...entry, ref: ".." }] })],
      ["a bad version", okAnswer({ entries: [{ ...entry, version: "1 2" }] })],
      ["a numeric version", okAnswer({ entries: [{ ...entry, version: 1 }] })],
      ["a field with a slash", okAnswer({ entries: [{ ...entry, field: "a/b" }] })],
      ["a field of dots", okAnswer({ entries: [{ ...entry, field: "." }] })],
      ["a field with a tab", okAnswer({ entries: [{ ...entry, field: "a\tb" }] })],
      ["an empty field", okAnswer({ entries: [{ ...entry, field: "" }] })],
      ["a field of 129 bytes", okAnswer({ entries: [{ ...entry, field: "f".repeat(129) }] })],
      ["an entry with another member", okAnswer({ entries: [{ ...entry, value: "x" }] })],
      ["an entry that is null", okAnswer({ entries: [null] })],
      ["ok true with a code", okAnswer({ code: "no_grant" })],
      ["ok true with an http", okAnswer({ http: 401 })],
      ["both code and http", { ok: false, code: "no_grant", http: 401, reason: "stale" }],
      ["an unknown code", { ok: false, code: "denied" }],
      ["a code that is not a string", { ok: false, code: 1 }],
      ["an unknown http", { ok: false, http: 500 }],
      ["an http that is a string", { ok: false, http: "401", reason: "stale" }],
      ["an unknown reason", { ok: false, http: 401, reason: "expired" }],
      ["401 without a reason", { ok: false, http: 401 }],
      ["a reason on a 403", { ok: false, http: 403, reason: "stale" }],
      ["a retryAfterSeconds of 0", { ok: false, http: 429, retryAfterSeconds: 0 }],
      ["a fractional retryAfterSeconds", { ok: false, http: 429, retryAfterSeconds: 1.5 }],
      ["ok false with neither", { ok: false }],
      ["ok true with a stray member", okAnswer({ extra: 1 })],
      ["ok true with a retryAfterSeconds", okAnswer({ retryAfterSeconds: 5 })],
      ["a code with a retryAfterSeconds", { ok: false, code: "no_grant", retryAfterSeconds: 5 }],
      ["a code with a reason", { ok: false, code: "no_grant", reason: "stale" }],
      ["an http with a stray member", { ok: false, http: 403, extra: 1 }],
    ];
    for (const [name, a] of answers) {
      const h = harness({ answer: a });
      expect(await answer(await handleDeviceRelease(req(), h.deps)), name).toMatchObject(UNAVAILABLE);
      expect(h.stub.fetches, name).toEqual([]);
    }
  });

  it("a verifier http 401 stale is passed through exactly, as is every other HTTP answer", async () => {
    const cases: Array<[unknown, number, unknown]> = [
      [{ ok: false, http: 401, reason: "stale" }, 401, { error: "unauthorized", reason: "stale" }],
      [{ ok: false, http: 401, reason: "unknown_device" }, 401, { error: "unauthorized", reason: "unknown_device" }],
      [{ ok: false, http: 401, reason: "invalid_signature" }, 401, { error: "unauthorized", reason: "invalid_signature" }],
      [{ ok: false, http: 400 }, 400, { error: "invalid_request" }],
      [{ ok: false, http: 403 }, 403, { error: "revoked" }],
      [{ ok: false, http: 404 }, 404, { error: "not_found" }],
      [{ ok: false, http: 405 }, 405, { error: "method_not_allowed" }],
      [{ ok: false, http: 413 }, 413, { error: "too_large" }],
      [{ ok: false, http: 429, retryAfterSeconds: 7 }, 429, { error: "rate_limited", retryAfterSeconds: 7 }],
      [{ ok: false, http: 429 }, 429, { error: "rate_limited", retryAfterSeconds: 60 }],
      [{ ok: false, http: 429, retryAfterSeconds: 3600 }, 429, { error: "rate_limited", retryAfterSeconds: 60 }],
    ];
    for (const [a, status, body] of cases) {
      const h = harness({ answer: a });
      const res = await handleDeviceRelease(req(), h.deps);
      expect(res.headers.get("content-type"), JSON.stringify(a)).toBe("application/json");
      expect(res.headers.get("cache-control"), JSON.stringify(a)).toBe("no-store");
      const got = await answer(res);
      expect(got.status, JSON.stringify(a)).toBe(status);
      expect(got.body, JSON.stringify(a)).toEqual(body);
      expect(h.stub.fetches).toEqual([]);
    }
  });

  it("an answer as Workers RPC delivers it, with a Symbol.dispose member, is read like the plain one", async () => {
    const withDispose = (o: Record<string, unknown>) => Object.assign(o, { [Symbol.dispose]: () => undefined });
    const verifier = (a: () => Record<string, unknown>) => ({ verifyDeviceRelease: async () => withDispose(a()) });
    const code = harness({ verifier: verifier(() => ({ ok: false, code: "no_grant" })) });
    expect(await answer(await handleDeviceRelease(req(), code.deps))).toMatchObject({ status: 200, body: { ok: false, code: "no_grant" } });
    const http = harness({ verifier: verifier(() => ({ ok: false, http: 401, reason: "stale" })) });
    expect(await answer(await handleDeviceRelease(req(), http.deps))).toMatchObject({ status: 401, body: { error: "unauthorized", reason: "stale" } });
    const ok = harness({ verifier: verifier(() => okAnswer()) });
    expect(((await answer(await handleDeviceRelease(req(), ok.deps))).body as { ok: boolean }).ok).toBe(true);
  });

  it("a refusal code answers that code with nothing fetched", async () => {
    for (const code of ["no_grant", "not_found", "policy"]) {
      const h = harness({ answer: { ok: false, code } });
      expect(await answer(await handleDeviceRelease(req(), h.deps)), code).toMatchObject({ status: 200, body: { ok: false, code } });
      expect(h.stub.fetches).toEqual([]);
    }
    const h = harness({ answer: { ok: false, code: "unavailable" } });
    expect(await answer(await handleDeviceRelease(req(), h.deps))).toMatchObject(UNAVAILABLE);
  });
});

describe("device/release-route: after ok: true (D27-D30)", () => {
  it("ok:true releases every entry, in name order, each opening with its own aad, with a valid serverSignature", async () => {
    const h = harness();
    const res = await handleDeviceRelease(req(), h.deps);
    expect(res.headers.get("content-type")).toBe("application/json");
    expect(res.headers.get("cache-control")).toBe("no-store");
    const got = await answer(res);
    expect(got.status).toBe(200);
    const body = got.body as { ok: boolean; leaseSeconds: number; values: Array<{ name: string }>; serverSignature: string };
    expect(Object.keys(body)).toEqual(["ok", "leaseSeconds", "values", "serverSignature"]);
    expect([body.ok, body.leaseSeconds]).toEqual([true, 0]);
    // name order (UTF-8 bytes): ACCOUNT_ID before API_TOKEN
    expect(body.values.map((v) => v.name)).toEqual(["CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"]);
    // fetched in name order, through alice's scope (the owner's approverRef, D28)
    // two fields of one item: one fetch (D48)
    expect(h.stub.fetches.map((f) => [f.ref, f.scope.userId, f.scope.credentialSlot, f.scope.container.namespace])).toEqual([["cf-prod", "alice", "a", TEST_NAMESPACES.alice]]);
    const opened = await checkRelease({
      deviceId: H.deviceId,
      approvalId: H.approvalId,
      requestDigest: H.requestDigest,
      mapping: H.mapping,
      serverPoint: testServerPoint().point,
      recipient: await vectorRecipient(),
      values: body.values,
      serverSignature: body.serverSignature,
    });
    expect(opened).toEqual({ ok: true, plaintexts: { CLOUDFLARE_API_TOKEN: VALUE_TOKEN, CLOUDFLARE_ACCOUNT_ID: VALUE_ACCOUNT } });
    // a value swapped between names does not open under the other's aad
    const swapped = body.values.map((v, i) => ({ ...v, name: body.values[1 - i]!.name }));
    const bad = await checkRelease({ deviceId: H.deviceId, approvalId: H.approvalId, requestDigest: H.requestDigest, mapping: H.mapping, serverPoint: testServerPoint().point, recipient: await vectorRecipient(), values: swapped, serverSignature: body.serverSignature });
    expect(bad).toEqual({ ok: false, code: "bad_server_signature" });
  });

  it("a versioned entry is fetched at its version and bound to it", async () => {
    const mapping: MappingEntry[] = [{ name: "TOKEN", ref: "cf-prod", version: "1", field: "credential" }];
    const h = harness({ answer: okAnswer({ entries: mapping }) });
    const body = (await answer(await handleDeviceRelease(req(), h.deps))).body as { values: unknown; serverSignature: string };
    expect(h.stub.fetches.map((f) => f.opts)).toEqual([{ version: "1" }]);
    const opened = await checkRelease({ deviceId: H.deviceId, approvalId: H.approvalId, requestDigest: H.requestDigest, mapping, serverPoint: testServerPoint().point, recipient: await vectorRecipient(), values: body.values, serverSignature: body.serverSignature });
    expect(opened).toEqual({ ok: true, plaintexts: { TOKEN: VALUE_TOKEN } });
    // a material of another version is not_found
    const other = harness({ answer: okAnswer({ entries: [{ ...mapping[0], version: "2" }] }) });
    expect(await answer(await handleDeviceRelease(req(), other.deps))).toMatchObject({ status: 200, body: { ok: false, code: "not_found" } });
  });

  it("a missing field is not_found, a 7-byte value too_short, a NUL or 32 769-byte value policy, and no partial values are returned", async () => {
    const big = "v".repeat(32769);
    const vault: Record<string, Material | (() => unknown)> = {
      ...VAULT,
      short: { version: "1", fields: [{ name: "credential", value: "1234567" }], locators: [] },
      nul: { version: "1", fields: [{ name: "credential", value: "abc\u0000defghijk" }], locators: [] },
      big: { version: "1", fields: [{ name: "credential", value: big }], locators: [] },
      exact: { version: "1", fields: [{ name: "credential", value: "x".repeat(32768) }], locators: [] },
      surrogate: { version: "1", fields: [{ name: "credential", value: "abcdefgh\ud800" }], locators: [] },
      twice: { version: "1", fields: [{ name: "credential", value: "aaaaaaaaaa" }, { name: "credential", value: "bbbbbbbbbb" }], locators: [] },
      expired: { version: "1", fields: [{ name: "credential", value: "aaaaaaaaaa" }], locators: [], notAfter: Date.now() - 1000 },
      inactive: () => {
        throw new VaultError("expired");
      },
      throttled: () => {
        throw new VaultError("throttled", 12);
      },
      broken: () => {
        throw new Error("SECRET-canary-adapter");
      },
      odd: () => ({ fields: "nope" }),
    };
    const first = { name: "A_FIRST", ref: "cf-prod", field: "credential" };
    const cases: Array<[string, Record<string, unknown>, unknown]> = [
      ["a missing field", { name: "Z_LAST", ref: "cf-prod", field: "nope" }, { ok: false, code: "not_found" }],
      ["a field differing only in case", { name: "Z_LAST", ref: "cf-prod", field: "Credential" }, { ok: false, code: "not_found" }],
      ["a missing entry", { name: "Z_LAST", ref: "missing", field: "credential" }, { ok: false, code: "not_found" }],
      ["a ref the vault contract refuses", { name: "Z_LAST", ref: "a~b", field: "credential" }, { ok: false, code: "not_found" }],
      ["a 7-byte value", { name: "Z_LAST", ref: "short", field: "credential" }, { ok: false, code: "too_short" }],
      ["a NUL", { name: "Z_LAST", ref: "nul", field: "credential" }, { ok: false, code: "policy" }],
      ["a 32 769-byte value", { name: "Z_LAST", ref: "big", field: "credential" }, { ok: false, code: "policy" }],
      ["a lone surrogate", { name: "Z_LAST", ref: "surrogate", field: "credential" }, { ok: false, code: "policy" }],
      ["the field twice", { name: "Z_LAST", ref: "twice", field: "credential" }, { ok: false, code: "unavailable", retryAfterSeconds: 30 }],
      ["a past notAfter", { name: "Z_LAST", ref: "expired", field: "credential" }, { ok: false, code: "entry_inactive" }],
      ["an inactive entry", { name: "Z_LAST", ref: "inactive", field: "credential" }, { ok: false, code: "entry_inactive" }],
      ["a throttled vault", { name: "Z_LAST", ref: "throttled", field: "credential" }, { ok: false, code: "unavailable", retryAfterSeconds: 12 }],
      ["a broken adapter", { name: "Z_LAST", ref: "broken", field: "credential" }, { ok: false, code: "unavailable", retryAfterSeconds: 30 }],
      ["a malformed material", { name: "Z_LAST", ref: "odd", field: "credential" }, { ok: false, code: "unavailable", retryAfterSeconds: 30 }],
    ];
    for (const [name, last, want] of cases) {
      const h = harness({ answer: okAnswer({ entries: [first, last] }), adapter: stubAdapter(vault) });
      const { value, lines } = await capture(async () => answer(await handleDeviceRelease(req(), h.deps)));
      expect(value, name).toEqual({ status: 200, body: want, text: JSON.stringify(want) });
      // the first entry was fetched (and sealed) before the second failed: nothing of it is returned;
      // an item behind both entries is fetched once (D48)
      expect(h.stub.fetches.map((f) => f.ref), name).toEqual([...new Set(["cf-prod", last.ref])].filter((r) => r !== "a~b"));
      for (const s of [VALUE_TOKEN, "1234567", "abc", "SECRET", "canary", "aaaaaaaaaa", big.slice(0, 64)]) expect(lines.join("\n"), `${name}: ${s}`).not.toContain(s);
    }
    // the bound itself releases
    const ok = harness({ answer: okAnswer({ entries: [{ name: "BIG", ref: "exact", field: "credential" }] }), adapter: stubAdapter(vault) });
    expect((await answer(await handleDeviceRelease(req(), ok.deps))).body).toMatchObject({ ok: true });
  });

  it("each distinct (ref, version) is fetched once, in the name order of its first entry, and all its fields come from that material (D48)", async () => {
    const vault: Record<string, Material> = {
      ...VAULT,
      other: { version: "1", fields: [{ name: "credential", value: "other-value-0123" }], locators: [] },
    };
    const entries = [
      { name: "D_TOKEN", ref: "cf-prod", field: "credential" },
      { name: "A_OTHER", ref: "other", field: "credential" },
      { name: "B_ACCOUNT", ref: "cf-prod", field: "account id" },
      { name: "C_PINNED", ref: "cf-prod", version: "1", field: "credential" },
    ];
    const h = harness({ answer: okAnswer({ entries }), adapter: stubAdapter(vault) });
    const body = (await answer(await handleDeviceRelease(req(), h.deps))).body as { ok: boolean; values: Array<{ name: string }>; serverSignature: string };
    expect(body.ok).toBe(true);
    expect(body.values.map((v) => v.name)).toEqual(["A_OTHER", "B_ACCOUNT", "C_PINNED", "D_TOKEN"]);
    expect(h.stub.fetches.map((f) => [f.ref, f.opts])).toEqual([
      ["other", {}],
      ["cf-prod", {}],
      ["cf-prod", { version: "1" }],
    ]);
    const opened = await checkRelease({ deviceId: H.deviceId, approvalId: H.approvalId, requestDigest: H.requestDigest, mapping: entries, serverPoint: testServerPoint().point, recipient: await vectorRecipient(), values: body.values, serverSignature: body.serverSignature });
    expect(opened).toEqual({ ok: true, plaintexts: { A_OTHER: "other-value-0123", B_ACCOUNT: VALUE_ACCOUNT, C_PINNED: VALUE_TOKEN, D_TOKEN: VALUE_TOKEN } });
  });

  it("one budget covers the whole phase after the verify: a slow adapter that exhausts it is unavailable, with no values (D48)", async () => {
    expect(POST_VERIFY_BUDGET_MS).toBe(7000);
    const slow = (value: string) => () => new Promise((r) => setTimeout(() => r({ version: "1", fields: [{ name: "credential", value }], locators: [] }), 40));
    const vault = { r1: slow("value-one-0001"), r2: slow("value-two-0002"), r3: slow("value-three-03") };
    const entries = [1, 2, 3].map((i) => ({ name: `V${i}`, ref: `r${i}`, field: "credential" }));
    // each call alone fits its 1000 ms limit; together they pass the 100 ms budget
    const h = harness({ answer: okAnswer({ entries }), adapter: stubAdapter(vault), timeouts: { adapterMs: 1000, postVerifyMs: 100 } });
    const started = Date.now();
    const { value, lines } = await capture(async () => answer(await handleDeviceRelease(req(), h.deps)));
    expect(value).toEqual({ ...UNAVAILABLE, text: JSON.stringify(UNAVAILABLE.body) });
    // without the budget the three 40 ms calls (each under its 1000 ms limit) would release
    expect(Date.now() - started).toBeLessThan(500);
    for (const v of ["value-one", "value-two", "value-three"]) expect(lines.join("\n")).not.toContain(v);
    // the same adapter within a budget that fits releases
    const ok = harness({ answer: okAnswer({ entries }), adapter: stubAdapter(vault), timeouts: { adapterMs: 1000, postVerifyMs: 2000 } });
    expect(((await answer(await handleDeviceRelease(req(), ok.deps))).body as { ok: boolean }).ok).toBe(true);
  });

  it("a signing or sealing failure after the fetches is unavailable, with no values and one audit line", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as CryptoKeyPair;
    const entries = [
      { name: "A_TOKEN", ref: "cf-prod", field: "credential" },
      { name: "B_OTHER", ref: "other", field: "credential" },
    ];
    const vault: Record<string, Material> = { ...VAULT, other: { version: "1", fields: [{ name: "credential", value: "other-value-0123" }], locators: [] } };
    // a verify-only key: every entry is fetched and sealed, then the signature fails
    const h = harness({ answer: okAnswer({ entries }), adapter: stubAdapter(vault), releaseKey: async () => pair.publicKey });
    const { value, lines } = await capture(async () => answer(await handleDeviceRelease(req(), h.deps)));
    expect(value).toEqual({ ...UNAVAILABLE, text: JSON.stringify(UNAVAILABLE.body) });
    expect(h.stub.fetches.length).toBe(entries.length);
    const audit = lines.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
    expect(audit.map((a) => [a.event, a.code])).toEqual([["vault.device-release", "unavailable"]]);
    expect(lines.length).toBe(1);
    for (const v of [VALUE_TOKEN, "other-value-0123"]) expect(lines.join("\n")).not.toContain(v);
  });

  it("an adapter that hangs is unavailable after its timeout", async () => {
    const h = harness({ adapter: stubAdapter({ "cf-prod": () => new Promise(() => undefined) }), timeouts: { adapterMs: 50 } });
    expect(await answer(await handleDeviceRelease(req(), h.deps))).toMatchObject(UNAVAILABLE);
  });

  it("the owner without a DEVICE_SCOPES entry is policy after verify, and nothing is fetched", async () => {
    const h = harness({ answer: okAnswer({ approverRef: BOB_REF }) });
    expect(await answer(await handleDeviceRelease(req(), h.deps))).toMatchObject({ status: 200, body: { ok: false, code: "policy" } });
    expect(h.verify).toHaveBeenCalledTimes(1);
    expect(h.stub.fetches).toEqual([]);
  });

  it("the verified body must name the answer's approval, digest and recipient key, else unavailable with nothing fetched", async () => {
    const other = b64urlEncode(new Uint8Array(await crypto.subtle.exportKey("raw", ((await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair).publicKey) as ArrayBuffer));
    const bodies = [
      JSON.stringify({ approvalId: "AAAAAAAAAAAAAAAAAAAAAA", requestDigest: H.requestDigest, recipientKey: H.recipient.pkRBase64url }),
      JSON.stringify({ approvalId: H.approvalId, requestDigest: "0".repeat(64), recipientKey: H.recipient.pkRBase64url }),
      JSON.stringify({ approvalId: H.approvalId, requestDigest: H.requestDigest, recipientKey: other }),
      JSON.stringify({ approvalId: H.approvalId, requestDigest: H.requestDigest }),
      `{"approvalId":"${H.approvalId}","approvalId":"${H.approvalId}","requestDigest":"${H.requestDigest}","recipientKey":"${H.recipient.pkRBase64url}"}`,
      "not json",
    ];
    for (const body of bodies) {
      const h = harness();
      expect(await answer(await handleDeviceRelease(req({ body }), h.deps)), body).toMatchObject(UNAVAILABLE);
      expect(h.stub.fetches, body).toEqual([]);
    }
  });

  it("names that differ only in case are two variables, both released and signed", async () => {
    // Environment names are case-sensitive; the client compares exact names (PROTOCOL.md 11.4 checks 1 and 2).
    const h = harness({ answer: okAnswer({ entries: [{ name: "TOKEN", ref: "cf-prod", field: "credential" }, { name: "token", ref: "cf-prod", field: "account id" }] }) });
    const body = (await answer(await handleDeviceRelease(req(), h.deps))).body as { ok: boolean; values: Array<{ name: string }> };
    expect(body.ok).toBe(true);
    expect(body.values.map((v) => v.name)).toEqual(["TOKEN", "token"]);
  });
});

describe("device/release-route: logs and the release key", () => {
  it("every answered request writes one vault.device-release line of refs and codes; no value, key, body or header text appears", async () => {
    const h = harness();
    const { lines } = await capture(async () => {
      await handleDeviceRelease(req(), h.deps);
      await handleDeviceRelease(req({ method: "GET" }), h.deps);
      await handleDeviceRelease(req({ url: `https://${HOST}/elsewhere` }), h.deps);
    });
    const audit = lines.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
    expect(audit.map((a) => [a.event, a.tenant, a.code, a.count])).toEqual([
      ["vault.device-release", "acme", "ok", 2],
      ["vault.device-release", "acme", "method_not_allowed", undefined],
    ]);
    // a request that reached ready carries connect and readyMs (C13); one refused before it carries neither
    expect(Object.keys(audit[0]!).sort()).toEqual(["approvalRef", "code", "connect", "count", "deployment", "deviceRef", "event", "ms", "readyMs", "tenant"]);
    expect(Object.keys(audit[1]!).sort()).toEqual(["code", "deployment", "event", "ms", "tenant"]);
    expect(lines.length).toBe(audit.length);
    const text = lines.join("\n");
    for (const s of [VALUE_TOKEN, VALUE_ACCOUNT, H.deviceId, H.approvalId, H.requestDigest, H.recipient.pkRBase64url, testServerKeyJwk().d, "cf-prod", "credential", "CLOUDFLARE", HOST, "203.0.113.7", SIG_HEADERS.signature]) {
      expect(text, s).not.toContain(s);
    }
  });

  it("an invalid whole config writes one config.invalid line per isolate and config", async () => {
    const env = baseEnv({ SCOPES: `{"x":1, "y": ${Math.random()}}` });
    const h = harness({ env });
    const { lines } = await capture(async () => {
      await handleDeviceRelease(req(), h.deps);
      await handleDeviceRelease(req(), h.deps);
    });
    const events = lines.map((l) => (JSON.parse(l.slice(6)) as { event: string; code: string }));
    expect(events.map((e) => [e.event, e.code])).toEqual([
      ["config.invalid", "unavailable"],
      ["vault.device-release", "unavailable"],
      ["vault.device-release", "unavailable"],
    ]);
  });

  it("the release key is memoised per isolate on the config and the secret text; a null is never cached", async () => {
    const env = baseEnv();
    // H5 F4: loadConfig memoises its config per isolate on the env text, and the key memo hangs off that object, so an
    // earlier test with baseEnv() would leave acme's key loaded; a new kinds array (same kinds) makes a config of our own
    const config = loadConfig(env as never, [...ADAPTER_KINDS], CAPABILITIES_BY_KIND)!;
    expect(config).not.toBeNull();
    expect(config).not.toBe(loadConfig(env as never, ADAPTER_KINDS, CAPABILITIES_BY_KIND));
    const sign = vi.spyOn(crypto.subtle, "sign");
    const a = await cachedReleaseKey(env, config, "acme");
    const b = await cachedReleaseKey(env, config, "acme");
    expect(a).not.toBeNull();
    expect(b).toBe(a);
    expect(sign).toHaveBeenCalledTimes(1);
    expect(a!.extractable).toBe(false);
    expect(a!.usages).toEqual(["sign"]);

    // another secret text for the same name is loaded again
    const rotated = baseEnv({ PP_RELEASE_KEY_ACME: JSON.stringify({ ...testServerKeyJwk(), ext: true }) });
    const c = await cachedReleaseKey(rotated, config, "acme");
    expect(c).not.toBeNull();
    expect(c).not.toBe(a);
    expect(sign).toHaveBeenCalledTimes(2);

    // a missing secret is null, and not remembered: once present it loads
    const missing = baseEnv({ PP_RELEASE_KEY_ACME: undefined });
    expect(await cachedReleaseKey(missing, config, "acme")).toBeNull();
    const bad = baseEnv({ PP_RELEASE_KEY_ACME: JSON.stringify(testServerKeyJwk("otherServerKey")) });
    expect(await cachedReleaseKey(bad, config, "acme")).toBeNull();
    expect(await cachedReleaseKey(bad, config, "acme")).toBeNull();
    // a failed load evicts what was kept for that tenant: the earlier text loads (and probes) again
    const before = sign.mock.calls.length;
    const e = await cachedReleaseKey(rotated, config, "acme");
    expect(e).not.toBeNull();
    expect(e).not.toBe(c);
    expect(sign.mock.calls.length).toBe(before + 1);
    expect(await cachedReleaseKey(rotated, config, "acme")).toBe(e);
    expect(sign.mock.calls.length).toBe(before + 1);

    // another config object (a changed var) loads afresh; an unknown tenant is null
    const config2 = loadConfig({ ...(env as object), DEVICE_SCOPES: "{}" } as never, ADAPTER_KINDS, CAPABILITIES_BY_KIND)!;
    expect(config2).not.toBe(config);
    const d = await cachedReleaseKey(env, config2, "acme");
    expect(d).not.toBeNull();
    expect(d).not.toBe(a);
    expect(await cachedReleaseKey(env, config, "beta")).toBeNull();
  });

  it("the key memo holds no key text, and a failed load is remembered for that same secret text only (one import)", async () => {
    const env = baseEnv();
    const config = loadConfig(env as never, ADAPTER_KINDS, CAPABILITIES_BY_KIND)!;
    // the memo is keyed on a digest: no memo entry holds the secret text
    await cachedReleaseKey(env, config, "acme");
    expect(releaseKeyMemoHoldsText(config, KEY_JWK)).toBe(false);
    // the right point but another scalar: the id check passes and the probe fails
    const wrongD = JSON.stringify({ ...testServerKeyJwk(), d: testServerKeyJwk("otherServerKey").d });
    const bad = baseEnv({ PP_RELEASE_KEY_ACME: wrongD });
    const importKey = vi.spyOn(crypto.subtle, "importKey");
    expect(await cachedReleaseKey(bad, config, "acme")).toBeNull();
    const first = importKey.mock.calls.length;
    expect(first).toBeGreaterThan(0);
    for (let i = 0; i < 5; i++) expect(await cachedReleaseKey(bad, config, "acme")).toBeNull();
    expect(importKey.mock.calls.length).toBe(first);
    expect(releaseKeyMemoHoldsText(config, wrongD)).toBe(false);
    // a changed text still loads
    const good = await cachedReleaseKey(env, config, "acme");
    expect(good).not.toBeNull();
    expect(importKey.mock.calls.length).toBeGreaterThan(first);
  });

  it("the entry's default fetch answers an empty 404 when called without a request, env or context", async () => {
    const entry = (await import("../../src/entry")).default;
    for (const args of [[], [undefined, undefined, undefined], ["https://approve.acme.example/device/v1/release", {}, {}], [req(), undefined, undefined]] as unknown[][]) {
      const res = await (entry.fetch as (...a: unknown[]) => Promise<Response>)(...args);
      expect([res.status, await res.text()], String(args.length)).toEqual([404, ""]);
    }
    // with no DEVICE_RELEASE the real entry serves no host
    const res = await entry.fetch(req(), baseEnv({ DEVICE_RELEASE: undefined }) as never, { waitUntil: () => undefined } as never);
    expect([res.status, await res.text()]).toEqual([404, ""]);
  });

  it("VAULT_LIMITS is unchanged by the device path (the device value bound is PROTOCOL.md's 32 768)", () => {
    expect(VAULT_LIMITS.maxValueBytes).toBe(16384);
  });
});

// ---------------------------------------------------------------- VB-05: ready before the verifier

/** The `AUDIT` lines among `lines`, parsed. */
function auditOf(lines: readonly string[]): Array<Record<string, unknown>> {
  return lines.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
}

/** A vault entry that throws `VaultError(code)` on its first `failures` fetches, then serves `material`. */
function flaky(failures: number, code: VaultError["code"] = "unavailable", material: Material = VAULT["cf-prod"]!, delayMs = 0): () => unknown {
  let n = 0;
  return () =>
    new Promise((resolve, reject) => {
      const fail = n++ < failures;
      setTimeout(() => (fail ? reject(new VaultError(code)) : resolve(structuredClone(material))), delayMs);
    });
}

const READY_TIMEOUT = { status: 200, body: { ok: false, code: "unavailable", retryAfterSeconds: 5 } };

describe("device/release-route: ready before the verifier (VB-05, C6, N5)", () => {
  it("every path, method, query, size and config refusal answers before checkDeviceRequest and ready are called", async () => {
    const config = loadConfig(baseEnv() as never, ADAPTER_KINDS, CAPABILITIES_BY_KIND)!;
    expect(config).not.toBeNull();
    const acme = config.deviceRelease.get("acme")!;
    const noScopeFor = { size: 1, keys: () => ["x"][Symbol.iterator](), get: () => undefined };
    const erroring = new ReadableStream({
      pull(c) {
        c.error(new Error("stream failed"));
      },
    });
    // every refusal the handler and `release` make before their ready call, read from the code in order
    const cases: Array<[string, Request, Parameters<typeof harness>[0], number]> = [
      ["an unparseable URL", { url: "not a url", method: "POST", headers: new Headers(), body: null } as unknown as Request, {}, 404],
      ["a host DEVICE_RELEASE does not name", req({ url: "https://approve.beta.example/device/v1/release" }), {}, 404],
      ["a host with a port", req({ url: `https://${HOST}:8443/device/v1/release` }), {}, 404],
      ["absent DEVICE_RELEASE", req(), { env: baseEnv({ DEVICE_RELEASE: undefined }) }, 404],
      ["an unparseable DEVICE_RELEASE", req(), { env: baseEnv({ DEVICE_RELEASE: "not json" }) }, 404],
      ["another path", req({ url: `https://${HOST}/device/v1/approvals` }), {}, 404],
      ["an encoded path", req({ url: `https://${HOST}/device/v1/%72elease` }), {}, 404],
      ["GET", req({ method: "GET" }), {}, 405],
      ["PUT", req({ method: "PUT" }), {}, 405],
      ["a query", req({ url: `${URL_OK}?x=1` }), {}, 400],
      ["a ? in the fragment", req({ url: `${URL_OK}#?x=1` }), {}, 400],
      ["65 537 bytes", req({ body: new Uint8Array(65537) }), {}, 413],
      ["a body stream that fails", req({ body: erroring }), {}, 400],
      ["a content-digest over 4096", req({ headers: { "content-digest": "x".repeat(4097) } }), {}, 400],
      ["a signature-input over 4096", req({ headers: { "signature-input": "x".repeat(4097) } }), {}, 400],
      ["a signature over 4096", req({ headers: { signature: "x".repeat(4097) } }), {}, 400],
      ["an invalid whole config", req(), { env: baseEnv({ SCOPES: "{" }) }, 200],
      ["a config loader that throws", req(), { config: () => { throw new Error("config"); } }, 200],
      ["no DEVICE_RELEASE entry for the tenant in the config", req(), { config: () => ({ ...config, deviceRelease: new Map() }) as VaultConfig }, 200],
      ["the config's entry names another host", req(), { config: () => ({ ...config, deviceRelease: new Map([["acme", { ...acme, host: "other.example" }]]) }) as VaultConfig }, 200],
      ["no DEVICE_SCOPES", req(), { env: baseEnv({ DEVICE_SCOPES: undefined }) }, 200],
      ["no DEVICE_SCOPES for the tenant", req(), { env: baseEnv({ DEVICE_SCOPES: "{}" }) }, 200],
      ["a scope that does not resolve", req(), { config: () => ({ ...config, deviceScopes: new Map([["acme", noScopeFor]]) }) as unknown as VaultConfig }, 200],
      ["no CONNECT", req(), { env: baseEnv({ CONNECT: undefined }) }, 200],
      ["no token", req(), { env: baseEnv({ OP_TOKEN_A: undefined }) }, 200],
      ["no adapter for the scope's kind", req(), { adapterFor: () => undefined }, 200],
      ["an adapter builder that throws", req(), { adapterFor: () => { throw new Error("build"); } }, 200],
      ["no release key", req(), { env: baseEnv({ PP_RELEASE_KEY_ACME: undefined }) }, 200],
      ["a release key of another point", req(), { env: baseEnv({ PP_RELEASE_KEY_ACME: JSON.stringify(testServerKeyJwk("otherServerKey")) }) }, 200],
      ["a release key loader that rejects", req(), { releaseKey: () => Promise.reject(new Error("key")) }, 200],
    ];
    for (const [name, r, opts, status] of cases) {
      // a cold namespace behind CONNECT (unless the case removes it): a ready call would show in either count
      const h = harness({ ready: "cold", ...opts });
      const { value, lines } = await capture(async () => answer(await handleDeviceRelease(r, h.deps)));
      expect(value.status, name).toBe(status);
      if (status === 200) expect(value, name).toMatchObject(UNAVAILABLE);
      expect(h.check, name).not.toHaveBeenCalled();
      expect(h.readyCalls, name).toEqual([]);
      expect(h.ns.readyCount(), name).toBe(0);
      expect(h.verify, name).not.toHaveBeenCalled();
      expect(h.stub.fetches, name).toEqual([]);
      // a request refused before ready carries neither key (C13)
      for (const a of auditOf(lines)) {
        expect(Object.hasOwn(a, "connect"), name).toBe(false);
        expect(Object.hasOwn(a, "readyMs"), name).toBe(false);
      }
    }
  });

  it("a refused pre-check (unsigned, forged, stale, revoked device, rate-limited) is answered as the same refusal from the full verify would be, and neither ready nor verifyDeviceRelease nor Connect saw a call", async () => {
    const refusals: Array<[string, unknown]> = [
      ["unsigned", { ok: false, http: 401, reason: "invalid_signature" }],
      ["forged", { ok: false, http: 401, reason: "invalid_signature" }],
      ["stale", { ok: false, http: 401, reason: "stale" }],
      ["an unknown device", { ok: false, http: 401, reason: "unknown_device" }],
      ["a revoked device", { ok: false, http: 403 }],
      ["rate-limited", { ok: false, http: 429, retryAfterSeconds: 7 }],
      ["rate-limited, no hint", { ok: false, http: 429 }],
      ["rate-limited, a long hint", { ok: false, http: 429, retryAfterSeconds: 3600 }],
      ["a malformed request", { ok: false, http: 400 }],
      ["the policy", { ok: false, code: "policy" }],
      ["not found", { ok: false, code: "not_found" }],
      ["an RPC answer with Symbol.dispose", Object.assign({ ok: false, http: 401, reason: "stale" }, { [Symbol.dispose]: () => undefined })],
    ];
    const strip = (a: Record<string, unknown>) => {
      const { ms: _ms, connect: _c, readyMs: _r, ...rest } = a;
      return rest;
    };
    for (const [name, refusalAnswer] of refusals) {
      const pre = harness({ ready: "cold", check: () => refusalAnswer });
      const full = harness({ ready: "warm", answer: refusalAnswer });
      const a = await capture(async () => {
        const res = await handleDeviceRelease(req(), pre.deps);
        return { headers: [...res.headers], ...(await answer(res)) };
      });
      const b = await capture(async () => {
        const res = await handleDeviceRelease(req(), full.deps);
        return { headers: [...res.headers], ...(await answer(res)) };
      });
      // the same status, headers and body as the full verify's refusal
      expect(a.value, name).toEqual(b.value);
      expect(full.verify, name).toHaveBeenCalledTimes(1);
      // and then nothing: no ready, no verify, no Connect
      expect(pre.check, name).toHaveBeenCalledTimes(1);
      expect(pre.readyCalls, name).toEqual([]);
      expect(pre.ns.readyCount(), name).toBe(0);
      expect(pre.verify, name).not.toHaveBeenCalled();
      expect(pre.stub.fetches, name).toEqual([]);
      expect(pre.log, name).toEqual(["check"]);
      // the same audit line, without the ready keys (C13)
      const [la] = auditOf(a.lines);
      const [lb] = auditOf(b.lines);
      expect(auditOf(a.lines).length, name).toBe(1);
      expect(strip(la!), name).toEqual(strip(lb!));
      expect([Object.hasOwn(la!, "connect"), Object.hasOwn(la!, "readyMs")], name).toEqual([false, false]);
    }
  });

  it("a verifier without checkDeviceRequest, a throwing or slow one, and a malformed answer are unavailable with no ready call", async () => {
    const verify = vi.fn(async () => okAnswer());
    const verifiers: Array<[string, unknown]> = [
      ["no checkDeviceRequest", { verifyDeviceRelease: verify }],
      ["a checkDeviceRequest that is not a function", { checkDeviceRequest: "yes", verifyDeviceRelease: verify }],
      ["a null binding", null],
    ];
    for (const [name, verifier] of verifiers) {
      const h = harness({ ready: "cold", verifier, bareVerifier: true });
      const { value, lines } = await capture(async () => answer(await handleDeviceRelease(req(), h.deps)));
      expect(value, name).toMatchObject(UNAVAILABLE);
      expect(h.readyCalls, name).toEqual([]);
      expect(h.ns.readyCount(), name).toBe(0);
      expect(h.stub.fetches, name).toEqual([]);
      for (const a of auditOf(lines)) expect([a.code, Object.hasOwn(a, "connect"), Object.hasOwn(a, "readyMs")], name).toEqual(["unavailable", false, false]);
    }
    expect(verify).not.toHaveBeenCalled();
    const checks: Array<[string, unknown]> = [
      ["a rejection", () => Promise.reject(new Error("SECRET-canary-check"))],
      ["a synchronous throw", () => { throw new Error("SECRET-canary-check-sync"); }],
      ["a hang", () => new Promise(() => undefined)],
      ["undefined", () => undefined],
      ["null", () => null],
      ["a string", () => "ok"],
      ["an array", () => [{ ok: true }]],
      ["ok not boolean", { ok: "true" }],
      ["ok true with a stray member", { ok: true, extra: 1 }],
      ["ok true with an undefined member", { ok: true, extra: undefined }],
      ["the full verify's ok answer", okAnswer()],
      ["ok true with a code", { ok: true, code: "no_grant" }],
      ["ok false with neither", { ok: false }],
      ["an unknown code", { ok: false, code: "denied" }],
      ["an unknown http", { ok: false, http: 500 }],
      ["401 without a reason", { ok: false, http: 401 }],
      ["an http with a stray member", { ok: false, http: 403, extra: 1 }],
      ["a retryAfterSeconds of 0", { ok: false, http: 429, retryAfterSeconds: 0 }],
      ["a class instance", () => new (class { ok = true; })()],
    ];
    for (const [name, check] of checks) {
      const h = harness({ ready: "cold", check, timeouts: { verifyMs: 50 } });
      const { value, lines } = await capture(async () => answer(await handleDeviceRelease(req(), h.deps)));
      expect(value, name).toMatchObject(UNAVAILABLE);
      expect(h.check, name).toHaveBeenCalledTimes(1);
      expect(h.readyCalls, name).toEqual([]);
      expect(h.ns.readyCount(), name).toBe(0);
      expect(h.verify, name).not.toHaveBeenCalled();
      expect(h.stub.fetches, name).toEqual([]);
      expect(lines.join("\n"), name).not.toContain("canary");
      for (const a of auditOf(lines)) expect([a.code, Object.hasOwn(a, "connect"), Object.hasOwn(a, "readyMs")], name).toEqual(["unavailable", false, false]);
    }
    // exactly { ok: true } passes, also as Workers RPC delivers it (a Symbol.dispose member)
    for (const [name, pass] of [
      ["plain", { ok: true }],
      ["with Symbol.dispose", Object.assign({ ok: true }, { [Symbol.dispose]: () => undefined })],
    ] as Array<[string, unknown]>) {
      const h = harness({ ready: "cold", check: () => pass });
      expect(((await answer(await handleDeviceRelease(req(), h.deps))).body as { ok: boolean }).ok, name).toBe(true);
      expect(h.verify, name).toHaveBeenCalledTimes(1);
    }
    // the pre-check's limit is VERIFY_TIMEOUT_MS, as the verify's
    const slow = harness({ ready: "cold", check: () => new Promise(() => undefined) });
    const started = Date.now();
    expect(await answer(await handleDeviceRelease(req(), slow.deps))).toMatchObject(UNAVAILABLE);
    expect(Date.now() - started).toBeGreaterThanOrEqual(VERIFY_TIMEOUT_MS - 50);
    expect(slow.readyCalls).toEqual([]);
  }, 20_000);

  it(
    "ready timing out is unavailable with a 5 second hint and verifyDeviceRelease saw no call",
    async () => {
      expect([CONNECT_READY_MS, CONNECT_READY_RETRY_AFTER_S]).toEqual([6500, 5]);
      // a stub that rejects or throws is a timeout at once (the port never rejects)
      for (const ready of ["failing", "throwing"] as const) {
        const h = harness({ ready });
        const { value, lines } = await capture(async () => answer(await handleDeviceRelease(req(), h.deps)));
        expect(value, ready).toEqual({ ...READY_TIMEOUT, text: JSON.stringify(READY_TIMEOUT.body) });
        expect(h.check, ready).toHaveBeenCalledTimes(1);
        expect(h.verify, ready).not.toHaveBeenCalled();
        expect(h.stub.fetches, ready).toEqual([]);
        expectOneReady(h.readyCalls, ready);
        expect(auditOf(lines).map((a) => [a.event, a.code, a.connect]), ready).toEqual([["vault.device-release", "unavailable", "timeout"]]);
      }
      // a ready port that rejects or answers anything else (an injected port; the real one never does) is the same
      for (const [name, ready] of [
        ["rejects", () => Promise.reject(new Error("ready"))],
        ["throws", () => { throw new Error("ready"); }],
        ["answers another value", () => Promise.resolve("ready" as never)],
        ["answers timeout", () => Promise.resolve("timeout" as const)],
      ] as Array<[string, AdapterPort["ready"]]>) {
        const h = harness();
        h.deps.adapterFor = withReady(h.deps.adapterFor, ready);
        expect(await answer(await handleDeviceRelease(req(), h.deps)), name).toMatchObject(READY_TIMEOUT);
        expect(h.verify, name).not.toHaveBeenCalled();
      }
      // a stub still starting is cut at CONNECT_READY_MS
      const h = harness({ ready: "never" });
      const started = Date.now();
      const { value, lines } = await capture(async () => answer(await handleDeviceRelease(req(), h.deps)));
      const took = Date.now() - started;
      expect(value).toMatchObject(READY_TIMEOUT);
      expect(took).toBeGreaterThanOrEqual(CONNECT_READY_MS - 50);
      expect(took).toBeLessThan(CONNECT_READY_MS + 1500);
      expect(h.verify).not.toHaveBeenCalled();
      expect(h.stub.fetches).toEqual([]);
      const [line] = auditOf(lines);
      expect([line!.connect, typeof line!.readyMs]).toEqual(["timeout", "number"]);
      expect(line!.readyMs as number).toBeGreaterThanOrEqual(CONNECT_READY_MS - 50);
    },
    20_000,
  );

  it("check, ready-settled, verify, fetch happen in that order", async () => {
    const two = JSON.stringify({
      acme: {
        [ALICE_REF]: { slot: "a", adapter: "onepassword-connect", user: "alice", container: { endpoint: ENDPOINT, namespace: TEST_NAMESPACES.alice } },
        [BOB_REF]: { slot: "b", adapter: "onepassword-connect", user: "bob", container: { endpoint: ENDPOINT, namespace: TEST_NAMESPACES.bob } },
      },
    });
    for (const ready of ["cold", "warm", { after: 80, outcome: "cold" }, { after: 80, outcome: "warm" }] as FakeReady[]) {
      const name = JSON.stringify(ready);
      // two scopes for the tenant: still one ready per request (one transport)
      const h = harness({ ready, env: baseEnv({ DEVICE_SCOPES: two }) });
      const got = await answer(await handleDeviceRelease(req(), h.deps));
      expect((got.body as { ok: boolean }).ok, name).toBe(true);
      const outcome = typeof ready === "string" ? ready : ready.outcome;
      expect(h.log, name).toEqual(["check", "ready", `ready-settled:${outcome}`, "verify", "fetch:cf-prod"]);
      expectOneReady(h.readyCalls, name);
      expect(h.ns.names, name).toEqual(["connect"]);
    }
  });

  it("a cold ready plus one failing fetch still releases within the post-verify budget", async () => {
    expect([COLD_RETRY_DELAY_MS, COLD_RETRY_MIN_BUDGET_MS]).toEqual([500, 600]);
    const h = harness({ ready: "cold", adapter: stubAdapter({ "cf-prod": flaky(1) }) });
    const started = Date.now();
    const got = await answer(await handleDeviceRelease(req(), h.deps));
    const took = Date.now() - started;
    const body = got.body as { ok: boolean; values: unknown; serverSignature: string };
    expect(body.ok).toBe(true);
    expect(h.log).toEqual(["check", "ready", "ready-settled:cold", "verify", "fetch:cf-prod", "fetch:cf-prod"]);
    expect(took).toBeGreaterThanOrEqual(COLD_RETRY_DELAY_MS - 20);
    expect(took).toBeLessThan(POST_VERIFY_BUDGET_MS);
    const opened = await checkRelease({ deviceId: H.deviceId, approvalId: H.approvalId, requestDigest: H.requestDigest, mapping: H.mapping, serverPoint: testServerPoint().point, recipient: await vectorRecipient(), values: body.values, serverSignature: body.serverSignature });
    expect(opened).toEqual({ ok: true, plaintexts: { CLOUDFLARE_API_TOKEN: VALUE_TOKEN, CLOUDFLARE_ACCOUNT_ID: VALUE_ACCOUNT } });

    // per entry: each item may fail once
    const other: Material = { version: "1", fields: [{ name: "credential", value: "other-value-0123" }], locators: [] };
    const entries = [
      { name: "A_TOKEN", ref: "cf-prod", field: "credential" },
      { name: "B_OTHER", ref: "other", field: "credential" },
    ];
    const both = harness({ ready: "cold", answer: okAnswer({ entries }), adapter: stubAdapter({ "cf-prod": flaky(1), other: flaky(1, "unavailable", other) }) });
    expect(((await answer(await handleDeviceRelease(req(), both.deps))).body as { ok: boolean }).ok).toBe(true);
    expect(both.stub.fetches.map((f) => f.ref)).toEqual(["cf-prod", "cf-prod", "other", "other"]);

    // exactly one retry: a second unavailable is the answer, with the grant burned and nothing released
    const twice = harness({ ready: "cold", adapter: stubAdapter({ "cf-prod": flaky(2) }) });
    expect(await answer(await handleDeviceRelease(req(), twice.deps))).toMatchObject(UNAVAILABLE);
    expect(twice.stub.fetches.map((f) => f.ref)).toEqual(["cf-prod", "cf-prod"]);
    expect(twice.verify).toHaveBeenCalledTimes(1);
  });

  it("no retry is made when under 600 ms of budget remain", async () => {
    // the whole budget is under 600 ms
    const small = harness({ ready: "cold", adapter: stubAdapter({ "cf-prod": flaky(1) }), timeouts: { postVerifyMs: COLD_RETRY_MIN_BUDGET_MS - 50 } });
    expect(await answer(await handleDeviceRelease(req(), small.deps))).toMatchObject(UNAVAILABLE);
    expect(small.stub.fetches.map((f) => f.ref)).toEqual(["cf-prod"]);
    // an earlier item used the budget down to under 600 ms
    const other: Material = { version: "1", fields: [{ name: "credential", value: "other-value-0123" }], locators: [] };
    const entries = [
      { name: "A_OTHER", ref: "other", field: "credential" },
      { name: "B_TOKEN", ref: "cf-prod", field: "credential" },
    ];
    const used = harness({ ready: "cold", answer: okAnswer({ entries }), adapter: stubAdapter({ other: flaky(0, "unavailable", other, 200), "cf-prod": flaky(1) }), timeouts: { postVerifyMs: 750 } });
    expect(await answer(await handleDeviceRelease(req(), used.deps))).toMatchObject(UNAVAILABLE);
    expect(used.stub.fetches.map((f) => f.ref)).toEqual(["other", "cf-prod"]);
    // the same with budget to spare retries and releases
    const spare = harness({ ready: "cold", answer: okAnswer({ entries }), adapter: stubAdapter({ other: flaky(0, "unavailable", other, 200), "cf-prod": flaky(1) }), timeouts: { postVerifyMs: 2000 } });
    expect(((await answer(await handleDeviceRelease(req(), spare.deps))).body as { ok: boolean }).ok).toBe(true);
    expect(spare.stub.fetches.map((f) => f.ref)).toEqual(["other", "cf-prod", "cf-prod"]);
  });

  it("the first attempt, the pause and the retry share one adapter window (R7)", async () => {
    // a first attempt failing at 150 ms in a 700 ms window: the retry gets what is left (about 50 ms) and hangs
    let n = 0;
    const slowThenHang = () => (n++ === 0 ? flaky(1, "unavailable", VAULT["cf-prod"]!, 150)() : new Promise(() => undefined));
    const h = harness({ ready: "cold", adapter: stubAdapter({ "cf-prod": slowThenHang }), timeouts: { adapterMs: 700 } });
    const started = Date.now();
    expect(await answer(await handleDeviceRelease(req(), h.deps))).toMatchObject(UNAVAILABLE);
    const took = Date.now() - started;
    expect(h.stub.fetches.map((f) => f.ref)).toEqual(["cf-prod", "cf-prod"]);
    expect(took).toBeGreaterThanOrEqual(650);
    expect(took).toBeLessThan(700 + 300);
    // a window with less than the pause left after the first attempt makes no retry
    const short = harness({ ready: "cold", adapter: stubAdapter({ "cf-prod": flaky(1, "unavailable", VAULT["cf-prod"]!, 150) }), timeouts: { adapterMs: 600 } });
    expect(await answer(await handleDeviceRelease(req(), short.deps))).toMatchObject(UNAVAILABLE);
    expect(short.stub.fetches.map((f) => f.ref)).toEqual(["cf-prod"]);
    // a window that ran out during the pause starts no retry (the clock jumps 800 ms while it waits)
    let offset = 0;
    const jumpy = harness({
      ready: "cold",
      adapter: stubAdapter({
        "cf-prod": () => {
          setTimeout(() => (offset += 800), COLD_RETRY_DELAY_MS / 2);
          return Promise.reject(new VaultError("unavailable"));
        },
      }),
      timeouts: { adapterMs: 1000 },
    });
    jumpy.deps.now = () => Date.now() + offset;
    expect(await answer(await handleDeviceRelease(req(), jumpy.deps))).toMatchObject(UNAVAILABLE);
    expect(jumpy.stub.fetches.map((f) => f.ref)).toEqual(["cf-prod"]);
    // an attempt that used up the window itself is not retried
    const hang = harness({ ready: "cold", adapter: stubAdapter({ "cf-prod": () => new Promise(() => undefined) }), timeouts: { adapterMs: 100 } });
    expect(await answer(await handleDeviceRelease(req(), hang.deps))).toMatchObject(UNAVAILABLE);
    expect(hang.stub.fetches.map((f) => f.ref)).toEqual(["cf-prod"]);
  });

  it("a window with no room for the pause answers at once, without pausing first (C7, M1-vault N2)", async () => {
    // budget to spare, but a 200 ms adapter window: the gate refuses before the 500 ms pause
    const h = harness({ ready: "cold", adapter: stubAdapter({ "cf-prod": flaky(1) }), timeouts: { adapterMs: 200 } });
    const started = Date.now();
    expect(await answer(await handleDeviceRelease(req(), h.deps))).toMatchObject(UNAVAILABLE);
    const took = Date.now() - started;
    expect(h.stub.fetches.map((f) => f.ref)).toEqual(["cf-prod"]);
    expect(took).toBeLessThan(COLD_RETRY_DELAY_MS / 2);
  });

  it("a warm request makes no retry", async () => {
    for (const [name, opts] of [
      ["a warm namespace", { ready: "warm" as const }],
      ["a fetcher binding (always warm)", {}],
    ] as Array<[string, Parameters<typeof harness>[0]]>) {
      const h = harness({ ...opts, adapter: stubAdapter({ "cf-prod": flaky(1) }) });
      expect(await answer(await handleDeviceRelease(req(), h.deps)), name).toMatchObject(UNAVAILABLE);
      expect(h.stub.fetches.map((f) => f.ref), name).toEqual(["cf-prod"]);
    }
  });

  it("after a cold ready, no other code is retried", async () => {
    for (const code of ["not_found", "forbidden", "auth_failed", "throttled", "expired", "malformed_entry"] as const) {
      const h = harness({ ready: "cold", adapter: stubAdapter({ "cf-prod": flaky(1, code) }) });
      const got = await answer(await handleDeviceRelease(req(), h.deps));
      expect((got.body as { ok: boolean }).ok, code).toBe(false);
      expect(h.stub.fetches.map((f) => f.ref), code).toEqual(["cf-prod"]);
    }
  });

  it("after a cold ready, only a real VaultError with an own code unavailable is retried (S1)", async () => {
    const proto = (code: unknown, how: "inherited" | "accessor") => {
      if (how === "accessor") return Object.create(VaultError.prototype, { code: { get: () => code, enumerable: true } }) as unknown;
      return Object.create(Object.assign(Object.create(VaultError.prototype) as object, { code })) as unknown;
    };
    const lookalike = Object.assign(new Error("papers-please vault: unavailable"), { name: "VaultError", code: "unavailable" });
    const caused = Object.assign(new VaultError("not_found"), { cause: new VaultError("unavailable") });
    const throwsOnce = (thrown: unknown) => {
      let n = 0;
      return () => (n++ === 0 ? Promise.reject(thrown) : Promise.resolve(VAULT["cf-prod"]));
    };
    for (const [name, thrown] of [
      ["a plain Error", new Error("boom")],
      ["a plain Error named VaultError with an own code unavailable", lookalike],
      ["VaultError's prototype with an inherited code", proto("unavailable", "inherited")],
      ["VaultError's prototype with an accessor code", proto("unavailable", "accessor")],
      ["another code whose cause is a VaultError unavailable", caused],
      ["a string", "unavailable"],
    ] as Array<[string, unknown]>) {
      const h = harness({ ready: "cold", adapter: stubAdapter({ "cf-prod": throwsOnce(thrown) }) });
      const got = await answer(await handleDeviceRelease(req(), h.deps));
      expect((got.body as { ok: boolean }).ok, name).toBe(false);
      expect(h.stub.fetches.map((f) => f.ref), name).toEqual(["cf-prod"]);
    }
    // the control: a real VaultError("unavailable") is still retried once and releases
    const real = harness({ ready: "cold", adapter: stubAdapter({ "cf-prod": throwsOnce(new VaultError("unavailable")) }) });
    expect(((await answer(await handleDeviceRelease(req(), real.deps))).body as { ok: boolean }).ok).toBe(true);
    expect(real.stub.fetches.map((f) => f.ref)).toEqual(["cf-prod", "cf-prod"]);
  });

  it("after a cold ready, a retry that fails answers the retry's own error, not the first (S6 simp-2)", async () => {
    const thenFails = (second: VaultError) => {
      let n = 0;
      return () => Promise.reject(n++ === 0 ? new VaultError("unavailable") : second);
    };
    // the retry fails not_found: the answer is not_found
    const notFound = harness({ ready: "cold", adapter: stubAdapter({ "cf-prod": thenFails(new VaultError("not_found")) }) });
    expect(await answer(await handleDeviceRelease(req(), notFound.deps))).toMatchObject({ status: 200, body: { ok: false, code: "not_found" } });
    expect(notFound.stub.fetches.map((f) => f.ref)).toEqual(["cf-prod", "cf-prod"]);
    // the retry fails throttled with a hint: unavailable with that hint
    const throttled = harness({ ready: "cold", adapter: stubAdapter({ "cf-prod": thenFails(new VaultError("throttled", 7)) }) });
    expect(await answer(await handleDeviceRelease(req(), throttled.deps))).toMatchObject({ status: 200, body: { ok: false, code: "unavailable", retryAfterSeconds: 7 } });
    expect(throttled.stub.fetches.map((f) => f.ref)).toEqual(["cf-prod", "cf-prod"]);
  });

  it("the pre-check's argument is its own: a pre-check that mutates it does not change what the verify receives (N5)", async () => {
    const h = harness({
      check: (a: unknown) => {
        const o = a as Record<string, unknown>;
        o.host = "evil.example";
        o.signature = "pp=:forged:";
        o.extra = 1;
        return { ok: true };
      },
    });
    expect(((await answer(await handleDeviceRelease(req(), h.deps))).body as { ok: boolean }).ok).toBe(true);
    const args = h.verify.mock.calls[0]![0] as Record<string, unknown>;
    expect([args.host, args.signature, Object.hasOwn(args, "extra")]).toEqual([HOST, SIG_HEADERS.signature, false]);
  });

  it("readyMs is a whole number of ms in 0..CONNECT_READY_MS; a clock difference that is not finite writes 0 (N2)", async () => {
    for (const [name, after, want] of [
      ["a clock that jumps 9.5 s during ready", (t: number) => t + 9500, CONNECT_READY_MS],
      ["a clock that goes back during ready", (t: number) => t - 500, 0],
      ["a clock that is NaN after ready", () => Number.NaN, 0],
      ["a clock that is Infinity after ready", () => Number.POSITIVE_INFINITY, 0],
    ] as Array<[string, (t: number) => number, number]>) {
      const h = harness({ ready: "cold" });
      let settled = false;
      h.deps.now = () => (settled ? after(Date.now()) : Date.now());
      h.deps.adapterFor = withReady(h.deps.adapterFor, async () => {
        settled = true;
        return "cold";
      });
      const { lines } = await capture(async () => answer(await handleDeviceRelease(req(), h.deps)));
      const [line] = auditOf(lines);
      expect(line!.readyMs, name).toBe(want);
      expect(Number.isSafeInteger(line!.readyMs), name).toBe(true);
    }
  });

  it("the vault.device-release line carries connect and readyMs on success and on every failure that reached ready", async () => {
    const scenarios: Array<[string, Parameters<typeof harness>[0], string, string]> = [
      ["a cold release", { ready: { after: 60, outcome: "cold" } }, "ok", "cold"],
      ["a warm release", { ready: "warm" }, "ok", "warm"],
      ["a verifier refusal", { ready: "warm", answer: { ok: false, code: "no_grant" } }, "no_grant", "warm"],
      ["a verifier 401", { ready: "cold", answer: { ok: false, http: 401, reason: "stale" } }, "unauthorized", "cold"],
      ["a fetch failure", { ready: "cold", adapter: stubAdapter({ "cf-prod": flaky(2) }) }, "unavailable", "cold"],
      ["a ready timeout", { ready: "failing" }, "unavailable", "timeout"],
    ];
    for (const [name, opts, code, connect] of scenarios) {
      const h = harness(opts);
      const { lines } = await capture(async () => handleDeviceRelease(req(), h.deps));
      const audit = auditOf(lines);
      expect(audit.map((a) => [a.event, a.code, a.connect]), name).toEqual([["vault.device-release", code, connect]]);
      const readyMs = audit[0]!.readyMs;
      expect(Number.isSafeInteger(readyMs), name).toBe(true);
      expect(readyMs as number, name).toBeGreaterThanOrEqual(name === "a cold release" ? 50 : 0);
      expect(readyMs as number, name).toBeLessThanOrEqual(audit[0]!.ms as number);
    }
  });
});

describe("device/release-route: one bound for the whole request (VB-05 follow-up)", () => {
  // H5: real time, taken before any test fakes timers, so a forced delay or stall still takes real time under fake timers
  const realSetTimeout = globalThis.setTimeout.bind(globalThis);
  const realNow = Date.now.bind(Date);
  // H5 F1: a test that times out never reaches its own finally; real timers come back here whatever happened
  afterEach(() => vi.useRealTimers());

  /**
   * A harness whose clock runs `offset` ms ahead of real time: `readyJump` is
   * added while ready settles, `verifyJump` while the verifier answers, and
   * `fetchJump` while the one Connect read runs (before it answers).
   * With `fixed`, the clock is a fixed base plus `offset` and does not move with
   * real time, so a boundary case is exact (H4); tests that measure real time
   * keep the default. `realDelayMs` makes the pre-check take that much real
   * time (forces the timing that made exact boundaries flip on the real clock).
   */
  function clocked(o: { ready: "warm" | "cold"; readyJump: number | "limit"; verifyJump: number; checkJump?: number; fixed?: boolean; realDelayMs?: number; fetch?: () => unknown; fetchJump?: number; timeouts?: DeviceReleaseDeps["timeouts"] }) {
    let offset = 0;
    const limits: number[] = [];
    const fetch = o.fetch ?? (() => VAULT["cf-prod"]!);
    const h = harness({
      adapter: stubAdapter({
        "cf-prod": () => {
          offset += o.fetchJump ?? 0;
          return fetch();
        },
      }),
      ...(o.timeouts === undefined ? {} : { timeouts: o.timeouts }),
    });
    const base = Date.now();
    h.deps.now = o.fixed === true ? () => base + offset : () => Date.now() + offset;
    h.deps.adapterFor = withReady(h.deps.adapterFor, async (limitMs) => {
      limits.push(limitMs);
      // "limit": the ready answers 20 ms inside its limit (a port answers "timeout" at the limit itself)
      offset += o.readyJump === "limit" ? limitMs - 20 : o.readyJump;
      return o.ready;
    });
    const inner = h.deps.verifier() as { checkDeviceRequest(a: unknown): Promise<unknown>; verifyDeviceRelease(a: unknown): Promise<unknown> };
    h.deps.verifier = () => ({
      checkDeviceRequest: async (a: unknown) => {
        const r = await inner.checkDeviceRequest(a);
        if (o.realDelayMs !== undefined) await new Promise((done) => realSetTimeout(done, o.realDelayMs));
        offset += o.checkJump ?? 0;
        return r;
      },
      verifyDeviceRelease: async (a: unknown) => {
        const r = await inner.verifyDeviceRelease(a);
        offset += o.verifyJump;
        return r;
      },
    });
    return { h, clock: () => h.deps.now(), limits };
  }

  it("the ready limit shrinks with the time the pre-check took and never lets the request pass 9 s", async () => {
    expect(POST_READY_RESERVE_MS).toBe(500);
    // H5: a clock that does not move with real time, so the limit is the formula exactly; every case also spends
    // 60 ms of real time in the pre-check, which must not count (on the real clock it took the limit below want - 50)
    const exact = { fixed: true, realDelayMs: 60 } as const;
    // limit = min(CONNECT_READY_MS, REQUEST_BUDGET_MS - elapsed - VERIFY_TIMEOUT_MS - POST_READY_RESERVE_MS)
    for (const [checkJump, timeouts, want] of [
      [0, undefined, 6500],
      [1000, undefined, 5500],
      [2000, undefined, 4500],
      [0, { requestMs: 5000 }, 2500],
      [2000, { requestMs: 5000 }, 500],
      [0, { requestMs: 5000, verifyMs: 1000 }, 3500],
      // the smallest positive limit: the port is asked with 1 ms
      [2499, { requestMs: 5000 }, 1],
    ] as Array<[number, DeviceReleaseDeps["timeouts"], number]>) {
      const name = `${checkJump} ms ${JSON.stringify(timeouts)}`;
      const c = clocked({ ready: "cold", readyJump: 0, verifyJump: 0, checkJump, ...exact, ...(timeouts === undefined ? {} : { timeouts }) });
      expect((await answer(await handleDeviceRelease(req(), c.h.deps))).body, name).toMatchObject({ ok: true });
      expect(c.limits, name).toEqual([want]);
    }
    // a limit that is not positive is the ready timeout at once: the port is not asked, verifyDeviceRelease is not called
    for (const [checkJump, timeouts] of [
      // a limit of exactly 0 (1 ms past the 1 ms case above)
      [2500, { requestMs: 5000 }],
      [2600, { requestMs: 5000 }],
      [9500, undefined],
    ] as Array<[number, DeviceReleaseDeps["timeouts"]]>) {
      const name = `${checkJump} ms`;
      const c = clocked({ ready: "cold", readyJump: 0, verifyJump: 0, checkJump, ...exact, ...(timeouts === undefined ? {} : { timeouts }) });
      const { value, lines } = await capture(async () => answer(await handleDeviceRelease(req(), c.h.deps)));
      expect(value, name).toMatchObject({ status: 200, body: { ok: false, code: "unavailable", retryAfterSeconds: CONNECT_READY_RETRY_AFTER_S } });
      expect(c.limits, name).toEqual([]);
      expect(c.h.readyCalls, name).toEqual([]);
      expect(c.h.verify, name).not.toHaveBeenCalled();
      expect(c.h.stub.fetches, name).toEqual([]);
      expect(auditOf(lines).map((a) => [a.code, a.connect]), name).toEqual([["unavailable", "timeout"]]);
    }
    // the slowest pre-check, a ready that takes its whole limit and the slowest verify end by 8.5 s; the 9 s cap governs the rest
    // (on the fixed clock: 2 s + a 4.5 s limit less 20 ms + 2 s = 8480 ms, with no allowance for real time)
    const worst = clocked({ ready: "cold", readyJump: "limit", verifyJump: VERIFY_TIMEOUT_MS, checkJump: VERIFY_TIMEOUT_MS, ...exact });
    const t0 = worst.clock();
    expect((await answer(await handleDeviceRelease(req(), worst.h.deps))).body).toMatchObject({ ok: true });
    expect(worst.clock() - t0).toBeLessThanOrEqual(REQUEST_BUDGET_MS - POST_READY_RESERVE_MS);
    // after it, a read that ends 1 ms inside the 9 s releases; one that ends at 9 s or later is unavailable
    for (const [fetchJump, ok] of [
      [519, true],
      [520, false],
      [POST_READY_RESERVE_MS + 100, false],
    ] as Array<[number, boolean]>) {
      const name = `fetch ${fetchJump} ms`;
      const over = clocked({ ready: "cold", readyJump: "limit", verifyJump: VERIFY_TIMEOUT_MS, checkJump: VERIFY_TIMEOUT_MS, fetchJump, ...exact });
      const r = await answer(await handleDeviceRelease(req(), over.h.deps));
      if (ok) expect(r.body, name).toMatchObject({ ok: true });
      else expect(r, name).toMatchObject(UNAVAILABLE);
      expect(over.h.verify, name).toHaveBeenCalledTimes(1);
    }
  });

  it("is 9 s from the handler's first line, inside pp's 10 s read", () => {
    expect(REQUEST_BUDGET_MS).toBe(9000);
    expect(POST_VERIFY_BUDGET_MS).toBe(7000);
  });

  it("a slow cold ready plus a 2 s verify leaves about 600 ms after the verifier, and the route answers by 9 s", async () => {
    // H5: on fake timers (setTimeout and Date), so the read is cut on the test's clock alone and real time does not count.
    // Each run forces the timing that broke this test on the real clock: 200 ms of real time in the pre-check (the S2
    // check then refused before the verify) and a 950 ms real stall as the read starts (the cut then came after 900 ms).
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
    try {
      // a read that would take 1 s is cut at what is left of the 9 s (600 ms), not at the adapter's 4 s
      let readStarted!: () => void;
      const reading = new Promise<void>((r) => (readStarted = r));
      const slow = clocked({
        ready: "cold",
        readyJump: 6400,
        verifyJump: 2000,
        realDelayMs: 200,
        fetch: () => {
          readStarted();
          const s = realNow();
          while (realNow() - s < 950);
          return new Promise((r) => setTimeout(() => r(VAULT["cf-prod"]), 1000));
        },
      });
      const t0 = slow.clock();
      const fake0 = Date.now();
      let res: Response | undefined;
      const handled = handleDeviceRelease(req(), slow.h.deps).then((r) => (res = r));
      // a route that answers before the read starts fails here, with its answer, instead of hanging on `reading`
      await Promise.race([reading, handled]);
      expect(res === undefined ? undefined : await answer(res), "answered before the read started").toBeUndefined();
      // not cut 1 ms before what is left (real time is given to anything that would settle it)
      await vi.advanceTimersByTimeAsync(599);
      await new Promise((r) => realSetTimeout(r, 20));
      expect(res, "at 599 ms").toBeUndefined();
      // cut at exactly what is left
      await vi.advanceTimersByTimeAsync(1);
      await handled;
      expect(await answer(res!)).toMatchObject(UNAVAILABLE);
      expect(Date.now() - fake0).toBe(600);
      expect(slow.h.verify).toHaveBeenCalledTimes(1);
      // the route answered at 9 s from its first line, not after it
      expect(slow.clock() - t0).toBe(REQUEST_BUDGET_MS);
      // a fast read in what is left still releases (the verifier was called and nothing was refused before it), down to
      // one that ends 1 ms inside the 9 s; a read that ends at 9 s or past it (6.4 + 2 + 0.7) is unavailable, although
      // under 0.7 s passed after the verify
      for (const [fetchJump, ok] of [
        [500, true],
        [599, true],
        [600, false],
        [700, false],
      ] as Array<[number, boolean]>) {
        const name = `fetch ${fetchJump} ms`;
        // fixed: the 599/600 pair has 0 ms of margin, so it must not rest on the fake Date alone
        const c = clocked({ ready: "cold", readyJump: 6400, verifyJump: 2000, fetchJump, fixed: true });
        const r = await answer(await handleDeviceRelease(req(), c.h.deps));
        if (ok) expect(r.body, name).toMatchObject({ ok: true });
        else expect(r, name).toMatchObject(UNAVAILABLE);
        expect(c.h.verify, name).toHaveBeenCalledTimes(1);
      }
    } finally {
      vi.useRealTimers();
    }
  });

  it("a ready that left less than the verify's limit plus the reserve is unavailable with a 5 second hint, and verifyDeviceRelease is not called (S2)", async () => {
    const READY_LATE = { status: 200, body: { ok: false, code: "unavailable", retryAfterSeconds: CONNECT_READY_RETRY_AFTER_S } };
    // H4: a clock that does not move with real time, so each boundary is exact; every case also spends
    // 5 ms of real time in the pre-check, which must not count (the real clock made the 0 ms cases flip)
    const exact = { fixed: true, realDelayMs: 5 } as const;
    // what is left of the 9 s holds the verify's limit and the 0.5 s reserve (exactly, or with room): the verify is called
    for (const [ready, readyJump, timeouts] of [
      // 2.6 s left: room for the 2 s verify and the reserve
      ["cold", 6400, undefined],
      // 2.5 s left: exactly the 2 s verify and the reserve
      ["cold", 6500, undefined],
      ["warm", 6500, undefined],
      // 1.4 s left: exactly a 0.9 s verify limit and the reserve
      ["cold", 7600, { verifyMs: 900 }],
      // 1.5 s left: exactly a 1 s verify limit and the reserve
      ["cold", 7500, { verifyMs: 1000 }],
    ] as Array<["warm" | "cold", number, DeviceReleaseDeps["timeouts"]]>) {
      const name = `${ready} ${readyJump} ${JSON.stringify(timeouts)}`;
      const c = clocked({ ready, readyJump, verifyJump: 0, ...exact, ...(timeouts === undefined ? {} : { timeouts }) });
      expect((await answer(await handleDeviceRelease(req(), c.h.deps))).body, name).toMatchObject({ ok: true });
      expect(c.h.verify, name).toHaveBeenCalledTimes(1);
    }
    for (const [ready, readyJump, timeouts] of [
      // 1 ms past each exact budget above
      ["cold", 6501, undefined],
      ["warm", 6501, undefined],
      ["cold", 7601, { verifyMs: 900 }],
      ["cold", 7501, { verifyMs: 1000 }],
      ["cold", 6700, undefined],
      ["warm", 6700, undefined],
      ["cold", 8990, undefined],
      ["cold", 9500, undefined],
      // the allowance is the verify's own limit: 400 ms left is not enough for a 1 s verify and the reserve
      ["cold", 8600, { verifyMs: 1000 }],
    ] as Array<["warm" | "cold", number, DeviceReleaseDeps["timeouts"]]>) {
      const name = `${ready} ${readyJump} ${JSON.stringify(timeouts)}`;
      const c = clocked({ ready, readyJump, verifyJump: 0, ...exact, ...(timeouts === undefined ? {} : { timeouts }) });
      const { value, lines } = await capture(async () => answer(await handleDeviceRelease(req(), c.h.deps)));
      expect(value, name).toMatchObject(READY_LATE);
      expect(c.h.check, name).toHaveBeenCalledTimes(1);
      expect(c.h.verify, name).not.toHaveBeenCalled();
      expect(c.h.stub.fetches, name).toEqual([]);
      // the readiness as answered, and the wait (clamped to the ready limit, N2)
      const [line] = auditOf(lines);
      expect([line!.code, line!.connect], name).toEqual(["unavailable", ready]);
      expect(line!.readyMs, name).toBe(Math.min(readyJump, CONNECT_READY_MS));
    }
  });

  it("a warm request is unaffected: the 7 s after the verifier still governs", async () => {
    // a 1.5 s verify and a 6.9 s read: 8.4 s in all, inside both bounds
    const ok = clocked({ ready: "warm", readyJump: 0, verifyJump: 1500, fetchJump: 6900 });
    expect((await answer(await handleDeviceRelease(req(), ok.h.deps))).body).toMatchObject({ ok: true });
    // a 7.1 s read with no verify time is past 7 s after the verifier (7.1 s in all, under 9 s)
    const over = clocked({ ready: "warm", readyJump: 0, verifyJump: 0, fetchJump: 7100 });
    expect(await answer(await handleDeviceRelease(req(), over.h.deps))).toMatchObject(UNAVAILABLE);
  });

  it("the deadline is the smaller of the two bounds, in both orders, and requestMs overrides the 9 s", async () => {
    const hang = () => new Promise(() => undefined);
    for (const [name, timeouts, cut] of [
      ["the post-verify bound is smaller", { postVerifyMs: 300, requestMs: 5000 }, 300],
      // (a short verify limit, so the middle order's ready limit stays positive: 900 - 50 - 500 = 350 ms)
      ["the request bound is smaller", { postVerifyMs: 5000, requestMs: 900, verifyMs: 50 }, 900],
    ] as Array<[string, DeviceReleaseDeps["timeouts"], number]>) {
      const c = clocked({ ready: "warm", readyJump: 0, verifyJump: 0, fetch: hang, timeouts });
      const real0 = Date.now();
      const { value, lines } = await capture(async () => answer(await handleDeviceRelease(req(), c.h.deps)));
      const took = Date.now() - real0;
      expect(value, name).toMatchObject(UNAVAILABLE);
      expect(took, name).toBeGreaterThanOrEqual(cut - 50);
      expect(took, name).toBeLessThan(cut + 400);
      // the same code and line as running out of the post-verify budget
      expect(auditOf(lines).map((a) => [a.event, a.code]), name).toEqual([["vault.device-release", "unavailable"]]);
    }
    // the request bound counts what came before the verifier: 300 ms of ready leaves 600 ms of a 900 ms request
    const c = clocked({ ready: "cold", readyJump: 300, verifyJump: 0, fetch: hang, timeouts: { requestMs: 900, verifyMs: 50 } });
    const real0 = Date.now();
    expect(await answer(await handleDeviceRelease(req(), c.h.deps))).toMatchObject(UNAVAILABLE);
    const took = Date.now() - real0;
    expect(took).toBeGreaterThanOrEqual(550);
    expect(took).toBeLessThan(850);
  });
});

// VB-24 (R27): credentialed readiness on the device route.
describe("device/release-route: credentialed readiness (VB-24, R27)", () => {
  const TWO_SCOPES = JSON.stringify({
    acme: {
      [ALICE_REF]: { slot: "a", adapter: "onepassword-connect", user: "alice", container: { endpoint: ENDPOINT, namespace: TEST_NAMESPACES.alice } },
      [BOB_REF]: { slot: "b", adapter: "onepassword-connect", user: "bob", container: { endpoint: ENDPOINT, namespace: TEST_NAMESPACES.bob } },
    },
  });

  async function connectFake() {
    const { createFakeConnect, tokenDigest, FAKE_VAULT_CANARY } = await import("../../src/adapters/onepassword-connect/fake");
    const fake = createFakeConnect({ tokenDigests: { [await tokenDigest(testEnv.OP_TOKEN_A)]: [TEST_NAMESPACES.alice], [await tokenDigest(testEnv.OP_TOKEN_B)]: [TEST_NAMESPACES.bob] } });
    return { fake, canary: FAKE_VAULT_CANARY };
  }

  it("after the pre-check passed, ready carries a prime of the first adapter built for the tenant's device scopes", async () => {
    const h = harness({ ready: "cold", env: baseEnv({ DEVICE_SCOPES: TWO_SCOPES }) });
    const got = await answer(await handleDeviceRelease(req(), h.deps));
    expect((got.body as { ok: boolean }).ok).toBe(true);
    expect(h.readyPrimes).toHaveLength(1);
    expect(typeof h.readyPrimes[0]).toBe("function");
    // the port primed (once: the stub answers 200) with alice's scope, the first in DEVICE_SCOPES
    expect(h.stub.primes.map((s) => [s.credentialSlot, s.container.namespace])).toEqual([["a", TEST_NAMESPACES.alice]]);
    expect(h.log).toEqual(["check", "ready", "ready-settled:cold", "verify", "fetch:cf-prod"]);
  });

  it("no request primes before the pre-check passed (unsigned, forged, stale, revoked device, a throwing or missing pre-check)", async () => {
    const checks: Array<[string, Parameters<typeof harness>[0]]> = [
      ["unsigned", { check: () => ({ ok: false, http: 401, reason: "invalid_signature" }) }],
      ["forged", { check: () => ({ ok: false, http: 401, reason: "invalid_signature" }) }],
      ["stale", { check: () => ({ ok: false, http: 401, reason: "stale" }) }],
      ["a revoked device", { check: () => ({ ok: false, http: 403 }) }],
      ["a throwing pre-check", { check: () => Promise.reject(new Error("down")) }],
      ["no pre-check", { verifier: { verifyDeviceRelease: async () => okAnswer() }, bareVerifier: true }],
      ["an unsigned request with no signature headers", { check: () => ({ ok: false, http: 401, reason: "invalid_signature" }) }],
    ];
    for (const [name, opts] of checks) {
      const h = harness({ ready: "cold", ...opts });
      await capture(async () => answer(await handleDeviceRelease(req(), h.deps)));
      expect(h.readyCalls, name).toEqual([]);
      expect(h.stub.primes, name).toEqual([]);
      expect(h.ns.calls, name).toEqual([]);
    }
  });

  it("a Connect that syncs only after a token request becomes ready through ready(limit, prime): the route releases over the real adapter", async () => {
    const { fake } = await connectFake();
    const h = harness({ ready: "connect", transport: fake, adapter: "port", timeouts: { verifyMs: 200, requestMs: 4000 } });
    const got = await answer(await handleDeviceRelease(req(), h.deps));
    // the real adapter then fetches the vector's refs, which Connect does not hold: the point is that the verify was reached
    expect(h.verify).toHaveBeenCalledTimes(1);
    expect(h.log.slice(0, 4)).toEqual(["check", "ready", "ready-settled:cold", "verify"]);
    expect(got.status).toBe(200);
    // one token-bearing GET /v1/vaults reached Connect before the verify, with alice's token
    expect(fake.control.requests()[0]).toMatchObject({ url: `${ENDPOINT}/v1/vaults`, authorization: `Bearer ${testEnv.OP_TOKEN_A}` });
  });

  it("without a prime it never becomes ready and the route answers unavailable with no grant spent (verifyDeviceRelease not called)", async () => {
    const { fake } = await connectFake();
    const h = harness({ ready: "connect", transport: fake, adapter: "port", dropPrime: true, connectMaxMs: 1200, timeouts: { verifyMs: 200, requestMs: 1500 } });
    const got = await answer(await handleDeviceRelease(req(), h.deps));
    expect(got).toMatchObject(READY_TIMEOUT);
    expect(h.check).toHaveBeenCalledTimes(1);
    expect(h.verify).not.toHaveBeenCalled();
    expect(fake.control.requests()).toEqual([]);
    expect(fake.control.synced()).toBe(false);
    await h.ns.idle();
  });

  it("the priming response's body and headers never leave the Durable Object: the canary is in no answer, audit line or error", async () => {
    const { fake, canary } = await connectFake();
    const h = harness({ ready: "connect", transport: fake, adapter: "port", timeouts: { verifyMs: 200, requestMs: 4000 } });
    const { value, lines } = await capture(async () => {
      const res = await handleDeviceRelease(req(), h.deps);
      return { headers: JSON.stringify([...res.headers]), ...(await answer(res)) };
    });
    // Connect did answer the prime with the canary in its body and headers
    expect(fake.control.bodiesRead()[0]).toContain(canary);
    expect(JSON.stringify(value)).not.toContain(canary);
    expect(lines.join("\n")).not.toContain(canary);
    for (const p of h.waited) await Promise.resolve(p).then(
      (v) => expect(String(JSON.stringify(v ?? null))).not.toContain(canary),
      (e: unknown) => expect(String(e instanceof Error ? e.message : e)).not.toContain(canary),
    );
  });
});

describe("device/release-route: entry labels for the approval page (approval redesign card B)", () => {
  /** A vault whose items carry 1Password titles (the adapter's `label`). */
  const LABELLED: Record<string, Material> = {
    "cf-prod": { ...VAULT["cf-prod"]!, label: "Prod‮ API\nkey" },
    other: { version: "1", fields: [{ name: "credential", value: "other-value-0123" }], locators: [], label: "x".repeat(250) },
    blank: { version: "1", fields: [{ name: "credential", value: "blank-value-0123" }], locators: [], label: "" },
    spaces: { version: "1", fields: [{ name: "credential", value: "space-value-0123" }], locators: [], label: "​ \n" },
    nolabel: { version: "1", fields: [{ name: "credential", value: "nolab-value-0123" }], locators: [] },
    numeric: { version: "1", fields: [{ name: "credential", value: "numer-value-0123" }], locators: [], label: 7 },
    // only a default-ignorable mark (U+034F), which cleaning keeps: visibly blank (review finding 2)
    cgj: { version: "1", fields: [{ name: "credential", value: "cgjmk-value-0123" }], locators: [], label: "\u034F" },
  };
  const ENTRIES = [
    { name: "A_TOKEN", ref: "cf-prod", field: "credential" },
    { name: "B_ACCOUNT", ref: "cf-prod", field: "account id" },
    { name: "C_PINNED", ref: "cf-prod", version: "1", field: "credential" },
    { name: "D_OTHER", ref: "other", field: "credential" },
    { name: "E_BLANK", ref: "blank", field: "credential" },
    { name: "F_SPACES", ref: "spaces", field: "credential" },
    { name: "G_NOLABEL", ref: "nolabel", field: "credential" },
    { name: "H_NUMERIC", ref: "numeric", field: "credential" },
    { name: "I_CGJ", ref: "cgj", field: "credential" },
  ];
  const SECRETS = [VALUE_TOKEN, VALUE_ACCOUNT, "other-value-0123", "blank-value-0123", "space-value-0123", "nolab-value-0123", "numer-value-0123", "cgjmk-value-0123"];

  /** A verifier with `verifyDeviceRelease` answering `answer` and the given `noteEntryLabels` (absent when undefined). */
  function labelHarness(note: unknown, opts: { answer?: unknown; vault?: Record<string, Material | (() => unknown)>; entries?: unknown[]; ready?: FakeReady; releaseKey?: () => Promise<CryptoKey | null>; verifyMs?: number } = {}) {
    const verifier: Record<string, unknown> = {
      verifyDeviceRelease: async () => structuredClone(opts.answer === undefined ? okAnswer({ entries: opts.entries ?? ENTRIES }) : opts.answer),
    };
    if (note !== undefined) verifier.noteEntryLabels = note;
    return harness({
      verifier,
      adapter: stubAdapter(opts.vault ?? LABELLED),
      ...(opts.ready === undefined ? {} : { ready: opts.ready }),
      ...(opts.releaseKey === undefined ? {} : { releaseKey: opts.releaseKey }),
      ...(opts.verifyMs === undefined ? {} : { timeouts: { verifyMs: opts.verifyMs } }),
    });
  }

  it("a successful release reports each distinct ref's cleaned label once, with the tenant, device and approval, and no value", async () => {
    const note = vi.fn(async () => ({ ok: true }));
    const h = labelHarness(note);
    const got = await answer(await handleDeviceRelease(req(), h.deps));
    expect((got.body as { ok: boolean }).ok).toBe(true);
    await Promise.all(h.waited);
    expect(note).toHaveBeenCalledTimes(1);
    const args = note.mock.calls[0]![0 as never] as unknown;
    expect(args).toEqual({
      tenant: "acme",
      deviceId: H.deviceId,
      approvalId: H.approvalId,
      labels: [
        // bidi override and newline become spaces, the run collapses (cleanLabel)
        { ref: "cf-prod", label: "Prod API key" },
        // cut at VAULT_LIMITS.label
        { ref: "other", label: "x".repeat(VAULT_LIMITS.label) },
      ],
    });
    // exactly those members: nothing else rides along
    expect(Object.keys(args as object).sort()).toEqual(["approvalId", "deviceId", "labels", "tenant"]);
    const text = JSON.stringify(args);
    for (const s of SECRETS) expect(text, s).not.toContain(s);
    for (const s of ["credential", "account id", "A_TOKEN", H.requestDigest, H.recipient.pkRBase64url]) expect(text, s).not.toContain(s);
  });

  it("a release whose entries carry no usable label makes no call", async () => {
    const note = vi.fn(async () => ({ ok: true }));
    const h = labelHarness(note, { entries: ENTRIES.filter((e) => ["blank", "spaces", "nolabel", "numeric", "cgj"].includes(e.ref)) });
    expect(((await answer(await handleDeviceRelease(req(), h.deps))).body as { ok: boolean }).ok).toBe(true);
    await Promise.all(h.waited);
    expect(note).not.toHaveBeenCalled();
  });

  it("no refusal sends labels: no_grant, policy, not_found, unavailable, entry refusals, a signing failure and a cold retry that fails", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as CryptoKeyPair;
    const broken = () => {
      throw new Error("broken");
    };
    const cases: Array<[string, Parameters<typeof labelHarness>[1]]> = [
      ["no_grant", { answer: { ok: false, code: "no_grant" } }],
      ["policy (answer)", { answer: { ok: false, code: "policy" } }],
      ["not_found (answer)", { answer: { ok: false, code: "not_found" } }],
      ["unavailable (answer)", { answer: { ok: false, code: "unavailable" } }],
      ["http 401", { answer: { ok: false, http: 401, reason: "stale" } }],
      ["policy (no owner scope)", { answer: okAnswer({ approverRef: BOB_REF, entries: ENTRIES }) }],
      ["not_found (missing entry after a labelled one)", { entries: [ENTRIES[0], { name: "Z_LAST", ref: "missing", field: "credential" }] }],
      ["unavailable (broken adapter after a labelled one)", { vault: { ...LABELLED, broken }, entries: [ENTRIES[0], { name: "Z_LAST", ref: "broken", field: "credential" }] }],
      ["too_short after a labelled one", { vault: { ...LABELLED, short: { version: "1", fields: [{ name: "credential", value: "1234567" }], locators: [], label: "Short" } }, entries: [ENTRIES[0], { name: "Z_LAST", ref: "short", field: "credential" }] }],
      ["signing failure", { releaseKey: async () => pair.publicKey }],
      ["ready timeout", { ready: "failing" }],
      ["cold retry that fails", { ready: "cold", vault: { "cf-prod": flaky(5, "unavailable", LABELLED["cf-prod"]!) }, entries: [ENTRIES[0]] }],
    ];
    for (const [name, opts] of cases) {
      const note = vi.fn(async () => ({ ok: true }));
      const h = labelHarness(note, opts);
      const got = await answer(await handleDeviceRelease(req(), h.deps));
      expect((got.body as { ok?: unknown } | null)?.ok, name).not.toBe(true);
      await Promise.all(h.waited);
      expect(note, name).not.toHaveBeenCalled();
    }
  });

  it("a missing, throwing, rejecting, hanging or junk-answering noteEntryLabels leaves the 200 release unchanged, unawaited and silent", async () => {
    const variants: Array<[string, unknown]> = [
      ["missing", undefined],
      ["not a function", "nope"],
      ["throws", () => {
        throw new Error(`SECRET-canary ${VALUE_TOKEN}`);
      }],
      ["rejects", () => Promise.reject(new Error(`SECRET-canary ${VALUE_TOKEN}`))],
      ["hangs", () => new Promise(() => undefined)],
      ["junk", () => Promise.resolve({ ok: "maybe", leak: VALUE_TOKEN })],
      ["ok", () => Promise.resolve({ ok: true })],
    ];
    const shapes: string[] = [];
    for (const [name, note] of variants) {
      // a 5 s verify limit: a hanging call that were awaited would hold the answer
      const h = labelHarness(note, { verifyMs: 5000 });
      const started = Date.now();
      const { value, lines } = await capture(async () => {
        const res = await handleDeviceRelease(req(), h.deps);
        return { status: res.status, headers: [...res.headers], got: await answer(res) };
      });
      expect(Date.now() - started, name).toBeLessThan(2000);
      expect(value.status, name).toBe(200);
      expect(value.headers, name).toEqual([
        ["cache-control", "no-store"],
        ["content-type", "application/json"],
      ]);
      const body = value.got.body as { ok: boolean; leaseSeconds: number; values: Array<Record<string, string>>; serverSignature: string };
      expect([body.ok, body.leaseSeconds], name).toEqual([true, 0]);
      // the sealing is randomised per release, so the bytes are compared by shape and opened
      shapes.push(JSON.stringify(value.got.body, (k, v) => (typeof v === "string" && k !== "name" ? `<${v.length}>` : v)));
      const opened = await checkRelease({ deviceId: H.deviceId, approvalId: H.approvalId, requestDigest: H.requestDigest, mapping: ENTRIES, serverPoint: testServerPoint().point, recipient: await vectorRecipient(), values: body.values, serverSignature: body.serverSignature });
      expect(opened.ok, name).toBe(true);
      // one audit line, unchanged keys; no other line, no label and no value
      const audit = auditOf(lines);
      expect(audit.map((a) => [a.event, a.code, a.count]), name).toEqual([["vault.device-release", "ok", ENTRIES.length]]);
      expect(Object.keys(audit[0]!).sort(), name).toEqual(["approvalRef", "code", "connect", "count", "deployment", "deviceRef", "event", "ms", "readyMs", "tenant"]);
      expect(lines.length, name).toBe(1);
      // the scheduled call settles quietly: nothing rejects and nothing is logged afterwards either
      const after = await capture(async () => {
        await Promise.race([Promise.all(h.waited), new Promise((r) => setTimeout(r, 50))]);
      });
      expect(after.lines, name).toEqual([]);
      for (const p of h.waited) await expect(Promise.race([p, Promise.resolve("pending")]), name).resolves.not.toThrow();
      for (const s of [...SECRETS, "SECRET", "canary", "Prod", "API key"]) expect(lines.join("\n"), `${name}: ${s}`).not.toContain(s);
    }
    expect(new Set(shapes).size).toBe(1);
  });

  it("the label call goes through waitUntil: the answer is ready before it settles", async () => {
    let settle: (v: unknown) => void = () => undefined;
    const note = vi.fn(() => new Promise((r) => (settle = r)));
    const h = labelHarness(note);
    const got = await answer(await handleDeviceRelease(req(), h.deps));
    expect((got.body as { ok: boolean }).ok).toBe(true);
    // scheduled (handed to waitUntil) but not yet settled when the answer was returned
    let done = false;
    const all = Promise.all(h.waited).then(() => (done = true));
    await new Promise((r) => setTimeout(r, 10));
    expect(note).toHaveBeenCalledTimes(1);
    expect(done).toBe(false);
    settle({ ok: true });
    await all;
    expect(done).toBe(true);
  });
});

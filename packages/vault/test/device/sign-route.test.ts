// SPDX-License-Identifier: BUSL-1.1
/**
 * device/sign-route.ts (ssh-agent plan P7: SB7, SB8, SB21-SB23, SB25; card
 * D13, D14, D17, D19). The handler runs in workerd with injected
 * dependencies, as the release route's suite does: the real config loader
 * and adapter port over test env strings, a stub adapter whose
 * `fetchSigningKey` serves the test keys' material and records every call,
 * and a stub verifier with `checkDeviceRequest` and `verifyDeviceSign`. The
 * unit pool carries the vault's D20 flag, so the hybrid key signs here.
 *
 * The pool runs one runtime per file with no storage reset between tests;
 * nothing here uses storage, and every test builds its own harness.
 */
import { env as testEnv } from "cloudflare:test";
import { b64urlDecode, b64urlEncode, SIGN_REQUEST_MAX, VaultError, VERIFY_DEVICE_SIGN_CODES, type VaultScope } from "@papers-please/contract";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ADAPTER_KINDS, CAPABILITIES_BY_KIND, type ServingAdapter } from "../../src/adapters/registry";
import { loadConfig } from "../../src/config/load";
import { adapterPort, type AdapterPort } from "../../src/consumer/adapter-port";
import { COLD_RETRY_DELAY_MS, CONNECT_READY_MS, CONNECT_READY_RETRY_AFTER_S } from "../../src/consumer/connect-port";
import { DEVICE_SIGN_PATH, handleDeviceSign, rawPathOf, type DeviceSignDeps } from "../../src/device/sign-route";
import { SignKeyError, type SigningKeyMaterial } from "../../src/sign/key-material";
import { createFakeNamespace, type FakeReady } from "../harness/fake-namespace";
import { TEST_APPROVER_REFS, TEST_NAMESPACES } from "../harness/pool";
import { fingerprintOf, H, hybridKey, loginSign, R, signBody, sshsigSign, userEd25519Key, verifySshSignature, type TestSigningKey } from "../harness/pp-client";

/**
 * Every parsed key the route gets is the real one, with a spy on its `drop`
 * (P7 security review L3: a refusal after parsing must let go of the key, not
 * leave it to the collector). `afterParse` runs between the parse and the
 * route's next step, so a test can move the clock there.
 */
const parsed = vi.hoisted(() => ({ drops: [] as Array<ReturnType<typeof vi.fn>>, afterParse: undefined as (() => void) | undefined }));
vi.mock("../../src/sign/key-material", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/sign/key-material")>();
  return {
    ...real,
    parseSigningKey: async (material: SigningKeyMaterial) => {
      const k = await real.parseSigningKey(material);
      const drop = vi.fn(() => k.drop());
      parsed.drops.push(drop);
      parsed.afterParse?.();
      return Object.freeze({ type: k.type, publicBlob: k.publicBlob, sign: k.sign, drop });
    },
  };
});

const HOST = "approve.acme.example";
const URL_OK = `https://${HOST}${DEVICE_SIGN_PATH}`;
const ALICE_REF = TEST_APPROVER_REFS.alice;
const ENDPOINT = "https://connect.internal";
const DEVICE_ID: string = H.deviceId;
const APPROVAL_ID: string = H.approvalId;

const DEVICE_RELEASE = JSON.stringify({ acme: { host: HOST, keySecret: "PP_RELEASE_KEY_ACME", serverKeyId: R.serverKey.serverKeyId } });
const DEVICE_SCOPES = JSON.stringify({
  acme: { [ALICE_REF]: { slot: "a", adapter: "onepassword-connect", user: "alice", container: { endpoint: ENDPOINT, namespace: TEST_NAMESPACES.alice } } },
});

type Vars = Record<string, unknown>;

/** The sign route needs no release key (SB23): none is set here. */
function baseEnv(over: Vars = {}): Vars {
  return {
    DEPLOYMENT_NAME: "vault-test",
    CONSUMERS: testEnv.CONSUMERS,
    SCOPES: testEnv.SCOPES,
    ISOLATION_POLICY: testEnv.ISOLATION_POLICY,
    DEVICE_RELEASE,
    DEVICE_SCOPES,
    OP_TOKEN_A: testEnv.OP_TOKEN_A,
    OP_TOKEN_B: testEnv.OP_TOKEN_B,
    ...over,
  };
}

const ED = await userEd25519Key();
const OTHER_ED = await userEd25519Key("papers-please vault TEST SSH OTHER USER KEY - never use");
const HYBRID = hybridKey();

/** What the stub vault holds, by ref: a key's material, a thrown value, or a function. */
type Held = SigningKeyMaterial | { throws: unknown } | (() => unknown);

interface Stub {
  adapter: ServingAdapter;
  calls: Array<{ scope: VaultScope; ref: string; opts: unknown }>;
  entryCalls: number;
}

function stubAdapter(vault: Record<string, Held> = { "ssh-key": ED.material }, opts: { withoutSigning?: true } = {}): Stub {
  const calls: Stub["calls"] = [];
  const stub: Stub = { adapter: undefined as never, calls, entryCalls: 0 };
  const adapter: ServingAdapter = {
    kind: "onepassword-connect",
    capabilities: CAPABILITIES_BY_KIND.get("onepassword-connect")!,
    canServe: () => true,
    prime: async () => 200,
    listEntries: () => Promise.reject(new Error("never listed")),
    fetchEntry: () => {
      stub.entryCalls++;
      return Promise.reject(new Error("release never runs on the sign route"));
    },
    ...(opts.withoutSigning === true
      ? {}
      : {
          async fetchSigningKey(scope: VaultScope, ref: string, o: { version?: string }) {
            calls.push({ scope: structuredClone(scope), ref, opts: structuredClone(o) });
            const held = vault[ref];
            if (held === undefined) throw new VaultError("not_found");
            if (typeof held === "function") return held() as never;
            if ("throws" in held) throw held.throws;
            return structuredClone(held) as SigningKeyMaterial;
          },
        }),
  };
  stub.adapter = adapter;
  return stub;
}

/** A verifier ok answer for `sign` under the main ids, with `over` applied. */
function okAnswer(sign: Record<string, unknown>, requestDigest: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ok: true,
    tenant: "acme",
    deviceId: DEVICE_ID,
    approvalId: APPROVAL_ID,
    requestDigest,
    approverRef: ALICE_REF,
    entryRef: sign.entryRef,
    ...(sign.entryVersion === undefined ? {} : { entryVersion: sign.entryVersion }),
    publicKey: sign.publicKey,
    algorithm: sign.algorithm,
    purpose: sign.purpose,
    ...over,
  };
}

const SIG_HEADERS = { "content-digest": "sha-256=:AAAA:", "signature-input": 'pp=("@method");keyid="x"', signature: "pp=:AAAA:" };

function req(over: { url?: string; method?: string; body?: BodyInit | null; headers?: Record<string, string> } = {}, body = "{}"): Request {
  const method = over.method ?? "POST";
  const init: RequestInit = { method, headers: { "content-type": "application/json", ...SIG_HEADERS, "cf-connecting-ip": "203.0.113.7", ...(over.headers ?? {}) } };
  if (method !== "GET" && method !== "HEAD") init.body = over.body === undefined ? body : over.body;
  return new Request(over.url ?? URL_OK, init);
}

interface Harness {
  deps: DeviceSignDeps;
  check: ReturnType<typeof vi.fn>;
  verify: ReturnType<typeof vi.fn>;
  stub: Stub;
  readyCalls: number[];
  /** check, ready, verify, fetch:<ref> in order. */
  log: string[];
  /** Every promise handed to `waitUntil`. */
  waited: Promise<unknown>[];
}

const UNUSED_TRANSPORT = { fetch: () => Promise.reject(new Error("the stub adapter is used instead")) };

function harness(
  opts: {
    env?: Vars;
    answer?: unknown;
    check?: unknown;
    /** Replaces the whole verifier object (no default methods are added). */
    verifier?: unknown;
    /** The default verifier's `noteSignKeyLabel` (absent when not given). */
    note?: unknown;
    stub?: Stub;
    ready?: FakeReady;
    timeouts?: DeviceSignDeps["timeouts"];
  } = {},
): Harness {
  const log: string[] = [];
  const ns = createFakeNamespace(UNUSED_TRANSPORT, { ready: opts.ready ?? "warm" });
  const env = { CONNECT: ns.binding, ...(opts.env ?? baseEnv()) };
  const check = vi.fn(async () => {
    log.push("check");
    const c = opts.check;
    return typeof c === "function" ? (c as () => unknown)() : structuredClone(c === undefined ? { ok: true } : c);
  });
  const verify = vi.fn(async () => {
    log.push("verify");
    const a = opts.answer;
    return typeof a === "function" ? (a as () => unknown)() : structuredClone(a === undefined ? { ok: false, code: "no_grant" } : a);
  });
  const verifier = opts.verifier ?? { checkDeviceRequest: check, verifyDeviceSign: verify, ...(opts.note === undefined ? {} : { noteSignKeyLabel: opts.note }) };
  const stub = opts.stub ?? stubAdapter();
  const logged: ServingAdapter = {
    ...stub.adapter,
    ...(stub.adapter.fetchSigningKey === undefined
      ? {}
      : {
          fetchSigningKey: (scope: VaultScope, ref: string, o: { version?: string }) => {
            log.push(`fetch:${ref}`);
            return stub.adapter.fetchSigningKey!(scope, ref, o);
          },
        }),
  };
  const port = adapterPort(env as never);
  const readyCalls: number[] = [];
  const waited: Promise<unknown>[] = [];
  const build = (kind: string, scope: VaultScope) => (port(kind, scope) === undefined ? undefined : logged);
  const adapterFor: AdapterPort = Object.assign(build, {
    ready: (limitMs: number, prime?: () => Promise<number>) => {
      readyCalls.push(limitMs);
      log.push("ready");
      return port.ready(limitMs, prime);
    },
  });
  const deps: DeviceSignDeps = {
    env: env as never,
    config: () => loadConfig(env as never, ADAPTER_KINDS, CAPABILITIES_BY_KIND),
    adapterFor,
    verifier: () => verifier,
    now: () => Date.now(),
    waitUntil: (p) => {
      waited.push(p);
    },
    ...(opts.timeouts === undefined ? {} : { timeouts: opts.timeouts }),
  };
  return { deps, check, verify, stub, readyCalls, log, waited };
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

function auditOf(lines: string[]): Array<Record<string, unknown>> {
  return lines.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
}

/** A ready request: the body for `sign`, and a harness whose verifier answers ok for it (with `over`). */
async function scenario(
  sign: Record<string, unknown>,
  over: { answer?: Record<string, unknown>; vault?: Record<string, Held>; harness?: Parameters<typeof harness>[0]; requestDigest?: string } = {},
): Promise<{ h: Harness; body: string; requestDigest: string }> {
  const b = await signBody(DEVICE_ID, APPROVAL_ID, sign, over.requestDigest);
  const h = harness({ answer: okAnswer(sign, b.requestDigest, over.answer), stub: stubAdapter(over.vault ?? { "ssh-key": ED.material }), ...(over.harness ?? {}) });
  return { h, body: b.text, requestDigest: b.requestDigest };
}

async function signedOk(h: Harness, body: string): Promise<Uint8Array> {
  const got = await answer(await handleDeviceSign(req({}, body), h.deps));
  expect(got.status).toBe(200);
  const b = got.body as { ok: boolean; signature: string };
  expect(Object.keys(b)).toEqual(["ok", "signature"]);
  expect(b.ok).toBe(true);
  return b64urlDecode(b.signature)!;
}

const UNAVAILABLE = { status: 200, body: { ok: false, code: "unavailable", retryAfterSeconds: 30 } };
/**
 * After verifyDeviceSign has spent the `once` grant, a retry can only meet
 * `no_grant`: a key or signing failure is answered as the final `no_grant`,
 * with no retry hint (final code review, item 2); the audit line keeps
 * `unavailable`, the real cause.
 */
const SPENT = { status: 200, body: { ok: false, code: "no_grant" } };

afterEach(() => {
  vi.restoreAllMocks();
  parsed.drops.length = 0;
  parsed.afterParse = undefined;
});

// ---------------------------------------------------------------- dispatch

describe("device/sign-route: the raw path the entry dispatches on", () => {
  it("rawPathOf is the path as delivered, without query or fragment, never normalised", () => {
    expect(rawPathOf(URL_OK)).toBe("/device/v1/sign");
    expect(rawPathOf(`${URL_OK}?x=1`)).toBe("/device/v1/sign");
    expect(rawPathOf(`${URL_OK}#f`)).toBe("/device/v1/sign");
    expect(rawPathOf(`https://${HOST}/device/v1/%73ign`)).toBe("/device/v1/%73ign");
    expect(rawPathOf(`https://${HOST}/device/v1//sign`)).toBe("/device/v1//sign");
    expect(rawPathOf("not a url")).toBeNull();
  });
});

// ---------------------------------------------------------------- before the verifier

describe("device/sign-route: before the verifier (SB23 order)", () => {
  it("a wrong host, path, method, query, over-cap body or over-long signature header never calls the verifier, ready or the vault", async () => {
    const sign = await loginSign(ED);
    const { h, body } = await scenario(sign);
    const cases: Array<[Request, number, unknown]> = [
      [req({ url: `https://approve.beta.example${DEVICE_SIGN_PATH}` }, body), 404, null],
      [req({ url: `https://${HOST}:8443${DEVICE_SIGN_PATH}` }, body), 404, null],
      [req({ url: `https://${HOST}/device/v1/sign/` }, body), 404, { error: "not_found" }],
      [req({ url: `https://${HOST}/device/v1/%73ign` }, body), 404, { error: "not_found" }],
      [req({ url: `https://${HOST}/device/v1/SIGN` }, body), 404, { error: "not_found" }],
      [req({ url: `https://${HOST}/device/v1/release` }, body), 404, { error: "not_found" }],
      [req({ method: "GET" }), 405, { error: "method_not_allowed" }],
      [req({ method: "PUT" }, body), 405, { error: "method_not_allowed" }],
      [req({ url: `${URL_OK}?x=1` }, body), 400, { error: "invalid_request" }],
      [req({ url: `${URL_OK}#a?` }, body), 400, { error: "invalid_request" }],
      [req({ body: new Uint8Array(SIGN_REQUEST_MAX + 1) }), 413, { error: "too_large" }],
      [req({ body: new Uint8Array(4_000_000) }), 413, { error: "too_large" }],
      [req({ headers: { signature: "x".repeat(4097) } }, body), 400, { error: "invalid_request" }],
      [req({ headers: { "content-digest": "x".repeat(4097) } }, body), 400, { error: "invalid_request" }],
    ];
    for (const [r, status, b] of cases) {
      const res = await handleDeviceSign(r, h.deps);
      const got = await answer(res);
      expect(got.status, `${r.method} ${r.url}`).toBe(status);
      expect(got.body, `${r.method} ${r.url}`).toEqual(b);
      if (b !== null) expect(res.headers.get("cache-control"), `${r.method} ${r.url}`).toBe("no-store");
    }
    expect(h.check).not.toHaveBeenCalled();
    expect(h.verify).not.toHaveBeenCalled();
    expect(h.readyCalls).toEqual([]);
    expect(h.stub.calls).toEqual([]);
    // the cap is on the bytes read: SIGN_REQUEST_MAX bytes reach the pre-check (which refuses them here)
    const atCap = harness({ check: { ok: false, http: 400 } });
    expect(await answer(await handleDeviceSign(req({ body: new Uint8Array(SIGN_REQUEST_MAX) }), atCap.deps))).toMatchObject({ status: 400, body: { error: "invalid_request" } });
    expect(atCap.check).toHaveBeenCalledTimes(1);
  });

  it("absent or empty DEVICE_RELEASE serves no host: the sign path is the empty 404 (D45)", async () => {
    for (const env of [baseEnv({ DEVICE_RELEASE: undefined, DEVICE_SCOPES: undefined }), baseEnv({ DEVICE_RELEASE: "{}" })]) {
      const h = harness({ env });
      expect(await answer(await handleDeviceSign(req(), h.deps))).toEqual({ status: 404, body: null, text: "" });
      expect(h.check).not.toHaveBeenCalled();
    }
  });

  it("an invalid config, no DEVICE_SCOPES, no CONNECT or no slot token is unavailable before the pre-check; no release key is needed", async () => {
    const envs: Array<[string, Vars]> = [
      ["an invalid whole config", baseEnv({ SCOPES: "{" })],
      ["no DEVICE_SCOPES for the tenant", baseEnv({ DEVICE_SCOPES: "{}" })],
      ["no CONNECT", baseEnv({ CONNECT: undefined })],
      ["no token", baseEnv({ OP_TOKEN_A: undefined })],
    ];
    for (const [name, env] of envs) {
      const h = harness({ env });
      expect(await answer(await handleDeviceSign(req(), h.deps)), name).toMatchObject(UNAVAILABLE);
      expect(h.check, name).not.toHaveBeenCalled();
      expect(h.verify, name).not.toHaveBeenCalled();
    }
    // baseEnv has no PP_RELEASE_KEY_ACME, and a request still reaches the pre-check
    const h = harness({ check: { ok: false, code: "no_grant" } });
    expect(await answer(await handleDeviceSign(req(), h.deps))).toMatchObject({ status: 200, body: { ok: false, code: "no_grant" } });
    expect(h.check).toHaveBeenCalledTimes(1);
  });

  it("an adapter without fetchSigningKey (it is optional) is unavailable before the pre-check: no grant is spent and nothing is fetched", async () => {
    const stub = stubAdapter({}, { withoutSigning: true });
    const h = harness({ stub, answer: { ok: true } });
    const { value, lines } = await capture(async () => answer(await handleDeviceSign(req(), h.deps)));
    expect(value).toMatchObject(UNAVAILABLE);
    expect(h.check).not.toHaveBeenCalled();
    expect(h.verify).not.toHaveBeenCalled();
    expect(h.readyCalls).toEqual([]);
    expect(stub.entryCalls).toBe(0);
    expect(auditOf(lines).map((l) => [l.event, l.code])).toEqual([["vault.device-sign", "unavailable"]]);
  });

  it("the pre-check and the verify get the raw request with rawPath /device/v1/sign, in fresh objects", async () => {
    const h = harness();
    const body = '{"approvalId":"x"}  ';
    await handleDeviceSign(req({}, body), h.deps);
    const expected = {
      host: HOST,
      method: "POST",
      rawPath: DEVICE_SIGN_PATH,
      query: "",
      contentDigest: SIG_HEADERS["content-digest"],
      signatureInput: SIG_HEADERS["signature-input"],
      signature: SIG_HEADERS.signature,
      body: b64urlEncode(new TextEncoder().encode(body)),
      clientAddress: "203.0.113.7",
    };
    expect(h.check.mock.calls[0]![0]).toEqual(expected);
    expect(h.verify.mock.calls[0]![0]).toEqual(expected);
    expect(h.check.mock.calls[0]![0]).not.toBe(h.verify.mock.calls[0]![0]);
    expect(h.log).toEqual(["check", "ready", "verify"]);
  });
});

// ---------------------------------------------------------------- C6 middle order

describe("device/sign-route: checkDeviceRequest, ready, verifyDeviceSign", () => {
  it("a checkDeviceRequest refusal is answered as is and ready is not called", async () => {
    const cases: Array<[unknown, number, unknown]> = [
      [{ ok: false, code: "no_grant" }, 200, { ok: false, code: "no_grant" }],
      [{ ok: false, code: "policy" }, 200, { ok: false, code: "policy" }],
      [{ ok: false, http: 401, reason: "stale" }, 401, { error: "unauthorized", reason: "stale" }],
      [{ ok: false, http: 403 }, 403, { error: "revoked" }],
      [{ ok: false, http: 429, retryAfterSeconds: 7 }, 429, { error: "rate_limited", retryAfterSeconds: 7 }],
      [{ ok: false, http: 400 }, 400, { error: "invalid_request" }],
    ];
    for (const [check, status, body] of cases) {
      const h = harness({ check });
      expect(await answer(await handleDeviceSign(req(), h.deps)), JSON.stringify(check)).toMatchObject({ status, body });
      expect(h.readyCalls, JSON.stringify(check)).toEqual([]);
      expect(h.verify, JSON.stringify(check)).not.toHaveBeenCalled();
    }
  });

  it("a pre-check that is missing, throws, hangs or answers junk is unavailable, and ready is not called", async () => {
    const cases: Array<[string, Parameters<typeof harness>[0]]> = [
      ["missing", { verifier: { verifyDeviceSign: vi.fn() } }],
      ["throws", { check: () => Promise.reject(new Error("hunter2 boom")) }],
      ["hangs", { check: () => new Promise(() => undefined), timeouts: { verifyMs: 30 } }],
      ["junk", { check: { ok: true, extra: 1 } }],
      ["undefined", { check: () => undefined }],
    ];
    for (const [name, o] of cases) {
      const h = harness(o);
      const { value, lines } = await capture(async () => answer(await handleDeviceSign(req(), h.deps)));
      expect(value, name).toMatchObject(UNAVAILABLE);
      expect(h.readyCalls, name).toEqual([]);
      expect(lines.join("\n")).not.toContain("hunter2");
    }
  });

  it("a cold ready that times out spends no grant: unavailable with the ready hint, verifyDeviceSign never called", async () => {
    const h = harness({ ready: "never" , timeouts: { requestMs: 2600 } });
    const got = await answer(await handleDeviceSign(req(), h.deps));
    expect(got).toMatchObject({ status: 200, body: { ok: false, code: "unavailable", retryAfterSeconds: CONNECT_READY_RETRY_AFTER_S } });
    expect(h.readyCalls.length).toBe(1);
    expect(h.verify).not.toHaveBeenCalled();
    expect(h.stub.calls).toEqual([]);
    // a failing ready too
    const f = harness({ ready: "failing" });
    expect(await answer(await handleDeviceSign(req(), f.deps))).toMatchObject({ status: 200, body: { ok: false, code: "unavailable", retryAfterSeconds: CONNECT_READY_RETRY_AFTER_S } });
    expect(f.verify).not.toHaveBeenCalled();
  });

  it("a ready that answers too late for the verify's limit plus the reserve is unavailable with the ready hint, and verifyDeviceSign is not called (S2)", async () => {
    const h = harness();
    let t = 1_000_000;
    h.deps.now = () => t;
    const ready = h.deps.adapterFor.ready;
    h.deps.adapterFor.ready = async (limitMs, prime) => {
      const r = await ready(limitMs, prime);
      // 9000 - 6501 leaves 2499 ms: one less than the 2000 ms verify and the 500 ms reserve
      t += 6501;
      return r;
    };
    expect(await answer(await handleDeviceSign(req(), h.deps))).toMatchObject({ status: 200, body: { ok: false, code: "unavailable", retryAfterSeconds: CONNECT_READY_RETRY_AFTER_S } });
    expect(h.verify).not.toHaveBeenCalled();
  });

  it("a post-verify budget already spent is the final no_grant (the grant is spent), and nothing is fetched", async () => {
    const sc = await scenario(await loginSign(ED), { harness: { timeouts: { postVerifyMs: 0 } } });
    const { value, lines } = await capture(async () => answer(await handleDeviceSign(req({}, sc.body), sc.h.deps)));
    expect(value.status).toBe(200);
    expect(value.body).toEqual(SPENT.body);
    expect(auditOf(lines).map((l) => l.code)).toEqual(["unavailable"]);
    expect(sc.h.verify).toHaveBeenCalledTimes(1);
    expect(sc.h.stub.calls).toEqual([]);
  });

  it("the sign path never calls verifyDeviceRelease, whatever it would answer", async () => {
    const sign = await loginSign(ED);
    const b = await signBody(DEVICE_ID, APPROVAL_ID, sign);
    const release = vi.fn(async () => ({ ok: true }));
    const h = harness({ verifier: { checkDeviceRequest: async () => ({ ok: true }), verifyDeviceSign: async () => okAnswer(sign, b.requestDigest), verifyDeviceRelease: release } });
    await signedOk(h, b.text);
    const missing = harness({ verifier: { checkDeviceRequest: async () => ({ ok: true }), verifyDeviceRelease: release } });
    expect(await answer(await handleDeviceSign(req({}, b.text), missing.deps))).toMatchObject(UNAVAILABLE);
    expect(release).not.toHaveBeenCalled();
  });

  it("the ready limit is CONNECT_READY_MS less what the request took (C6)", async () => {
    const h = harness();
    await handleDeviceSign(req(), h.deps);
    expect(h.readyCalls.length).toBe(1);
    expect(h.readyCalls[0]!).toBeLessThanOrEqual(CONNECT_READY_MS);
    expect(h.readyCalls[0]!).toBeGreaterThan(CONNECT_READY_MS - 250);
  });

  it("verifyDeviceSign missing, throwing, slow or malformed: unavailable, and nothing is fetched", async () => {
    const sign = await loginSign(ED);
    const b = await signBody(DEVICE_ID, APPROVAL_ID, sign);
    const ok = okAnswer(sign, b.requestDigest);
    const malformed: unknown[] = [
      undefined,
      null,
      "ok",
      { ok: "true" },
      { ...ok, extra: 1 },
      { ...ok, tenant: "beta" },
      { ...ok, deviceId: "nope" },
      { ...ok, approvalId: "short" },
      { ...ok, requestDigest: "A".repeat(64) },
      { ...ok, approverRef: "x" },
      { ...ok, entryRef: "../x" },
      { ...ok, entryVersion: "" },
      { ...ok, publicKey: "!!" },
      { ...ok, publicKey: "A".repeat(3000) },
      { ...ok, algorithm: "ssh-rsa" },
      { ...ok, purpose: "release" },
      { ...ok, recipientKey: H.recipient.pkRBase64url },
      { ok: false, code: "too_short" },
      { ok: false, code: "key_mismatch" },
      { ok: false, code: "no_grant", extra: 1 },
      { ok: false, http: 500 },
      { ok: false, http: 401 },
      { ok: false, code: "no_grant", http: 400 },
    ];
    const cases: Array<[string, Parameters<typeof harness>[0]]> = [
      ["missing", { verifier: { checkDeviceRequest: async () => ({ ok: true }) } }],
      ["throws", { answer: () => Promise.reject(new Error("hunter2 boom")) }],
      ["slow", { answer: () => new Promise((r) => setTimeout(() => r(ok), 200)), timeouts: { verifyMs: 30 } }],
      ...malformed.map((a): [string, Parameters<typeof harness>[0]] => [`malformed ${JSON.stringify(a)}`, { answer: () => a }]),
    ];
    for (const [name, o] of cases) {
      const h = harness({ ...o, stub: stubAdapter() });
      const { value, lines } = await capture(async () => answer(await handleDeviceSign(req({}, b.text), h.deps)));
      expect(value, name).toMatchObject(UNAVAILABLE);
      expect(h.stub.calls, name).toEqual([]);
      expect(lines.join("\n"), name).not.toContain("hunter2");
    }
  });

  it("each verifyDeviceSign refusal code and HTTP refusal is answered as is, and nothing is fetched", async () => {
    for (const code of VERIFY_DEVICE_SIGN_CODES) {
      const h = harness({ answer: { ok: false, code } });
      const got = await answer(await handleDeviceSign(req(), h.deps));
      expect(got, code).toMatchObject({ status: 200, body: code === "unavailable" ? { ok: false, code, retryAfterSeconds: 30 } : { ok: false, code } });
      expect(h.stub.calls, code).toEqual([]);
    }
    const h = harness({ answer: { ok: false, http: 401, reason: "invalid_signature" } });
    expect(await answer(await handleDeviceSign(req(), h.deps))).toMatchObject({ status: 401, body: { error: "unauthorized", reason: "invalid_signature" } });
    expect(h.stub.calls).toEqual([]);
  });
});

// ---------------------------------------------------------------- after ok: true

describe("device/sign-route: the vault's own checks after the verify (D13)", () => {
  it("the verified body's facts must equal the verifier's answer, else no_grant and nothing is fetched", async () => {
    const sign = await loginSign(ED);
    const b = await signBody(DEVICE_ID, APPROVAL_ID, sign);
    const other = await loginSign(OTHER_ED);
    const differing: Array<[string, Record<string, unknown>]> = [
      ["approvalId", { approvalId: "AAAAAAAAAAAAAAAAAAAAAA" }],
      ["requestDigest", { requestDigest: "0".repeat(64) }],
      ["deviceId (the digest is recomputed with it)", { deviceId: "ppd_" + "A".repeat(43) }],
      ["entryRef", { entryRef: "other-key" }],
      ["entryVersion", { entryVersion: "2" }],
      ["publicKey", { publicKey: other.publicKey }],
      ["algorithm", { algorithm: "ssh-mldsa44-ed25519" }],
      ["purpose", { purpose: "sshsig" }],
    ];
    for (const [name, over] of differing) {
      const h = harness({ answer: okAnswer(sign, b.requestDigest, over), stub: stubAdapter() });
      expect(await answer(await handleDeviceSign(req({}, b.text), h.deps)), name).toMatchObject({ status: 200, body: { ok: false, code: "no_grant" } });
      expect(h.stub.calls, name).toEqual([]);
    }
    // a body whose requestDigest is not its sign's digest, even when the verifier echoes it
    const wrong = await scenario(sign, { requestDigest: "1".repeat(64) });
    expect(await answer(await handleDeviceSign(req({}, wrong.body), wrong.h.deps))).toMatchObject({ status: 200, body: { ok: false, code: "no_grant" } });
    expect(wrong.h.stub.calls).toEqual([]);
    // a body that is not exactly { approvalId, requestDigest, sign }
    const parsed = JSON.parse(b.text) as Record<string, unknown>;
    for (const [name, text] of [
      ["an extra member", JSON.stringify({ ...parsed, extra: 1 })],
      ["no sign", JSON.stringify({ approvalId: parsed.approvalId, requestDigest: parsed.requestDigest })],
      ["a duplicate member", b.text.replace('{"approvalId"', `{"approvalId":"${APPROVAL_ID}","approvalId"`)],
      ["not JSON", "not json"],
      ["a sign the strict reader refuses", JSON.stringify({ ...parsed, sign: { ...sign, extra: 1 } })],
    ] as const) {
      const h = harness({ answer: okAnswer(sign, b.requestDigest), stub: stubAdapter() });
      expect(await answer(await handleDeviceSign(req({}, text), h.deps)), name).toMatchObject({ status: 200, body: { ok: false, code: "no_grant" } });
      expect(h.stub.calls, name).toEqual([]);
    }
  });

  it("a body that passed the fake verifier but fails checkSignRequest is bad_data, and nothing is fetched", async () => {
    const sign = await loginSign(ED);
    const login = sign.login as { binds: Array<Record<string, unknown>> };
    const badBind = { ...sign, login: { binds: [{ ...login.binds[0], signature: b64urlEncode(new Uint8Array([0, 0, 0, 11, ...new TextEncoder().encode("ssh-ed25519"), 0, 0, 0, 64, ...new Uint8Array(64)])) }] } };
    const forwardedLast = { ...sign, login: { binds: [{ ...login.binds[0], forwarding: true }] } };
    const sshsig = await sshsigSign(ED);
    const wrongHash = { ...sshsig, sshsig: { message: b64urlEncode(new TextEncoder().encode("another message")) } };
    for (const [name, s] of [
      ["a host signature that does not verify", badBind],
      ["a last bind marked forwarding", forwardedLast],
      ["an SSHSIG whose hash is not the message's", wrongHash],
    ] as const) {
      const sc = await scenario(s as Record<string, unknown>);
      expect(await answer(await handleDeviceSign(req({}, sc.body), sc.h.deps)), name).toMatchObject({ status: 200, body: { ok: false, code: "bad_data" } });
      expect(sc.h.stub.calls, name).toEqual([]);
    }
    // the bind count is checked by the strict reader: bad_data too
    const nine = { ...sign, login: { binds: Array.from({ length: 9 }, () => login.binds[0]) } };
    const text = JSON.stringify({ approvalId: APPROVAL_ID, requestDigest: "2".repeat(64), sign: nine });
    const h = harness({ answer: okAnswer(sign, "2".repeat(64)), stub: stubAdapter() });
    expect(await answer(await handleDeviceSign(req({}, text), h.deps))).toMatchObject({ status: 200, body: { ok: false, code: "bad_data" } });
    expect(h.stub.calls).toEqual([]);
  });

  it("checkSignRequest's algorithm_not_allowed (an algorithm outside the contract list) is answered, and nothing is fetched", async () => {
    const sign = { ...(await loginSign(ED)), algorithm: "rsa-sha2-256" };
    const sc = await scenario(sign, { answer: { algorithm: "ssh-ed25519" } });
    // the verifier's answer cannot even name the algorithm (its grammar is the contract list), so the vault's own check decides first
    expect(await answer(await handleDeviceSign(req({}, sc.body), sc.h.deps))).toMatchObject({ status: 200, body: { ok: false, code: "algorithm_not_allowed" } });
    expect(sc.h.stub.calls).toEqual([]);
  });
});

describe("device/sign-route: the key (D19)", () => {
  it("not_signing_key, key_mismatch (the entry holds another key) and algorithm_not_allowed (the request's algorithm is not the key's type)", async () => {
    const login = await loginSign(ED);
    const cases: Array<[string, Record<string, Held>, string]> = [
      ["no key in the entry", { "ssh-key": { throws: new SignKeyError("not_signing_key") } }, "not_signing_key"],
      ["another Ed25519 key", { "ssh-key": OTHER_ED.material }, "key_mismatch"],
      ["the hybrid key", { "ssh-key": HYBRID.material }, "algorithm_not_allowed"],
      ["a public line that disagrees", { "ssh-key": { ...ED.material, publicLine: OTHER_ED.pubLine } }, "key_mismatch"],
      ["not found", { "ssh-key": { throws: new VaultError("not_found") } }, "not_found"],
      ["expired", { "ssh-key": { throws: new VaultError("expired") } }, "entry_inactive"],
      // a Connect answer that is not an item (malformed_entry from the fetch) is unavailable, as the release
      // route answers it (P11); after the spent grant that is the final no_grant, with the audit line unavailable
      ["a Connect answer that is not an item", { "ssh-key": { throws: new VaultError("malformed_entry") } }, "unavailable"],
      // L4: a key that does not parse is final not_signing_key, never a retryable unavailable
      ["junk material", { "ssh-key": { kind: "pkcs8-pem", value: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" } }, "not_signing_key"],
      ["an unknown material kind", { "ssh-key": { kind: "x509", value: "x" } as never }, "not_signing_key"],
      // after the grant is spent an unavailable vault is the final no_grant; the audit line keeps unavailable
      ["a forged error", { "ssh-key": { throws: Object.assign(new Error("hunter2 forged"), { code: "not_signing_key" }) } }, "unavailable"],
    ];
    for (const [name, vault, code] of cases) {
      const sc = await scenario(login, { vault });
      const { value, lines } = await capture(async () => answer(await handleDeviceSign(req({}, sc.body), sc.h.deps)));
      expect(value.body, name).toEqual(code === "unavailable" ? SPENT.body : { ok: false, code });
      expect(sc.h.stub.calls.length, name).toBe(1);
      expect(auditOf(lines).map((l) => l.code), name).toEqual([code]);
      expect([...lines, value.text].join("\n"), name).not.toContain("hunter2");
    }
    // a throttled vault, once the grant is spent, is the final no_grant: no retry hint, as a retry could only meet no_grant
    const t = await scenario(login, { vault: { "ssh-key": { throws: new VaultError("throttled", 12) } } });
    expect((await answer(await handleDeviceSign(req({}, t.body), t.h.deps))).body).toEqual(SPENT.body);
  });

  it("a throw after the grant is spent is the final no_grant, never the retryable unavailable; the audit keeps unavailable (sec-p17 F3)", async () => {
    const sc = await scenario(await loginSign(ED));
    const inner = sc.h.deps.adapterFor;
    let reads = 0;
    // the tenant check reads fetchSigningKey once before the verifier; the read after the spend throws
    const wrapped = Object.assign((kind: string, scope: VaultScope) => {
      const a = inner(kind, scope);
      if (a === undefined) return undefined;
      const out = { ...a };
      Object.defineProperty(out, "fetchSigningKey", {
        enumerable: true,
        get: () => {
          if (++reads > 1) throw new Error("hunter2 getter");
          return a.fetchSigningKey;
        },
      });
      return out as ServingAdapter;
    }, { ready: inner.ready });
    (sc.h.deps as { adapterFor: AdapterPort }).adapterFor = wrapped;
    const { value, lines } = await capture(async () => answer(await handleDeviceSign(req({}, sc.body), sc.h.deps)));
    expect(reads).toBeGreaterThan(1);
    expect(sc.h.verify).toHaveBeenCalledTimes(1);
    expect(value.body).toEqual(SPENT.body);
    expect(auditOf(lines).map((l) => l.code)).toEqual(["unavailable"]);
    expect([...lines, value.text].join("\n")).not.toContain("hunter2");
  });

  it("the key is fetched at the request's entryVersion when given, else the current version, through the owner's scope only", async () => {
    const withVersion = await loginSign(ED, { entryVersion: "7" });
    const sc = await scenario(withVersion);
    await signedOk(sc.h, sc.body);
    expect(sc.h.stub.calls.map((c) => [c.ref, c.opts, c.scope.credentialSlot])).toEqual([["ssh-key", { version: "7" }, "a"]]);
    const current = await scenario(await loginSign(ED));
    await signedOk(current.h, current.body);
    expect(current.h.stub.calls.map((c) => [c.ref, c.opts])).toEqual([["ssh-key", {}]]);
    // an approverRef with no DEVICE_SCOPES entry is policy, nothing fetched
    const foreign = await scenario(await loginSign(ED), { answer: { approverRef: TEST_APPROVER_REFS.bob } });
    expect((await answer(await handleDeviceSign(req({}, foreign.body), foreign.h.deps))).body).toEqual({ ok: false, code: "policy" });
    expect(foreign.h.stub.calls).toEqual([]);
  });

  it("a signing failure inside the one-shot key is the final no_grant with a fixed body; no error text reaches the answer or a log", async () => {
    const sc = await scenario(await loginSign(ED));
    const real = crypto.subtle.sign.bind(crypto.subtle);
    vi.spyOn(crypto.subtle, "sign").mockImplementation((() => Promise.reject(new Error("hunter2 webcrypto failure"))) as typeof crypto.subtle.sign);
    const { value, lines } = await capture(async () => answer(await handleDeviceSign(req({}, sc.body), sc.h.deps)));
    vi.mocked(crypto.subtle.sign).mockImplementation(real as typeof crypto.subtle.sign);
    expect(value.body).toEqual(SPENT.body);
    expect(auditOf(lines).map((l) => l.code)).toEqual(["unavailable"]);
    expect([...lines, value.text].join("\n")).not.toContain("hunter2");
  });

  it("an adapter that hangs is the final no_grant after its window; a cold ready retries one unavailable fetch once (C7)", async () => {
    const hang = await scenario(await loginSign(ED), { vault: { "ssh-key": () => new Promise(() => undefined) }, harness: { timeouts: { adapterMs: 40 } } });
    expect((await answer(await handleDeviceSign(req({}, hang.body), hang.h.deps))).body).toEqual(SPENT.body);
    let n = 0;
    const flaky = (): unknown => (++n === 1 ? Promise.reject(new VaultError("unavailable")) : structuredClone(ED.material));
    const cold = await scenario(await loginSign(ED), { vault: { "ssh-key": flaky }, harness: { ready: "cold" } });
    const started = Date.now();
    await signedOk(cold.h, cold.body);
    expect(n).toBe(2);
    expect(Date.now() - started).toBeGreaterThanOrEqual(COLD_RETRY_DELAY_MS - 20);
    // warm: no retry
    let m = 0;
    const warm = await scenario(await loginSign(ED), { vault: { "ssh-key": () => (++m, Promise.reject(new VaultError("unavailable"))) } });
    expect((await answer(await handleDeviceSign(req({}, warm.body), warm.h.deps))).body).toEqual(SPENT.body);
    expect(m).toBe(1);
  });
});

describe("device/sign-route: signing", () => {
  const keys: Array<[string, TestSigningKey]> = [
    ["ssh-ed25519 (an SSH Key item's PKCS#8)", ED],
    ["ssh-mldsa44-ed25519 (a D9 item)", HYBRID],
  ];
  for (const [name, key] of keys) {
    it(`a login (direct and forwarded) and a git sshsig sign with ${name}; the signature verifies over data`, async () => {
      for (const sign of [await loginSign(key), await loginSign(key, { hops: 2 }), await loginSign(key, { method: "publickey" }), await sshsigSign(key, { repo: { root: "/home/ada/src/repo", origin: "https://example.invalid/repo.git" } })]) {
        const sc = await scenario(sign, { vault: { "ssh-key": key.material } });
        const blob = await signedOk(sc.h, sc.body);
        expect(await verifySshSignature(key, b64urlDecode(sign.data as string)!, blob), `${name} ${String(sign.purpose)}`).toBe(true);
        // and not over other bytes
        expect(await verifySshSignature(key, new TextEncoder().encode("other"), blob)).toBe(false);
        expect(sc.h.stub.entryCalls).toBe(0);
      }
    });
  }

  it("a hash-only sshsig (SB28a), direct and through forwarded binds, passes the same checks and signs data; the audit line carries the namespace only, never the hash", async () => {
    const full = await sshsigSign(ED, { namespace: "file", message: "hash-only-marker-QX7Z\n" });
    const direct: Record<string, unknown> = { ...full, sshsig: {} };
    const fwdBinds = ((await loginSign(ED, { hops: 2 })).login as { binds: Array<Record<string, unknown>> }).binds.map((b) => ({ ...b, forwarding: true }));
    const forwarded: Record<string, unknown> = { ...full, sshsig: { binds: fwdBinds } };
    const hash = Array.from(b64urlDecode(full.data as string)!.subarray(-64), (x) => x.toString(16).padStart(2, "0")).join("");
    for (const sign of [direct, forwarded]) {
      const sc = await scenario(sign);
      const r = await capture(async () => answer(await handleDeviceSign(req({}, sc.body), sc.h.deps)));
      expect(r.value.status).toBe(200);
      const blob = b64urlDecode((r.value.body as { signature: string }).signature)!;
      expect(await verifySshSignature(ED, b64urlDecode(sign.data as string)!, blob)).toBe(true);
      const lines = auditOf(r.lines);
      expect(lines.length).toBe(1);
      expect(lines[0]).toMatchObject({ event: "vault.device-sign", purpose: "sshsig", namespace: "file", code: "ok" });
      expect(Object.keys(lines[0]!).sort()).toEqual(
        ["deployment", "event", "tenant", "deviceRef", "approvalRef", "entryRef", "keyFingerprint", "algorithm", "purpose", "namespace", "code", "ms", "connect", "readyMs"].sort(),
      );
      const logs = r.lines.join("\n");
      for (const x of [hash, hash.slice(0, 32), sign.data as string, "QX7Z"]) expect(logs, x).not.toContain(x);
    }
    // a hash-only request whose bind does not forward fails the vault's own checks: bad_data, nothing fetched
    const notFwd = { ...full, sshsig: { binds: [{ ...fwdBinds[0]!, forwarding: false }] } };
    const sc = await scenario(notFwd);
    const r = await capture(async () => answer(await handleDeviceSign(req({}, sc.body), sc.h.deps)));
    expect(r.value.body).toMatchObject({ ok: false, code: "bad_data" });
    expect(sc.h.stub.calls).toEqual([]);
  });

  it("one audit line per answer with SB25's keys; no planted marker from the data, message, user, repo or signature", async () => {
    const USER = "user-marker-QX7Z";
    const ROOT = "/home/root-marker-QX7Z/src";
    const ORIGIN = "https://origin-marker-QX7Z.example/x.git";
    const MESSAGE = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Ada <ada@example.invalid> 1765900000 +1100\ncommitter Ada <ada@example.invalid> 1765900000 +1100\n\nmessage-marker-QX7Z\n";
    const login = await loginSign(HYBRID, { user: USER, hops: 1 });
    const sshsig = await sshsigSign(ED, { message: MESSAGE, repo: { root: ROOT, origin: ORIGIN } });
    const a = await scenario(login, { vault: { "ssh-key": HYBRID.material } });
    const b = await scenario(sshsig);
    // L1: a namespace other than git or file is written as "other", never as given
    const marked = await scenario(await sshsigSign(ED, { namespace: "ns-marker-QX7Z" }));
    const r0 = await capture(async () => answer(await handleDeviceSign(req({}, marked.body), marked.h.deps)));
    expect(auditOf(r0.lines).map((l) => [l.code, l.namespace])).toEqual([["ok", "other"]]);
    expect(r0.lines.join("\n")).not.toContain("QX7Z");
    const r1 = await capture(async () => answer(await handleDeviceSign(req({}, a.body), a.h.deps)));
    const r2 = await capture(async () => answer(await handleDeviceSign(req({}, b.body), b.h.deps)));
    const l1 = auditOf(r1.lines);
    const l2 = auditOf(r2.lines);
    expect(l1.length).toBe(1);
    expect(l2.length).toBe(1);
    const binds = (login.login as { binds: Array<{ hostKey: string }> }).binds;
    expect(l1[0]).toMatchObject({
      event: "vault.device-sign",
      tenant: "acme",
      keyFingerprint: await fingerprintOf(HYBRID.blob),
      algorithm: "ssh-mldsa44-ed25519",
      purpose: "login",
      hostKeyRef: await fingerprintOf(b64urlDecode(binds[1]!.hostKey)!),
      hops: 1,
      code: "ok",
      connect: "warm",
    });
    expect(Object.keys(l1[0]!).sort()).toEqual(
      ["deployment", "event", "tenant", "deviceRef", "approvalRef", "entryRef", "keyFingerprint", "algorithm", "purpose", "hostKeyRef", "hops", "code", "ms", "connect", "readyMs"].sort(),
    );
    expect(l2[0]).toMatchObject({ event: "vault.device-sign", purpose: "sshsig", namespace: "git", algorithm: "ssh-ed25519", code: "ok" });
    expect(l2[0]!.repoRef).toMatch(/^[0-9a-f]{16}$/);
    expect(Object.keys(l2[0]!).sort()).toEqual(
      ["deployment", "event", "tenant", "deviceRef", "approvalRef", "entryRef", "keyFingerprint", "algorithm", "purpose", "namespace", "repoRef", "code", "ms", "connect", "readyMs"].sort(),
    );
    const sig1 = (r1.value.body as { signature: string }).signature;
    const sig2 = (r2.value.body as { signature: string }).signature;
    const logs = [...r1.lines, ...r2.lines].join("\n");
    for (const s of ["QX7Z", sig1, sig2, sig1.slice(0, 40), login.data as string, sshsig.data as string, (sshsig.sshsig as { message: string }).message, DEVICE_ID, APPROVAL_ID, "ssh-key"]) {
      expect(logs, s).not.toContain(s);
    }
    // a refusal is one line too, with what was known when it was refused
    const refused = await scenario(login, { vault: { "ssh-key": OTHER_ED.material } });
    const r3 = await capture(async () => answer(await handleDeviceSign(req({}, refused.body), refused.h.deps)));
    expect(auditOf(r3.lines).map((l) => [l.event, l.code, l.purpose])).toEqual([["vault.device-sign", "algorithm_not_allowed", "login"]]);
    expect(r3.lines.join("\n")).not.toContain("QX7Z");
  });
});

describe("device/sign-route: the signing item's title is noted to the verifier after a 200 (key title plan, card C)", () => {
  const TITLE = "SSH Proxymoxy root key pair";
  const TITLED: SigningKeyMaterial = { ...ED.material, label: TITLE };

  it("after a 200, noteSignKeyLabel is called once, through waitUntil, with exactly { tenant, deviceId, approvalId, label }", async () => {
    let release: (v: unknown) => void = () => undefined;
    const thisSeen: unknown[] = [];
    const note = vi.fn(function (this: unknown) {
      thisSeen.push(this);
      return new Promise((r) => (release = r));
    });
    const sc = await scenario(await loginSign(ED), { vault: { "ssh-key": TITLED }, harness: { note } });
    await signedOk(sc.h, sc.body);
    // the answer was built before the note settled: it was handed to waitUntil, never awaited
    expect(note).toHaveBeenCalledTimes(1);
    let done = false;
    const all = Promise.all(sc.h.waited).then(() => (done = true));
    await new Promise((r) => setTimeout(r, 20));
    expect(done).toBe(false);
    release({ ok: true });
    await all;
    expect(done).toBe(true);
    const args = note.mock.calls[0]![0 as never] as unknown;
    expect(args).toEqual({ tenant: "acme", deviceId: DEVICE_ID, approvalId: APPROVAL_ID, label: TITLE });
    expect(Object.keys(args as object).sort()).toEqual(["approvalId", "deviceId", "label", "tenant"]);
    // called as a method of the verifier (a Workers RPC stub's `.call` would be a remote path of its own)
    expect(thisSeen).toHaveLength(1);
    expect(thisSeen[0]).not.toBeUndefined();
    expect(typeof (thisSeen[0] as { verifyDeviceSign?: unknown }).verifyDeviceSign).toBe("function");
    // a label the adapter did not clean is cleaned again before it is sent
    const raw = vi.fn(async () => ({ ok: true }));
    const dirty = await scenario(await loginSign(ED), { vault: { "ssh-key": { ...ED.material, label: "Prod\u202e\u200b\nkey " + "x".repeat(300) } }, harness: { note: raw } });
    await signedOk(dirty.h, dirty.body);
    await Promise.all(dirty.h.waited);
    const label = (raw.mock.calls[0]![0 as never] as unknown as { label: string }).label;
    expect(label.startsWith("Prod key x")).toBe(true);
    expect(label.length).toBe(200);
    // the hybrid key and an sshsig note too
    const hyb = vi.fn(async () => ({ ok: true }));
    const h2 = await scenario(await sshsigSign(HYBRID), { vault: { "ssh-key": { ...HYBRID.material, label: "Hybrid" } }, harness: { note: hyb } });
    await signedOk(h2.h, h2.body);
    await Promise.all(h2.h.waited);
    expect(hyb.mock.calls.map((c) => (c[0 as never] as unknown as { label: string }).label)).toEqual(["Hybrid"]);
  });

  it("no note on any other answer", async () => {
    const login = await loginSign(ED);
    const b = await signBody(DEVICE_ID, APPROVAL_ID, login);
    const ok = okAnswer(login, b.requestDigest);
    const NG = { ok: false, code: "no_grant" };
    const UNAV = { ok: false, code: "unavailable", retryAfterSeconds: 30 };
    const cases: Array<[string, { answer?: unknown; vault?: Record<string, Held>; timeouts?: DeviceSignDeps["timeouts"]; ready?: FakeReady; spy?: true }, number, unknown]> = [
      ["verify refused (no_grant)", { answer: { ok: false, code: "no_grant" } }, 200, NG],
      ["verify refused (http 401)", { answer: { ok: false, http: 401, reason: "invalid_signature" } }, 401, { error: "unauthorized", reason: "invalid_signature" }],
      ["verify unavailable", { answer: { ok: false, code: "unavailable" } }, 200, UNAV],
      ["verify malformed", { answer: { ...ok, extra: 1 } }, 200, UNAV],
      ["no_grant after the spend (a body that differs)", { answer: okAnswer(login, b.requestDigest, { entryRef: "other-key" }) }, 200, NG],
      ["key_mismatch", { vault: { "ssh-key": { ...OTHER_ED.material, label: TITLE } } }, 200, { ok: false, code: "key_mismatch" }],
      ["algorithm_not_allowed", { vault: { "ssh-key": { ...HYBRID.material, label: TITLE } } }, 200, { ok: false, code: "algorithm_not_allowed" }],
      ["not_signing_key (junk material)", { vault: { "ssh-key": { kind: "pkcs8-pem", value: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", label: TITLE } } }, 200, { ok: false, code: "not_signing_key" }],
      ["not_signing_key (thrown)", { vault: { "ssh-key": { throws: new SignKeyError("not_signing_key") } } }, 200, { ok: false, code: "not_signing_key" }],
      ["not_found", { vault: { "ssh-key": { throws: new VaultError("not_found") } } }, 200, { ok: false, code: "not_found" }],
      ["entry_inactive", { vault: { "ssh-key": { throws: new VaultError("expired") } } }, 200, { ok: false, code: "entry_inactive" }],
      ["unavailable, the final no_grant", { vault: { "ssh-key": { throws: new VaultError("unavailable") } } }, 200, NG],
      ["a signing failure, the final no_grant", { spy: true }, 200, NG],
      ["timeout (an adapter that hangs)", { vault: { "ssh-key": () => new Promise(() => undefined) }, timeouts: { adapterMs: 40 } }, 200, NG],
      ["ready timeout", { ready: "failing" }, 200, { ok: false, code: "unavailable", retryAfterSeconds: CONNECT_READY_RETRY_AFTER_S }],
    ];
    for (const [name, o, status, want] of cases) {
      const note = vi.fn(async () => ({ ok: true }));
      const h = harness({ answer: o.answer ?? ok, stub: stubAdapter(o.vault ?? { "ssh-key": TITLED }), note, ...(o.timeouts === undefined ? {} : { timeouts: o.timeouts }), ...(o.ready === undefined ? {} : { ready: o.ready }) });
      if (o.spy === true) vi.spyOn(crypto.subtle, "sign").mockImplementation((() => Promise.reject(new Error("webcrypto failure"))) as typeof crypto.subtle.sign);
      const got = await answer(await handleDeviceSign(req({}, b.text), h.deps));
      if (o.spy === true) vi.mocked(crypto.subtle.sign).mockRestore();
      // each case reached the refusal it is named for
      expect(got.status, name).toBe(status);
      expect(got.body, name).toEqual(want);
      await Promise.race([Promise.all(h.waited), new Promise((r) => setTimeout(r, 50))]);
      expect(note, name).not.toHaveBeenCalled();
    }
  });

  it("no note when the item has no usable title", async () => {
    for (const material of [ED.material, { ...ED.material, label: "" }, { ...ED.material, label: "\u200b\u200b" }, { ...ED.material, label: " \n\t" }, { ...ED.material, label: "\u034f" }, { ...ED.material, label: 7 }, { ...ED.material, label: null }] as unknown as SigningKeyMaterial[]) {
      const note = vi.fn(async () => ({ ok: true }));
      const sc = await scenario(await loginSign(ED), { vault: { "ssh-key": material }, harness: { note } });
      await signedOk(sc.h, sc.body);
      await Promise.all(sc.h.waited);
      expect(note, JSON.stringify(material.label)).not.toHaveBeenCalled();
    }
  });

  it("a title that throws on access, or is an accessor, leaves the 200 unchanged and sends no note", async () => {
    const throwing = Object.defineProperty({ ...ED.material }, "label", {
      get() {
        throw new Error("hunter2 title getter");
      },
      enumerable: true,
    });
    let reads = 0;
    const accessor = Object.defineProperty({ ...ED.material }, "label", {
      get() {
        reads++;
        return "Shown";
      },
      enumerable: true,
    });
    const login = await loginSign(ED);
    for (const [name, material] of [
      ["throws", throwing],
      ["accessor", accessor],
    ] as const) {
      const note = vi.fn(async () => ({ ok: true }));
      // handed over as is (a function holder), so no structuredClone runs the getter first
      const sc = await scenario(login, { vault: { "ssh-key": () => material }, harness: { note } });
      const { value: blob, lines } = await capture(async () => signedOk(sc.h, sc.body));
      expect(await verifySshSignature(ED, b64urlDecode(login.data as string)!, blob), name).toBe(true);
      await Promise.all(sc.h.waited);
      expect(note, name).not.toHaveBeenCalled();
      expect(auditOf(lines).map((l) => l.code), name).toEqual(["ok"]);
      expect(lines.join("\n"), name).not.toContain("hunter2");
    }
    // an accessor is never invoked: only own data members are read
    expect(reads).toBe(0);
  });

  it("a note that throws, rejects, hangs, or a verifier without the method leaves the 200 and its body unchanged", async () => {
    const variants: Array<[string, unknown]> = [
      ["missing", undefined],
      ["not a function", "nope"],
      ["throws", () => {
        throw new Error("hunter2 note throw");
      }],
      ["rejects", () => Promise.reject(new Error("hunter2 note reject"))],
      ["hangs", () => new Promise(() => undefined)],
      ["refuses", () => Promise.resolve({ ok: false })],
      ["junk", () => Promise.resolve({ ok: "maybe", leak: "hunter2" })],
      ["ok", () => Promise.resolve({ ok: true })],
    ];
    const login = await loginSign(ED);
    const bodies = new Set<string>();
    for (const [name, note] of variants) {
      // a 5 s verify limit: a hanging note that were awaited would hold the answer
      const sc = await scenario(login, { vault: { "ssh-key": TITLED }, harness: { note, timeouts: { verifyMs: 5000 } } });
      const started = Date.now();
      const { value, lines } = await capture(async () => {
        const res = await handleDeviceSign(req({}, sc.body), sc.h.deps);
        return { status: res.status, headers: [...res.headers], got: await answer(res) };
      });
      expect(Date.now() - started, name).toBeLessThan(2000);
      expect(value.status, name).toBe(200);
      expect(value.headers, name).toEqual([
        ["cache-control", "no-store"],
        ["content-type", "application/json"],
      ]);
      const body = value.got.body as { ok: boolean; signature: string };
      expect(Object.keys(body), name).toEqual(["ok", "signature"]);
      expect(await verifySshSignature(ED, b64urlDecode(login.data as string)!, b64urlDecode(body.signature)!), name).toBe(true);
      bodies.add(value.got.text);
      const audit = auditOf(lines);
      expect(audit.map((a) => [a.event, a.code]), name).toEqual([["vault.device-sign", "ok"]]);
      expect(lines.length, name).toBe(1);
      // the scheduled call settles quietly: nothing rejects and nothing is logged afterwards either
      const after = await capture(async () => {
        await Promise.race([Promise.all(sc.h.waited), new Promise((r) => setTimeout(r, 50))]);
      });
      expect(after.lines, name).toEqual([]);
      for (const p of sc.h.waited) await expect(Promise.race([p, Promise.resolve("pending")]), name).resolves.not.toThrow();
      expect([...lines, value.got.text].join("\n"), name).not.toContain("hunter2");
    }
    // Ed25519 signatures are deterministic: the very same body whatever the note did
    expect(bodies.size).toBe(1);
  });

  it("the vault.device-sign line never carries the title", async () => {
    const MARK = "title-marker-ZQ9V";
    const note = vi.fn(async () => ({ ok: true }));
    const login = await scenario(await loginSign(ED), { vault: { "ssh-key": { ...ED.material, label: `Key ${MARK}` } }, harness: { note } });
    const sshsig = await scenario(await sshsigSign(ED, { repo: { root: "/home/ada/src/repo" } }), { vault: { "ssh-key": { ...ED.material, label: `Key ${MARK}` } }, harness: { note } });
    const refusedOne = await scenario(await loginSign(ED), { vault: { "ssh-key": { ...OTHER_ED.material, label: `Key ${MARK}` } }, harness: { note } });
    const all: string[] = [];
    for (const sc of [login, sshsig, refusedOne]) {
      const r = await capture(async () => {
        const got = await answer(await handleDeviceSign(req({}, sc.body), sc.h.deps));
        await Promise.all(sc.h.waited);
        return got;
      });
      all.push(...r.lines, r.value.text);
      const audit = auditOf(r.lines);
      expect(audit.length).toBe(1);
      for (const v of Object.values(audit[0]!)) expect(String(v)).not.toContain(MARK);
    }
    expect(note).toHaveBeenCalledTimes(2);
    expect(all.join("\n")).not.toContain(MARK);
    expect(all.join("\n")).not.toContain("ZQ9V");
  });
});

describe("device/sign-route: the parsed key is dropped on every path after the parse (P7 review L3)", () => {
  it("a refusal after the parse (algorithm, key, deadline, signing failure) drops the key once", async () => {
    const login = await loginSign(ED);
    // the request's algorithm is not the key's type
    const alg = await scenario(login, { vault: { "ssh-key": HYBRID.material } });
    expect((await answer(await handleDeviceSign(req({}, alg.body), alg.h.deps))).body).toEqual({ ok: false, code: "algorithm_not_allowed" });
    expect(parsed.drops.map((d) => d.mock.calls.length)).toEqual([1]);
    // the entry holds another key of the same type
    parsed.drops.length = 0;
    const other = await scenario(login, { vault: { "ssh-key": OTHER_ED.material } });
    expect((await answer(await handleDeviceSign(req({}, other.body), other.h.deps))).body).toEqual({ ok: false, code: "key_mismatch" });
    expect(parsed.drops.map((d) => d.mock.calls.length)).toEqual([1]);
    // the deadline passes while the key is parsed
    parsed.drops.length = 0;
    const late = await scenario(login);
    let skew = 0;
    (late.h.deps as { now: () => number }).now = () => Date.now() + skew;
    parsed.afterParse = () => {
      skew = 3_600_000;
    };
    expect((await answer(await handleDeviceSign(req({}, late.body), late.h.deps))).body).toEqual(SPENT.body);
    expect(parsed.drops.map((d) => d.mock.calls.length)).toEqual([1]);
    parsed.afterParse = undefined;
    // the one-shot key's signing fails
    parsed.drops.length = 0;
    const fails = await scenario(login);
    vi.spyOn(crypto.subtle, "sign").mockImplementation((() => Promise.reject(new Error("webcrypto failure"))) as typeof crypto.subtle.sign);
    expect((await answer(await handleDeviceSign(req({}, fails.body), fails.h.deps))).body).toEqual(SPENT.body);
    expect(parsed.drops.map((d) => d.mock.calls.length)).toEqual([1]);
  });

  it("a signature drops the key once it is made, for both key types", async () => {
    for (const key of [ED, HYBRID]) {
      parsed.drops.length = 0;
      const sc = await scenario(await loginSign(key), { vault: { "ssh-key": key.material } });
      await signedOk(sc.h, sc.body);
      expect(parsed.drops.map((d) => d.mock.calls.length)).toEqual([1]);
    }
  });

  it("a refusal before the parse has no key to drop", async () => {
    const sc = await scenario(await loginSign(ED), { vault: { "ssh-key": { throws: new SignKeyError("not_signing_key") } } });
    expect((await answer(await handleDeviceSign(req({}, sc.body), sc.h.deps))).body).toEqual({ ok: false, code: "not_signing_key" });
    expect(parsed.drops).toEqual([]);
  });
});

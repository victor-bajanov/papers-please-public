// SPDX-License-Identifier: BUSL-1.1
/**
 * The stub consumer Worker (plan Q43, P3-09) against fake ProviderApi and
 * ConsumerApi entrypoints bound as APPROVALS and VAULT over real service
 * bindings with the Q43 props (test/fake-chain.mjs).
 */
import { env } from "cloudflare:test";
import { APPROVAL_CONTRACT, displayDigestHex, RELEASE_FEATURE, VAULT_CONTRACT, type ApprovalRequest } from "@papers-please/contract";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker, { ACTION, CAPABILITY, DEPLOYMENT, HOST, percentile, PRINCIPAL, requestDigestHex, sessionRefOf } from "../src/index";
import { lp, opt, sha256Hex } from "../../../packages/approval/src/util/lp";
import { validateRedeemArgs, validateRequest } from "../../../packages/approval/src/rpc/validate-request";
import { FAKE_PROPS, STUB_CONSUMER_KEY } from "./pool-constants";

interface Call {
  api: "approvals" | "vault";
  method: string;
  arg: any;
  props: Record<string, unknown> | null;
}

const ROUTES = ["/hello", "/list", "/request", "/await", "/redeem", "/release", "/check", "/timing"] as const;
const SESSION = "rc-release-20261123";
const GRANT_ID = "GGGGGGGGGGGGGGGGGGGGGG";
const APPROVAL_ID = "BBBBBBBBBBBBBBBBBBBBBB";
const REF = "ppdevitem00000000000000001";
const SEEDED_VALUE = "papers-please-dev-test-secret-0001";
const LABEL = "Release check (test credential)";
const TARGET = { kind: "host", value: "release-check.example.com" };

type Env = Parameters<typeof worker.fetch>[1];
const realEnv = (): Env => ({ APPROVALS: env.APPROVALS, VAULT: env.VAULT, STUB_CONSUMER_KEY: env.STUB_CONSUMER_KEY });

function post(path: string, body: unknown, auth: string | null = `Bearer ${STUB_CONSUMER_KEY}`): Request {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (auth !== null) headers.Authorization = auth;
  return new Request(`https://vault-stub-consumer-dev.example.workers.dev${path}`, { method: "POST", headers, body: JSON.stringify(body) });
}

async function call(path: string, body: unknown, e: Env = realEnv(), auth?: string | null): Promise<Response> {
  return worker.fetch(post(path, body, auth), e);
}

async function json(path: string, body: unknown): Promise<{ status: number; body: any; text: string }> {
  const r = await call(path, body);
  const text = await r.text();
  return { status: r.status, body: JSON.parse(text), text };
}

async function calls(): Promise<Call[]> {
  return (await (await env.FAKE.fetch("https://fake/calls")).json()) as Call[];
}

async function queue(api: "approvals" | "vault", method: string, value: unknown): Promise<void> {
  await env.FAKE.fetch("https://fake/answer", { method: "POST", body: JSON.stringify({ api, method, value }) });
}

async function queueError(api: "approvals" | "vault", method: string, error: string): Promise<void> {
  await env.FAKE.fetch("https://fake/answer", { method: "POST", body: JSON.stringify({ api, method, error }) });
}

const utf8 = (s: string) => new TextEncoder().encode(s);

async function hexSha(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", utf8(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** §4.2: SHA-256("papers-please-approval-session" ‖ session)[0..8] as 16 hex. */
async function expectedSessionRef(session: string): Promise<string> {
  return (await hexSha(`papers-please-approval-session${session}`)).slice(0, 16);
}

/** Q43, computed independently: SHA-256(LP(domain) ‖ LP(deployment) ‖ LP(capability) ‖ LP(host) ‖ LP(ref) ‖ OPT(version)). */
async function expectedRequestDigest(ref: string, version: string | undefined): Promise<string> {
  return sha256Hex(lp("stub-consumer-release-v1"), lp("vault-stub-consumer-dev"), lp("stub-consumer:release"), lp("release-check.example.com"), lp(ref), opt(version));
}

const entry = (over: Record<string, unknown> = {}) => ({ ref: REF, version: "1", label: LABEL, locators: [{ host: HOST, match: "exact" }], ...over });

beforeEach(async () => {
  await env.FAKE.fetch("https://fake/reset", { method: "POST" });
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("fixed Q43 values", () => {
  it("deployment, principal, capability, host and action are the decided ones", () => {
    expect(DEPLOYMENT).toBe("vault-stub-consumer-dev");
    expect(PRINCIPAL).toBe("release-check");
    expect(CAPABILITY).toBe("stub-consumer:release");
    expect(HOST).toBe("release-check.example.com");
    expect(ACTION).toBe("Release a test credential for release-check.example.com");
  });

  it("requestDigestHex and sessionRefOf match pinned vectors", async () => {
    expect(await requestDigestHex("ref", "v1")).toBe("efea3e6e86eab44d195764f788dd43ad24c3c375b1eab562c80a7485ad3ccef3");
    expect(await requestDigestHex("ref", undefined)).toBe("185f6635d0e6d53748f590f255b428c14d779061e495a67ab652b36065008dfe");
    expect(await requestDigestHex("ref", "v1")).toBe(await expectedRequestDigest("ref", "v1"));
    expect(await sessionRefOf(SESSION)).toBe(await expectedSessionRef(SESSION));
  });
});

describe("bearer key", () => {
  it("no key -> every route 403; wrong bearer -> 403 (constant time)", async () => {
    const noKey = { APPROVALS: env.APPROVALS, VAULT: env.VAULT } as Env;
    const shortKey = { ...realEnv(), STUB_CONSUMER_KEY: "short" } as Env;
    for (const path of [...ROUTES, "/", "/nope"]) {
      expect((await call(path, { session: SESSION }, noKey)).status, path).toBe(403);
      expect((await call(path, { session: SESSION }, shortKey, "Bearer short")).status, path).toBe(403);
    }
    const wrong = `Bearer ${STUB_CONSUMER_KEY.slice(0, -1)}0`;
    for (const path of ROUTES) {
      for (const auth of [null, wrong, STUB_CONSUMER_KEY, `Basic ${STUB_CONSUMER_KEY}`, `Bearer  ${STUB_CONSUMER_KEY}`, `bearer ${STUB_CONSUMER_KEY}`, `Bearer${STUB_CONSUMER_KEY}`]) {
        const r = await call(path, { session: SESSION }, realEnv(), auth);
        expect(r.status, `${path} ${String(auth)}`).toBe(403);
        expect(await r.text()).not.toContain(STUB_CONSUMER_KEY);
      }
    }
    expect(await calls()).toEqual([]);
    // Constant time: both sides are hashed to 32 bytes and compared with timingSafeEqual.
    const spy = vi.spyOn(crypto.subtle, "timingSafeEqual");
    expect((await call("/hello", {}, realEnv(), wrong)).status).toBe(403);
    expect(spy).toHaveBeenCalledTimes(1);
    const [a, b] = spy.mock.calls[0]!;
    expect((a as ArrayBuffer).byteLength).toBe(32);
    expect((b as ArrayBuffer).byteLength).toBe(32);
  });

  it("the right bearer passes; unknown paths are 404 and non-POST is 405", async () => {
    expect((await call("/hello", {})).status).toBe(200);
    expect((await call("/nope", {})).status).toBe(404);
    const get = new Request("https://vault-stub-consumer-dev.example.workers.dev/hello", { headers: { Authorization: `Bearer ${STUB_CONSUMER_KEY}` } });
    expect((await worker.fetch(get, realEnv())).status).toBe(405);
  });
});

describe("hello checks", () => {
  it("release is not sent unless hello announces it", async () => {
    for (const hello of [
      { contract: 1, minContract: 1, features: [] },
      { contract: 1, minContract: 1, features: ["releases", "other"] },
      { contract: 2, minContract: 2, features: [RELEASE_FEATURE] },
      { contract: 0, minContract: 0, features: [RELEASE_FEATURE] },
    ]) {
      await env.FAKE.fetch("https://fake/reset", { method: "POST" });
      await queue("approvals", "hello", hello);
      const r = await json("/request", { session: SESSION, ref: REF, version: "1" });
      expect(r.status, JSON.stringify(hello)).toBe(409);
      expect((await calls()).map((c) => `${c.api}.${c.method}`)).not.toContain("approvals.requestApproval");
    }
    // Announced: the request is sent.
    await env.FAKE.fetch("https://fake/reset", { method: "POST" });
    const ok = await json("/request", { session: SESSION, ref: REF, version: "1" });
    expect(ok.status).toBe(200);
    expect(ok.body.status).toBe("pending");
    expect((await calls()).map((c) => `${c.api}.${c.method}`)).toContain("approvals.requestApproval");
  });

  it("a vault hello whose contract range excludes VAULT_CONTRACT stops list, request and release before any vault call", async () => {
    expect(VAULT_CONTRACT).toBe(3);
    for (const [path, body] of [
      ["/list", { session: SESSION }],
      ["/request", { session: SESSION, ref: REF, version: "1" }],
      ["/release", { session: SESSION, grantId: GRANT_ID, ref: REF, version: "1" }],
    ] as const) {
      await env.FAKE.fetch("https://fake/reset", { method: "POST" });
      await queue("vault", "hello", { contract: VAULT_CONTRACT + 1, minContract: VAULT_CONTRACT + 1, features: [] });
      const r = await json(path, body);
      expect(r.status, path).toBe(409);
      const methods = (await calls()).map((c) => `${c.api}.${c.method}`);
      expect(methods.filter((m) => m.startsWith("vault.")), path).toEqual(["vault.hello"]);
      expect(methods, path).not.toContain("approvals.requestApproval");
    }
  });

  it("/hello reports both hellos", async () => {
    const r = await json("/hello", {});
    expect(r.status).toBe(200);
    expect(r.body).toEqual({
      approvals: { contract: 1, minContract: 1, features: ["release"] },
      vault: { contract: 3, minContract: 1, features: [] },
      release: true,
      contractsOk: true,
    });
    const c = await calls();
    expect(c.map((x) => `${x.api}.${x.method}`).sort()).toEqual(["approvals.hello", "vault.hello"]);
    for (const x of c) expect(x.props).toEqual(FAKE_PROPS);
  });
});

describe("the approval request (design 4.5 and 5.10 caller obligations)", () => {
  it("the request carries release {ref, version}, the label and host in the display, and the Q43 digests", async () => {
    const label = "Another test entry";
    await queue("vault", "listEntries", { entries: [entry({ version: "7", label })] });
    const r = await json("/request", { session: SESSION, ref: REF, version: "7" });
    expect(r.status).toBe(200);
    const c = await calls();
    const list = c.find((x) => x.method === "listEntries")!;
    expect(list.arg).toEqual({ caller: { principal: PRINCIPAL, sessionRef: await expectedSessionRef(SESSION), clientLabel: "release-check harness" }, host: HOST });
    const req = c.find((x) => x.method === "requestApproval")!.arg as ApprovalRequest;
    expect(req.release).toEqual({ ref: REF, version: "7" });
    // The display shows the entry's label and the host (Q43).
    expect(req.display.facts.entry).toBe(label);
    expect(req.display.facts.host).toBe(HOST);
    expect(Object.values(req.display.facts)).toContain(label);
    expect(req.capability).toBe(CAPABILITY);
    expect(req.target).toEqual(TARGET);
    expect(req.action).toBe(ACTION);
    expect(req.tier).toBe(2);
    expect(req.grant).toBe("once");
    expect(req.channel).toBe("push");
    expect(req.requestDigest).toBe(await expectedRequestDigest(REF, "7"));
    expect(req.displayDigest).toBe(await displayDigestHex(req.display, ACTION));
    expect(req.idempotencyKey).toBe(req.requestDigest + req.displayDigest + req.caller.sessionRef);
    // The approvals Worker's own validator accepts it as is.
    expect(() => validateRequest(req)).not.toThrow();
    // /redeem re-runs the decision path and presents the same digests (replay rule, §4.5).
    await queue("vault", "listEntries", { entries: [entry({ version: "7", label })] });
    await json("/redeem", { session: SESSION, ref: REF, version: "7" });
    const redeem = (await calls()).find((x) => x.method === "redeemGrant")!.arg;
    expect(redeem).toEqual({ caller: req.caller, capability: CAPABILITY, target: TARGET, requestDigest: req.requestDigest, displayDigest: req.displayDigest });
    expect(() => validateRedeemArgs(redeem)).not.toThrow();
  });

  it("requestDigest covers ref and version: each changes it, and no version is encoded as absent", async () => {
    const digests: Record<string, string> = {};
    for (const [name, ref, version] of [
      ["v1", REF, "1"],
      ["v2", REF, "2"],
      ["none", REF, undefined],
      ["other-ref", "ppdevitem00000000000000002", "1"],
    ] as const) {
      await env.FAKE.fetch("https://fake/reset", { method: "POST" });
      await queue("vault", "listEntries", { entries: [entry({ ref, ...(version === undefined ? { version: undefined } : { version }) })] });
      const r = await json("/request", { session: SESSION, ref, ...(version === undefined ? {} : { version }) });
      expect(r.status, name).toBe(200);
      const req = (await calls()).find((x) => x.method === "requestApproval")!.arg as ApprovalRequest;
      expect(req.requestDigest, name).toBe(await expectedRequestDigest(ref, version));
      expect(req.release, name).toEqual(version === undefined ? { ref } : { ref, version });
      expect(Object.keys(req.release!).sort(), name).toEqual(version === undefined ? ["ref"] : ["ref", "version"]);
      digests[name] = req.requestDigest;
    }
    expect(new Set(Object.values(digests)).size).toBe(4);
  });

  it("an entry the vault does not list for the host, a version mismatch or a label-less entry is refused before any approval", async () => {
    const cases: Array<[string, unknown, Record<string, unknown>]> = [
      ["unlisted ref", { entries: [entry()] }, { ref: "ppdevitem00000000000000009", version: "1" }],
      ["version mismatch", { entries: [entry({ version: "2" })] }, { ref: REF, version: "1" }],
      ["no locator for the host", { entries: [entry({ locators: [{ host: "other.example.com", match: "exact" }] })] }, { ref: REF, version: "1" }],
      ["empty label", { entries: [entry({ label: "" })] }, { ref: REF, version: "1" }],
    ];
    for (const [name, listing, body] of cases) {
      await env.FAKE.fetch("https://fake/reset", { method: "POST" });
      await queue("vault", "listEntries", listing);
      const r = await json("/request", { session: SESSION, ...body });
      expect(r.status, name).toBe(404);
      expect(r.body).toEqual({ error: "not found" });
      expect((await calls()).map((c) => c.method), name).not.toContain("requestApproval");
    }
  });

  it("/redeem re-runs the decision path (replay rule, design 4.5): the same refusals stop it before redeemGrant", async () => {
    const cases: Array<[string, unknown, Record<string, unknown>]> = [
      ["unlisted ref", { entries: [entry()] }, { ref: "ppdevitem00000000000000009", version: "1" }],
      ["version mismatch", { entries: [entry({ version: "2" })] }, { ref: REF, version: "1" }],
      ["no locator for the host", { entries: [entry({ locators: [{ host: "other.example.com", match: "exact" }] })] }, { ref: REF, version: "1" }],
      ["empty label", { entries: [entry({ label: "" })] }, { ref: REF, version: "1" }],
    ];
    for (const [name, listing, body] of cases) {
      await env.FAKE.fetch("https://fake/reset", { method: "POST" });
      await queue("vault", "listEntries", listing);
      const r = await json("/redeem", { session: SESSION, ...body });
      expect(r.status, name).toBe(404);
      expect(r.body).toEqual({ error: "not found" });
      const methods = (await calls()).map((c) => c.method);
      expect(methods, name).toContain("listEntries");
      expect(methods, name).not.toContain("redeemGrant");
    }
    // A vault hello out of range stops it too.
    await env.FAKE.fetch("https://fake/reset", { method: "POST" });
    await queue("vault", "hello", { contract: VAULT_CONTRACT + 1, minContract: VAULT_CONTRACT + 1, features: [] });
    const r = await json("/redeem", { session: SESSION, ref: REF, version: "1" });
    expect(r.status).toBe(409);
    expect((await calls()).map((c) => `${c.api}.${c.method}`)).toEqual(["vault.hello"]);
  });

  it("malformed session, ref, version, grantId or approvalId -> 400 and nothing is called", async () => {
    const bad: Array<[string, unknown]> = [
      ["/list", {}],
      ["/list", { session: "bad session" }],
      ["/request", { session: SESSION }],
      ["/request", { session: SESSION, ref: "..", version: "1" }],
      ["/request", { session: SESSION, ref: REF, version: "a/b" }],
      ["/request", { session: SESSION, ref: REF, version: 1 }],
      ["/redeem", { session: SESSION, ref: "x".repeat(129) }],
      ["/release", { session: SESSION, grantId: "short", ref: REF }],
      ["/release", { session: SESSION, grantId: `${GRANT_ID}=`, ref: REF }],
      ["/await", { session: SESSION, approvalId: "a b" }],
      ["/check", { session: SESSION }],
      ["/timing", { n: 0 }],
      ["/timing", { n: 51 }],
      ["/timing", { n: 2.5 }],
      ["/timing", { n: "20" }],
    ];
    for (const [path, body] of bad) {
      const r = await call(path, body);
      expect(r.status, `${path} ${JSON.stringify(body)}`).toBe(400);
    }
    const notJson = new Request("https://vault-stub-consumer-dev.example.workers.dev/list", { method: "POST", headers: { Authorization: `Bearer ${STUB_CONSUMER_KEY}` }, body: "{" });
    expect((await worker.fetch(notJson, realEnv())).status).toBe(400);
    expect(await calls()).toEqual([]);
  });
});

describe("/release", () => {
  it("/release returns field names and SHA-256s, never a value, and nothing is logged", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    await queue("vault", "release", {
      ok: true,
      fields: [{ name: "password", value: SEEDED_VALUE, kind: "password" }],
      locators: [{ host: HOST, match: "exact" }],
      leaseSeconds: 15,
      notAfter: Date.now() + 600_000,
    });
    const r = await json("/release", { session: SESSION, grantId: GRANT_ID, ref: REF, version: "1" });
    expect(r.status).toBe(200);
    expect(r.body).toEqual({ ok: true, fieldNames: ["password"], valueSha256: [await hexSha(SEEDED_VALUE)] });
    expect(r.text).not.toContain(SEEDED_VALUE);
    expect(r.text).not.toContain(btoa(SEEDED_VALUE).slice(0, 20));
    const rel = (await calls()).find((c) => c.method === "release")!;
    expect(rel.arg).toEqual({
      caller: { principal: PRINCIPAL, sessionRef: await expectedSessionRef(SESSION), clientLabel: "release-check harness" },
      grantId: GRANT_ID,
      capability: CAPABILITY,
      target: TARGET,
      ref: REF,
      version: "1",
    });
    // A refusal passes its code, with no fields.
    await queue("vault", "release", { ok: false, code: "no_grant" });
    const refused = await json("/release", { session: SESSION, grantId: GRANT_ID, ref: REF });
    expect(refused.body).toEqual({ ok: false, code: "no_grant", fieldNames: [], valueSha256: [] });
    expect((await calls()).filter((c) => c.method === "release").at(-1)!.arg).not.toHaveProperty("version");
    // Locators read with the value are re-checked against the host: a mismatch discards the value.
    await queue("vault", "release", { ok: true, fields: [{ name: "password", value: SEEDED_VALUE }], locators: [{ host: "evil-example.com", match: "exact" }], leaseSeconds: 15 });
    const moved = await json("/release", { session: SESSION, grantId: GRANT_ID, ref: REF, version: "1" });
    expect(moved.body).toEqual({ ok: false, code: "locator_mismatch", fieldNames: [], valueSha256: [] });
    expect(moved.text).not.toContain(SEEDED_VALUE);
    // An answer of an unknown shape is a refusal, not a pass-through.
    await queue("vault", "release", { ok: true, fields: "nope", locators: [], leaseSeconds: 15, value: SEEDED_VALUE });
    const odd = await json("/release", { session: SESSION, grantId: GRANT_ID, ref: REF });
    expect(odd.body).toEqual({ ok: false, code: "unavailable", fieldNames: [], valueSha256: [] });
    expect(odd.text).not.toContain(SEEDED_VALUE);
    // A thrown error never reaches the response text.
    await queueError("vault", "release", `boom ${SEEDED_VALUE}`);
    const thrown = await call("/release", { session: SESSION, grantId: GRANT_ID, ref: REF });
    expect(thrown.status).toBe(502);
    expect(await thrown.text()).not.toContain(SEEDED_VALUE);
    for (const s of spies) expect(s).not.toHaveBeenCalled();
  });
});

describe("identity and fixed request content", () => {
  it("caller-supplied host, capability or tenant are never forwarded", async () => {
    const smuggle = {
      session: SESSION,
      host: "evil.example.com",
      capability: "admin:everything",
      tenant: "other-tenant",
      deployment: "other-deployment",
      provider: "other",
      principal: "someone-else",
      target: { kind: "host", value: "evil.example.com" },
      caller: { principal: "x", sessionRef: "0000000000000000" },
      contract: 9,
      ref: REF,
      version: "1",
      grantId: GRANT_ID,
      approvalId: APPROVAL_ID,
    };
    for (const path of ["/list", "/request", "/await", "/redeem", "/release", "/check"]) {
      const r = await call(path, smuggle);
      expect(r.status, path).toBe(200);
    }
    const c = await calls();
    expect(c.length).toBeGreaterThan(6);
    const sessionRef = await expectedSessionRef(SESSION);
    for (const x of c) {
      expect(x.props, `${x.api}.${x.method}`).toEqual(FAKE_PROPS);
      if (x.arg === null) continue;
      const text = JSON.stringify(x.arg);
      for (const s of ["evil.example.com", "admin:everything", "other-tenant", "other-deployment", "someone-else", '"other"']) expect(text, `${x.api}.${x.method}`).not.toContain(s);
      expect(x.arg, `${x.api}.${x.method}`).not.toHaveProperty("tenant");
      expect(x.arg, `${x.api}.${x.method}`).not.toHaveProperty("deployment");
      expect(x.arg.caller).toEqual({ principal: PRINCIPAL, sessionRef, clientLabel: "release-check harness" });
      if ("host" in x.arg) expect(x.arg.host).toBe(HOST);
      if ("capability" in x.arg) expect(x.arg.capability).toBe(CAPABILITY);
      if ("target" in x.arg) expect(x.arg.target).toEqual(TARGET);
    }
    expect(APPROVAL_CONTRACT).toBe(1);
  });

  it("/await and /check forward only the caller and the id", async () => {
    await json("/await", { session: SESSION, approvalId: APPROVAL_ID, waitMs: 99_999 });
    await json("/check", { session: SESSION, grantId: GRANT_ID });
    const c = await calls();
    const caller = { principal: PRINCIPAL, sessionRef: await expectedSessionRef(SESSION), clientLabel: "release-check harness" };
    expect(c.find((x) => x.method === "getApproval")!.arg).toEqual({ caller, approvalId: APPROVAL_ID, waitMs: 25_000 });
    expect(c.find((x) => x.method === "checkGrant")!.arg).toEqual({ caller, grantId: GRANT_ID });
  });

  it("an RPC error is a 502 carrying only a fixed papers-please code, else a generic message", async () => {
    await queueError("approvals", "getApproval", "papers-please: registry_mismatch");
    const a = await json("/await", { session: SESSION, approvalId: APPROVAL_ID });
    expect(a.status).toBe(502);
    expect(a.body).toEqual({ error: "papers-please: registry_mismatch" });
    await queueError("vault", "listEntries", "something with detail /v1/vaults/abc");
    const b = await json("/list", { session: SESSION });
    expect(b.status).toBe(502);
    expect(b.body).toEqual({ error: "rpc failed" });
  });
});

describe("/timing (Q37)", () => {
  it("percentile is nearest-rank", () => {
    const s = Array.from({ length: 20 }, (_, i) => 20 - i);
    expect(percentile(s, 50)).toBe(10);
    expect(percentile(s, 95)).toBe(19);
    expect(percentile([7], 95)).toBe(7);
    expect(percentile([], 95)).toBeNaN();
  });

  it("/timing measures n samples per leg (vault hello, list, refused release with unknown 22-char grant ids, approvals hello) with p50/p95 and the refusal codes", async () => {
    const r = await json("/timing", { n: 5 });
    expect(r.status).toBe(200);
    expect(r.body.n).toBe(5);
    expect(Object.keys(r.body.legs)).toEqual(["vaultHello", "list", "refusedRelease", "approvalsHello"]);
    for (const leg of Object.values(r.body.legs) as Array<{ samples: number[]; p50: number; p95: number }>) {
      expect(leg.samples).toHaveLength(5);
      for (const s of leg.samples) expect(Number.isInteger(s) && s >= 0).toBe(true);
      expect(leg.p50).toBe(percentile(leg.samples, 50));
      expect(leg.p95).toBe(percentile(leg.samples, 95));
    }
    expect(r.body.refusedCodes).toEqual({ no_grant: 5 });
    expect(r.body.listedEntries).toBe(1);
    const c = await calls();
    const count = (m: string) => c.filter((x) => `${x.api}.${x.method}` === m).length;
    expect(count("vault.hello")).toBe(5);
    expect(count("vault.listEntries")).toBe(5);
    expect(count("vault.release")).toBe(5);
    expect(count("approvals.hello")).toBe(5);
    const grants = c.filter((x) => x.method === "release").map((x) => x.arg.grantId as string);
    for (const g of grants) expect(g).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(new Set(grants).size).toBe(5);
    for (const x of c.filter((y) => y.method === "release")) {
      expect(x.arg.capability).toBe(CAPABILITY);
      expect(x.arg.target).toEqual(TARGET);
      expect(x.arg.ref).toBe(REF);
    }
  });

  it("/timing defaults to n = 20 and reports any non-no_grant refusal code", async () => {
    await queue("vault", "release", { ok: false, code: "unavailable" });
    const r = await json("/timing", {});
    expect(r.body.n).toBe(20);
    expect(r.body.refusedCodes).toEqual({ no_grant: 19, unavailable: 1 });
  });
});

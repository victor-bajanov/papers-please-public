// SPDX-License-Identifier: BUSL-1.1
/**
 * VB-05 (plan C6, C7, C13, N5): `POST /device/v1/release` through the
 * Worker's real `deviceReleaseFetch` with `CONNECT` a namespace binding (the
 * deployed shape, C2). The namespace is the harness's fake
 * (test/harness/fake-namespace.ts); its stub forwards to the pool's
 * FakeConnect over the real service binding, and the verifier is the pool's
 * FakeVerifier over the real `VERIFIER` binding (both its methods: the
 * read-only `checkDeviceRequest` and `verifyDeviceRelease`). One shared log
 * interleaves the pre-check, the stub's `ready-settled`, the verify and every
 * Connect read, so the C6 middle order (check, ready, verify, fetch) and N5
 * are asserted on the settling, not on the call.
 */
import { env } from "cloudflare:test";
import { b64Encode, b64urlEncode, hex, type VerifyDeviceReleaseArgs } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { CONNECT_INSTANCE, CONNECT_READY_RETRY_AFTER_S } from "../../src/consumer/connect-port";
import { deviceReleaseFetch } from "../../src/device/release-route";
import type { Env } from "../../src/env";
import { createFakeNamespace, type FakeReady } from "../harness/fake-namespace";
import { fakeConnect, fakeVerifier } from "../harness/integration-entry";
import { TEST_APPROVER_REFS, TEST_DEVICE_HOST, TEST_NAMESPACES, TEST_SECRETS } from "../harness/pool";
import { FAKE_VAULT_CANARY } from "../../src/adapters/onepassword-connect/fake/index";
import { checkRelease, H, testServerPoint, vectorRecipient, type MappingEntry } from "../harness/pp-client";
import { SEEDED_VALUES } from "./seed";
import { auditLines, captureConsole } from "./support";

const URL_OK = `https://${TEST_DEVICE_HOST}/device/v1/release`;
/** A Connect item in alice's vault holding the main scenario's two values (public test data). */
const DEVICE_ITEM = { ref: "ppitemalicedevice000000001", token: H.values[0].plaintextText as string, account: H.values[1].plaintextText as string };
const MAPPING: MappingEntry[] = [
  { name: "CLOUDFLARE_API_TOKEN", ref: DEVICE_ITEM.ref, field: "credential" },
  { name: "CLOUDFLARE_ACCOUNT_ID", ref: DEVICE_ITEM.ref, field: "account id" },
];
const BODY = JSON.stringify({ approvalId: H.approvalId, requestDigest: H.requestDigest, recipientKey: H.recipient.pkRBase64url });
const HEADERS = { "content-type": "application/json", "content-digest": "sha-256=:dGVzdA==:", "signature-input": 'pp=("@method");keyid="k"', signature: "pp=:c2ln:", "cf-connecting-ip": "198.51.100.23" };

function okAnswer(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ok: true,
    tenant: "acme",
    deviceId: H.deviceId,
    approvalId: H.approvalId,
    requestDigest: H.requestDigest,
    recipientKey: H.recipient.pkRBase64url,
    approverRef: TEST_APPROVER_REFS.alice,
    entries: MAPPING,
    ...over,
  };
}

async function seedDeviceItem(): Promise<void> {
  (await fakeConnect()).control.seed({ endpoint: "https://connect.internal", namespace: TEST_NAMESPACES.alice }, [
    {
      ref: DEVICE_ITEM.ref,
      label: "Device release item (test)",
      locators: [],
      version: "1",
      state: "active",
      fields: [
        { name: "credential", value: DEVICE_ITEM.token, kind: "text" },
        { name: "account id", value: DEVICE_ITEM.account, kind: "text" },
      ],
    },
  ]);
}

/** Every text form a value could leak in. */
function encodings(v: string): string[] {
  const bytes = new TextEncoder().encode(v);
  return [v, b64urlEncode(bytes), b64Encode(bytes), hex(bytes), JSON.stringify(v).slice(1, -1), encodeURIComponent(v)];
}

const runner = env as unknown as Env & { CONNECT: Fetcher };

/**
 * One release through `deviceReleaseFetch` over the pool's env with `CONNECT`
 * replaced by a fake namespace whose stub forwards to FakeConnect. `failFirst`
 * makes the stub's first Connect read a bare 503 (a Connect not yet synced).
 */
async function releaseVia(ready: FakeReady, opts: { failFirst?: boolean } = {}): Promise<{ res: Response; log: string[]; primes: number }> {
  const log: string[] = [];
  let reads = 0;
  // VB-24: `failFirst` fails the first item read; the priming request (exactly /v1/vaults) is not a read
  const isPrime = (url: string) => new URL(url).pathname === "/v1/vaults";
  // every Connect request through the stub, so the call can wait for one still in flight when it answers
  const inFlight = new Set<Promise<Response>>();
  const transport = {
    fetch: (r: Request) => {
      const p = opts.failFirst === true && !isPrime(r.url) && reads++ === 0 ? Promise.resolve(new Response(null, { status: 503 })) : runner.CONNECT.fetch(r);
      inFlight.add(p);
      void p.then(
        () => inFlight.delete(p),
        () => inFlight.delete(p),
      );
      return p;
    },
  };
  const ns = createFakeNamespace(transport, {
    ready,
    onEvent: (c) => log.push(c.op === "ready-settled" ? `ready-settled:${c.outcome}` : c.op === "fetch" && isPrime(c.url) ? "prime" : c.op),
  });
  const binding = runner.VERIFIER as unknown as { checkDeviceRequest(a: VerifyDeviceReleaseArgs): Promise<unknown> };
  const verifier = {
    checkDeviceRequest: (a: VerifyDeviceReleaseArgs) => {
      log.push("check");
      return binding.checkDeviceRequest(a);
    },
    verifyDeviceRelease: (a: VerifyDeviceReleaseArgs) => {
      log.push("verify");
      return (runner.VERIFIER as unknown as { verifyDeviceRelease(a: VerifyDeviceReleaseArgs): Promise<unknown> }).verifyDeviceRelease(a);
    },
  };
  const e = { ...runner, CONNECT: ns.binding, VERIFIER: verifier } as unknown as Env;
  const waited: Promise<unknown>[] = [];
  const res = await deviceReleaseFetch(new Request(URL_OK, { method: "POST", headers: HEADERS, body: BODY }), e, { waitUntil: (p) => void waited.push(p) });
  await Promise.allSettled(waited);
  await ns.idle();
  // a priming request the port started but does not await (R27: fire and forget) is settled here, so it
  // cannot land in the next test's counts; pool-workers' per-test storage isolation used to give it that time
  while (inFlight.size > 0) await Promise.allSettled([...inFlight]);
  expect(ns.names).toEqual([CONNECT_INSTANCE]);
  // VB-24 (re-pointed): every request that reached ready primed at most once, before the verify
  const primes = log.filter((e) => e === "prime").length;
  expect(primes).toBeLessThanOrEqual(1);
  if (log.includes("verify")) expect(log.indexOf("prime")).toBeLessThan(log.indexOf("verify"));
  if (!log.includes("ready")) expect(primes).toBe(0);
  return { res, log: log.filter((e) => e !== "prime"), primes };
}

const out = captureConsole();

describe("device release through a namespace binding (VB-05)", () => {
  it("a release through a namespace binding returns values that the test client opens and verifies", async () => {
    for (const ready of ["cold", "warm", { after: 50, outcome: "cold" }] as FakeReady[]) {
      const name = JSON.stringify(ready);
      await seedDeviceItem();
      fakeVerifier.setDeviceAnswer({ answer: okAnswer() });
      const { res, log } = await releaseVia(ready);
      expect(res.status, name).toBe(200);
      const body = (await res.json()) as { ok: boolean; values: Array<{ name: string }>; serverSignature: string };
      expect(body.ok, name).toBe(true);
      const opened = await checkRelease({
        deviceId: H.deviceId,
        approvalId: H.approvalId,
        requestDigest: H.requestDigest,
        mapping: MAPPING,
        serverPoint: testServerPoint().point,
        recipient: await vectorRecipient(),
        values: body.values,
        serverSignature: body.serverSignature,
      });
      expect(opened, name).toEqual({ ok: true, plaintexts: { CLOUDFLARE_API_TOKEN: DEVICE_ITEM.token, CLOUDFLARE_ACCOUNT_ID: DEVICE_ITEM.account } });
      // N5: ready settled before the verifier was called, and Connect was read only after it, through the stub
      const outcome = typeof ready === "string" ? ready : ready.outcome;
      expect(log, name).toEqual(["check", "ready", `ready-settled:${outcome}`, "verify", "fetch"]);
    }
    // the pre-check got the very arguments the verify got, over the real binding
    expect(fakeVerifier.checkCalls().map((c) => c.args)).toEqual(fakeVerifier.deviceCalls().map((c) => c.args));
    expect(fakeVerifier.checkCalls().length).toBe(3);
    // C13: each line carries the readiness and its wait
    const lines = auditLines(out.lines);
    expect(lines.map((l) => [l.event, l.code, l.connect])).toEqual([
      ["vault.device-release", "ok", "cold"],
      ["vault.device-release", "ok", "warm"],
      ["vault.device-release", "ok", "cold"],
    ]);
    for (const l of lines) expect(Number.isSafeInteger(l.readyMs)).toBe(true);
    expect(lines[2]!.readyMs as number).toBeGreaterThanOrEqual(40);
  });

  it("a cold start whose first Connect read is a 503 is retried once and releases; a warm one is not retried", async () => {
    await seedDeviceItem();
    fakeVerifier.setDeviceAnswer({ answer: okAnswer() });
    const cold = await releaseVia("cold", { failFirst: true });
    expect(((await cold.res.json()) as { ok: boolean }).ok).toBe(true);
    expect(cold.log).toEqual(["check", "ready", "ready-settled:cold", "verify", "fetch", "fetch"]);
    const warm = await releaseVia("warm", { failFirst: true });
    expect(await warm.res.json()).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: 30 });
    expect(warm.log).toEqual(["check", "ready", "ready-settled:warm", "verify", "fetch"]);
  });

  it("a ready that fails is unavailable with a 5 second hint, the verifier is never called and Connect is never read", async () => {
    await seedDeviceItem();
    fakeVerifier.setDeviceAnswer({ answer: okAnswer() });
    const asked = (await fakeConnect()).control.requests().length;
    for (const ready of ["failing", "throwing"] as FakeReady[]) {
      const { res, log } = await releaseVia(ready);
      expect(await res.json(), String(ready)).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: CONNECT_READY_RETRY_AFTER_S });
      expect(log, String(ready)).toEqual(["check", "ready", "ready-settled:failed"]);
    }
    expect(fakeVerifier.deviceCalls()).toEqual([]);
    // VB-24 (re-pointed): no item was read; a priming request (status only) may have reached Connect
    expect((await fakeConnect()).control.requests().slice(asked).filter((q) => new URL(q.url).pathname !== "/v1/vaults")).toEqual([]);
    expect(auditLines(out.lines).map((l) => [l.code, l.connect])).toEqual([
      ["unavailable", "timeout"],
      ["unavailable", "timeout"],
    ]);
  });

  it("a pre-check the verifier refuses is answered as that refusal, and neither ready, the verify nor Connect saw a call", async () => {
    await seedDeviceItem();
    fakeVerifier.setDeviceAnswer({ answer: okAnswer() });
    const asked = (await fakeConnect()).control.requests().length;
    const cases: Array<[string, unknown, number, unknown]> = [
      ["unsigned or forged", { ok: false, http: 401, reason: "invalid_signature" }, 401, { error: "unauthorized", reason: "invalid_signature" }],
      ["stale", { ok: false, http: 401, reason: "stale" }, 401, { error: "unauthorized", reason: "stale" }],
      ["a revoked device", { ok: false, http: 403 }, 403, { error: "revoked" }],
      ["rate-limited", { ok: false, http: 429, retryAfterSeconds: 9 }, 429, { error: "rate_limited", retryAfterSeconds: 9 }],
      ["the policy", { ok: false, code: "policy" }, 200, { ok: false, code: "policy" }],
    ];
    for (const [name, a, status, body] of cases) {
      fakeVerifier.setCheckAnswer({ answer: a });
      const { res, log } = await releaseVia("cold");
      expect([res.status, await res.json()], name).toEqual([status, body]);
      expect(log, name).toEqual(["check"]);
    }
    // a pre-check that throws or answers junk over the binding is unavailable, again with nothing woken
    for (const [name, c] of [
      ["a throw", "throw"],
      ["ok true with a stray member", { answer: { ok: true, extra: 1 } }],
    ] as const) {
      fakeVerifier.setCheckAnswer(c);
      const { res, log } = await releaseVia("cold");
      expect(await res.json(), name).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: 30 });
      expect(log, name).toEqual(["check"]);
    }
    expect(fakeVerifier.checkCalls().length).toBe(cases.length + 2);
    expect(fakeVerifier.deviceCalls()).toEqual([]);
    expect((await fakeConnect()).control.requests().length).toBe(asked);
    for (const l of auditLines(out.lines)) expect([Object.hasOwn(l, "connect"), Object.hasOwn(l, "readyMs")]).toEqual([false, false]);
  });

  it("no seeded value, or its encoded forms, appears in any captured console line", async () => {
    await seedDeviceItem();
    const bodies: string[] = [];
    const scenarios: Array<[string, FakeReady, unknown, boolean]> = [
      ["cold release", "cold", okAnswer(), false],
      ["cold release after a 503", "cold", okAnswer(), true],
      ["warm release", "warm", okAnswer(), false],
      ["warm 503", "warm", okAnswer(), true],
      ["ready fails", "failing", okAnswer(), false],
      ["verifier refuses", "cold", { ok: false, code: "no_grant" }, false],
    ];
    for (const [name, ready, a, failFirst] of scenarios) {
      fakeVerifier.setDeviceAnswer({ answer: a });
      const { res } = await releaseVia(ready, { failFirst });
      const text = await res.text();
      if (res.status !== 200 || !text.startsWith('{"ok":true')) bodies.push(text);
      expect(text, name).not.toContain(DEVICE_ITEM.token);
    }
    const text = out.lines.join("\n");
    for (const v of [...SEEDED_VALUES, DEVICE_ITEM.token, DEVICE_ITEM.account]) for (const e of encodings(v)) expect(text, `${v} as ${e}`).not.toContain(e);
    for (const v of [...SEEDED_VALUES, DEVICE_ITEM.token, DEVICE_ITEM.account]) for (const e of encodings(v)) expect(bodies.join("\n"), `${v} as ${e}`).not.toContain(e);
    for (const s of [H.recipient.pkRBase64url, H.deviceId, H.approvalId, H.requestDigest, HEADERS.signature, "198.51.100.23", DEVICE_ITEM.ref, "credential"]) {
      expect(text, s).not.toContain(s);
    }
    expect(auditLines(out.lines).map((l) => [l.code, l.connect])).toEqual([
      ["ok", "cold"],
      ["ok", "cold"],
      ["ok", "warm"],
      ["unavailable", "warm"],
      ["unavailable", "timeout"],
      ["no_grant", "cold"],
    ]);
    expect(out.lines.every((l) => l.startsWith("AUDIT "))).toBe(true);
  });

  // VB-24 (R27): a real cold start. Connect syncs only after a token-bearing request.
  it("a Connect that syncs only after a token request becomes ready through ready(limit, prime), and the release opens", async () => {
    await seedDeviceItem();
    fakeVerifier.setDeviceAnswer({ answer: okAnswer() });
    const fake = await fakeConnect();
    expect(fake.control.synced()).toBe(false);
    const { res, log, primes } = await releaseVia("connect");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; values: unknown; serverSignature: unknown };
    expect(body.ok).toBe(true);
    expect(primes).toBe(1);
    expect(log).toEqual(["check", "ready", "ready-settled:cold", "verify", "fetch"]);
    expect(fake.control.synced()).toBe(true);
    // the priming request carried alice's token (the tenant's first device scope) and came first
    const first = fake.control.requests()[0]!;
    expect([new URL(first.url).pathname, first.authorization]).toEqual(["/v1/vaults", `Bearer ${TEST_SECRETS.OP_TOKEN_A}`]);
    expect(out.lines.join("\n")).not.toContain(FAKE_VAULT_CANARY);
    expect(JSON.stringify(body)).not.toContain(FAKE_VAULT_CANARY);
  });
});

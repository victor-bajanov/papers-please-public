// SPDX-License-Identifier: BUSL-1.1
/**
 * P4B-10, B2: the client's vectors run in workerd through the approvals
 * Worker's device handler. signature.json's verification cases and every
 * wire/*.json request (and its negativeRequests) go through `handleDevice`
 * with the real contract verifier, the real UserDO device service and the
 * real TenantDO device directory over one harness object's SQLite storage
 * (the pool cannot nest objects), so the nonce store, ownership and policy
 * answering are the production code's. Case counts are asserted: a skipped
 * or unknown case fails. Also pinned: the workerd facts the verifier relies
 * on (repeated header lines joined with ", ", body bytes as a Uint8Array).
 */
import {
  b64Decode,
  b64urlDecode,
  b64urlEncode,
  buildDeviceDisplay,
  contentDigestOf,
  displayDigestHex,
  intentOf,
  isUnmasked,
  requestDigestHex,
  serverKeyIdOf,
  utf8,
  validateBinding,
  verifyDeviceRequest,
  type Binding,
  type TenantConfig,
} from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import signatureJson from "../../../../clients/pp/testdata/signature.json";
import requestDigestJson from "../../../../clients/pp/testdata/request-digest.json";
import displayJson from "../../../../clients/pp/testdata/display.json";
import { readDeviceBinding, storeDeviceBinding } from "../../src/device/binding-state";
import approvalsJson from "../../../../clients/pp/testdata/wire/approvals.json";
import approvalsV3Json from "../../../../clients/pp/testdata/wire/approvals-v3.json";
import approvalsCancelJson from "../../../../clients/pp/testdata/wire/approvals-cancel.json";
import approvalsGetJson from "../../../../clients/pp/testdata/wire/approvals-get.json";
import enrolJson from "../../../../clients/pp/testdata/wire/enrol.json";
import enrolStatusJson from "../../../../clients/pp/testdata/wire/enrol-status.json";
import errorsJson from "../../../../clients/pp/testdata/wire/errors.json";
import helloJson from "../../../../clients/pp/testdata/wire/hello.json";
import releaseJson from "../../../../clients/pp/testdata/wire/release.json";
import { recordNonce, USER_NONCE_PER_KEY } from "../../src/device/nonce-store";
import { handleDevice, type DeviceHandlerDeps, type DeviceTenantPort, type DeviceUserPort } from "../../src/device/handler";
import type { Env } from "../../src/env";
import { deviceDirectoryRpc } from "../../src/tenant/device-directory";
import { DEFAULT_POLICY, type TenantPolicy } from "../../src/tenant/policy";
import { tenantState } from "../../src/tenant/state";
import { createDeviceApproval, deviceCancelApproval, deviceGetApproval, type DeviceServiceDeps } from "../../src/user/device-service";
import { insertDevice } from "../../src/user/devices";
import type { UserState } from "../../src/user/state";
import { enrolled, fakePush, recordingPort } from "../user/approval-fixtures";
import { inUserDo, testClock, testEnv } from "../user/support";
import { TEST_TEAM_DOMAIN } from "../support/access-jwt";

// ---------------------------------------------------------------------------
// The world the vectors assume

const AUTHORITY = "approve-test.invalid";
const OTHER = "other-tenant.invalid";
const OWNER = "AAAAAAAAAAAAAAAAAAAAAA";
const WHO = { tenant: "test", userId: OWNER } as const;

interface VKey {
  id: string;
  publicKey: string;
  deviceId: string;
  pkcs8: string;
}

const KEYS = new Map<string, VKey>();
for (const k of signatureJson.keys) {
  const bytes = new Uint8Array(k.publicKey.match(/../g)!.map((h) => parseInt(h, 16)));
  KEYS.set(k.id, { id: k.id, publicKey: b64urlEncode(bytes), deviceId: k.deviceId, pkcs8: k.pkcs8 });
}
const key = (id: string): VKey => KEYS.get(id)!;
const ENROLLED = enrolStatusJson.responses.find((r) => r.body.status === "enrolled" && !("client" in r))!.body as { status: string; serverKey: string; serverKeyId: string };
const SERVER = { serverKey: ENROLLED.serverKey, serverKeyId: ENROLLED.serverKeyId };
// "other" serves pp too (with test-key-2's point as a stand-in server key), so the cross-tenant
// case reaches verification instead of D53's 404 for a tenant that serves no pp
const OTHER_POINT = b64urlDecode(KEYS.get("test-key-2")!.publicKey)!;
const OTHER_SERVER = { serverKey: b64urlEncode(OTHER_POINT), serverKeyId: await serverKeyIdOf(OTHER_POINT) };

const identity = (aud: string) => ({ kind: "access", teamDomain: TEST_TEAM_DOMAIN, aud: aud.repeat(64) });

function vectorEnv(): Env {
  return testEnv({
    TENANTS: JSON.stringify({ test: { host: AUTHORITY, identity: identity("c") }, other: { host: OTHER, identity: identity("d") } }),
    PROVIDERS: JSON.stringify({ "mail-test": { tenant: "test", provider: "gmail" } }),
    VERIFIERS: JSON.stringify({ "vault-test": { tenants: ["test", "other"] } }),
    DEVICE_SERVER_KEYS: JSON.stringify({ test: SERVER, other: OTHER_SERVER }),
    SITE_RATE_LIMIT: { limit: async () => ({ success: true }) } as unknown as RateLimit,
  });
}

function policy(): TenantPolicy {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  // the dev runbook's setting for a software-key client (D24)
  return { ...p, version: 1, device: { ...p.device, minAssurance: "software" } };
}

function seedDevice(s: UserState, k: VKey): void {
  const r = insertDevice(s, { deviceId: k.deviceId, publicKey: k.publicKey, name: "build-box", assurance: "software", platform: "linux", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: ["*"] });
  if (!r.ok) throw new Error(r.code);
}

interface Harness {
  run(r: Request, tenantFor?: (host: string) => TenantConfig | null): Promise<{ status: number; body: unknown }>;
  directory: ReturnType<typeof deviceDirectoryRpc>;
}

/** The handler over this object's real device service and directory; test-key-1 and -2 enrolled for OWNER. */
async function harness(s: UserState): Promise<Harness> {
  // the vectors' clock is in the past of the real one: an object alarm would fire at once in the harness
  // object, which has no alarm handler; the alarm itself is not what these tests check
  Object.defineProperty(s.storage, "setAlarm", { value: async () => undefined, configurable: true });
  await enrolled(s);
  seedDevice(s, key("test-key-1"));
  seedDevice(s, key("test-key-2"));
  const env = vectorEnv();
  const t = tenantState({ ctx: { storage: s.storage, waitUntil: (p: Promise<unknown>) => s.waitUntil(p) } as never, env, tenant: "test", now: () => s.now() });
  const directory = deviceDirectoryRpc(t);
  const enrolledIds = new Map([key("test-key-1"), key("test-key-2")].map((k) => [k.deviceId, k]));
  const svc: DeviceServiceDeps = { fetch: fakePush().fetch, auditPort: recordingPort(), deviceTenant: directory };
  const tenantPort: DeviceTenantPort = {
    lookupDevice: async (id) => {
      const real = await directory.lookupDevice(id);
      if (real !== null) return real;
      const k = enrolledIds.get(id);
      return k === undefined ? null : { status: "active", userId: OWNER, publicKey: k.publicKey, expiresAt: null, expired: false };
    },
    startEnrolment: (a) => directory.startEnrolment(a),
    enrolmentStatus: (a) => directory.enrolmentStatus(a),
    currentPolicy: async () => policy(),
    getUser: async (id) => (id === OWNER ? { userId: OWNER, email: "owner@example.test", role: "user", status: "active", createdAt: s.now() - 1000, lastSeenAt: s.now(), identityLastSeen: s.now(), enrolled: true, credentialCount: 1 } : null),
  };
  const userPort = (tenant: string, userId: string): DeviceUserPort => {
    if (tenant !== WHO.tenant || userId !== OWNER) throw new Error("wrong user object");
    return {
      createDeviceApproval: (a) => createDeviceApproval(s, a, svc),
      deviceGetApproval: (a) => deviceGetApproval(s, a, svc),
      deviceCancelApproval: async (a) => deviceCancelApproval(s, a, svc),
    } as DeviceUserPort;
  };
  return {
    directory,
    async run(r, tenantFor) {
      const deps: Partial<DeviceHandlerDeps> = { tenantDo: () => tenantPort, userDo: userPort, ...(tenantFor ? { tenantByHost: tenantFor } : {}) };
      const res = await handleDevice(r, env, () => s.now(), deps);
      const text = await res.text();
      return { status: res.status, body: text === "" ? null : JSON.parse(text) };
    },
  };
}

interface WireRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  bodyText: string;
}

function requestOf(w: WireRequest): Request {
  return new Request(w.url, { method: w.method, headers: { ...w.headers, "cf-connecting-ip": "192.0.2.1" }, body: w.method === "GET" ? null : w.bodyText });
}

// ---------------------------------------------------------------------------
// signature.json

type Verification = (typeof signatureJson.verification)[number];

/** The handler's answer for a verifier result (PROTOCOL 13.9; D15 puts 405 and 400 before verification). */
function expected(v: Verification): { status: number; body: unknown } {
  const e = v.expect as { ok: boolean; error?: string };
  if (e.ok) return { status: 200, body: { status: "not_found" } };
  switch (e.error) {
    case "method_not_allowed":
      return { status: 405, body: { error: "method_not_allowed" } };
    case "query_not_allowed":
      return { status: 400, body: { error: "invalid_request" } };
    case "stale":
      return { status: 401, body: { error: "unauthorized", reason: "stale" } };
    case "unknown_key":
      return { status: 401, body: { error: "unauthorized", reason: "unknown_device" } };
    case "missing_header":
    case "bad_signature_input":
    case "bad_content_digest":
    case "bad_signature":
    case "replayed_nonce":
      return { status: 401, body: { error: "unauthorized", reason: "invalid_signature" } };
    default:
      throw new Error(`unknown expectation ${e.error}`);
  }
}

describe("signature.json through the device handler (B2)", () => {
  it("every verification case is answered as its verifier result maps through PROTOCOL 13.9", async () => {
    let consumed = 0;
    for (const v of signatureJson.verification) {
      expect(v.enrolledKeys).toEqual(["test-key-1", "test-key-2"]);
      const clock = testClock(v.now * 1000);
      const got = await inUserDo(
        async (s) => {
          const h = await harness(s);
          for (const [keyid, nonce, created] of v.seenNonces as [string, string, number][]) {
            // recorded when it was seen (at its own created time)
            expect(recordNonce(s.storage.sql, keyid, nonce, created, created * 1000, USER_NONCE_PER_KEY)).toBe("recorded");
          }
          const q = v.request.query === null ? "" : `?${v.request.query}`;
          const r = new Request(`https://${v.request.authority}${v.request.path}${q}`, {
            method: v.request.method,
            headers: { ...v.request.headers, "cf-connecting-ip": "192.0.2.1" },
            body: v.request.method === "GET" ? null : v.request.bodyText,
          });
          // a configured authority that is not canonical (":443") cannot pass the TENANTS parser; through the
          // handler it is D14's rule: every request on that tenant is 404
          if (v.request.authority.includes(":")) {
            return h.run(r, () => ({ tenant: "test", host: v.request.authority, identity: identity("c") }) as unknown as TenantConfig);
          }
          return h.run(r);
        },
        { clock, who: WHO, env: vectorEnv() },
      );
      const want = v.request.authority.includes(":") ? { status: 404, body: { error: "not_found" } } : expected(v);
      expect(got, v.name).toEqual(want);
      consumed++;
    }
    expect(consumed).toBe(41);
    expect(signatureJson.verification).toHaveLength(41);
    // 41 fresh objects: slower than the default 5 s when the whole unit pool runs
  }, 60_000);
});

// ---------------------------------------------------------------------------
// wire/*.json

describe("wire/*.json through the device handler (B2)", () => {
  it("every request and negativeRequest of every wire file is answered as listed", async () => {
    const counts = { requests: 0, negatives: 0 };
    await inUserDo(
      async (s) => {
        const h = await harness(s);
        const run = (w: WireRequest) => h.run(requestOf(w));

        // hello
        expect(await run(helloJson.request as WireRequest)).toEqual({ status: 200, body: helloJson.responses[0]!.body });
        counts.requests++;

        // enrol (test-key-3): pending, through the real directory
        const enrolled = await run(enrolJson.request as WireRequest);
        expect(enrolled.status).toBe(200);
        const pending = enrolled.body as { status: string; userCode: string; expiresAt: string; pollAfterSeconds: number };
        expect(pending.status).toBe("pending");
        expect(pending.userCode).toMatch(/^[ABCDEFGHJKMNPQRSTVWXYZ23456789]{8}$/);
        expect(pending.pollAfterSeconds).toBe(5);
        const listed = enrolJson.responses[0]!.body as { expiresAt: string };
        expect(Date.parse(pending.expiresAt)).toBe(Date.parse(listed.expiresAt));
        counts.requests++;
        for (const n of enrolJson.negativeRequests) {
          expect(await run(n.request as WireRequest), n.name).toEqual({ status: n.server.httpStatus, body: n.server.body });
          counts.negatives++;
        }

        // enrol/status (test-key-3) after the owner confirmed the code: enrolled, with exactly the listed key
        const k3 = key("test-key-3");
        const claim = await h.directory.claimEnrolment({ code: pending.userCode, userId: OWNER });
        expect(claim.ok).toBe(true);
        expect(await h.directory.activateDevice({ deviceId: k3.deviceId, userId: OWNER, publicKey: k3.publicKey, expiresAt: null })).toEqual({ ok: true });
        expect(await run(enrolStatusJson.request as WireRequest)).toEqual({ status: 200, body: ENROLLED });
        counts.requests++;

        // approvals (test-key-1): a pending approval whose action is the vector's, built by the server
        const created = await run(approvalsJson.request as WireRequest);
        const listedPending = approvalsJson.responses[0]!.body as { action: string };
        expect(created.status).toBe(200);
        expect(created.body).toMatchObject({ status: "pending", tier: 2, action: listedPending.action });
        counts.requests++;
        for (const n of approvalsJson.negativeRequests) {
          expect(await run(n.request as WireRequest), n.name).toEqual({ status: n.server.httpStatus, body: n.server.body });
          counts.negatives++;
        }

        // the vectors name the approval s4sjL-9Cycp7mqG-tLJbtQ (created by test-key-1): give it that id
        const vectorId = JSON.parse(approvalsCancelJson.request.bodyText).approvalId as string;
        const realId = (created.body as { approvalId: string }).approvalId;
        for (const table of s.storage.sql.exec<{ name: string; sql: string }>("SELECT name, sql FROM sqlite_master WHERE type = 'table'").toArray()) {
          if (/\bapprovalId\b/.test(table.sql)) s.storage.sql.exec(`UPDATE "${table.name}" SET approvalId = ? WHERE approvalId = ?`, vectorId, realId);
        }

        // approvals/get negatives: a foreign device's approval is not_found; a bad id is 400
        for (const n of approvalsGetJson.negativeRequests) {
          expect(await run(n.request as WireRequest), n.name).toEqual({ status: n.server.httpStatus, body: n.server.body });
          counts.negatives++;
        }

        // approvals/cancel (test-key-1): cancelled
        expect(await run(approvalsCancelJson.request as WireRequest)).toEqual({ status: 200, body: approvalsCancelJson.responses[0]!.body });
        counts.requests++;

        // approvals/get (test-key-1): the decided state at once (no wait)
        const got = await run(approvalsGetJson.request as WireRequest);
        expect(got.status).toBe(200);
        const statuses = approvalsGetJson.responses.filter((r) => !("client" in r)).map((r) => r.body.status);
        expect(statuses).toContain((got.body as { status: string }).status);
        expect(got.body).toMatchObject({ status: "cancelled" });
        counts.requests++;

        // release is the vault Worker's (D2): every release request here is 404
        expect(await run(releaseJson.request as WireRequest)).toEqual({ status: 404, body: { error: "not_found" } });
        counts.requests++;
        for (const n of releaseJson.negativeRequests) {
          expect(await run(n.request as WireRequest), n.name).toEqual({ status: 404, body: { error: "not_found" } });
          counts.negatives++;
        }
      },
      { clock: testClock(helloJson.now * 1000), who: WHO, env: vectorEnv() },
    );
    // hello, enrol, enrol/status, approvals, approvals/cancel, approvals/get, release (errors.json has no request)
    expect(counts).toEqual({ requests: 7, negatives: 1 + 3 + 2 + 5 });
    const negativeTotal = [enrolJson, approvalsJson, approvalsGetJson, releaseJson].reduce((n, f) => n + f.negativeRequests.length, 0);
    expect(counts.negatives).toBe(negativeTotal);
  });

  it("approvals-v3.json (revision 3, SR-D3, SR-D8): the request is pending with the listed action; every negative request is answered as listed", async () => {
    const counts = { requests: 0, negatives: 0 };
    await inUserDo(
      async (s) => {
        const h = await harness(s);
        const run = (w: WireRequest) => h.run(requestOf(w));
        const created = await run(approvalsV3Json.request as WireRequest);
        const listed = approvalsV3Json.responses[0]!.body as { action: string };
        expect(created.status).toBe(200);
        expect(created.body).toMatchObject({ status: "pending", tier: 2, action: listed.action });
        counts.requests++;
        for (const n of approvalsV3Json.negativeRequests) {
          expect(await run(n.request as WireRequest), n.name).toEqual({ status: n.server.httpStatus, body: n.server.body });
          counts.negatives++;
        }
      },
      { clock: testClock(approvalsV3Json.now * 1000), who: WHO, env: vectorEnv() },
    );
    expect(counts).toEqual({ requests: 1, negatives: 5 });
    expect(approvalsV3Json.negativeRequests).toHaveLength(5);
  });

  it("errors.json: every listed target and body is answered as listed", async () => {
    let consumed = 0;
    await inUserDo(
      async (s) => {
        const h = await harness(s);
        for (const t of errorsJson.targets) {
          const r = await h.run(new Request(`https://${AUTHORITY}${t.target}`, { method: "POST", body: "{}" }));
          if (t.accepted) {
            // accepted targets reach their step: hello answers, the five other signed ones (sent unsigned; approvals/sign included) fail verification,
            // and release and sign are the vault's (D2, SB22)
            if (t.target === "/device/v1/release" || t.target === "/device/v1/sign") expect(r, t.target).toEqual({ status: 404, body: { error: "not_found" } });
            else if (t.target === "/device/v1/hello") expect(r).toEqual({ status: 200, body: helloJson.responses[0]!.body });
            // enrol's body is checked first (D15 step 7): "{}" has no key
            else if (t.target === "/device/v1/enrol") expect(r).toEqual({ status: 400, body: { error: "invalid_request" } });
            else expect(r, t.target).toEqual({ status: 401, body: { error: "unauthorized", reason: "invalid_signature" } });
          } else {
            expect(r, t.target).toEqual({ status: t.server!.httpStatus, body: t.server!.body });
          }
          consumed++;
        }
        // the duplicate-member body: refused after verification (D15 step 10), so it is signed with test-key-1 here
        for (const b of errorsJson.bodies) {
          const signer = await crypto.subtle.importKey("pkcs8", b64Decode(key("test-key-1").pkcs8)!, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
          const headers = await signLowS(signer, key("test-key-1").deviceId, b.path, b.bodyText, Math.floor(s.now() / 1000));
          const r = await h.run(new Request(`https://${AUTHORITY}${b.path}`, { method: "POST", headers, body: b.bodyText }));
          expect(r, b.name).toEqual({ status: b.server.httpStatus, body: b.server.body });
          consumed++;
        }
      },
      { clock: testClock(helloJson.now * 1000), who: WHO, env: vectorEnv() },
    );
    expect(consumed).toBe(errorsJson.targets.length + errorsJson.bodies.length);
    // nine accepted targets (SB7: approvals/sign and the vault's sign added) and the listed negatives
    expect(consumed).toBe(14);
  });
});

// ---------------------------------------------------------------------------
// workerd facts (P4B-02 review)

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

async function signLowS(k: CryptoKey, keyid: string, path: string, body: string, created: number): Promise<Record<string, string>> {
  const { signatureBase, signatureParams, b64Encode } = await import("@papers-please/contract");
  const digest = await contentDigestOf(utf8(body));
  const params = signatureParams(created, b64urlEncode(crypto.getRandomValues(new Uint8Array(16))), keyid);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k, utf8(signatureBase("POST", AUTHORITY, path, digest, params))));
  let sv = 0n;
  for (const x of raw.subarray(32)) sv = (sv << 8n) | BigInt(x);
  if (sv > (N - 1n) / 2n) sv = N - sv;
  for (let i = 63; i >= 32; i--) {
    raw[i] = Number(sv & 0xffn);
    sv >>= 8n;
  }
  return { "content-digest": digest, "signature-input": `pp=${params}`, signature: `pp=:${b64Encode(raw)}:` };
}

describe("request-digest.json and display.json in workerd, as the server's create path computes them (NM13)", () => {
  type DigestCase = { name: string; binding: unknown; wire?: string; requestDigest?: string; refused?: boolean };
  type DisplayCase = { name: string; binding?: unknown; device?: { name: string; assurance: string }; contractAnchor?: boolean; expect: { ok: boolean; code?: string; action?: string; display?: unknown; displayDigest?: string } };
  const valid = (raw: unknown): Binding => {
    const v = validateBinding(structuredClone(raw));
    if (!v.ok) throw new Error(v.code);
    return v.binding;
  };

  it("every built request-digest case reproduces its digest; the wire text is the stored binding text and re-reads unchanged; every refusal is refused", async () => {
    const cases = requestDigestJson.cases as DigestCase[];
    let built = 0;
    let unmasked = 0;
    let withIntent = 0;
    let refused = 0;
    await inUserDo(async (s) => {
      for (const c of cases) {
        if (c.refused === true) {
          expect(validateBinding(structuredClone(c.binding)).ok, c.name).toBe(false);
          if (c.wire !== undefined) expect(validateBinding(JSON.parse(c.wire)).ok, c.name).toBe(false);
          refused++;
          continue;
        }
        const b = valid(c.wire !== undefined ? JSON.parse(c.wire) : c.binding);
        expect(await requestDigestHex(b), c.name).toBe(c.requestDigest);
        if (c.wire !== undefined) {
          // the text storeDeviceBinding keeps is the client's wire text, member order included
          expect(JSON.stringify(b), c.name).toBe(c.wire);
          const id = `vec${String(built).padStart(19, "0")}`;
          storeDeviceBinding(s.storage.sql, id, b);
          const again = valid(readDeviceBinding(s.storage.sql, id));
          expect(await requestDigestHex(again), c.name).toBe(c.requestDigest);
          // the wire cases: the masked-off ones, and (revision 3) the intent ones, which carry their masking as written
          const off = (JSON.parse(c.wire) as { masking?: string }).masking === "off";
          expect(isUnmasked(again), c.name).toBe(off);
          if (off) unmasked++;
          if (intentOf(again) !== undefined) withIntent++;
        }
        built++;
      }
    });
    // V1: +3 built cases with an intent (each with wire), +8 intent refusals
    expect([built, refused]).toEqual([17, 48]);
    expect(unmasked).toBe(3);
    expect(withIntent).toBe(3);
  });

  it("every display case reproduces its action, display and displayDigest, the unmasked headlines included; every refusal is refused", async () => {
    const cases = displayJson.cases as DisplayCase[];
    let ok = 0;
    let no = 0;
    let anchors = 0;
    let unmasked = 0;
    for (const c of cases) {
      if (c.contractAnchor === true) {
        anchors++;
        continue;
      }
      const b = valid(c.binding);
      const r = await buildDeviceDisplay(b, c.device!);
      if (c.expect.ok) {
        if (!r.ok) throw new Error(`${c.name}: ${r.code}`);
        expect(r.action, c.name).toBe(c.expect.action);
        expect(r.display, c.name).toEqual(c.expect.display);
        expect(r.displayDigest, c.name).toBe(c.expect.displayDigest);
        expect(await displayDigestHex(r.display, r.action), c.name).toBe(c.expect.displayDigest);
        if (isUnmasked(b)) {
          expect(r.display.headline, c.name).toMatch(/, output not masked$/);
          unmasked++;
        }
        ok++;
      } else {
        expect(r, c.name).toEqual({ ok: false, code: c.expect.code });
        no++;
      }
    }
    expect([ok, no, anchors]).toEqual([25, 10, 1]);
    expect(unmasked).toBe(2);
  });
});

describe("workerd facts the verifier relies on", () => {
  it("Headers.get joins a repeated line with ', ', so a doubled signature header is refused", async () => {
    const v = signatureJson.verification[0]!;
    const h = new Headers(v.request.headers);
    h.append("signature-input", v.request.headers["signature-input"]);
    expect(h.get("signature-input")).toBe(`${v.request.headers["signature-input"]}, ${v.request.headers["signature-input"]}`);
    const r = await verifyDeviceRequest({
      authority: AUTHORITY,
      method: "POST",
      rawPath: v.request.path,
      query: null,
      headers: h,
      body: utf8(v.request.bodyText),
      now: v.now,
      lookupKey: async () => b64urlDecode(key("test-key-1").publicKey),
    });
    expect(r).toEqual({ ok: false, error: "bad_signature_input", step: 4 });
  });

  it("a request body read in workerd is Uint8Array chunks the verifier accepts as the exact bytes", async () => {
    const v = signatureJson.verification[0]!;
    const req = new Request(`https://${AUTHORITY}${v.request.path}`, { method: "POST", body: v.request.bodyText });
    const reader = req.body!.getReader();
    const chunks: Uint8Array[] = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      expect(value).toBeInstanceOf(Uint8Array);
      chunks.push(value);
    }
    const total = chunks.reduce((n, c) => n + c.length, 0);
    const bytes = new Uint8Array(total);
    let at = 0;
    for (const c of chunks) {
      bytes.set(c, at);
      at += c.length;
    }
    const point = b64urlDecode(key("test-key-1").publicKey);
    const r = await verifyDeviceRequest({
      authority: AUTHORITY,
      method: "POST",
      rawPath: v.request.path,
      query: null,
      headers: new Headers(v.request.headers),
      body: bytes,
      now: v.now,
      lookupKey: async () => point,
    });
    expect(r).toMatchObject({ ok: true, keyid: key("test-key-1").deviceId });
  });
});

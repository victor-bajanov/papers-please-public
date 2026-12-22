// SPDX-License-Identifier: BUSL-1.1
/**
 * P4B-10 integration: the DeviceApi through the real entry module's default
 * `fetch` (SELF), its real TenantDO and UserDO, with a WebCrypto test device
 * (low-S signatures, PROTOCOL 9). The owner confirms the enrolment with a
 * soft passkey through the UserDO's device service (the /devices page is
 * P4B-12's) and approves on the real approval page.
 */
import { env, SELF } from "cloudflare:test";
import {
  APPROVALS_REQUEST_MAX,
  b64Encode,
  b64urlEncode,
  contentDigestOf,
  deviceIdOf,
  P256_ORDER,
  requestDigestHex,
  signatureBase,
  signatureParams,
  utf8,
  validateBinding,
} from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import v3Json from "../../../../clients/pp/testdata/wire/approvals-v3.json";
import { userObject } from "../../src/user/user-do";
import { ACME_HOST, ACME_ORIGIN, acmeTenant, attr, enrolThroughSite, site, subscribeThroughSite, useFakeNet, type Enrolled } from "./support";

interface Key {
  deviceId: string;
  publicKey: string;
  privateKey: CryptoKey;
}

async function newKey(): Promise<Key> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point), privateKey: kp.privateKey };
}

async function sign(key: Key, path: string, body: string, created = Math.floor(Date.now() / 1000), authority = ACME_HOST): Promise<Record<string, string>> {
  const digest = await contentDigestOf(utf8(body));
  const params = signatureParams(created, b64urlEncode(crypto.getRandomValues(new Uint8Array(16))), key.deviceId);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, utf8(signatureBase("POST", authority, path, digest, params))));
  let s = 0n;
  for (const x of raw.subarray(32)) s = (s << 8n) | BigInt(x);
  if (s > (P256_ORDER - 1n) / 2n) s = P256_ORDER - s;
  for (let i = 63; i >= 32; i--) {
    raw[i] = Number(s & 0xffn);
    s >>= 8n;
  }
  return { "content-digest": digest, "signature-input": `pp=${params}`, signature: `pp=:${b64Encode(raw)}:` };
}

let ip = 0;
async function device(key: Key | null, path: string, body: unknown, headers?: Record<string, string>): Promise<{ status: number; body: Record<string, unknown> }> {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  const h = new Headers({ "content-type": "application/json", "cf-connecting-ip": `203.0.113.${(ip++ % 250) + 1}`, ...(headers ?? (key === null ? {} : await sign(key, path, text))) });
  const res = await SELF.fetch(`https://${ACME_HOST}${path}`, { method: "POST", headers: h, body: text });
  expect(res.headers.get("cache-control")).toBe("no-store");
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

const IDENTITY_REF = "e".repeat(64);
const ENROL_METHODS = ["enrolDeviceBegin", "enrolDeviceFinish"] as const;

/** `pp enrol` against the Worker, then the owner confirms the code with their passkey. */
async function enrolDevice(owner: Enrolled, key: Key, assurance = "tpm", platform = "linux"): Promise<void> {
  const started = await device(key, "/device/v1/enrol", { publicKey: key.publicKey, name: "build-box", assurance, platform });
  expect(started).toMatchObject({ status: 200, body: { status: "pending", pollAfterSeconds: 5 } });
  const code = started.body.userCode as string;
  expect(await device(key, "/device/v1/enrol/status", {})).toEqual({ status: 200, body: { status: "pending" } });

  const u = userObject(env as never, { tenant: "acme", userId: owner.userId }, ENROL_METHODS);
  const args = { identityRef: IDENTITY_REF, rpID: ACME_HOST, code, allowedRefs: ["*"], expiryDays: null };
  const begin = (await u.enrolDeviceBegin(args)) as { ok: true; nonce: string; options: { challenge: string } };
  expect(begin.ok).toBe(true);
  const assertion = await owner.auth.assert({ challenge: begin.options.challenge, origin: ACME_ORIGIN, uv: true });
  expect(await u.enrolDeviceFinish({ ...args, origin: ACME_ORIGIN, nonce: begin.nonce, assertion: assertion as never })).toMatchObject({ ok: true, deviceId: key.deviceId });
}

async function approvalsBody(key: Key): Promise<{ binding: Record<string, unknown>; requestDigest: string }> {
  const binding = {
    deviceId: key.deviceId,
    recipientKey: (await newKey()).publicKey,
    cwd: "/home/owner/project",
    program: "/usr/local/bin/wrangler",
    argv: ["wrangler", "deploy"],
    env: [{ name: "CLOUDFLARE_API_TOKEN", ref: "cf-prod", field: "credential" }],
    passEnv: [],
    context: [],
  };
  const v = validateBinding(structuredClone(binding));
  if (!v.ok) throw new Error(`binding: ${v.code}`);
  return { binding, requestDigest: await requestDigestHex(v.binding) };
}

async function approveOnSite(owner: Enrolled, approvalId: string): Promise<Response> {
  const page = await site(`/r/${approvalId}`, { token: owner.tok });
  expect(page.status).toBe(200);
  const html = await page.text();
  const begin = await site(`/r/${approvalId}/begin`, { method: "POST", token: owner.tok, json: { csrf: attr(html, "csrf-begin") } });
  expect(begin.status).toBe(200);
  const b = (await begin.json()) as { nonce: string; options: { challenge: string } };
  const response = await owner.auth.assert({ challenge: b.options.challenge, origin: ACME_ORIGIN, uv: true });
  return site(`/r/${approvalId}/approve`, { method: "POST", token: owner.tok, json: { csrf: attr(html, "csrf-approve"), nonce: b.nonce, response } });
}

describe("the DeviceApi through the real Worker", () => {
  useFakeNet();

  it("hello is answered without any Access token and lists pp-v1 for acme only", async () => {
    expect(await device(null, "/device/v1/hello", {})).toEqual({ status: 200, body: { contract: 3, minContract: 1, features: ["pp-v1"] } });
    const beta = await SELF.fetch("https://approve-beta.example.test/device/v1/hello", { method: "POST", body: "{}" });
    expect(await beta.json()).toEqual({ contract: 3, minContract: 1, features: [] });
    const release = await device(null, "/device/v1/release", {});
    expect(release).toEqual({ status: 404, body: { error: "not_found" } });
  });

  it("a tenant that serves no pp (beta) answers 404 to a correctly signed enrol and enrol/status, and hello lists no feature (D53)", async () => {
    const key = await newKey();
    const BETA = "approve-beta.example.test";
    for (const [path, body] of [
      ["/device/v1/enrol", JSON.stringify({ publicKey: key.publicKey, name: "build-box", assurance: "tpm", platform: "linux" })],
      ["/device/v1/enrol/status", "{}"],
      ["/device/v1/approvals/get", JSON.stringify({ approvalId: "s4sjL-9Cycp7mqG-tLJbtQ", waitMs: 0 })],
    ] as const) {
      const headers = { "content-type": "application/json", "cf-connecting-ip": "203.0.113.249", ...(await sign(key, path, body, undefined, BETA)) };
      const res = await SELF.fetch(`https://${BETA}${path}`, { method: "POST", headers, body });
      expect(res.status, path).toBe(404);
      expect(await res.json()).toEqual({ error: "not_found" });
    }
    const hello = await SELF.fetch(`https://${BETA}/device/v1/hello`, { method: "POST", body: "{}" });
    expect(await hello.json()).toEqual({ contract: 3, minContract: 1, features: [] });
    // and the acme key is unaffected: the same key enrols on acme
    expect((await device(key, "/device/v1/enrol", { publicKey: key.publicKey, name: "build-box", assurance: "tpm", platform: "linux" })).body).toMatchObject({ status: "pending" });
  });

  it("enrol → owner's passkey confirmation → enrol/status enrolled carries the tenant's serverKey and id", async () => {
    const owner = await enrolThroughSite({ subject: "sub-dev-1", email: "dev1@example.test" });
    const key = await newKey();
    await enrolDevice(owner, key);
    const keys = JSON.parse(env.DEVICE_SERVER_KEYS!) as Record<string, { serverKey: string; serverKeyId: string }>;
    expect(await device(key, "/device/v1/enrol/status", {})).toEqual({ status: 200, body: { status: "enrolled", ...keys.acme } });
    // enrolling an enrolled key again is refused/policy
    expect((await device(key, "/device/v1/enrol", { publicKey: key.publicKey, name: "build-box", assurance: "tpm", platform: "linux" })).body).toEqual({ status: "refused", code: "policy" });
  });

  it("the full create → get (long poll wakes on approve) → cancel flow over SELF.fetch", async () => {
    const owner = await enrolThroughSite({ subject: "sub-dev-2", email: "dev2@example.test" });
    await subscribeThroughSite(owner.tok);
    const key = await newKey();
    await enrolDevice(owner, key);

    const created = await device(key, "/device/v1/approvals", await approvalsBody(key));
    expect(created).toMatchObject({ status: 200, body: { status: "pending", tier: 2, notified: 1 } });
    expect(created.body.action).toBe("Run `wrangler deploy` in `project` on build-box with CLOUDFLARE_API_TOKEN");
    const approvalId = created.body.approvalId as string;

    const poll = device(key, "/device/v1/approvals/get", { approvalId, waitMs: 20_000 });
    const approved = await approveOnSite(owner, approvalId);
    expect(approved.status).toBe(200);
    expect(await poll).toMatchObject({ status: 200, body: { status: "approved" } });

    // a second approval, cancelled by the device
    const second = await device(key, "/device/v1/approvals", await approvalsBody(key));
    expect(second.body.status).toBe("pending");
    const secondId = second.body.approvalId as string;
    expect(await device(key, "/device/v1/approvals/cancel", { approvalId: secondId })).toEqual({ status: 200, body: { status: "cancelled" } });
    expect(await device(key, "/device/v1/approvals/get", { approvalId: secondId, waitMs: 0 })).toMatchObject({ status: 200, body: { status: "cancelled" } });
    // cancelling the decided one answers its state
    expect(await device(key, "/device/v1/approvals/cancel", { approvalId })).toEqual({ status: 200, body: { status: "approved" } });

    // another device of another owner sees neither
    const other = await enrolThroughSite({ subject: "sub-dev-3", email: "dev3@example.test" });
    const otherKey = await newKey();
    await enrolDevice(other, otherKey);
    expect(await device(otherKey, "/device/v1/approvals/get", { approvalId, waitMs: 0 })).toEqual({ status: 200, body: { status: "not_found" } });
    expect(await device(otherKey, "/device/v1/approvals/cancel", { approvalId: secondId })).toEqual({ status: 200, body: { status: "not_found" } });
  });

  it("a revision 3 body (wire/approvals-v3.json, re-keyed) crosses the real RPC into the UserDO: pending at ordinary size and at APPROVALS_REQUEST_MAX; a mismatched review is refused", async () => {
    const owner = await enrolThroughSite({ subject: "sub-dev-v3", email: "devv3@example.test" });
    await subscribeThroughSite(owner.tok);
    const key = await newKey();
    await enrolDevice(owner, key);
    const v3 = async (edit: (b: { binding: Record<string, unknown>; review: Record<string, unknown> }) => void = () => undefined) => {
      const b = structuredClone(v3Json.request.body) as unknown as { binding: Record<string, unknown>; review: Record<string, unknown> };
      b.binding.deviceId = key.deviceId;
      b.binding.recipientKey = (await newKey()).publicKey;
      edit(b);
      const v = validateBinding(structuredClone(b.binding));
      if (!v.ok) throw new Error(`binding: ${v.code}`);
      return { binding: b.binding, requestDigest: await requestDigestHex(v.binding), review: b.review };
    };
    const created = await device(key, "/device/v1/approvals", await v3());
    expect(created).toMatchObject({ status: 200, body: { status: "pending", tier: 2, action: v3Json.responses[0]!.body.action } });

    // at the cap: whitespace pads the same JSON to exactly APPROVALS_REQUEST_MAX bytes
    const text = JSON.stringify(await v3());
    const padded = text.slice(0, -1) + " ".repeat(APPROVALS_REQUEST_MAX - utf8(text).length) + "}";
    expect(utf8(padded).length).toBe(APPROVALS_REQUEST_MAX);
    expect(await device(key, "/device/v1/approvals", padded)).toMatchObject({ status: 200, body: { status: "pending" } });
    expect((await device(key, "/device/v1/approvals", padded.slice(0, -1) + " }")).status).toBe(413);

    const bad = await v3((b) => void ((b.review.unresolved as Record<string, unknown>[])[0]!.why = "outside"));
    expect(await device(key, "/device/v1/approvals", bad)).toEqual({ status: 200, body: { status: "refused", code: "invalid_request" } });
  });

  it("six pp asks in 10 minutes: the seventh is rate_limited with the real wait, not 60 s (#56)", async () => {
    const owner = await enrolThroughSite({ subject: "sub-dev-56", email: "dev56@example.test" });
    await subscribeThroughSite(owner.tok);
    const key = await newKey();
    await enrolDevice(owner, key);
    for (let i = 0; i < 6; i++) {
      const asked = await device(key, "/device/v1/approvals", await approvalsBody(key));
      expect(asked.body.status).toBe("pending");
      // cancelled, so the open-per-user limit (3) is not the one that trips
      expect(await device(key, "/device/v1/approvals/cancel", { approvalId: asked.body.approvalId })).toEqual({ status: 200, body: { status: "cancelled" } });
    }
    const seventh = await device(key, "/device/v1/approvals", await approvalsBody(key));
    expect(seventh.status).toBe(200);
    expect(seventh.body.status).toBe("rate_limited");
    // the window frees 10 minutes after the first ask, which was moments ago
    expect(seventh.body.retryAfterSeconds).toBeGreaterThan(540);
    expect(seventh.body.retryAfterSeconds).toBeLessThanOrEqual(600);
  });

  it("a replayed request is 401 invalid_signature through the real objects", async () => {
    const owner = await enrolThroughSite({ subject: "sub-dev-4", email: "dev4@example.test" });
    const key = await newKey();
    await enrolDevice(owner, key);
    const body = { approvalId: "s4sjL-9Cycp7mqG-tLJbtQ", waitMs: 0 };
    const headers = await sign(key, "/device/v1/approvals/get", JSON.stringify(body));
    expect(await device(key, "/device/v1/approvals/get", body, headers)).toEqual({ status: 200, body: { status: "not_found" } });
    expect(await device(key, "/device/v1/approvals/get", body, headers)).toEqual({ status: 401, body: { error: "unauthorized", reason: "invalid_signature" } });
    // an unknown key
    expect(await device(await newKey(), "/device/v1/approvals/get", body)).toEqual({ status: 401, body: { error: "unauthorized", reason: "unknown_device" } });
  });

  it("six enrols from one address: five pending, the sixth rate_limited; a different address still enrols", async () => {
    const enrolFrom = async (address: string, key: Key) => {
      const path = "/device/v1/enrol";
      const body = JSON.stringify({ publicKey: key.publicKey, name: "build-box", assurance: "tpm", platform: "linux" });
      const headers = { "content-type": "application/json", "cf-connecting-ip": address, ...(await sign(key, path, body)) };
      const res = await SELF.fetch(`https://${ACME_HOST}${path}`, { method: "POST", headers, body });
      return { status: res.status, text: await res.text() };
    };
    const ONE = "192.0.2.61";
    const statuses: string[] = [];
    for (let i = 0; i < 6; i++) {
      const r = await enrolFrom(ONE, await newKey());
      expect(r.status).toBe(200);
      statuses.push((JSON.parse(r.text) as { status: string }).status);
    }
    expect(statuses).toEqual(["pending", "pending", "pending", "pending", "pending", "rate_limited"]);
    // the sixth answer names no source, only the retry hint
    const sixth = await enrolFrom(ONE, await newKey());
    expect(Object.keys(JSON.parse(sixth.text) as object).sort()).toEqual(["retryAfterSeconds", "status"]);
    expect(sixth.text).not.toContain("192.0.2.61");
    // the same address in IPv4-mapped form is the same source
    expect(JSON.parse((await enrolFrom("::ffff:192.0.2.61", await newKey())).text)).toMatchObject({ status: "rate_limited" });
    expect(JSON.parse((await enrolFrom("192.0.2.62", await newKey())).text)).toMatchObject({ status: "pending" });
  });

  it("a device key cannot reach /devices, /r/*, /enrol or /admin (each answers as an unauthenticated request does)", async () => {
    const owner = await enrolThroughSite({ subject: "sub-dev-5", email: "dev5@example.test" });
    const key = await newKey();
    await enrolDevice(owner, key);
    for (const [method, path] of [
      ["GET", "/devices"],
      ["POST", "/devices/passkeys/add/begin"],
      ["GET", "/r/s4sjL-9Cycp7mqG-tLJbtQ"],
      ["POST", "/r/s4sjL-9Cycp7mqG-tLJbtQ/approve"],
      ["GET", "/enrol"],
      ["POST", "/enrol/begin"],
      ["GET", "/admin"],
    ] as const) {
      const body = method === "POST" ? "{}" : null;
      const anon = await SELF.fetch(`https://${ACME_HOST}${path}`, { method, body, redirect: "manual", headers: { "cf-connecting-ip": "203.0.113.250" } });
      const signed = await SELF.fetch(`https://${ACME_HOST}${path}`, {
        method,
        body,
        redirect: "manual",
        headers: { "cf-connecting-ip": "203.0.113.251", "content-type": "application/json", ...(await sign(key, path, body ?? "")) },
      });
      expect(signed.status, `${method} ${path}`).toBe(anon.status);
      expect(signed.status).not.toBe(200);
      expect(signed.headers.get("location")).toBe(anon.headers.get("location"));
    }
  });

  it("after markRemoved a device's approvals/get and approvals/cancel answer 403", async () => {
    const owner = await enrolThroughSite({ subject: "sub-dev-6", email: "dev6@example.test" });
    await subscribeThroughSite(owner.tok);
    const key = await newKey();
    await enrolDevice(owner, key);
    const pending = await device(key, "/device/v1/approvals", await approvalsBody(key));
    expect(pending.body.status).toBe("pending");
    const approvalId = pending.body.approvalId as string;
    expect(await device(key, "/device/v1/approvals/get", { approvalId, waitMs: 0 })).toMatchObject({ status: 200, body: { status: "pending" } });

    // the directory half of a deprovision only (P4B-21a): the user object's half has not run
    expect(await acmeTenant().markRemoved(owner.userId)).toEqual({ ok: true, changed: true });
    const revoked = { status: 403, body: { error: "revoked" } };
    expect(await device(key, "/device/v1/approvals/get", { approvalId, waitMs: 0 })).toEqual(revoked);
    expect(await device(key, "/device/v1/approvals/cancel", { approvalId })).toEqual(revoked);
    expect(await device(key, "/device/v1/approvals", await approvalsBody(key))).toEqual(revoked);

    // a second markRemoved, then the user object's half, still succeed, and the device stays refused
    expect(await acmeTenant().markRemoved(owner.userId)).toEqual({ ok: true, changed: false });
    expect(await userObject(env as never, { tenant: "acme", userId: owner.userId }, ["deprovision"] as const).deprovision()).toMatchObject({ failed: 1 });
    expect(await device(key, "/device/v1/approvals/get", { approvalId, waitMs: 0 })).toEqual(revoked);
  });
});

// ---------------------------------------------------------------------------
// #77: `pp run --no-masking` through the real Worker: grant binding, the device.noMasking policy at create and at release

import { runInDurableObject } from "cloudflare:test";
import type { VerifyDeviceReleaseArgs } from "@papers-please/contract";
import { userStub } from "../../src/naming";
import { DEFAULT_POLICY, type TenantPolicy } from "../../src/tenant/policy";

type Envelope = { ok: true; value: any } | { ok: false; error: string };

/** The same request masked and unmasked: one binding (one recipient key), and the digest of each. */
async function twins(key: Key): Promise<{ masked: { binding: Record<string, unknown>; requestDigest: string }; unmasked: { binding: Record<string, unknown>; requestDigest: string } }> {
  const masked = await approvalsBody(key);
  const binding = { ...masked.binding, masking: "off" };
  const v = validateBinding(structuredClone(binding));
  if (!v.ok) throw new Error(`binding: ${v.code}`);
  const unmasked = { binding, requestDigest: await requestDigestHex(v.binding) };
  expect(unmasked.requestDigest).not.toBe(masked.requestDigest);
  return { masked, unmasked };
}

/** A signed `POST /device/v1/release`, forwarded by the stub vault as the vault would (verifyDeviceRelease). */
async function release(key: Key, approvalId: string, requestDigest: string, recipientKey: string): Promise<Envelope> {
  const path = "/device/v1/release";
  const text = JSON.stringify({ approvalId, requestDigest, recipientKey });
  const h = await sign(key, path, text);
  const args: VerifyDeviceReleaseArgs = {
    host: ACME_HOST,
    method: "POST",
    rawPath: path,
    query: "",
    contentDigest: h["content-digest"]!,
    signatureInput: h["signature-input"]!,
    signature: h.signature!,
    body: b64urlEncode(utf8(text)),
    clientAddress: `198.51.100.${(ip++ % 250) + 1}`,
  };
  const res = await (env as unknown as Record<string, Fetcher>).STUB_VAULT!.fetch("https://stub/verify-device", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ args }) });
  return (await res.json()) as Envelope;
}

const NO_GRANT = { ok: true, value: { ok: false, code: "no_grant" } };
const POLICY_REFUSED = { ok: true, value: { ok: false, code: "policy" } };

/** The tenant policy with `device.noMasking` set (the default otherwise). */
async function noMaskingPolicy(noMasking: TenantPolicy["device"]["noMasking"] = DEFAULT_POLICY.device.noMasking): Promise<void> {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  await acmeTenant().setPolicy({ ...p, device: { ...p.device, noMasking } } as TenantPolicy, "integration-test");
}
const LISTED = { entries: ["cf-prod"], minAssurance: "enclave-app-bound" } as const;

async function ownerWithDevice(subject: string, assurance: "tpm" | "enclave-app-bound"): Promise<{ owner: Enrolled; key: Key }> {
  const owner = await enrolThroughSite({ subject, email: `${subject}@example.test` });
  await subscribeThroughSite(owner.tok);
  const key = await newKey();
  await enrolDevice(owner, key, assurance, assurance === "tpm" ? "linux" : "macos");
  return { owner, key };
}

const approvalCount = (owner: Enrolled): Promise<number> =>
  runInDurableObject(userStub(env as never, "acme", owner.userId), async (_o, ctx) => ctx.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n);

describe("pp run --no-masking through the real Worker (#77)", () => {
  const net = useFakeNet();

  it("grant binding: a request approved masked, then released by a client presenting the unmasked binding's requestDigest, is no_grant; and the reverse", async () => {
    await noMaskingPolicy(LISTED);
    const { owner, key } = await ownerWithDevice("sub-nm-1", "enclave-app-bound");
    for (const [asked, other] of [["masked", "unmasked"], ["unmasked", "masked"]] as const) {
      const t = await twins(key);
      const created = await device(key, "/device/v1/approvals", t[asked]);
      expect(created, asked).toMatchObject({ status: 200, body: { status: "pending" } });
      const approvalId = created.body.approvalId as string;
      expect((await approveOnSite(owner, approvalId)).status).toBe(200);
      const recipientKey = t[asked].binding.recipientKey as string;
      // the twin's digest is not this approval's: no grant, and the grant is not burnt
      expect(await release(key, approvalId, t[other].requestDigest, recipientKey), `${asked} released as ${other}`).toEqual(NO_GRANT);
      // control: the approved request's own digest releases, once
      expect(await release(key, approvalId, t[asked].requestDigest, recipientKey)).toMatchObject({ ok: true, value: { ok: true, approvalId, requestDigest: t[asked].requestDigest } });
      expect(await release(key, approvalId, t[asked].requestDigest, recipientKey)).toEqual(NO_GRANT);
    }
  });

  it("an unmasked request under the default policy is refused policy with no approval and no push", async () => {
    await noMaskingPolicy();
    const { owner, key } = await ownerWithDevice("sub-nm-2", "enclave-app-bound");
    const pushes = net.pushes.length;
    const t = await twins(key);
    expect(await device(key, "/device/v1/approvals", t.unmasked)).toEqual({ status: 200, body: { status: "refused", code: "policy" } });
    expect(net.pushes.length).toBe(pushes);
    expect(await approvalCount(owner)).toBe(0);
    // control: the masked twin is created and pushed
    expect(await device(key, "/device/v1/approvals", t.masked)).toMatchObject({ status: 200, body: { status: "pending", notified: 1 } });
    expect(net.pushes.length).toBe(pushes + 1);
    expect(await approvalCount(owner)).toBe(1);
  });

  it("with the entry listed and an enclave-app-bound device it is created, approved and released; with a tpm device it is refused", async () => {
    await noMaskingPolicy(LISTED);
    const { owner, key } = await ownerWithDevice("sub-nm-3", "enclave-app-bound");
    const t = await twins(key);
    const created = await device(key, "/device/v1/approvals", t.unmasked);
    expect(created).toMatchObject({ status: 200, body: { status: "pending", tier: 2, notified: 1 } });
    const approvalId = created.body.approvalId as string;
    // the page shows the fixed line and the headline suffix
    const html = await (await site(`/r/${approvalId}`, { token: owner.tok })).text();
    expect(html).toContain('id="no-masking"');
    expect(html).toContain("Output is not masked: this command can print the secret.");
    expect(html).toContain(", output not masked");
    expect((await approveOnSite(owner, approvalId)).status).toBe(200);
    expect(await release(key, approvalId, t.unmasked.requestDigest, t.unmasked.binding.recipientKey as string)).toMatchObject({ ok: true, value: { ok: true, approvalId } });

    const tpm = await ownerWithDevice("sub-nm-4", "tpm");
    const pushes = net.pushes.length;
    expect(await device(tpm.key, "/device/v1/approvals", (await twins(tpm.key)).unmasked)).toEqual({ status: 200, body: { status: "refused", code: "policy" } });
    expect(await approvalCount(tpm.owner)).toBe(0);
    expect(net.pushes.length).toBe(pushes);
  });

  it("policy tightened between approve and release (entry removed, minAssurance raised above the device) refuses the release (policy) and a later release after restoring succeeds", async () => {
    await noMaskingPolicy(LISTED);
    const enclave = await ownerWithDevice("sub-nm-5", "enclave-app-bound");
    const tpm = await ownerWithDevice("sub-nm-6", "tpm");
    const FROM_TPM = { entries: ["cf-prod"], minAssurance: "tpm" } as const;
    const cases = [
      { who: enclave, allowed: LISTED, tightened: { entries: [], minAssurance: "enclave-app-bound" as const } },
      { who: enclave, allowed: LISTED, tightened: { entries: ["cf-other"], minAssurance: "enclave-app-bound" as const } },
      // minAssurance raised above the device: a tpm device approved under "tpm", released under "enclave-app-bound"
      { who: tpm, allowed: FROM_TPM, tightened: { entries: ["cf-prod"], minAssurance: "enclave-app-bound" as const } },
    ];
    for (const { who, allowed, tightened } of cases) {
      const { owner, key } = who;
      await noMaskingPolicy(allowed);
      const t = await twins(key);
      const created = await device(key, "/device/v1/approvals", t.unmasked);
      expect(created.body.status).toBe("pending");
      const approvalId = created.body.approvalId as string;
      expect((await approveOnSite(owner, approvalId)).status).toBe(200);
      await noMaskingPolicy(tightened);
      const rk = t.unmasked.binding.recipientKey as string;
      expect(await release(key, approvalId, t.unmasked.requestDigest, rk), JSON.stringify(tightened)).toEqual(POLICY_REFUSED);
      // the grant was not burnt: restoring the policy releases it
      await noMaskingPolicy(allowed);
      expect(await release(key, approvalId, t.unmasked.requestDigest, rk)).toMatchObject({ ok: true, value: { ok: true, approvalId } });
    }
  });
});

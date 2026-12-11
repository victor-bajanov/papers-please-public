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
async function enrolDevice(owner: Enrolled, key: Key): Promise<void> {
  const started = await device(key, "/device/v1/enrol", { publicKey: key.publicKey, name: "build-box", assurance: "tpm", platform: "linux" });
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
    expect(await device(null, "/device/v1/hello", {})).toEqual({ status: 200, body: { contract: 1, minContract: 1, features: ["pp-v1"] } });
    const beta = await SELF.fetch("https://approve-beta.example.test/device/v1/hello", { method: "POST", body: "{}" });
    expect(await beta.json()).toEqual({ contract: 1, minContract: 1, features: [] });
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
    expect(await hello.json()).toEqual({ contract: 1, minContract: 1, features: [] });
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

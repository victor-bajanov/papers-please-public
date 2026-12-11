// SPDX-License-Identifier: BUSL-1.1
/**
 * Standing approvals Card E, integration (plan 2026-12-08 §4.1; S1, S2):
 * through the real entry module, a request a standing approval matches is
 * answered with today's `pending` (`notified: 0`, no push) by both the
 * ProviderApi (a stub caller over a real service binding) and the DeviceApi
 * (a signed `pp` device), and the first read answers `approved`; the grant
 * then redeems through the unchanged path. The standing row is stored
 * directly in the owner's UserDO (creation is Cards F1/G1).
 */
import { env, runInDurableObject, SELF } from "cloudflare:test";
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
import { userStub } from "../../src/naming";
import { specDigest, validateSpec, type StandingCeilings } from "../../src/standing/spec";
import { DEFAULT_POLICY } from "../../src/tenant/policy";
import { effects } from "../../src/user/approvals";
import { usableCredentialIds } from "../../src/user/credentials";
import { createStandingInTx } from "../../src/user/standing";
import { ref12Sync } from "../../src/util/lp";
import { userState } from "../../src/user/state";
import { userObject } from "../../src/user/user-do";
import { request } from "../rpc/support";
import { ACME_HOST, ACME_ORIGIN, acmeTenant, callOk, enrolThroughSite, linkThroughSite, subscribeThroughSite, useFakeNet, type Enrolled } from "./support";

const PRINCIPAL = "alice@example.com";
const SESSION = "0123456789abcdef";
const caller = { principal: PRINCIPAL, sessionRef: SESSION };
const CEIL: StandingCeilings = { maxDays: 90, minNotify: "history", usesPerHour: 30 };

type Pending = { status: "pending"; approvalId: string; url: string; notified: number; tier: number };

/** Turns standing approvals on for acme (devices from `tpm`). */
async function standingOn(): Promise<void> {
  await acmeTenant().setPolicy({ ...structuredClone(DEFAULT_POLICY), standing: { ...DEFAULT_POLICY.standing, enabled: true, minNotify: "history", minAssurance: "tpm" } }, "integration-test");
}

/** Stores a configured standing row for `userId` in their real UserDO, as the creation paths will. */
async function storeRow(userId: string, matcher: Record<string, unknown>): Promise<string> {
  const now = Date.now();
  const spec = validateSpec({ kind: "configured", matcher, life: { days: 7 }, limits: { usesPerHour: 10, notify: "history" } }, CEIL, now);
  const digest = await specDigest(spec);
  return runInDurableObject(userStub(env as never, "acme", userId), async (_o, ctx) => {
    const state = userState({ ctx, env: env as never, who: { tenant: "acme", userId }, now: () => now });
    // created by the owner's own passkey (SA-R29: a row decides only while its creator is usable)
    const credentialRef = ref12Sync(usableCredentialIds(state)[0]!);
    const r = ctx.storage.transactionSync(() => createStandingInTx(state, effects(), { spec, specDigest: digest, ceilings: CEIL, now, credentialRef, policyVersion: 1 }));
    if (!r.ok) throw new Error(r.reason);
    return r.standingId;
  });
}

/** Enrols alice, subscribes her to push and links PRINCIPAL to her through /link. */
async function linkedAlice(): Promise<Enrolled> {
  const alice = await enrolThroughSite({ subject: "sub-alice", email: "alice@example.test" });
  await subscribeThroughSite(alice.tok);
  const first = await callOk<{ status: string; userCode: string }>("STUB_GMAIL", "requestApproval", await request());
  expect(first.status).toBe("link_required");
  expect((await linkThroughSite(alice, first.userCode)).status).toBe(200);
  return alice;
}

// --- a signed `pp` device (as device-api.test.ts)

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

async function sign(key: Key, path: string, body: string): Promise<Record<string, string>> {
  const digest = await contentDigestOf(utf8(body));
  const params = signatureParams(Math.floor(Date.now() / 1000), b64urlEncode(crypto.getRandomValues(new Uint8Array(16))), key.deviceId);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, utf8(signatureBase("POST", ACME_HOST, path, digest, params))));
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
async function device(key: Key, path: string, body: unknown): Promise<{ status: number; body: Record<string, unknown> }> {
  const text = JSON.stringify(body);
  const h = new Headers({ "content-type": "application/json", "cf-connecting-ip": `203.0.113.${(ip++ % 250) + 1}`, ...(await sign(key, path, text)) });
  const res = await SELF.fetch(`https://${ACME_HOST}${path}`, { method: "POST", headers: h, body: text });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

const ENROL_METHODS = ["enrolDeviceBegin", "enrolDeviceFinish"] as const;

async function enrolDevice(owner: Enrolled, key: Key): Promise<void> {
  const started = await device(key, "/device/v1/enrol", { publicKey: key.publicKey, name: "build-box", assurance: "tpm", platform: "linux" });
  expect(started.status).toBe(200);
  const u = userObject(env as never, { tenant: "acme", userId: owner.userId }, ENROL_METHODS);
  const args = { identityRef: "e".repeat(64), rpID: ACME_HOST, code: started.body.userCode as string, allowedRefs: ["*"], expiryDays: null };
  const begin = (await u.enrolDeviceBegin(args)) as { ok: true; nonce: string; options: { challenge: string } };
  const assertion = await owner.auth.assert({ challenge: begin.options.challenge, origin: ACME_ORIGIN, uv: true });
  expect(await u.enrolDeviceFinish({ ...args, origin: ACME_ORIGIN, nonce: begin.nonce, assertion: assertion as never })).toMatchObject({ ok: true });
}

const ENV = [{ name: "CLOUDFLARE_API_TOKEN", ref: "cf-prod", field: "credential" }];

async function approvalsBody(key: Key): Promise<{ binding: Record<string, unknown>; requestDigest: string }> {
  const binding = {
    deviceId: key.deviceId,
    recipientKey: (await newKey()).publicKey,
    cwd: "/home/owner/project",
    program: "/usr/local/bin/wrangler",
    argv: ["wrangler", "deploy"],
    env: ENV,
    passEnv: [],
    context: [],
  };
  const v = validateBinding(structuredClone(binding));
  if (!v.ok) throw new Error(`binding: ${v.code}`);
  return { binding, requestDigest: await requestDigestHex(v.binding) };
}

describe("standing approvals through the real Worker (Card E)", () => {
  const net = useFakeNet();

  it("returns pending, then get returns approved", async () => {
    await standingOn();
    const alice = await linkedAlice();

    // the ProviderApi: pending with notified 0 and no push, then approved; the grant redeems as today
    await storeRow(alice.userId, {
      callerKind: "provider",
      deployment: "gmail-test",
      principal: PRINCIPAL,
      capability: { eq: "gmail:gmail.users.messages.delete" },
      targetKind: "message",
      targetValue: { eq: "msg-1" },
    });
    const pushesBefore = net.pushes.length;
    const req = await request({ requestDigest: "5".repeat(64) });
    const pending = await callOk<Pending>("STUB_GMAIL", "requestApproval", req);
    expect(pending).toMatchObject({ status: "pending", notified: 0, tier: 2, url: `https://${ACME_HOST}/r/${pending.approvalId}` });
    expect(net.pushes.length).toBe(pushesBefore);
    expect(await callOk("STUB_GMAIL", "getApproval", { caller, approvalId: pending.approvalId })).toMatchObject({ status: "approved" });
    const redeemArgs = { caller, capability: req.capability, target: req.target, requestDigest: req.requestDigest, displayDigest: req.displayDigest };
    expect(await callOk("STUB_GMAIL", "redeemGrant", redeemArgs)).toMatchObject({ ok: true, mode: "once" });

    // the DeviceApi: the same for a signed pp request
    const key = await newKey();
    await enrolDevice(alice, key);
    await storeRow(alice.userId, {
      callerKind: "device",
      deviceId: key.deviceId,
      cwd: { eq: "/home/owner/project" },
      program: { eq: "/usr/local/bin/wrangler" },
      requestLine: { re: "wrangler deploy" },
      env: ENV,
      passEnv: [],
      conditions: [],
    });
    const created = await device(key, "/device/v1/approvals", await approvalsBody(key));
    expect(created).toMatchObject({ status: 200, body: { status: "pending", notified: 0, tier: 2 } });
    expect(net.pushes.length).toBe(pushesBefore);
    expect(await device(key, "/device/v1/approvals/get", { approvalId: created.body.approvalId, waitMs: 0 })).toEqual({
      status: 200,
      body: { status: "approved", expiresAt: expect.any(String) },
    });
  });
});

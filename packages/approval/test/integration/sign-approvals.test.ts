// SPDX-License-Identifier: BUSL-1.1
/**
 * P6 integration (pp ssh-agent build SB7, SB8, SB16, SB20, SB22): signing
 * approvals through the real entry module's default `fetch` (SELF), its real
 * TenantDO and UserDO, with a WebCrypto test device (as device-api.test.ts)
 * and the workerd SSH fixtures of `test/support/ssh-sign.ts`. A signing
 * standing row is stored directly in the owner's UserDO (its creation paths
 * are P10's), then `deviceSign` (the user half of `verifyDeviceSign`, P9)
 * consumes the grant once.
 */
import { env, runInDurableObject, SELF } from "cloudflare:test";
import { b64Encode, b64urlEncode, contentDigestOf, deviceIdOf, P256_ORDER, SIGN_REQUEST_MAX, signatureBase, signatureParams, sshFingerprint, utf8 } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { userStub } from "../../src/naming";
import { specDigest, validateSpec, type StandingCeilings } from "../../src/standing/spec";
import { DEFAULT_POLICY, type TenantPolicy } from "../../src/tenant/policy";
import { effects } from "../../src/user/approvals";
import { usableCredentialIds } from "../../src/user/credentials";
import { createStandingInTx } from "../../src/user/standing";
import { userState } from "../../src/user/state";
import { userObject } from "../../src/user/user-do";
import { ref12Sync } from "../../src/util/lp";
import { edKey, loginWire, signBody } from "../support/ssh-sign";
import { ACME_HOST, ACME_ORIGIN, acmeTenant, enrolThroughSite, subscribeThroughSite, useFakeNet, type Enrolled } from "./support";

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
async function device(key: Key | null, path: string, body: unknown): Promise<{ status: number; body: Record<string, unknown> }> {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  const h = new Headers({ "content-type": "application/json", "cf-connecting-ip": `203.0.113.${(ip++ % 250) + 1}`, ...(key === null ? {} : await sign(key, path, text)) });
  const res = await SELF.fetch(`https://${ACME_HOST}${path}`, { method: "POST", headers: h, body: text });
  expect(res.headers.get("cache-control")).toBe("no-store");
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

/** acme's policy with signing on for `tpm` devices (the enrolled device's assurance), and standing as given. */
function signPolicy(standing = false): TenantPolicy {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  return {
    ...p,
    sign: { ...p.sign, enabled: true, minAssurance: "tpm" },
    ...(standing ? { standing: { ...p.standing, enabled: true, minNotify: "history", minAssurance: "tpm" } } : {}),
  } as TenantPolicy;
}

const SIGN_PATH = "/device/v1/approvals/sign";
const CEIL: StandingCeilings = { maxDays: 90, minNotify: "history", usesPerHour: 60 };

async function ownerWithDevice(subject: string): Promise<{ owner: Enrolled; key: Key }> {
  const owner = await enrolThroughSite({ subject, email: `${subject}@example.test` });
  await subscribeThroughSite(owner.tok);
  const key = await newKey();
  await enrolDevice(owner, key);
  return { owner, key };
}

describe("approvals/sign through the real Worker", () => {
  useFakeNet();

  it("with signing off (the default policy) a valid login request is refused/policy and nothing is pending", async () => {
    const { key } = await ownerWithDevice("sub-sign-1");
    const { wire } = await loginWire();
    const r = await device(key, SIGN_PATH, await signBody(key.deviceId, wire));
    expect(r).toEqual({ status: 200, body: { status: "refused", code: "policy" } });
  });

  it("a valid login request, then pending ssh-sign approval (tier 2, pushed), then get pending, then cancel cancelled", async () => {
    await acmeTenant().setPolicy(signPolicy(), "integration-test");
    const { key } = await ownerWithDevice("sub-sign-2");
    const { wire } = await loginWire();
    const created = await device(key, SIGN_PATH, await signBody(key.deviceId, wire));
    expect(created).toMatchObject({ status: 200, body: { status: "pending", tier: 2, notified: 1 } });
    expect(Object.keys(created.body).sort()).toEqual(["action", "approvalId", "expiresAt", "notified", "status", "tier", "url"]);
    // nothing the device sent but derived facts reaches the answer (no user name)
    expect(JSON.stringify(created.body)).not.toContain("git-user-marker");
    const approvalId = created.body.approvalId as string;
    expect(await device(key, "/device/v1/approvals/get", { approvalId, waitMs: 0 })).toMatchObject({ status: 200, body: { status: "pending" } });
    expect(await device(key, "/device/v1/approvals/cancel", { approvalId })).toEqual({ status: 200, body: { status: "cancelled" } });
    // the vault's sign route is not served here
    expect(await device(key, "/device/v1/sign", { approvalId, requestDigest: "a".repeat(64), sign: wire })).toEqual({ status: 404, body: { error: "not_found" } });
  });

  it("a wrong digest is refused/digest_mismatch; a body over SIGN_REQUEST_MAX is 413", async () => {
    await acmeTenant().setPolicy(signPolicy(), "integration-test");
    const { key } = await ownerWithDevice("sub-sign-3");
    const { wire } = await loginWire();
    expect(await device(key, SIGN_PATH, { sign: wire, requestDigest: "a".repeat(64) })).toEqual({ status: 200, body: { status: "refused", code: "digest_mismatch" } });
    expect(await device(null, SIGN_PATH, " ".repeat(SIGN_REQUEST_MAX + 1))).toEqual({ status: 413, body: { error: "too_large" } });
  });

  it("a matching sign standing row auto-approves (pending, notified 0; get approved); deviceSign consumes the grant once", async () => {
    await acmeTenant().setPolicy(signPolicy(true), "integration-test");
    const { owner, key } = await ownerWithDevice("sub-sign-4");
    const { wire, key: sshKey } = await loginWire();
    const destination = await sshFingerprint((await edKey(41)).blob);
    const matcher = {
      callerKind: "sign",
      deviceId: key.deviceId,
      entryRef: "ssh-key-ref",
      keyFingerprint: await sshFingerprint(sshKey.blob),
      purpose: "login",
      login: { user: "git-user-marker", destinations: [destination], hops: [] },
    };
    const now = Date.now();
    const spec = validateSpec({ kind: "configured", matcher, life: { days: 7 }, limits: { usesPerHour: 10, notify: "history" } }, CEIL, now);
    const digest = await specDigest(spec);
    await runInDurableObject(userStub(env as never, "acme", owner.userId), async (_o, ctx) => {
      const state = userState({ ctx, env: env as never, who: { tenant: "acme", userId: owner.userId }, now: () => now });
      const credentialRef = ref12Sync(usableCredentialIds(state)[0]!);
      const r = ctx.storage.transactionSync(() => createStandingInTx(state, effects(), { spec, specDigest: digest, ceilings: CEIL, now, credentialRef, policyVersion: 1 }));
      if (!r.ok) throw new Error(r.reason);
    });

    const body = await signBody(key.deviceId, wire);
    const created = await device(key, SIGN_PATH, body);
    expect(created).toMatchObject({ status: 200, body: { status: "pending", notified: 0 } });
    const approvalId = created.body.approvalId as string;
    expect(await device(key, "/device/v1/approvals/get", { approvalId, waitMs: 0 })).toMatchObject({ status: 200, body: { status: "approved" } });

    const u = userObject(env as never, { tenant: "acme", userId: owner.userId }, ["deviceSign"] as const);
    const callBody = b64urlEncode(utf8(JSON.stringify({ approvalId, requestDigest: body.requestDigest, sign: wire })));
    const call = () => ({ keyid: key.deviceId, nonce: b64urlEncode(crypto.getRandomValues(new Uint8Array(16))), created: Math.floor(Date.now() / 1000) });
    const policy = await acmeTenant().currentPolicy();
    const signed = await u.deviceSign({ verified: call(), body: callBody, policy: policy as never, verifier: "vault-test" });
    expect(signed).toMatchObject({ ok: true, approvalId, deviceId: key.deviceId, requestDigest: body.requestDigest, entryRef: "ssh-key-ref", publicKey: wire.publicKey, algorithm: "ssh-ed25519", purpose: "login" });
    expect(await u.deviceSign({ verified: call(), body: callBody, policy: policy as never, verifier: "vault-test" })).toEqual({ ok: false, code: "no_grant" });
  });
});

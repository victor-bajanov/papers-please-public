// SPDX-License-Identifier: BUSL-1.1
/**
 * Standing approvals Card E, integration (plan 2026-12-08 §4.1; S1, S2):
 * through the real entry module, a request a standing approval matches is
 * answered with today's `pending` (`notified: 0`, no push) by both the
 * ProviderApi (a stub caller over a real service binding) and the DeviceApi
 * (a signed `pp` device), and the first read answers `approved`; the grant
 * then redeems through the unchanged path. The standing row is stored
 * directly in the owner's UserDO (creation is Cards F1/G1).
 *
 * #72 SR8: a site release set decided by a standing row that names exactly
 * that set mints a once grant that redeems and releases once through the
 * vault's `verifySiteRelease`, under the live-hosts cap, and counts one use
 * per request (helpers as `site-release-set.test.ts`).
 */
import { env, runInDurableObject, SELF } from "cloudflare:test";
import {
  type SiteReleaseEntry,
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
import { describe, expect, it, vi } from "vitest";
import { userStub } from "../../src/naming";
import { specDigest, validateSpec, type StandingCeilings } from "../../src/standing/spec";
import { DEFAULT_POLICY } from "../../src/tenant/policy";
import { effects } from "../../src/user/approvals";
import { usableCredentialIds } from "../../src/user/credentials";
import { createStandingInTx } from "../../src/user/standing";
import { ref12Sync } from "../../src/util/lp";
import { userState } from "../../src/user/state";
import { userObject } from "../../src/user/user-do";
import { approverRefOf } from "../../src/user/approver-ref";
import { request } from "../rpc/support";
import { ACME_HOST, ACME_ORIGIN, acmeTenant, attr, callOk, enrolThroughSite, linkThroughSite, site, subscribeThroughSite, useFakeNet, type Enrolled } from "./support";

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

async function approvalsBody(key: Key, masking?: "off"): Promise<{ binding: Record<string, unknown>; requestDigest: string }> {
  const binding = {
    deviceId: key.deviceId,
    recipientKey: (await newKey()).publicKey,
    cwd: "/home/owner/project",
    program: "/usr/local/bin/wrangler",
    argv: ["wrangler", "deploy"],
    env: ENV,
    passEnv: [],
    context: [],
    ...(masking !== undefined ? { masking } : {}),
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

// --- a site release set through the release-capable stub caller (as site-release-set.test.ts)

type Envelope = { ok: true; value: any } | { ok: false; error: string };

const SET_PRINCIPAL = "standing-set-user@example.com";
const SET_CAPABILITY = "stub-consumer:release";
const SET_SITE = "example.com";
const SET_ENTRIES: SiteReleaseEntry[] = [
  { host: "accounts.example.com", ref: "ppdevitem00000000000000001", version: "v1" },
  { host: "example.com", ref: "ppdevitem00000000000000002" },
  { host: "login.example.com", ref: "ppdevitem00000000000000003" },
];
const SET_CALLER = { principal: SET_PRINCIPAL, sessionRef: SESSION };
const REFUSED = { ok: true, value: { ok: false } };
const VERIFIED = { ok: true, value: { ok: true, leaseSeconds: 15, expiresAt: expect.any(String) } };

async function post(binding: string, body: unknown): Promise<Envelope> {
  const res = await (env as unknown as Record<string, Fetcher>)[binding]!.fetch("https://stub/call", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return (await res.json()) as Envelope;
}

async function browser(method: string, args?: unknown): Promise<any> {
  const r = await post("STUB_BROWSER", { method, args });
  if (!r.ok) throw new Error(`STUB_BROWSER ${method}: ${r.error}`);
  return r.value;
}

let setDigestSeq = 0;
const nextSetDigest = (): string => (0x5e70 + ++setDigestSeq).toString(16).padStart(4, "0").repeat(16);

async function setRequest(entries: SiteReleaseEntry[] = SET_ENTRIES, siteName = SET_SITE) {
  const base = await request({
    principal: SET_PRINCIPAL,
    capability: SET_CAPABILITY,
    target: { kind: "site", value: siteName },
    display: { headline: `Sign in on ${siteName}`, facts: {}, items: entries.map((e) => `${e.host} (saved sign-in)`) },
    requestDigest: nextSetDigest(),
  });
  return { ...base, releases: entries };
}

const singleRequest = (host: string, ref: string) =>
  request({ principal: SET_PRINCIPAL, capability: SET_CAPABILITY, target: { kind: "host", value: host }, requestDigest: nextSetDigest(), release: { ref } });

const redeemOf = (req: { requestDigest: string; displayDigest: string; target: unknown }) => ({
  caller: SET_CALLER,
  capability: SET_CAPABILITY,
  target: req.target,
  requestDigest: req.requestDigest,
  displayDigest: req.displayDigest,
});

/** A matcher naming exactly `entries` on `siteName` (#72 SR1): eq refs, versions pinned as given. */
function setMatcher(entries: SiteReleaseEntry[], siteName: string): Record<string, unknown> {
  return {
    callerKind: "provider",
    deployment: "browser-test",
    principal: SET_PRINCIPAL,
    capability: { eq: SET_CAPABILITY },
    targetKind: "site",
    targetValue: { eq: siteName },
    releases: entries.map((e) => ({ host: e.host, ref: { eq: e.ref }, ...(e.version !== undefined ? { version: e.version } : {}) })),
  };
}

/** Opens /r/<id>, runs begin, signs, and posts approve (no standing choice). */
async function approveOnSite(u: Enrolled, approvalId: string): Promise<number> {
  const html = await (await site(`/r/${approvalId}`, { token: u.tok })).text();
  const begin = await site(`/r/${approvalId}/begin`, { method: "POST", token: u.tok, json: { csrf: attr(html, "csrf-begin") } });
  expect(begin.status).toBe(200);
  const b = (await begin.json()) as { nonce: string; options: { challenge: string } };
  const response = await u.auth.assert({ challenge: b.options.challenge, origin: ACME_ORIGIN, uv: true });
  return (await site(`/r/${approvalId}/approve`, { method: "POST", token: u.tok, json: { csrf: attr(html, "csrf-approve"), nonce: b.nonce, response } })).status;
}

type SqlRow = Record<string, SqlStorageValue>;
const rowsOf = (u: Enrolled, sql: string, ...bindings: SqlStorageValue[]): Promise<SqlRow[]> =>
  runInDurableObject(userStub(env as never, "acme", u.userId), async (_o, ctx) => ctx.storage.sql.exec<SqlRow>(sql, ...bindings).toArray());

describe("a site release set decided by a standing approval (#72 SR8)", () => {
  const net = useFakeNet();

  it("a set auto-approved by a standing row redeems and releases under the live-hosts cap", async () => {
    await standingOn();
    const u = await enrolThroughSite({ subject: "sub-standing-set-user", email: "standing-set-user@example.test" });
    await subscribeThroughSite(u.tok);
    const first = await browser("requestApproval", await setRequest());
    expect(first.status).toBe("link_required");
    expect((await linkThroughSite(u, first.userCode)).status).toBe(200);
    const pin = await approverRefOf("acme", u.userId);
    const setArgs = (grantId: string, entries: SiteReleaseEntry[] = SET_ENTRIES, siteName = SET_SITE) => ({
      tenant: "acme",
      deployment: "browser-test",
      principal: SET_PRINCIPAL,
      sessionRef: SESSION,
      grantId,
      capability: SET_CAPABILITY,
      target: { kind: "site", value: siteName },
      entries,
      approverRef: pin,
    });
    const verifySet = (args: unknown): Promise<Envelope> => post("STUB_VAULT", { method: "verifySiteRelease", args });
    const verifySingle = (args: unknown): Promise<Envelope> => post("STUB_VAULT", { method: "verifyForRelease", args });
    const approvedLines = async (approvalId: string) => (await rowsOf(u, "SELECT event FROM history WHERE event = 'approval.approved' AND approvalId = ?", approvalId)).length;

    const rowA = await storeRow(u.userId, setMatcher(SET_ENTRIES, SET_SITE));
    const pushesBefore = net.pushes.length;

    // the set: today's pending (no push), then approved by the row
    const req = await setRequest();
    const pending = await browser("requestApproval", req);
    expect(pending).toMatchObject({ status: "pending", notified: 0, tier: 2 });
    expect(net.pushes.length).toBe(pushesBefore);
    expect(await browser("getApproval", { caller: SET_CALLER, approvalId: pending.approvalId })).toMatchObject({ status: "approved" });
    expect(await approvedLines(pending.approvalId)).toBe(1);
    const grants = await rowsOf(u, `SELECT grantId, mode, releaseHosts FROM "grant" WHERE approvalId = ?`, pending.approvalId);
    expect(grants).toEqual([{ grantId: expect.any(String), mode: "once", releaseHosts: JSON.stringify(SET_ENTRIES.map((e) => e.host)) }]);
    const grantId = grants[0]!.grantId as string;

    // redeem, then one release of the whole set, then a reuse refused
    expect(await browser("redeemGrant", redeemOf(req))).toMatchObject({ ok: true, mode: "once", grantId });
    expect(await verifySet(setArgs(grantId))).toEqual(VERIFIED);
    expect(await verifySet(setArgs(grantId))).toEqual(REFUSED);

    // the same set asked again: decided by the same row, a second use (one per request, not per host)
    const again = await browser("requestApproval", await setRequest());
    expect(again).toMatchObject({ status: "pending", notified: 0 });
    expect(await browser("getApproval", { caller: SET_CALLER, approvalId: again.approvalId })).toMatchObject({ status: "approved" });
    expect(await approvedLines(again.approvalId)).toBe(1);

    // two more live hosts, each approved by a person: the default cap of five is full (three from the set)
    for (const [host, ref] of [["www.example.org", "ppdevitem00000000000000004"], ["www.example.edu", "ppdevitem00000000000000008"]] as const) {
      const single = await singleRequest(host, ref);
      const p = await browser("requestApproval", single);
      expect(p).toMatchObject({ status: "pending" });
      expect(await approveOnSite(u, p.approvalId)).toBe(200);
      const g = (await browser("redeemGrant", redeemOf(single))).grantId as string;
      const { entries: _e, ...rest } = setArgs(g);
      expect(await verifySingle({ ...rest, target: { kind: "host", value: host }, ref })).toEqual(VERIFIED);
    }

    // a second set of two new hosts, auto-approved by its own row: refused at verify with the cap code and a retry-after
    const more: SiteReleaseEntry[] = [
      { host: "example.net", ref: "ppdevitem00000000000000006" },
      { host: "login.example.net", ref: "ppdevitem00000000000000007" },
    ];
    const rowB = await storeRow(u.userId, setMatcher(more, "example.net"));
    const moreReq = await setRequest(more, "example.net");
    const morePending = await browser("requestApproval", moreReq);
    expect(morePending).toMatchObject({ status: "pending", notified: 0 });
    expect(await browser("getApproval", { caller: SET_CALLER, approvalId: morePending.approvalId })).toMatchObject({ status: "approved" });
    expect(await approvedLines(morePending.approvalId)).toBe(1);
    const moreGrant = (await browser("redeemGrant", redeemOf(moreReq))).grantId as string;
    expect(await rowsOf(u, `SELECT mode FROM "grant" WHERE grantId = ?`, moreGrant)).toEqual([{ mode: "once" }]);
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    let over: Envelope;
    try {
      over = await verifySet(setArgs(moreGrant, more, "example.net"));
    } finally {
      spy.mockRestore();
    }
    expect(over).toEqual({ ok: true, value: { ok: false, code: "too_many_live_hosts", retryAfterSeconds: expect.any(Number) } });
    expect((over as { value: { retryAfterSeconds: number } }).value.retryAfterSeconds).toBeGreaterThanOrEqual(1);
    const audit = lines.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
    expect(audit.map((l) => [l.event, l.code])).toEqual([["verifier.refused", "live_hosts"]]);
    expect(await rowsOf(u, `SELECT grantId FROM "grant" WHERE grantId = ? AND releasedAt IS NOT NULL`, moreGrant)).toEqual([]);

    // one use per request: row A decided two sets of three hosts, row B one set of two
    const uses = await rowsOf(u, "SELECT standingId, uses FROM standing ORDER BY createdAt, standingId");
    expect(Object.fromEntries(uses.map((r) => [r.standingId, r.uses]))).toEqual({ [rowA]: 2, [rowB]: 1 });
  });
});


// ---------------------------------------------------------------------------
// #77: standing rows and `pp run --no-masking` through the real Worker

import { canonicalSpec, parseStoredSpec } from "../../src/standing/spec";
import type { TenantPolicy } from "../../src/tenant/policy";
import { lp, sha256Hex } from "../../src/util/lp";

describe("standing approvals and unmasked output through the real Worker (#77)", () => {
  const net = useFakeNet();
  const DEVICE_MATCHER = (deviceId: string, masking?: "off") => ({
    callerKind: "device",
    deviceId,
    cwd: { eq: "/home/owner/project" },
    program: { eq: "/usr/local/bin/wrangler" },
    requestLine: { re: "wrangler deploy" },
    env: ENV,
    passEnv: [],
    conditions: [],
    ...(masking !== undefined ? { masking } : {}),
  });

  /** Standing on (devices from tpm) and device.noMasking listing `entries` from tpm. */
  async function policy(entries: string[]): Promise<void> {
    const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
    await acmeTenant().setPolicy(
      { ...p, standing: { ...p.standing, enabled: true, minNotify: "history", minAssurance: "tpm" }, device: { ...p.device, noMasking: { entries, minAssurance: "tpm" } } } as TenantPolicy,
      "integration-test",
    );
  }

  async function aliceWithDevice(subject: string): Promise<{ alice: Enrolled; key: Key }> {
    const alice = await enrolThroughSite({ subject, email: `${subject}@example.test` });
    await subscribeThroughSite(alice.tok);
    const key = await newKey();
    await enrolDevice(alice, key);
    return { alice, key };
  }

  const usesOf = (u: Enrolled, standingId: string): Promise<number> => rowsOf(u, "SELECT uses FROM standing WHERE standingId = ?", standingId).then((r) => r[0]!.uses as number);
  const stateOf = async (key: Key, approvalId: unknown) => (await device(key, "/device/v1/approvals/get", { approvalId, waitMs: 0 })).body.status;

  it("a configured masked row does not decide an unmasked request (pending, a push)", async () => {
    await policy(["cf-prod"]);
    const { alice, key } = await aliceWithDevice("sub-nm-s1");
    const row = await storeRow(alice.userId, DEVICE_MATCHER(key.deviceId));
    const pushes = net.pushes.length;
    const created = await device(key, "/device/v1/approvals", await approvalsBody(key, "off"));
    expect(created).toMatchObject({ status: 200, body: { status: "pending", notified: 1 } });
    expect(net.pushes.length).toBe(pushes + 1);
    expect(await stateOf(key, created.body.approvalId)).toBe("pending");
    expect(await usesOf(alice, row)).toBe(0);
    // control: the masked request is decided by it
    const masked = await device(key, "/device/v1/approvals", await approvalsBody(key));
    expect(masked).toMatchObject({ status: 200, body: { status: "pending", notified: 0 } });
    expect(await stateOf(key, masked.body.approvalId)).toBe("approved");
    expect(await usesOf(alice, row)).toBe(1);
  });

  it("a configured off row decides the unmasked request and not the masked one", async () => {
    await policy(["cf-prod"]);
    const { alice, key } = await aliceWithDevice("sub-nm-s2");
    const row = await storeRow(alice.userId, DEVICE_MATCHER(key.deviceId, "off"));
    const pushes = net.pushes.length;
    const unmasked = await device(key, "/device/v1/approvals", await approvalsBody(key, "off"));
    expect(unmasked).toMatchObject({ status: 200, body: { status: "pending", notified: 0 } });
    expect(net.pushes.length).toBe(pushes);
    expect(await stateOf(key, unmasked.body.approvalId)).toBe("approved");
    expect(await usesOf(alice, row)).toBe(1);
    const masked = await device(key, "/device/v1/approvals", await approvalsBody(key));
    expect(masked).toMatchObject({ status: 200, body: { status: "pending", notified: 1 } });
    expect(net.pushes.length).toBe(pushes + 1);
    expect(await stateOf(key, masked.body.approvalId)).toBe("pending");
    expect(await usesOf(alice, row)).toBe(1);
  });

  it("a row stored before this change (spec JSON from the pinned S2 vector, inserted raw) still validates, keeps its specDigest, and decides only masked requests", async () => {
    // the S2 known-answer device spec (test/standing/spec.test.ts), as a template over the matcher values
    const literal = (deviceId: string, cwd: string, program: string, requestLine: string, env: { field: string; name: string; ref: string }) =>
      `{"kind":"configured","life":{"days":7},"limits":{"notify":"push","usesPerHour":10},"matcher":{"callerKind":"device","conditions":[],"cwd":{"eq":"${cwd}"},"deviceId":"${deviceId}","env":[{"field":"${env.field}","name":"${env.name}","ref":"${env.ref}"}],"passEnv":[],"program":{"eq":"${program}"},"requestLine":{"eq":"${requestLine}"}}}`;
    const digestOf = (text: string) => sha256Hex(lp("papers-please-standing-spec-v1"), lp(text));
    // the template with S2's values is the pinned vector
    expect(await digestOf(literal(`ppd_${"A".repeat(43)}`, "/home/v/repo", "/usr/local/bin/wrangler", "wrangler deploy", { field: "password", name: "CLOUDFLARE_API_TOKEN", ref: "cf-token" }))).toBe(
      "5142d5000fdc607c25d521c04423d0c3756f60ecf90ae2ae07f1bdbb689ccd4f",
    );
    await policy(["cf-prod"]);
    const { alice, key } = await aliceWithDevice("sub-nm-s3");
    const old = literal(key.deviceId, "/home/owner/project", "/usr/local/bin/wrangler", "wrangler deploy", { field: "credential", name: "CLOUDFLARE_API_TOKEN", ref: "cf-prod" });
    const oldDigest = await digestOf(old);
    // stored raw over a fresh row: the bytes an older build wrote
    const row = await storeRow(alice.userId, DEVICE_MATCHER(key.deviceId));
    await rowsOf(alice, "UPDATE standing SET spec = ?, specDigest = ? WHERE standingId = ?", old, oldDigest, row);
    const parsed = parseStoredSpec(JSON.parse(old));
    expect(canonicalSpec(parsed)).toBe(old);
    expect(await specDigest(parsed)).toBe(oldDigest);
    expect(Object.hasOwn(parsed.matcher, "masking")).toBe(false);
    // decides the masked request only
    const unmasked = await device(key, "/device/v1/approvals", await approvalsBody(key, "off"));
    expect(unmasked).toMatchObject({ status: 200, body: { status: "pending", notified: 1 } });
    expect(await stateOf(key, unmasked.body.approvalId)).toBe("pending");
    expect(await usesOf(alice, row)).toBe(0);
    const masked = await device(key, "/device/v1/approvals", await approvalsBody(key));
    expect(masked).toMatchObject({ status: 200, body: { status: "pending", notified: 0 } });
    expect(await stateOf(key, masked.body.approvalId)).toBe("approved");
    expect(await usesOf(alice, row)).toBe(1);
    // still the stored bytes and digest
    expect(await rowsOf(alice, "SELECT spec, specDigest FROM standing WHERE standingId = ?", row)).toEqual([{ spec: old, specDigest: oldDigest }]);
  });

  it("an off row does not decide when policy no longer lists the entry (refused before standing, no use counted)", async () => {
    await policy(["cf-prod"]);
    const { alice, key } = await aliceWithDevice("sub-nm-s4");
    const row = await storeRow(alice.userId, DEVICE_MATCHER(key.deviceId, "off"));
    for (const entries of [[], ["cf-other"]]) {
      await policy(entries);
      const pushes = net.pushes.length;
      expect(await device(key, "/device/v1/approvals", await approvalsBody(key, "off"))).toEqual({ status: 200, body: { status: "refused", code: "policy" } });
      expect(net.pushes.length).toBe(pushes);
      expect(await usesOf(alice, row)).toBe(0);
      expect(await rowsOf(alice, "SELECT COUNT(*) AS n FROM approval")).toEqual([{ n: 0 }]);
    }
    // control: listed again, the row decides
    await policy(["*"]);
    const ok = await device(key, "/device/v1/approvals", await approvalsBody(key, "off"));
    expect(await stateOf(key, ok.body.approvalId)).toBe("approved");
    expect(await usesOf(alice, row)).toBe(1);
  });
});

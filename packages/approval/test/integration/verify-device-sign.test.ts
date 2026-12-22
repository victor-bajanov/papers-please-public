// SPDX-License-Identifier: BUSL-1.1
/**
 * pp ssh-agent build P9 (SB21, SB22; card D13, D14): `verifyDeviceSign` and
 * the sign path of `checkDeviceRequest` through the real entry module's
 * `GrantVerifierApi` entrypoint, reached by a stub vault over a real service
 * binding with props (contract 3, as the signing vault; and 2). The approval
 * is created through the real device API (`approvals/sign`) and approved on
 * the approval page with the soft passkey; the stub vault then forwards a
 * signed `POST /device/v1/sign` as the vault would.
 */
import { createExecutionContext, env, runInDurableObject, SELF } from "cloudflare:test";
import { b64Encode, b64urlEncode, contentDigestOf, deviceIdOf, P256_ORDER, signatureBase, signatureParams, utf8, type VerifyDeviceReleaseArgs } from "@papers-please/contract";
import { describe, expect, it, vi } from "vitest";
import { userStub } from "../../src/naming";
import { DEFAULT_POLICY, type TenantPolicy } from "../../src/tenant/policy";
import { deviceSignDepsOf, GrantVerifierApi } from "../../src/rpc/verifier-api";
import { approverRefOf } from "../../src/user/approver-ref";
import { userObject } from "../../src/user/user-do";
import { digestOf, loginWire, signBody } from "../support/ssh-sign";
import { ACME_HOST, ACME_ORIGIN, acmeTenant, attr, enrolThroughSite, site, subscribeThroughSite, useFakeNet, type Enrolled } from "./support";

type Envelope = { ok: true; value: any } | { ok: false; error: string };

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

/** The three signature headers of a device request (PROTOCOL §9.1), low-S. */
async function sign(key: Key, path: string, body: string): Promise<{ contentDigest: string; signatureInput: string; signature: string }> {
  const contentDigest = await contentDigestOf(utf8(body));
  const params = signatureParams(Math.floor(Date.now() / 1000), b64urlEncode(crypto.getRandomValues(new Uint8Array(16))), key.deviceId);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, utf8(signatureBase("POST", ACME_HOST, path, contentDigest, params))));
  let s = 0n;
  for (const x of raw.subarray(32)) s = (s << 8n) | BigInt(x);
  if (s > (P256_ORDER - 1n) / 2n) s = P256_ORDER - s;
  for (let i = 63; i >= 32; i--) {
    raw[i] = Number(s & 0xffn);
    s >>= 8n;
  }
  return { contentDigest, signatureInput: `pp=${params}`, signature: `pp=:${b64Encode(raw)}:` };
}

let ip = 0;
async function device(key: Key, path: string, body: unknown): Promise<{ status: number; body: Record<string, unknown> }> {
  const text = JSON.stringify(body);
  const h = await sign(key, path, text);
  const headers = new Headers({
    "content-type": "application/json",
    "cf-connecting-ip": `203.0.113.${(ip++ % 250) + 1}`,
    "content-digest": h.contentDigest,
    "signature-input": h.signatureInput,
    signature: h.signature,
  });
  const res = await SELF.fetch(`https://${ACME_HOST}${path}`, { method: "POST", headers, body: text });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** A `POST /device/v1/sign` (or another path) as the vault forwards it. */
async function forwarded(key: Key, text: string, path = "/device/v1/sign"): Promise<VerifyDeviceReleaseArgs> {
  return { host: ACME_HOST, method: "POST", rawPath: path, query: "", ...(await sign(key, path, text)), body: b64urlEncode(utf8(text)), clientAddress: `198.51.100.${(ip++ % 250) + 1}` };
}

async function post(binding: string, path: string, body: unknown): Promise<Envelope> {
  const res = await (env as unknown as Record<string, Fetcher>)[binding]!.fetch(`https://stub${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return (await res.json()) as Envelope;
}

const verifySign = (vault: string, args: unknown) => post(vault, "/verify-sign", { args });
const call = (vault: string, method: string, args: unknown) => post(vault, "/call", { method, args });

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

async function ownerWithDevice(subject: string): Promise<{ owner: Enrolled; key: Key }> {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  await acmeTenant().setPolicy({ ...p, sign: { ...p.sign, enabled: true, minAssurance: "tpm" } } as TenantPolicy, "integration-test");
  const owner = await enrolThroughSite({ subject, email: `${subject}@example.test` });
  await subscribeThroughSite(owner.tok);
  const key = await newKey();
  await enrolDevice(owner, key);
  return { owner, key };
}

/** Opens /r/<id>, runs begin, asserts with the soft passkey, and posts approve. */
async function approveOnSite(u: Enrolled, approvalId: string): Promise<Response> {
  const html = await (await site(`/r/${approvalId}`, { token: u.tok })).text();
  const begin = await site(`/r/${approvalId}/begin`, { method: "POST", token: u.tok, json: { csrf: attr(html, "csrf-begin") } });
  expect(begin.status).toBe(200);
  const b = (await begin.json()) as { nonce: string; options: { challenge: string } };
  const response = await u.auth.assert({ challenge: b.options.challenge, origin: ACME_ORIGIN, uv: true });
  return site(`/r/${approvalId}/approve`, { method: "POST", token: u.tok, json: { csrf: attr(html, "csrf-approve"), nonce: b.nonce, response } });
}

/** A login approval asked through `approvals/sign` and approved on the page; the `sign` body text. */
async function approvedLogin(owner: Enrolled, key: Key, o: Parameters<typeof loginWire>[0] = {}) {
  const { wire } = await loginWire(o);
  const body = await signBody(key.deviceId, wire);
  const created = await device(key, "/device/v1/approvals/sign", body);
  expect(created).toMatchObject({ status: 200, body: { status: "pending" } });
  const approvalId = created.body.approvalId as string;
  expect((await approveOnSite(owner, approvalId)).status).toBe(200);
  expect(await device(key, "/device/v1/approvals/get", { approvalId, waitMs: 0 })).toMatchObject({ status: 200, body: { status: "approved" } });
  return { approvalId, requestDigest: body.requestDigest, wire, text: JSON.stringify({ approvalId, requestDigest: body.requestDigest, sign: wire }) };
}

function grantMarks(userId: string): Promise<{ consumedAt: number | null }[]> {
  return runInDurableObject(userStub(env as never, "acme", userId), async (_o, ctx) => ctx.storage.sql.exec<{ consumedAt: number | null }>(`SELECT consumedAt FROM "grant"`).toArray());
}

describe("verifyDeviceSign over a real service binding (SB21, SB22)", () => {
  useFakeNet();

  it("a contract-3 vault: checkDeviceRequest passes the sign request, verifyDeviceSign answers the approval's facts once; again: no_grant", async () => {
    const { owner, key } = await ownerWithDevice("sub-vsign-1");
    const a = await approvedLogin(owner, key, { entryVersion: "v2" });
    const args = await forwarded(key, a.text);
    expect(await call("STUB_VAULT_SIGN", "checkDeviceRequest", args)).toEqual({ ok: true, value: { ok: true } });
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    let first: Envelope;
    try {
      first = await verifySign("STUB_VAULT_SIGN", args);
    } finally {
      spy.mockRestore();
    }
    expect(first).toEqual({
      ok: true,
      value: {
        ok: true,
        tenant: "acme",
        deviceId: key.deviceId,
        approvalId: a.approvalId,
        requestDigest: a.requestDigest,
        approverRef: await approverRefOf("acme", owner.userId),
        entryRef: "ssh-key-ref",
        entryVersion: "v2",
        publicKey: a.wire.publicKey,
        algorithm: "ssh-ed25519",
        purpose: "login",
      },
    });
    // the redeem line names the vault as verifier; no request text reaches a line
    expect(lines.filter((l) => l.includes('"grant.redeemed"'))).toHaveLength(1);
    expect(lines.join("\n")).not.toContain("git-user-marker");
    expect(lines.join("\n")).not.toContain("ssh-key-ref");
    expect((await grantMarks(owner.userId)).map((g) => g.consumedAt !== null)).toEqual([true]);
    expect(await verifySign("STUB_VAULT_SIGN", await forwarded(key, a.text))).toEqual({ ok: true, value: { ok: false, code: "no_grant" } });
    expect(await verifySign("STUB_VAULT_SIGN", args)).toEqual({ ok: true, value: { ok: false, http: 401, reason: "invalid_signature" } });
  });

  it("a contract-2 vault is accepted too; a body whose digest is not its own spends no grant", async () => {
    const { owner, key } = await ownerWithDevice("sub-vsign-2");
    const a = await approvedLogin(owner, key);
    const bad = JSON.stringify({ approvalId: a.approvalId, requestDigest: "0".repeat(64), sign: a.wire });
    expect(await verifySign("STUB_VAULT", await forwarded(key, bad))).toEqual({ ok: true, value: { ok: false, code: "no_grant" } });
    const { wire: other } = await loginWire({ user: "another-user" });
    const swapped = JSON.stringify({ approvalId: a.approvalId, requestDigest: a.requestDigest, sign: other });
    expect(await verifySign("STUB_VAULT", await forwarded(key, swapped))).toEqual({ ok: true, value: { ok: false, code: "no_grant" } });
    const theirs = JSON.stringify({ approvalId: a.approvalId, requestDigest: await digestOf(key.deviceId, other), sign: other });
    expect(await verifySign("STUB_VAULT", await forwarded(key, theirs))).toEqual({ ok: true, value: { ok: false, code: "no_grant" } });
    expect((await grantMarks(owner.userId)).map((g) => g.consumedAt)).toEqual([null]);
    expect(await verifySign("STUB_VAULT", await forwarded(key, a.text))).toMatchObject({ ok: true, value: { ok: true, approvalId: a.approvalId } });
  });

  it("the sign target is 404 to verifyDeviceRelease and the release target 404 to verifyDeviceSign; a sign grant is never spent as a release", async () => {
    const { owner, key } = await ownerWithDevice("sub-vsign-3");
    const a = await approvedLogin(owner, key);
    expect(await post("STUB_VAULT_SIGN", "/verify-device", { args: await forwarded(key, a.text) })).toEqual({ ok: true, value: { ok: false, http: 404 } });
    expect(await verifySign("STUB_VAULT_SIGN", await forwarded(key, a.text, "/device/v1/release"))).toEqual({ ok: true, value: { ok: false, http: 404 } });
    const release = JSON.stringify({ approvalId: a.approvalId, requestDigest: a.requestDigest, recipientKey: (await newKey()).publicKey });
    expect(await post("STUB_VAULT_SIGN", "/verify-device", { args: await forwarded(key, release, "/device/v1/release") })).toEqual({ ok: true, value: { ok: false, code: "no_grant" } });
    expect((await grantMarks(owner.userId)).map((g) => g.consumedAt)).toEqual([null]);
  });

  it("after a consumed sign grant, noteSignKeyLabel over the real entrypoint stores the title and the next approvals/sign for that key shows it", async () => {
    const { owner, key } = await ownerWithDevice("sub-vsign-title-1");
    const title = "SSH Proxymoxy root key pair title-marker";
    const a = await approvedLogin(owner, key);
    const note = { tenant: "acme", deviceId: key.deviceId, approvalId: a.approvalId, label: title };
    // before the signature: refused, nothing stored
    expect(await call("STUB_VAULT_SIGN", "noteSignKeyLabel", note)).toEqual({ ok: true, value: { ok: false } });
    expect(await verifySign("STUB_VAULT_SIGN", await forwarded(key, a.text))).toMatchObject({ ok: true, value: { ok: true } });
    const lines: string[] = [];
    let titled = { approvalId: "", text: "" };
    const spy = vi.spyOn(console, "log").mockImplementation((...l: unknown[]) => void lines.push(l.map(String).join(" ")));
    try {
      expect(await call("STUB_VAULT_SIGN", "noteSignKeyLabel", note)).toEqual({ ok: true, value: { ok: true } });
      // the next request for that key shows it in the Display's key fact and signRequest.keyLabel; never in the action
      const { wire } = await loginWire({ user: "second-user" });
      const body = await signBody(key.deviceId, wire);
      const created = await device(key, "/device/v1/approvals/sign", body);
      titled = { approvalId: created.body.approvalId as string, text: JSON.stringify({ approvalId: created.body.approvalId, requestDigest: body.requestDigest, sign: wire }) };
      expect(created).toMatchObject({ status: 200, body: { status: "pending" } });
      expect(JSON.stringify(created.body)).not.toContain("title-marker");
      const row = await runInDurableObject(userStub(env as never, "acme", owner.userId), async (_o, ctx) =>
        ctx.storage.sql.exec<{ display: string; signRequest: string; action: string }>("SELECT display, signRequest, action FROM approval WHERE approvalId = ?", created.body.approvalId as string).one(),
      );
      expect((JSON.parse(row.display) as { facts: Record<string, string> }).facts.key).toMatch(new RegExp(`^SHA256:[A-Za-z0-9+/]{43} \\(Ed25519\\), vault title '${title}'$`));
      expect((JSON.parse(row.signRequest) as { keyLabel?: string }).keyLabel).toBe(title);
      expect(row.action).not.toContain("title-marker");
    } finally {
      spy.mockRestore();
    }
    // never in any log line
    expect(lines.join("\n")).not.toContain("title-marker");
    // the titled approval is approved and signed as an untitled one is (the title never reaches a decision), once
    expect((await approveOnSite(owner, titled.approvalId)).status).toBe(200);
    expect(await device(key, "/device/v1/approvals/get", { approvalId: titled.approvalId, waitMs: 0 })).toMatchObject({ status: 200, body: { status: "approved" } });
    expect(await verifySign("STUB_VAULT_SIGN", await forwarded(key, titled.text))).toMatchObject({ ok: true, value: { ok: true, approvalId: titled.approvalId } });
    const consumed = await runInDurableObject(userStub(env as never, "acme", owner.userId), async (_o, ctx) =>
      ctx.storage.sql.exec<{ consumedAt: number | null }>('SELECT consumedAt FROM "grant" WHERE approvalId = ?', titled.approvalId).one().consumedAt,
    );
    expect(consumed).not.toBeNull();
    // a note after that signature replaces the stored title for the same (ref, fingerprint)
    expect(await call("STUB_VAULT_SIGN", "noteSignKeyLabel", { ...note, approvalId: titled.approvalId, label: "Renamed title-marker" })).toEqual({ ok: true, value: { ok: true } });
    const stored = await runInDurableObject(userStub(env as never, "acme", owner.userId), async (_o, ctx) => ctx.storage.sql.exec("SELECT label FROM sign_key_label").toArray());
    expect(stored).toEqual([{ label: "Renamed title-marker" }]);
  });

  it("noteSignKeyLabel from a vault deployment not in VERIFIERS is refused", async () => {
    const { owner, key } = await ownerWithDevice("sub-vsign-title-2");
    const a = await approvedLogin(owner, key);
    expect(await verifySign("STUB_VAULT_SIGN", await forwarded(key, a.text))).toMatchObject({ ok: true, value: { ok: true } });
    const note = { tenant: "acme", deviceId: key.deviceId, approvalId: a.approvalId, label: "Ghost title-marker" };
    expect(await call("STUB_VAULT_GHOST", "noteSignKeyLabel", note)).toEqual({ ok: false, error: "papers-please: registry_mismatch" });
    expect(await call("STUB_VAULT_OLD", "noteSignKeyLabel", note)).toEqual({ ok: false, error: "papers-please: contract_mismatch" });
    // in VERIFIERS but serving beta, not acme
    expect(await call("STUB_VAULT_BETA", "noteSignKeyLabel", note)).toEqual({ ok: true, value: { ok: false } });
    const rows = await runInDurableObject(userStub(env as never, "acme", owner.userId), async (_o, ctx) =>
      ctx.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'sign_key_label'").toArray().length === 0 ? [] : ctx.storage.sql.exec("SELECT * FROM sign_key_label").toArray(),
    );
    expect(rows).toEqual([]);
  });

  it("props: a ghost or old vault throws, beta does not serve acme; the entrypoint's sign ports are the pre-check's and deviceSign only", async () => {
    const unsigned = { host: ACME_HOST, method: "POST", rawPath: "/device/v1/sign", query: "", body: "e30", clientAddress: "192.0.2.80" };
    expect(await verifySign("STUB_VAULT_SIGN", unsigned)).toEqual({ ok: true, value: { ok: false, http: 401, reason: "invalid_signature" } });
    expect(await verifySign("STUB_VAULT_BETA", unsigned)).toEqual({ ok: true, value: { ok: false, code: "no_grant" } });
    expect(await verifySign("STUB_VAULT_GHOST", unsigned)).toEqual({ ok: false, error: "papers-please: registry_mismatch" });
    expect(await verifySign("STUB_VAULT_OLD", unsigned)).toEqual({ ok: false, error: "papers-please: contract_mismatch" });
    expect(Object.keys(deviceSignDepsOf(env as never)).sort()).toEqual(["deviceTenantDo", "env", "now", "signUserDo"]);
    const bad = new GrantVerifierApi(createExecutionContext() as never, { ...(env as object), VERIFIERS: "{" } as never);
    (bad as unknown as { ctx: { props: unknown } }).ctx.props = { contract: 3, deployment: "vault-test" };
    await expect(bad.verifyDeviceSign(unsigned)).rejects.toThrow("papers-please: unavailable");
  });
});

// SPDX-License-Identifier: BUSL-1.1
/**
 * GrantVerifierApi over real service bindings with `props` (Q28, Q41 item 3,
 * §9.1). The first test is the props gate (P1 Q6): if `props` did not reach
 * the entrypoint, P3-03 stops and escalates.
 */
import { createExecutionContext, env, runInDurableObject } from "cloudflare:test";
import { RELEASE_FEATURE } from "@papers-please/contract";
import { describe, expect, it, vi } from "vitest";
import { userStub } from "../../src/naming";
import { deviceCheckDepsOf, GrantVerifierApi } from "../../src/rpc/verifier-api";
import { approverRefOf } from "../../src/user/approver-ref";
import { request } from "../rpc/support";
import { ACME_HOST, ACME_ORIGIN, attr, enrolThroughSite, linkThroughSite, site, subscribeThroughSite, useFakeNet, type Enrolled } from "./support";

type Envelope = { ok: true; value: any } | { ok: false; error: string };
type Vault = "STUB_VAULT" | "STUB_VAULT_BETA" | "STUB_VAULT_GHOST" | "STUB_VAULT_OLD";

const PRINCIPAL = "vault-user@example.com";
const SESSION = "0123456789abcdef";
const CAPABILITY = "stub-consumer:release";
const TARGET = { kind: "host", value: "release-check.example.com" };
const REF = "ppdevitem00000000000000001";
const UNKNOWN_GRANT = "ZZZZZZZZZZZZZZZZZZZZZZ";

function bindings(): Record<string, Fetcher> {
  return env as unknown as Record<string, Fetcher>;
}

async function post(binding: string, path: string, body: unknown): Promise<Envelope> {
  const res = await bindings()[binding]!.fetch(`https://stub${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return (await res.json()) as Envelope;
}

/** A ProviderApi call through the release-capable stub caller. */
async function browser(method: string, args?: unknown): Promise<any> {
  const r = await post("STUB_BROWSER", "/call", { method, args });
  if (!r.ok) throw new Error(`STUB_BROWSER ${method}: ${r.error}`);
  return r.value;
}

const verify = (vault: Vault, args: unknown) => post(vault, "/verify", { args });

/** The linked user's approverRef, as the vault's scope entry pins it (P3-14); set by `linkedUser`. */
let pin = "";

function verifyArgs(grantId: string, o: Record<string, unknown> = {}) {
  return {
    tenant: "acme",
    deployment: "browser-test",
    principal: PRINCIPAL,
    sessionRef: SESSION,
    grantId,
    capability: CAPABILITY,
    target: TARGET,
    ref: REF,
    approverRef: pin,
    ...o,
  };
}

/** Enrols a user, subscribes it to push and links PRINCIPAL for browser-test through /link. */
async function linkedUser(): Promise<Enrolled> {
  const u = await enrolThroughSite({ subject: "sub-vault-user", email: "vault-user@example.test" });
  await subscribeThroughSite(u.tok);
  const first = await browser("requestApproval", await request({ principal: PRINCIPAL }));
  expect(first.status).toBe("link_required");
  expect((await linkThroughSite(u, first.userCode)).status).toBe(200);
  pin = await approverRefOf("acme", u.userId);
  return u;
}

/** Opens /r/<id>, runs begin, signs, and posts approve. */
async function approveOnSite(u: Enrolled, approvalId: string): Promise<Response> {
  const html = await (await site(`/r/${approvalId}`, { token: u.tok })).text();
  const begin = await site(`/r/${approvalId}/begin`, { method: "POST", token: u.tok, json: { csrf: attr(html, "csrf-begin") } });
  expect(begin.status).toBe(200);
  const b = (await begin.json()) as { nonce: string; options: { challenge: string } };
  const response = await u.auth.assert({ challenge: b.options.challenge, origin: ACME_ORIGIN, uv: true });
  return site(`/r/${approvalId}/approve`, { method: "POST", token: u.tok, json: { csrf: attr(html, "csrf-approve"), nonce: b.nonce, response } });
}

describe("GrantVerifierApi over a real service binding", () => {
  useFakeNet();

  it("STUB_VAULT's props reach GrantVerifierApi", async () => {
    // Props arrived: an unknown grant is refused as { ok: false } (VERIFIERS check passed), not a registry error.
    expect(await verify("STUB_VAULT", verifyArgs(UNKNOWN_GRANT))).toEqual({ ok: true, value: { ok: false } });
    // and the same call from a verifier that does not serve acme is refused at the tenant step, without throwing
    expect(await verify("STUB_VAULT_BETA", verifyArgs(UNKNOWN_GRANT))).toEqual({ ok: true, value: { ok: false } });
  });

  it("end to end: STUB_BROWSER requests with release → approve on site → redeemGrant → STUB_VAULT verify ok → second verify ok:false", async () => {
    expect((await browser("hello")).features).toContain(RELEASE_FEATURE);
    const u = await linkedUser();
    const req = await request({ principal: PRINCIPAL, capability: CAPABILITY, target: TARGET, release: { ref: REF } });
    const pending = await browser("requestApproval", req);
    expect(pending).toMatchObject({ status: "pending" });
    expect((await approveOnSite(u, pending.approvalId)).status).toBe(200);

    // before redeem, the real approved once grant does not verify (Q29: consumedAt must be set; review L1)
    const rows = await runInDurableObject(userStub(env as never, "acme", u.userId), async (_o, ctx) =>
      ctx.storage.sql.exec<{ grantId: string; consumedAt: number | null }>(`SELECT grantId, consumedAt FROM "grant"`).toArray(),
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]!.consumedAt).toBeNull();
    const approvedGrantId = rows[0]!.grantId;
    expect(await verify("STUB_VAULT", verifyArgs(approvedGrantId))).toEqual({ ok: true, value: { ok: false } });

    const redeemed = await browser("redeemGrant", {
      caller: { principal: PRINCIPAL, sessionRef: SESSION },
      capability: CAPABILITY,
      target: TARGET,
      requestDigest: req.requestDigest,
      displayDigest: req.displayDigest,
    });
    expect(redeemed).toMatchObject({ ok: true, mode: "once", grantId: approvedGrantId });

    // another verifier (vault-beta serves beta only) or another entry does not verify it, and burns nothing
    expect(await verify("STUB_VAULT_BETA", verifyArgs(redeemed.grantId))).toEqual({ ok: true, value: { ok: false } });
    expect(await verify("STUB_VAULT", verifyArgs(redeemed.grantId, { ref: "ppdevitem00000000000000002" }))).toEqual({ ok: true, value: { ok: false } });
    // P3-14: a pin of anyone else (the scope entry was provisioned for another user) does not verify it either
    expect(await verify("STUB_VAULT", verifyArgs(redeemed.grantId, { approverRef: await approverRefOf("acme", "ZZZZZZZZZZZZZZZZZZZZZZ") }))).toEqual({ ok: true, value: { ok: false } });

    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    let first: Envelope;
    let second: Envelope;
    try {
      first = await verify("STUB_VAULT", verifyArgs(redeemed.grantId, { verifier: "vault-beta", userId: u.userId }));
      second = await verify("STUB_VAULT", verifyArgs(redeemed.grantId));
    } finally {
      spy.mockRestore();
    }
    expect(first).toEqual({ ok: true, value: { ok: true, leaseSeconds: 15, expiresAt: expect.any(String) } });
    expect(Date.parse((first as { value: { expiresAt: string } }).value.expiresAt)).toBeGreaterThan(Date.now());
    expect(second).toEqual({ ok: true, value: { ok: false } });
    const verified = lines.filter((l) => l.includes('"grant.verified-for-release"')).map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
    expect(verified).toEqual([expect.objectContaining({ verifier: "vault-test", caller: "browser-test" })]);
    expect(lines.join("\n")).not.toContain(PRINCIPAL);
    expect(lines.join("\n")).not.toContain(REF);
  });

  it("STUB_VAULT's props reach verifyDeviceRelease", async () => {
    const unsigned = {
      host: ACME_HOST,
      method: "POST",
      rawPath: "/device/v1/release",
      query: "",
      body: "e30",
      clientAddress: "192.0.2.77",
    };
    // Props arrived: vault-test serves acme, so the request reaches the signature step and fails there (no headers)
    expect(await post("STUB_VAULT", "/verify-device", { args: unsigned })).toEqual({ ok: true, value: { ok: false, http: 401, reason: "invalid_signature" } });
    // vault-beta does not serve acme: no_grant, without throwing
    expect(await post("STUB_VAULT_BETA", "/verify-device", { args: unsigned })).toEqual({ ok: true, value: { ok: false, code: "no_grant" } });
    // smuggled members never select another tenant or verifier
    expect(await post("STUB_VAULT_BETA", "/verify-device", { args: { ...unsigned, tenant: "acme", verifier: "vault-test" } })).toEqual({
      ok: true,
      value: { ok: false, code: "no_grant" },
    });
    // a ghost or old props never verify anything
    expect(await post("STUB_VAULT_GHOST", "/verify-device", { args: unsigned })).toEqual({ ok: false, error: "papers-please: registry_mismatch" });
    expect(await post("STUB_VAULT_OLD", "/verify-device", { args: unsigned })).toEqual({ ok: false, error: "papers-please: contract_mismatch" });
  });

  it("STUB_VAULT_GHOST and STUB_VAULT_OLD throw on every call", async () => {
    for (let i = 0; i < 2; i++) {
      expect(await verify("STUB_VAULT_GHOST", verifyArgs(UNKNOWN_GRANT))).toEqual({ ok: false, error: "papers-please: registry_mismatch" });
      expect(await verify("STUB_VAULT_OLD", verifyArgs(UNKNOWN_GRANT))).toEqual({ ok: false, error: "papers-please: contract_mismatch" });
      expect(await verify("STUB_VAULT_GHOST", null)).toEqual({ ok: false, error: "papers-please: registry_mismatch" });
    }
  });

  it("STUB_VAULT's props reach checkDeviceRequest, which refuses as verifyDeviceRelease does before the owner (VB-23)", async () => {
    const unsigned = {
      host: ACME_HOST,
      method: "POST",
      rawPath: "/device/v1/release",
      query: "",
      body: "e30",
      clientAddress: "192.0.2.78",
    };
    const check = (vault: Vault, args: unknown) => post(vault, "/call", { method: "checkDeviceRequest", args });
    expect(await check("STUB_VAULT", unsigned)).toEqual({ ok: true, value: { ok: false, http: 401, reason: "invalid_signature" } });
    expect(await check("STUB_VAULT", unsigned)).toEqual(await post("STUB_VAULT", "/verify-device", { args: unsigned }));
    expect(await check("STUB_VAULT_BETA", unsigned)).toEqual({ ok: true, value: { ok: false, code: "no_grant" } });
    expect(await check("STUB_VAULT_BETA", { ...unsigned, tenant: "acme", verifier: "vault-test" })).toEqual({ ok: true, value: { ok: false, code: "no_grant" } });
    expect(await check("STUB_VAULT_GHOST", unsigned)).toEqual({ ok: false, error: "papers-please: registry_mismatch" });
    expect(await check("STUB_VAULT_OLD", unsigned)).toEqual({ ok: false, error: "papers-please: contract_mismatch" });
  });

  it("checkDeviceRequest refuses unavailable on an unusable config (G2), and the entrypoint gives its logic no user object port (VB-23)", async () => {
    const bad = new GrantVerifierApi(createExecutionContext() as never, { ...(env as object), VERIFIERS: "{" } as never);
    (bad as unknown as { ctx: { props: unknown } }).ctx.props = { contract: 2, deployment: "vault-test" };
    await expect(bad.checkDeviceRequest({ host: ACME_HOST, method: "POST", rawPath: "/device/v1/release", query: "", body: "e30", clientAddress: "192.0.2.79" })).rejects.toThrow(
      "papers-please: unavailable",
    );
    expect(Object.keys(deviceCheckDepsOf(env as never)).sort()).toEqual(["deviceTenantDo", "env", "now"]);
  });

  it("STUB_VAULT's props reach noteEntryLabels (approval redesign card C): refusals are a bare { ok: false }, a bad verifier throws, an unusable config is unavailable", async () => {
    const note = (vault: Vault, args: unknown) => post(vault, "/call", { method: "noteEntryLabels", args });
    const args = { tenant: "acme", deviceId: "A".repeat(43), approvalId: "s4sjL-9Cycp7mqG-tLJbtQ", labels: [{ ref: "cf-acct", label: "Account" }] };
    // vault-test serves acme; no device is enrolled under that id, so the index names no owner
    expect(await note("STUB_VAULT", args)).toEqual({ ok: true, value: { ok: false } });
    expect(await note("STUB_VAULT", { ...args, labels: [{ ref: "cf-acct", label: "x".repeat(201) }] })).toEqual({ ok: true, value: { ok: false } });
    // vault-beta does not serve acme
    expect(await note("STUB_VAULT_BETA", args)).toEqual({ ok: true, value: { ok: false } });
    expect(await note("STUB_VAULT_GHOST", args)).toEqual({ ok: false, error: "papers-please: registry_mismatch" });
    expect(await note("STUB_VAULT_OLD", args)).toEqual({ ok: false, error: "papers-please: contract_mismatch" });
    const bad = new GrantVerifierApi(createExecutionContext() as never, { ...(env as object), VERIFIERS: "{" } as never);
    (bad as unknown as { ctx: { props: unknown } }).ctx.props = { contract: 2, deployment: "vault-test" };
    await expect(bad.noteEntryLabels(args)).rejects.toThrow("papers-please: unavailable");
  });

  it("GrantVerifierApi has no other public method", async () => {
    for (const method of ["hello", "requestApproval", "redeemGrant", "checkGrant", "releaseGrants", "fetch", "constructor"]) {
      const r = await post("STUB_VAULT", "/call", { method, args: {} });
      expect(r.ok, method).toBe(false);
    }
  });
});

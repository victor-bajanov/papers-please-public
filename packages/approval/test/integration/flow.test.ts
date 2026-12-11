// SPDX-License-Identifier: BUSL-1.1
/**
 * End-to-end flows through the real entry module: a stub caller over a real
 * service binding with `props` (Q6), the site through the default `fetch`
 * with signed identity tokens, soft passkeys, and push captured and decrypted
 * with the RFC 8291 test receiver (§2.5, §9.1).
 */
import { env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { tenantStub, userStub } from "../../src/naming";
import { decryptJson } from "../support/push-receiver";
import { ACTION, DISPLAY, request } from "../rpc/support";
import {
  ACME_HOST,
  ACME_ORIGIN,
  acmeTenant,
  attr,
  call,
  callOk,
  enrolThroughSite,
  linkThroughSite,
  site,
  subscribeThroughSite,
  useFakeNet,
  type Enrolled,
} from "./support";

const PRINCIPAL = "alice@example.com";
const SESSION = "0123456789abcdef";
const caller = { principal: PRINCIPAL, sessionRef: SESSION };

type Pending = { status: "pending"; approvalId: string; url: string; notified: number; tier: number };

/** Enrols alice, subscribes her to push and links PRINCIPAL to her through /link. */
async function linkedAlice(): Promise<Enrolled> {
  const alice = await enrolThroughSite({ subject: "sub-alice", email: "alice@example.test" });
  await subscribeThroughSite(alice.tok);
  const first = await callOk<{ status: string; userCode: string; linkUrl: string }>("STUB_GMAIL", "requestApproval", await request());
  expect(first.status).toBe("link_required");
  expect(first.linkUrl).toBe(`https://${ACME_HOST}/link`);
  const linked = await linkThroughSite(alice, first.userCode);
  expect(linked.status).toBe(200);
  return alice;
}

/** Opens /r/<id>, runs begin, signs, and posts approve. */
async function approveOnSite(alice: Enrolled, approvalId: string): Promise<Response> {
  const page = await site(`/r/${approvalId}`, { token: alice.tok });
  expect(page.status).toBe(200);
  const html = await page.text();
  const begin = await site(`/r/${approvalId}/begin`, { method: "POST", token: alice.tok, json: { csrf: attr(html, "csrf-begin") } });
  expect(begin.status).toBe(200);
  const b = (await begin.json()) as { nonce: string; options: { challenge: string } };
  const response = await alice.auth.assert({ challenge: b.options.challenge, origin: ACME_ORIGIN, uv: true });
  return site(`/r/${approvalId}/approve`, { method: "POST", token: alice.tok, json: { csrf: attr(html, "csrf-approve"), nonce: b.nonce, response } });
}

describe("end to end through the real Worker", () => {
  const net = useFakeNet();

  it("end to end: link_required → /link with a soft passkey → pending with notified 1 (push captured and decrypted with the test receiver, payload fixed text) → GET /r/<id> → begin → approve → getApproval long-poll resolves approved → redeemGrant ok → second redeem ok:false", async () => {
    const alice = await linkedAlice();
    const req = await request();
    const pending = await callOk<Pending>("STUB_GMAIL", "requestApproval", req);
    expect(pending).toMatchObject({ status: "pending", notified: 1, tier: 2 });
    expect(pending.url).toBe(`https://${ACME_HOST}/r/${pending.approvalId}`);

    expect(net.pushes).toHaveLength(1);
    const payload = await decryptJson(net.pushes[0]!.request());
    expect(payload).toEqual({ web_push: 8030, notification: { title: "Approval pending", body: "Open to review.", navigate: pending.url } });
    const text = JSON.stringify(payload);
    for (const secret of [DISPLAY.headline, ACTION, PRINCIPAL, "msg-1"]) expect(text).not.toContain(secret);

    const poll = callOk<{ status: string }>("STUB_GMAIL", "getApproval", { caller, approvalId: pending.approvalId, waitMs: 20_000 });
    const approved = await approveOnSite(alice, pending.approvalId);
    expect(approved.status).toBe(200);
    expect((await poll).status).toBe("approved");

    const redeemArgs = { caller, capability: req.capability, target: req.target, requestDigest: req.requestDigest, displayDigest: req.displayDigest };
    const first = await callOk<{ ok: boolean; mode?: string }>("STUB_GMAIL", "redeemGrant", redeemArgs);
    expect(first).toMatchObject({ ok: true, mode: "once" });
    expect(await callOk("STUB_GMAIL", "redeemGrant", redeemArgs)).toEqual({ ok: false });
  });

  it("decline path: getApproval resolves denied; a new request in the same session is cooling_down", async () => {
    const alice = await linkedAlice();
    const pending = await callOk<Pending>("STUB_GMAIL", "requestApproval", await request());
    const poll = callOk<{ status: string }>("STUB_GMAIL", "getApproval", { caller, approvalId: pending.approvalId, waitMs: 20_000 });
    const html = await (await site(`/r/${pending.approvalId}`, { token: alice.tok })).text();
    const declined = await site(`/r/${pending.approvalId}/decline`, { method: "POST", token: alice.tok, json: { csrf: attr(html, "csrf-decline") } });
    expect(declined.status).toBe(200);
    expect((await poll).status).toBe("denied");

    const again = await callOk<{ status: string; retryAfterSeconds?: number }>(
      "STUB_GMAIL",
      "requestApproval",
      await request({ requestDigest: "2".repeat(64) }),
    );
    expect(again.status).toBe("cooling_down");
    expect(again.retryAfterSeconds).toBeGreaterThan(0);
  });

  it("the alarm expires an unanswered approval and a waiting getApproval resolves expired", async () => {
    const alice = await linkedAlice();
    const pending = await callOk<Pending>("STUB_GMAIL", "requestApproval", await request());
    const stub = userStub(env as never, "acme", alice.userId);
    const poll = callOk<{ status: string }>("STUB_GMAIL", "getApproval", { caller, approvalId: pending.approvalId, waitMs: 20_000 });
    // Make the approval due now, then let the object's own alarm handler run.
    await runInDurableObject(stub, async (_o, ctx) => {
      ctx.storage.sql.exec("UPDATE approval SET expiresAt = ? WHERE approvalId = ?", Date.now() - 1, pending.approvalId);
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect((await poll).status).toBe("expired");
    expect((await callOk<{ status: string }>("STUB_GMAIL", "getApproval", { caller, approvalId: pending.approvalId })).status).toBe("expired");
  });

  it("audit rows reach the tenant chain and verifyChain holds after a full flow", async () => {
    const alice = await linkedAlice();
    const req = await request();
    const pending = await callOk<Pending>("STUB_GMAIL", "requestApproval", req);
    expect((await approveOnSite(alice, pending.approvalId)).status).toBe(200);
    // Q17: the outbox is forwarded after commit (waitUntil) and by the alarm; run the alarm to drain leftovers.
    await runDurableObjectAlarm(userStub(env as never, "acme", alice.userId));
    const t = acmeTenant();
    const page = await t.readAudit({ after: 0, limit: 200, redactForAdmin: false });
    const events = page.rows.map((r) => r.event);
    expect(events).toEqual(expect.arrayContaining(["link.created", "approval.created", "approval.approved"]));
    expect(await t.verifyChain()).toMatchObject({ ok: true });
  });

  it("every redeem reaches the tenant chain as a grant.redeemed row with refs only, and verifyChain holds (plan item 105)", async () => {
    const alice = await linkedAlice();
    const req = await request();
    const pending = await callOk<Pending>("STUB_GMAIL", "requestApproval", req);
    expect((await approveOnSite(alice, pending.approvalId)).status).toBe(200);
    const redeemArgs = { caller, capability: req.capability, target: req.target, requestDigest: req.requestDigest, displayDigest: req.displayDigest };
    const first = await callOk<{ ok: boolean; grantId: string }>("STUB_GMAIL", "redeemGrant", redeemArgs);
    expect(first.ok).toBe(true);
    // a failed redeem (the once grant is spent) adds no row
    expect(await callOk("STUB_GMAIL", "redeemGrant", redeemArgs)).toEqual({ ok: false });
    await runDurableObjectAlarm(userStub(env as never, "acme", alice.userId));
    const t = acmeTenant();
    const page = await t.readAudit({ after: 0, limit: 200, redactForAdmin: false });
    const approved = page.rows.find((r) => r.event === "approval.approved")!;
    const redeemed = page.rows.filter((r) => r.event === "grant.redeemed");
    expect(redeemed).toHaveLength(1);
    expect(redeemed[0]).toMatchObject({
      userId: alice.userId,
      approvalRef: approved.approvalRef,
      deployment: approved.deployment,
      capability: req.capability,
      targetKey: approved.targetKey,
      sessionRef: SESSION,
      state: "once",
      source: `user:${alice.userId}`,
    });
    const json = JSON.stringify(redeemed[0]);
    for (const clear of [PRINCIPAL, first.grantId, req.requestDigest, req.displayDigest]) expect(json).not.toContain(clear);
    expect(await t.verifyChain()).toMatchObject({ ok: true });
  });

  // Refusals are asserted inside the object (`runInDurableObject`): an exception thrown across
  // JSRPC from a SQLite object into the test breaks the pool's isolated storage (pool-workers 0.12).
  it("a user object bound to one who refuses a call naming another, and a malformed who (Q18)", async () => {
    const alice = await enrolThroughSite({ subject: "sub-alice", email: "alice@example.test" });
    const stub = userStub(env as never, "acme", alice.userId);
    await runInDurableObject(stub, async (o: unknown) => {
      const u = o as { listCredentials(who: unknown): Promise<unknown[]> };
      expect(await u.listCredentials({ tenant: "acme", userId: alice.userId })).toHaveLength(1);
      await expect(u.listCredentials({ tenant: "beta", userId: alice.userId })).rejects.toThrow("papers-please: wrong_object");
      await expect(u.listCredentials({ tenant: "acme", userId: "BBBBBBBBBBBBBBBBBBBBBB" })).rejects.toThrow("papers-please: wrong_object");
      await expect(u.listCredentials(undefined)).rejects.toThrow("papers-please: invalid_request");
      await expect(u.listCredentials({ tenant: "acme" })).rejects.toThrow("papers-please: invalid_request");
    });
  });

  it("the tenant object refuses a call naming another tenant (Q18)", async () => {
    await acmeTenant().listUsers();
    await runInDurableObject(tenantStub(env as never, "acme"), async (o: unknown) => {
      const t = o as { listUsers(tenant: unknown): Promise<unknown> };
      await expect(t.listUsers("beta")).rejects.toThrow("papers-please: wrong_object");
      await expect(t.listUsers(undefined)).rejects.toThrow("papers-please: invalid_request");
    });
  });

  it("the tenant object's appendAudit takes the tenant like every method; a bare row is refused and writes nothing (review S1)", async () => {
    const t = acmeTenant();
    await t.listUsers();
    await runInDurableObject(tenantStub(env as never, "acme"), async (o: unknown, ctx) => {
      const raw = o as { appendAudit(...a: unknown[]): Promise<unknown> };
      const count = () =>
        ctx.storage.sql.exec("SELECT 1 FROM sqlite_master WHERE name = 'audit'").toArray().length === 0
          ? 0
          : ctx.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM audit").one().n;
      const before = count();
      await expect(raw.appendAudit({ event: "policy.changed" })).rejects.toThrow("papers-please: invalid_request");
      expect(count()).toBe(before);
      await raw.appendAudit("acme", { event: "policy.changed" });
      expect(count()).toBe(before + 1);
    });
  });

  it("userObject and tenantObject build the stub and the who from one value, so they cannot diverge (review S2)", async () => {
    const alice = await enrolThroughSite({ subject: "sub-alice", email: "alice@example.test" });
    const mod = await import("../../src/user/user-do");
    const tmod = await import("../../src/tenant/tenant-do");
    expect("userApi" in mod).toBe(false);
    expect("tenantApi" in tmod).toBe(false);
    const u = mod.userObject(env as never, { tenant: "acme", userId: alice.userId }, ["listCredentials"] as const);
    expect(await u.listCredentials()).toHaveLength(1);
    expect(Object.keys(u)).toEqual(["listCredentials"]);
    const t = tmod.tenantObject(env as never, "acme", ["getUser"] as const);
    expect((await t.getUser(alice.userId))?.userId).toBe(alice.userId);
    expect(Object.keys(t)).toEqual(["getUser"]);
  });

  it("the tenant alarm deletes expired link codes and reschedules", async () => {
    const first = await callOk<{ status: string; userCode: string }>("STUB_GMAIL", "requestApproval", await request());
    expect(first.status).toBe("link_required");
    const stub = tenantStub(env as never, "acme");
    const alarmAt = await runInDurableObject(stub, async (_o, ctx) => ctx.storage.getAlarm());
    expect(alarmAt).not.toBeNull();
    await runInDurableObject(stub, async (_o, ctx) => {
      ctx.storage.sql.exec("UPDATE link_code SET expiresAt = ?", Date.now() - 1);
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    const left = await runInDurableObject(stub, async (_o, ctx) => ({
      codes: ctx.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM link_code").one().n,
      alarm: await ctx.storage.getAlarm(),
    }));
    expect(left).toEqual({ codes: 0, alarm: null });
  });

  it("an unlinked principal of another deployment gets link_required", async () => {
    const r = await call("STUB_XERO", "requestApproval", await request({ principal: "nobody@example.com" }));
    expect(r.ok).toBe(true);
    expect((r as { value: { status: string } }).value.status).toBe("link_required");
  });
});

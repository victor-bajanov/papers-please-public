// SPDX-License-Identifier: BUSL-1.1
/**
 * ProviderApi logic over real TenantDO and UserDO stores in harness objects
 * (each port call runs in its own `runInDurableObject`, the way a stub call
 * does). Covers link_required → link → pending, G6 isolation (I5, I8, I9),
 * the Q12 refusal record and the §5.9 ref join.
 */
import type { Decision } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import type { ProviderDeps, TenantPort, UserPort } from "../../src/rpc/ports";
import { createProviderApi } from "../../src/rpc/provider-logic";
import { createUser, directoryRpc, linkPrincipal } from "../../src/tenant/directory";
import { linkCodesRpc, lookupLinkCode } from "../../src/tenant/link-codes";
import { policyRpc, setPolicy } from "../../src/tenant/policy";
import type { TenantState } from "../../src/tenant/state";
import { approvalsRpc } from "../../src/user/create-service";
import { applyDecision } from "../../src/user/decide-service";
import { grantsRpc } from "../../src/user/grants";
import { listHistory } from "../../src/user/history";
import type { UserState } from "../../src/user/state";
import { ref12 } from "../../src/util/lp";
import { enrolled, fakePush, recordingPort } from "../user/approval-fixtures";
import { inTenantDo } from "../tenant/support";
import { inUserDo, newHarnessStub, testClock, testEnv } from "../user/support";
import { GMAIL, HOST, PRINCIPAL, REQUEST_DIGEST, SESSION, T0, XERO, captureAudit, caller, request } from "./support";

class Harness {
  readonly clock = testClock(T0);
  readonly env = testEnv();
  readonly tenantStub = newHarnessStub();
  readonly userStubs = new Map<string, DurableObjectStub>();
  readonly push = fakePush();
  readonly port = recordingPort();
  readonly deps: ProviderDeps;

  constructor() {
    this.deps = {
      env: this.env,
      tenantDo: (tenant) => {
        if (tenant !== "acme") throw new Error("unexpected tenant");
        return this.tenantPort();
      },
      userDo: (tenant, userId) => this.userPort(tenant, userId),
      now: () => this.clock.now(),
      waitUntil: () => {},
    };
  }

  inTenant<R>(fn: (s: TenantState) => R | Promise<R>): Promise<R> {
    return inTenantDo(fn, { stub: this.tenantStub, clock: this.clock, tenant: "acme", env: this.env });
  }

  inUser<R>(userId: string, fn: (s: UserState) => R | Promise<R>): Promise<R> {
    let stub = this.userStubs.get(userId);
    if (!stub) {
      stub = newHarnessStub();
      this.userStubs.set(userId, stub);
    }
    return inUserDo(fn, { stub, clock: this.clock, who: { tenant: "acme", userId }, env: this.env });
  }

  tenantPort(): TenantPort {
    const all = (s: TenantState): TenantPort => ({ ...directoryRpc(s), ...linkCodesRpc(s), ...policyRpc(s) });
    return {
      resolvePrincipal: (deployment, principal) => this.inTenant((s) => all(s).resolvePrincipal(deployment, principal)),
      createLinkCode: (req) => this.inTenant((s) => all(s).createLinkCode(req)),
      currentPolicy: () => this.inTenant((s) => all(s).currentPolicy()),
    };
  }

  userPort(_tenant: string, userId: string): UserPort {
    const deps = { fetch: this.push.fetch, auditPort: this.port };
    const all = (s: UserState) => ({ ...approvalsRpc(s, deps), ...grantsRpc(s, { auditPort: this.port }) }) as unknown as Record<string, (a: unknown) => Promise<unknown>>;
    const call = (k: string) => (a: unknown) => this.inUser(userId, (s) => all(s)[k]!(a));
    return {
      createApproval: call("createApproval"),
      getApproval: call("getApproval"),
      cancelApproval: call("cancelApproval"),
      recordTierRefusal: call("recordTierRefusal"),
      redeemGrant: call("redeemGrant"),
      checkGrant: call("checkGrant"),
      releaseGrants: call("releaseGrants"),
      reportGrantOutcome: call("reportGrantOutcome"),
    } as UserPort;
  }

  /** A directory user linked to `(deployment, PRINCIPAL)`, enrolled with one passkey and one subscription. */
  async alice(deployments = ["gmail-test"]): Promise<string> {
    const userId = await this.inTenant((s) => {
      const { userId } = createUser(s, { email: "alice@example.com", role: "user" });
      for (const deployment of deployments) linkPrincipal(s, { deployment, principal: PRINCIPAL, userId, via: "admin" });
      return userId;
    });
    await this.inUser(userId, (s) => enrolled(s));
    return userId;
  }
}

const ISSUER = "https://idp-acme.example.test";

function approveT1(s: UserState, approvalId: string): ReturnType<typeof applyDecision> {
  const decision: Decision = {
    outcome: "approved",
    actor: { issuer: ISSUER, subject: "alice" },
    assurance: { userVerified: false, authTime: Math.floor(s.now() / 1000), method: "session" },
    evidence: {},
  };
  return applyDecision(s, { approvalId, decision, actorUserId: s.who.userId }, { auditPort: recordingPort() });
}

describe("ProviderApi over real stores", () => {
  it("link_required, then (after linking) pending with notified 1; the code carries the client label (decision 36)", async () => {
    const h = new Harness();
    const api = createProviderApi(GMAIL, h.deps);
    const r = await api.requestApproval(await request());
    expect(r.status).toBe("link_required");
    if (r.status !== "link_required") return;
    expect(r.linkUrl).toBe(`https://${HOST}/link`);
    expect(r.userCode).toMatch(/^[ABCDEFGHJKMNPQRSTVWXYZ23456789]{8}$/);
    const userId = await h.alice([]);
    const info = await h.inTenant((s) => lookupLinkCode(s, r.userCode, userId));
    expect(info).toMatchObject({ deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION, clientLabel: "Claude Desktop" });

    await h.inTenant((s) => linkPrincipal(s, { deployment: "gmail-test", principal: PRINCIPAL, userId, via: "user_code" }));
    const p = await api.requestApproval(await request());
    expect(p).toMatchObject({ status: "pending", tier: 2, notified: 1, url: expect.stringMatching(`^https://${HOST}/r/`) });
    expect(h.push.requests).toHaveLength(1);
  });

  it("the approval's AUDIT line joins on ref12(approvalId) (§5.9, decision 21)", async () => {
    const h = new Harness();
    await h.alice();
    const audit = captureAudit();
    try {
      const p = await createProviderApi(GMAIL, h.deps).requestApproval(await request());
      if (p.status !== "pending") throw new Error(p.status);
      const created = audit.lines.find((l) => l.event === "approval.created");
      expect(created?.approvalRef).toBe(await ref12(p.approvalId));
    } finally {
      audit.restore();
    }
  });

  it("getApproval for an approval of another deployment, principal or session → not_found (I5, I8)", async () => {
    const h = new Harness();
    await h.alice(["gmail-test", "xero-test"]);
    // bob: another principal in the same deployment, another user
    await h.inTenant((s) => {
      const { userId } = createUser(s, { email: "bob@example.com", role: "user" });
      linkPrincipal(s, { deployment: "gmail-test", principal: "bob@example.com", userId, via: "admin" });
    });
    const gmail = createProviderApi(GMAIL, h.deps);
    const p = await gmail.requestApproval(await request());
    if (p.status !== "pending") throw new Error(p.status);
    const approvalId = p.approvalId;
    expect(await gmail.getApproval({ caller: caller(), approvalId })).toMatchObject({ status: "pending" });
    expect(await createProviderApi(XERO, h.deps).getApproval({ caller: caller(), approvalId })).toEqual({ status: "not_found" });
    expect(await gmail.getApproval({ caller: caller({ principal: "bob@example.com" }), approvalId })).toEqual({ status: "not_found" });
    expect(await gmail.getApproval({ caller: caller({ principal: "eve@example.com" }), approvalId })).toEqual({ status: "not_found" });
    expect(await gmail.getApproval({ caller: caller({ sessionRef: "fedcba9876543210" }), approvalId })).toEqual({ status: "not_found" });
    expect(await createProviderApi(XERO, h.deps).cancelApproval({ caller: caller(), approvalId })).toEqual({ status: "not_found" });
    expect(await gmail.getApproval({ caller: caller(), approvalId })).toMatchObject({ status: "pending" });
  });

  it("redeemGrant from another session → ok:false; the creating session redeems once (I9)", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const api = createProviderApi(GMAIL, h.deps);
    const req = await request({ tier: 1 });
    const p = await api.requestApproval(req);
    if (p.status !== "pending") throw new Error(p.status);
    const d = await h.inUser(userId, (s) => approveT1(s, p.approvalId));
    expect(d).toMatchObject({ ok: true, state: "approved" });
    expect(await api.getApproval({ caller: caller(), approvalId: p.approvalId })).toMatchObject({ status: "approved" });

    const redeem = (sessionRef: string) =>
      api.redeemGrant({ caller: caller({ sessionRef }), capability: req.capability, target: req.target, requestDigest: REQUEST_DIGEST, displayDigest: req.displayDigest });
    expect(await redeem("fedcba9876543210")).toEqual({ ok: false });
    expect(await createProviderApi(XERO, h.deps).redeemGrant({ caller: caller(), capability: req.capability, target: req.target, requestDigest: REQUEST_DIGEST, displayDigest: req.displayDigest })).toEqual({ ok: false });
    const ok = await redeem(SESSION);
    expect(ok).toMatchObject({ ok: true, mode: "once", leaseSeconds: 15 });
    expect(await redeem(SESSION)).toEqual({ ok: false });
    if (!ok.ok) return;
    expect(await api.checkGrant({ caller: caller(), grantId: ok.grantId })).toEqual({ valid: true, leaseSeconds: 15 });
    expect(await api.checkGrant({ caller: caller({ sessionRef: "fedcba9876543210" }), grantId: ok.grantId })).toEqual({ valid: false, leaseSeconds: 15 });
    await api.reportOutcome({ caller: caller(), grantId: ok.grantId, outcome: "executed", upstreamStatus: 200 });
    await api.releaseGrants({ caller: caller() });
    expect(await api.checkGrant({ caller: caller(), grantId: ok.grantId })).toEqual({ valid: false, leaseSeconds: 15 });
  });

  it("each redeem writes exactly one grant.redeemed AUDIT line and one history row; a failed redeem writes neither (plan item 105, review L3)", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const pending: Promise<unknown>[] = [];
    const api = createProviderApi(GMAIL, { ...h.deps, waitUntil: (p) => void pending.push(p) });
    const req = await request({ tier: 1 });
    const p = await api.requestApproval(req);
    if (p.status !== "pending") throw new Error(p.status);
    await h.inUser(userId, (s) => approveT1(s, p.approvalId));
    const audit = captureAudit();
    try {
      const args = { caller: caller(), capability: req.capability, target: req.target, requestDigest: REQUEST_DIGEST, displayDigest: req.displayDigest };
      expect(await api.redeemGrant(args)).toMatchObject({ ok: true });
      expect(await api.redeemGrant(args)).toEqual({ ok: false });
      await Promise.all(pending);
      expect(audit.lines.filter((l) => l.event === "grant.redeemed")).toHaveLength(1);
    } finally {
      audit.restore();
    }
    const rows = await h.inUser(userId, (s) => listHistory(s, 50).filter((r) => r.event === "grant.redeemed"));
    expect(rows).toHaveLength(1);
  });

  it("cancelApproval from another session, principal or deployment equals the unknown-id answer and changes nothing (review N3)", async () => {
    const h = new Harness();
    await h.alice(["gmail-test", "xero-test"]);
    const gmail = createProviderApi(GMAIL, h.deps);
    const p = await gmail.requestApproval(await request());
    if (p.status !== "pending") throw new Error(p.status);
    const unknown = await gmail.cancelApproval({ caller: caller(), approvalId: "ZZZZZZZZZZZZZZZZZZZZZZ" });
    expect(unknown).toEqual({ status: "not_found" });
    expect(await gmail.cancelApproval({ caller: caller({ sessionRef: "fedcba9876543210" }), approvalId: p.approvalId })).toEqual(unknown);
    expect(await gmail.cancelApproval({ caller: caller({ principal: "eve@example.com" }), approvalId: p.approvalId })).toEqual(unknown);
    expect(await createProviderApi(XERO, h.deps).cancelApproval({ caller: caller(), approvalId: p.approvalId })).toEqual(unknown);
    expect(await gmail.getApproval({ caller: caller(), approvalId: p.approvalId })).toMatchObject({ status: "pending" });
  });

  it("releaseGrants and reportOutcome from another binding change nothing; an empty grantIds releases nothing (review N3)", async () => {
    const h = new Harness();
    const userId = await h.alice(["gmail-test", "xero-test"]);
    const api = createProviderApi(GMAIL, h.deps);
    const req = await request({ tier: 1 });
    const p = await api.requestApproval(req);
    if (p.status !== "pending") throw new Error(p.status);
    await h.inUser(userId, (s) => approveT1(s, p.approvalId));
    const ok = await api.redeemGrant({ caller: caller(), capability: req.capability, target: req.target, requestDigest: REQUEST_DIGEST, displayDigest: req.displayDigest });
    if (!ok.ok) throw new Error("no grant");
    const other = caller({ sessionRef: "fedcba9876543210" });
    const xero = createProviderApi(XERO, h.deps);
    await api.releaseGrants({ caller: other });
    await api.releaseGrants({ caller: other, grantIds: [ok.grantId] });
    await xero.releaseGrants({ caller: caller() });
    await xero.releaseGrants({ caller: caller(), grantIds: [ok.grantId] });
    await api.releaseGrants({ caller: caller(), grantIds: [] });
    await api.reportOutcome({ caller: other, grantId: ok.grantId, outcome: "failed", upstreamStatus: 500 });
    await xero.reportOutcome({ caller: caller(), grantId: ok.grantId, outcome: "failed", upstreamStatus: 500 });
    expect(await api.checkGrant({ caller: caller(), grantId: ok.grantId })).toEqual({ valid: true, leaseSeconds: 15 });
    const row = await h.inUser(userId, (s) =>
      s.storage.sql.exec<{ outcome: string | null; revokedAt: number | null }>(`SELECT outcome, revokedAt FROM "grant" WHERE grantId = ?`, ok.grantId).one(),
    );
    expect(row).toEqual({ outcome: null, revokedAt: null });
  });

  it("policy raising to T3 → unsupported_tier and approval.refused in the user's history (Q12, decision 39)", async () => {
    const h = new Harness();
    const userId = await h.alice();
    await h.inTenant(async (s) => {
      const { currentPolicy } = policyRpc(s);
      const p = await currentPolicy();
      const { version: _v, ...rest } = p;
      setPolicy(s, { ...rest, rules: [{ match: { capability: "gmail:*" }, tier: 3 }] }, userId, h.clock.now());
    });
    await expect(createProviderApi(GMAIL, h.deps).requestApproval(await request())).rejects.toThrow("papers-please: unsupported_tier");
    const hist = await h.inUser(userId, (s) => listHistory(s, 5));
    expect(hist[0]).toMatchObject({ event: "approval.refused" });
    expect(h.push.requests).toHaveLength(0);
  });

  it("repeated T3 refusals within 10 min write one history row (review S1)", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const api = createProviderApi(GMAIL, h.deps);
    for (let i = 0; i < 5; i++) {
      await expect(api.requestApproval(await request({ tier: 3, minTier: 2 }))).rejects.toThrow("papers-please: unsupported_tier");
      h.clock.advance(60_000);
    }
    const hist = await h.inUser(userId, (s) => listHistory(s, 50));
    expect(hist.filter((r) => r.event === "approval.refused")).toHaveLength(1);
  });

  it("a retried unlinked request gets the same link code back (review S2)", async () => {
    const h = new Harness();
    const api = createProviderApi(GMAIL, h.deps);
    const a = await api.requestApproval(await request());
    const b = await api.requestApproval(await request());
    expect(a.status).toBe("link_required");
    expect(b).toEqual(a);
  });
});

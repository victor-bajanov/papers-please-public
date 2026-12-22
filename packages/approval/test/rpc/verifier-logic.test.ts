// SPDX-License-Identifier: BUSL-1.1
/**
 * GrantVerifierApi logic (§5.10, Q28, Q29; G2, G5, G6, G9; V6, V7). The full
 * path runs over real TenantDO and UserDO stores in harness objects (each
 * port call in its own `runInDurableObject`, as a stub call would); the
 * refusal paths also use recording fakes, so "nothing was addressed" can be
 * checked exactly.
 */
import {
  b64Encode,
  b64urlEncode,
  contentDigestOf,
  deviceIdOf,
  P256_ORDER,
  requestDigestHex,
  signatureBase,
  signatureParams,
  validateBinding,
  VAULT_CONTRACT,
  SIGN_REQUEST_MAX,
  type Decision,
  type GrantVerifierApi,
  type GrantVerifierSignApi,
  type NoteEntryLabelsArgs,
  type NoteSignKeyLabelArgs,
  siteReleaseSetRefOf,
  type ProviderApi,
  type SiteReleaseEntry,
  type VerifyDeviceReleaseArgs,
  type VerifyForReleaseArgs,
  type VerifySiteReleaseArgs,
} from "@papers-please/contract";
import { afterEach, describe, expect, expectTypeOf, it, vi } from "vitest";
import { targetKey } from "../../src/display/target";
import type { ProviderDeps, TenantPort, UserPort } from "../../src/rpc/ports";
import { createProviderApi } from "../../src/rpc/provider-logic";
import {
  createDeviceRequestCheck,
  createDeviceSignVerifier,
  createGrantVerifierApi,
  GRANT_VERIFIER_API_METHODS,
  type DeviceCheckDeps,
  type DeviceSignDeps,
  type VerifierDeviceSignUserPort,
  type VerifierDeps,
  type VerifierDeviceTenantPort,
  type VerifierDeviceUserPort,
  type VerifierTenantPort,
  type VerifierUserPort,
} from "../../src/rpc/verifier-logic";
import { deviceDirectoryRpc } from "../../src/tenant/device-directory";
import { createDeviceApproval, deviceRelease, noteEntryLabels } from "../../src/user/device-service";
import { insertDevice, revokeDevice as revokeOwnerRow } from "../../src/user/devices";
import { createUser, directoryRpc, linkPrincipal, unlinkPrincipal } from "../../src/tenant/directory";
import { linkCodesRpc } from "../../src/tenant/link-codes";
import { DEFAULT_POLICY, policyRpc, setPolicy, type TenantPolicy } from "../../src/tenant/policy";
import type { TenantState } from "../../src/tenant/state";
import { approvalsRpc } from "../../src/user/create-service";
import { applyDecision } from "../../src/user/decide-service";
import { grantsRpc, writeGrant } from "../../src/user/grants";
import { createSignApproval, deviceSign, noteSignKeyLabel } from "../../src/user/sign-service";
import { digestOf, edKey, loginWire, signBody, SIGNING_SEED, type LoginOpts, type Wire } from "../support/ssh-sign";
import { seedRow } from "../site/routes/approvals-support";
import { approverRefOf } from "../../src/user/approver-ref";
import { releaseRefOf, releaseRpc } from "../../src/user/release";
import type { UserState } from "../../src/user/state";
import type { Env } from "../../src/env";
import { APPROVER, enrolled, fakePush, recordingPort } from "../user/approval-fixtures";
import { inTenantDo } from "../tenant/support";
import { inUserDo, newHarnessStub, testClock, testEnv } from "../user/support";
import { HOST, OTHER_USER_ID, REQUEST_DIGEST, SESSION, T0, USER_ID, captureAudit, request, resolved } from "./support";

const BROWSER = { contract: 1, deployment: "browser-test", provider: "browser", tenant: "acme" } as const;
const VAULT = { contract: 2, deployment: "vault-test" } as const;
const VAULT_BETA = { contract: 2, deployment: "vault-beta" } as const;
const PRINCIPAL = "vault-user@example.com";
const REF = "ppdevitem00000000000000001";
const VERSION = "7";
const HOST_VALUE = "release-check.example.com";
const TARGET = { kind: "host", value: HOST_VALUE } as const;
const CAPABILITY = "stub-consumer:release";
const GRANT_ID = "AAAAAAAAAAAAAAAAAAAAAA";
/** The pin of the fake world's linked user (`resolved()`), as the vault's SCOPES entry would carry it (P3-14). */
const PIN = await approverRefOf("acme", USER_ID);

let audit: ReturnType<typeof captureAudit> | undefined;
afterEach(() => {
  audit?.restore();
  audit = undefined;
});

function args(o: Record<string, unknown> = {}): VerifyForReleaseArgs {
  return {
    tenant: "acme",
    deployment: "browser-test",
    principal: PRINCIPAL,
    sessionRef: SESSION,
    grantId: GRANT_ID,
    capability: CAPABILITY,
    target: { ...TARGET },
    ref: REF,
    version: VERSION,
    approverRef: PIN,
    ...o,
  } as VerifyForReleaseArgs;
}

// ---------------------------------------------------------------------------
// Real stores

class Harness {
  readonly clock = testClock(T0);
  /** The keys the rate limiter saw; `allow` false makes it refuse. */
  readonly limiterKeys: string[] = [];
  allow = true;
  readonly env = testEnv({
    SITE_RATE_LIMIT: {
      limit: async ({ key }: { key: string }) => {
        this.limiterKeys.push(key);
        return { success: this.allow };
      },
    },
  } as unknown as Partial<Env>);
  readonly deviceTenantsAddressed: string[] = [];
  readonly deviceUsersAddressed: [string, string][] = [];
  readonly releaseCalls: unknown[] = [];
  readonly noteCalls: unknown[] = [];
  readonly tenantStub = newHarnessStub();
  readonly userStubs = new Map<string, DurableObjectStub>();
  readonly push = fakePush();
  readonly port = recordingPort();
  readonly tenantsAddressed: string[] = [];
  readonly usersAddressed: [string, string][] = [];
  /** How many times a verify read the tenant's policy (RS-10). */
  policyReads = 0;
  readonly providerDeps: ProviderDeps;
  readonly verifierDeps: VerifierDeps;
  /** alice's approverRef, set by `alice()`: what her SCOPES entry pins. */
  pin = "";

  constructor() {
    this.providerDeps = {
      env: this.env,
      tenantDo: () => this.tenantPort(),
      userDo: (_t, userId) => this.userPort(userId),
      now: () => this.clock.now(),
      waitUntil: () => {},
    };
    this.verifierDeps = {
      env: this.env,
      tenantDo: (tenant) => {
        this.tenantsAddressed.push(tenant);
        if (tenant !== "acme") throw new Error("unexpected tenant");
        return {
          resolvePrincipal: (d, p) => this.inTenant((s) => directoryRpc(s).resolvePrincipal(d, p)),
          currentPolicy: () => {
            this.policyReads++;
            return this.inTenant((s) => policyRpc(s).currentPolicy());
          },
        };
      },
      userDo: (tenant, userId) => {
        this.usersAddressed.push([tenant, userId]);
        return { verifyForRelease: (a) => this.inUser(userId, (s) => releaseRpc(s, { auditPort: this.port }).verifyForRelease(a)) };
      },
      deviceTenantDo: (tenant) => {
        this.deviceTenantsAddressed.push(tenant);
        if (tenant !== "acme") throw new Error("unexpected tenant");
        return {
          lookupDevice: (deviceId) => this.inTenant((s) => deviceDirectoryRpc(s).lookupDevice(deviceId)),
          currentPolicy: () => this.inTenant((s) => policyRpc(s).currentPolicy()),
        };
      },
      deviceUserDo: (tenant, userId) => {
        this.deviceUsersAddressed.push([tenant, userId]);
        return {
          deviceRelease: (a) => {
            this.releaseCalls.push(a);
            return this.inUser(userId, (s) => deviceRelease(s, a, { fetch: this.push.fetch, auditPort: this.port }));
          },
          noteEntryLabels: (a) => {
            this.noteCalls.push(a);
            return this.inUser(userId, (s) => noteEntryLabels(s, a));
          },
        };
      },
      now: () => this.clock.now(),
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

  userPort(userId: string): UserPort {
    const deps = { fetch: this.push.fetch, auditPort: this.port };
    const all = (s: UserState) => ({ ...approvalsRpc(s, deps), ...grantsRpc(s) }) as unknown as Record<string, (a: unknown) => Promise<unknown>>;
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

  async alice(): Promise<string> {
    const userId = await this.inTenant((s) => {
      const { userId } = createUser(s, { email: "alice@example.com", role: "user" });
      linkPrincipal(s, { deployment: "browser-test", principal: PRINCIPAL, userId, via: "admin" });
      return userId;
    });
    await this.inUser(userId, (s) => enrolled(s));
    this.pin = await approverRefOf("acme", userId);
    return userId;
  }

  /** Enrols a fresh device key for `userId`: the tenant's index (enrol, claim, activate) and the owner's row. */
  async device(userId: string, o: { expiresAt?: number | null } = {}): Promise<TestDevice> {
    const d = await newDeviceKey();
    await this.inTenant(async (s) => {
      const dir = deviceDirectoryRpc(s);
      const r = await dir.startEnrolment({
        deviceId: d.deviceId,
        publicKey: d.publicKey,
        name: "work laptop",
        assurance: "tpm",
        platform: "linux",
        keyid: d.deviceId,
        nonce: newNonce(),
        created: Math.floor(s.now() / 1000),
        // a distinct client key per device: fixtures never meet the per-source cap (D58)
        source: `test:${crypto.randomUUID()}`,
      });
      if (r.status !== "pending") throw new Error(r.status);
      const c = await dir.claimEnrolment({ code: r.userCode, userId });
      if (!c.ok) throw new Error(c.reason);
      const a = await dir.activateDevice({ deviceId: d.deviceId, userId, publicKey: d.publicKey, expiresAt: o.expiresAt ?? null });
      if (!a.ok) throw new Error(a.reason);
    });
    await this.inUser(userId, (s) => {
      const r = insertDevice(s, {
        deviceId: d.deviceId,
        publicKey: d.publicKey,
        name: "laptop-name-marker",
        assurance: "tpm",
        platform: "linux",
        assertionRef: "Y3JlZC0x",
        expiryDays: null,
        allowedRefs: ["*"],
      });
      if (!r.ok) throw new Error(r.code);
    });
    return d;
  }

  /** An approved device approval of `d` (owner `userId`), ready to release; its release body text. */
  async approvedRelease(userId: string, d: TestDevice): Promise<{ approvalId: string; requestDigest: string; recipientKey: string; text: string }> {
    const recipientKey = (await newDeviceKey()).publicKey;
    const binding = {
      deviceId: d.deviceId,
      recipientKey,
      cwd: "/home/u/secret-project",
      program: "/usr/bin/wrangler",
      argv: ["wrangler", "deploy", "--env", "prod-argv-marker"],
      env: [
        { name: "TOKEN", ref: "cf-prod-ref-marker", field: "credential", version: "4" },
        { name: "ACCOUNT", ref: "cf-acct", field: "account id" },
      ],
      passEnv: [],
      context: [],
    };
    const v = validateBinding(structuredClone(binding), { allowCodeLoadingPassEnv: false });
    if (!v.ok) throw new Error(v.code);
    const requestDigest = await requestDigestHex(v.binding);
    const policy = await this.inTenant((s) => policyRpc(s).currentPolicy());
    const approvalId = await this.inUser(userId, async (s) => {
      const r = await createDeviceApproval(
        s,
        {
          verified: { keyid: d.deviceId, nonce: newNonce(), created: Math.floor(s.now() / 1000) },
          body: { binding, requestDigest },
          tenant: { slug: "acme", host: HOST },
          policy,
          approver: { ...APPROVER, userId },
          approverStale: false,
        },
        { fetch: this.push.fetch, auditPort: this.port },
      );
      if (!("status" in r) || r.status !== "pending") throw new Error(JSON.stringify(r));
      const decision: Decision = {
        outcome: "approved",
        actor: { issuer: "https://idp-acme.example.test", subject: "alice" },
        assurance: { userVerified: true, authTime: Math.floor(s.now() / 1000), method: "passkey" },
        evidence: { credentialRef: "abcdefabcdef" },
      };
      const dec = applyDecision(s, { approvalId: r.approvalId, decision, actorUserId: userId }, { auditPort: recordingPort() });
      if (!dec.ok) throw new Error("decide refused");
      return r.approvalId;
    });
    return { approvalId, requestDigest, recipientKey, text: JSON.stringify({ approvalId, requestDigest, recipientKey }) };
  }

  /** The grant marks of `approvalId` in `userId`'s object. */
  grantMarks(userId: string, approvalId: string): Promise<{ consumedAt: number | null; releasedAt: number | null }> {
    return this.inUser(userId, (s) =>
      s.storage.sql.exec<{ consumedAt: number | null; releasedAt: number | null }>('SELECT consumedAt, releasedAt FROM "grant" WHERE approvalId = ?', approvalId).one(),
    );
  }

  /** A tier-2 (passkey, P3-16) release request from the browser caller, approved and redeemed; the redeemed grant id. */
  async redeemedGrant(userId: string, api: ProviderApi = createProviderApi(BROWSER, this.providerDeps)): Promise<string> {
    const req = await request({ tier: 2, principal: PRINCIPAL, capability: CAPABILITY, target: { ...TARGET }, release: { ref: REF, version: VERSION } });
    const p = await api.requestApproval(req);
    if (p.status !== "pending") throw new Error(p.status);
    const decision: Decision = {
      outcome: "approved",
      actor: { issuer: "https://idp-acme.example.test", subject: "alice" },
      assurance: { userVerified: true, authTime: Math.floor(this.clock.now() / 1000), method: "passkey" },
      evidence: { credentialRef: "abcdefabcdef" },
    };
    const d = await this.inUser(userId, (s) => applyDecision(s, { approvalId: p.approvalId, decision, actorUserId: userId }, { auditPort: recordingPort() }));
    expect(d).toMatchObject({ ok: true, state: "approved" });
    const r = await api.redeemGrant({
      caller: { principal: PRINCIPAL, sessionRef: SESSION },
      capability: CAPABILITY,
      target: { ...TARGET },
      requestDigest: REQUEST_DIGEST,
      displayDigest: req.displayDigest,
    });
    if (!r.ok) throw new Error("redeem refused");
    expect(r.mode).toBe("once");
    return r.grantId;
  }
}

// ---------------------------------------------------------------------------
// Recording fakes

interface FakeWorld {
  deps: VerifierDeps;
  tenantsAddressed: string[];
  usersAddressed: [string, string][];
  resolveCalls: unknown[][];
  verifyCalls: unknown[];
  /** Calls in order across both ports: `resolvePrincipal`, `currentPolicy`, `verifyForRelease` (RS-10). */
  order: string[];
  links: Map<string, ReturnType<typeof resolved>>;
  answer: unknown;
  /** What `currentPolicy` answers; a fresh copy of the defaults (cap 5) unless a test changes it. */
  policy: unknown;
  fail?: Error;
  policyFail?: Error;
}

function fakeWorld(env: Record<string, string> = {}): FakeWorld {
  const w: FakeWorld = {
    tenantsAddressed: [],
    usersAddressed: [],
    resolveCalls: [],
    verifyCalls: [],
    order: [],
    links: new Map([[`browser-test\0${PRINCIPAL}`, resolved()]]),
    answer: { ok: true, leaseSeconds: 15, expiresAt: new Date(T0 + 600_000).toISOString() },
    policy: structuredClone(DEFAULT_POLICY),
    deps: undefined as unknown as VerifierDeps,
  };
  const tenant: VerifierTenantPort = {
    resolvePrincipal: async (d, p) => {
      w.resolveCalls.push([d, p]);
      w.order.push("resolvePrincipal");
      if (w.fail) throw w.fail;
      return w.links.get(`${d}\0${p}`) ?? null;
    },
    currentPolicy: async () => {
      w.order.push("currentPolicy");
      if (w.policyFail) throw w.policyFail;
      return w.policy as TenantPolicy;
    },
  };
  const user: VerifierUserPort = {
    verifyForRelease: async (a) => {
      w.verifyCalls.push(a);
      w.order.push("verifyForRelease");
      if (w.fail) throw w.fail;
      return w.answer as Awaited<ReturnType<VerifierUserPort["verifyForRelease"]>>;
    },
  };
  w.deps = {
    env: testEnv(env),
    tenantDo: (t) => {
      w.tenantsAddressed.push(t);
      return tenant;
    },
    userDo: (t, id) => {
      w.usersAddressed.push([t, id]);
      return user;
    },
    deviceTenantDo: () => {
      throw new Error("no device port in this world");
    },
    deviceUserDo: () => {
      throw new Error("no device port in this world");
    },
    now: () => T0,
  };
  return w;
}

function refusedLines(lines: Record<string, unknown>[]): Record<string, unknown>[] {
  return lines.filter((l) => l.event === "verifier.refused");
}

describe("createGrantVerifierApi: the full path over real stores", () => {
  it("a redeemed release grant verifies through the full path", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const grantId = await h.redeemedGrant(userId);
    const verifier = createGrantVerifierApi(VAULT, h.verifierDeps);
    const first = await verifier.verifyForRelease(args({ grantId, approverRef: h.pin }));
    expect(first).toEqual({ ok: true, leaseSeconds: 15, expiresAt: new Date(T0 + 600_000).toISOString() });
    // once means once (V6)
    expect(await verifier.verifyForRelease(args({ grantId, approverRef: h.pin }))).toEqual({ ok: false });
    // the verifier's own deployment (props) is what the user object recorded
    const row = await h.inUser(userId, (s) =>
      s.storage.sql.exec<{ releasedAt: number | null }>(`SELECT releasedAt FROM "grant" WHERE grantId = ?`, grantId).one(),
    );
    expect(row.releasedAt).toBe(T0);
    expect(h.usersAddressed).toEqual([
      ["acme", userId],
      ["acme", userId],
    ]);
  });

  it("another entry, version, target, capability, session or principal does not verify the grant, and leaves it verifiable", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const grantId = await h.redeemedGrant(userId);
    const verifier = createGrantVerifierApi(VAULT, h.verifierDeps);
    const wrong: Record<string, unknown>[] = [
      { ref: "ppdevitem00000000000000002" },
      { version: "8" },
      { version: undefined },
      { target: { kind: "host", value: "evil-example.com" } },
      { capability: "stub-consumer:other" },
      { sessionRef: "fedcba9876543210" },
      { principal: "eve@example.com" },
      { deployment: "gmail-test" },
    ];
    for (const o of wrong) expect(await verifier.verifyForRelease(args({ grantId, approverRef: h.pin, ...o })), JSON.stringify(o)).toEqual({ ok: false });
    expect(await createGrantVerifierApi(VAULT_BETA, h.verifierDeps).verifyForRelease(args({ grantId, approverRef: h.pin }))).toEqual({ ok: false });
    expect(await verifier.verifyForRelease(args({ grantId, approverRef: h.pin }))).toMatchObject({ ok: true });
  });
});

describe("createGrantVerifierApi: refusals (Q28)", () => {
  it("a tenant not listed for the verifier is ok:false with no object addressed", async () => {
    for (const tenant of ["beta", "gamma", undefined, 1, "ACME"]) {
      const w = fakeWorld();
      audit = captureAudit();
      expect(await createGrantVerifierApi(VAULT, w.deps).verifyForRelease(args({ tenant: tenant as string }))).toEqual({ ok: false });
      expect(w.tenantsAddressed).toEqual([]);
      expect(w.usersAddressed).toEqual([]);
      expect(refusedLines(audit.lines)).toEqual([expect.objectContaining({ event: "verifier.refused", verifier: "vault-test", code: "tenant" })]);
      audit.restore();
      audit = undefined;
    }
    // vault-beta serves beta only
    const w = fakeWorld();
    expect(await createGrantVerifierApi(VAULT_BETA, w.deps).verifyForRelease(args())).toEqual({ ok: false });
    expect(w.tenantsAddressed).toEqual([]);
  });

  it("a consumer deployment not in PROVIDERS, or registered to another tenant, is ok:false", async () => {
    for (const deployment of ["ghost-test", "beta-mail", "vault-test", "Browser-Test", ""]) {
      const w = fakeWorld();
      audit = captureAudit();
      expect(await createGrantVerifierApi(VAULT, w.deps).verifyForRelease(args({ deployment })), deployment).toEqual({ ok: false });
      expect(w.tenantsAddressed).toEqual([]);
      expect(w.usersAddressed).toEqual([]);
      const code = deployment === "Browser-Test" || deployment === "" ? "invalid" : "consumer";
      expect(refusedLines(audit.lines), deployment).toEqual([expect.objectContaining({ code })]);
      audit.restore();
      audit = undefined;
    }
    // beta-mail is beta's caller: vault-beta serving tenant beta reaches the tenant
    const w = fakeWorld();
    await createGrantVerifierApi(VAULT_BETA, w.deps).verifyForRelease(args({ tenant: "beta", deployment: "beta-mail" }));
    expect(w.tenantsAddressed).toEqual(["beta"]);
  });

  it("an unlinked principal is ok:false and no user object is addressed", async () => {
    const w = fakeWorld();
    audit = captureAudit();
    expect(await createGrantVerifierApi(VAULT, w.deps).verifyForRelease(args({ principal: "eve@example.com" }))).toEqual({ ok: false });
    expect(w.tenantsAddressed).toEqual(["acme"]);
    expect(w.resolveCalls).toEqual([["browser-test", "eve@example.com"]]);
    expect(w.usersAddressed).toEqual([]);
    expect(refusedLines(audit.lines)).toEqual([expect.objectContaining({ code: "principal", consumer: "browser-test" })]);
    // a removed user, or a malformed answer, is the same
    for (const user of [resolved({ status: "removed" }), { ...resolved(), userId: "not-an-id" }]) {
      const w2 = fakeWorld();
      w2.links.set(`browser-test\0${PRINCIPAL}`, user as ReturnType<typeof resolved>);
      const r = await createGrantVerifierApi(VAULT, w2.deps)
        .verifyForRelease(args())
        .catch((e: Error) => e.message);
      expect([{ ok: false }, "papers-please: unavailable"]).toContainEqual(r);
      expect(w2.usersAddressed).toEqual([]);
    }
  });

  it("a principal linked to another user than the pinned one is ok:false (code approver) and no user object is addressed (P3-14)", async () => {
    // the principal was relinked: it now resolves to OTHER_USER_ID, while SCOPES still pins USER_ID
    const w = fakeWorld();
    w.links.set(`browser-test\0${PRINCIPAL}`, resolved({ userId: OTHER_USER_ID }));
    audit = captureAudit();
    expect(await createGrantVerifierApi(VAULT, w.deps).verifyForRelease(args())).toEqual({ ok: false });
    expect(w.resolveCalls).toEqual([["browser-test", PRINCIPAL]]);
    expect(w.usersAddressed).toEqual([]);
    expect(w.verifyCalls).toEqual([]);
    const lines = refusedLines(audit.lines);
    expect(lines).toEqual([expect.objectContaining({ code: "approver", consumer: "browser-test", verifier: "vault-test" })]);
    // refs and codes only: neither pin nor either user id reaches the line
    const text = JSON.stringify(audit.lines);
    for (const clear of [PIN, await approverRefOf("acme", OTHER_USER_ID), USER_ID, OTHER_USER_ID, PRINCIPAL]) expect(text).not.toContain(clear);
    // a pin of the same user in another tenant is another approver
    const w2 = fakeWorld();
    expect(await createGrantVerifierApi(VAULT, w2.deps).verifyForRelease(args({ approverRef: await approverRefOf("beta", USER_ID) }))).toEqual({ ok: false });
    expect(w2.usersAddressed).toEqual([]);
    // once SCOPES pins the user the principal is linked to now, the verify goes through
    const w3 = fakeWorld();
    w3.links.set(`browser-test\0${PRINCIPAL}`, resolved({ userId: OTHER_USER_ID }));
    expect(await createGrantVerifierApi(VAULT, w3.deps).verifyForRelease(args({ approverRef: await approverRefOf("acme", OTHER_USER_ID) }))).toMatchObject({ ok: true });
    expect(w3.usersAddressed).toEqual([["acme", OTHER_USER_ID]]);
  });

  it("over real stores: after a relink to bob, a pin of alice releases nothing from bob's grant and leaves it unburned; bob's pin then releases it once (P3-14)", async () => {
    const h = new Harness();
    const aliceId = await h.alice();
    const alicePin = h.pin;
    // relink the principal to bob
    const bobId = await h.inTenant((s) => {
      const { userId } = createUser(s, { email: "bob@example.com", role: "user" });
      expect(unlinkPrincipal(s, "browser-test", PRINCIPAL)).toBe(true);
      linkPrincipal(s, { deployment: "browser-test", principal: PRINCIPAL, userId, via: "admin" });
      return userId;
    });
    await h.inUser(bobId, (s) => enrolled(s));
    const grantId = await h.redeemedGrant(bobId);
    const verifier = createGrantVerifierApi(VAULT, h.verifierDeps);
    audit = captureAudit();
    expect(await verifier.verifyForRelease(args({ grantId, approverRef: alicePin }))).toEqual({ ok: false });
    expect(refusedLines(audit.lines).map((l) => l.code)).toEqual(["approver"]);
    expect(h.usersAddressed).toEqual([]);
    const row = () => h.inUser(bobId, (s) => s.storage.sql.exec<{ releasedAt: number | null }>(`SELECT releasedAt FROM "grant" WHERE grantId = ?`, grantId).one());
    expect((await row()).releasedAt).toBeNull();
    expect(audit.lines.filter((l) => l.event === "grant.verified-for-release")).toEqual([]);
    const bobPin = await approverRefOf("acme", bobId);
    expect(await verifier.verifyForRelease(args({ grantId, approverRef: bobPin }))).toMatchObject({ ok: true });
    expect(await verifier.verifyForRelease(args({ grantId, approverRef: bobPin }))).toEqual({ ok: false });
    expect((await row()).releasedAt).toBe(T0);
    expect(h.usersAddressed.map(([, u]) => u)).toEqual([bobId, bobId]);
    expect(aliceId).not.toBe(bobId);
  });

  it("tenant/deployment in VERIFIERS props are never read from arguments; extra argument keys are dropped", async () => {
    const w = fakeWorld();
    const smuggled = args({
      verifier: "vault-beta",
      userId: "CCCCCCCCCCCCCCCCCCCCCC",
      targetKey: "e".repeat(64),
      releaseRef: "d".repeat(64),
      contract: 0,
      provider: "browser",
    } as Record<string, unknown>);
    const r = await createGrantVerifierApi(VAULT, w.deps).verifyForRelease(smuggled);
    expect(r).toEqual({ ok: true, leaseSeconds: 15, expiresAt: new Date(T0 + 600_000).toISOString() });
    expect(w.usersAddressed).toEqual([["acme", USER_ID]]);
    expect(w.verifyCalls).toEqual([
      {
        verifier: "vault-test",
        deployment: "browser-test",
        principal: PRINCIPAL,
        sessionRef: SESSION,
        grantId: GRANT_ID,
        capability: CAPABILITY,
        targetKey: await targetKey(TARGET),
        releaseRef: await releaseRefOf(REF, VERSION),
        approverRef: PIN,
        liveHostsCap: 5,
      },
    ]);
    // no version: OPT(undefined), not the empty string
    const w2 = fakeWorld();
    await createGrantVerifierApi(VAULT, w2.deps).verifyForRelease(args({ version: undefined }));
    expect((w2.verifyCalls[0] as { releaseRef: string }).releaseRef).toBe(await releaseRefOf(REF));
  });

  it("malformed arguments are ok:false (code invalid) and address nothing", async () => {
    const getter = args();
    Object.defineProperty(getter, "principal", { get: () => PRINCIPAL, enumerable: true });
    const bad: unknown[] = [
      null,
      "x",
      [args()],
      getter,
      args({ principal: "" }),
      args({ principal: "p".repeat(257) }),
      args({ principal: "a‮b" }),
      args({ sessionRef: "0123" }),
      args({ sessionRef: "0123456789ABCDEF" }),
      args({ grantId: "short" }),
      args({ capability: "" }),
      args({ capability: "c".repeat(257) }),
      args({ target: { kind: "Host", value: HOST_VALUE } }),
      args({ target: { kind: "host", value: "" } }),
      args({ target: null as never }),
      args({ ref: "a/b" }),
      args({ ref: "r".repeat(129) }),
      args({ ref: ".." }),
      args({ version: "" }),
      args({ version: "v".repeat(65) }),
      args({ version: 7 as never }),
      args({ deployment: "Bad Name" }),
      // P3-14: the pin is required and exactly 32 lower-case hex
      args({ approverRef: undefined }),
      args({ approverRef: "" }),
      args({ approverRef: PIN.toUpperCase() }),
      args({ approverRef: PIN.slice(1) }),
      args({ approverRef: `${PIN}0` }),
      args({ approverRef: "PASTE_APPROVER_REF" }),
      args({ approverRef: 1 as never }),
    ];
    for (const a of bad) {
      const w = fakeWorld();
      audit = captureAudit();
      expect(await createGrantVerifierApi(VAULT, w.deps).verifyForRelease(a as VerifyForReleaseArgs)).toEqual({ ok: false });
      expect(w.tenantsAddressed).toEqual([]);
      expect(w.usersAddressed).toEqual([]);
      const lines = refusedLines(audit.lines);
      expect(lines).toHaveLength(1);
      expect(["invalid", "tenant"]).toContain(lines[0]!.code);
      audit.restore();
      audit = undefined;
    }
  });

  it("the refusal code names the step: a tenant accessor is code tenant, a field accessor or bad value after it is code invalid (simplify A6)", async () => {
    const tenantGetter = args();
    Object.defineProperty(tenantGetter, "tenant", { get: () => "acme", enumerable: true });
    const capGetter = args();
    Object.defineProperty(capGetter, "capability", { get: () => "gmail.send", enumerable: true });
    const cases: [unknown, string][] = [
      [null, "tenant"],
      [[args()], "tenant"],
      [tenantGetter, "tenant"],
      [capGetter, "invalid"],
      [args({ sessionRef: "0123" }), "invalid"],
      [args({ deployment: "Bad Name" }), "invalid"],
      [args({ ref: ".." }), "invalid"],
      [args({ target: null as never }), "invalid"],
    ];
    for (const [a, code] of cases) {
      const w = fakeWorld();
      audit = captureAudit();
      expect(await createGrantVerifierApi(VAULT, w.deps).verifyForRelease(a as VerifyForReleaseArgs)).toEqual({ ok: false });
      expect(refusedLines(audit.lines).map((l) => l.code)).toEqual([code]);
      audit.restore();
      audit = undefined;
    }
  });

  it("every ok:false is exactly { ok: false }", async () => {
    const answers: unknown[] = [
      { ok: false },
      { ok: false, reason: "revoked" },
      { ok: true },
      { ok: true, leaseSeconds: "15", expiresAt: "x" },
      { ok: true, leaseSeconds: 15 },
      { ok: "true", leaseSeconds: 15, expiresAt: new Date(T0).toISOString() },
      null,
      undefined,
      "ok",
    ];
    for (const answer of answers) {
      const w = fakeWorld();
      w.answer = answer;
      audit = captureAudit();
      const r = await createGrantVerifierApi(VAULT, w.deps).verifyForRelease(args());
      expect(r, JSON.stringify(answer)).toEqual({ ok: false });
      expect(Object.keys(r)).toEqual(["ok"]);
      expect(refusedLines(audit.lines)).toEqual([expect.objectContaining({ code: "grant", consumer: "browser-test" })]);
      audit.restore();
      audit = undefined;
    }
    // a success carries exactly the three contract fields, rebuilt
    const w = fakeWorld();
    w.answer = { ok: true, leaseSeconds: 15, expiresAt: new Date(T0).toISOString(), grantId: GRANT_ID, extra: 1 };
    const r = await createGrantVerifierApi(VAULT, w.deps).verifyForRelease(args());
    expect(Object.keys(r).sort()).toEqual(["expiresAt", "leaseSeconds", "ok"]);
  });

  it("a fault in the tenant or user object throws unavailable, never a partial answer", async () => {
    const w = fakeWorld();
    w.fail = new Error("SQLITE detail with vault-user@example.com");
    const e = await createGrantVerifierApi(VAULT, w.deps)
      .verifyForRelease(args())
      .catch((x: unknown) => x as Error);
    expect((e as Error).message).toBe("papers-please: unavailable");
  });
});

describe("createGrantVerifierApi: verifier identity (G2, G5)", () => {
  it("an unparseable VERIFIERS throws registry_mismatch and writes one line", async () => {
    for (const env of [{ VERIFIERS: "{" }, { VERIFIERS: '{"vault-test":{"tenants":["gamma"]}}' }, { VERIFIERS: "{}" }, { TENANTS: "[]" }]) {
      const w = fakeWorld(env);
      audit = captureAudit();
      await expect(createGrantVerifierApi(VAULT, w.deps).verifyForRelease(args())).rejects.toThrow("papers-please: registry_mismatch");
      expect(audit.lines).toEqual([expect.objectContaining({ event: "verifier.registry-mismatch", code: "registry_mismatch", verifier: "vault-test" })]);
      expect(w.tenantsAddressed).toEqual([]);
      audit.restore();
      audit = undefined;
    }
  });

  // The entrypoint's config gate now refuses a malformed VERIFIERS first, as `unavailable`, and stops the whole
  // Worker (decision 103, test/integration/site.test.ts); this logic-level check stays as defence in depth.
  it("a malformed VERIFIERS makes every verifyForRelease throw, whatever the arguments, and addresses nothing (review L2)", async () => {
    const malformed = ["{", "[]", "null", '{"vault-test":{"tenants":[]}}', '{"vault-test":{"tenants":"acme"}}', '{"Vault Test":{"tenants":["acme"]}}'];
    const calls: unknown[] = [args(), args({ tenant: "beta" }), args({ ref: "a/b" }), args({ principal: "eve@example.com" }), null, {}];
    for (const VERIFIERS of malformed) {
      const w = fakeWorld({ VERIFIERS });
      audit = captureAudit();
      const api = createGrantVerifierApi(VAULT, w.deps);
      for (const a of calls) {
        await expect(api.verifyForRelease(a as VerifyForReleaseArgs), `${VERIFIERS} ${JSON.stringify(a)}`).rejects.toThrow("papers-please: registry_mismatch");
      }
      expect(audit.lines).toHaveLength(calls.length);
      for (const l of audit.lines) expect(l).toMatchObject({ event: "verifier.registry-mismatch", code: "registry_mismatch" });
      expect(w.tenantsAddressed).toEqual([]);
      expect(w.usersAddressed).toEqual([]);
      audit.restore();
      audit = undefined;
    }
  });

  it("unknown deployments, extra props and old contracts throw on every call, re-checked each time", async () => {
    const cases: [unknown, string][] = [
      [{ contract: 2, deployment: "vault-ghost" }, "registry_mismatch"],
      [{ contract: 2, deployment: "vault-test", tenant: "acme" }, "registry_mismatch"],
      [null, "registry_mismatch"],
      [{ contract: 0, deployment: "vault-test" }, "contract_mismatch"],
      [{ contract: 1, deployment: "vault-test" }, "contract_mismatch"],
      [{ contract: VAULT_CONTRACT + 1, deployment: "vault-test" }, "contract_mismatch"],
    ];
    for (const [props, code] of cases) {
      const w = fakeWorld();
      audit = captureAudit();
      const api = createGrantVerifierApi(props, w.deps);
      await expect(api.verifyForRelease(args())).rejects.toThrow(`papers-please: ${code}`);
      await expect(api.verifyForRelease(args())).rejects.toThrow(`papers-please: ${code}`);
      expect(audit.lines).toHaveLength(2);
      for (const l of audit.lines) expect(l).toMatchObject({ event: "verifier.registry-mismatch", code });
      expect(w.tenantsAddressed).toEqual([]);
      audit.restore();
      audit = undefined;
    }
  });

  it("GRANT_VERIFIER_API_METHODS lists seven methods: the two factories' objects have exactly the two interfaces' methods (SB21)", () => {
    const api = createGrantVerifierApi(VAULT, fakeWorld().deps);
    const five = ["checkDeviceRequest", "noteEntryLabels", "verifyDeviceRelease", "verifyForRelease", "verifySiteRelease"];
    expect(Object.keys(api).sort()).toEqual(five);
    const sign = createDeviceSignVerifier(VAULT, { env: testEnv(), deviceTenantDo: () => ({}) as never, signUserDo: () => ({}) as never, now: () => T0 });
    expect(Object.keys(sign).sort()).toEqual(["noteSignKeyLabel", "verifyDeviceSign"]);
    expect(GRANT_VERIFIER_API_METHODS).toHaveLength(7);
    expect([...GRANT_VERIFIER_API_METHODS].sort()).toEqual([...five, "noteSignKeyLabel", "verifyDeviceSign"].sort());
    expectTypeOf<(typeof GRANT_VERIFIER_API_METHODS)[number]>().toEqualTypeOf<keyof GrantVerifierApi | keyof GrantVerifierSignApi>();
  });

  it("audit lines carry digests only (no principal, ref, host)", async () => {
    audit = captureAudit();
    const h = new Harness();
    const userId = await h.alice();
    const grantId = await h.redeemedGrant(userId);
    const v = createGrantVerifierApi(VAULT, h.verifierDeps);
    await v.verifyForRelease(args({ grantId, approverRef: h.pin }));
    await v.verifyForRelease(args({ grantId, approverRef: h.pin }));
    await v.verifyForRelease(args({ grantId, approverRef: h.pin, tenant: "beta" }));
    await v.verifyForRelease(args({ grantId, approverRef: h.pin, principal: "eve@example.com" }));
    await v.verifyForRelease(args({ grantId, approverRef: h.pin, ref: "a/b" }));
    await createGrantVerifierApi({ contract: 2, deployment: "vault-ghost" }, h.verifierDeps)
      .verifyForRelease(args({ grantId, approverRef: h.pin }))
      .catch(() => undefined);
    const text = audit.lines.map((l) => JSON.stringify(l)).join("\n");
    expect(audit.lines.filter((l) => String(l.event).startsWith("verifier.") || l.event === "grant.verified-for-release").length).toBeGreaterThanOrEqual(5);
    for (const secret of [PRINCIPAL, "eve@example.com", REF, HOST_VALUE, grantId, await releaseRefOf(REF, VERSION), await targetKey(TARGET)]) {
      expect(text).not.toContain(secret);
    }
    const refused = refusedLines(audit.lines).find((l) => l.code === "grant");
    expect(refused?.grantRef).toMatch(/^[0-9a-f]{12}$/);
  });
});

describe("createGrantVerifierApi: a failing audit sink (CR#5)", () => {
  it("a throwing audit sink on a registry mismatch still yields the real refusal code", async () => {
    const spy = vi.spyOn(console, "log").mockImplementation(() => {
      throw new Error("log sink down");
    });
    try {
      for (const [props, code] of [
        [{ contract: VAULT_CONTRACT + 1, deployment: "vault-test" }, "contract_mismatch"],
        [{ contract: 2, deployment: "vault-ghost" }, "registry_mismatch"],
      ] as const) {
        const w = fakeWorld();
        await expect(createGrantVerifierApi(props, w.deps).verifyForRelease(args())).rejects.toThrow(`papers-please: ${code}`);
      }
      expect(spy).toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
  });
});

// ---------------------------------------------------------------------------
// RS-10: verifySiteRelease, and the live-hosts cap read from the tenant's policy

const SITE = "release-check.example.com";
const SITE_TARGET = { kind: "site", value: SITE } as const;
/** Three entries on the site, in strict host byte order (RS4). */
const SITE_ENTRIES: SiteReleaseEntry[] = [
  { host: "a.release-check.example.com", ref: "ppdevitem00000000000000011" },
  { host: "b.release-check.example.com", ref: "ppdevitem00000000000000012", version: "3" },
  { host: "release-check.example.com", ref: "ppdevitem00000000000000013" },
];

function siteArgs(o: Record<string, unknown> = {}): VerifySiteReleaseArgs {
  return {
    tenant: "acme",
    deployment: "browser-test",
    principal: PRINCIPAL,
    sessionRef: SESSION,
    grantId: GRANT_ID,
    capability: CAPABILITY,
    target: { ...SITE_TARGET },
    entries: SITE_ENTRIES.map((e) => ({ ...e })),
    approverRef: PIN,
    ...o,
  } as VerifySiteReleaseArgs;
}

/**
 * A tier-2 grant on the browser caller's binding written straight into `userId`'s object (the create and decide of a
 * set are RS-08's): a reusable grant for an hour, so no redeem is needed. `set` writes a site set grant over `entries`,
 * otherwise a single release grant on `host`.
 */
async function seededGrant(
  h: Harness,
  userId: string,
  o: { entries?: SiteReleaseEntry[]; host?: string; site?: string } = {},
): Promise<string> {
  const site = o.site ?? SITE;
  const single = o.entries === undefined;
  const host = o.host ?? HOST_VALUE;
  const targetKeyValue = single ? await targetKey({ kind: "host", value: host }) : await targetKey({ kind: "site", value: site });
  const releaseRef = single ? await releaseRefOf(REF, VERSION) : await siteReleaseSetRefOf(site, o.entries!);
  const hosts = single ? [host] : o.entries!.map((e) => e.host);
  return h.inUser(userId, (s) => {
    const { approvalId } = seedRow(s, { tier: 2 });
    const g = writeGrant(s.storage, {
      deployment: "browser-test",
      principal: PRINCIPAL,
      sessionRef: SESSION,
      capability: CAPABILITY,
      targetKey: targetKeyValue,
      approvalId,
      requestDigest: crypto.randomUUID().replaceAll("-", "").padEnd(64, "0"),
      displayDigest: "2".repeat(64),
      grant: { reuseSeconds: 3600 },
      approvedAt: s.now(),
      release: { releaseRef, windowMs: 600_000, hosts },
    });
    return g.grantId;
  });
}

/** Stores a new tenant policy whose only change is the live-hosts cap. */
function setCap(h: Harness, cap: number): Promise<unknown> {
  return h.inTenant((s) => {
    const doc = structuredClone(DEFAULT_POLICY) as unknown as { limits: Record<string, number> } & Record<string, unknown>;
    doc.limits.liveReleasedHostsPerSession = cap;
    return setPolicy(s, doc, "admin-user-id", s.now());
  });
}

const CAP_REFUSAL = { ok: false, code: "too_many_live_hosts", retryAfterSeconds: 42 } as const;

describe("verifySiteRelease: the full path over real stores (RS-10)", () => {
  it("verifySiteRelease releases a valid set and writes one grant.verified-for-release line", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const grantId = await seededGrant(h, userId, { entries: SITE_ENTRIES });
    const verifier = createGrantVerifierApi(VAULT, h.verifierDeps);
    audit = captureAudit();
    const r = await verifier.verifySiteRelease(siteArgs({ grantId, approverRef: h.pin }));
    expect(r).toEqual({ ok: true, leaseSeconds: 15, expiresAt: new Date(T0 + 3_600_000).toISOString() });
    expect(audit.lines.filter((l) => l.event === "grant.verified-for-release")).toHaveLength(1);
    expect(refusedLines(audit.lines)).toEqual([]);
    expect(h.usersAddressed).toEqual([["acme", userId]]);
    const row = await h.inUser(userId, (s) => s.storage.sql.exec<{ releasedAt: number | null }>(`SELECT releasedAt FROM "grant" WHERE grantId = ?`, grantId).one());
    expect(row.releasedAt).toBe(T0);
    // the line carries refs only: no host, site, ref or principal in clear
    const text = JSON.stringify(audit.lines);
    for (const clear of [SITE, PRINCIPAL, ...SITE_ENTRIES.flatMap((e) => [e.host, e.ref])]) expect(text).not.toContain(clear);
  });

  it("a set grant whose stored releaseHosts is unreadable is unavailable, never counted as one host (SEC-PP finding 2)", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const grantId = await seededGrant(h, userId, { entries: SITE_ENTRIES });
    // as a rolled-back build would have written it: the set ref, no hosts
    await h.inUser(userId, (s) => s.storage.sql.exec(`UPDATE "grant" SET releaseHosts = NULL WHERE grantId = ?`, grantId));
    const verifier = createGrantVerifierApi(VAULT, h.verifierDeps);
    await expect(verifier.verifySiteRelease(siteArgs({ grantId, approverRef: h.pin }))).rejects.toThrow("papers-please: unavailable");
    const row = await h.inUser(userId, (s) => s.storage.sql.exec<{ releasedAt: number | null }>(`SELECT releasedAt FROM "grant" WHERE grantId = ?`, grantId).one());
    expect(row.releasedAt).toBeNull();
  });

  it("a set grant is not released by verifyForRelease, nor a single grant by verifySiteRelease", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const setId = await seededGrant(h, userId, { entries: SITE_ENTRIES });
    const singleId = await seededGrant(h, userId, { host: SITE });
    const verifier = createGrantVerifierApi(VAULT, h.verifierDeps);
    // a single release of one of the set's entries, on the site as a host or as the site target
    for (const target of [{ kind: "host", value: SITE }, { ...SITE_TARGET }]) {
      expect(await verifier.verifyForRelease(args({ grantId: setId, approverRef: h.pin, target, ref: SITE_ENTRIES[2]!.ref, version: undefined }))).toEqual({ ok: false });
    }
    // a "set" naming the single grant's id
    expect(await verifier.verifySiteRelease(siteArgs({ grantId: singleId, approverRef: h.pin }))).toEqual({ ok: false });
    // each still releases through its own method
    expect(await verifier.verifySiteRelease(siteArgs({ grantId: setId, approverRef: h.pin }))).toMatchObject({ ok: true });
    expect(await verifier.verifyForRelease(args({ grantId: singleId, approverRef: h.pin, target: { kind: "host", value: SITE } }))).toMatchObject({ ok: true });
  });

  it("verifySiteRelease refuses changed, reordered or added entries", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const grantId = await seededGrant(h, userId, { entries: SITE_ENTRIES });
    const verifier = createGrantVerifierApi(VAULT, h.verifierDeps);
    const changed: SiteReleaseEntry[][] = [
      SITE_ENTRIES.map((e, i) => (i === 0 ? { ...e, ref: "ppdevitem00000000000000099" } : { ...e })),
      SITE_ENTRIES.map((e, i) => (i === 1 ? { host: e.host, ref: e.ref } : { ...e })),
      SITE_ENTRIES.map((e, i) => (i === 2 ? { ...e, version: "1" } : { ...e })),
      SITE_ENTRIES.map((e, i) => (i === 0 ? { ...e, host: "c.release-check.example.com" } : { ...e })).sort((p, q) => (p.host < q.host ? -1 : 1)),
      [...SITE_ENTRIES.map((e) => ({ ...e })), { host: "z.release-check.example.com", ref: "ppdevitem00000000000000014" }],
      SITE_ENTRIES.slice(0, 2).map((e) => ({ ...e })),
    ];
    audit = captureAudit();
    for (const entries of changed) {
      expect(await verifier.verifySiteRelease(siteArgs({ grantId, approverRef: h.pin, entries })), JSON.stringify(entries)).toEqual({ ok: false });
    }
    expect(refusedLines(audit.lines).map((l) => l.code)).toEqual(changed.map(() => "grant"));
    // reordered: refused as invalid before any object is addressed (the encoding has no ref for it)
    const before = h.usersAddressed.length;
    const tenantsBefore = h.tenantsAddressed.length;
    audit.restore();
    audit = captureAudit();
    const reordered = [SITE_ENTRIES[1]!, SITE_ENTRIES[0]!, SITE_ENTRIES[2]!].map((e) => ({ ...e }));
    expect(await verifier.verifySiteRelease(siteArgs({ grantId, approverRef: h.pin, entries: reordered }))).toEqual({ ok: false });
    expect(refusedLines(audit.lines).map((l) => l.code)).toEqual(["invalid"]);
    expect(h.usersAddressed).toHaveLength(before);
    expect(h.tenantsAddressed).toHaveLength(tenantsBefore);
    // none of them marked the grant: the exact set still releases
    expect(await verifier.verifySiteRelease(siteArgs({ grantId, approverRef: h.pin }))).toMatchObject({ ok: true });
  });

  it("the tenant's cap reaches the release: a set of three is refused at cap 2 with no lease to wait for, and releases once the policy allows 3", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const grantId = await seededGrant(h, userId, { entries: SITE_ENTRIES });
    const verifier = createGrantVerifierApi(VAULT, h.verifierDeps);
    await setCap(h, 2);
    audit = captureAudit();
    expect(await verifier.verifySiteRelease(siteArgs({ grantId, approverRef: h.pin }))).toEqual({ ok: false, code: "too_many_live_hosts", retryAfterSeconds: 3600 });
    expect(refusedLines(audit.lines)).toEqual([expect.objectContaining({ event: "verifier.refused", verifier: "vault-test", code: "live_hosts", consumer: "browser-test" })]);
    expect(audit.lines.filter((l) => l.event === "grant.verified-for-release")).toEqual([]);
    expect(audit.lines).toHaveLength(1);
    await setCap(h, 3);
    expect(await verifier.verifySiteRelease(siteArgs({ grantId, approverRef: h.pin }))).toMatchObject({ ok: true });
  });

  it("a single release over the tenant's cap is refused with the earliest lease end as its retry-after", async () => {
    const h = new Harness();
    const userId = await h.alice();
    await setCap(h, 1);
    const first = await seededGrant(h, userId, { host: "one.example.com" });
    h.clock.set(T0 + 1000);
    // approved a second later, so its own expiry (its release deadline) is after the first's lease end (RS16)
    const second = await seededGrant(h, userId, { host: "two.example.com" });
    const verifier = createGrantVerifierApi(VAULT, h.verifierDeps);
    expect(await verifier.verifyForRelease(args({ grantId: first, approverRef: h.pin, target: { kind: "host", value: "one.example.com" } }))).toMatchObject({ ok: true });
    audit = captureAudit();
    // the first (reusable for an hour) is live until T0 + 3600 s
    expect(await verifier.verifyForRelease(args({ grantId: second, approverRef: h.pin, target: { kind: "host", value: "two.example.com" } }))).toEqual({
      ok: false,
      code: "too_many_live_hosts",
      retryAfterSeconds: 3599,
    });
    expect(refusedLines(audit.lines).map((l) => l.code)).toEqual(["live_hosts"]);
  });
});

describe("verifySiteRelease and the cap: refusals over recording fakes (RS-10)", () => {
  it("verifySiteRelease passes the site's target key, the set ref and the tenant's cap to the user object", async () => {
    const w = fakeWorld();
    const r = await createGrantVerifierApi(VAULT, w.deps).verifySiteRelease(siteArgs({ ref: REF, version: VERSION, releaseRef: "d".repeat(64), targetKey: "e".repeat(64) }));
    expect(r).toEqual({ ok: true, leaseSeconds: 15, expiresAt: new Date(T0 + 600_000).toISOString() });
    expect(w.order).toEqual(["resolvePrincipal", "currentPolicy", "verifyForRelease"]);
    expect(w.verifyCalls).toEqual([
      {
        verifier: "vault-test",
        deployment: "browser-test",
        principal: PRINCIPAL,
        sessionRef: SESSION,
        grantId: GRANT_ID,
        capability: CAPABILITY,
        targetKey: await targetKey(SITE_TARGET),
        releaseRef: await siteReleaseSetRefOf(SITE, SITE_ENTRIES),
        approverRef: PIN,
        liveHostsCap: 5,
        // the set's hosts, bound by the set ref, so the cap counts them all (SEC-PP finding 2)
        siteHosts: SITE_ENTRIES.map((e) => e.host),
      },
    ]);
  });

  it("verifySiteRelease refuses a set whose hosts are not under the site, before the user object", async () => {
    const outside: unknown[] = [
      [{ host: "a.release-check.example.com", ref: REF }, { host: "example.org", ref: "ppdevitem00000000000000002" }],
      [{ host: "a.release-check.example.com", ref: REF }, { host: "evilrelease-check.example.com", ref: "ppdevitem00000000000000002" }],
      [{ host: "a.release-check.example.com", ref: REF }, { host: "example.com", ref: "ppdevitem00000000000000002" }],
    ];
    for (const entries of outside) {
      const w = fakeWorld();
      audit = captureAudit();
      expect(await createGrantVerifierApi(VAULT, w.deps).verifySiteRelease(siteArgs({ entries })), JSON.stringify(entries)).toEqual({ ok: false });
      expect(w.tenantsAddressed).toEqual([]);
      expect(w.usersAddressed).toEqual([]);
      expect(refusedLines(audit.lines)).toEqual([expect.objectContaining({ event: "verifier.refused", code: "invalid" })]);
      audit.restore();
      audit = undefined;
    }
    // two hosts on two sites of a shared suffix, named under the suffix as the "site"
    const w = fakeWorld();
    const entries = [
      { host: "a.github.io", ref: REF },
      { host: "b.github.io", ref: "ppdevitem00000000000000002" },
    ];
    expect(await createGrantVerifierApi(VAULT, w.deps).verifySiteRelease(siteArgs({ target: { kind: "site", value: "io" }, entries }))).toEqual({ ok: false });
    expect(w.usersAddressed).toEqual([]);
  });

  it("malformed set arguments are ok:false (code invalid) and address nothing", async () => {
    const getterEntry = { ...SITE_ENTRIES[0]! };
    Object.defineProperty(getterEntry, "host", { get: () => SITE_ENTRIES[0]!.host, enumerable: true });
    const getterEntries = siteArgs();
    Object.defineProperty(getterEntries, "entries", { get: () => SITE_ENTRIES, enumerable: true });
    const sparse: unknown[] = [SITE_ENTRIES[0], SITE_ENTRIES[1]];
    sparse.length = 3;
    const sixteenPlus = Array.from({ length: 17 }, (_, i) => ({ host: `h${String(i).padStart(2, "0")}.${SITE}`, ref: REF }));
    // the site target: own data properties of a plain record, exactly kind and value (review F1)
    const getterKind = { value: SITE } as Record<string, unknown>;
    Object.defineProperty(getterKind, "kind", { get: () => "site", enumerable: true });
    class SiteTarget {
      kind = "site";
      value = SITE;
    }
    const huge: unknown[] = [];
    huge.length = 4294967295;
    const bad: unknown[] = [
      siteArgs({ target: { kind: "site", value: SITE, extra: 1 } }),
      siteArgs({ target: getterKind }),
      siteArgs({ target: new SiteTarget() }),
      siteArgs({ target: Object.create({ kind: "site", value: SITE }) }),
      siteArgs({ target: ["site", SITE] }),
      siteArgs({ entries: huge }),
      siteArgs({ target: { kind: "host", value: SITE } }),
      siteArgs({ target: { kind: "site", value: "Release-Check.example.com" } }),
      siteArgs({ target: { kind: "site", value: "" } }),
      siteArgs({ target: null }),
      siteArgs({ entries: undefined }),
      siteArgs({ entries: "x" }),
      siteArgs({ entries: {} }),
      siteArgs({ entries: [] }),
      siteArgs({ entries: [SITE_ENTRIES[0]] }),
      siteArgs({ entries: sixteenPlus }),
      siteArgs({ entries: sparse }),
      siteArgs({ entries: [getterEntry, SITE_ENTRIES[1], SITE_ENTRIES[2]] }),
      getterEntries,
      siteArgs({ entries: [{ ...SITE_ENTRIES[0], extra: 1 }, SITE_ENTRIES[1], SITE_ENTRIES[2]] }),
      siteArgs({ entries: [{ ...SITE_ENTRIES[0], version: undefined }, SITE_ENTRIES[1], SITE_ENTRIES[2]] }),
      siteArgs({ entries: [{ ...SITE_ENTRIES[0], version: "" }, SITE_ENTRIES[1], SITE_ENTRIES[2]] }),
      siteArgs({ entries: [{ ...SITE_ENTRIES[0], ref: "a/b" }, SITE_ENTRIES[1], SITE_ENTRIES[2]] }),
      siteArgs({ entries: [null, SITE_ENTRIES[1], SITE_ENTRIES[2]] }),
      siteArgs({ entries: [SITE_ENTRIES[0], SITE_ENTRIES[0], SITE_ENTRIES[2]] }),
      siteArgs({ entries: [{ ...SITE_ENTRIES[0], host: "A.release-check.example.com" }, SITE_ENTRIES[1], SITE_ENTRIES[2]] }),
      siteArgs({ approverRef: "PASTE_APPROVER_REF" }),
      siteArgs({ sessionRef: "0123" }),
      siteArgs({ deployment: "Bad Name" }),
    ];
    for (const a of bad) {
      const w = fakeWorld();
      audit = captureAudit();
      expect(await createGrantVerifierApi(VAULT, w.deps).verifySiteRelease(a as VerifySiteReleaseArgs)).toEqual({ ok: false });
      expect(w.tenantsAddressed).toEqual([]);
      expect(w.usersAddressed).toEqual([]);
      expect(refusedLines(audit.lines).map((l) => l.code)).toEqual(["invalid"]);
      audit.restore();
      audit = undefined;
    }
  });

  it("the entry count is checked before any entry is read (review F2)", async () => {
    for (const length of [1, 17, 4294967295]) {
      const reads: string[] = [];
      const backing: unknown[] = SITE_ENTRIES.map((e) => ({ ...e }));
      backing.length = length;
      const entries = new Proxy(backing, {
        getOwnPropertyDescriptor: (t, k) => {
          if (typeof k === "string" && /^\d+$/.test(k)) reads.push(k);
          return Reflect.getOwnPropertyDescriptor(t, k);
        },
        get: (t, k, r) => {
          if (typeof k === "string" && /^\d+$/.test(k)) reads.push(k);
          return Reflect.get(t, k, r);
        },
      });
      const w = fakeWorld();
      expect(await createGrantVerifierApi(VAULT, w.deps).verifySiteRelease(siteArgs({ entries })), String(length)).toEqual({ ok: false });
      expect(reads, String(length)).toEqual([]);
      expect(w.usersAddressed).toEqual([]);
    }
  });

  it("verifySiteRelease runs the same tenant, consumer, principal and approver steps", async () => {
    const cases: [(w: FakeWorld) => VerifySiteReleaseArgs, string][] = [
      [() => siteArgs({ tenant: "beta" }), "tenant"],
      [() => siteArgs({ deployment: "ghost-test" }), "consumer"],
      [() => siteArgs({ principal: "eve@example.com" }), "principal"],
      [(w) => (w.links.set(`browser-test\0${PRINCIPAL}`, resolved({ userId: OTHER_USER_ID })), siteArgs()), "approver"],
    ];
    for (const [make, code] of cases) {
      const w = fakeWorld();
      audit = captureAudit();
      expect(await createGrantVerifierApi(VAULT, w.deps).verifySiteRelease(make(w)), code).toEqual({ ok: false });
      expect(w.usersAddressed).toEqual([]);
      expect(w.order).not.toContain("currentPolicy");
      expect(refusedLines(audit.lines).map((l) => l.code)).toEqual([code]);
      audit.restore();
      audit = undefined;
    }
  });

  it("the cap refusal answers too_many_live_hosts with retryAfterSeconds and writes exactly one verifier.refused line with code live_hosts", async () => {
    for (const method of ["verifyForRelease", "verifySiteRelease"] as const) {
      const w = fakeWorld();
      w.answer = { ...CAP_REFUSAL, extra: "dropped" };
      audit = captureAudit();
      const api = createGrantVerifierApi(VAULT, w.deps);
      const r = method === "verifyForRelease" ? await api.verifyForRelease(args()) : await api.verifySiteRelease(siteArgs());
      expect(r, method).toStrictEqual(CAP_REFUSAL);
      expect(Object.keys(r).sort()).toEqual(["code", "ok", "retryAfterSeconds"]);
      expect(audit.lines, method).toHaveLength(1);
      expect(audit.lines[0], method).toMatchObject({ event: "verifier.refused", verifier: "vault-test", code: "live_hosts", consumer: "browser-test" });
      expect(audit.lines[0]!.grantRef).toMatch(/^[0-9a-f]{12}$/);
      audit.restore();
      audit = undefined;
    }
    // the retry-after is passed through unchanged; the vault clamps it to 1..3600
    for (const retryAfterSeconds of [1, 3600, 7200]) {
      const w = fakeWorld();
      w.answer = { ok: false, code: "too_many_live_hosts", retryAfterSeconds };
      expect(await createGrantVerifierApi(VAULT, w.deps).verifyForRelease(args())).toEqual({ ok: false, code: "too_many_live_hosts", retryAfterSeconds });
    }
  });

  it("every other refusal still answers { ok: false } with no code", async () => {
    const answers: unknown[] = [
      { ok: false, code: "too_many_live_hosts" },
      { ok: false, code: "too_many_live_hosts", retryAfterSeconds: 0 },
      { ok: false, code: "too_many_live_hosts", retryAfterSeconds: -5 },
      { ok: false, code: "too_many_live_hosts", retryAfterSeconds: 1.5 },
      { ok: false, code: "too_many_live_hosts", retryAfterSeconds: "60" },
      { ok: false, code: "too_many_live_hosts", retryAfterSeconds: Number.NaN },
      { ok: false, code: "too_many_live_hosts", retryAfterSeconds: Number.POSITIVE_INFINITY },
      { ok: false, code: "no_grant", retryAfterSeconds: 60 },
      { ok: false, code: "unavailable" },
      { ok: false, retryAfterSeconds: 60 },
      { ok: "false", code: "too_many_live_hosts", retryAfterSeconds: 60 },
    ];
    for (const method of ["verifyForRelease", "verifySiteRelease"] as const) {
      for (const answer of answers) {
        const w = fakeWorld();
        w.answer = answer;
        audit = captureAudit();
        const api = createGrantVerifierApi(VAULT, w.deps);
        const r = method === "verifyForRelease" ? await api.verifyForRelease(args()) : await api.verifySiteRelease(siteArgs());
        expect(r, `${method} ${JSON.stringify(answer)}`).toStrictEqual({ ok: false });
        expect(refusedLines(audit.lines).map((l) => l.code)).toEqual(["grant"]);
        audit.restore();
        audit = undefined;
      }
    }
  });

  it("verifyForRelease passes the tenant's current cap; a policy change takes effect on the next verify", async () => {
    const w = fakeWorld();
    const api = createGrantVerifierApi(VAULT, w.deps);
    await api.verifyForRelease(args());
    expect(w.order).toEqual(["resolvePrincipal", "currentPolicy", "verifyForRelease"]);
    (w.policy as TenantPolicy).limits.liveReleasedHostsPerSession = 2;
    await api.verifyForRelease(args());
    (w.policy as TenantPolicy).limits.liveReleasedHostsPerSession = 100;
    await api.verifySiteRelease(siteArgs());
    expect(w.verifyCalls.map((c) => (c as { liveHostsCap: number }).liveHostsCap)).toEqual([5, 2, 100]);
  });

  it("over real stores, a policy change takes effect on the next verify with no restart", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const first = await seededGrant(h, userId, { host: "one.example.com" });
    const second = await seededGrant(h, userId, { host: "two.example.com" });
    const verifier = createGrantVerifierApi(VAULT, h.verifierDeps);
    await setCap(h, 1);
    expect(await verifier.verifyForRelease(args({ grantId: first, approverRef: h.pin, target: { kind: "host", value: "one.example.com" } }))).toMatchObject({ ok: true });
    const second1 = () => verifier.verifyForRelease(args({ grantId: second, approverRef: h.pin, target: { kind: "host", value: "two.example.com" } }));
    expect(await second1()).toMatchObject({ ok: false, code: "too_many_live_hosts" });
    await setCap(h, 2);
    expect(await second1()).toMatchObject({ ok: true });
    expect(h.policyReads).toBe(3);
  });

  it("a policy read that fails, or a cap outside 1..100, is unavailable and addresses no user object", async () => {
    const w = fakeWorld();
    w.policyFail = new Error("SQLITE detail with vault-user@example.com");
    await expect(createGrantVerifierApi(VAULT, w.deps).verifyForRelease(args())).rejects.toThrow("papers-please: unavailable");
    expect(w.usersAddressed).toEqual([]);
    const caps: unknown[] = [0, 101, 1.5, "5", null, undefined, Number.NaN];
    for (const cap of caps) {
      for (const method of ["verifyForRelease", "verifySiteRelease"] as const) {
        const w2 = fakeWorld();
        (w2.policy as { limits: Record<string, unknown> }).limits.liveReleasedHostsPerSession = cap;
        const api = createGrantVerifierApi(VAULT, w2.deps);
        const p = method === "verifyForRelease" ? api.verifyForRelease(args()) : api.verifySiteRelease(siteArgs());
        await expect(p, `${method} ${String(cap)}`).rejects.toThrow("papers-please: unavailable");
        expect(w2.usersAddressed).toEqual([]);
      }
    }
    // only own data properties count: an inherited cap or limits is a fault (review F3)
    const inherited: unknown[] = [
      { limits: Object.create({ liveReleasedHostsPerSession: 5 }) },
      Object.create({ limits: { liveReleasedHostsPerSession: 5 } }),
    ];
    for (const policy of [null, {}, { limits: null }, ...inherited]) {
      const w3 = fakeWorld();
      w3.policy = policy;
      await expect(createGrantVerifierApi(VAULT, w3.deps).verifyForRelease(args())).rejects.toThrow("papers-please: unavailable");
      expect(w3.usersAddressed).toEqual([]);
    }
  });
});

describe("release grants keep the standard once lifetime (CR#1)", () => {
  const caller = { principal: PRINCIPAL, sessionRef: SESSION };

  it("a provider sending release gets no longer redeem or check life than 300 s", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const api = createProviderApi(BROWSER, h.providerDeps);
    // approve at T0 without redeeming: at 300 s the redeem is refused
    const req = await request({ tier: 2, principal: PRINCIPAL, capability: CAPABILITY, target: { ...TARGET }, release: { ref: REF, version: VERSION } });
    const p = await api.requestApproval(req);
    if (p.status !== "pending") throw new Error(p.status);
    const decision: Decision = {
      outcome: "approved",
      actor: { issuer: "https://idp-acme.example.test", subject: "alice" },
      assurance: { userVerified: true, authTime: Math.floor(h.clock.now() / 1000), method: "passkey" },
      evidence: { credentialRef: "abcdefabcdef" },
    };
    await h.inUser(userId, (s) => applyDecision(s, { approvalId: p.approvalId, decision, actorUserId: userId }, { auditPort: recordingPort() }));
    const redeemArgs = { caller, capability: CAPABILITY, target: { ...TARGET }, requestDigest: REQUEST_DIGEST, displayDigest: req.displayDigest };
    h.clock.set(T0 + 300_000);
    expect(await api.redeemGrant(redeemArgs)).toEqual({ ok: false });
    // redeemed before 300 s: the redeem answers the 5-minute expiry and checkGrant ends at 300 s
    h.clock.set(T0 + 299_000);
    const r = await api.redeemGrant(redeemArgs);
    expect(r).toMatchObject({ ok: true, mode: "once", expiresAt: new Date(T0 + 300_000).toISOString() });
    const grantId = (r as { grantId: string }).grantId;
    expect((await api.checkGrant({ caller, grantId })).valid).toBe(true);
    h.clock.set(T0 + 300_000);
    expect((await api.checkGrant({ caller, grantId })).valid).toBe(false);
  });

  it("verifyForRelease still honours the release window (600 s) after the redeem life ended", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const grantId = await h.redeemedGrant(userId);
    const verifier = createGrantVerifierApi(VAULT, h.verifierDeps);
    h.clock.set(T0 + 600_000);
    expect(await verifier.verifyForRelease(args({ grantId, approverRef: h.pin }))).toEqual({ ok: false });
    h.clock.set(T0 + 400_000);
    expect(await verifier.verifyForRelease(args({ grantId, approverRef: h.pin }))).toEqual({ ok: true, leaseSeconds: 15, expiresAt: new Date(T0 + 600_000).toISOString() });
  });
});

// ---------------------------------------------------------------------------
// verifyDeviceRelease (phase 4b P4B-11; D3, D14, D17, D26, D28, D43, D46, D48)

const RELEASE_PATH = "/device/v1/release";
const CLIENT = "192.0.2.1";

interface TestDevice {
  deviceId: string;
  publicKey: string;
  privateKey: CryptoKey;
}

async function newDeviceKey(): Promise<TestDevice> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point), privateKey: pair.privateKey };
}

function newNonce(): string {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
}

const HALF_ORDER = (P256_ORDER - 1n) / 2n;

/** A low-S P1363 signature of `base` by `d` (WebCrypto may give high S; PROTOCOL §9.3 step 8 refuses it). */
async function lowS(d: TestDevice, base: string): Promise<Uint8Array> {
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, d.privateKey, new TextEncoder().encode(base)));
  let s = 0n;
  for (const b of sig.slice(32)) s = (s << 8n) | BigInt(b);
  if (s > HALF_ORDER) {
    s = P256_ORDER - s;
    for (let i = 63; i >= 32; i--) {
      sig[i] = Number(s & 0xffn);
      s >>= 8n;
    }
  }
  return sig;
}

interface SignOptions {
  authority?: string;
  path?: string;
  created?: number;
  nonce?: string;
}

/** `VerifyDeviceReleaseArgs` as the vault forwards them, for `body` signed by `d` at `nowMs` (PROTOCOL §9.1). */
async function signedRelease(d: TestDevice, body: string | Uint8Array, nowMs: number, o: SignOptions = {}): Promise<VerifyDeviceReleaseArgs> {
  const bytes = typeof body === "string" ? new TextEncoder().encode(body) : body;
  const contentDigest = await contentDigestOf(bytes);
  const params = signatureParams(o.created ?? Math.floor(nowMs / 1000), o.nonce ?? newNonce(), d.deviceId);
  const base = signatureBase("POST", o.authority ?? HOST, o.path ?? RELEASE_PATH, contentDigest, params);
  return {
    host: HOST,
    method: "POST",
    rawPath: RELEASE_PATH,
    query: "",
    contentDigest,
    signatureInput: `pp=${params}`,
    signature: `pp=:${b64Encode(await lowS(d, base))}:`,
    body: b64urlEncode(bytes),
    clientAddress: CLIENT,
  };
}

function deviceLines(lines: Record<string, unknown>[]): Record<string, unknown>[] {
  return lines.filter((l) => l.event === "device.request-refused");
}

describe("verifyDeviceRelease: the full path over real stores", () => {
  it("a release verified through the RPC returns the stored entries and the owner's approverRef", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    const r = await api.verifyDeviceRelease(await signedRelease(d, a.text, h.clock.now()));
    expect(r).toStrictEqual({
      ok: true,
      tenant: "acme",
      deviceId: d.deviceId,
      approvalId: a.approvalId,
      requestDigest: a.requestDigest,
      recipientKey: a.recipientKey,
      approverRef: h.pin,
      entries: [
        { name: "ACCOUNT", ref: "cf-acct", field: "account id" },
        { name: "TOKEN", ref: "cf-prod-ref-marker", version: "4", field: "credential" },
      ],
    });
    expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
    expect(await h.grantMarks(userId, a.approvalId)).toStrictEqual({ consumedAt: T0, releasedAt: T0 });
    // rate limited by client address with P4B-10's key shape, before the key lookup
    expect(h.limiterKeys).toEqual([`device:ip4:${CLIENT}`]);
    expect(h.deviceUsersAddressed).toEqual([["acme", userId]]);
    // the owner's service got the verified call, the body unchanged, the tenant's policy and the props deployment
    const call = h.releaseCalls[0] as Record<string, unknown>;
    expect(Object.keys(call).sort()).toEqual(["body", "policy", "verified", "verifier"]);
    expect(call.verifier).toBe("vault-test");
    expect(call.body).toBe(b64urlEncode(new TextEncoder().encode(a.text)));
    expect(Object.keys(call.verified as object).sort()).toEqual(["created", "keyid", "nonce"]);
    expect((call.verified as Record<string, unknown>).keyid).toBe(d.deviceId);
  });

  it("a second call is no_grant, and a replay of the same request is 401 invalid_signature", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    const first = await signedRelease(d, a.text, h.clock.now());
    expect((await api.verifyDeviceRelease(first)).ok).toBe(true);
    expect(await api.verifyDeviceRelease(await signedRelease(d, a.text, h.clock.now()))).toStrictEqual({ ok: false, code: "no_grant" });
    expect(await api.verifyDeviceRelease({ ...first })).toStrictEqual({ ok: false, http: 401, reason: "invalid_signature" });
  });

  it("two concurrent releases of one grant with different nonces and a byte-identical copy of the first give exactly ok, no_grant and 401 invalid_signature", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    const first = await signedRelease(d, a.text, h.clock.now());
    const second = await signedRelease(d, a.text, h.clock.now());
    const answers = await Promise.all([api.verifyDeviceRelease(first), api.verifyDeviceRelease(second), api.verifyDeviceRelease({ ...first })]);
    const kinds = answers.map((r) => (r.ok ? "ok" : "code" in r ? r.code : `${r.http} ${"reason" in r ? r.reason : ""}`)).sort();
    expect(kinds).toEqual(["401 invalid_signature", "no_grant", "ok"]);
    expect(await h.grantMarks(userId, a.approvalId)).toStrictEqual({ consumedAt: T0, releasedAt: T0 });
  });

  it("a signed body the vault's parse would refuse (BOM, invalid UTF-8, an extra member, a duplicate member) is 400 and marks nothing", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    const enc = (t: string) => new TextEncoder().encode(t);
    const inner = a.text.slice(1, -1);
    const bodies: Uint8Array[] = [
      new Uint8Array([0xef, 0xbb, 0xbf, ...enc(a.text)]),
      new Uint8Array([...enc(a.text.slice(0, -1)), 0xff, 0x7d]),
      enc(`{${inner},"extra":1}`),
      enc(`{${inner},"approvalId":"${a.approvalId}"}`),
      enc(`{${inner}`),
      enc(`[${a.text}]`),
    ];
    for (const b of bodies) {
      expect(await api.verifyDeviceRelease(await signedRelease(d, b, h.clock.now()))).toStrictEqual({ ok: false, http: 400 });
      expect(await h.grantMarks(userId, a.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
    }
    // whitespace and member order are accepted, as the vault accepts them
    const o = JSON.parse(a.text) as Record<string, string>;
    const relaxed = ` {"recipientKey":"${o.recipientKey}", "requestDigest":"${o.requestDigest}", "approvalId":"${o.approvalId}"}\n`;
    expect((await api.verifyDeviceRelease(await signedRelease(d, relaxed, h.clock.now()))).ok).toBe(true);
  });

  it("each signature failure returns its http answer, and nothing is marked", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    const now = h.clock.now();
    const good = () => signedRelease(d, a.text, now);
    const stranger = await newDeviceKey();
    const cases: [string, Promise<VerifyDeviceReleaseArgs>, unknown][] = [
      ["no signature header", good().then(({ signature: _s, ...x }) => x), { ok: false, http: 401, reason: "invalid_signature" }],
      ["no content-digest header", good().then(({ contentDigest: _c, ...x }) => x), { ok: false, http: 401, reason: "invalid_signature" }],
      ["a malformed signature-input", good().then((x) => ({ ...x, signatureInput: `${x.signatureInput} ` })), { ok: false, http: 401, reason: "invalid_signature" }],
      ["created 61 s ago", signedRelease(d, a.text, now, { created: Math.floor(now / 1000) - 61 }), { ok: false, http: 401, reason: "stale" }],
      ["created 61 s ahead", signedRelease(d, a.text, now, { created: Math.floor(now / 1000) + 61 }), { ok: false, http: 401, reason: "stale" }],
      ["a key not enrolled at the tenant", signedRelease(stranger, a.text, now), { ok: false, http: 401, reason: "unknown_device" }],
      ["a content-digest of other bytes", good().then(async (x) => ({ ...x, contentDigest: await contentDigestOf(new Uint8Array([1])) })), { ok: false, http: 401, reason: "invalid_signature" }],
      ["a body other than the signed one", good().then((x) => ({ ...x, body: b64urlEncode(new TextEncoder().encode(`${a.text} `)) })), { ok: false, http: 401, reason: "invalid_signature" }],
      ["signed for another authority", signedRelease(d, a.text, now, { authority: "approve-beta.example.test" }), { ok: false, http: 401, reason: "invalid_signature" }],
      ["signed for another path", signedRelease(d, a.text, now, { path: "/device/v1/approvals" }), { ok: false, http: 401, reason: "invalid_signature" }],
      ["signed by another key", good().then(async (x) => ({ ...x, signature: (await signedRelease(stranger, a.text, now)).signature })), { ok: false, http: 401, reason: "invalid_signature" }],
    ];
    for (const [name, args, answer] of cases) expect(await api.verifyDeviceRelease(await args), name).toStrictEqual(answer);
    expect(h.deviceUsersAddressed).toEqual([]);
    expect(await h.grantMarks(userId, a.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
    expect((await api.verifyDeviceRelease(await good())).ok).toBe(true);
  });

  it("a revoked or expired device that signs correctly is 403 and its owner's object is not addressed", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const revoked = await h.device(userId);
    const r = await h.approvedRelease(userId, revoked);
    const expiring = await h.device(userId, { expiresAt: T0 + 5_000 });
    const e = await h.approvedRelease(userId, expiring);
    await h.inTenant((s) => deviceDirectoryRpc(s).revokeDevice({ deviceId: revoked.deviceId, userId }));
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    expect(await api.verifyDeviceRelease(await signedRelease(revoked, r.text, h.clock.now()))).toStrictEqual({ ok: false, http: 403 });
    // a revoked key that signs badly is still a signature failure
    expect(await api.verifyDeviceRelease({ ...(await signedRelease(revoked, r.text, h.clock.now())), body: b64urlEncode(new Uint8Array([0x7b, 0x7d])) })).toStrictEqual({
      ok: false,
      http: 401,
      reason: "invalid_signature",
    });
    h.clock.advance(10_000);
    expect(await api.verifyDeviceRelease(await signedRelease(expiring, e.text, h.clock.now()))).toStrictEqual({ ok: false, http: 403 });
    expect(h.deviceUsersAddressed).toEqual([]);
    expect(await h.grantMarks(userId, r.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
    expect(await h.grantMarks(userId, e.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
  });

  it("release for an approved grant after markRemoved and before deprovision is refused and marks nothing", async () => {
    audit = captureAudit();
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    // the directory half of a deprovision only (P4B-21a): the user object's half has not run
    expect(await h.inTenant((s) => directoryRpc(s).markRemoved(userId))).toEqual({ ok: true, changed: true });
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    expect(await api.verifyDeviceRelease(await signedRelease(d, a.text, h.clock.now()))).toStrictEqual({ ok: false, http: 403 });
    expect(h.deviceUsersAddressed).toEqual([]);
    expect(await h.grantMarks(userId, a.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
    expect(audit.lines.filter((l) => l.event === "grant.verified-for-release")).toEqual([]);
    expect(h.port.rows.filter((r) => (r as { event?: unknown }).event === "grant.verified-for-release")).toEqual([]);
  });

  it("extra argument keys are dropped; host never selects the authority beyond its tenant's configured host", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    const now = h.clock.now();
    // a host that is not exactly a configured host names no tenant: no_grant, nothing addressed
    for (const host of ["APPROVE-ACME.example.test", `${HOST}:443`, `${HOST}.`, ` ${HOST}`, "approve-beta.example.test", "evil.example.com", "", 7, undefined]) {
      expect(await api.verifyDeviceRelease({ ...(await signedRelease(d, a.text, now)), host: host as string }), String(host)).toStrictEqual({ ok: false, code: "no_grant" });
    }
    expect(h.deviceTenantsAddressed).toEqual([]);
    expect(h.limiterKeys).toEqual([]);
    // a request signed for the host it was sent to, when that is not the tenant's configured host, does not verify
    expect(await api.verifyDeviceRelease(await signedRelease(d, a.text, now, { authority: "approve-acme.example.test:8443" }))).toStrictEqual({
      ok: false,
      http: 401,
      reason: "invalid_signature",
    });
    // smuggled members are never read
    const smuggled = {
      ...(await signedRelease(d, a.text, now)),
      tenant: "beta",
      verifier: "vault-beta",
      deployment: "vault-beta",
      authority: "evil.example.com",
      userId: OTHER_USER_ID,
      keyid: "ppd_x",
      approverRef: "0".repeat(32),
      policy: { version: 99 },
    } as VerifyDeviceReleaseArgs;
    const r = await api.verifyDeviceRelease(smuggled);
    expect(r).toMatchObject({ ok: true, tenant: "acme", approverRef: h.pin, deviceId: d.deviceId });
    expect(h.deviceUsersAddressed).toEqual([["acme", userId]]);
    expect((h.releaseCalls[0] as { verifier: string }).verifier).toBe("vault-test");
  });

  it("audit lines carry refs only: no body, header, key or value text", async () => {
    audit = captureAudit();
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    const now = h.clock.now();
    const sent: VerifyDeviceReleaseArgs[] = [];
    const send = async (x: VerifyDeviceReleaseArgs) => {
      sent.push(x);
      return api.verifyDeviceRelease(x);
    };
    await send({ ...(await signedRelease(d, a.text, now)), rawPath: "/device/v1/approvals" });
    await send(await signedRelease(d, a.text, now, { created: Math.floor(now / 1000) - 120 }));
    await send(await signedRelease(d, `{${a.text.slice(1, -1)},"x":1}`, now));
    await send(await signedRelease(d, a.text, now));
    await send(await signedRelease(d, a.text, now));
    const text = JSON.stringify(audit.lines);
    for (const x of sent) {
      for (const v of [x.body, x.signature, x.signatureInput, x.contentDigest]) expect(text).not.toContain(String(v));
    }
    for (const secret of [d.publicKey, a.recipientKey, a.approvalId, a.requestDigest, "cf-prod-ref-marker", "prod-argv-marker", "laptop-name-marker", CLIENT]) {
      expect(text).not.toContain(secret);
    }
    // one line per refusal (the three refusals before the owner, and the second release's no_grant)
    const refused = deviceLines(audit.lines);
    expect(refused.map((l) => [l.http, l.code])).toEqual([
      [404, "not_found"],
      [401, "stale"],
      [400, "invalid_request"],
      [undefined, "no_grant"],
    ]);
    expect(refused.every((l) => l.tenant === "acme")).toBe(true);
  });
});

/** A world where the device ports are recording fakes and the device key is real (the signature step runs as in production). */
interface DeviceWorld {
  deps: VerifierDeps;
  key: TestDevice;
  limiterKeys: string[];
  allow: boolean | "throw";
  lookups: string[];
  lookup: unknown;
  lookupFail?: Error;
  policyFail?: Error;
  releaseFail?: Error;
  answer: unknown;
  policy: unknown;
  tenantsAddressed: string[];
  usersAddressed: [string, string][];
  releaseCalls: unknown[];
  okAnswer: Record<string, unknown>;
  noteCalls: unknown[];
  noteAnswer: unknown;
  noteFail?: Error;
}

async function deviceWorld(): Promise<DeviceWorld> {
  const key = await newDeviceKey();
  const okAnswer = {
    ok: true,
    deviceId: key.deviceId,
    approvalId: "s4sjL-9Cycp7mqG-tLJbtQ",
    requestDigest: "65cb90bda19d6aee286a495f060f61fc1f79fc36e742b813b1c97cb955753d07",
    recipientKey: (await newDeviceKey()).publicKey,
    approverRef: await approverRefOf("acme", USER_ID),
    entries: [{ name: "TOKEN", ref: "cf-prod", field: "credential" }],
  };
  const w: DeviceWorld = {
    deps: undefined as unknown as VerifierDeps,
    key,
    limiterKeys: [],
    allow: true,
    lookups: [],
    lookup: { status: "active", userId: USER_ID, publicKey: key.publicKey, expiresAt: null, expired: false },
    answer: okAnswer,
    policy: { version: 1, marker: "policy-object" },
    tenantsAddressed: [],
    usersAddressed: [],
    releaseCalls: [],
    okAnswer,
    noteCalls: [],
    noteAnswer: { ok: true },
  };
  const tenant: VerifierDeviceTenantPort = {
    lookupDevice: async (id) => {
      w.lookups.push(id);
      if (w.lookupFail) throw w.lookupFail;
      return w.lookup as Awaited<ReturnType<VerifierDeviceTenantPort["lookupDevice"]>>;
    },
    currentPolicy: async () => {
      if (w.policyFail) throw w.policyFail;
      return w.policy as Awaited<ReturnType<VerifierDeviceTenantPort["currentPolicy"]>>;
    },
  };
  const user: VerifierDeviceUserPort = {
    deviceRelease: async (a) => {
      w.releaseCalls.push(a);
      if (w.releaseFail) throw w.releaseFail;
      return w.answer as Awaited<ReturnType<VerifierDeviceUserPort["deviceRelease"]>>;
    },
    noteEntryLabels: async (a) => {
      w.noteCalls.push(a);
      if (w.noteFail) throw w.noteFail;
      return w.noteAnswer as Awaited<ReturnType<VerifierDeviceUserPort["noteEntryLabels"]>>;
    },
  };
  w.deps = {
    env: testEnv({
      SITE_RATE_LIMIT: {
        limit: async ({ key: k }: { key: string }) => {
          w.limiterKeys.push(k);
          if (w.allow === "throw") throw new Error("limiter down");
          return { success: w.allow };
        },
      },
    } as unknown as Partial<Env>),
    tenantDo: () => {
      throw new Error("verifyForRelease port reached");
    },
    userDo: () => {
      throw new Error("verifyForRelease port reached");
    },
    deviceTenantDo: (t) => {
      w.tenantsAddressed.push(t);
      return tenant;
    },
    deviceUserDo: (t, id) => {
      w.usersAddressed.push([t, id]);
      return user;
    },
    now: () => T0,
  };
  return w;
}

const signedNow = (w: DeviceWorld, body = '{"a":1}') => signedRelease(w.key, body, T0);

describe("verifyDeviceRelease: refusals before any object", () => {
  it("a verifier whose VERIFIERS entry does not list the tenant gets no_grant and no object is addressed", async () => {
    audit = captureAudit();
    const w = await deviceWorld();
    // vault-beta serves beta only; acme's host names acme
    expect(await createGrantVerifierApi(VAULT_BETA, w.deps).verifyDeviceRelease(await signedNow(w))).toStrictEqual({ ok: false, code: "no_grant" });
    for (const raw of [null, undefined, "x", [], 7]) {
      expect(await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease(raw as unknown as VerifyDeviceReleaseArgs)).toStrictEqual({ ok: false, code: "no_grant" });
    }
    expect(w.tenantsAddressed).toEqual([]);
    expect(w.usersAddressed).toEqual([]);
    expect(w.limiterKeys).toEqual([]);
    expect(deviceLines(audit.lines)[0]).toMatchObject({ event: "device.request-refused", code: "no_grant" });
    expect(deviceLines(audit.lines)).toHaveLength(6);
  });

  it("a tenant that does not serve pp (no DEVICE_SERVER_KEYS entry) is 404 and no object is addressed", async () => {
    const w = await deviceWorld();
    const r = await createGrantVerifierApi(VAULT_BETA, w.deps).verifyDeviceRelease({ ...(await signedNow(w)), host: "approve-beta.example.test" });
    expect(r).toStrictEqual({ ok: false, http: 404 });
    expect(w.tenantsAddressed).toEqual([]);
    expect(w.limiterKeys).toEqual([]);
  });

  it("a configured tenant host that is not a canonical, port-less authority is 404 with one config.invalid line, before the limiter (D14)", async () => {
    audit = captureAudit();
    const odd = "approve-acme.example.test:8443";
    for (const host of [odd, odd, "Approve-Acme.example.test"]) {
      const w = await deviceWorld();
      w.deps.tenantOfHost = (h) => (h === host ? { tenant: "acme", host, identity: { kind: "access" } } : null);
      expect(await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease({ ...(await signedNow(w)), host }), host).toStrictEqual({ ok: false, http: 404 });
      expect(w.limiterKeys).toEqual([]);
      expect(w.tenantsAddressed).toEqual([]);
    }
    // one line per distinct bad host in this isolate, with no host text
    expect(audit.lines.filter((l) => l.event === "config.invalid")).toHaveLength(2);
    expect(JSON.stringify(audit.lines)).not.toMatch(/8443|Approve-Acme/);
  });

  it("the exact target, method, query, body size, header bounds and client address are checked in that order, before the limiter", async () => {
    const w = await deviceWorld();
    const api = createGrantVerifierApi(VAULT, w.deps);
    const base = await signedNow(w);
    const big = (n: number) => b64urlEncode(new Uint8Array(n));
    const cases: [string, Record<string, unknown>, unknown][] = [
      ["a trailing slash", { rawPath: `${RELEASE_PATH}/` }, { ok: false, http: 404 }],
      ["another target", { rawPath: "/device/v1/approvals" }, { ok: false, http: 404 }],
      ["a percent-encoded target", { rawPath: "/device/v1/%72elease" }, { ok: false, http: 404 }],
      ["no path", { rawPath: undefined }, { ok: false, http: 404 }],
      ["the wrong target and method", { rawPath: "/x", method: "GET" }, { ok: false, http: 404 }],
      ["GET", { method: "GET" }, { ok: false, http: 405 }],
      ["post", { method: "post" }, { ok: false, http: 405 }],
      ["a query", { query: "a=b" }, { ok: false, http: 400 }],
      ["a bare ?", { query: "?" }, { ok: false, http: 400 }],
      ["no query member", { query: undefined }, { ok: false, http: 400 }],
      ["a method error before a query error", { method: "PUT", query: "a" }, { ok: false, http: 405 }],
      ["65 537 bytes", { body: big(65_537) }, { ok: false, http: 413 }],
      ["a huge string", { body: "A".repeat(200_000) }, { ok: false, http: 413 }],
      ["a non-canonical body", { body: "AB==" }, { ok: false, http: 400 }],
      ["a body with + and /", { body: "a+b/" }, { ok: false, http: 400 }],
      ["a non-string body", { body: 7 }, { ok: false, http: 400 }],
      ["a 4 097-character signature-input", { signatureInput: `pp=${"a".repeat(4_094)}` }, { ok: false, http: 400 }],
      ["a 4 097-character signature", { signature: "x".repeat(4_097) }, { ok: false, http: 400 }],
      ["a 4 097-character content-digest", { contentDigest: "x".repeat(4_097) }, { ok: false, http: 400 }],
      ["a comma-joined repeated signature", { signature: `${base.signature}, ${base.signature}` }, { ok: false, http: 400 }],
      ["a comma-joined repeated signature-input", { signatureInput: `${base.signatureInput}, ${base.signatureInput}` }, { ok: false, http: 400 }],
      ["a comma-joined repeated content-digest", { contentDigest: `${base.contentDigest}, ${base.contentDigest}` }, { ok: false, http: 400 }],
      ["a non-string header", { signature: 7 }, { ok: false, http: 400 }],
      ["a non-string client address", { clientAddress: 7 }, { ok: false, http: 400 }],
      ["no client address", { clientAddress: undefined }, { ok: false, http: 400 }],
      ["a 65-character client address", { clientAddress: "1".repeat(65) }, { ok: false, http: 400 }],
      ["a client address with a NUL", { clientAddress: "a\u0000b" }, { ok: false, http: 400 }],
      ["a non-ASCII client address", { clientAddress: "\u00fcnknown" }, { ok: false, http: 400 }],
      ["a client address above Latin-1", { clientAddress: "\u0100" }, { ok: false, http: 400 }],
      ["a client address with a space", { clientAddress: "192.0.2.1 " }, { ok: false, http: 400 }],
      ["a client address with a line break", { clientAddress: "192.0.2.1\n" }, { ok: false, http: 400 }],
    ];
    for (const [name, o, answer] of cases) {
      const x: Record<string, unknown> = { ...base, ...o };
      for (const [k, v] of Object.entries(o)) if (v === undefined) delete x[k];
      expect(await api.verifyDeviceRelease(x as unknown as VerifyDeviceReleaseArgs), name).toStrictEqual(answer);
    }
    expect(w.limiterKeys).toEqual([]);
    expect(w.tenantsAddressed).toEqual([]);
    // 4 096 characters in each signature header pass the header step (they fail later, at the signature, never with 400)
    for (const [name, o] of [
      ["signature-input", { signatureInput: `pp=${"a".repeat(4_093)}` }],
      ["signature", { signature: "x".repeat(4_096) }],
      ["content-digest", { contentDigest: "x".repeat(4_096) }],
    ] as const) {
      expect(Object.values(o)[0]!.length, name).toBe(4_096);
      const r = await api.verifyDeviceRelease({ ...base, ...o } as unknown as VerifyDeviceReleaseArgs);
      expect(r, name).not.toMatchObject({ http: 400 });
      expect(r, name).toMatchObject({ ok: false, http: 401 });
    }
    // 65 536 bytes are not too large (they fail later, at the signature)
    expect(await api.verifyDeviceRelease({ ...base, body: big(65_536) })).toStrictEqual({ ok: false, http: 401, reason: "invalid_signature" });
  });

  it("an accessor in the arguments is never called", async () => {
    const w = await deviceWorld();
    const api = createGrantVerifierApi(VAULT, w.deps);
    let called = 0;
    for (const k of ["host", "rawPath", "method", "query", "body", "signature", "clientAddress"]) {
      const x = { ...(await signedNow(w)) } as Record<string, unknown>;
      Object.defineProperty(x, k, {
        enumerable: true,
        get: () => {
          called++;
          return "x";
        },
      });
      const r = await api.verifyDeviceRelease(x as unknown as VerifyDeviceReleaseArgs);
      expect(r, k).toStrictEqual(k === "host" ? { ok: false, code: "no_grant" } : k === "rawPath" ? { ok: false, http: 404 } : k === "method" ? { ok: false, http: 405 } : { ok: false, http: 400 });
    }
    expect(called).toBe(0);
  });

  it("the rate limit applies by client address before the key lookup; unknown is one shared bucket", async () => {
    const w = await deviceWorld();
    const api = createGrantVerifierApi(VAULT, w.deps);
    w.allow = false;
    expect(await api.verifyDeviceRelease(await signedNow(w))).toStrictEqual({ ok: false, http: 429, retryAfterSeconds: 60 });
    w.allow = "throw";
    expect(await api.verifyDeviceRelease(await signedNow(w))).toStrictEqual({ ok: false, http: 429, retryAfterSeconds: 60 });
    expect(w.lookups).toEqual([]);
    expect(w.tenantsAddressed).toEqual([]);
    w.allow = true;
    w.limiterKeys.length = 0;
    for (const clientAddress of ["unknown", "not-an-address", "2001:db8:1:2:3:4:5:6", "2001:db8:1:2:ffff::1", "::ffff:192.0.2.9"]) {
      await api.verifyDeviceRelease({ ...(await signedNow(w)), clientAddress });
    }
    expect(w.limiterKeys).toEqual(["device:ip:unknown", "device:ip:unknown", "device:ip6:2001:db8:1:2::/64", "device:ip6:2001:db8:1:2::/64", "device:ip4:192.0.2.9"]);
  });
});

describe("verifyDeviceRelease: the key lookup, the policy and the owner's answer", () => {
  it("a throwing lookup, policy read or owner call is unavailable (D46), and a lookup failure never reaches the owner", async () => {
    for (const fail of ["lookup", "policy", "release"] as const) {
      const w = await deviceWorld();
      if (fail === "lookup") w.lookupFail = new Error("tenant down");
      if (fail === "policy") w.policyFail = new Error("tenant down");
      if (fail === "release") w.releaseFail = new Error("user down");
      expect(await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease(await signedNow(w)), fail).toStrictEqual({ ok: false, code: "unavailable" });
      expect(w.releaseCalls.length, fail).toBe(fail === "release" ? 1 : 0);
    }
    // a lookup that throws is unavailable even though the verifier would call the key unknown
    const w = await deviceWorld();
    w.lookupFail = new Error("tenant down");
    expect(await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease({ ...(await signedNow(w)), signature: "pp=:x:" })).toStrictEqual({ ok: false, code: "unavailable" });
  });

  it("a lookup row that is pending, unknown or malformed never verifies; a damaged active row is unavailable", async () => {
    const cases: [string, (w: DeviceWorld) => unknown, unknown][] = [
      ["no row", () => null, { ok: false, http: 401, reason: "unknown_device" }],
      ["pending-claim", (w) => ({ status: "pending-claim", userId: null, publicKey: w.key.publicKey, expiresAt: T0 + 1, expired: false }), { ok: false, http: 401, reason: "unknown_device" }],
      ["an unknown status", (w) => ({ status: "weird", userId: USER_ID, publicKey: w.key.publicKey, expiresAt: null, expired: false }), { ok: false, http: 401, reason: "unknown_device" }],
      ["a revoked row", (w) => ({ status: "revoked", userId: USER_ID, publicKey: w.key.publicKey, expiresAt: null, expired: false }), { ok: false, http: 403 }],
      ["an expired row", (w) => ({ status: "active", userId: USER_ID, publicKey: w.key.publicKey, expiresAt: T0 - 1, expired: true }), { ok: false, http: 403 }],
      ["an active row with a bad userId", (w) => ({ status: "active", userId: "bob", publicKey: w.key.publicKey, expiresAt: null, expired: false }), { ok: false, code: "unavailable" }],
      ["an active row with a bad key", () => ({ status: "active", userId: USER_ID, publicKey: "AAAA", expiresAt: null, expired: false }), { ok: false, code: "unavailable" }],
      ["an active row with another device's key", () => ({ status: "active", userId: USER_ID, publicKey: "BLNJ84hBEzCujD1EcxWDuaYFKxNxQwHbFxOS3itx-C9hGqIcM-HDuu5Fg1vzHmHQ2Pa2uXdId9T1_g7gtg_zSLY", expiresAt: null, expired: false }), { ok: false, code: "unavailable" }],
      ["a non-object", () => "active", { ok: false, code: "unavailable" }],
    ];
    for (const [name, row, answer] of cases) {
      const w = await deviceWorld();
      w.lookup = row(w);
      expect(await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease(await signedNow(w)), name).toStrictEqual(answer);
      expect(w.releaseCalls, name).toEqual([]);
      expect(w.lookups, name).toEqual([w.key.deviceId]);
    }
  });

  it("the owner gets exactly the verified call, the raw body, the tenant's policy and the props deployment", async () => {
    const w = await deviceWorld();
    const args = await signedNow(w, '{"approvalId":"x"}');
    await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease(args);
    expect(w.usersAddressed).toEqual([["acme", USER_ID]]);
    expect(w.releaseCalls).toHaveLength(1);
    const call = w.releaseCalls[0] as Record<string, unknown>;
    expect(call).toStrictEqual({
      verified: { keyid: w.key.deviceId, nonce: expect.any(String), created: Math.floor(T0 / 1000) },
      body: args.body,
      policy: w.policy,
      verifier: "vault-test",
    });
    expect(args.signatureInput).toContain(`nonce="${(call.verified as { nonce: string }).nonce}"`);
  });

  it("every owner answer maps to exactly one of the three closed shapes, as a fresh plain object", async () => {
    const pass: unknown[] = [
      { ok: false, code: "no_grant" },
      { ok: false, code: "not_found" },
      { ok: false, code: "policy" },
      { ok: false, code: "unavailable" },
      { ok: false, http: 400 },
      { ok: false, http: 401, reason: "invalid_signature" },
      { ok: false, http: 401, reason: "stale" },
      { ok: false, http: 403 },
    ];
    for (const answer of pass) {
      const w = await deviceWorld();
      w.answer = answer;
      const r = await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease(await signedNow(w));
      expect(r).toStrictEqual(answer);
      expect(r).not.toBe(answer);
      expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
    }
    const w0 = await deviceWorld();
    const ok = w0.okAnswer;
    const malformed: [string, (w: DeviceWorld) => unknown][] = [
      ["undefined", () => undefined],
      ["a string", () => "ok"],
      ["code and http", () => ({ ok: false, code: "no_grant", http: 400 })],
      ["an unknown code", () => ({ ok: false, code: "entry_inactive" })],
      ["a stray member on a code", () => ({ ok: false, code: "no_grant", detail: "x" })],
      ["an unknown status", () => ({ ok: false, http: 500 })],
      ["a 401 without a reason", () => ({ ok: false, http: 401 })],
      ["a 401 with unknown_device", () => ({ ok: false, http: 401, reason: "unknown_device" })],
      ["a 403 with a reason", () => ({ ok: false, http: 403, reason: "stale" })],
      ["ok neither true nor false", () => ({ ...ok, ok: "true" })],
      ["a stray member on ok", (w) => ({ ...w.okAnswer, extra: 1 })],
      ["a tenant member from the owner", (w) => ({ ...w.okAnswer, tenant: "beta" })],
      ["another device", () => ({ ...ok, deviceId: "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w" })],
      ["another approverRef", (w) => ({ ...w.okAnswer, approverRef: "0".repeat(32) })],
      ["a bad approvalId", (w) => ({ ...w.okAnswer, approvalId: "x" })],
      ["a bad requestDigest", (w) => ({ ...w.okAnswer, requestDigest: "A".repeat(64) })],
      ["a bad recipientKey", (w) => ({ ...w.okAnswer, recipientKey: "AAAA" })],
      ["no entries", (w) => ({ ...w.okAnswer, entries: [] })],
      ["an entry with a stray member", (w) => ({ ...w.okAnswer, entries: [{ name: "A", ref: "r", field: "f", value: "secret" }] })],
      ["an entry with a non-string ref", (w) => ({ ...w.okAnswer, entries: [{ name: "A", ref: 1, field: "f" }] })],
      ["entries not an array", (w) => ({ ...w.okAnswer, entries: { 0: { name: "A", ref: "r", field: "f" } } })],
    ];
    for (const [name, answer] of malformed) {
      const w = await deviceWorld();
      w.answer = answer(w);
      expect(await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease(await signedNow(w)), name).toStrictEqual({ ok: false, code: "unavailable" });
    }
    // ok: true is rebuilt member by member with the tenant of host
    const w = await deviceWorld();
    w.answer = { ...w.okAnswer, entries: [{ name: "TOKEN", ref: "cf-prod", field: "credential", version: "4" }] };
    const r = await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease(await signedNow(w));
    expect(r).toStrictEqual({ ...w.okAnswer, tenant: "acme", entries: [{ name: "TOKEN", ref: "cf-prod", version: "4", field: "credential" }] });
    expect(Object.getOwnPropertyNames(r).sort()).toEqual(["approvalId", "approverRef", "deviceId", "entries", "ok", "recipientKey", "requestDigest", "tenant"]);
  });

  it("an owner policy answer is passed on and writes no device.request-refused line here (the owner wrote device.refused)", async () => {
    audit = captureAudit();
    const w = await deviceWorld();
    w.answer = { ok: false, code: "policy" };
    expect(await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease(await signedNow(w))).toStrictEqual({ ok: false, code: "policy" });
    expect(deviceLines(audit.lines)).toEqual([]);
  });

  it("the owner's approverRef is computed before the owner is called: a failure there is unavailable and the owner is never asked", async () => {
    const w = await deviceWorld();
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    let failNow = false;
    const spy = vi.spyOn(crypto.subtle, "digest").mockImplementation((alg, data) => (failNow ? Promise.reject(new Error("digest down")) : digest(alg, data)));
    const policyRead = w.deps.deviceTenantDo;
    w.deps.deviceTenantDo = (t) => {
      const port = policyRead(t);
      return {
        lookupDevice: port.lookupDevice,
        currentPolicy: async () => {
          const p = await port.currentPolicy();
          failNow = true;
          return p;
        },
      };
    };
    try {
      expect(await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease(await signedNow(w))).toStrictEqual({ ok: false, code: "unavailable" });
    } finally {
      spy.mockRestore();
    }
    expect(w.releaseCalls).toEqual([]);
  });

  it("unknown deployments, extra props and old contracts throw before anything is read or addressed", async () => {
    for (const props of [{ contract: 2, deployment: "vault-ghost" }, { contract: 2, deployment: "vault-test", tenant: "acme" }, { contract: 1, deployment: "vault-test" }]) {
      const w = await deviceWorld();
      audit = captureAudit();
      await expect(createGrantVerifierApi(props, w.deps).verifyDeviceRelease(await signedNow(w))).rejects.toThrow(/registry_mismatch|contract_mismatch/);
      expect(w.limiterKeys).toEqual([]);
      expect(w.tenantsAddressed).toEqual([]);
      expect(audit.lines.filter((l) => l.event === "verifier.registry-mismatch")).toHaveLength(1);
      audit.restore();
      audit = undefined;
    }
  });
});

// ---------------------------------------------------------------------------
// checkDeviceRequest (vault-backend VB-23; plan §15 "C6 order", R18): verifyDeviceRelease's steps up to the owner, writing nothing

/** The nonces `userId`'s object holds, for every device. */
function nonceCount(h: Harness, userId: string): Promise<number> {
  return h.inUser(userId, (s) => s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM device_nonce").one().n);
}

/** Raises the tenant's device `minAssurance` above every enrolled test device's (`tpm`). */
function raiseMinAssurance(h: Harness): Promise<unknown> {
  return h.inTenant(async (s) => {
    const p = policyRpc(s);
    const cur = await p.currentPolicy();
    return p.setPolicy({ ...cur, device: { ...cur.device, minAssurance: "enclave-app-bound" } }, "test-admin");
  });
}

describe("checkDeviceRequest: a read-only pre-check over real stores", () => {
  it("checkDeviceRequest passes a validly signed fresh request and touches no owner state", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    const nonces = await nonceCount(h, userId);
    const rows = h.port.rows.length;
    audit = captureAudit();
    const r = await api.checkDeviceRequest(await signedRelease(d, a.text, h.clock.now()));
    // exactly { ok: true }: no device, key, tenant or entry the vault could use instead of the full verify
    expect(r).toStrictEqual({ ok: true });
    expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
    expect(h.deviceUsersAddressed).toEqual([]);
    expect(h.releaseCalls).toEqual([]);
    expect(h.usersAddressed).toEqual([]);
    expect(h.tenantsAddressed).toEqual([]);
    expect(h.deviceTenantsAddressed).toEqual(["acme"]);
    expect(h.limiterKeys).toEqual([`device:ip4:${CLIENT}`]);
    expect(await nonceCount(h, userId)).toBe(nonces);
    expect(await h.grantMarks(userId, a.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
    expect(h.port.rows).toHaveLength(rows);
    expect(audit.lines).toEqual([]);
  });

  it("the same request passes the pre-check twice and then the full verify", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    const nonces = await nonceCount(h, userId);
    const x = await signedRelease(d, a.text, h.clock.now());
    expect(await api.checkDeviceRequest(x)).toStrictEqual({ ok: true });
    expect(await api.checkDeviceRequest({ ...x })).toStrictEqual({ ok: true });
    expect(await nonceCount(h, userId)).toBe(nonces);
    expect(h.deviceUsersAddressed).toEqual([]);
    // the full verify still sees the request as fresh: it records the nonce and marks the grant
    expect(await api.verifyDeviceRelease({ ...x })).toMatchObject({ ok: true, tenant: "acme", deviceId: d.deviceId, approvalId: a.approvalId });
    expect(await nonceCount(h, userId)).toBe(nonces + 1);
    expect(await h.grantMarks(userId, a.approvalId)).toStrictEqual({ consumedAt: T0, releasedAt: T0 });
    // each call drew the per-address limit: a release draws it twice (R18)
    expect(h.limiterKeys).toEqual([`device:ip4:${CLIENT}`, `device:ip4:${CLIENT}`, `device:ip4:${CLIENT}`]);
    // residual (C6): inside the freshness window the pre-check, reading no nonce, still passes the used request; the full verify refuses it
    expect(await api.checkDeviceRequest({ ...x })).toStrictEqual({ ok: true });
    expect(await api.verifyDeviceRelease({ ...x })).toStrictEqual({ ok: false, http: 401, reason: "invalid_signature" });
    expect(await nonceCount(h, userId)).toBe(nonces + 1);
  });

  it("the pre-check does not look at grants: a request with no grant behind it passes, and the full verify refuses it", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    expect((await api.verifyDeviceRelease(await signedRelease(d, a.text, h.clock.now()))).ok).toBe(true);
    // the grant is spent
    const spent = await signedRelease(d, a.text, h.clock.now());
    expect(await api.checkDeviceRequest(spent)).toStrictEqual({ ok: true });
    expect(await api.verifyDeviceRelease({ ...spent })).toStrictEqual({ ok: false, code: "no_grant" });
    // no approval at all
    const o = JSON.parse(a.text) as Record<string, string>;
    const none = await signedRelease(d, JSON.stringify({ ...o, approvalId: "AAAAAAAAAAAAAAAAAAAAAA" }), h.clock.now());
    expect(await api.checkDeviceRequest(none)).toStrictEqual({ ok: true });
    expect(await api.verifyDeviceRelease({ ...none })).toMatchObject({ ok: false });
  });

  it("each signature, freshness, device and policy refusal is the same answer from both methods", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const revoked = await h.device(userId);
    const ra = await h.approvedRelease(userId, revoked);
    const expiring = await h.device(userId, { expiresAt: T0 + 5_000 });
    const ea = await h.approvedRelease(userId, expiring);
    await h.inTenant((s) => deviceDirectoryRpc(s).revokeDevice({ deviceId: revoked.deviceId, userId }));
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    const nonces = await nonceCount(h, userId);
    const now = h.clock.now();
    const good = () => signedRelease(d, a.text, now);
    const stranger = await newDeviceKey();
    const cases: [string, Promise<VerifyDeviceReleaseArgs>, unknown][] = [
      ["no signature header", good().then(({ signature: _s, ...x }) => x), { ok: false, http: 401, reason: "invalid_signature" }],
      ["a malformed signature-input", good().then((x) => ({ ...x, signatureInput: `${x.signatureInput} ` })), { ok: false, http: 401, reason: "invalid_signature" }],
      ["a forged signature (another key's)", good().then(async (x) => ({ ...x, signature: (await signedRelease(stranger, a.text, now)).signature })), { ok: false, http: 401, reason: "invalid_signature" }],
      ["an unknown key id", signedRelease(stranger, a.text, now), { ok: false, http: 401, reason: "unknown_device" }],
      ["created 61 s ago", signedRelease(d, a.text, now, { created: Math.floor(now / 1000) - 61 }), { ok: false, http: 401, reason: "stale" }],
      ["created 61 s ahead", signedRelease(d, a.text, now, { created: Math.floor(now / 1000) + 61 }), { ok: false, http: 401, reason: "stale" }],
      ["signed for another authority", signedRelease(d, a.text, now, { authority: "approve-beta.example.test" }), { ok: false, http: 401, reason: "invalid_signature" }],
      ["sent to another host", good().then((x) => ({ ...x, host: "approve-beta.example.test" })), { ok: false, code: "no_grant" }],
      ["sent to a host that is no tenant's", good().then((x) => ({ ...x, host: "evil.example.com" })), { ok: false, code: "no_grant" }],
      ["a content-digest of other bytes", good().then(async (x) => ({ ...x, contentDigest: await contentDigestOf(new Uint8Array([1])) })), { ok: false, http: 401, reason: "invalid_signature" }],
      ["a body other than the signed one", good().then((x) => ({ ...x, body: b64urlEncode(new TextEncoder().encode(`${a.text} `)) })), { ok: false, http: 401, reason: "invalid_signature" }],
      ["a revoked device", signedRelease(revoked, ra.text, now), { ok: false, http: 403 }],
    ];
    for (const [name, pending, answer] of cases) {
      const x = await pending;
      expect(await api.checkDeviceRequest(x), name).toStrictEqual(answer);
      expect(await api.verifyDeviceRelease({ ...x }), name).toStrictEqual(answer);
    }
    h.clock.advance(10_000);
    const late = await signedRelease(expiring, ea.text, h.clock.now());
    expect(await api.checkDeviceRequest(late), "an expired device").toStrictEqual({ ok: false, http: 403 });
    expect(await api.verifyDeviceRelease({ ...late }), "an expired device").toStrictEqual({ ok: false, http: 403 });
    expect(h.deviceUsersAddressed).toEqual([]);
    expect(await nonceCount(h, userId)).toBe(nonces);
    for (const id of [a.approvalId, ra.approvalId, ea.approvalId]) expect(await h.grantMarks(userId, id)).toStrictEqual({ consumedAt: null, releasedAt: null });
  });

  it("known residual (VB-23 review finding 1): a device revoked in its owner's row but still active in the tenant index passes the pre-check; the full verify refuses it 403 and consumes no grant", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    // the split a failed tenant half of a revocation leaves: the owner's row revoked, the tenant index untouched
    expect(await h.inUser(userId, (s) => revokeOwnerRow(s, d.deviceId))).toBe(true);
    expect(await h.inTenant((s) => deviceDirectoryRpc(s).lookupDevice(d.deviceId))).toMatchObject({ status: "active", expired: false });
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    const x = await signedRelease(d, a.text, h.clock.now());
    // the pre-check reads only the tenant index (it has no user object port), so it passes
    expect(await api.checkDeviceRequest(x)).toStrictEqual({ ok: true });
    expect(h.deviceUsersAddressed).toEqual([]);
    // the owner's row is authoritative for the release
    expect(await api.verifyDeviceRelease({ ...x })).toStrictEqual({ ok: false, http: 403 });
    expect(await h.grantMarks(userId, a.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
  });

  it("an assurance below policy passes the pre-check (the level is in the owner's device row, which it never reads); the full verify refuses it as policy", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    await raiseMinAssurance(h);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    const x = await signedRelease(d, a.text, h.clock.now());
    expect(await api.checkDeviceRequest(x)).toStrictEqual({ ok: true });
    expect(h.deviceUsersAddressed).toEqual([]);
    expect(await api.verifyDeviceRelease({ ...x })).toStrictEqual({ ok: false, code: "policy" });
    expect(await h.grantMarks(userId, a.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
  });
});

describe("checkDeviceRequest: the shared steps, over recording fakes", () => {
  it("checkDeviceRequest never calls the UserDO and records no nonce", async () => {
    const w = await deviceWorld();
    const r = await createGrantVerifierApi(VAULT, w.deps).checkDeviceRequest(await signedNow(w));
    expect(r).toStrictEqual({ ok: true });
    expect(w.usersAddressed).toEqual([]);
    expect(w.releaseCalls).toEqual([]);
    expect(w.lookups).toEqual([w.key.deviceId]);
    expect(w.tenantsAddressed).toEqual(["acme"]);
    // by construction: the pre-check's logic takes no user object port at all
    expectTypeOf<keyof DeviceCheckDeps>().toEqualTypeOf<"env" | "deviceTenantDo" | "tenantOfHost" | "now">();
    const bare: DeviceCheckDeps = { env: w.deps.env, deviceTenantDo: w.deps.deviceTenantDo, now: w.deps.now };
    const check = createDeviceRequestCheck(VAULT, bare);
    expect(Object.keys(check)).toEqual(["checkDeviceRequest"]);
    expect(await check.checkDeviceRequest(await signedNow(w))).toStrictEqual({ ok: true });
    expect(w.usersAddressed).toEqual([]);
  });

  it("createDeviceRequestCheck strips the user object ports: given deps whose userDo and deviceUserDo are throwing getters, it passes, and its ports are built on deps that hold no user port", async () => {
    const w = await deviceWorld();
    const holders: object[] = [];
    let touched = 0;
    const deps = {
      env: w.deps.env,
      now: w.deps.now,
      deviceTenantDo(this: object, t: string) {
        holders.push(this);
        return w.deps.deviceTenantDo(t);
      },
    };
    for (const k of ["userDo", "deviceUserDo", "tenantDo"]) {
      Object.defineProperty(deps, k, {
        enumerable: true,
        get: () => {
          touched++;
          throw new Error(`${k} read`);
        },
      });
    }
    const check = createDeviceRequestCheck(VAULT, deps as unknown as DeviceCheckDeps);
    expect(await check.checkDeviceRequest(await signedNow(w))).toStrictEqual({ ok: true });
    expect(touched).toBe(0);
    expect(w.usersAddressed).toEqual([]);
    // the port factory ran on the stripped copy, never on the deps it was given
    expect(holders).toHaveLength(1);
    // compared by identity only: printing `deps` would call its getters
    expect(holders[0] === deps).toBe(false);
    expect(Object.keys(holders[0]!).sort()).toEqual(["deviceTenantDo", "env", "now"]);
  });

  it("the rate limit is drawn by the pre-check, before the key lookup, with the full verify's 429", async () => {
    const w = await deviceWorld();
    const api = createGrantVerifierApi(VAULT, w.deps);
    w.allow = false;
    expect(await api.checkDeviceRequest(await signedNow(w))).toStrictEqual({ ok: false, http: 429, retryAfterSeconds: 60 });
    w.allow = "throw";
    expect(await api.checkDeviceRequest(await signedNow(w))).toStrictEqual({ ok: false, http: 429, retryAfterSeconds: 60 });
    expect(w.lookups).toEqual([]);
    expect(w.tenantsAddressed).toEqual([]);
    w.allow = true;
    w.limiterKeys.length = 0;
    // one release is a pre-check and a full verify: the same bucket, drawn twice (R18)
    const x = await signedNow(w);
    expect(await api.checkDeviceRequest(x)).toStrictEqual({ ok: true });
    expect((await api.verifyDeviceRelease({ ...x })).ok).toBe(true);
    expect(w.limiterKeys).toEqual([`device:ip4:${CLIENT}`, `device:ip4:${CLIENT}`]);
    w.limiterKeys.length = 0;
    for (const clientAddress of ["unknown", "2001:db8:1:2:3:4:5:6", "::ffff:192.0.2.9"]) await api.checkDeviceRequest({ ...(await signedNow(w)), clientAddress });
    expect(w.limiterKeys).toEqual(["device:ip:unknown", "device:ip6:2001:db8:1:2::/64", "device:ip4:192.0.2.9"]);
  });

  it("a throwing lookup or policy read, a damaged row or a failing approverRef is unavailable, as in the full verify", async () => {
    for (const fail of ["lookup", "policy"] as const) {
      const w = await deviceWorld();
      if (fail === "lookup") w.lookupFail = new Error("tenant down");
      if (fail === "policy") w.policyFail = new Error("tenant down");
      expect(await createGrantVerifierApi(VAULT, w.deps).checkDeviceRequest(await signedNow(w)), fail).toStrictEqual({ ok: false, code: "unavailable" });
      expect(w.usersAddressed, fail).toEqual([]);
    }
    for (const row of [
      (w: DeviceWorld) => ({ status: "active", userId: "bob", publicKey: w.key.publicKey, expiresAt: null, expired: false }),
      () => ({ status: "active", userId: USER_ID, publicKey: "AAAA", expiresAt: null, expired: false }),
      () => "active",
    ]) {
      const w = await deviceWorld();
      w.lookup = row(w);
      expect(await createGrantVerifierApi(VAULT, w.deps).checkDeviceRequest(await signedNow(w))).toStrictEqual({ ok: false, code: "unavailable" });
    }
    const w = await deviceWorld();
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    let failNow = false;
    const spy = vi.spyOn(crypto.subtle, "digest").mockImplementation((alg, data) => (failNow ? Promise.reject(new Error("digest down")) : digest(alg, data)));
    const policyRead = w.deps.deviceTenantDo;
    w.deps.deviceTenantDo = (t) => {
      const port = policyRead(t);
      return {
        lookupDevice: port.lookupDevice,
        currentPolicy: async () => {
          const p = await port.currentPolicy();
          failNow = true;
          return p;
        },
      };
    };
    try {
      expect(await createGrantVerifierApi(VAULT, w.deps).checkDeviceRequest(await signedNow(w))).toStrictEqual({ ok: false, code: "unavailable" });
    } finally {
      spy.mockRestore();
    }
    expect(w.usersAddressed).toEqual([]);
  });

  it("unknown deployments, extra props and old contracts throw before anything is read or addressed, with one registry-mismatch line", async () => {
    for (const props of [{ contract: 2, deployment: "vault-ghost" }, { contract: 2, deployment: "vault-test", tenant: "acme" }, { contract: 1, deployment: "vault-test" }]) {
      const w = await deviceWorld();
      audit = captureAudit();
      await expect(createGrantVerifierApi(props, w.deps).checkDeviceRequest(await signedNow(w))).rejects.toThrow(/registry_mismatch|contract_mismatch/);
      await expect(createDeviceRequestCheck(props, w.deps).checkDeviceRequest(await signedNow(w))).rejects.toThrow(/registry_mismatch|contract_mismatch/);
      expect(w.limiterKeys).toEqual([]);
      expect(w.tenantsAddressed).toEqual([]);
      expect(audit.lines.filter((l) => l.event === "verifier.registry-mismatch")).toHaveLength(2);
      audit.restore();
      audit = undefined;
    }
  });

  it("the pre-check reveals nothing the full verify would not: its answer is { ok: true } or exactly the full verify's", async () => {
    type Setup = (w: DeviceWorld, x: VerifyDeviceReleaseArgs) => VerifyDeviceReleaseArgs | Promise<VerifyDeviceReleaseArgs>;
    const same: Setup = (_w, x) => x;
    const big = (n: number) => b64urlEncode(new Uint8Array(n));
    const cases: [string, Setup][] = [
      ["a good request", same],
      ["no arguments object", () => null as unknown as VerifyDeviceReleaseArgs],
      ["another tenant's host", (_w, x) => ({ ...x, host: "approve-beta.example.test" })],
      ["an unknown host", (_w, x) => ({ ...x, host: "evil.example.com" })],
      ["another target", (_w, x) => ({ ...x, rawPath: "/device/v1/approvals" })],
      ["GET", (_w, x) => ({ ...x, method: "GET" })],
      ["a query", (_w, x) => ({ ...x, query: "a=b" })],
      ["a too-large body", (_w, x) => ({ ...x, body: big(65_537) })],
      ["a non-canonical body", (_w, x) => ({ ...x, body: "AB==" })],
      ["a comma-joined signature", (_w, x) => ({ ...x, signature: `${x.signature}, ${x.signature}` })],
      ["a bad client address", (_w, x) => ({ ...x, clientAddress: "a b" })],
      ["rate limited", (w, x) => ((w.allow = false), x)],
      ["a limiter that throws", (w, x) => ((w.allow = "throw"), x)],
      ["no signature", (_w, { signature: _s, ...x }) => x as VerifyDeviceReleaseArgs],
      ["a stale request", async (w) => signedRelease(w.key, '{"a":1}', T0, { created: Math.floor(T0 / 1000) - 61 })],
      ["a forged signature", async (_w, x) => ({ ...x, signature: (await signedRelease(await newDeviceKey(), '{"a":1}', T0)).signature }) as VerifyDeviceReleaseArgs],
      ["no row", (w, x) => ((w.lookup = null), x)],
      ["a pending row", (w, x) => ((w.lookup = { status: "pending-claim", userId: null, publicKey: w.key.publicKey, expiresAt: T0 + 1, expired: false }), x)],
      ["a revoked row", (w, x) => ((w.lookup = { status: "revoked", userId: USER_ID, publicKey: w.key.publicKey, expiresAt: null, expired: false }), x)],
      ["an expired row", (w, x) => ((w.lookup = { status: "active", userId: USER_ID, publicKey: w.key.publicKey, expiresAt: T0 - 1, expired: true }), x)],
      ["a damaged row", (w, x) => ((w.lookup = "active"), x)],
      ["a failing lookup", (w, x) => ((w.lookupFail = new Error("down")), x)],
      ["a failing policy read", (w, x) => ((w.policyFail = new Error("down")), x)],
    ];
    const owner: unknown[] = [
      undefined,
      { ok: false, code: "no_grant" },
      { ok: false, code: "not_found" },
      { ok: false, code: "policy" },
      { ok: false, code: "unavailable" },
      { ok: false, http: 400 },
      { ok: false, http: 401, reason: "invalid_signature" },
      { ok: false, http: 401, reason: "stale" },
      { ok: false, http: 403 },
      { ok: false, http: 500 },
    ];
    let reachedOwner = 0;
    for (const [name, setup] of cases) {
      for (const answer of [...owner, "ok"]) {
        const w = await deviceWorld();
        w.answer = answer === "ok" ? w.okAnswer : answer;
        const x = await setup(w, await signedNow(w));
        const c = await createGrantVerifierApi(VAULT, w.deps).checkDeviceRequest(x);
        expect(w.releaseCalls, name).toEqual([]);
        const v = await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease(x === null ? x : { ...x });
        if (c.ok) {
          expect(c, name).toStrictEqual({ ok: true });
          // a pass is a request the full verify takes to the owner, whatever the owner then says
          expect(w.releaseCalls, name).toHaveLength(1);
          reachedOwner++;
        } else {
          expect(v, name).toStrictEqual(c);
          expect(w.releaseCalls, name).toEqual([]);
        }
      }
    }
    expect(reachedOwner).toBe(owner.length + 1);
  });

  it("a pre-check refusal writes the full verify's device.request-refused line; a pass writes none; no body, header or key text", async () => {
    const run = async (method: "checkDeviceRequest" | "verifyDeviceRelease") => {
      const lines: Record<string, unknown>[] = [];
      const sent: VerifyDeviceReleaseArgs[] = [];
      for (const setup of [
        (_w: DeviceWorld, x: VerifyDeviceReleaseArgs) => ({ ...x, host: "evil.example.com" }),
        (_w: DeviceWorld, x: VerifyDeviceReleaseArgs) => ({ ...x, rawPath: "/device/v1/approvals" }),
        (_w: DeviceWorld, x: VerifyDeviceReleaseArgs) => ({ ...x, body: "AB==" }),
        (w: DeviceWorld, x: VerifyDeviceReleaseArgs) => ((w.allow = false), x),
        (w: DeviceWorld, x: VerifyDeviceReleaseArgs) => ((w.lookup = null), x),
        (w: DeviceWorld, x: VerifyDeviceReleaseArgs) => ((w.lookup = { status: "revoked", userId: USER_ID, publicKey: w.key.publicKey, expiresAt: null, expired: false }), x),
        (w: DeviceWorld, x: VerifyDeviceReleaseArgs) => ((w.lookupFail = new Error("down")), x),
        (_w: DeviceWorld, x: VerifyDeviceReleaseArgs) => ({ ...x, contentDigest: "sha-256=:AAAA:" }),
      ]) {
        const w = await deviceWorld();
        const x = setup(w, await signedNow(w));
        sent.push(x);
        const a = captureAudit();
        try {
          await createGrantVerifierApi(VAULT, w.deps)[method](x);
        } finally {
          a.restore();
        }
        lines.push(...a.lines);
      }
      return { lines, sent };
    };
    const check = await run("checkDeviceRequest");
    const full = await run("verifyDeviceRelease");
    expect(check.lines).toHaveLength(8);
    expect(check.lines.map((l) => [l.event, l.tenant, l.http, l.code])).toEqual(full.lines.map((l) => [l.event, l.tenant, l.http, l.code]));
    const text = JSON.stringify(check.lines);
    for (const x of check.sent) for (const v of [x.body, x.signature, x.signatureInput, x.contentDigest]) expect(text).not.toContain(String(v));
    expect(text).not.toContain(CLIENT);
    // a pass writes nothing
    const w = await deviceWorld();
    audit = captureAudit();
    expect(await createGrantVerifierApi(VAULT, w.deps).checkDeviceRequest(await signedNow(w))).toStrictEqual({ ok: true });
    expect(audit.lines).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// noteEntryLabels (approval redesign card C, §2.1 #2): display-only, never read by a decision (C8)

const LABEL_MARKER = "Prod token label-marker";

function noteArgs(w: DeviceWorld, o: Record<string, unknown> = {}): NoteEntryLabelsArgs {
  return { tenant: "acme", deviceId: w.key.deviceId, approvalId: w.okAnswer.approvalId as string, labels: [{ ref: "cf-prod", label: LABEL_MARKER }], ...o } as NoteEntryLabelsArgs;
}

describe("noteEntryLabels: the full path over real stores", () => {
  it("after a release, the vault's labels are stored in the device owner's object and shown on the owner's view; nothing else changes", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    expect((await api.verifyDeviceRelease(await signedRelease(d, a.text, h.clock.now()))).ok).toBe(true);
    const r = await api.noteEntryLabels({ tenant: "acme", deviceId: d.deviceId, approvalId: a.approvalId, labels: [{ ref: "cf-acct", label: "Cloudflare account" }] });
    expect(r).toStrictEqual({ ok: true });
    expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
    expect(h.noteCalls).toStrictEqual([{ approvalId: a.approvalId, deviceId: d.deviceId, verifier: "vault-test", labels: [{ ref: "cf-acct", label: "Cloudflare account" }] }]);
    const view = await h.inUser(userId, (s) => approvalsRpc(s, { fetch: h.push.fetch, auditPort: h.port }).viewApproval(a.approvalId));
    expect(view!.device!.entries.map((e) => [e.ref, e.label])).toStrictEqual([
      ["cf-acct", "Cloudflare account"],
      ["cf-prod-ref-marker", null],
    ]);
    // the grant marks are the release's, unchanged by the note
    expect(await h.grantMarks(userId, a.approvalId)).toStrictEqual({ consumedAt: T0, releasedAt: T0 });
  });

  it("an approved approval not yet released is refused, and nothing is stored (review finding 1)", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    expect(await api.noteEntryLabels({ tenant: "acme", deviceId: d.deviceId, approvalId: a.approvalId, labels: [{ ref: "cf-acct", label: "x" }] })).toStrictEqual({ ok: false });
    const rows = await h.inUser(userId, (s) => s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'entry_label'").toArray());
    if (rows.length > 0) expect(await h.inUser(userId, (s) => s.storage.sql.exec("SELECT * FROM entry_label").toArray())).toEqual([]);
  });

  it("another device's approval, a ref not in its entries and an approval that is not approved are refused, and nothing is stored", async () => {
    const h = new Harness();
    const userId = await h.alice();
    const d = await h.device(userId);
    const other = await h.device(userId);
    const a = await h.approvedRelease(userId, d);
    const api = createGrantVerifierApi(VAULT, h.verifierDeps);
    for (const args of [
      { tenant: "acme", deviceId: other.deviceId, approvalId: a.approvalId, labels: [{ ref: "cf-acct", label: "x" }] },
      { tenant: "acme", deviceId: d.deviceId, approvalId: a.approvalId, labels: [{ ref: "not-an-entry", label: "x" }] },
    ]) {
      expect(await api.noteEntryLabels(args)).toStrictEqual({ ok: false });
    }
    const rows = await h.inUser(userId, (s) => s.storage.sql.exec("SELECT * FROM entry_label").toArray());
    expect(rows).toEqual([]);
  });
});

describe("noteEntryLabels: refusals and the owner's answer, over recording fakes", () => {
  it("passes exactly { approvalId, deviceId, verifier, labels } to the owner the tenant's device index names, and answers { ok: true } fresh", async () => {
    const w = await deviceWorld();
    const r = await createGrantVerifierApi(VAULT, w.deps).noteEntryLabels(noteArgs(w));
    expect(r).toStrictEqual({ ok: true });
    expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
    expect(w.tenantsAddressed).toEqual(["acme"]);
    expect(w.lookups).toEqual([w.key.deviceId]);
    expect(w.usersAddressed).toEqual([["acme", USER_ID]]);
    expect(w.noteCalls).toStrictEqual([{ approvalId: w.okAnswer.approvalId, deviceId: w.key.deviceId, verifier: "vault-test", labels: [{ ref: "cf-prod", label: LABEL_MARKER }] }]);
    expect(w.releaseCalls).toEqual([]);
  });

  it("an unknown verifier throws (one registry-mismatch line) and nothing is read or addressed", async () => {
    audit = captureAudit();
    const w = await deviceWorld();
    for (const props of [{ contract: 2, deployment: "vault-unknown" }, { ...VAULT, extra: 1 }, { contract: 1, deployment: "vault-test" }]) {
      await expect(createGrantVerifierApi(props, w.deps).noteEntryLabels(noteArgs(w))).rejects.toThrow(/papers-please: (registry_mismatch|contract_mismatch)/);
    }
    expect(audit.lines.filter((l) => l.event === "verifier.registry-mismatch")).toHaveLength(3);
    expect(w.tenantsAddressed).toEqual([]);
    expect(w.usersAddressed).toEqual([]);
    expect(w.noteCalls).toEqual([]);
  });

  it("an unserved or malformed tenant is refused before any object is addressed", async () => {
    const w = await deviceWorld();
    // vault-beta serves beta only
    expect(await createGrantVerifierApi(VAULT_BETA, w.deps).noteEntryLabels(noteArgs(w))).toStrictEqual({ ok: false });
    for (const tenant of ["beta", "nope", "", 7, undefined]) {
      expect(await createGrantVerifierApi(VAULT, w.deps).noteEntryLabels(noteArgs(w, { tenant })), String(tenant)).toStrictEqual({ ok: false });
    }
    expect(w.tenantsAddressed).toEqual([]);
    expect(w.usersAddressed).toEqual([]);
  });

  it("malformed arguments are refused before any object is addressed: device or approval id, 0 or 17 labels, an unclean, empty or 201-unit label, an extra member, an accessor, a non-object", async () => {
    const w = await deviceWorld();
    const seventeen = Array.from({ length: 17 }, (_, i) => ({ ref: `r${i}`, label: "L" }));
    const withAccessor = noteArgs(w) as unknown as Record<string, unknown>;
    Object.defineProperty(withAccessor, "labels", {
      enumerable: true,
      get: () => {
        throw new Error("accessor called");
      },
    });
    const bad: unknown[] = [
      noteArgs(w, { deviceId: "not-a-device" }),
      noteArgs(w, { deviceId: undefined }),
      noteArgs(w, { approvalId: "not-an-id" }),
      noteArgs(w, { labels: [] }),
      noteArgs(w, { labels: seventeen }),
      noteArgs(w, { labels: [{ ref: "cf-prod", label: "line\nbreak" }] }),
      noteArgs(w, { labels: [{ ref: "cf-prod", label: "bidi ‮ x" }] }),
      noteArgs(w, { labels: [{ ref: "cf-prod", label: "" }] }),
      noteArgs(w, { labels: [{ ref: "cf-prod", label: "x".repeat(201) }] }),
      noteArgs(w, { labels: [{ ref: "cf/prod", label: "x" }] }),
      noteArgs(w, { labels: "x" }),
      noteArgs(w, { extra: 1 }),
      withAccessor,
      null,
      "x",
      [],
    ];
    for (const b of bad) {
      expect(await createGrantVerifierApi(VAULT, w.deps).noteEntryLabels(b as NoteEntryLabelsArgs)).toStrictEqual({ ok: false });
    }
    expect(w.tenantsAddressed).toEqual([]);
    expect(w.usersAddressed).toEqual([]);
    expect(w.noteCalls).toEqual([]);
  });

  it("an unknown, pending, revoked, expired or malformed device row, or a throwing lookup, is refused and the owner is not addressed", async () => {
    const rows: [string, (w: DeviceWorld) => unknown][] = [
      ["no row", () => null],
      ["pending-claim", (w) => ({ status: "pending-claim", userId: null, publicKey: w.key.publicKey, expiresAt: T0 + 1, expired: false })],
      ["revoked", (w) => ({ status: "revoked", userId: USER_ID, publicKey: w.key.publicKey, expiresAt: null, expired: false })],
      ["expired", (w) => ({ status: "active", userId: USER_ID, publicKey: w.key.publicKey, expiresAt: T0 - 1, expired: true })],
      ["bad userId", (w) => ({ status: "active", userId: "bob", publicKey: w.key.publicKey, expiresAt: null, expired: false })],
      ["non-object", () => "active"],
    ];
    for (const [name, row] of rows) {
      const w = await deviceWorld();
      w.lookup = row(w);
      expect(await createGrantVerifierApi(VAULT, w.deps).noteEntryLabels(noteArgs(w)), name).toStrictEqual({ ok: false });
      expect(w.usersAddressed, name).toEqual([]);
    }
    const w = await deviceWorld();
    w.lookupFail = new Error("tenant down");
    expect(await createGrantVerifierApi(VAULT, w.deps).noteEntryLabels(noteArgs(w))).toStrictEqual({ ok: false });
    expect(w.usersAddressed).toEqual([]);
  });

  it("only an owner answer of exactly { ok: true } is ok; any other answer or a throw is { ok: false }", async () => {
    for (const answer of [{ ok: false }, { ok: true, extra: 1 }, { ok: "true" }, null, "ok", [], undefined]) {
      const w = await deviceWorld();
      w.noteAnswer = answer;
      expect(await createGrantVerifierApi(VAULT, w.deps).noteEntryLabels(noteArgs(w)), JSON.stringify(answer)).toStrictEqual({ ok: false });
    }
    const w = await deviceWorld();
    w.noteFail = new Error("user down");
    expect(await createGrantVerifierApi(VAULT, w.deps).noteEntryLabels(noteArgs(w))).toStrictEqual({ ok: false });
  });

  it("no audit line carries a label, accepted or refused (C13)", async () => {
    audit = captureAudit();
    const w = await deviceWorld();
    await createGrantVerifierApi(VAULT, w.deps).noteEntryLabels(noteArgs(w));
    w.noteAnswer = { ok: false };
    await createGrantVerifierApi(VAULT, w.deps).noteEntryLabels(noteArgs(w));
    await createGrantVerifierApi(VAULT_BETA, w.deps).noteEntryLabels(noteArgs(w));
    expect(JSON.stringify(audit.lines)).not.toContain("label-marker");
  });
});

// ---------------------------------------------------------------------------
// verifyDeviceSign and the sign path of checkDeviceRequest (pp ssh-agent build P9; SB7, SB8, SB21, SB22, SB23; card D13, D14, D17)

const SIGN_PATH = "/device/v1/sign";
const VAULT_3 = { contract: 3, deployment: "vault-test" } as const;

/** `VerifyDeviceReleaseArgs` for a `POST /device/v1/sign` of `body`, signed by `d` at `nowMs`. */
async function signedSign(d: TestDevice, body: string | Uint8Array, nowMs: number, o: SignOptions = {}): Promise<VerifyDeviceReleaseArgs> {
  return { ...(await signedRelease(d, body, nowMs, { path: SIGN_PATH, ...o })), rawPath: SIGN_PATH };
}

/** `h`'s real stores behind the sign verifier's ports; each owner call is recorded in `calls`. */
function harnessSignDeps(h: Harness, calls: unknown[] = []): DeviceSignDeps {
  return {
    env: h.env,
    deviceTenantDo: h.verifierDeps.deviceTenantDo,
    signUserDo: (tenant, userId) => {
      h.deviceUsersAddressed.push([tenant, userId]);
      return {
        deviceSign: (a) => {
          calls.push(a);
          return h.inUser(userId, (s) => deviceSign(s, a, { fetch: h.push.fetch, auditPort: h.port }));
        },
        noteSignKeyLabel: (a) => {
          calls.push(a);
          return h.inUser(userId, (s) => noteSignKeyLabel(s, a));
        },
      };
    },
    now: () => h.clock.now(),
  };
}

/** Turns signing on in acme's policy for `tpm` devices (the harness devices' assurance). */
function enableSign(h: Harness): Promise<unknown> {
  return h.inTenant(async (s) => {
    const p = policyRpc(s);
    const cur = await p.currentPolicy();
    return p.setPolicy({ ...cur, sign: { ...cur.sign, enabled: true, minAssurance: "tpm" } }, "test-admin");
  });
}

interface SignAsked {
  approvalId: string;
  requestDigest: string;
  wire: Wire;
  /** The `POST /device/v1/sign` body text. */
  text: string;
}

/** A signing approval of `d` (owner `userId`) through `createSignApproval`, approved with a passkey decision unless `approve` is false. */
async function askedSign(h: Harness, userId: string, d: TestDevice, o: LoginOpts = {}, approve = true): Promise<SignAsked> {
  const { wire } = await loginWire(o);
  const body = await signBody(d.deviceId, wire);
  const policy = await h.inTenant((s) => policyRpc(s).currentPolicy());
  const approvalId = await h.inUser(userId, async (s) => {
    const r = await createSignApproval(
      s,
      {
        verified: { keyid: d.deviceId, nonce: newNonce(), created: Math.floor(s.now() / 1000) },
        body,
        tenant: { slug: "acme", host: HOST },
        policy,
        approver: { ...APPROVER, userId },
        approverStale: false,
      },
      { fetch: h.push.fetch, auditPort: h.port },
    );
    if (!("status" in r) || r.status !== "pending") throw new Error(JSON.stringify(r));
    if (approve) {
      const decision: Decision = {
        outcome: "approved",
        actor: { issuer: "https://idp-acme.example.test", subject: "alice" },
        assurance: { userVerified: true, authTime: Math.floor(s.now() / 1000), method: "passkey" },
        evidence: { credentialRef: "abcdefabcdef" },
      };
      if (!applyDecision(s, { approvalId: r.approvalId, decision, actorUserId: userId }, { auditPort: recordingPort() }).ok) throw new Error("decide refused");
    }
    return r.approvalId;
  });
  return { approvalId, requestDigest: body.requestDigest, wire, text: JSON.stringify({ approvalId, requestDigest: body.requestDigest, sign: wire }) };
}

/** The consumed mark of `approvalId`'s grant in `userId`'s object. */
function consumedAt(h: Harness, userId: string, approvalId: string): Promise<number | null> {
  return h.inUser(userId, (s) => s.storage.sql.exec<{ consumedAt: number | null }>('SELECT consumedAt FROM "grant" WHERE approvalId = ?', approvalId).one().consumedAt);
}

describe("verifyDeviceSign: the full path over real stores (SB22, D14)", () => {
  it("an approved ssh-sign approval answers its facts once, with the tenant and the owner's approverRef; again: no_grant; a replay: 401", async () => {
    const h = new Harness();
    const userId = await h.alice();
    await enableSign(h);
    const d = await h.device(userId);
    const a = await askedSign(h, userId, d, { entryVersion: "v2" });
    const calls: unknown[] = [];
    const api = createDeviceSignVerifier(VAULT_3, harnessSignDeps(h, calls));
    const first = await signedSign(d, a.text, h.clock.now());
    const r = await api.verifyDeviceSign(first);
    expect(r).toStrictEqual({
      ok: true,
      tenant: "acme",
      deviceId: d.deviceId,
      approvalId: a.approvalId,
      requestDigest: a.requestDigest,
      approverRef: h.pin,
      entryRef: "ssh-key-ref",
      entryVersion: "v2",
      publicKey: a.wire.publicKey,
      algorithm: "ssh-ed25519",
      purpose: "login",
    });
    expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
    expect(await consumedAt(h, userId, a.approvalId)).toBe(T0);
    expect(h.limiterKeys).toEqual([`device:ip4:${CLIENT}`]);
    // the owner got the verified call, the body unchanged, the tenant's policy and the props deployment
    const call = calls[0] as Record<string, unknown>;
    expect(Object.keys(call).sort()).toEqual(["body", "policy", "verified", "verifier"]);
    expect(call.body).toBe(first.body);
    expect(call.verifier).toBe("vault-test");
    expect(await api.verifyDeviceSign(await signedSign(d, a.text, h.clock.now()))).toStrictEqual({ ok: false, code: "no_grant" });
    expect(await api.verifyDeviceSign({ ...first })).toStrictEqual({ ok: false, http: 401, reason: "invalid_signature" });
  });

  it("a body whose requestDigest is not the digest of its own bytes spends no grant, and the owner is never asked (P7 review I1)", async () => {
    const h = new Harness();
    const userId = await h.alice();
    await enableSign(h);
    const d = await h.device(userId);
    const a = await askedSign(h, userId, d);
    const calls: unknown[] = [];
    const api = createDeviceSignVerifier(VAULT, harnessSignDeps(h, calls));
    // the approval's digest with other bytes: another user name in the userauth request
    const { wire: other } = await loginWire({ user: "another-user" });
    expect(await api.verifyDeviceSign(await signedSign(d, JSON.stringify({ approvalId: a.approvalId, requestDigest: a.requestDigest, sign: other }), h.clock.now()))).toStrictEqual({
      ok: false,
      code: "no_grant",
    });
    // these bytes with a digest that is not theirs
    expect(await api.verifyDeviceSign(await signedSign(d, JSON.stringify({ approvalId: a.approvalId, requestDigest: "0".repeat(64), sign: a.wire }), h.clock.now()))).toStrictEqual({
      ok: false,
      code: "no_grant",
    });
    // another device's digest of these bytes
    const { deviceId: elsewhere } = await newDeviceKey();
    expect(
      await api.verifyDeviceSign(await signedSign(d, JSON.stringify({ approvalId: a.approvalId, requestDigest: await digestOf(elsewhere, a.wire), sign: a.wire }), h.clock.now())),
    ).toStrictEqual({ ok: false, code: "no_grant" });
    expect(calls).toEqual([]);
    expect(await consumedAt(h, userId, a.approvalId)).toBeNull();
    // the matching request still signs
    expect(await api.verifyDeviceSign(await signedSign(d, a.text, h.clock.now()))).toMatchObject({ ok: true, approvalId: a.approvalId });
  });

  it("the owner's own digest check holds too: other bytes under the approval's id, with their own digest, are no_grant and spend nothing", async () => {
    const h = new Harness();
    const userId = await h.alice();
    await enableSign(h);
    const d = await h.device(userId);
    const a = await askedSign(h, userId, d);
    const api = createDeviceSignVerifier(VAULT, harnessSignDeps(h));
    const { wire: other } = await loginWire({ user: "another-user" });
    const text = JSON.stringify({ approvalId: a.approvalId, requestDigest: await digestOf(d.deviceId, other), sign: other });
    expect(await api.verifyDeviceSign(await signedSign(d, text, h.clock.now()))).toStrictEqual({ ok: false, code: "no_grant" });
    expect(await consumedAt(h, userId, a.approvalId)).toBeNull();
  });

  it("a digest-mismatch request is refused before the owner: no nonce is recorded, so its replay is no_grant again, and nothing is spent (sec-p9 L1)", async () => {
    const h = new Harness();
    const userId = await h.alice();
    await enableSign(h);
    const d = await h.device(userId);
    const a = await askedSign(h, userId, d);
    const calls: unknown[] = [];
    const api = createDeviceSignVerifier(VAULT, harnessSignDeps(h, calls));
    const bad = await signedSign(d, JSON.stringify({ approvalId: a.approvalId, requestDigest: "0".repeat(64), sign: a.wire }), h.clock.now());
    const nonces = await nonceCount(h, userId);
    expect(await api.verifyDeviceSign(bad)).toStrictEqual({ ok: false, code: "no_grant" });
    expect(await api.verifyDeviceSign({ ...bad })).toStrictEqual({ ok: false, code: "no_grant" });
    expect(calls).toEqual([]);
    expect(await nonceCount(h, userId)).toBe(nonces);
    expect(await consumedAt(h, userId, a.approvalId)).toBeNull();
  });

  it("policy tightened after approval, through the real owner: policy, exactly one device.refused line from the owner, no device.request-refused, nothing spent (sec-p9 L3)", async () => {
    const h = new Harness();
    const userId = await h.alice();
    await enableSign(h);
    const d = await h.device(userId);
    const a = await askedSign(h, userId, d);
    await h.inTenant(async (s) => {
      const p = policyRpc(s);
      const cur = await p.currentPolicy();
      return p.setPolicy({ ...cur, sign: { ...cur.sign, enabled: false } }, "test-admin");
    });
    audit = captureAudit();
    expect(await createDeviceSignVerifier(VAULT, harnessSignDeps(h)).verifyDeviceSign(await signedSign(d, a.text, h.clock.now()))).toStrictEqual({ ok: false, code: "policy" });
    expect(audit.lines.filter((l) => l.event === "device.refused").map((l) => [l.refusal, l.code])).toEqual([["sign_disabled", "policy"]]);
    expect(deviceLines(audit.lines)).toEqual([]);
    expect(await consumedAt(h, userId, a.approvalId)).toBeNull();
  });

  it("a pending signing approval is no_grant and spends nothing", async () => {
    const h = new Harness();
    const userId = await h.alice();
    await enableSign(h);
    const d = await h.device(userId);
    const a = await askedSign(h, userId, d, {}, false);
    expect(await createDeviceSignVerifier(VAULT, harnessSignDeps(h)).verifyDeviceSign(await signedSign(d, a.text, h.clock.now()))).toStrictEqual({ ok: false, code: "no_grant" });
    // a pending approval has no grant row at all; nothing was written
    expect(await h.inUser(userId, (s) => s.storage.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM "grant"').one().n)).toBe(0);
  });

  it("a pp:run approval: no_grant from verifyDeviceSign; an ssh-sign approval: no_grant from verifyDeviceRelease; neither grant is spent (D14)", async () => {
    const h = new Harness();
    const userId = await h.alice();
    await enableSign(h);
    const d = await h.device(userId);
    const run = await h.approvedRelease(userId, d);
    const sign = await askedSign(h, userId, d);
    // the run approval's id under a valid sign request
    const { wire } = await loginWire({ user: "run-approval-user" });
    const text = JSON.stringify({ approvalId: run.approvalId, requestDigest: await digestOf(d.deviceId, wire), sign: wire });
    expect(await createDeviceSignVerifier(VAULT, harnessSignDeps(h)).verifyDeviceSign(await signedSign(d, text, h.clock.now()))).toStrictEqual({ ok: false, code: "no_grant" });
    // the sign approval's id under a release body
    const release = JSON.stringify({ approvalId: sign.approvalId, requestDigest: sign.requestDigest, recipientKey: run.recipientKey });
    expect(await createGrantVerifierApi(VAULT, h.verifierDeps).verifyDeviceRelease(await signedRelease(d, release, h.clock.now()))).toStrictEqual({ ok: false, code: "no_grant" });
    expect(await h.grantMarks(userId, run.approvalId)).toStrictEqual({ consumedAt: null, releasedAt: null });
    expect(await consumedAt(h, userId, sign.approvalId)).toBeNull();
    // and each still verifies on its own path
    expect(await createDeviceSignVerifier(VAULT, harnessSignDeps(h)).verifyDeviceSign(await signedSign(d, sign.text, h.clock.now()))).toMatchObject({ ok: true });
    expect(await createGrantVerifierApi(VAULT, h.verifierDeps).verifyDeviceRelease(await signedRelease(d, run.text, h.clock.now()))).toMatchObject({ ok: true });
  });

  it("checkDeviceRequest passes a signed sign request and touches no owner state; verifyDeviceSign then spends the grant", async () => {
    const h = new Harness();
    const userId = await h.alice();
    await enableSign(h);
    const d = await h.device(userId);
    const a = await askedSign(h, userId, d);
    const args = await signedSign(d, a.text, h.clock.now());
    const before = await nonceCount(h, userId);
    expect(await createGrantVerifierApi(VAULT, h.verifierDeps).checkDeviceRequest(args)).toStrictEqual({ ok: true });
    expect(await nonceCount(h, userId)).toBe(before);
    expect(await consumedAt(h, userId, a.approvalId)).toBeNull();
    expect(await createDeviceSignVerifier(VAULT, harnessSignDeps(h)).verifyDeviceSign(args)).toMatchObject({ ok: true });
  });
});

interface SignWorld extends DeviceWorld {
  signDeps: DeviceSignDeps;
  signCalls: unknown[];
  signAnswer: unknown;
  signOk: Record<string, unknown>;
  signFail?: Error;
  noteSignCalls: unknown[];
  noteSignAnswer: unknown;
  noteSignFail?: Error;
  /** A valid sign body text whose facts are `signOk`'s. */
  text: string;
}

async function signWorld(): Promise<SignWorld> {
  const w = (await deviceWorld()) as SignWorld;
  const { wire } = await loginWire({ entryVersion: "3" });
  const approvalId = "s4sjL-9Cycp7mqG-tLJbtQ";
  const requestDigest = await digestOf(w.key.deviceId, wire);
  w.text = JSON.stringify({ approvalId, requestDigest, sign: wire });
  w.signOk = {
    ok: true,
    deviceId: w.key.deviceId,
    approvalId,
    requestDigest,
    approverRef: await approverRefOf("acme", USER_ID),
    entryRef: "ssh-key-ref",
    entryVersion: "3",
    publicKey: wire.publicKey,
    algorithm: "ssh-ed25519",
    purpose: "login",
  };
  w.signAnswer = w.signOk;
  w.signCalls = [];
  w.noteSignCalls = [];
  w.noteSignAnswer = { ok: true };
  const user: VerifierDeviceSignUserPort = {
    deviceSign: async (a) => {
      w.signCalls.push(a);
      if (w.signFail) throw w.signFail;
      return w.signAnswer as Awaited<ReturnType<VerifierDeviceSignUserPort["deviceSign"]>>;
    },
    noteSignKeyLabel: async (a) => {
      w.noteSignCalls.push(a);
      if (w.noteSignFail) throw w.noteSignFail;
      return w.noteSignAnswer as Awaited<ReturnType<VerifierDeviceSignUserPort["noteSignKeyLabel"]>>;
    },
  };
  w.signDeps = {
    env: w.deps.env,
    deviceTenantDo: w.deps.deviceTenantDo,
    signUserDo: (t, id) => {
      w.usersAddressed.push([t, id]);
      return user;
    },
    now: () => T0,
  };
  return w;
}

const signNow = (w: SignWorld, body: string | Uint8Array = w.text) => signedSign(w.key, body, T0);

describe("checkDeviceRequest: the sign path (SB22)", () => {
  it("checkDeviceRequest accepts /device/v1/sign with its cap, and a sign body over the release cap is not 413 there", async () => {
    const w = await signWorld();
    const check = createGrantVerifierApi(VAULT, w.deps);
    expect(await check.checkDeviceRequest(await signNow(w))).toStrictEqual({ ok: true });
    // 100 000 bytes: over REQUEST_MAX, within SIGN_REQUEST_MAX; signed, so it passes the sign path
    const big = new Uint8Array(100_000).fill(0x20);
    expect(await check.checkDeviceRequest(await signNow(w, big))).toStrictEqual({ ok: true });
    // the same bytes on the release path are too large
    expect(await check.checkDeviceRequest({ ...(await signedRelease(w.key, big, T0)) })).toStrictEqual({ ok: false, http: 413 });
    // SIGN_REQUEST_MAX bytes are not too large (they fail later, at the signature); one more is 413
    const at = (n: number) => b64urlEncode(new Uint8Array(n));
    const base = await signNow(w);
    expect(await check.checkDeviceRequest({ ...base, body: at(SIGN_REQUEST_MAX) })).toStrictEqual({ ok: false, http: 401, reason: "invalid_signature" });
    expect(await check.checkDeviceRequest({ ...base, body: at(SIGN_REQUEST_MAX + 1) })).toStrictEqual({ ok: false, http: 413 });
    expect(await check.checkDeviceRequest({ ...base, body: "A".repeat(3_000_000) })).toStrictEqual({ ok: false, http: 413 });
    // a request signed for one path never passes on the other
    expect(await check.checkDeviceRequest({ ...base, rawPath: RELEASE_PATH })).toStrictEqual({ ok: false, http: 401, reason: "invalid_signature" });
    expect(w.usersAddressed).toEqual([]);
    expect(w.signCalls).toEqual([]);
  });
});

describe("verifyDeviceSign: the target and the shared steps, over recording fakes", () => {
  it("the sign target is refused by verifyDeviceRelease (404) and the release target by verifyDeviceSign (404), before the limiter", async () => {
    const w = await signWorld();
    expect(await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease(await signNow(w))).toStrictEqual({ ok: false, http: 404 });
    expect(await createDeviceSignVerifier(VAULT, w.signDeps).verifyDeviceSign(await signedRelease(w.key, w.text, T0))).toStrictEqual({ ok: false, http: 404 });
    for (const rawPath of [`${SIGN_PATH}/`, "/device/v1/%73ign", "/device/v1/approvals/sign", "/device/v1/approvals"]) {
      expect(await createDeviceSignVerifier(VAULT, w.signDeps).verifyDeviceSign({ ...(await signNow(w)), rawPath }), rawPath).toStrictEqual({ ok: false, http: 404 });
    }
    expect(w.limiterKeys).toEqual([]);
    expect(w.tenantsAddressed).toEqual([]);
    expect(w.usersAddressed).toEqual([]);
  });

  it("verifyDeviceSign: every step's refusal as verifyDeviceRelease's, one device.request-refused line each", async () => {
    type Case = [string, (w: SignWorld) => void, Record<string, unknown>];
    const cases: Case[] = [
      ["a tenant host this verifier does not serve", () => {}, { host: "approve-beta.example.test" }],
      ["an unknown host", () => {}, { host: "nowhere.example.test" }],
      ["GET", () => {}, { method: "GET" }],
      ["a query", () => {}, { query: "a=b" }],
      ["a non-canonical body", () => {}, { body: "AB==" }],
      ["a comma-joined signature", () => {}, { signature: "pp=:a:, pp=:b:" }],
      ["a bad client address", () => {}, { clientAddress: "a b" }],
      ["the rate limit", (w) => void (w.allow = false), {}],
      ["the limiter down", (w) => void (w.allow = "throw"), {}],
      ["an unknown device", (w) => void (w.lookup = null), {}],
      ["a revoked device", (w) => void (w.lookup = { status: "revoked", userId: USER_ID, publicKey: w.key.publicKey, expiresAt: null, expired: false }), {}],
      ["an expired device", (w) => void (w.lookup = { status: "active", userId: USER_ID, publicKey: w.key.publicKey, expiresAt: T0 - 1, expired: true }), {}],
      ["a bad signature", () => {}, { signature: "pp=:AAAA:" }],
      ["no signature headers", () => {}, { signature: undefined, signatureInput: undefined, contentDigest: undefined }],
      ["a throwing lookup", (w) => void (w.lookupFail = new Error("tenant down")), {}],
      ["a throwing policy read", (w) => void (w.policyFail = new Error("tenant down")), {}],
      ["a damaged row", () => {}, {}],
    ];
    for (const [name, setup, over] of cases) {
      const answers: unknown[] = [];
      const lines: Record<string, unknown>[][] = [];
      for (const path of ["release", "sign"] as const) {
        audit = captureAudit();
        const w = await signWorld();
        setup(w);
        if (name === "a damaged row") w.lookup = { status: "active", userId: "bob", publicKey: w.key.publicKey, expiresAt: null, expired: false };
        const base = path === "sign" ? await signNow(w) : await signedRelease(w.key, w.text, T0);
        const x: Record<string, unknown> = { ...base, ...over };
        for (const [k, v] of Object.entries(over)) if (v === undefined) delete x[k];
        const args = x as unknown as VerifyDeviceReleaseArgs;
        answers.push(path === "sign" ? await createDeviceSignVerifier(VAULT, w.signDeps).verifyDeviceSign(args) : await createGrantVerifierApi(VAULT, w.deps).verifyDeviceRelease(args));
        // each world has its own device key, so its deviceRef differs; everything else must match
        lines.push(deviceLines(audit.lines).map(({ ts: _ts, deviceRef, ...l }) => ({ ...l, ...(deviceRef !== undefined ? { deviceRef: "present" } : {}) })));
        expect(w.signCalls, name).toEqual([]);
        expect(w.releaseCalls, name).toEqual([]);
        audit.restore();
        audit = undefined;
      }
      expect(answers[1], name).toStrictEqual(answers[0]);
      expect(answers[1], name).toMatchObject({ ok: false });
      expect(lines[1], name).toHaveLength(1);
      expect(lines[1], name).toStrictEqual(lines[0]);
    }
  });

  it("an accessor in the arguments is never called", async () => {
    const w = await signWorld();
    const api = createDeviceSignVerifier(VAULT, w.signDeps);
    let called = 0;
    for (const k of ["host", "rawPath", "method", "query", "body", "signature", "clientAddress"]) {
      const x = { ...(await signNow(w)) } as Record<string, unknown>;
      Object.defineProperty(x, k, {
        enumerable: true,
        get: () => {
          called++;
          return "x";
        },
      });
      expect((await api.verifyDeviceSign(x as unknown as VerifyDeviceReleaseArgs)).ok, k).toBe(false);
    }
    expect(called).toBe(0);
    for (const raw of [null, undefined, "x", [], 7]) {
      expect(await api.verifyDeviceSign(raw as unknown as VerifyDeviceReleaseArgs)).toStrictEqual({ ok: false, code: "no_grant" });
    }
  });

  it("the owner gets exactly the verified call, the raw body, the tenant's policy and the props deployment, through a port that is only deviceSign and noteSignKeyLabel", async () => {
    const w = await signWorld();
    const args = await signNow(w);
    await createDeviceSignVerifier(VAULT, w.signDeps).verifyDeviceSign(args);
    expect(w.usersAddressed).toEqual([["acme", USER_ID]]);
    expect(w.signCalls).toStrictEqual([{ verified: { keyid: w.key.deviceId, nonce: expect.any(String), created: Math.floor(T0 / 1000) }, body: args.body, policy: w.policy, verifier: "vault-test" }]);
    expect(w.releaseCalls).toEqual([]);
    expect(w.noteSignCalls).toEqual([]);
    expectTypeOf<keyof VerifierDeviceSignUserPort>().toEqualTypeOf<"deviceSign" | "noteSignKeyLabel">();
    expectTypeOf<keyof DeviceSignDeps>().toEqualTypeOf<"env" | "deviceTenantDo" | "signUserDo" | "tenantOfHost" | "now">();
  });

  it("createDeviceSignVerifier strips every other port: the release, verify and note ports are never read", async () => {
    const w = await signWorld();
    let touched = 0;
    const holders: object[] = [];
    const deps = {
      env: w.signDeps.env,
      now: w.signDeps.now,
      deviceTenantDo: w.signDeps.deviceTenantDo,
      signUserDo(this: object, t: string, id: string) {
        holders.push(this);
        return w.signDeps.signUserDo(t, id);
      },
    };
    for (const k of ["userDo", "deviceUserDo", "tenantDo"]) {
      Object.defineProperty(deps, k, {
        enumerable: true,
        get: () => {
          touched++;
          throw new Error(`${k} read`);
        },
      });
    }
    expect(await createDeviceSignVerifier(VAULT, deps as unknown as DeviceSignDeps).verifyDeviceSign(await signNow(w))).toMatchObject({ ok: true });
    expect(touched).toBe(0);
    expect(holders[0] === deps).toBe(false);
    expect(Object.keys(holders[0]!).sort()).toEqual(["deviceTenantDo", "env", "now", "signUserDo"]);
  });

  it("every owner answer maps to exactly one of the three closed shapes, as a fresh plain object; the ok answer must be the body's own facts", async () => {
    const pass: unknown[] = [
      { ok: false, code: "no_grant" },
      { ok: false, code: "not_found" },
      { ok: false, code: "policy" },
      { ok: false, code: "unavailable" },
      { ok: false, code: "algorithm_not_allowed" },
      { ok: false, code: "bad_data" },
      { ok: false, http: 400 },
      { ok: false, http: 401, reason: "invalid_signature" },
      { ok: false, http: 401, reason: "stale" },
      { ok: false, http: 403 },
    ];
    for (const answer of pass) {
      const w = await signWorld();
      w.signAnswer = answer;
      const r = await createDeviceSignVerifier(VAULT, w.signDeps).verifyDeviceSign(await signNow(w));
      expect(r).toStrictEqual(answer);
      expect(r).not.toBe(answer);
      expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
    }
    const malformed: [string, (w: SignWorld) => unknown][] = [
      ["undefined", () => undefined],
      ["a string", () => "ok"],
      ["code and http", () => ({ ok: false, code: "no_grant", http: 400 })],
      ["an unknown code", () => ({ ok: false, code: "digest_mismatch" })],
      ["a stray member on a code", () => ({ ok: false, code: "no_grant", detail: "x" })],
      ["a 429 from the owner", () => ({ ok: false, http: 429 })],
      ["a 401 without a reason", () => ({ ok: false, http: 401 })],
      ["a 403 with a reason", () => ({ ok: false, http: 403, reason: "stale" })],
      ["ok neither true nor false", (w) => ({ ...w.signOk, ok: "true" })],
      ["a stray member on ok", (w) => ({ ...w.signOk, signature: "AAAA" })],
      ["a tenant member from the owner", (w) => ({ ...w.signOk, tenant: "beta" })],
      ["a release answer", (w) => ({ ...w.okAnswer })],
      ["another device", (w) => ({ ...w.signOk, deviceId: "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w" })],
      ["another approverRef", (w) => ({ ...w.signOk, approverRef: "0".repeat(32) })],
      ["another approvalId", (w) => ({ ...w.signOk, approvalId: "AAAAAAAAAAAAAAAAAAAAAA" })],
      ["another requestDigest", (w) => ({ ...w.signOk, requestDigest: "1".repeat(64) })],
      ["another entryRef", (w) => ({ ...w.signOk, entryRef: "ssh-key-other" })],
      ["another entryVersion", (w) => ({ ...w.signOk, entryVersion: "4" })],
      ["no entryVersion when the body has one", (w) => {
        const { entryVersion: _v, ...rest } = w.signOk;
        return rest;
      }],
      ["an undefined entryVersion", (w) => ({ ...w.signOk, entryVersion: undefined })],
      ["another publicKey", (w) => ({ ...w.signOk, publicKey: "AAAAC3NzaC1lZDI1NTE5AAAAIA" })],
      ["another algorithm", (w) => ({ ...w.signOk, algorithm: "ssh-mldsa44-ed25519" })],
      ["another purpose", (w) => ({ ...w.signOk, purpose: "sshsig" })],
      ["a non-string member", (w) => ({ ...w.signOk, entryRef: 7 })],
    ];
    for (const [name, answer] of malformed) {
      const w = await signWorld();
      w.signAnswer = answer(w);
      expect(await createDeviceSignVerifier(VAULT, w.signDeps).verifyDeviceSign(await signNow(w)), name).toStrictEqual({ ok: false, code: "unavailable" });
    }
    // an ok for a body this Worker cannot read is damage, whatever its members (sec-p9 L3)
    for (const body of ['{"a":1}', "not json"]) {
      const u = await signWorld();
      expect(await createDeviceSignVerifier(VAULT, u.signDeps).verifyDeviceSign(await signNow(u, body)), body).toStrictEqual({ ok: false, code: "unavailable" });
      expect(u.signCalls, body).toHaveLength(1);
    }
    // ok: true is rebuilt member by member with the tenant of host
    const w = await signWorld();
    const r = await createDeviceSignVerifier(VAULT, w.signDeps).verifyDeviceSign(await signNow(w));
    expect(r).toStrictEqual({ ...w.signOk, tenant: "acme" });
    expect(r).not.toBe(w.signOk);
    expect(Object.getOwnPropertyNames(r).sort()).toEqual(["algorithm", "approvalId", "approverRef", "deviceId", "entryRef", "entryVersion", "ok", "publicKey", "purpose", "requestDigest", "tenant"]);
    // without a version in the body, the answer has none
    const v = await signWorld();
    const { wire } = await loginWire();
    const requestDigest = await digestOf(v.key.deviceId, wire);
    const { entryVersion: _e, ...noVersion } = v.signOk;
    v.signAnswer = { ...noVersion, requestDigest };
    const r2 = await createDeviceSignVerifier(VAULT, v.signDeps).verifyDeviceSign(await signNow(v, JSON.stringify({ approvalId: v.signOk.approvalId, requestDigest, sign: wire })));
    expect(r2).toStrictEqual({ ...noVersion, requestDigest, tenant: "acme" });
    expect(Object.hasOwn(r2, "entryVersion")).toBe(false);
  });

  it("a body the verifier cannot read goes to the owner (its 400, after its nonce); a readable body whose digest is not its own never does", async () => {
    for (const body of ['{"a":1}', "not json", JSON.stringify({ approvalId: "x", requestDigest: "0".repeat(64), sign: {} })]) {
      const w = await signWorld();
      w.signAnswer = { ok: false, http: 400 };
      expect(await createDeviceSignVerifier(VAULT, w.signDeps).verifyDeviceSign(await signNow(w, body)), body).toStrictEqual({ ok: false, http: 400 });
      expect(w.signCalls, body).toHaveLength(1);
    }
    audit = captureAudit();
    const w = await signWorld();
    const o = JSON.parse(w.text) as Record<string, unknown>;
    const r = await createDeviceSignVerifier(VAULT, w.signDeps).verifyDeviceSign(await signNow(w, JSON.stringify({ ...o, requestDigest: "0".repeat(64) })));
    expect(r).toStrictEqual({ ok: false, code: "no_grant" });
    expect(w.signCalls).toEqual([]);
    expect(deviceLines(audit.lines)).toMatchObject([{ event: "device.request-refused", code: "no_grant" }]);
  });

  it("owner codes it logged itself (policy, algorithm_not_allowed) write no device.request-refused line; bad_data, no_grant, not_found and a fault write exactly one", async () => {
    for (const [code, n] of [["policy", 0], ["algorithm_not_allowed", 0], ["bad_data", 1], ["no_grant", 1], ["not_found", 1], ["unavailable", 1]] as const) {
      audit = captureAudit();
      const w = await signWorld();
      w.signAnswer = { ok: false, code };
      expect(await createDeviceSignVerifier(VAULT, w.signDeps).verifyDeviceSign(await signNow(w))).toStrictEqual({ ok: false, code });
      expect(deviceLines(audit.lines), code).toHaveLength(n);
      audit.restore();
      audit = undefined;
    }
    audit = captureAudit();
    const w = await signWorld();
    w.signFail = new Error("user down");
    expect(await createDeviceSignVerifier(VAULT, w.signDeps).verifyDeviceSign(await signNow(w))).toStrictEqual({ ok: false, code: "unavailable" });
    expect(deviceLines(audit.lines)).toMatchObject([{ code: "unavailable" }]);
  });

  it("no audit line carries the body, a header, the key or the sign request's texts", async () => {
    audit = captureAudit();
    const w = await signWorld();
    const api = createDeviceSignVerifier(VAULT, w.signDeps);
    await api.verifyDeviceSign(await signNow(w));
    w.signAnswer = { ok: false, code: "no_grant" };
    const args = await signNow(w);
    await api.verifyDeviceSign(args);
    await api.verifyDeviceSign({ ...args, signature: "pp=:AAAA:" });
    const text = JSON.stringify(audit.lines);
    for (const marker of ["git-user-marker", "ssh-key-ref", (JSON.parse(w.text) as { sign: Wire }).sign.publicKey, args.body.slice(0, 40), w.key.publicKey, args.signature!.slice(4, 30)]) {
      expect(text).not.toContain(marker);
    }
  });

  it("props contract 2 and 3 are both accepted; unknown deployments, extra props and contracts 0, 1 and 4 throw before anything is read", async () => {
    for (const props of [VAULT, VAULT_3]) {
      const w = await signWorld();
      expect(await createDeviceSignVerifier(props, w.signDeps).verifyDeviceSign(await signNow(w)), String(props.contract)).toMatchObject({ ok: true });
      expect(await createGrantVerifierApi(props, w.deps).checkDeviceRequest(await signNow(w)), String(props.contract)).toStrictEqual({ ok: true });
    }
    for (const props of [{ contract: 2, deployment: "vault-ghost" }, { contract: 3, deployment: "vault-test", tenant: "acme" }, { contract: 0, deployment: "vault-test" }, { contract: 1, deployment: "vault-test" }, { contract: 4, deployment: "vault-test" }]) {
      const w = await signWorld();
      audit = captureAudit();
      await expect(createDeviceSignVerifier(props, w.signDeps).verifyDeviceSign(await signNow(w)), JSON.stringify(props)).rejects.toThrow(/registry_mismatch|contract_mismatch/);
      expect(w.limiterKeys).toEqual([]);
      expect(w.tenantsAddressed).toEqual([]);
      expect(audit.lines.filter((l) => l.event === "verifier.registry-mismatch")).toHaveLength(1);
      audit.restore();
      audit = undefined;
    }
  });
});

// ---------------------------------------------------------------------------
// noteSignKeyLabel (plan 2026-12-18 ssh key title, §2.1): display-only, never read by a decision (C8)

const SIGN_TITLE = "SSH Proxymoxy root key pair sign-title-marker";

function noteSignArgs(w: SignWorld, o: Record<string, unknown> = {}): NoteSignKeyLabelArgs {
  return { tenant: "acme", deviceId: w.key.deviceId, approvalId: w.signOk.approvalId as string, label: SIGN_TITLE, ...o } as NoteSignKeyLabelArgs;
}

/** Every console.log line (AUDIT or not) while `fn` runs. */
async function everyLine(fn: () => Promise<void>): Promise<string[]> {
  const lines: string[] = [];
  const spy = vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => {
    lines.push(a.map(String).join(" "));
  });
  try {
    await fn();
  } finally {
    spy.mockRestore();
  }
  return lines;
}

describe("noteSignKeyLabel: the verifier half, over recording fakes", () => {
  it("noteSignKeyLabel: props checked, exact members, the verifier's tenant, ids, usable label, an active device's owner; the owner's answer rebuilt to { ok } only", async () => {
    // accepted: exactly { approvalId, deviceId, verifier, label } to the owner the device index names, answered fresh
    {
      const w = await signWorld();
      const r = await createDeviceSignVerifier(VAULT, w.signDeps).noteSignKeyLabel(noteSignArgs(w));
      expect(r).toStrictEqual({ ok: true });
      expect(Object.getPrototypeOf(r)).toBe(Object.prototype);
      expect(w.tenantsAddressed).toEqual(["acme"]);
      expect(w.lookups).toEqual([w.key.deviceId]);
      expect(w.usersAddressed).toEqual([["acme", USER_ID]]);
      expect(w.noteSignCalls).toStrictEqual([{ approvalId: w.signOk.approvalId, deviceId: w.key.deviceId, verifier: "vault-test", label: SIGN_TITLE }]);
      expect(w.signCalls).toEqual([]);
    }
    // props: an unknown verifier throws as every method does (one registry-mismatch line, no label), nothing addressed
    {
      audit = captureAudit();
      const w = await signWorld();
      for (const props of [{ contract: 2, deployment: "vault-unknown" }, { ...VAULT, extra: 1 }, { contract: 1, deployment: "vault-test" }]) {
        await expect(createDeviceSignVerifier(props, w.signDeps).noteSignKeyLabel(noteSignArgs(w))).rejects.toThrow(/papers-please: (registry_mismatch|contract_mismatch)/);
      }
      expect(audit.lines.filter((l) => l.event === "verifier.registry-mismatch")).toHaveLength(3);
      expect(JSON.stringify(audit.lines)).not.toContain("sign-title-marker");
      expect(w.tenantsAddressed).toEqual([]);
      expect(w.noteSignCalls).toEqual([]);
      audit.restore();
      audit = undefined;
    }
    // the tenant: not the verifier's, or malformed
    {
      const w = await signWorld();
      expect(await createDeviceSignVerifier(VAULT_BETA, w.signDeps).noteSignKeyLabel(noteSignArgs(w))).toStrictEqual({ ok: false });
      for (const tenant of ["beta", "nope", "", 7, undefined]) {
        expect(await createDeviceSignVerifier(VAULT, w.signDeps).noteSignKeyLabel(noteSignArgs(w, { tenant })), String(tenant)).toStrictEqual({ ok: false });
      }
      expect(w.tenantsAddressed).toEqual([]);
      expect(w.noteSignCalls).toEqual([]);
    }
    // the members, the ids and the label
    {
      const w = await signWorld();
      const withAccessor = noteSignArgs(w) as unknown as Record<string, unknown>;
      Object.defineProperty(withAccessor, "label", {
        enumerable: true,
        get: () => {
          throw new Error("accessor called");
        },
      });
      const { label: _l, ...noLabel } = noteSignArgs(w);
      const bad: unknown[] = [
        noteSignArgs(w, { deviceId: "not-a-device" }),
        noteSignArgs(w, { deviceId: undefined }),
        noteSignArgs(w, { approvalId: "not-an-id" }),
        noteSignArgs(w, { approvalId: 7 }),
        noteSignArgs(w, { label: "" }),
        noteSignArgs(w, { label: " " }),
        noteSignArgs(w, { label: "\u034F" }),
        noteSignArgs(w, { label: "x".repeat(201) }),
        noteSignArgs(w, { label: "line\nbreak sign-title-marker" }),
        noteSignArgs(w, { label: "bidi \u202e sign-title-marker" }),
        noteSignArgs(w, { label: "zero\u200bwidth sign-title-marker" }),
        noteSignArgs(w, { label: "lone \ud800 surrogate" }),
        noteSignArgs(w, { label: 7 }),
        noteSignArgs(w, { label: [SIGN_TITLE] }),
        noteSignArgs(w, { extra: 1 }),
        noteSignArgs(w, { labels: [{ ref: "ssh-key-ref", label: SIGN_TITLE }] }),
        // ref and fingerprint are never taken from the vault
        noteSignArgs(w, { entryRef: "ssh-key-ref" }),
        noteSignArgs(w, { fingerprint: "SHA256:Zz9yXw8vU7tS6rQ5pO4nM3lK2jI1hG0fE9dC8bA7zYx" }),
        noLabel,
        withAccessor,
        null,
        "x",
        [],
      ];
      for (const [i, b] of bad.entries()) {
        expect(await createDeviceSignVerifier(VAULT, w.signDeps).noteSignKeyLabel(b as NoteSignKeyLabelArgs), `case ${i}`).toStrictEqual({ ok: false });
      }
      expect(w.tenantsAddressed).toEqual([]);
      expect(w.usersAddressed).toEqual([]);
      expect(w.noteSignCalls).toEqual([]);
    }
    // the device row: only an active, unexpired row's owner; a throwing lookup is refused
    {
      const rows: [string, (w: SignWorld) => unknown][] = [
        ["no row", () => null],
        ["pending-claim", (w) => ({ status: "pending-claim", userId: null, publicKey: w.key.publicKey, expiresAt: T0 + 1, expired: false })],
        ["revoked", (w) => ({ status: "revoked", userId: USER_ID, publicKey: w.key.publicKey, expiresAt: null, expired: false })],
        ["expired", (w) => ({ status: "active", userId: USER_ID, publicKey: w.key.publicKey, expiresAt: T0 - 1, expired: true })],
        ["bad userId", (w) => ({ status: "active", userId: "bob", publicKey: w.key.publicKey, expiresAt: null, expired: false })],
        ["non-object", () => "active"],
      ];
      for (const [name, row] of rows) {
        const w = await signWorld();
        w.lookup = row(w);
        expect(await createDeviceSignVerifier(VAULT, w.signDeps).noteSignKeyLabel(noteSignArgs(w)), name).toStrictEqual({ ok: false });
        expect(w.usersAddressed, name).toEqual([]);
      }
      const w = await signWorld();
      w.lookupFail = new Error("tenant down");
      expect(await createDeviceSignVerifier(VAULT, w.signDeps).noteSignKeyLabel(noteSignArgs(w))).toStrictEqual({ ok: false });
      expect(w.usersAddressed).toEqual([]);
    }
    // the owner's answer: exactly { ok: true } is ok; anything else, or a throw, is { ok: false }
    {
      for (const answer of [{ ok: false }, { ok: true, extra: 1 }, { ok: "true" }, { ok: true, label: SIGN_TITLE }, null, "ok", [], undefined]) {
        const w = await signWorld();
        w.noteSignAnswer = answer;
        const r = await createDeviceSignVerifier(VAULT, w.signDeps).noteSignKeyLabel(noteSignArgs(w));
        expect(r, JSON.stringify(answer)).toStrictEqual({ ok: false });
      }
      const w = await signWorld();
      w.noteSignFail = new Error("user down sign-title-marker");
      expect(await createDeviceSignVerifier(VAULT, w.signDeps).noteSignKeyLabel(noteSignArgs(w))).toStrictEqual({ ok: false });
    }
  });

  it("noteSignKeyLabel: every fault and refusal is a bare { ok: false } with no audit line, and the label never reaches a line", async () => {
    const lines = await everyLine(async () => {
      const cases: [string, (w: SignWorld) => void, Record<string, unknown>][] = [
        ["accepted", () => {}, {}],
        ["unserved tenant", () => {}, { tenant: "beta" }],
        ["bad label", () => {}, { label: "bidi \u202e sign-title-marker" }],
        ["extra member", () => {}, { extra: 1 }],
        ["no device", (w) => void (w.lookup = null), {}],
        ["lookup throws", (w) => void (w.lookupFail = new Error("tenant down sign-title-marker")), {}],
        ["owner refuses", (w) => void (w.noteSignAnswer = { ok: false }), {}],
        ["owner throws", (w) => void (w.noteSignFail = new Error("user down sign-title-marker")), {}],
        ["owner odd answer", (w) => void (w.noteSignAnswer = { ok: true, label: SIGN_TITLE }), {}],
      ];
      for (const [name, setup, over] of cases) {
        const w = await signWorld();
        setup(w);
        const r = await createDeviceSignVerifier(VAULT, w.signDeps).noteSignKeyLabel(noteSignArgs(w, over));
        expect(r, name).toStrictEqual(name === "accepted" ? { ok: true } : { ok: false });
        expect(Object.keys(r), name).toEqual(["ok"]);
      }
      const w = await signWorld();
      expect(await createDeviceSignVerifier(VAULT_BETA, w.signDeps).noteSignKeyLabel(noteSignArgs(w))).toStrictEqual({ ok: false });
    });
    expect(lines).toEqual([]);
    expect(lines.join("\n")).not.toContain("sign-title-marker");
  });
});

describe("noteSignKeyLabel: the full path over real stores", () => {
  it("after verifyDeviceSign, the title is stored under the approval's own ref and fingerprint; another verifier deployment's note is refused", async () => {
    const h = new Harness();
    const userId = await h.alice();
    await enableSign(h);
    const d = await h.device(userId);
    const a = await askedSign(h, userId, d);
    const calls: unknown[] = [];
    const api = createDeviceSignVerifier(VAULT_3, harnessSignDeps(h, calls));
    const args = { tenant: "acme", deviceId: d.deviceId, approvalId: a.approvalId, label: SIGN_TITLE };
    // before the signature: refused, nothing stored
    expect(await api.noteSignKeyLabel(args)).toStrictEqual({ ok: false });
    expect((await api.verifyDeviceSign(await signedSign(d, a.text, h.clock.now()))).ok).toBe(true);
    // vault-beta does not serve acme; a vault-test sibling deployment serving acme did not consume it
    expect(await createDeviceSignVerifier({ ...VAULT_3, deployment: "vault-beta" }, harnessSignDeps(h)).noteSignKeyLabel(args)).toStrictEqual({ ok: false });
    const lines = await everyLine(async () => {
      expect(await api.noteSignKeyLabel(args)).toStrictEqual({ ok: true });
    });
    expect(lines.join("\n")).not.toContain("sign-title-marker");
    const rows = await h.inUser(userId, (s) => s.storage.sql.exec("SELECT ref, fingerprint, label FROM sign_key_label").toArray());
    expect(rows).toEqual([{ ref: "ssh-key-ref", fingerprint: (await edKey(SIGNING_SEED)).fingerprint, label: SIGN_TITLE }]);
    expect(calls.at(-1)).toStrictEqual({ approvalId: a.approvalId, deviceId: d.deviceId, verifier: "vault-test", label: SIGN_TITLE });
  });
});

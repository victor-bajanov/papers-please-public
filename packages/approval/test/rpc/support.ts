// SPDX-License-Identifier: BUSL-1.1
/**
 * Test helpers for the ProviderApi logic (P1-09): a valid request, props for
 * the harness registry, hand-written port fakes that record every call, and
 * an `AUDIT` line capture.
 */
import { displayDigestHex, type ApprovalRequest, type Display } from "@papers-please/contract";
import { vi } from "vitest";
import type { Env } from "../../src/env";
import type { ProviderDeps, TenantPort, UserPort } from "../../src/rpc/ports";
import { DEFAULT_POLICY, type TenantPolicy } from "../../src/tenant/policy";
import type { ResolvedUser } from "../../src/tenant/directory";
import { testEnv } from "../user/support";

export const HOST = "approve-acme.example.test";
export const T0 = Date.UTC(2099, 0, 1, 12, 0, 0);
export const USER_ID = "BBBBBBBBBBBBBBBBBBBBBB";
export const OTHER_USER_ID = "CCCCCCCCCCCCCCCCCCCCCC";
export const SESSION = "0123456789abcdef";
export const PRINCIPAL = "alice@example.com";
export const DISPLAY: Display = { headline: "Delete one message", facts: { From: "alice@example.com", Count: 1 } };
export const ACTION = "Delete the message from alice@example.com";
export const REQUEST_DIGEST = "1".repeat(64);

/** Props of the harness registry's `gmail-test` deployment (tenant acme). */
export const GMAIL = { contract: 1, deployment: "gmail-test", provider: "gmail", tenant: "acme" } as const;
export const XERO = { contract: 1, deployment: "xero-test", provider: "xero", tenant: "acme" } as const;

/** A valid request for `GMAIL`; override any top-level field. */
export async function request(o: Partial<ApprovalRequest> & { sessionRef?: string; principal?: string } = {}): Promise<ApprovalRequest> {
  const display = o.display ?? DISPLAY;
  const action = o.action ?? ACTION;
  const displayDigest = o.displayDigest ?? (await displayDigestHex(display, action));
  const sessionRef = o.sessionRef ?? SESSION;
  const requestDigest = o.requestDigest ?? REQUEST_DIGEST;
  const { sessionRef: _s, principal: _p, ...rest } = o;
  return {
    caller: { principal: o.principal ?? PRINCIPAL, sessionRef, clientLabel: "Claude Desktop" },
    capability: "gmail:gmail.users.messages.delete",
    category: "destructive",
    target: { kind: "message", value: "msg-1" },
    display,
    reason: "The user asked me to.",
    requestDigest,
    displayDigest,
    tier: 2,
    minTier: 1,
    grant: "once",
    channel: "push",
    action,
    idempotencyKey: requestDigest + displayDigest + sessionRef,
    ...rest,
  };
}

export const caller = (o: { principal?: string; sessionRef?: string } = {}) => ({
  principal: o.principal ?? PRINCIPAL,
  sessionRef: o.sessionRef ?? SESSION,
});

export function resolved(o: Partial<ResolvedUser> = {}): ResolvedUser {
  return {
    userId: USER_ID,
    email: "alice@example.com",
    role: "user",
    status: "active",
    createdAt: T0 - 86_400_000,
    lastSeenAt: T0 - 3_600_000,
    identityLastSeen: T0 - 3_600_000,
    enrolled: true,
    credentialCount: 1,
    stale: false,
    ...o,
  };
}

export interface Call {
  method: string;
  args: unknown[];
}

/** A tenant port: `links` maps `deployment\0principal` to a user. */
export interface FakeTenant extends TenantPort {
  calls: Call[];
  links: Map<string, ResolvedUser>;
  policy: TenantPolicy;
  /** What `createLinkCode` answers (default: code ABCD2345). */
  linkCode: unknown;
  fail?: Error;
}

export function fakeTenant(): FakeTenant {
  const t: FakeTenant = {
    calls: [],
    links: new Map(),
    policy: structuredClone(DEFAULT_POLICY) as TenantPolicy,
    linkCode: { ok: true, code: "ABCD2345", expiresAt: T0 + 600_000 },
    async resolvePrincipal(deployment, principal) {
      t.calls.push({ method: "resolvePrincipal", args: [deployment, principal] });
      if (t.fail) throw t.fail;
      return t.links.get(`${deployment}\0${principal}`) ?? null;
    },
    async createLinkCode(req) {
      t.calls.push({ method: "createLinkCode", args: [req] });
      if (t.fail) throw t.fail;
      return t.linkCode as Awaited<ReturnType<TenantPort["createLinkCode"]>>;
    },
    async currentPolicy() {
      t.calls.push({ method: "currentPolicy", args: [] });
      if (t.fail) throw t.fail;
      return structuredClone(t.policy);
    },
  };
  return t;
}

export function link(t: FakeTenant, deployment: string, principal: string, user: ResolvedUser = resolved()): void {
  t.links.set(`${deployment}\0${principal}`, user);
}

/** A user port answering fixed values; `answers` overrides a method's result. */
export interface FakeUser extends UserPort {
  calls: Call[];
  fail?: Error;
}

export function fakeUser(answers: Partial<Record<keyof UserPort, unknown>> = {}): FakeUser {
  const u = { calls: [] as Call[] } as FakeUser;
  const defaults: Record<keyof UserPort, unknown> = {
    createApproval: {
      status: "pending",
      approvalId: "AAAAAAAAAAAAAAAAAAAAAA",
      action: ACTION,
      expiresAt: new Date(T0 + 120_000).toISOString(),
      tier: 2,
      url: `https://${HOST}/r/AAAAAAAAAAAAAAAAAAAAAA`,
      notified: 1,
    },
    getApproval: { status: "pending", expiresAt: new Date(T0 + 120_000).toISOString() },
    cancelApproval: { status: "cancelled" },
    recordTierRefusal: undefined,
    redeemGrant: { ok: false },
    checkGrant: { valid: false, leaseSeconds: 15 },
    releaseGrants: 0,
    reportGrantOutcome: false,
  };
  for (const m of Object.keys(defaults) as (keyof UserPort)[]) {
    (u as unknown as Record<string, unknown>)[m] = async (...args: unknown[]) => {
      u.calls.push({ method: m, args });
      if (u.fail) throw u.fail;
      return m in answers ? answers[m] : defaults[m];
    };
  }
  return u;
}

export interface World {
  deps: ProviderDeps;
  tenant: FakeTenant;
  /** Per userId. */
  users: Map<string, FakeUser>;
  /** Which tenant each `tenantDo` call named. */
  tenantsAddressed: string[];
  usersAddressed: [string, string][];
  settle(): Promise<void>;
}

export function world(o: { env?: Partial<Env>; user?: FakeUser } = {}): World {
  const tenant = fakeTenant();
  const users = new Map<string, FakeUser>();
  const tenantsAddressed: string[] = [];
  const usersAddressed: [string, string][] = [];
  const pending: Promise<unknown>[] = [];
  const deps: ProviderDeps = {
    env: testEnv(o.env ?? {}),
    tenantDo: (t) => {
      tenantsAddressed.push(t);
      return tenant;
    },
    userDo: (t, id) => {
      usersAddressed.push([t, id]);
      let u = users.get(id);
      if (!u) {
        u = o.user && id === USER_ID ? o.user : fakeUser();
        users.set(id, u);
      }
      return u;
    },
    now: () => T0,
    waitUntil: (p) => void pending.push(p),
  };
  return {
    deps,
    tenant,
    users,
    tenantsAddressed,
    usersAddressed,
    settle: async () => {
      while (pending.length > 0) await Promise.allSettled(pending.splice(0));
    },
  };
}

/** Captures `AUDIT` lines (parsed) written through `console.log`. */
export function captureAudit(): { lines: Record<string, unknown>[]; restore(): void } {
  const lines: Record<string, unknown>[] = [];
  const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => {
    const s = String(l);
    if (s.startsWith("AUDIT ")) lines.push(JSON.parse(s.slice(6)) as Record<string, unknown>);
  });
  return { lines, restore: () => spy.mockRestore() };
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * Test helpers for the P1-12 tests (grants, admin, deprovision): one tenant's
 * world with every tenant store (policy included) and every user store the
 * admin routes reach, each call in its own `runInDurableObject` the way a
 * stub is, a clock far in the future (no harness alarm fires), a fake push
 * service, and an audit port that buffers the user objects' outbox rows
 * until `flushAudit` hands them to the tenant object.
 */
import type { TenantConfig, VerifiedIdentity } from "@papers-please/contract";
import type { Env } from "../../../src/env";
import type { SiteContext } from "../../../src/site/context";
import { issueCsrf } from "../../../src/site/csrf";
import { enrolBegin, enrolFinish } from "../../../src/site/routes/enrol";
import { auditChainRpc, type AuditRowInput } from "../../../src/tenant/audit-chain";
import { directoryRpc } from "../../../src/tenant/directory";
import { linkCodesRpc } from "../../../src/tenant/link-codes";
import { policyRpc } from "../../../src/tenant/policy";
import type { TenantState } from "../../../src/tenant/state";
import { ticketsRpc } from "../../../src/tenant/tickets";
import { adminServiceRpc } from "../../../src/user/admin-service";
import { approveServiceRpc } from "../../../src/user/approve-service";
import { credentialsRpc } from "../../../src/user/credentials";
import { deprovisionRpc } from "../../../src/user/deprovision-service";
import { deviceServiceRpc } from "../../../src/user/device-service";
import { enrolServiceRpc } from "../../../src/user/enrol-service";
import { grantsRpc } from "../../../src/user/grants";
import { standingRpc } from "../../../src/user/standing";
import { standingCeremonyRpc } from "../../../src/user/standing-ceremony";
import type { UserState } from "../../../src/user/state";
import { subscriptionsRpc } from "../../../src/user/subscriptions";
import { b64urlDecode } from "../../../src/util/bytes";
import { inTenantDo } from "../../tenant/support";
import { SoftAuthenticator } from "../../support/softauth";
import { inUserDo, newHarnessStub, testClock, testEnv, type TestClock } from "../../user/support";
import { ACME, identity } from "./support";

export { ACME, BETA, identity, readJson } from "./support";

/** Far in the future, so no harness alarm fires while a test runs. */
export const T0 = Date.UTC(2099, 0, 1, 12, 0, 0);

type AnyFns = Record<string, (...a: unknown[]) => unknown>;

function proxy(run: (fn: (s: never) => unknown) => Promise<unknown>, factory: (s: never) => object): AnyFns {
  return new Proxy({} as AnyFns, {
    get: (_t, name) => {
      if (typeof name !== "string" || name === "then") return undefined;
      return (...args: unknown[]) => run((s) => (factory(s) as AnyFns)[name]!(...args));
    },
  });
}

export function adminTenantFactory(s: TenantState) {
  return { ...directoryRpc(s), ...ticketsRpc(s), ...linkCodesRpc(s), ...auditChainRpc(s), ...policyRpc(s) };
}
export type AdminTenantAll = ReturnType<typeof adminTenantFactory>;

export interface UserDeps {
  fetch: (r: Request) => Promise<Response>;
  auditPort: { appendAudit(row: AuditRowInput): Promise<{ seq: number; duplicate: boolean }> };
}

export function adminUserFactory(s: UserState, deps: UserDeps) {
  return {
    ...enrolServiceRpc(s),
    ...credentialsRpc(s),
    ...subscriptionsRpc(s),
    ...grantsRpc(s),
    ...adminServiceRpc(s, deps),
    notifySuspension: approveServiceRpc(s, deps).notifySuspension,
    ...deprovisionRpc(s, deps),
    ...standingRpc(s, deps),
    ...standingCeremonyRpc(s, deps),
    listOwnDevices: deviceServiceRpc(s).listOwnDevices,
  };
}
export type AdminUserAll = ReturnType<typeof adminUserFactory>;
export type ForUser = { forUser(userId: string): AdminUserAll };

export class AdminWorld {
  readonly clock: TestClock;
  readonly env: Env;
  /** A push service answering by endpoint (default 201); bodies are read inside the object that sent them. */
  readonly push = {
    sent: [] as { url: string; body: Uint8Array }[],
    status: new Map<string, number>(),
    fetch: async (r: Request): Promise<Response> => {
      this.push.sent.push({ url: r.url, body: new Uint8Array(await r.arrayBuffer()) });
      return new Response(null, { status: this.push.status.get(r.url) ?? 201 });
    },
  };
  /** Outbox rows forwarded by user objects, not yet in the tenant chain. */
  readonly outbox: AuditRowInput[] = [];
  readonly tenantStub = newHarnessStub();
  private readonly userStubs = new Map<string, DurableObjectStub>();
  readonly tenantDo: AdminTenantAll;

  constructor(
    readonly config: TenantConfig = ACME,
    opts: { clock?: TestClock; env?: Partial<Env> } = {},
  ) {
    this.clock = opts.clock ?? testClock(T0);
    this.env = testEnv(opts.env ?? {});
    const run = (fn: (s: never) => unknown) =>
      inTenantDo((s) => fn(s as never), { stub: this.tenantStub, clock: this.clock, tenant: config.tenant, env: this.env });
    this.tenantDo = proxy(run, adminTenantFactory as (s: never) => object) as unknown as AdminTenantAll;
  }

  get deps(): UserDeps {
    return {
      fetch: this.push.fetch,
      auditPort: {
        appendAudit: async (row) => {
          this.outbox.push(structuredClone(row));
          return { seq: this.outbox.length, duplicate: false };
        },
      },
    };
  }

  /** Hands the buffered outbox rows to the tenant chain (what Q17's forward does). */
  async flushAudit(): Promise<void> {
    for (const row of this.outbox.splice(0)) await this.tenantDo.appendAudit(row);
  }

  userStub(userId: string): DurableObjectStub {
    let s = this.userStubs.get(userId);
    if (!s) {
      s = newHarnessStub();
      this.userStubs.set(userId, s);
    }
    return s;
  }

  /** Runs `fn` in the user's object with every `waitUntil` settled before returning. */
  inUser<R>(userId: string, fn: (s: UserState) => R | Promise<R>): Promise<R> {
    return inUserDo(
      async (s, t) => {
        const r = await fn(s);
        await t.settle();
        return r;
      },
      { stub: this.userStub(userId), clock: this.clock, who: { tenant: this.config.tenant, userId }, env: this.env },
    );
  }

  user(userId: string): AdminUserAll {
    const run = (fn: (s: never) => unknown) => this.inUser(userId, (s) => fn(s as never));
    return proxy(run, ((s: UserState) => adminUserFactory(s, this.deps)) as (s: never) => object) as unknown as AdminUserAll;
  }

  /** What the router does: resolve the identity, then build the context with the signed-in user's object and `forUser`. */
  async ctx(id: VerifiedIdentity, path = "/"): Promise<SiteContext<AdminUserAll & ForUser, AdminTenantAll>> {
    const resolved = await this.tenantDo.resolveIdentity(id.issuer, id.subject);
    const userId = resolved?.userId ?? null;
    const forUser = (u: string) => this.user(u);
    const own = userId === null ? {} : bindAll(this.user(userId));
    const user = Object.assign(Object.create(null), own, { forUser }) as AdminUserAll & ForUser;
    return {
      env: this.env,
      tenant: this.config,
      url: new URL(`https://${this.config.host}${path}`),
      now: this.clock.now,
      identity: id,
      userId,
      user,
      tenantDo: this.tenantDo,
    };
  }

  csrf(id: VerifiedIdentity, purpose: string): Promise<string> {
    return issueCsrf(this.env, this.config.tenant, id, null, purpose, this.clock.now());
  }

  async post(id: VerifiedIdentity, path: string, purpose: string, body: Record<string, unknown>, opts: { csrf?: string | null } = {}): Promise<Request> {
    const csrf = opts.csrf === undefined ? await this.csrf(id, purpose) : opts.csrf;
    return new Request(`https://${this.config.host}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: this.origin, "Sec-Fetch-Site": "same-origin" },
      body: JSON.stringify(csrf === null ? body : { ...body, csrf }),
    });
  }

  get(path: string): Request {
    return new Request(`https://${this.config.host}${path}`);
  }

  get origin(): string {
    return `https://${this.config.host}`;
  }

  /** Creates a directory user and enrols a passkey for them through `/enrol` (Q14 writes the identity link). */
  async enrol(id: VerifiedIdentity, role: "user" | "tenant_admin"): Promise<{ userId: string; auth: SoftAuthenticator }> {
    const email = id.email!;
    const userId = (await this.tenantDo.createUser({ email, role })).userId;
    const ticket = (await this.tenantDo.issueTicket({ userId, kind: "enrol", issuedBy: "bootstrap" })).secret;
    const b = (await (await enrolBegin(await this.post(id, "/enrol/begin", "enrol", { ticket }), (await this.ctx(id)) as never)).json()) as {
      nonce: string;
      options: { challenge: string; user: { id: string } };
    };
    const auth = await SoftAuthenticator.create(this.config.host);
    const response = await auth.register({ challenge: b.options.challenge, origin: this.origin, userId: b64urlDecode(b.options.user.id), uv: true, fmt: "none" });
    const f = await enrolFinish(await this.post(id, "/enrol/finish", "enrol", { ticket, nonce: b.nonce, response }), (await this.ctx(id)) as never);
    if (f.status !== 200) throw new Error(`enrol failed: ${f.status} ${await f.text()}`);
    return { userId, auth };
  }
}

function bindAll(p: AdminUserAll): AdminUserAll {
  const names = Object.keys(adminUserFactory({} as never, { fetch: async () => new Response(), auditPort: { appendAudit: async () => ({ seq: 0, duplicate: false }) } }));
  return Object.fromEntries(names.map((n) => [n, (p as unknown as AnyFns)[n]])) as unknown as AdminUserAll;
}

export const ADMIN_ID: VerifiedIdentity = identity("sub-admin", "admin@example.test");
export const ALICE: VerifiedIdentity = identity("sub-alice", "alice@example.test");
export const BOB: VerifiedIdentity = identity("sub-bob", "bob@example.test");

// SPDX-License-Identifier: BUSL-1.1
/**
 * Test helpers for the P1-11 route tests: real store factories over harness
 * objects, reached one call per `runInDurableObject` the way a stub is, a
 * shared clock, CSRF-carrying same-origin POSTs and a software authenticator.
 */
import type { TenantConfig, VerifiedIdentity } from "@papers-please/contract";
import type { Env } from "../../../src/env";
import type { SiteContext } from "../../../src/site/context";
import { issueCsrf } from "../../../src/site/csrf";
import { auditChainRpc } from "../../../src/tenant/audit-chain";
import { directoryRpc } from "../../../src/tenant/directory";
import { linkCodesRpc } from "../../../src/tenant/link-codes";
import { ticketsRpc } from "../../../src/tenant/tickets";
import { credentialsRpc } from "../../../src/user/credentials";
import { approveServiceRpc } from "../../../src/user/approve-service";
import { enrolServiceRpc } from "../../../src/user/enrol-service";
import { grantsRpc } from "../../../src/user/grants";
import { subscriptionsRpc } from "../../../src/user/subscriptions";
import { b64urlDecode } from "../../../src/util/bytes";
import { inTenantDo } from "../../tenant/support";
import { SoftAuthenticator } from "../../support/softauth";
import { inUserDo, newHarnessStub, testClock, testEnv, type TestClock } from "../../user/support";

export const ACME: TenantConfig = { tenant: "acme", host: "approve-acme.example.test", identity: { kind: "access" } };
export const BETA: TenantConfig = { tenant: "beta", host: "approve-beta.example.test", identity: { kind: "access" } };
export const ISSUER = "https://idp-acme.example.test";

export function identity(subject: string, email?: string, sessionRef = "s".repeat(32)): VerifiedIdentity {
  return { issuer: ISSUER, subject, ...(email !== undefined ? { email } : {}), authTime: 1_700_000_000, sessionRef };
}

type AnyFns = Record<string, (...a: unknown[]) => unknown>;

/** Every method of `factory(state)`, each call in its own `runInDurableObject`. */
function proxy<S>(run: (fn: (s: S) => unknown) => Promise<unknown>, factory: (s: S) => object): AnyFns {
  return new Proxy({} as AnyFns, {
    get: (_t, name) => {
      if (typeof name !== "string" || name === "then") return undefined;
      return (...args: unknown[]) => run((s) => (factory(s) as AnyFns)[name]!(...args));
    },
  });
}

export function tenantFactory(s: Parameters<typeof directoryRpc>[0]) {
  return { ...directoryRpc(s), ...ticketsRpc(s), ...linkCodesRpc(s), ...auditChainRpc(s) };
}

export type TenantAll = ReturnType<typeof tenantFactory>;

export function userFactory(s: Parameters<typeof enrolServiceRpc>[0]) {
  return { ...enrolServiceRpc(s), ...credentialsRpc(s), ...subscriptionsRpc(s), ...grantsRpc(s), notifySuspension: approveServiceRpc(s).notifySuspension };
}

export type UserAll = ReturnType<typeof userFactory>;

/** One tenant's world: its TenantDO, one UserDO per userId, a shared clock. */
export class World {
  readonly clock: TestClock;
  readonly env: Env;
  readonly tenantStub = newHarnessStub();
  private readonly userStubs = new Map<string, DurableObjectStub>();
  readonly tenantDo: TenantAll;
  /** Suspension notices sent through `ctx.user.forUser(u).notifySuspension`. */
  readonly notices: { userId: string; audience: "owner" | "admin" }[] = [];

  constructor(
    readonly config: TenantConfig = ACME,
    opts: { clock?: TestClock; env?: Partial<Env> } = {},
  ) {
    this.clock = opts.clock ?? testClock();
    this.env = testEnv(opts.env ?? {});
    const run = (fn: (s: Parameters<typeof directoryRpc>[0]) => unknown) =>
      inTenantDo(fn, { stub: this.tenantStub, clock: this.clock, tenant: config.tenant, env: this.env });
    this.tenantDo = proxy(run, tenantFactory) as unknown as TenantAll;
  }

  userStub(userId: string): DurableObjectStub {
    let s = this.userStubs.get(userId);
    if (!s) {
      s = newHarnessStub();
      this.userStubs.set(userId, s);
    }
    return s;
  }

  user(userId: string): UserAll {
    const run = (fn: (s: Parameters<typeof enrolServiceRpc>[0]) => unknown) =>
      inUserDo(fn, { stub: this.userStub(userId), clock: this.clock, who: { tenant: this.config.tenant, userId }, env: this.env });
    return proxy(run, userFactory) as unknown as UserAll;
  }

  /** What the router does: resolve the identity, then build the context. */
  async ctx(id: VerifiedIdentity, path = "/"): Promise<SiteContext<UserAll & { forUser(userId: string): UserAll }, TenantAll>> {
    const resolved = await this.tenantDo.resolveIdentity(id.issuer, id.subject);
    const userId = resolved?.userId ?? null;
    const forUser = (u: string): UserAll => {
      const target = this.user(u);
      // every suspension notice the route asks for is recorded (P1-10's helper sends it)
      return Object.assign(Object.create(null), bindAll(target), {
        notifySuspension: async (a: { host: string; audience: "owner" | "admin" }) => {
          this.notices.push({ userId: u, audience: a.audience });
          return target.notifySuspension(a);
        },
      }) as UserAll;
    };
    const user = (userId === null ? { forUser } : Object.assign(Object.create(null), { forUser }, bindAll(this.user(userId)))) as UserAll & {
      forUser(userId: string): UserAll;
    };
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

  async csrf(id: VerifiedIdentity, purpose: string): Promise<string> {
    return issueCsrf(this.env, this.config.tenant, id, null, purpose, this.clock.now());
  }

  /** A same-origin JSON POST carrying a fresh CSRF token for `purpose`. */
  async post(id: VerifiedIdentity, path: string, purpose: string, body: Record<string, unknown>, opts: { csrf?: string | null } = {}): Promise<Request> {
    const csrf = opts.csrf === undefined ? await this.csrf(id, purpose) : opts.csrf;
    return new Request(`https://${this.config.host}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: `https://${this.config.host}`, "Sec-Fetch-Site": "same-origin", "User-Agent": "Mozilla/5.0 (Linux; Android 15) Chrome/140" },
      body: JSON.stringify(csrf === null ? body : { ...body, csrf }),
    });
  }

  get(path: string): Request {
    return new Request(`https://${this.config.host}${path}`);
  }

  get origin(): string {
    return `https://${this.config.host}`;
  }
}

/** A plain object of the proxy's methods (an `Object.assign` cannot read a proxy's keys). */
function bindAll(p: UserAll): UserAll {
  const names = Object.keys(userFactory({} as never));
  return Object.fromEntries(names.map((n) => [n, (p as unknown as AnyFns)[n]])) as unknown as UserAll;
}

export async function readJson(res: Response): Promise<Record<string, unknown>> {
  return (await res.json()) as Record<string, unknown>;
}

export async function authenticator(world: World): Promise<SoftAuthenticator> {
  return SoftAuthenticator.create(world.config.host);
}

export async function createWith(auth: SoftAuthenticator, world: World, options: { challenge: string; user: { id: string } }, uv = true) {
  return auth.register({ challenge: options.challenge, origin: world.origin, userId: b64urlDecode(options.user.id), uv, fmt: "none" });
}

export { testClock };

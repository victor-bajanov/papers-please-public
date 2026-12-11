// SPDX-License-Identifier: BUSL-1.1
/**
 * `ApprovalTenant`, the `TenantDO` class (§2.1, §3.4): the tenant's
 * directory, links, link codes, tickets, policy, audit chain and `pp`
 * device directory (phase 4b P4B-06). Every
 * method is one line of delegation to a store factory (§6), after
 * `bindTenant` (Q18).
 *
 * Every RPC takes the tenant slug as its first argument (Q18), built by the
 * Worker from `TENANTS`/`PROVIDERS` only (G1) and sent to the object that
 * `tenantStub` addressed with the same slug; callers go through
 * `tenantObject` below (P1-08's audit port sends the slug too). `bindTenant` records it on first use and refuses any other, and a
 * slug that disagrees with the object's own name (`ctx.id.name`, when the
 * runtime exposes it) is refused too.
 *
 * Methods that create an expiring row (link codes, tickets) also set the
 * alarm (`alarm.ts`). Nothing runs in the constructor (no schema memo).
 * Helpers are `#private`, because Workers RPC exposes every public method.
 */
import { DurableObject } from "cloudflare:workers";
import type { Env } from "../env";
import { isTenantSlug, tenantStub } from "../naming";
import { bindTenant, boundTenant } from "../user/meta";
import { refusal } from "../util/errors";
import { rescheduleTenantAlarm, runTenantAlarm } from "./alarm";
import { auditChainRpc, type AuditChainRpc } from "./audit-chain";
import { deviceDirectoryRpc, type DeviceDirectoryRpc } from "./device-directory";
import { directoryRpc, type DirectoryRpc } from "./directory";
import { linkCodesRpc, type LinkCodesRpc } from "./link-codes";
import { policyRpc, type PolicyRpc } from "./policy";
import { tenantState, type TenantState } from "./state";
import { ticketsRpc, type TicketsRpc } from "./tickets";

/** Every tenant `Rpc` interface. */
export type TenantApi = DirectoryRpc & LinkCodesRpc & TicketsRpc & PolicyRpc & AuditChainRpc & DeviceDirectoryRpc;

type A<K extends keyof TenantApi> = Parameters<TenantApi[K]>;
type R<K extends keyof TenantApi> = ReturnType<TenantApi[K]>;

/** The tenant slug from an object name `t:<tenant>`, or null when the name is not one. */
export function tenantFromName(name: unknown): string | null {
  if (typeof name !== "string" || !name.startsWith("t:")) return null;
  const tenant = name.slice(2);
  return isTenantSlug(tenant) ? tenant : null;
}

/** `T` with the tenant slug prepended to every method. */
export type WithTenant<T> = { [K in keyof T]: T[K] extends (...a: infer P) => infer Q ? (tenant: string, ...a: P) => Q : never };

/** Every tenant method name (for `tenantApi`). */
export const TENANT_METHODS = [
  "createUser", "getUser", "listUsers", "listLinks", "resolveIdentity", "resolvePrincipal", "addIdentityLink", "unlinkIdentity",
  "linkPrincipal", "unlinkPrincipal", "markEnrolled", "setCredentialCount", "markRemoved", "setRole", "bootstrapAdmin",
  "createLinkCode", "lookupLinkCode", "redeemLinkCode", "issueTicket", "consumeTicket", "lookupTicket",
  "currentPolicy", "setPolicy", "policyHistory", "appendAudit", "readAudit", "verifyChain", "verifyChainPage",
  "startEnrolment", "enrolmentStatus", "lookupEnrolment", "claimEnrolment", "activateDevice", "revokeDevice", "lookupDevice",
  "revokeUserDevices",
] as const satisfies readonly (keyof TenantApi)[];

/** `methods` of the object behind `stub`, each sending `tenant` first. Module-private: see `tenantObject`. */
function tenantApi(stub: unknown, tenant: string, methods: readonly (keyof TenantApi)[]): Partial<TenantApi> {
  const target = stub as Record<string, (tenant: string, ...a: unknown[]) => Promise<unknown>>;
  const out: Record<string, (...a: unknown[]) => Promise<unknown>> = {};
  for (const m of methods) out[m] = (...a: unknown[]) => target[m]!(tenant, ...a);
  return out as Partial<TenantApi>;
}

/**
 * The tenant object of `tenant` (all methods, or only `methods`): the one way
 * production code reaches it. The stub is addressed with the same slug it
 * then sends, so they cannot diverge (review S2).
 */
export function tenantObject(env: Pick<Env, "TENANT_DO">, tenant: string): TenantApi;
export function tenantObject<K extends keyof TenantApi>(env: Pick<Env, "TENANT_DO">, tenant: string, methods: readonly K[]): Pick<TenantApi, K>;
export function tenantObject(env: Pick<Env, "TENANT_DO">, tenant: string, methods: readonly (keyof TenantApi)[] = TENANT_METHODS): Partial<TenantApi> {
  return tenantApi(tenantStub(env, tenant), tenant, methods);
}

export class ApprovalTenant extends DurableObject<Env> implements WithTenant<TenantApi> {
  #stateFor(tenant: string): TenantState {
    return tenantState({ ctx: this.ctx, env: this.env, tenant, now: () => Date.now() });
  }

  /** This object's state for `tenant`, bound (Q18). */
  #s(tenant: unknown): TenantState {
    if (!isTenantSlug(tenant)) throw refusal("invalid_request");
    const named = tenantFromName(this.ctx.id.name);
    if (named !== null && named !== tenant) throw refusal("wrong_object");
    const state = this.#stateFor(tenant);
    bindTenant(state);
    return state;
  }

  /** Runs `fn`, then (re)sets the alarm for the row it may have created. */
  async #expiring<T>(tenant: string, fn: (s: TenantState) => Promise<T>): Promise<T> {
    const state = this.#s(tenant);
    const out = await fn(state);
    await rescheduleTenantAlarm(state).catch(() => null);
    return out;
  }

  override async alarm(): Promise<void> {
    const tenant = tenantFromName(this.ctx.id.name) ?? boundTenant(this.ctx.storage);
    if (tenant === null) {
      await this.ctx.storage.deleteAlarm();
      return;
    }
    const state = this.#stateFor(tenant);
    bindTenant(state);
    await runTenantAlarm(state);
  }

  // DirectoryRpc (P1-03)
  async createUser(tenant: string, ...a: A<"createUser">): R<"createUser"> { return directoryRpc(this.#s(tenant)).createUser(...a); }
  async getUser(tenant: string, ...a: A<"getUser">): R<"getUser"> { return directoryRpc(this.#s(tenant)).getUser(...a); }
  async listUsers(tenant: string, ...a: A<"listUsers">): R<"listUsers"> { return directoryRpc(this.#s(tenant)).listUsers(...a); }
  async listLinks(tenant: string, ...a: A<"listLinks">): R<"listLinks"> { return directoryRpc(this.#s(tenant)).listLinks(...a); }
  async resolveIdentity(tenant: string, ...a: A<"resolveIdentity">): R<"resolveIdentity"> { return directoryRpc(this.#s(tenant)).resolveIdentity(...a); }
  async resolvePrincipal(tenant: string, ...a: A<"resolvePrincipal">): R<"resolvePrincipal"> { return directoryRpc(this.#s(tenant)).resolvePrincipal(...a); }
  async addIdentityLink(tenant: string, ...a: A<"addIdentityLink">): R<"addIdentityLink"> { return directoryRpc(this.#s(tenant)).addIdentityLink(...a); }
  async unlinkIdentity(tenant: string, ...a: A<"unlinkIdentity">): R<"unlinkIdentity"> { return directoryRpc(this.#s(tenant)).unlinkIdentity(...a); }
  async linkPrincipal(tenant: string, ...a: A<"linkPrincipal">): R<"linkPrincipal"> { return directoryRpc(this.#s(tenant)).linkPrincipal(...a); }
  async unlinkPrincipal(tenant: string, ...a: A<"unlinkPrincipal">): R<"unlinkPrincipal"> { return directoryRpc(this.#s(tenant)).unlinkPrincipal(...a); }
  async markEnrolled(tenant: string, ...a: A<"markEnrolled">): R<"markEnrolled"> { return directoryRpc(this.#s(tenant)).markEnrolled(...a); }
  async setCredentialCount(tenant: string, ...a: A<"setCredentialCount">): R<"setCredentialCount"> { return directoryRpc(this.#s(tenant)).setCredentialCount(...a); }
  async markRemoved(tenant: string, ...a: A<"markRemoved">): R<"markRemoved"> { return directoryRpc(this.#s(tenant)).markRemoved(...a); }
  async setRole(tenant: string, ...a: A<"setRole">): R<"setRole"> { return directoryRpc(this.#s(tenant)).setRole(...a); }
  async bootstrapAdmin(tenant: string, ...a: A<"bootstrapAdmin">): R<"bootstrapAdmin"> { return directoryRpc(this.#s(tenant)).bootstrapAdmin(...a); }

  // LinkCodesRpc (P1-03)
  async createLinkCode(tenant: string, ...a: A<"createLinkCode">): R<"createLinkCode"> { return this.#expiring(tenant, (s) => linkCodesRpc(s).createLinkCode(...a)); }
  async lookupLinkCode(tenant: string, ...a: A<"lookupLinkCode">): R<"lookupLinkCode"> { return linkCodesRpc(this.#s(tenant)).lookupLinkCode(...a); }
  async redeemLinkCode(tenant: string, ...a: A<"redeemLinkCode">): R<"redeemLinkCode"> { return linkCodesRpc(this.#s(tenant)).redeemLinkCode(...a); }

  // TicketsRpc (P1-03)
  async issueTicket(tenant: string, ...a: A<"issueTicket">): R<"issueTicket"> { return this.#expiring(tenant, (s) => ticketsRpc(s).issueTicket(...a)); }
  async consumeTicket(tenant: string, ...a: A<"consumeTicket">): R<"consumeTicket"> { return ticketsRpc(this.#s(tenant)).consumeTicket(...a); }
  async lookupTicket(tenant: string, ...a: A<"lookupTicket">): R<"lookupTicket"> { return ticketsRpc(this.#s(tenant)).lookupTicket(...a); }

  // PolicyRpc (P1-03)
  async currentPolicy(tenant: string, ...a: A<"currentPolicy">): R<"currentPolicy"> { return policyRpc(this.#s(tenant)).currentPolicy(...a); }
  async setPolicy(tenant: string, ...a: A<"setPolicy">): R<"setPolicy"> { return policyRpc(this.#s(tenant)).setPolicy(...a); }
  async policyHistory(tenant: string, ...a: A<"policyHistory">): R<"policyHistory"> { return policyRpc(this.#s(tenant)).policyHistory(...a); }

  // AuditChainRpc (P1-03; Q17 target of the user objects' outbox)
  async appendAudit(tenant: string, ...a: A<"appendAudit">): R<"appendAudit"> { return auditChainRpc(this.#s(tenant)).appendAudit(...a); }
  async readAudit(tenant: string, ...a: A<"readAudit">): R<"readAudit"> { return auditChainRpc(this.#s(tenant)).readAudit(...a); }
  async verifyChain(tenant: string, ...a: A<"verifyChain">): R<"verifyChain"> { return auditChainRpc(this.#s(tenant)).verifyChain(...a); }
  async verifyChainPage(tenant: string, ...a: A<"verifyChainPage">): R<"verifyChainPage"> { return auditChainRpc(this.#s(tenant)).verifyChainPage(...a); }

  // DeviceDirectoryRpc (phase 4b P4B-06)
  async startEnrolment(tenant: string, ...a: A<"startEnrolment">): R<"startEnrolment"> { return deviceDirectoryRpc(this.#s(tenant)).startEnrolment(...a); }
  async enrolmentStatus(tenant: string, ...a: A<"enrolmentStatus">): R<"enrolmentStatus"> { return deviceDirectoryRpc(this.#s(tenant)).enrolmentStatus(...a); }
  async lookupEnrolment(tenant: string, ...a: A<"lookupEnrolment">): R<"lookupEnrolment"> { return deviceDirectoryRpc(this.#s(tenant)).lookupEnrolment(...a); }
  async claimEnrolment(tenant: string, ...a: A<"claimEnrolment">): R<"claimEnrolment"> { return deviceDirectoryRpc(this.#s(tenant)).claimEnrolment(...a); }
  async activateDevice(tenant: string, ...a: A<"activateDevice">): R<"activateDevice"> { return deviceDirectoryRpc(this.#s(tenant)).activateDevice(...a); }
  async revokeDevice(tenant: string, ...a: A<"revokeDevice">): R<"revokeDevice"> { return deviceDirectoryRpc(this.#s(tenant)).revokeDevice(...a); }
  async lookupDevice(tenant: string, ...a: A<"lookupDevice">): R<"lookupDevice"> { return deviceDirectoryRpc(this.#s(tenant)).lookupDevice(...a); }
  async revokeUserDevices(tenant: string, ...a: A<"revokeUserDevices">): R<"revokeUserDevices"> { return deviceDirectoryRpc(this.#s(tenant)).revokeUserDevices(...a); }
}

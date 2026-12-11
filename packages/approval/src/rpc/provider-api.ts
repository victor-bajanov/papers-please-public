// SPDX-License-Identifier: BUSL-1.1
/**
 * `ProviderApi`, the caller-facing entrypoint (§2.1, §4.2), reached only by
 * service bindings whose `props` are `BindingProps`. Each of the eight
 * contract methods builds the API for this binding's `ctx.props` with
 * `createProviderApi` (P1-09, which re-checks the props against `PROVIDERS`
 * on every call, G5) and calls the one method; there is no other public
 * method (E5).
 *
 * The objects are addressed only through `naming.ts`, with the tenant from
 * `PROVIDERS` and the userId from a directory lookup, inside the P1-09 logic
 * (G1). A deployment config that is not usable (`deploymentConfigOk`,
 * `VERIFIERS` included, decision 103) refuses every call (G2).
 */
import type {
  BindingProps,
  CancelApprovalArgs,
  CheckGrantArgs,
  GetApprovalArgs,
  ProviderApi as ProviderApiContract,
  RedeemGrantArgs,
  ReleaseGrantsArgs,
  ReportOutcomeArgs,
  ApprovalRequest,
} from "@papers-please/contract";
import { WorkerEntrypoint } from "cloudflare:workers";
import type { Env } from "../env";
import { configGate } from "../config/gate";
import { tenantObject } from "../tenant/tenant-do";
import { userObject } from "../user/user-do";
import { refusal } from "../util/errors";
import { createProviderApi, PROVIDER_API_METHODS } from "./provider-logic";
import type { ProviderDeps, TenantPort, UserPort } from "./ports";
import { runAudited } from "./run-audited";

/** The tenant object methods a caller's request may reach (`TenantPort`, P1-09). */
const TENANT_PORT_METHODS = ["resolvePrincipal", "createLinkCode", "currentPolicy"] as const satisfies readonly (keyof TenantPort)[];

/** The user object methods a caller's request may reach (`UserPort`, P1-09). */
const USER_PORT_METHODS = [
  "createApproval",
  "getApproval",
  "cancelApproval",
  "recordTierRefusal",
  "redeemGrant",
  "checkGrant",
  "releaseGrants",
  "reportGrantOutcome",
] as const satisfies readonly (keyof UserPort)[];

export class ProviderApi extends WorkerEntrypoint<Env, BindingProps> implements ProviderApiContract {
  async #api(): Promise<ProviderApiContract | null> {
    const env = this.env;
    if (!(await configGate(env, Date.now()))) return null;
    const deps: ProviderDeps = {
      env,
      tenantDo: (tenant): TenantPort => tenantObject(env, tenant, TENANT_PORT_METHODS),
      userDo: (tenant, userId): UserPort => userObject(env, { tenant, userId }, USER_PORT_METHODS),
      now: () => Date.now(),
      waitUntil: (p) => this.ctx.waitUntil(p),
    };
    return createProviderApi(this.ctx.props, deps);
  }

  /**
   * Runs `method` on this binding's API. A config failure is `unavailable`
   * (its line is `config.invalid`); any other refusal not already audited
   * writes one `rpc.refused` line with the method name and code only (G9,
   * `runAudited`), and the refusal itself is rethrown.
   */
  async #run<R>(method: (typeof PROVIDER_API_METHODS)[number], fn: (api: ProviderApiContract) => Promise<R>): Promise<R> {
    const api = await this.#api();
    if (api === null) throw refusal("unavailable");
    return runAudited(this.env, method, () => fn(api), "original");
  }

  async hello() { return this.#run("hello", (api) => api.hello()); }
  async requestApproval(req: ApprovalRequest) { return this.#run("requestApproval", (api) => api.requestApproval(req)); }
  async getApproval(a: GetApprovalArgs) { return this.#run("getApproval", (api) => api.getApproval(a)); }
  async cancelApproval(a: CancelApprovalArgs) { return this.#run("cancelApproval", (api) => api.cancelApproval(a)); }
  async redeemGrant(a: RedeemGrantArgs) { return this.#run("redeemGrant", (api) => api.redeemGrant(a)); }
  async checkGrant(a: CheckGrantArgs) { return this.#run("checkGrant", (api) => api.checkGrant(a)); }
  async releaseGrants(a: ReleaseGrantsArgs) { return this.#run("releaseGrants", (api) => api.releaseGrants(a)); }
  async reportOutcome(a: ReportOutcomeArgs) { return this.#run("reportOutcome", (api) => api.reportOutcome(a)); }
}

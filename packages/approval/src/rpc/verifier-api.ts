// SPDX-License-Identifier: BUSL-1.1
/**
 * `GrantVerifierApi`, the vault-Worker-facing entrypoint (§2.1, §5.10, Q28),
 * reached only by service bindings whose `props` are `VerifierProps`. Each of
 * its four public methods, `verifyForRelease`, `verifyDeviceRelease`
 * (phase 4b D3), `checkDeviceRequest` (vault-backend VB-23) and
 * `noteEntryLabels` (approval redesign card C, display-only), builds the
 * logic for this binding's `ctx.props` (which re-checks the props against
 * `VERIFIERS` on every call, G5, V7) and calls it. There is no other public
 * method. `checkDeviceRequest`'s logic is built by `createDeviceRequestCheck`
 * over `deviceCheckDepsOf`, which holds the device tenant port and no user
 * object port at all, so the pre-check cannot reach an owner.
 *
 * Follows `ProviderApi`: a deployment config that is not usable
 * (`configGate`, G2; a malformed `VERIFIERS` is one, decision 103) refuses
 * every call as `unavailable` (its line is `config.invalid`); the logic writes the `verifier.registry-mismatch` and
 * `verifier.refused` lines; any other throw writes one `rpc.refused` line
 * with the method name and code only, and leaves as a bare refusal (G9).
 *
 * The objects are addressed only through `naming.ts`: the tenant is a slug
 * the verifier's `VERIFIERS` entry lists, and the userId is from a directory
 * lookup or the tenant's device index (G1). Each port exposes only the
 * methods its path calls.
 */
import type {
  CheckDeviceRequestResult,
  GrantVerifierApi as GrantVerifierApiContract,
  NoteEntryLabelsArgs,
  NoteEntryLabelsResult,
  VerifierProps,
  VerifyDeviceReleaseArgs,
  VerifyDeviceReleaseResult,
  VerifyForReleaseArgs,
  VerifyForReleaseResult,
} from "@papers-please/contract";
import { WorkerEntrypoint } from "cloudflare:workers";
import type { Env } from "../env";
import { configGate } from "../config/gate";
import { tenantObject } from "../tenant/tenant-do";
import { userObject } from "../user/user-do";
import { refusal } from "../util/errors";
import { runAudited } from "./run-audited";
import {
  createDeviceRequestCheck,
  createGrantVerifierApi,
  type DeviceCheckDeps,
  type VerifierDeps,
  type VerifierDeviceTenantPort,
  type VerifierDeviceUserPort,
  type VerifierTenantPort,
  type VerifierUserPort,
} from "./verifier-logic";

/** The tenant object methods a verify may reach. */
const TENANT_PORT_METHODS = ["resolvePrincipal"] as const satisfies readonly (keyof VerifierTenantPort)[];

/** The user object methods a verify may reach. */
const USER_PORT_METHODS = ["verifyForRelease"] as const satisfies readonly (keyof VerifierUserPort)[];

/** The tenant object methods a device release may reach. */
const DEVICE_TENANT_PORT_METHODS = ["lookupDevice", "currentPolicy"] as const satisfies readonly (keyof VerifierDeviceTenantPort)[];

/** The user object methods a device release (and the label note after one) may reach. */
const DEVICE_USER_PORT_METHODS = ["deviceRelease", "noteEntryLabels"] as const satisfies readonly (keyof VerifierDeviceUserPort)[];

function depsOf(env: Env): VerifierDeps {
  return {
    ...deviceCheckDepsOf(env),
    tenantDo: (tenant): VerifierTenantPort => tenantObject(env, tenant, TENANT_PORT_METHODS),
    userDo: (tenant, userId): VerifierUserPort => userObject(env, { tenant, userId }, USER_PORT_METHODS),
    deviceUserDo: (tenant, userId): VerifierDeviceUserPort => userObject(env, { tenant, userId }, DEVICE_USER_PORT_METHODS),
  };
}

/** The pre-check's ports (VB-23): the device tenant port of a device release, and no user object port. */
export function deviceCheckDepsOf(env: Env): DeviceCheckDeps {
  return {
    env,
    deviceTenantDo: (tenant): VerifierDeviceTenantPort => tenantObject(env, tenant, DEVICE_TENANT_PORT_METHODS),
    now: () => Date.now(),
  };
}

export class GrantVerifierApi extends WorkerEntrypoint<Env, VerifierProps> implements GrantVerifierApiContract {
  /**
   * The config gate (G2: `unavailable`, its line is `config.invalid`, no `rpc.refused`), then `fn` under `runAudited`,
   * where a refusal leaves as a fresh, bare refusal of its code. An ECMAScript private method, so it is not RPC surface.
   * `fn` builds the logic for `this.ctx.props` itself, so a props refusal is audited as one.
   */
  async #run<R>(route: "verifyForRelease" | "verifyDeviceRelease" | "checkDeviceRequest" | "noteEntryLabels", fn: () => Promise<R>): Promise<R> {
    const env = this.env;
    if (!(await configGate(env, Date.now()))) throw refusal("unavailable");
    return runAudited(env, route, fn, "fresh");
  }

  async verifyForRelease(a: VerifyForReleaseArgs): Promise<VerifyForReleaseResult> {
    return this.#run("verifyForRelease", () => createGrantVerifierApi(this.ctx.props, depsOf(this.env)).verifyForRelease(a));
  }

  // a props refusal leaves as a fresh, bare refusal of its code; every other outcome is an answer
  async verifyDeviceRelease(a: VerifyDeviceReleaseArgs): Promise<VerifyDeviceReleaseResult> {
    return this.#run("verifyDeviceRelease", () => createGrantVerifierApi(this.ctx.props, depsOf(this.env)).verifyDeviceRelease(a));
  }

  // as verifyDeviceRelease, over the pre-check's ports only (no user object port, VB-23)
  async checkDeviceRequest(a: VerifyDeviceReleaseArgs): Promise<CheckDeviceRequestResult> {
    return this.#run("checkDeviceRequest", () => createDeviceRequestCheck(this.ctx.props, deviceCheckDepsOf(this.env)).checkDeviceRequest(a));
  }

  // approval redesign card C: the vault's entry labels after a release; display-only, never read by a decision (C8)
  async noteEntryLabels(a: NoteEntryLabelsArgs): Promise<NoteEntryLabelsResult> {
    return this.#run("noteEntryLabels", () => createGrantVerifierApi(this.ctx.props, depsOf(this.env)).noteEntryLabels(a));
  }
}

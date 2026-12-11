// SPDX-License-Identifier: BUSL-1.1
/**
 * What the ProviderApi logic may reach (§4.2, E5). The ports are the exact
 * subset of the TenantDO and UserDO `Rpc` interfaces a caller's request
 * needs: resolving a principal, minting a link code, reading the policy, and
 * the user's caller-bound approval and grant methods. Nothing here can create
 * a ticket, credential, identity or principal link, or user, and nothing here
 * returns an owner-only view (`viewApproval`, `listHistory`, `listGrants`) or
 * an admin action (`revokeGrant`, `revokeAllGrants`).
 *
 * The wiring card (P1-13) builds `ProviderDeps` from the real stubs
 * (`tenantStub`, `userStub` in `naming.ts`); tenant and userId reach these
 * factories only from `PROVIDERS` and a directory lookup (G1).
 */
import type { Env } from "../env";
import type { DirectoryRpc } from "../tenant/directory";
import type { LinkCodesRpc } from "../tenant/link-codes";
import type { PolicyRpc } from "../tenant/policy";
import type { ApprovalsRpc } from "../user/create-service";
import type { GrantsRpc } from "../user/grants";

export type TenantPort = Pick<DirectoryRpc, "resolvePrincipal"> & Pick<LinkCodesRpc, "createLinkCode"> & Pick<PolicyRpc, "currentPolicy">;

export type UserPort = Pick<ApprovalsRpc, "createApproval" | "getApproval" | "cancelApproval" | "recordTierRefusal"> &
  Pick<GrantsRpc, "redeemGrant" | "checkGrant" | "releaseGrants" | "reportGrantOutcome">;

export interface ProviderDeps {
  env: Env;
  /** The tenant's object; `tenant` is from `PROVIDERS` only. */
  tenantDo(tenant: string): TenantPort;
  /** The user's object; `userId` is from a directory lookup only. */
  userDo(tenant: string, userId: string): UserPort;
  now(): number;
  waitUntil(p: Promise<unknown>): void;
}

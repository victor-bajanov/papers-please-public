// SPDX-License-Identifier: BUSL-1.1
/**
 * The 1Password Connect `VaultProvider` (design §5.10 "First adapter",
 * tenancy mapping, URL index; §5.11; plan Q34, Q35).
 *
 * One Connect vault and one read-only token per user: `scope.container` is
 * `{ endpoint: <https origin>, namespace: <vault id> }` and the token is the
 * vault Worker secret `OP_TOKEN_<SLOT>` of `scope.credentialSlot`, read
 * through the `secret` port on every call. Requests:
 * - list:  `GET {endpoint}/v1/vaults/{vault}/items` (summaries, no fields)
 * - fetch: `GET {endpoint}/v1/vaults/{vault}/items/{id}` (the full item);
 *   `fetchSigningKey` sends the same request and reads the item with the
 *   signing-only reader (`signing-key.ts`, D19), never the release one
 * - prime: `GET {endpoint}/v1/vaults`, for its status only (R27: Connect
 *   starts its sync on the first request that carries a valid token; the
 *   vault Worker's readiness step sends it, and the Durable Object answers
 *   it without the body)
 * only through `transport` (the `CONNECT` binding). Connect does not
 * paginate, so every cursor is refused (`forbidden`, rule 5). Ids are checked
 * on fetch before any request (a valid release ref and Connect's 26
 * lower-case characters), so no ref can reach another path; `canServe`
 * answers the same rule ahead of the grant verify (MYTHOS L3). Every error is a
 * fixed-text `VaultError`.
 */
import { VaultError } from "@papers-please/contract";
import type { EntryMeta, SecretMaterial, VaultProvider, VaultScope } from "@papers-please/contract";
import { bearerToken } from "./auth";
import { isConnectId, itemToSecretMaterial, parseItemList } from "./map";
import { itemToSigningKey } from "./signing-key";
import { freshSigningError, type SigningKeyMaterial } from "../../sign/key-material";
import { freshVaultError } from "../../util/vault-error";
import { CONNECT_TIMEOUT_MS, connectGet, connectStatus, type Transport } from "./transport";

export const CONNECT_KIND = "onepassword-connect";

/** Q34. `accessAudit` is "none" until A10 is known (the weakest value, decision 66). */
export const CONNECT_CAPABILITIES: VaultProvider["capabilities"] = Object.freeze({
  isolation: Object.freeze({ list: "per-container", read: "per-container" }),
  listCost: "single",
  nativeLocators: true,
  versions: false,
  leases: false,
  accessAudit: "none",
  maxValueBytes: 16384,
} as const);

export interface ConnectAdapterDeps {
  transport: Transport;
  secret(name: string): string | undefined;
  /** Per request, response and body. Default `CONNECT_TIMEOUT_MS`. */
  timeoutMs?: number;
}

/** Connect item versions are integers. */
const VERSION = /^(0|[1-9][0-9]{0,15})$/;

/** The base URL of the scope's vault: its endpoint must be an exact https origin and its namespace a Connect vault id. */
function vaultBase(scope: VaultScope): { base: string; vaultId: string; origin: string } {
  const c = scope.container;
  const { endpoint, namespace, path } = c;
  if (typeof endpoint !== "string" || !isConnectId(namespace) || path !== undefined) throw new VaultError("unavailable");
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new VaultError("unavailable");
  }
  if (url.protocol !== "https:" || url.origin !== endpoint) throw new VaultError("unavailable");
  return { base: `${url.origin}/v1/vaults/${encodeURIComponent(namespace)}/items`, vaultId: namespace, origin: url.origin };
}

/** Runs `fn`, letting only a fresh, validated `VaultError` out (anything else is `unavailable`, without its text). */
async function guarded<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    throw freshVaultError(e);
  }
}

/**
 * Whether `scope` can be served without asking the vault anything: its
 * container is a Connect vault on an exact https origin, and its slot's token
 * is present and header-safe. The vault Worker checks this before it asks
 * for a grant to be verified, so a missing token or a bad container is
 * `unavailable` without using up a once grant (CR#2, review L1). The token is
 * read and dropped, never kept.
 */
export function connectScopeReady(scope: VaultScope, secret: (name: string) => string | undefined): boolean {
  try {
    vaultBase(scope);
    bearerToken(scope.credentialSlot, secret);
    return true;
  } catch {
    return false;
  }
}

/**
 * Whether Connect could ever serve `ref` at `version`: `ref` is a Connect item
 * id (26 lower-case characters) and `version`, when given, an integer. Pure and
 * synchronous: no request, no token read. `fetchEntry` refuses the same refs
 * and versions as `not_found`; the vault Worker asks this before the verify, so
 * an unservable ref does not use up a once grant (MYTHOS L3).
 */
function connectCanServe(ref: unknown, version: unknown): boolean {
  return isConnectId(ref) && (version === undefined || (typeof version === "string" && VERSION.test(version)));
}

/** The Connect adapter: a `VaultProvider` plus the registry's `canServe`. */
export function createConnectAdapter(
  deps: ConnectAdapterDeps,
): Omit<VaultProvider, "fetchEntry"> & {
  /** `VaultProvider.fetchEntry`, its material also carrying the item title as `label` (display-only, card B). */
  fetchEntry(scope: VaultScope, ref: string, opts: { version?: string }): Promise<SecretMaterial & { label: string }>;
  /** The one SSH key of the entry, for the sign route only (D19). */
  fetchSigningKey(scope: VaultScope, ref: string, opts: { version?: string }): Promise<SigningKeyMaterial>;
  canServe(ref: string, version: string | undefined): boolean;
  prime(scope: VaultScope): Promise<number>;
} {
  const { transport, secret } = deps;
  const timeoutMs = deps.timeoutMs ?? CONNECT_TIMEOUT_MS;
  return {
    kind: CONNECT_KIND,
    capabilities: CONNECT_CAPABILITIES,

    canServe(ref: string, version: string | undefined): boolean {
      return connectCanServe(ref, version);
    },

    /**
     * The priming request (R27): one `GET {endpoint}/v1/vaults` with the
     * slot's token, under the per-call limit, answering the HTTP status
     * only (the body is cancelled unread). A scope it would refuse, a
     * missing token, a throw or a timeout is 0, with nothing sent for the
     * first two. Never throws, never logs.
     */
    async prime(scope: VaultScope): Promise<number> {
      let url: string;
      let token: string;
      try {
        url = `${vaultBase(scope).origin}/v1/vaults`;
        token = bearerToken(scope.credentialSlot, secret);
      } catch {
        return 0;
      }
      try {
        return await connectStatus(transport, url, token, timeoutMs);
      } catch {
        return 0;
      }
    },

    listEntries(scope: VaultScope, cursor?: string): Promise<{ entries: EntryMeta[]; cursor?: string }> {
      return guarded(async () => {
        if (cursor !== undefined) throw new VaultError("forbidden");
        const { base, vaultId } = vaultBase(scope);
        const token = bearerToken(scope.credentialSlot, secret);
        const body = await connectGet(transport, base, token, timeoutMs);
        return { entries: parseItemList(body, vaultId) };
      });
    },

    fetchEntry(scope: VaultScope, ref: string, opts: { version?: string }): Promise<SecretMaterial & { label: string }> {
      return guarded(async () => {
        const version = opts?.version;
        if (!connectCanServe(ref, version)) throw new VaultError("not_found");
        const { base, vaultId } = vaultBase(scope);
        const token = bearerToken(scope.credentialSlot, secret);
        const body = await connectGet(transport, `${base}/${encodeURIComponent(ref)}`, token, timeoutMs);
        return itemToSecretMaterial(body, vaultId, ref, version);
      });
    },

    /**
     * The entry's one signing key (D19, plan SB14): the same checks and the
     * same single GET as `fetchEntry`, read by `itemToSigningKey`. Only the
     * sign route calls it. A refusal is a fresh `VaultError`, or a fresh
     * `SignKeyError` (`not_signing_key`) from the reader itself.
     */
    async fetchSigningKey(scope: VaultScope, ref: string, opts: { version?: string }): Promise<SigningKeyMaterial> {
      try {
        const version = opts?.version;
        if (!connectCanServe(ref, version)) throw new VaultError("not_found");
        const { base, vaultId } = vaultBase(scope);
        const token = bearerToken(scope.credentialSlot, secret);
        const body = await connectGet(transport, `${base}/${encodeURIComponent(ref)}`, token, timeoutMs);
        return itemToSigningKey(body, vaultId, ref, version);
      } catch (e) {
        throw freshSigningError(e);
      }
    },
  };
}

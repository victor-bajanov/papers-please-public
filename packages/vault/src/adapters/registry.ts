// SPDX-License-Identifier: BUSL-1.1
/**
 * The vault adapter registry (P3-07). Consumer code reaches an adapter only
 * through here: its declared capabilities (for the isolation check), the name
 * of the vault Worker secret a slot selects (so the Worker's secret port can
 * answer for that one name only, Q35), and `create`, which takes the
 * transport (`env.CONNECT`) and that port. It holds only the 1Password
 * Connect adapter.
 */
import type { SecretMaterial, VaultProvider, VaultScope } from "@papers-please/contract";
import { CONNECT_CAPABILITIES, CONNECT_KIND, connectScopeReady, createConnectAdapter } from "./onepassword-connect/adapter";
import { secretNameFor } from "./onepassword-connect/auth";
import type { Transport } from "./onepassword-connect/transport";
import type { SigningKeyMaterial } from "../sign/key-material";

/** A fetched entry as the vault Worker holds it: the contract's material plus, when the adapter has one, the entry's title. */
export type ServedMaterial = SecretMaterial & { label?: string };

export interface AdapterDeps {
  transport: Transport;
  /** Answers only for the name `secretNameFor(scope slot)` gives; anything else is undefined. */
  secret(name: string): string | undefined;
}

/**
 * A `VaultProvider` (the frozen contract seam) plus what the vault Worker asks
 * before a grant is verified: `canServe(ref, version)`, synchronous and
 * without any vault request, false for a ref or version the adapter would
 * refuse on fetch whatever the vault holds. Only `true` counts (MYTHOS L3).
 */
export interface ServingAdapter extends VaultProvider {
  /**
   * `VaultProvider.fetchEntry`, whose material may also carry the entry's
   * title as `label` (vault-internal: the frozen `SecretMaterial` has none).
   * Display-only: the device route sends it, cleaned, to approvals after a
   * release (approval redesign card B); nothing that decides reads it.
   */
  fetchEntry(scope: VaultScope, ref: string, opts: { version?: string }): Promise<ServedMaterial>;
  /**
   * The entry's one SSH private key, for the sign route only (D14, D19): the
   * same checks and `canServe` rules as `fetchEntry`, read by the adapter's
   * signing-only reader. Release never calls it, and `fetchEntry` never
   * returns what it reads. Refuses with a `VaultError`, or a `SignKeyError`
   * `not_signing_key` when the entry holds no key. Optional: an adapter
   * without it cannot sign, and a caller answers its absence as
   * `unavailable` (fail closed).
   */
  fetchSigningKey?(scope: VaultScope, ref: string, opts: { version?: string }): Promise<SigningKeyMaterial>;
  canServe(ref: string, version: string | undefined): boolean;
  /**
   * The priming request of the readiness step (R27): one token-bearing
   * request that makes the vault server start its sync, answering only its
   * HTTP status (0 for a throw or a timeout). Never throws; nothing it reads
   * leaves it. The token stays inside the adapter.
   */
  prime(scope: VaultScope): Promise<number>;
}

export interface AdapterEntry {
  readonly capabilities: VaultProvider["capabilities"];
  /** The vault Worker secret holding the credential of `slot`. Throws for a slot outside the `SCOPES` rule. */
  secretNameFor(slot: string): string;
  /** Whether `scope` is servable with this secret port, checked without any vault request (its credential present, its container valid). */
  ready(scope: VaultScope, secret: AdapterDeps["secret"]): boolean;
  create(deps: AdapterDeps): ServingAdapter;
}

export const ADAPTERS: Readonly<Record<string, AdapterEntry>> = Object.freeze({
  [CONNECT_KIND]: Object.freeze({
    capabilities: CONNECT_CAPABILITIES,
    secretNameFor,
    ready: connectScopeReady,
    create: (deps: AdapterDeps): ServingAdapter => createConnectAdapter({ transport: deps.transport, secret: deps.secret }),
  }),
});

export const ADAPTER_KINDS: readonly string[] = Object.freeze(Object.keys(ADAPTERS));

type Capabilities = VaultProvider["capabilities"];

/** A frozen, read-only view of `entries`: it has no `set`, `delete` or `clear`, and its backing Map is unreachable. */
function frozenMap(entries: ReadonlyArray<readonly [string, Capabilities]>): ReadonlyMap<string, Capabilities> {
  const m = new Map(entries);
  const view: ReadonlyMap<string, Capabilities> = {
    get size() {
      return m.size;
    },
    get: (k) => m.get(k),
    has: (k) => m.has(k),
    forEach(fn, thisArg) {
      m.forEach((v, k) => fn.call(thisArg, v, k, view));
    },
    entries: () => m.entries(),
    keys: () => m.keys(),
    values: () => m.values(),
    [Symbol.iterator]: () => m.entries(),
  };
  return Object.freeze(view);
}

/** Each kind's declared capabilities, for the isolation check. Read-only at run time (no `set`). */
export const CAPABILITIES_BY_KIND: ReadonlyMap<string, Capabilities> = frozenMap(ADAPTER_KINDS.map((k) => [k, ADAPTERS[k]!.capabilities] as const));

/** The registry entry for `kind`: own keys only, so `__proto__` or `toString` never resolve. */
export function adapterFor(kind: string): AdapterEntry | undefined {
  return typeof kind === "string" && Object.hasOwn(ADAPTERS, kind) ? ADAPTERS[kind] : undefined;
}

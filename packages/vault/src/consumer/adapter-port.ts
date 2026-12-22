// SPDX-License-Identifier: BUSL-1.1
/**
 * How `ConsumerApi` builds an adapter for a scope (plan Q35, V9): the
 * registry entry for the scope's kind, over the transport of the `CONNECT`
 * binding's port (`connectPort`, plan C2: the only vault I/O path; never the
 * global fetch), with a secret port that answers
 * only for the one secret name the registry gives for that scope's slot. An
 * unknown kind, no transport or a slot the registry refuses builds nothing,
 * which the caller answers as `unavailable`; so does a scope the adapter
 * cannot serve (no credential for its slot, a container it refuses), checked
 * before any grant is verified. Secret names are spelled only
 * by the adapter (V10).
 *
 * The port is built once per `adapterPort(env)` call; every adapter it builds
 * shares its transport (one transport, `isolation.ts`). The returned function
 * carries `ready(limitMs, prime?)` (C6), which callers await before the
 * verifier; with no usable binding it is `"timeout"` (no adapter is built
 * either, and `prime` is never called). `prime` is the caller's
 * `() => adapter.prime(scope)` over an adapter this port built (R27): the
 * port passes it to the Connect port as is, so the token stays inside the
 * adapter.
 *
 * The adapters it builds are the registry's as they are, so the sign route
 * reaches `fetchSigningKey` (D19) through this same port and the same
 * readiness step; it adds nothing for signing.
 */
import type { VaultScope } from "@papers-please/contract";
import { adapterFor, type AdapterEntry, type ServingAdapter } from "../adapters/registry";
import { credentialSecret, type Env } from "../env";
import { connectPort, type ConnectPrime, type ConnectReadiness } from "./connect-port";

/** `ConsumerDeps.adapterFor`, plus the Connect port's `ready` (C6). */
export type AdapterPort = ((kind: string, scope: VaultScope) => ServingAdapter | undefined) & {
  ready(limitMs: number, prime?: ConnectPrime): Promise<ConnectReadiness>;
};

/** A secret port for `slot`: the value of `entry.secretNameFor(slot)` in `env` and nothing else. */
export function slotSecretPort(env: object, entry: Pick<AdapterEntry, "secretNameFor">, slot: string): (name: string) => string | undefined {
  let allowed: string | undefined;
  try {
    allowed = entry.secretNameFor(slot);
  } catch {
    allowed = undefined;
  }
  return (name: string) => (allowed !== undefined && name === allowed ? credentialSecret(env, name) : undefined);
}

/** `ConsumerDeps.adapterFor` over the Worker's env, with the port's `ready`. */
export function adapterPort(env: Partial<Pick<Env, "CONNECT">> & object): AdapterPort {
  const port = connectPort(env.CONNECT);
  const build = (kind: string, scope: VaultScope): ServingAdapter | undefined => {
    const entry = adapterFor(kind);
    if (entry === undefined || port === undefined) return undefined;
    const secret = slotSecretPort(env, entry, scope.credentialSlot);
    // a missing credential or a container the adapter refuses builds nothing (CR#2, review L1)
    if (!entry.ready(scope, secret)) return undefined;
    return entry.create({ transport: port.transport, secret });
  };
  const ready = (limitMs: number, prime?: ConnectPrime): Promise<ConnectReadiness> => (port === undefined ? Promise.resolve("timeout") : port.ready(limitMs, prime));
  return Object.assign(build, { ready });
}

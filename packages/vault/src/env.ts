// SPDX-License-Identifier: BUSL-1.1
/**
 * Bindings of the vault Worker (design §5.10, §8.2; plan Q31, Q35).
 *
 * It stores nothing (V8) and has no free egress (V9): its only I/O paths are
 * the `VERIFIER` RPC binding and the optional `CONNECT` binding (plan C2:
 * a service binding in the test pools, a Durable Object namespace whose
 * named stub reaches the container in deployed configs). The
 * per-slot vault credentials are Worker secrets read only through
 * `credentialSecret`; their names are built by the adapter that uses them
 * (V10), never spelled here.
 *
 * The per-tenant `pp` release-signing keys (phase 4b D20) are Worker secrets
 * too, named by `DEVICE_RELEASE` (`PP_RELEASE_KEY_*`) and read only through
 * `releaseKeySecret`, by `device/config.ts` `loadReleaseKey`. The two
 * exported readers are disjoint by construction: `credentialSecret` never
 * answers for a release-key name, so no adapter slot can fetch a release key
 * as an upstream credential, and `releaseKeySecret` answers for nothing
 * else, so a release-key name can never reach an upstream credential.
 */
import type { GrantVerifierApi, GrantVerifierSignApi } from "@papers-please/contract";
import type { ConnectBinding } from "./consumer/connect-port";

export type { ConnectBinding, ConnectStub, ConnectTransport } from "./consumer/connect-port";

export interface Env {
  /**
   * RPC stub of the approvals Worker's `GrantVerifierApi` and
   * `GrantVerifierSignApi` (ssh-agent plan SB21: one entrypoint), with props
   * naming this deployment and `contract: 3`. An approvals build without
   * `verifyDeviceSign` throws at run time, which the sign route answers as
   * `unavailable`.
   */
  VERIFIER: GrantVerifierApi & GrantVerifierSignApi;
  /** The vault binding (C2), read only through `connectPort`. Absent in prod until the Container exists (Q27): every release is `unavailable`. */
  CONNECT?: ConnectBinding;
  /** `vault` / `vault-dev`. */
  DEPLOYMENT_NAME: string;
  /** JSON: `deployment → { tenant, provider }`. */
  CONSUMERS: string;
  /** JSON: `deployment → principal → { slot, adapter, user, container }`. */
  SCOPES: string;
  /** JSON: `tenant → { allowAdapterEnforcedIsolation }`. */
  ISOLATION_POLICY: string;
  /** JSON: `tenant → { host, keySecret, serverKeyId }` (phase 4b D20). Absent or `"{}"`: no tenant serves device releases (D45). */
  DEVICE_RELEASE?: string | undefined;
  /** JSON: `tenant → approverRef → { slot, adapter, user, container }` (phase 4b D28). Absent reads as `"{}"` (D45). */
  DEVICE_SCOPES?: string | undefined;
  /** The Connect container's inactivity timeout in ms, read only by apps/vault's ConnectHost (C9; dev 120000). */
  CONNECT_SLEEP_MS?: string | undefined;
}

/** Bindings that are never a credential, so `credentialSecret` never answers for them. */
const NOT_SECRETS: ReadonlySet<string> = new Set([
  "VERIFIER",
  "CONNECT",
  "DEPLOYMENT_NAME",
  "CONSUMERS",
  "SCOPES",
  "ISOLATION_POLICY",
  "DEVICE_RELEASE",
  "DEVICE_SCOPES",
  "CONNECT_SLEEP_MS",
]);
/** A secret binding name: upper-case letters, digits and `_`, at most 64. */
const SECRET_NAME = /^[A-Z][A-Z0-9_]{0,63}$/;
/** The prefix of every release-signing key secret (phase 4b D20); never an upstream credential. */
const RELEASE_KEY_PREFIX = "PP_RELEASE_KEY_";
/** A release-signing key secret name (D20, D37). */
export const RELEASE_KEY_SECRET = /^PP_RELEASE_KEY_[A-Z0-9_]{1,32}$/;

/**
 * The value of the secret binding `name` in `env`: an own, non-empty string
 * data property. Anything else (absent, inherited, an accessor, which is
 * never invoked, a non-string, empty, a malformed name, a non-secret
 * binding or a release-signing key) is `undefined`.
 */
export function credentialSecret(env: object, name: string): string | undefined {
  if (typeof name !== "string" || name.startsWith(RELEASE_KEY_PREFIX)) return undefined;
  return ownSecret(env, name);
}

/**
 * The value of the release-signing key secret `name` in `env`, by the same
 * own-data-property rules; `undefined` unless `name` matches
 * `RELEASE_KEY_SECRET`. Never answers for an upstream credential.
 */
export function releaseKeySecret(env: object, name: string): string | undefined {
  if (typeof name !== "string" || !RELEASE_KEY_SECRET.test(name)) return undefined;
  return ownSecret(env, name);
}

/** The shared body of both readers: an own, non-empty string data property with a well-formed secret name that is not a non-secret binding. Not exported. */
function ownSecret(env: object, name: string): string | undefined {
  if (typeof env !== "object" || env === null) return undefined;
  if (typeof name !== "string" || !SECRET_NAME.test(name) || NOT_SECRETS.has(name)) return undefined;
  const d = Object.getOwnPropertyDescriptor(env, name);
  if (d === undefined || !("value" in d)) return undefined;
  return typeof d.value === "string" && d.value !== "" ? d.value : undefined;
}

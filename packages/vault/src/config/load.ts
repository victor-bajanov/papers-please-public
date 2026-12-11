// SPDX-License-Identifier: BUSL-1.1
/**
 * The vault Worker's whole config (Q31; phase 4b D20, D28): `CONSUMERS`,
 * `SCOPES`, `ISOLATION_POLICY`, `DEVICE_RELEASE` and `DEVICE_SCOPES`, parsed
 * and isolation-checked together (`SCOPES` and `DEVICE_SCOPES` under one
 * check), memoised per isolate on the five raw strings and the adapter
 * registry given. Valid as a whole or not at all: `null` if anything fails,
 * and the caller writes one `config.invalid` line and refuses with
 * `unavailable`. `"{}"` for both device vars is valid: no tenant serves
 * device releases.
 *
 * A device var that is absent altogether (`undefined`) reads as `"{}"`
 * (phase 4b D45): the feature is off, an env without the vars keeps its
 * consumer config and serves no device release (fail closed). Any present
 * value (`""`, whitespace, `"null"`, a non-string included) is parsed
 * strictly, and a bad one invalidates the whole config.
 */
import type { VaultProvider } from "@papers-please/contract";
import { parseDeviceRelease, parseDeviceScopes, type DeviceReleaseRegistry, type DeviceScopeRegistry } from "../device/config";
import type { Env } from "../env";
import { checkIsolation } from "../isolation";
import { parseConsumers, type ConsumerRegistry } from "./consumers";
import { parseIsolationPolicy, type IsolationPolicy } from "./isolation-policy";
import { parseScopes, type ScopeRegistry } from "./scopes";

export interface VaultConfig {
  readonly consumers: ConsumerRegistry;
  readonly scopes: ScopeRegistry;
  readonly policy: IsolationPolicy;
  /** `DEVICE_RELEASE`: which tenants serve device releases, on which host, with which key. */
  readonly deviceRelease: DeviceReleaseRegistry;
  /** `DEVICE_SCOPES`: the scope a device release of an approver uses. */
  readonly deviceScopes: DeviceScopeRegistry;
}

type Capabilities = VaultProvider["capabilities"];
type ConfigEnv = Pick<Env, "CONSUMERS" | "SCOPES" | "ISOLATION_POLICY" | "DEVICE_RELEASE" | "DEVICE_SCOPES">;

/** What an absent device var reads as (D45). */
const ABSENT_DEVICE_VAR = "{}";

/** A device var as it is parsed: absent (`undefined`) reads `"{}"` (D45); any present value is passed through. */
export function deviceVar(raw: unknown): unknown {
  return raw === undefined ? ABSENT_DEVICE_VAR : raw;
}

let memo:
  | {
      consumers: unknown;
      scopes: unknown;
      policy: unknown;
      deviceRelease: unknown;
      deviceScopes: unknown;
      kinds: readonly string[];
      caps: ReadonlyMap<string, Capabilities>;
      value: VaultConfig | null;
    }
  | undefined;

function build(env: ConfigEnv, adapterKinds: readonly string[], capabilitiesByKind: ReadonlyMap<string, Capabilities>): VaultConfig | null {
  const consumers = parseConsumers(env.CONSUMERS);
  const policy = parseIsolationPolicy(env.ISOLATION_POLICY);
  const scopes = parseScopes(env.SCOPES, consumers, adapterKinds);
  const deviceRelease = parseDeviceRelease(deviceVar(env.DEVICE_RELEASE));
  const deviceScopes = parseDeviceScopes(deviceVar(env.DEVICE_SCOPES), deviceRelease, adapterKinds);
  if (consumers === null || policy === null || scopes === null || deviceRelease === null || deviceScopes === null) return null;
  if (checkIsolation(scopes, capabilitiesByKind, policy, deviceScopes).length > 0) return null;
  return Object.freeze({ consumers, scopes, policy, deviceRelease, deviceScopes });
}

/** The checked config of `env`, or `null` when any part is invalid. */
export function loadConfig(env: ConfigEnv, adapterKinds: readonly string[], capabilitiesByKind: ReadonlyMap<string, Capabilities>): VaultConfig | null {
  if (
    memo === undefined ||
    memo.consumers !== env.CONSUMERS ||
    memo.scopes !== env.SCOPES ||
    memo.policy !== env.ISOLATION_POLICY ||
    memo.deviceRelease !== env.DEVICE_RELEASE ||
    memo.deviceScopes !== env.DEVICE_SCOPES ||
    memo.kinds !== adapterKinds ||
    memo.caps !== capabilitiesByKind
  ) {
    memo = {
      consumers: env.CONSUMERS,
      scopes: env.SCOPES,
      policy: env.ISOLATION_POLICY,
      deviceRelease: env.DEVICE_RELEASE,
      deviceScopes: env.DEVICE_SCOPES,
      kinds: adapterKinds,
      caps: capabilitiesByKind,
      value: build(env, adapterKinds, capabilitiesByKind),
    };
  }
  return memo.value;
}

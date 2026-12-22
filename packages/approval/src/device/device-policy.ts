// SPDX-License-Identifier: BUSL-1.1
/**
 * `checkDevicePolicy` applies the whole `device` section of tenant policy
 * to one request and answers `null` (allowed) or exactly one refusal of
 * the closed set `DEVICE_REFUSALS` (`audit/log-line.ts`).
 */
import { isRefusedEnvName, isUnmasked, isValidatedBinding, type Binding } from "@papers-please/contract";
import type { DeviceRefusal } from "../audit/log-line";
import { meetsAssurance, parseRefAllowList, refListAllows, resolveDevicePolicy, type DevicePolicy, type TenantPolicy } from "../tenant/policy";
import { activeAt, type DeviceRow } from "../user/devices";
import { refusal } from "../util/errors";
import { inlineInterpreter } from "./interpreters";
import { CONTEXT_STATES, isScriptState, scriptUnboundCount, type ContextState, type ScriptState } from "./states";

export interface DevicePolicyCheckArgs {
  /**
   * A binding `validateBinding` returned **in this isolate** (D44: a
   * validated binding is recognised by identity and does not survive a
   * clone, so one received over RPC or read from storage is validated again
   * first). Anything else throws `invalid_request`.
   */
  binding: Binding;
  /** The device's own row (the UserDO's, authoritative). */
  device: Pick<DeviceRow, "assurance" | "allowedRefs" | "revokedAt" | "expiresAt">;
  /** The tenant policy; its `device` section (or D23's defaults when absent) is applied. */
  policy: TenantPolicy;
  contextState: ContextState;
  /** D65: `scriptStateOf(binding)` at create, the stored column at release. */
  scriptState: ScriptState;
  /** The object's clock, in ms. */
  now: number;
}

function devicePolicyOf(policy: TenantPolicy): DevicePolicy | null {
  try {
    return resolveDevicePolicy(policy);
  } catch {
    return null;
  }
}

/**
 * Applies D23, D25, D31, D32 and D65 to one request. Answers `null` (allowed) or
 * exactly one `DeviceRefusal`, checked in this order:
 *
 * 1. `device_inactive`: the row is revoked, expired at `now`, or malformed
 *    (D19);
 * 2. `assurance`: the device's assurance is below `minAssurance`, or either
 *    is not one of the three levels; also when the policy's `device`
 *    section does not validate (fail closed: no device meets a policy that
 *    cannot be read);
 * 3. `allow_list`: an entry's ref is not on the device's allow-list (`["*"]`
 *    allows every ref; a malformed list allows none);
 * 4. `assurance`: an entry's own minimum (`entryMinAssurance`, own keys
 *    only) is above the device's assurance, or is not a level;
 * 4a. `masking` (#77 NM6), for an unmasked binding (`isUnmasked`) only: an
 *    entry's ref is not on `noMasking.entries` (`["*"]` allows every ref),
 *    or the device is below `noMasking.minAssurance`. Steps 2 and 4 have
 *    already held it to `minAssurance` and `entryMinAssurance`, so an
 *    unmasked request needs all three. A masked binding never reaches it;
 * 5. `interpreter`: `inlineInterpreter(program, argv)` refuses, unless
 *    `allowInlineInterpreters`;
 * 6. `pass_env`: a `passEnv` name is on the PROTOCOL §14.1 list
 *    (`isRefusedEnvName`), unless `allowCodeLoadingPassEnv` (E6);
 * 7. `context_unbound`: `contextState` is not one of `CONTEXT_STATES`, or is
 *    `unbound-*` while `refuseUnboundContext`; likewise (D65) when
 *    `scriptState` is not a `ScriptState`, or is `unbound-<k>` (script files
 *    bound by size only) while `refuseUnboundContext`.
 *
 * Never throws on a binding validated in this isolate; a binding that is
 * not one throws `invalid_request` (a caller bug). Reads each member of
 * `args` and of `device` once.
 */
export function checkDevicePolicy(args: DevicePolicyCheckArgs): DeviceRefusal | null {
  const { binding, device, policy, contextState, scriptState, now } = args;
  if (!isValidatedBinding(binding)) throw refusal("invalid_request");

  let revokedAt: unknown;
  let expiresAt: unknown;
  let assurance: unknown;
  let allowedRefs: unknown;
  try {
    if (device === null || typeof device !== "object") return "device_inactive";
    ({ revokedAt, expiresAt, assurance, allowedRefs } = device);
  } catch {
    return "device_inactive";
  }
  if (!activeAt(revokedAt, expiresAt, now)) return "device_inactive";

  const rules = devicePolicyOf(policy);
  if (rules === null) return "assurance";
  if (!meetsAssurance(assurance, rules.minAssurance)) return "assurance";

  // a validated binding is deeply frozen: its members cannot change between reads
  const { program, argv, env, passEnv } = binding;
  const allowed = parseRefAllowList(allowedRefs);
  if (allowed === null) return "allow_list";
  for (const e of env) if (!refListAllows(allowed, e.ref)) return "allow_list";

  const perEntry = rules.entryMinAssurance;
  for (const e of env) {
    if (Object.hasOwn(perEntry, e.ref) && !meetsAssurance(assurance, perEntry[e.ref])) return "assurance";
  }

  if (isUnmasked(binding)) {
    const { entries, minAssurance } = rules.noMasking;
    for (const e of env) if (!refListAllows(entries, e.ref)) return "masking";
    if (!meetsAssurance(assurance, minAssurance)) return "masking";
  }

  if (!rules.allowInlineInterpreters && inlineInterpreter(program, argv) !== null) return "interpreter";
  if (!rules.allowCodeLoadingPassEnv && passEnv.some((n) => isRefusedEnvName(n))) return "pass_env";

  if (typeof contextState !== "string" || !(CONTEXT_STATES as readonly string[]).includes(contextState)) return "context_unbound";
  if (rules.refuseUnboundContext && contextState.startsWith("unbound-")) return "context_unbound";
  if (!isScriptState(scriptState)) return "context_unbound";
  if (rules.refuseUnboundContext && scriptUnboundCount(scriptState) > 0) return "context_unbound";
  return null;
}

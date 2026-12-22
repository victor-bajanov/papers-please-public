// SPDX-License-Identifier: BUSL-1.1
/**
 * P4B-07 (plan D23, D25, D31, D32, D65): the device policy check.
 * `checkDevicePolicy` answers `null` or exactly one refusal of the closed
 * set of `audit/log-line.ts`, in a fixed order. (Moved from
 * `interpreters.test.ts` with the module, S2-d; case bodies unchanged.)
 */
import { ASSURANCES, isUnmasked, isValidatedBinding, validateBinding, type Binding } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { DEVICE_REFUSALS } from "../../src/audit/log-line";
import { checkDevicePolicy } from "../../src/device/device-policy";
import { CONTEXT_STATES, type ContextState, type ScriptState } from "../../src/device/states";
import { DEFAULT_POLICY, type TenantPolicy } from "../../src/tenant/policy";
import type { DeviceRow } from "../../src/user/devices";
import { isRefusal } from "../../src/util/errors";

const NOW = Date.UTC(2026, 10, 24, 12, 0, 0);
const DEVICE_ID = "ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w";
/** A P-256 point (the PROTOCOL test key, public). */
const RECIPIENT = "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";

function bindingOf(o: { program?: string; argv?: string[]; refs?: string[]; passEnv?: string[]; unmasked?: boolean } = {}): Binding {
  const refs = o.refs ?? ["cloudflare-token"];
  const r = validateBinding(
    {
      deviceId: DEVICE_ID,
      recipientKey: RECIPIENT,
      cwd: "/home/u/app",
      program: o.program ?? "/usr/bin/wrangler",
      argv: o.argv ?? ["wrangler", "deploy"],
      env: refs.map((ref, i) => ({ name: `V${i}`, ref, field: "credential" })),
      passEnv: o.passEnv ?? [],
      context: [],
      ...(o.unmasked === true ? { masking: "off" } : {}),
    },
    { allowCodeLoadingPassEnv: true },
  );
  if (!r.ok) throw new Error(`fixture binding refused: ${r.code}`);
  return r.binding;
}

function deviceOf(o: Partial<DeviceRow> = {}): DeviceRow {
  return {
    deviceId: DEVICE_ID,
    publicKey: RECIPIENT,
    name: "laptop",
    assurance: "tpm",
    platform: "linux",
    enrolledAt: NOW - 1000,
    assertionRef: "Y3JlZC0x",
    expiresAt: null,
    allowedRefs: ["*"],
    revokedAt: null,
    ...o,
  };
}

function policyOf(device: Partial<TenantPolicy["device"]> = {}): TenantPolicy {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  return { ...p, device: { ...p.device, ...device } };
}

function check(o: { binding?: Binding; device?: DeviceRow; policy?: TenantPolicy; contextState?: ContextState; scriptState?: ScriptState; now?: number } = {}) {
  // `in`, not `??`: a test passes null on purpose
  return checkDevicePolicy({
    binding: "binding" in o ? o.binding! : bindingOf(),
    device: "device" in o ? o.device! : deviceOf(),
    policy: "policy" in o ? o.policy! : policyOf(),
    contextState: "contextState" in o ? o.contextState! : "bound",
    scriptState: "scriptState" in o ? o.scriptState! : "bound",
    now: "now" in o ? o.now! : NOW,
  });
}

describe("checkDevicePolicy (D23, D25, D31, D32)", () => {
  it("a tpm device, allow-list *, a plain command and a bound context pass under the default policy", () => {
    expect(check()).toBeNull();
    expect(check({ policy: structuredClone(DEFAULT_POLICY) as TenantPolicy })).toBeNull();
  });

  it("a ref outside the allow-list is allow_list", () => {
    expect(check({ device: deviceOf({ allowedRefs: ["other"] }) })).toBe("allow_list");
    expect(check({ device: deviceOf({ allowedRefs: [] }) })).toBe("allow_list");
    expect(check({ device: deviceOf({ allowedRefs: ["cloudflare-token"] }) })).toBeNull();
    expect(check({ binding: bindingOf({ refs: ["cloudflare-token", "npm"] }), device: deviceOf({ allowedRefs: ["cloudflare-token"] }) })).toBe("allow_list");
  });

  it("an allow-list is matched exactly: no prefix, no case folding, and * only alone", () => {
    expect(check({ device: deviceOf({ allowedRefs: ["cloudflare"] }) })).toBe("allow_list");
    expect(check({ device: deviceOf({ allowedRefs: ["Cloudflare-Token"] }) })).toBe("allow_list");
    expect(check({ device: deviceOf({ allowedRefs: ["*", "cloudflare-token"] }) })).toBe("allow_list");
    expect(check({ device: deviceOf({ allowedRefs: ["cloudflare-*"] }) })).toBe("allow_list");
    expect(check({ device: deviceOf({ allowedRefs: "*" as unknown as string[] }) })).toBe("allow_list");
  });

  it("a software device under the tpm default is assurance", () => {
    expect(check({ device: deviceOf({ assurance: "software" }) })).toBe("assurance");
    expect(check({ device: deviceOf({ assurance: "software" }), policy: policyOf({ minAssurance: "software" }) })).toBeNull();
    expect(check({ device: deviceOf({ assurance: "tpm" }), policy: policyOf({ minAssurance: "enclave-app-bound" }) })).toBe("assurance");
    expect(check({ device: deviceOf({ assurance: "enclave-app-bound" }), policy: policyOf({ minAssurance: "enclave-app-bound" }) })).toBeNull();
  });

  it("an unknown assurance on the device row is assurance even under the lowest minimum", () => {
    for (const a of ["SOFTWARE", "secure-enclave", "", "__proto__", undefined]) {
      expect(check({ device: deviceOf({ assurance: a as DeviceRow["assurance"] }), policy: policyOf({ minAssurance: "software" }) }), String(a)).toBe("assurance");
    }
  });

  it("an entry minimum above the device's level is assurance even when the tenant minimum is lower", () => {
    const policy = policyOf({ minAssurance: "software", entryMinAssurance: { "cloudflare-token": "enclave-app-bound" } });
    expect(check({ device: deviceOf({ assurance: "tpm" }), policy })).toBe("assurance");
    expect(check({ device: deviceOf({ assurance: "enclave-app-bound" }), policy })).toBeNull();
    // an entry minimum below the tenant minimum does not lower it (the stricter wins)
    const lower = policyOf({ minAssurance: "tpm", entryMinAssurance: { "cloudflare-token": "software" } });
    expect(check({ device: deviceOf({ assurance: "software" }), policy: lower })).toBe("assurance");
    // an entry minimum for a ref the binding does not use changes nothing
    expect(check({ device: deviceOf({ assurance: "tpm" }), policy: policyOf({ entryMinAssurance: { other: "enclave-app-bound" } }) })).toBeNull();
  });

  it("entry minimums are looked up as own keys only: __proto__ and constructor refs are ordinary refs", () => {
    const binding = bindingOf({ refs: ["__proto__", "constructor"] });
    expect(check({ binding })).toBeNull();
    const parsed = JSON.parse('{"__proto__":"enclave-app-bound"}') as Record<string, "enclave-app-bound">;
    expect(check({ binding, policy: policyOf({ entryMinAssurance: parsed }) })).toBe("assurance");
  });

  it("an inline interpreter is interpreter unless allowInlineInterpreters", () => {
    const binding = bindingOf({ program: "/bin/sh", argv: ["sh", "-c", "echo"] });
    expect(check({ binding })).toBe("interpreter");
    expect(check({ binding, policy: policyOf({ allowInlineInterpreters: true }) })).toBeNull();
    expect(check({ binding: bindingOf({ program: "/bin/bash", argv: ["bash", "deploy.sh"] }) })).toBeNull();
  });

  it("NODE_OPTIONS in passEnv is pass_env unless allowed", () => {
    const binding = bindingOf({ passEnv: ["NODE_OPTIONS"] });
    expect(check({ binding })).toBe("pass_env");
    expect(check({ binding, policy: policyOf({ allowCodeLoadingPassEnv: true }) })).toBeNull();
    expect(check({ binding: bindingOf({ passEnv: ["CI", "GIT_DIR"] }) })).toBe("pass_env"); // a refused prefix
    expect(check({ binding: bindingOf({ passEnv: ["CI"] }) })).toBeNull();
  });

  it("unbound context is refused only when refuseUnboundContext", () => {
    for (const s of ["unbound-size", "unbound-special"] as const) {
      expect(check({ contextState: s })).toBeNull();
      expect(check({ contextState: s, policy: policyOf({ refuseUnboundContext: true }) })).toBe("context_unbound");
    }
    for (const s of ["none", "bound", "unavailable"] as const) {
      expect(check({ contextState: s, policy: policyOf({ refuseUnboundContext: true }) })).toBeNull();
    }
  });

  it("an unknown context state is context_unbound whatever the policy", () => {
    for (const s of ["unbound", "BOUND", "", "unbound-other", null]) {
      expect(check({ contextState: s as ContextState }), String(s)).toBe("context_unbound");
    }
    expect(CONTEXT_STATES).toStrictEqual(["none", "bound", "unbound-size", "unbound-special", "unavailable"]);
  });

  it("script files bound by size only are context_unbound only when refuseUnboundContext (D65)", () => {
    for (const s of ["unbound-1", "unbound-2", "unbound-123456789"] as const) {
      expect(check({ scriptState: s }), s).toBeNull();
      expect(check({ scriptState: s, policy: policyOf({ refuseUnboundContext: true }) }), s).toBe("context_unbound");
      // whatever the git state says
      expect(check({ scriptState: s, contextState: "none", policy: policyOf({ refuseUnboundContext: true }) }), s).toBe("context_unbound");
    }
    for (const s of ["none", "bound"] as const) {
      expect(check({ scriptState: s, policy: policyOf({ refuseUnboundContext: true }) }), s).toBeNull();
    }
    // a bound script does not hide an unbound git context
    expect(check({ scriptState: "bound", contextState: "unbound-size", policy: policyOf({ refuseUnboundContext: true }) })).toBe("context_unbound");
  });

  it("an unknown script state is context_unbound whatever the policy (D65)", () => {
    for (const s of ["unbound", "unbound-0", "unbound-01", "unbound-size", "BOUND", "", null, undefined, 1]) {
      expect(check({ scriptState: s as ScriptState }), String(s)).toBe("context_unbound");
    }
  });

  it("a revoked or expired device is device_inactive, ahead of every other rule", () => {
    const bad = { binding: bindingOf({ program: "/bin/sh", argv: ["sh", "-c", "x"] }), contextState: "unbound-size" as const };
    expect(check({ ...bad, device: deviceOf({ revokedAt: NOW - 1, assurance: "software", allowedRefs: [] }) })).toBe("device_inactive");
    expect(check({ device: deviceOf({ expiresAt: NOW }) })).toBe("device_inactive");
    expect(check({ device: deviceOf({ expiresAt: NOW + 1 }) })).toBeNull();
    expect(check({ device: deviceOf({ revokedAt: undefined as unknown as null }) })).toBe("device_inactive");
    expect(check({ device: deviceOf({ expiresAt: Number.NaN }) })).toBe("device_inactive");
    expect(check({ now: Number.NaN })).toBe("device_inactive");
    expect(check({ device: null as unknown as DeviceRow })).toBe("device_inactive");
  });

  it("the refusals come in a fixed order: device_inactive, assurance, allow_list, entry assurance, interpreter, pass_env, context_unbound", () => {
    const strict = policyOf({ refuseUnboundContext: true, entryMinAssurance: { "cloudflare-token": "enclave-app-bound" } });
    const all = { binding: bindingOf({ program: "/bin/sh", argv: ["sh", "-c", "x"], passEnv: ["NODE_OPTIONS"] }), contextState: "unbound-size" as const, policy: strict };
    expect(check({ ...all, device: deviceOf({ assurance: "software", allowedRefs: [] }) })).toBe("assurance");
    expect(check({ ...all, device: deviceOf({ assurance: "tpm", allowedRefs: [] }) })).toBe("allow_list");
    expect(check({ ...all, device: deviceOf({ assurance: "tpm" }) })).toBe("assurance");
    expect(check({ ...all, device: deviceOf({ assurance: "enclave-app-bound" }) })).toBe("interpreter");
    const noInterp = { ...all, binding: bindingOf({ passEnv: ["NODE_OPTIONS"] }) };
    expect(check({ ...noInterp, device: deviceOf({ assurance: "enclave-app-bound" }) })).toBe("pass_env");
    expect(check({ ...noInterp, binding: bindingOf(), device: deviceOf({ assurance: "enclave-app-bound" }) })).toBe("context_unbound");
  });

  it("a policy whose device section is missing gets the defaults; one of the wrong shape refuses", () => {
    const { device: _d, ...rest } = structuredClone(DEFAULT_POLICY) as TenantPolicy;
    const noSection = rest as unknown as TenantPolicy;
    expect(check({ policy: noSection })).toBeNull();
    expect(check({ policy: noSection, device: deviceOf({ assurance: "software" }) })).toBe("assurance");
    for (const device of [null, "x", [], { minAssurance: "none" }, { ...DEFAULT_POLICY.device, allowInlineInterpreters: "yes" }]) {
      const r = check({ policy: { ...structuredClone(DEFAULT_POLICY), device } as unknown as TenantPolicy });
      expect(r, JSON.stringify(device)).not.toBeNull();
      expect(DEVICE_REFUSALS).toContain(r);
    }
    expect(check({ policy: null as unknown as TenantPolicy })).not.toBeNull();
  });

  it("every answer is null or one member of the closed refusal set", () => {
    const answers = new Set<unknown>();
    for (const assurance of [...ASSURANCES, "bogus"]) {
      for (const allowedRefs of [["*"], [], ["x"]]) {
        for (const contextState of [...CONTEXT_STATES, "bogus"]) {
          answers.add(
            check({
              device: deviceOf({ assurance: assurance as DeviceRow["assurance"], allowedRefs }),
              contextState: contextState as ContextState,
              policy: policyOf({ refuseUnboundContext: true }),
            }),
          );
        }
      }
    }
    for (const a of answers) if (a !== null) expect(DEVICE_REFUSALS).toContain(a);
  });

  it("requires a binding validateBinding returned in this isolate: a copy is refused invalid_request", () => {
    const b = bindingOf();
    expect(isValidatedBinding(b)).toBe(true);
    let thrown: unknown;
    try {
      check({ binding: structuredClone(b) });
    } catch (e) {
      thrown = e;
    }
    expect(isRefusal(thrown, "invalid_request")).toBe(true);
  });

  it("reads each device member once", () => {
    const reads: Record<string, number> = {};
    const row = deviceOf({ allowedRefs: ["cloudflare-token"] });
    const proxy = new Proxy(row, {
      get(t, k, r) {
        reads[String(k)] = (reads[String(k)] ?? 0) + 1;
        return Reflect.get(t, k, r);
      },
    });
    expect(check({ device: proxy })).toBeNull();
    for (const [k, n] of Object.entries(reads)) expect(n, k).toBe(1);
  });
});

describe("checkDevicePolicy: device.noMasking (#77 NM5, NM6)", () => {
  const unmasked = (refs?: string[]) => bindingOf({ unmasked: true, ...(refs ? { refs } : {}) });
  const noMasking = (entries: string[], minAssurance: DeviceRow["assurance"] = "enclave-app-bound") => policyOf({ noMasking: { entries, minAssurance } });
  const enclave = (o: Partial<DeviceRow> = {}) => deviceOf({ assurance: "enclave-app-bound", ...o });

  it("the fixture's unmasked binding is unmasked and its masked one is not", () => {
    expect(isUnmasked(unmasked())).toBe(true);
    expect(isUnmasked(bindingOf())).toBe(false);
  });

  it("a masked binding is never refused masking whatever noMasking says", () => {
    for (const policy of [policyOf(), noMasking([]), noMasking(["other"]), noMasking(["*"], "software"), noMasking([], "enclave-app-bound")]) {
      for (const assurance of ASSURANCES) {
        const r = check({ policy, device: deviceOf({ assurance }) });
        expect(r).not.toBe("masking");
      }
      expect(check({ policy, device: deviceOf({ assurance: "tpm" }) })).toBeNull();
    }
  });

  it("an unmasked binding under the default noMasking is refused masking", () => {
    expect(DEFAULT_POLICY.device.noMasking).toEqual({ entries: [], minAssurance: "enclave-app-bound" });
    for (const assurance of ["tpm", "enclave-app-bound"] as const) {
      expect(check({ binding: unmasked(), device: deviceOf({ assurance }) })).toBe("masking");
    }
    // a policy without a device section: the defaults, so masking too
    const { device: _d, ...rest } = structuredClone(DEFAULT_POLICY) as TenantPolicy;
    expect(check({ binding: unmasked(), device: enclave(), policy: rest as unknown as TenantPolicy })).toBe("masking");
  });

  it("listed entry, device at or above minAssurance: allowed; below: masking", () => {
    const p = (min: DeviceRow["assurance"]) => policyOf({ minAssurance: "software", noMasking: { entries: ["cloudflare-token"], minAssurance: min } });
    expect(check({ binding: unmasked(), device: enclave(), policy: p("enclave-app-bound") })).toBeNull();
    expect(check({ binding: unmasked(), device: deviceOf({ assurance: "tpm" }), policy: p("enclave-app-bound") })).toBe("masking");
    expect(check({ binding: unmasked(), device: deviceOf({ assurance: "software" }), policy: p("tpm") })).toBe("masking");
    expect(check({ binding: unmasked(), device: deviceOf({ assurance: "tpm" }), policy: p("tpm") })).toBeNull();
    expect(check({ binding: unmasked(), device: deviceOf({ assurance: "software" }), policy: p("software") })).toBeNull();
    // exact, case-sensitive
    expect(check({ binding: unmasked(), device: enclave(), policy: noMasking(["Cloudflare-Token"]) })).toBe("masking");
    expect(check({ binding: unmasked(), device: enclave(), policy: noMasking(["cloudflare"]) })).toBe("masking");
  });

  it("one entry of two not listed: masking at any assurance", () => {
    const b = unmasked(["cloudflare-token", "npm-token"]);
    for (const assurance of ASSURANCES) {
      const policy = policyOf({ minAssurance: "software", noMasking: { entries: ["cloudflare-token"], minAssurance: "software" } });
      expect(check({ binding: b, device: deviceOf({ assurance }), policy })).toBe("masking");
    }
    expect(check({ binding: b, device: enclave(), policy: noMasking(["cloudflare-token", "npm-token"]) })).toBeNull();
  });

  it('entries ["*"] allows every entry above the floor', () => {
    const b = unmasked(["cloudflare-token", "npm-token", "a~b"]);
    expect(check({ binding: b, device: enclave(), policy: noMasking(["*"]) })).toBeNull();
    expect(check({ binding: b, device: deviceOf({ assurance: "tpm" }), policy: noMasking(["*"]) })).toBe("masking");
    expect(check({ binding: b, device: deviceOf({ assurance: "tpm" }), policy: noMasking(["*"], "tpm") })).toBeNull();
  });

  it("device.minAssurance and entryMinAssurance still refuse first (assurance), so the device must meet all three", () => {
    const loose = { entries: ["*"], minAssurance: "software" as const };
    // device.minAssurance above the device
    expect(check({ binding: unmasked(), device: deviceOf({ assurance: "software" }), policy: policyOf({ minAssurance: "tpm", noMasking: loose }) })).toBe("assurance");
    // entryMinAssurance above the device
    const perEntry = policyOf({ minAssurance: "software", entryMinAssurance: { "cloudflare-token": "enclave-app-bound" }, noMasking: loose });
    expect(check({ binding: unmasked(), device: deviceOf({ assurance: "tpm" }), policy: perEntry })).toBe("assurance");
    expect(check({ binding: unmasked(), device: enclave(), policy: perEntry })).toBeNull();
    // noMasking.minAssurance above the device, the other two met
    expect(check({ binding: unmasked(), device: deviceOf({ assurance: "tpm" }), policy: policyOf({ minAssurance: "tpm", noMasking: { entries: ["*"], minAssurance: "enclave-app-bound" } }) })).toBe("masking");
  });

  it("order: allow_list and assurance before masking, masking before interpreter", () => {
    const shell = bindingOf({ unmasked: true, program: "/bin/sh", argv: ["sh", "-c", "x"], passEnv: ["NODE_OPTIONS"] });
    const strict = policyOf({ refuseUnboundContext: true, entryMinAssurance: { "cloudflare-token": "enclave-app-bound" } });
    const all = { binding: shell, contextState: "unbound-size" as const, policy: strict };
    expect(check({ ...all, device: deviceOf({ assurance: "software", allowedRefs: [] }) })).toBe("assurance");
    expect(check({ ...all, device: deviceOf({ assurance: "tpm", allowedRefs: [] }) })).toBe("allow_list");
    expect(check({ ...all, device: deviceOf({ assurance: "tpm" }) })).toBe("assurance");
    expect(check({ ...all, device: enclave() })).toBe("masking");
    const allowed = policyOf({ refuseUnboundContext: true, entryMinAssurance: { "cloudflare-token": "enclave-app-bound" }, noMasking: { entries: ["*"], minAssurance: "enclave-app-bound" } });
    expect(check({ ...all, policy: allowed, device: enclave() })).toBe("interpreter");
    expect(check({ ...all, policy: allowed, binding: bindingOf({ unmasked: true, passEnv: ["NODE_OPTIONS"] }), device: enclave() })).toBe("pass_env");
    expect(check({ ...all, policy: allowed, binding: unmasked(), device: enclave() })).toBe("context_unbound");
  });
});

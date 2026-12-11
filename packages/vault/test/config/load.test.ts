// SPDX-License-Identifier: BUSL-1.1
import { env } from "cloudflare:test";
import type { VaultProvider } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { deviceVar, loadConfig } from "../../src/config/load";
import { scopeFor } from "../../src/config/scopes";
import { deviceScopeFor } from "../../src/device/config";
import { TEST_APPROVER_REFS, TEST_NAMESPACES } from "../harness/pool";

type Caps = VaultProvider["capabilities"];
const PER_CONTAINER: Caps = {
  isolation: { list: "per-container", read: "per-container" },
  listCost: "single",
  nativeLocators: true,
  versions: false,
  leases: false,
  accessAudit: "none",
  maxValueBytes: 16384,
};
const KINDS = ["onepassword-connect"];
const CAPS: ReadonlyMap<string, Caps> = new Map([["onepassword-connect", PER_CONTAINER]]);

const VARS = {
  DEPLOYMENT_NAME: env.DEPLOYMENT_NAME,
  CONSUMERS: env.CONSUMERS,
  SCOPES: env.SCOPES,
  ISOLATION_POLICY: env.ISOLATION_POLICY,
  DEVICE_RELEASE: "{}",
  DEVICE_SCOPES: "{}",
};

const SERVER_KEY_ID = "pps_" + "A".repeat(43);
const DEVICE_RELEASE = JSON.stringify({ acme: { host: "approve.acme.example", keySecret: "PP_RELEASE_KEY_ACME", serverKeyId: SERVER_KEY_ID } });
/** Alice's device entry: her SCOPES slot and vault, keyed by her pin. */
const ALICE_DEVICE = { slot: "a", adapter: "onepassword-connect", user: "alice", container: { endpoint: "https://connect.internal", namespace: TEST_NAMESPACES.alice } };
const DEVICE_SCOPES = JSON.stringify({ acme: { [TEST_APPROVER_REFS.alice]: ALICE_DEVICE } });
const DEVICE_VARS = { ...VARS, DEVICE_RELEASE, DEVICE_SCOPES };

describe("config/load (Q31)", () => {
  it("loads the test registries and is memoised on the raw strings", () => {
    const c = loadConfig(VARS, KINDS, CAPS);
    expect(c).not.toBeNull();
    expect(c!.consumers.get("browser-test")?.tenant).toBe("acme");
    expect(scopeFor(c!.scopes, "browser-test", "alice@example.com")?.scope.userId).toBe("alice");
    expect(loadConfig({ ...VARS }, KINDS, CAPS)).toBe(c);
  });

  it("returns null when any one of CONSUMERS, SCOPES or ISOLATION_POLICY does not parse", () => {
    expect(loadConfig({ ...VARS, CONSUMERS: "{" }, KINDS, CAPS)).toBeNull();
    expect(loadConfig({ ...VARS, SCOPES: "[]" }, KINDS, CAPS)).toBeNull();
    expect(loadConfig({ ...VARS, ISOLATION_POLICY: "nope" }, KINDS, CAPS)).toBeNull();
    expect(loadConfig({ ...VARS, ISOLATION_POLICY: undefined as unknown as string }, KINDS, CAPS)).toBeNull();
    // and recovers when the strings are good again
    expect(loadConfig(VARS, KINDS, CAPS)).not.toBeNull();
  });

  it("returns null when CONSUMERS, SCOPES or ISOLATION_POLICY holds a lone surrogate (Q10)", () => {
    const scopes = JSON.parse(env.SCOPES) as Record<string, Record<string, unknown>>;
    const alice = scopes["browser-test"]!["alice@example.com"];
    const withPrincipal = (key: string) => env.SCOPES.replace('"browser-test":{', `"browser-test":{"${key}":${JSON.stringify(alice)},`);
    const withDeployment = (key: string) => env.CONSUMERS.replace(/^\{/, `{"${key}":{"tenant":"acme","provider":"browser"},`);
    const withTenant = (key: string) => `{"${key}":{"allowAdapterEnforcedIsolation":true}}`;
    // the same texts with a plain key load, so the lone surrogate is the only cause
    expect(loadConfig({ ...VARS, SCOPES: withPrincipal("zp") }, KINDS, CAPS)).not.toBeNull();
    expect(scopeFor(loadConfig({ ...VARS, SCOPES: withPrincipal("zp") }, KINDS, CAPS)!.scopes, "browser-test", "zp")?.scope.userId).toBe("alice");
    expect(loadConfig({ ...VARS, CONSUMERS: withDeployment("zd") }, KINDS, CAPS)?.consumers.get("zd")?.tenant).toBe("acme");
    expect(loadConfig({ ...VARS, ISOLATION_POLICY: withTenant("zt") }, KINDS, CAPS)).not.toBeNull();
    const bad: Array<[string, Partial<typeof VARS>]> = [
      ["SCOPES lone surrogate principal", { SCOPES: withPrincipal("\\ud800p") }],
      ["CONSUMERS lone surrogate deployment", { CONSUMERS: withDeployment("\\ud800") }],
      ["ISOLATION_POLICY lone surrogate tenant", { ISOLATION_POLICY: withTenant("\\udc00") }],
    ];
    // compared as a boolean: a failure diff holding a lone surrogate cannot cross the workerd test transport
    for (const [why, over] of bad) expect(loadConfig({ ...VARS, ...over }, KINDS, CAPS) === null, why).toBe(true);
    expect(loadConfig(VARS, KINDS, CAPS)).not.toBeNull();
  });

  it("returns null when the isolation check fails", () => {
    const shared = JSON.parse(env.SCOPES) as Record<string, Record<string, { slot: string }>>;
    shared["browser-test"]!["bob@example.com"]!.slot = "a";
    expect(loadConfig({ ...VARS, SCOPES: JSON.stringify(shared) }, KINDS, CAPS)).toBeNull();
    expect(loadConfig(VARS, KINDS, new Map())).toBeNull();
  });

  it("returns null when SCOPES names an adapter the Worker does not have", () => {
    expect(loadConfig(VARS, [], new Map())).toBeNull();
  });

  it("a different adapter set is not served from the memo", () => {
    const c = loadConfig(VARS, KINDS, CAPS);
    expect(c).not.toBeNull();
    expect(loadConfig(VARS, ["other"], new Map([["other", PER_CONTAINER]]))).toBeNull();
    expect(loadConfig(VARS, KINDS, CAPS)).not.toBeNull();
  });

  it("loads DEVICE_RELEASE and DEVICE_SCOPES into the config (P4B-05)", () => {
    const c = loadConfig(DEVICE_VARS, KINDS, CAPS);
    expect(c).not.toBeNull();
    expect(c!.deviceRelease.get("acme")).toEqual({ tenant: "acme", host: "approve.acme.example", keySecret: "PP_RELEASE_KEY_ACME", serverKeyId: SERVER_KEY_ID });
    expect(deviceScopeFor(c!.deviceScopes, "acme", TEST_APPROVER_REFS.alice)?.scope).toEqual({
      tenant: "acme",
      userId: "alice",
      credentialSlot: "a",
      container: ALICE_DEVICE.container,
    });
    // the consumer side is unchanged
    expect(scopeFor(c!.scopes, "browser-test", "alice@example.com")?.scope.userId).toBe("alice");
    expect(loadConfig({ ...DEVICE_VARS }, KINDS, CAPS)).toBe(c);
    // "{}" for both: valid, and no tenant serves device releases
    const none = loadConfig(VARS, KINDS, CAPS);
    expect(none).not.toBeNull();
    expect(none!.deviceRelease.size).toBe(0);
    expect(none!.deviceScopes.size).toBe(0);
  });

  it("a malformed DEVICE_RELEASE or DEVICE_SCOPES invalidates the whole config (P4B-05)", () => {
    const bad: Array<[string, Partial<typeof DEVICE_VARS>]> = [
      ["DEVICE_RELEASE not JSON", { DEVICE_RELEASE: "{" }],
      ["DEVICE_RELEASE an array", { DEVICE_RELEASE: "[]" }],
      ["DEVICE_RELEASE non-canonical host", { DEVICE_RELEASE: DEVICE_RELEASE.replace("approve.acme", "Approve.acme") }],
      ["DEVICE_RELEASE bad secret name", { DEVICE_RELEASE: DEVICE_RELEASE.replace("PP_RELEASE_KEY_ACME", "OP_" + "TOKEN_A") }],
      ["DEVICE_RELEASE unknown key", { DEVICE_RELEASE: DEVICE_RELEASE.replace('"host"', '"d":"x","host"') }],
      ["DEVICE_RELEASE duplicate key", { DEVICE_RELEASE: DEVICE_RELEASE.replace('"host"', '"host":"approve.acme.example","host"') }],
      ["DEVICE_SCOPES not JSON", { DEVICE_SCOPES: "nope" }],
      ["DEVICE_SCOPES bad entry", { DEVICE_SCOPES: JSON.stringify({ acme: { [TEST_APPROVER_REFS.alice]: { ...ALICE_DEVICE, slot: "A" } } }) }],
      ["DEVICE_SCOPES tenant not in DEVICE_RELEASE", { DEVICE_SCOPES: JSON.stringify({ beta: { [TEST_APPROVER_REFS.alice]: ALICE_DEVICE } }) }],
      ["DEVICE_SCOPES with DEVICE_RELEASE {}", { DEVICE_RELEASE: "{}" }],
      ["DEVICE_SCOPES duplicate key", { DEVICE_SCOPES: `{"acme":{},"acme":{}}` }],
      ["DEVICE_RELEASE not a string", { DEVICE_RELEASE: 1 as unknown as string }],
      ["DEVICE_SCOPES not a string", { DEVICE_SCOPES: null as unknown as string }],
    ];
    for (const [why, over] of bad) expect(loadConfig({ ...DEVICE_VARS, ...over }, KINDS, CAPS), why).toBeNull();
    // and recovers when the strings are good again
    expect(loadConfig(DEVICE_VARS, KINDS, CAPS)).not.toBeNull();
  });

  it('an absent DEVICE_RELEASE or DEVICE_SCOPES reads as "{}" (D45: the feature is off, fail closed); a present bad value never does', () => {
    const { DEVICE_RELEASE: _r, DEVICE_SCOPES: _s, ...phase3 } = DEVICE_VARS;
    const c = loadConfig(phase3, KINDS, CAPS);
    expect(c).not.toBeNull();
    expect(c!.deviceRelease.size).toBe(0);
    expect(c!.deviceScopes.size).toBe(0);
    expect(scopeFor(c!.scopes, "browser-test", "alice@example.com")?.scope.userId).toBe("alice");
    expect(loadConfig({ ...phase3, DEVICE_RELEASE }, KINDS, CAPS)?.deviceRelease.size).toBe(1);
    // DEVICE_SCOPES names a tenant, DEVICE_RELEASE absent: the tenant is not in "{}"
    expect(loadConfig({ ...phase3, DEVICE_SCOPES }, KINDS, CAPS)).toBeNull();
    // only a missing value is absent: null and "" are present and invalid
    expect(loadConfig({ ...phase3, DEVICE_RELEASE: null as unknown as string }, KINDS, CAPS)).toBeNull();
    expect(loadConfig({ ...phase3, DEVICE_RELEASE: "" }, KINDS, CAPS)).toBeNull();
    expect(loadConfig({ ...phase3, DEVICE_SCOPES: "" }, KINDS, CAPS)).toBeNull();
    for (const bad of [" ", "null", "\"{}\"", 0 as unknown as string, {} as unknown as string]) {
      expect(loadConfig({ ...phase3, DEVICE_RELEASE: bad }, KINDS, CAPS), JSON.stringify(bad)).toBeNull();
      expect(loadConfig({ ...phase3, DEVICE_SCOPES: bad }, KINDS, CAPS), JSON.stringify(bad)).toBeNull();
    }
  });

  it("the isolation check runs over SCOPES and DEVICE_SCOPES together (P4B-05)", () => {
    // alice's label pinned to bob's approverRef on the device side
    const twoPins = JSON.stringify({ acme: { [TEST_APPROVER_REFS.bob]: ALICE_DEVICE } });
    expect(loadConfig({ ...DEVICE_VARS, DEVICE_SCOPES: twoPins }, KINDS, CAPS)).toBeNull();
    // another user on alice's slot
    const sharedSlot = JSON.stringify({ acme: { ["c".repeat(32)]: { ...ALICE_DEVICE, user: "carol", container: { endpoint: "https://connect.internal", namespace: "pptestvaultcarol0000000000" } } } });
    expect(loadConfig({ ...DEVICE_VARS, DEVICE_SCOPES: sharedSlot }, KINDS, CAPS)).toBeNull();
    // another user on alice's vault
    const sharedVault = JSON.stringify({ acme: { ["c".repeat(32)]: { ...ALICE_DEVICE, slot: "c", user: "carol" } } });
    expect(loadConfig({ ...DEVICE_VARS, DEVICE_SCOPES: sharedVault }, KINDS, CAPS)).toBeNull();
  });
});

describe("config/load: deviceVar (D45, S6 reuse-13)", () => {
  it("an absent device var reads as \"{}\"; any present value is passed through as it is", () => {
    expect(deviceVar(undefined)).toBe("{}");
    for (const v of ["", " ", "null", "{}", '{"a":1}', null, 0, false]) expect(deviceVar(v), JSON.stringify(v)).toBe(v);
  });
});

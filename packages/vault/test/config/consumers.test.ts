// SPDX-License-Identifier: BUSL-1.1
import { env } from "cloudflare:test";
import { VAULT_CONTRACT } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import type { VaultProvider } from "@papers-please/contract";
import {
  MIN_CONTRACT,
  SERVED_CONTRACT,
  checkConsumerProps,
  checkProps,
  parseConsumers,
} from "../../src/config/consumers";
import { loadConfig } from "../../src/config/load";

const registry = parseConsumers(env.CONSUMERS)!;

const CAPS: VaultProvider["capabilities"] = {
  isolation: { list: "per-container", read: "per-container" },
  listCost: "single",
  nativeLocators: true,
  versions: false,
  leases: false,
  accessAudit: "none",
  maxValueBytes: 16384,
};
const KINDS = ["onepassword-connect"];
const CAPS_BY_KIND: ReadonlyMap<string, VaultProvider["capabilities"]> = new Map([["onepassword-connect", CAPS]]);
const VARS = { CONSUMERS: env.CONSUMERS, SCOPES: env.SCOPES, ISOLATION_POLICY: env.ISOLATION_POLICY, DEVICE_RELEASE: "{}", DEVICE_SCOPES: "{}" };

const BROWSER = { contract: 1, deployment: "browser-test", provider: "browser", tenant: "acme" };

describe("config/consumers (Q31, V7)", () => {
  it("parses the registry", () => {
    expect(registry.get("browser-test")).toEqual({ tenant: "acme", provider: "browser" });
    expect(registry.get("browser-beta")).toEqual({ tenant: "beta", provider: "browser" });
    expect(registry.get("__proto__")).toBeUndefined();
    expect(SERVED_CONTRACT).toBe(VAULT_CONTRACT);
    expect(MIN_CONTRACT).toBe(1);
  });

  it("props equal to the registry entry pass, and extra keys are never returned", () => {
    expect(checkProps(BROWSER, registry)).toEqual({ tenant: "acme", deployment: "browser-test", provider: "browser" });
    expect(checkConsumerProps(loadConfig(VARS, KINDS, CAPS_BY_KIND), BROWSER)).toEqual({ tenant: "acme", deployment: "browser-test", provider: "browser" });
    expect(checkProps({ ...BROWSER, principal: "x", admin: true }, registry)).toEqual({ tenant: "acme", deployment: "browser-test", provider: "browser" });
  });

  it("an unknown deployment, or a tenant or provider that differs, refuses with registry_mismatch", () => {
    const bad: unknown[] = [
      { ...BROWSER, tenant: "beta" },
      { ...BROWSER, provider: "gmail" },
      { ...BROWSER, deployment: "ghost-consumer" },
      { ...BROWSER, deployment: "__proto__" },
      { ...BROWSER, deployment: "constructor" },
      { contract: 1, deployment: "browser-test", provider: "browser" },
      { ...BROWSER, tenant: undefined },
      { ...BROWSER, tenant: ["acme"] },
      null,
      undefined,
      "browser-test",
      [],
    ];
    for (const p of bad) expect(() => checkProps(p, registry), JSON.stringify(p)).toThrow(/^papers-please vault: registry_mismatch$/);
  });

  it("accessor, inherited or class-instance props refuse with registry_mismatch", () => {
    const inherited = Object.create(BROWSER) as unknown;
    let reads = 0;
    const getter = { ...BROWSER };
    Object.defineProperty(getter, "tenant", { get: () => (reads++, "acme"), enumerable: true });
    class P {
      contract = 1;
      deployment = "browser-test";
      provider = "browser";
      tenant = "acme";
    }
    for (const props of [inherited, getter, new P(), [BROWSER]]) {
      expect(() => checkProps(props, registry)).toThrow(/^papers-please vault: registry_mismatch$/);
    }
    expect(reads).toBe(0);
    // An accessor is refused as a registry mismatch, whichever key it is on (never read as "absent").
    const contractGetter = { ...BROWSER };
    Object.defineProperty(contractGetter, "contract", { get: () => (reads++, 1), enumerable: true });
    expect(() => checkProps(contractGetter, registry)).toThrow(/^papers-please vault: registry_mismatch$/);
    expect(reads).toBe(0);
    expect(checkProps(Object.assign(Object.create(null) as object, BROWSER), registry).tenant).toBe("acme");
  });

  it("contract 0 or VAULT_CONTRACT + 1 (or anything outside [MIN_CONTRACT, VAULT_CONTRACT] = [1, 3]) refuses with contract_mismatch", () => {
    // the consumer surface of contracts 2 and 3 is contract 1's (2: verify gained the pin; 3: the verifier gained
    // verifyDeviceSign, ssh-agent plan SB21), so 1, 2 and 3 are served
    expect(VAULT_CONTRACT).toBe(3);
    expect(checkProps({ ...BROWSER, contract: 1 }, registry).tenant).toBe("acme");
    expect(checkProps({ ...BROWSER, contract: 2 }, registry).tenant).toBe("acme");
    expect(checkProps({ ...BROWSER, contract: 3 }, registry).tenant).toBe("acme");
    for (const contract of [0, VAULT_CONTRACT + 1, 1.5, -1, Number.NaN, "1", undefined, null]) {
      expect(() => checkProps({ ...BROWSER, contract }, registry), String(contract)).toThrow(/^papers-please vault: contract_mismatch$/);
    }
  });

  it("checkConsumerProps runs only on a whole, checked config: an invalid one is unavailable (L4)", () => {
    expect(() => checkConsumerProps(null, BROWSER)).toThrow(/^papers-please vault: unavailable$/);
    for (const bad of [{ CONSUMERS: "{" }, { SCOPES: "[]" }, { ISOLATION_POLICY: "nope" }, { DEVICE_RELEASE: "[]" }, { DEVICE_SCOPES: "{" }]) {
      const config = loadConfig({ ...VARS, ...bad }, KINDS, CAPS_BY_KIND);
      expect(config, JSON.stringify(bad)).toBeNull();
      expect(() => checkConsumerProps(config, BROWSER), JSON.stringify(bad)).toThrow(/^papers-please vault: unavailable$/);
    }
    // an isolation failure also leaves no config to check props against
    const shared = JSON.parse(env.SCOPES) as Record<string, Record<string, { slot: string }>>;
    shared["browser-test"]!["bob@example.com"]!.slot = "a";
    expect(() => checkConsumerProps(loadConfig({ ...VARS, SCOPES: JSON.stringify(shared) }, KINDS, CAPS_BY_KIND), BROWSER)).toThrow(/^papers-please vault: unavailable$/);
    // a valid config still checks props
    expect(() => checkConsumerProps(loadConfig(VARS, KINDS, CAPS_BY_KIND), { ...BROWSER, tenant: "beta" })).toThrow(/^papers-please vault: registry_mismatch$/);
  });

  it("a duplicate key at any level invalidates the whole registry (L2)", () => {
    expect(parseConsumers('{"d1":{"tenant":"acme","provider":"browser"},"d1":{"tenant":"beta","provider":"browser"}}')).toBeNull();
    expect(parseConsumers('{"d1":{"tenant":"acme","tenant":"beta","provider":"browser"}}')).toBeNull();
    expect(parseConsumers('{"d1":{"tenant":"acme","provider":"browser"},"\\u0064\\u0031":{"tenant":"beta","provider":"browser"}}')).toBeNull();
    expect(parseConsumers('{"d1":{"tenant":"acme","provider":"browser"},"d2":{"tenant":"acme","provider":"browser"}}')).not.toBeNull();
  });

  it("a lone surrogate anywhere invalidates the whole registry, as before Q10 (the deployment and tenant rules already refuse it)", () => {
    const raw = String.fromCharCode(0xd800);
    for (const text of [
      '{"\\ud800":{"tenant":"acme","provider":"browser"}}',
      '{"d' + raw + '":{"tenant":"acme","provider":"browser"}}',
      '{"d1":{"tenant":"acme\\udc00","provider":"browser"}}',
      '{"d1":{"tenant":"acme","provider":"browser' + raw + '"}}',
    ]) {
      expect(parseConsumers(text), JSON.stringify(text)).toBeNull();
    }
    expect(parseConsumers('{"d1":{"tenant":"acme","provider":"browser"}}')?.size).toBe(1);
  });

  it("a non-JSON or malformed CONSUMERS is invalid", () => {
    expect(parseConsumers("{")).toBeNull();
    expect(parseConsumers(undefined)).toBeNull();
    const bad: unknown[] = [
      [],
      null,
      { d: null },
      { d: { tenant: "acme" } },
      { d: { provider: "browser" } },
      { d: { tenant: "Acme", provider: "browser" } },
      { d: { tenant: "a:b", provider: "browser" } },
      { d: { tenant: "acme", provider: "" } },
      { d: { tenant: "acme", provider: 1 } },
      { d: { tenant: "acme", provider: "browser", extra: 1 } },
      { "": { tenant: "acme", provider: "browser" } },
      { "Bad Dep": { tenant: "acme", provider: "browser" } },
    ];
    for (const b of bad) expect(parseConsumers(JSON.stringify(b)), JSON.stringify(b)).toBeNull();
    expect(parseConsumers('{"__proto__":{"tenant":"acme","provider":"browser"}}')).toBeNull();
    expect(parseConsumers("{}")?.size).toBe(0);
  });
});

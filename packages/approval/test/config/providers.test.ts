// SPDX-License-Identifier: BUSL-1.1
import { env } from "cloudflare:test";
import { PP_DEPLOYMENT } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import {
  MIN_CONTRACT,
  SERVED_CONTRACT,
  checkCallerProps,
  checkProps,
  parseProviders,
  providerRegistry,
} from "../../src/config/providers";
import { parseTenants } from "../../src/config/tenants";

const tenants = parseTenants(env.TENANTS);
const registry = parseProviders(env.PROVIDERS);

const GMAIL = { contract: 1, deployment: "gmail-test", provider: "gmail", tenant: "acme" };

describe("config/providers", () => {
  it("parses the registry and memoises it per raw string", () => {
    expect(registry?.get("gmail-test")).toEqual({ tenant: "acme", provider: "gmail" });
    expect(registry?.get("beta-mail")).toEqual({ tenant: "beta", provider: "gmail" });
    expect(registry?.get("__proto__")).toBeUndefined();
    expect(providerRegistry(env)).toBe(providerRegistry({ PROVIDERS: env.PROVIDERS }));
    expect(SERVED_CONTRACT).toBe(1);
    expect(MIN_CONTRACT).toBe(1);
  });

  it("props equal to the registry entry pass", () => {
    expect(checkProps(GMAIL, registry, tenants)).toEqual({ tenant: "acme", deployment: "gmail-test", provider: "gmail" });
    expect(checkProps({ contract: 1, deployment: "beta-mail", provider: "gmail", tenant: "beta" }, registry, tenants)).toEqual({
      tenant: "beta",
      deployment: "beta-mail",
      provider: "gmail",
    });
    expect(checkCallerProps(env, GMAIL)).toEqual({ tenant: "acme", deployment: "gmail-test", provider: "gmail" });
    // extra keys are ignored, never returned
    expect(checkProps({ ...GMAIL, userId: "x", admin: true }, registry, tenants)).toEqual({
      tenant: "acme",
      deployment: "gmail-test",
      provider: "gmail",
    });
  });

  it("wrong tenant, wrong provider, unknown deployment -> registry_mismatch", () => {
    const bad: unknown[] = [
      { ...GMAIL, tenant: "beta" },
      { ...GMAIL, provider: "xero" },
      { ...GMAIL, deployment: "ghost-test" },
      { ...GMAIL, deployment: "__proto__" },
      { ...GMAIL, deployment: "constructor" },
      { contract: 1, deployment: "gmail-test", provider: "gmail" },
      { ...GMAIL, tenant: undefined },
      { ...GMAIL, tenant: ["acme"] },
      null,
      undefined,
      "gmail-test",
      [],
    ];
    for (const p of bad) {
      expect(() => checkProps(p, registry, tenants), JSON.stringify(p)).toThrow("papers-please: registry_mismatch");
    }
  });

  it("props that are not a plain object of own data properties -> registry_mismatch", () => {
    const inherited = Object.create(GMAIL) as unknown;
    const getter = { ...GMAIL };
    Object.defineProperty(getter, "tenant", { get: () => "acme", enumerable: true });
    class P {
      contract = 1;
      deployment = "gmail-test";
      provider = "gmail";
      tenant = "acme";
    }
    for (const props of [inherited, getter, new P(), [GMAIL]]) {
      expect(() => checkProps(props, registry, tenants)).toThrow("papers-please: registry_mismatch");
    }
    expect(checkProps(Object.assign(Object.create(null) as object, GMAIL), registry, tenants).tenant).toBe("acme");
  });

  it("contract 0 or 2 -> contract_mismatch", () => {
    for (const contract of [0, 2, 1.5, -1, Number.NaN, "1", undefined, null]) {
      expect(() => checkProps({ ...GMAIL, contract }, registry, tenants), String(contract)).toThrow(
        "papers-please: contract_mismatch",
      );
    }
  });

  it("a registry entry naming a tenant absent from TENANTS refuses", () => {
    const reg = parseProviders(JSON.stringify({ "ghost-dep": { tenant: "gamma", provider: "gmail" } }));
    expect(reg).not.toBeNull();
    expect(() => checkProps({ contract: 1, deployment: "ghost-dep", provider: "gmail", tenant: "gamma" }, reg, tenants)).toThrow(
      "papers-please: registry_mismatch",
    );
  });

  it("an unparseable PROVIDERS or TENANTS refuses every call", () => {
    expect(parseProviders("{")).toBeNull();
    expect(() => checkProps(GMAIL, null, tenants)).toThrow("papers-please: registry_mismatch");
    expect(() => checkProps(GMAIL, registry, null)).toThrow("papers-please: registry_mismatch");
    expect(() => checkCallerProps({ PROVIDERS: "{", TENANTS: env.TENANTS }, GMAIL)).toThrow("papers-please: registry_mismatch");
    expect(() => checkCallerProps({ PROVIDERS: env.PROVIDERS, TENANTS: "[]" }, GMAIL)).toThrow("papers-please: registry_mismatch");
  });

  it("a malformed registry entry invalidates the whole registry", () => {
    const bad: unknown[] = [
      [],
      null,
      { d: null },
      { d: { tenant: "acme" } },
      { d: { provider: "gmail" } },
      { d: { tenant: "Acme", provider: "gmail" } },
      { d: { tenant: "a:b", provider: "gmail" } },
      { d: { tenant: "acme", provider: "" } },
      { d: { tenant: "acme", provider: 1 } },
      { "": { tenant: "acme", provider: "gmail" } },
      { "Bad Dep": { tenant: "acme", provider: "gmail" } },
    ];
    for (const b of bad) expect(parseProviders(JSON.stringify(b)), JSON.stringify(b)).toBeNull();
    // "__proto__" as a JSON key is an own property after JSON.parse
    expect(parseProviders('{"__proto__":{"tenant":"acme","provider":"gmail"}}')).toBeNull();
  });
});

describe("config/providers: duplicate keys (simplify A5, as VERIFIERS CR#6)", () => {
  it("a repeated deployment or a repeated key inside an entry invalidates the whole registry", () => {
    expect(parseProviders('{"gmail-test":{"tenant":"acme","provider":"gmail"},"gmail-test":{"tenant":"beta","provider":"gmail"}}')).toBeNull();
    expect(parseProviders('{"gmail-test":{"tenant":"acme","provider":"gmail"},"gmail-tes\\u0074":{"tenant":"beta","provider":"gmail"}}')).toBeNull();
    expect(parseProviders('{"gmail-test":{"tenant":"acme","tenant":"beta","provider":"gmail"}}')).toBeNull();
    expect(parseProviders('{"gmail-test":{"tenant":"acme","provider":"gmail"}}')?.get("gmail-test")).toEqual({ tenant: "acme", provider: "gmail" });
  });
});

describe("config/providers: closed entry keys (P3-16, as VERIFIERS Mythos final L2)", () => {
  it("an entry key other than tenant and provider invalidates the whole registry", () => {
    expect(parseProviders('{"gmail-test":{"tenant":"acme","provider":"gmail","scope":"read"}}')).toBeNull();
    expect(parseProviders('{"gmail-test":{"tenant":"acme","provider":"gmail"},"xero-test":{"tenant":"acme","provider":"xero","contract":1}}')).toBeNull();
    expect(parseProviders('{"gmail-test":{"tenant":"acme","provider":"gmail","__proto__":{}}}')).toBeNull();
    expect(parseProviders('{"gmail-test":{"tenant":"acme","provider":"gmail"}}')?.get("gmail-test")).toEqual({ tenant: "acme", provider: "gmail" });
  });
});

describe("config/providers: the reserved pp deployment (P4B-03, D9)", () => {
  it("pp-device is refused as a deployment", () => {
    expect(PP_DEPLOYMENT).toBe("pp-device");
    // as a registry key it invalidates the whole registry, alone or next to valid entries
    expect(parseProviders('{"pp-device":{"tenant":"acme","provider":"pp"}}')).toBeNull();
    expect(parseProviders('{"pp-device":{"tenant":"acme","provider":"gmail"}}')).toBeNull();
    expect(parseProviders('{"gmail-test":{"tenant":"acme","provider":"gmail"},"pp-device":{"tenant":"acme","provider":"gmail"}}')).toBeNull();
    // so no caller's props can ever name it
    const reg = parseProviders('{"gmail-test":{"tenant":"acme","provider":"gmail"}}');
    expect(() => checkProps({ contract: 1, deployment: "pp-device", provider: "pp", tenant: "acme" }, reg, tenants)).toThrow("papers-please: registry_mismatch");
    // a near name is an ordinary deployment
    expect(parseProviders('{"pp-devices":{"tenant":"acme","provider":"gmail"}}')?.get("pp-devices")).toEqual({ tenant: "acme", provider: "gmail" });
  });
});

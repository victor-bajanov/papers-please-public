// SPDX-License-Identifier: BUSL-1.1
/** The `VERIFIERS` registry and the verifier props check (Q28; G2, G5, V7). */
import { env } from "cloudflare:test";
import { PP_DEPLOYMENT, VAULT_CONTRACT } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { parseTenants } from "../../src/config/tenants";
import { checkVerifierProps, parseVerifiers, verifierRegistry, VERIFIER_MIN_CONTRACT } from "../../src/config/verifiers";

const tenants = parseTenants(env.TENANTS);
const registry = parseVerifiers(env.VERIFIERS, tenants);
const VAULT = { contract: 2, deployment: "vault-test" };

describe("config/verifiers", () => {
  it("parses a valid registry", () => {
    expect(registry?.get("vault-test")).toEqual({ tenants: ["acme"] });
    expect(registry?.get("vault-beta")).toEqual({ tenants: ["beta"] });
    expect(registry?.get("__proto__")).toBeUndefined();
    expect(registry?.size).toBe(2);
    expect(parseVerifiers("{}", tenants)?.size).toBe(0);
    expect(parseVerifiers(JSON.stringify({ v: { tenants: ["acme", "beta"] } }), tenants)?.get("v")).toEqual({ tenants: ["acme", "beta"] });
    // memoised on the raw strings
    expect(verifierRegistry(env)).toBe(verifierRegistry({ VERIFIERS: env.VERIFIERS, TENANTS: env.TENANTS }));
    expect(verifierRegistry(env)?.get("vault-test")).toEqual({ tenants: ["acme"] });
    // contract 2 = verify carries the approver pin (P3-14, Mythos SP L1); a contract-1 vault cannot send one.
    // 3 = the vault may also call verifyDeviceSign (ssh-agent plan SB21); the oldest accepted stays 2.
    expect(VERIFIER_MIN_CONTRACT).toBe(2);
    expect(VAULT_CONTRACT).toBe(3);
  });

  it("a tenant missing from TENANTS, a bad name, a non-array tenants or non-JSON invalidates the whole registry", () => {
    const ok = { "vault-test": { tenants: ["acme"] } };
    const bad: unknown[] = [
      { ...ok, v: { tenants: ["gamma"] } },
      { ...ok, v: { tenants: ["acme", "gamma"] } },
      { ...ok, "Bad Dep": { tenants: ["acme"] } },
      { ...ok, "": { tenants: ["acme"] } },
      { ...ok, v: { tenants: "acme" } },
      { ...ok, v: { tenants: { 0: "acme" } } },
      { ...ok, v: { tenants: [] } },
      { ...ok, v: { tenants: ["acme", "acme"] } },
      { ...ok, v: { tenants: [1] } },
      { ...ok, v: { tenants: ["Acme"] } },
      { ...ok, v: {} },
      { ...ok, v: null },
      { ...ok, v: ["acme"] },
      [],
      null,
      "x",
    ];
    for (const b of bad) expect(parseVerifiers(JSON.stringify(b), tenants), JSON.stringify(b)).toBeNull();
    expect(parseVerifiers("{", tenants)).toBeNull();
    expect(parseVerifiers(undefined, tenants)).toBeNull();
    expect(parseVerifiers(JSON.stringify(ok), null)).toBeNull();
    expect(parseVerifiers('{"__proto__":{"tenants":["acme"]}}', tenants)).toBeNull();
    expect(verifierRegistry({ VERIFIERS: "{", TENANTS: env.TENANTS })).toBeNull();
    expect(verifierRegistry({ VERIFIERS: env.VERIFIERS, TENANTS: "[]" })).toBeNull();
  });

  it("props equal to a registry entry pass and give the deployment and its tenants", () => {
    expect(checkVerifierProps(env, VAULT)).toEqual({ deployment: "vault-test", tenants: ["acme"] });
    expect(checkVerifierProps(env, { contract: 2, deployment: "vault-beta" })).toEqual({ deployment: "vault-beta", tenants: ["beta"] });
    expect(checkVerifierProps(env, Object.assign(Object.create(null) as object, VAULT)).deployment).toBe("vault-test");
  });

  it("a contract-1 vault (pre-pin, no approverRef in verify) is refused with contract_mismatch (Mythos SP L1)", () => {
    expect(() => checkVerifierProps(env, { contract: 1, deployment: "vault-test" })).toThrow("papers-please: contract_mismatch");
    expect(() => checkVerifierProps(env, { contract: 1, deployment: "vault-beta" })).toThrow("papers-please: contract_mismatch");
  });

  it("props with an unknown deployment, extra-but-wrong tenant, accessor props or contract 0/1/VAULT_CONTRACT + 1 are refused", () => {
    const getter = { ...VAULT };
    Object.defineProperty(getter, "deployment", { get: () => "vault-test", enumerable: true });
    class P {
      contract = 2;
      deployment = "vault-test";
    }
    const mismatch: unknown[] = [
      { ...VAULT, deployment: "vault-ghost" },
      { ...VAULT, deployment: "__proto__" },
      { ...VAULT, deployment: "constructor" },
      { ...VAULT, deployment: "gmail-test" },
      { contract: 2 },
      { ...VAULT, tenant: "beta" },
      { ...VAULT, tenant: "acme" },
      { ...VAULT, provider: "x" },
      getter,
      Object.create(VAULT) as unknown,
      new P(),
      [VAULT],
      null,
      undefined,
      "vault-test",
    ];
    for (const p of mismatch) expect(() => checkVerifierProps(env, p), JSON.stringify(p)).toThrow("papers-please: registry_mismatch");
    for (const contract of [0, VAULT_CONTRACT + 1, 1.5, -1, Number.NaN, "2", undefined, null]) {
      expect(() => checkVerifierProps(env, { ...VAULT, contract }), String(contract)).toThrow("papers-please: contract_mismatch");
    }
    expect(() => checkVerifierProps({ VERIFIERS: env.VERIFIERS, TENANTS: env.TENANTS }, VAULT)).not.toThrow();
    expect(() => checkVerifierProps({ VERIFIERS: "{", TENANTS: env.TENANTS }, VAULT)).toThrow("papers-please: registry_mismatch");
    expect(() => checkVerifierProps({ VERIFIERS: env.VERIFIERS, TENANTS: "{" }, VAULT)).toThrow("papers-please: registry_mismatch");
  });
});

describe("config/verifiers: duplicate keys (CR#6)", () => {
  it("a duplicate deployment key at top level invalidates the whole registry", () => {
    expect(parseVerifiers('{"vault-test":{"tenants":["acme"]},"vault-test":{"tenants":["acme","beta"]}}', tenants)).toBeNull();
    // the same key spelled with an escape still collides
    expect(parseVerifiers('{"vault-test":{"tenants":["acme"]},"vault-tes\\u0074":{"tenants":["beta"]}}', tenants)).toBeNull();
  });

  it("a duplicate key nested inside an entry invalidates the whole registry", () => {
    expect(parseVerifiers('{"vault-test":{"tenants":["acme"],"tenants":["acme","beta"]}}', tenants)).toBeNull();
  });

  it("the same key in different objects, or as a string value, is not a duplicate", () => {
    const r = parseVerifiers('{"tenants":{"tenants":["acme"]},"vault-beta":{"tenants":["beta"]}}', tenants);
    expect(r?.get("tenants")).toEqual({ tenants: ["acme"] });
    expect(r?.get("vault-beta")).toEqual({ tenants: ["beta"] });
  });
});

describe("config/verifiers: closed entry keys (Mythos final L2)", () => {
  it("an entry key other than tenants invalidates the whole registry, so a narrower scope is never silently ignored", () => {
    expect(parseVerifiers('{"vault-test":{"tenants":["acme"],"consumers":["c1"]}}', tenants)).toBeNull();
    expect(parseVerifiers('{"vault-test":{"tenants":["acme"]},"vault-beta":{"tenants":["beta"],"scope":"x"}}', tenants)).toBeNull();
    expect(parseVerifiers('{"vault-test":{"tenants":["acme"],"__proto__":{}}}', tenants)).toBeNull();
    expect(parseVerifiers('{"vault-test":{"tenants":["acme"]}}', tenants)?.get("vault-test")).toEqual({ tenants: ["acme"] });
  });
});

describe("config/verifiers: the reserved pp deployment (P4B-03, D9)", () => {
  it("pp-device is refused as a deployment", () => {
    expect(PP_DEPLOYMENT).toBe("pp-device");
    expect(parseVerifiers('{"pp-device":{"tenants":["acme"]}}', tenants)).toBeNull();
    expect(parseVerifiers('{"vault-test":{"tenants":["acme"]},"pp-device":{"tenants":["beta"]}}', tenants)).toBeNull();
    expect(() => checkVerifierProps({ VERIFIERS: '{"pp-device":{"tenants":["acme"]}}', TENANTS: env.TENANTS }, { contract: 2, deployment: "pp-device" })).toThrow(
      "papers-please: registry_mismatch",
    );
    expect(parseVerifiers('{"pp-devices":{"tenants":["acme"]}}', tenants)?.get("pp-devices")).toEqual({ tenants: ["acme"] });
  });
});

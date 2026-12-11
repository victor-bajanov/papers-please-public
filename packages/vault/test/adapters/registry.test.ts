// SPDX-License-Identifier: BUSL-1.1
// The adapter registry (P3-07): the only way consumer code reaches an adapter.
import { describe, expect, it } from "vitest";
import { ADAPTER_KINDS, ADAPTERS, adapterFor, CAPABILITIES_BY_KIND } from "../../src/adapters/registry";
import { CONNECT_CAPABILITIES } from "../../src/adapters/onepassword-connect/adapter";
import { loadConfig } from "../../src/config/load";
import { TEST_VARS } from "../harness/pool";

describe("adapters/registry", () => {
  it("holds only onepassword-connect, frozen", () => {
    expect(Object.keys(ADAPTERS)).toEqual(["onepassword-connect"]);
    expect([...ADAPTER_KINDS]).toEqual(["onepassword-connect"]);
    expect(Object.isFrozen(ADAPTERS) && Object.isFrozen(ADAPTERS["onepassword-connect"]) && Object.isFrozen(ADAPTER_KINDS)).toBe(true);
    expect(CAPABILITIES_BY_KIND.get("onepassword-connect")).toBe(CONNECT_CAPABILITIES);
    expect([...CAPABILITIES_BY_KIND.keys()]).toEqual(["onepassword-connect"]);
  });

  it("names the slot's secret and creates an adapter over the given transport and secret port only", async () => {
    const entry = adapterFor("onepassword-connect")!;
    expect(entry.secretNameFor("u1")).toBe("OP_TOKEN_U1");
    expect(entry.capabilities).toBe(CONNECT_CAPABILITIES);
    const seen: string[] = [];
    const a = entry.create({ transport: { fetch: async (r: Request) => (seen.push(r.url), new Response("[]")) }, secret: () => "tok-not-secret" });
    expect(a.kind).toBe("onepassword-connect");
    await a.listEntries({ tenant: "t", userId: "u", credentialSlot: "u1", container: { endpoint: "https://connect.internal", namespace: "pptestvaultalice0000000000" } });
    expect(seen).toEqual(["https://connect.internal/v1/vaults/pptestvaultalice0000000000/items"]);
    // the adapter answers canServe without a request (MYTHOS L3)
    expect(a.canServe("pptestitem0000000000000001", "1")).toBe(true);
    expect(a.canServe("not-a-connect-id", undefined)).toBe(false);
    expect(seen.length).toBe(1);
  });

  it("CAPABILITIES_BY_KIND cannot be changed at run time (I3)", () => {
    const m = CAPABILITIES_BY_KIND as unknown as Map<string, unknown>;
    expect(() => m.set("onepassword-connect", { isolation: { list: "adapter", read: "adapter" } })).toThrow();
    expect(() => m.delete("onepassword-connect")).toThrow();
    expect(() => m.clear()).toThrow();
    expect(CAPABILITIES_BY_KIND.get("onepassword-connect")).toBe(CONNECT_CAPABILITIES);
    expect(Object.isFrozen(CAPABILITIES_BY_KIND)).toBe(true);
  });

  it("adapterFor answers only for own registry keys", () => {
    for (const k of ["__proto__", "constructor", "toString", "hasOwnProperty", "", "ONEPASSWORD-CONNECT", "other"]) expect(adapterFor(k)).toBeUndefined();
  });

  it("the registry satisfies the vault Worker's config and isolation check for the test registries", () => {
    expect(loadConfig(TEST_VARS, ADAPTER_KINDS, CAPABILITIES_BY_KIND)).not.toBeNull();
  });
});

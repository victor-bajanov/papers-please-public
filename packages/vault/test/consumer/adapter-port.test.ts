// SPDX-License-Identifier: BUSL-1.1
// Q35: the vault Worker hands an adapter the CONNECT transport and a secret
// port that answers only for the one secret name the registry gives for the
// scope's slot; no transport or an unknown kind builds nothing (unavailable).
import { env } from "cloudflare:test";
import type { VaultScope } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { adapterFor as registryEntry } from "../../src/adapters/registry";
import { adapterPort, slotSecretPort, type AdapterPort } from "../../src/consumer/adapter-port";
import { CONNECT_INSTANCE } from "../../src/consumer/connect-port";
import { createFakeNamespace } from "../harness/fake-namespace";

const NS = "pptestvaultalice0000000000";
const scope = (slot: string): VaultScope => ({ tenant: "acme", userId: "alice", credentialSlot: slot, container: { endpoint: "https://connect.internal", namespace: NS } });
const SECRETS = { OP_TOKEN_A: env.OP_TOKEN_A, OP_TOKEN_B: env.OP_TOKEN_B, CONSUMERS: "{}" };

describe("slotSecretPort", () => {
  it("answers only for the scope's slot secret, and never for another slot or a non-secret binding", () => {
    const entry = registryEntry("onepassword-connect")!;
    const port = slotSecretPort(SECRETS, entry, "a");
    expect(port("OP_TOKEN_A")).toBe(env.OP_TOKEN_A);
    expect(port("OP_TOKEN_B")).toBeUndefined();
    expect(port("CONSUMERS")).toBeUndefined();
    expect(port("")).toBeUndefined();
    // a slot the registry refuses gives a port that answers nothing
    const none = slotSecretPort(SECRETS, entry, "A/../B");
    expect(none("OP_TOKEN_A")).toBeUndefined();
    expect(none("OP_TOKEN_B")).toBeUndefined();
  });
});

describe("adapterPort", () => {
  it("builds the registry adapter over env.CONNECT with the slot's token, and nothing without a transport or for an unknown kind", async () => {
    const seen: Array<{ url: string; authorization: string | null }> = [];
    const CONNECT = {
      async fetch(req: Request): Promise<Response> {
        seen.push({ url: req.url, authorization: req.headers.get("authorization") });
        return new Response("[]", { status: 200, headers: { "content-type": "application/json" } });
      },
    };
    const port = adapterPort({ ...SECRETS, CONNECT: CONNECT as unknown as Fetcher });
    const a = port("onepassword-connect", scope("a"));
    expect(a).toBeDefined();
    expect(await a!.listEntries(scope("a"))).toEqual({ entries: [] });
    const b = port("onepassword-connect", scope("b"));
    await b!.listEntries(scope("b"));
    expect(seen).toEqual([
      { url: `https://connect.internal/v1/vaults/${NS}/items`, authorization: `Bearer ${env.OP_TOKEN_A}` },
      { url: `https://connect.internal/v1/vaults/${NS}/items`, authorization: `Bearer ${env.OP_TOKEN_B}` },
    ]);
    // an adapter built for slot "a" cannot read slot "b"'s token, even if asked with a scope naming "b"
    await expect(a!.listEntries(scope("b"))).rejects.toMatchObject({ code: "auth_failed" });
    expect(seen.length).toBe(2);

    expect(port("no-such-adapter", scope("a"))).toBeUndefined();
    expect(port("__proto__", scope("a"))).toBeUndefined();
    expect(adapterPort({ ...SECRETS })("onepassword-connect", scope("a"))).toBeUndefined();
  });

  it("the adapter built over a namespace binding sends its requests to the named stub", async () => {
    const seen: Array<{ url: string; authorization: string | null }> = [];
    const upstream = {
      async fetch(req: Request): Promise<Response> {
        seen.push({ url: req.url, authorization: req.headers.get("authorization") });
        return new Response("[]", { status: 200, headers: { "content-type": "application/json" } });
      },
    };
    const ns = createFakeNamespace(upstream, { ready: "cold" });
    const port = adapterPort({ ...SECRETS, CONNECT: ns.binding });
    const a = port("onepassword-connect", scope("a"));
    const b = port("onepassword-connect", scope("b"));
    expect(await a!.listEntries(scope("a"))).toEqual({ entries: [] });
    await b!.listEntries(scope("b"));
    // one port per adapterPort(env): the stub is asked for once, by the fixed name
    expect(ns.names).toEqual([CONNECT_INSTANCE]);
    expect(ns.calls).toEqual([
      { op: "fetch", method: "GET", url: `https://connect.internal/v1/vaults/${NS}/items` },
      { op: "fetch", method: "GET", url: `https://connect.internal/v1/vaults/${NS}/items` },
    ]);
    expect(seen.map((s) => s.authorization)).toEqual([`Bearer ${env.OP_TOKEN_A}`, `Bearer ${env.OP_TOKEN_B}`]);
    // ready asks the same stub
    expect(await port.ready(1000)).toBe("cold");
    expect(ns.readyCount()).toBe(1);
    ns.setReady("never");
    expect(await port.ready(10)).toBe("timeout");
  });

  it("a fetcher binding's port is warm at once", async () => {
    const port: AdapterPort = adapterPort({ ...SECRETS, CONNECT: { fetch: async () => new Response("[]") } });
    expect(await port.ready(0)).toBe("warm");
  });

  it("no binding still builds nothing", async () => {
    for (const CONNECT of [undefined, null, {}, { getByName: 1 }, "x"]) {
      const port = adapterPort({ ...SECRETS, CONNECT } as unknown as Parameters<typeof adapterPort>[0]);
      expect(port("onepassword-connect", scope("a")), String(CONNECT)).toBeUndefined();
      expect(await port.ready(1000), String(CONNECT)).toBe("timeout");
    }
    const bare = adapterPort({ ...SECRETS });
    expect(bare("onepassword-connect", scope("a"))).toBeUndefined();
    expect(await bare.ready(1000)).toBe("timeout");
  });

  it("a missing token or a container the adapter refuses still builds nothing over a namespace binding, and nothing is fetched", () => {
    const ns = createFakeNamespace({ fetch: async () => new Response("[]") });
    const port = adapterPort({ CONNECT: ns.binding });
    expect(port("onepassword-connect", scope("a"))).toBeUndefined();
    const withToken = adapterPort({ ...SECRETS, CONNECT: ns.binding });
    expect(withToken("onepassword-connect", { ...scope("a"), container: { endpoint: "https://connect.internal", namespace: "not-a-vault-id" } })).toBeUndefined();
    expect(ns.calls).toEqual([]);
  });

  // VB-24 (R27)
  it("a Connect that syncs only after a token request becomes ready through ready(limit, prime) with the adapter's prime", async () => {
    const { createFakeConnect, tokenDigest } = await import("../../src/adapters/onepassword-connect/fake");
    const fake = createFakeConnect({ tokenDigests: { [await tokenDigest(env.OP_TOKEN_A)]: [NS] } });
    const ns = createFakeNamespace(fake, { ready: "connect" });
    const port = adapterPort({ ...SECRETS, CONNECT: ns.binding });
    const a = port("onepassword-connect", scope("a"))!;
    // without a prime it never becomes ready
    expect(await port.ready(200)).toBe("timeout");
    expect(fake.control.requests()).toEqual([]);
    // with the adapter's prime: one token-bearing GET /v1/vaults through the same stub, then ready
    expect(await port.ready(3000, () => a.prime(scope("a")))).toBe("cold");
    expect(fake.control.requests().map((r) => [new URL(r.url).pathname, r.authorization])).toEqual([["/v1/vaults", `Bearer ${env.OP_TOKEN_A}`]]);
    expect(ns.calls.filter((c) => c.op === "fetch").map((c) => (c as { url: string }).url)).toEqual(["https://connect.internal/v1/vaults"]);
    // warm: the stub answers the prime itself and Connect sees nothing more
    expect(await port.ready(3000, () => a.prime(scope("a")))).toBe("warm");
    expect(fake.control.requests()).toHaveLength(1);
    await ns.idle();
  });

  it("no binding: ready with a prime is still timeout, and the prime is never called", async () => {
    let tries = 0;
    expect(await adapterPort({ ...SECRETS }).ready(100, async () => (tries++, 200))).toBe("timeout");
    expect(tries).toBe(0);
  });
});

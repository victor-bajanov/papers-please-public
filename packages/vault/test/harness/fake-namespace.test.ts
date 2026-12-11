// SPDX-License-Identifier: BUSL-1.1
// The fake namespace binding (VB-03 harness): names asked for, ready and
// fetch calls in order, and the ready modes VB-04, VB-05 and VB-13 rely on.
import { describe, expect, it } from "vitest";
import { createFakeNamespace, FAKE_READY_FAILURE } from "./fake-namespace";

const echo = { fetch: async (r: Request) => new Response(`${r.method} ${new URL(r.url).pathname}`) };

describe("fake namespace binding", () => {
  it("records the names asked for and every ready and fetch call in order, forwarding fetch to the wrapped transport", async () => {
    const ns = createFakeNamespace(echo);
    expect("fetch" in ns.binding).toBe(false);
    const stub = ns.binding.getByName("connect");
    expect(ns.binding.getByName("connect")).toBe(stub);
    expect(await stub.ready()).toBe("warm");
    expect(await (await stub.fetch(new Request("https://connect.internal/v1/vaults/x/items"))).text()).toBe("GET /v1/vaults/x/items");
    expect(await stub.ready()).toBe("warm");
    expect(ns.names).toEqual(["connect", "connect"]);
    expect(ns.calls).toEqual([
      { op: "ready" },
      { op: "ready-settled", outcome: "warm" },
      { op: "fetch", method: "GET", url: "https://connect.internal/v1/vaults/x/items" },
      { op: "ready" },
      { op: "ready-settled", outcome: "warm" },
    ]);
    expect(ns.readyCount()).toBe(2);
  });

  it("can be warm, cold, failing, throwing, slow or never ready", async () => {
    const ns = createFakeNamespace(echo, { ready: "cold" });
    const stub = ns.binding.getByName("connect");
    expect(await stub.ready()).toBe("cold");
    ns.setReady("failing");
    await expect(stub.ready()).rejects.toThrow(FAKE_READY_FAILURE);
    ns.setReady("throwing");
    expect(() => stub.ready()).toThrow(FAKE_READY_FAILURE);
    ns.setReady({ after: 20, outcome: "cold" });
    const t0 = Date.now();
    expect(await stub.ready()).toBe("cold");
    expect(Date.now() - t0).toBeGreaterThanOrEqual(15);
    ns.setReady({ after: 5, outcome: "failing" });
    await expect(stub.ready()).rejects.toThrow(FAKE_READY_FAILURE);
    ns.setReady("never");
    const never = await Promise.race([stub.ready(), new Promise((r) => setTimeout(() => r("pending"), 30))]);
    expect(never).toBe("pending");
    expect(ns.readyCount()).toBe(6);
  });

  it("records ready-settled when the answer settles, not when ready is called, and shares every event with onEvent", async () => {
    const log: string[] = [];
    const ns = createFakeNamespace(echo, { ready: { after: 30, outcome: "cold" }, onEvent: (c) => log.push(c.op === "ready-settled" ? `${c.op}:${c.outcome}` : c.op) });
    const stub = ns.binding.getByName("connect");
    const pending = stub.ready();
    log.push("verifier");
    expect(ns.calls).toEqual([{ op: "ready" }]);
    expect(await pending).toBe("cold");
    log.push("verifier-after-await");
    expect(log).toEqual(["ready", "verifier", "ready-settled:cold", "verifier-after-await"]);
    ns.setReady("failing");
    await expect(stub.ready()).rejects.toThrow(FAKE_READY_FAILURE);
    ns.setReady("throwing");
    expect(() => stub.ready()).toThrow(FAKE_READY_FAILURE);
    ns.setReady("never");
    void stub.ready();
    await new Promise((r) => setTimeout(r, 10));
    expect(ns.calls.slice(2)).toEqual([{ op: "ready" }, { op: "ready-settled", outcome: "failed" }, { op: "ready" }, { op: "ready-settled", outcome: "failed" }, { op: "ready" }]);
  });

  it("like a real stub, its ready has no Function.prototype (call, apply and bind are absent)", () => {
    const stub = createFakeNamespace(echo).binding.getByName("connect");
    const r = stub.ready as unknown as Record<string, unknown>;
    expect(typeof stub.ready).toBe("function");
    expect([r.call, r.apply, r.bind]).toEqual([undefined, undefined, undefined]);
  });
});

// VB-24 (R27): the "connect" mode models the real Durable Object over a Connect that syncs only after a token.
describe("fake namespace binding: connect mode (R27)", () => {
  const VAULT = "pptestvaultalice0000000000";
  const TOKEN = "pp-fake-namespace-token-not-a-secret";

  async function connect(opts: { syncAfterPolls?: number } = {}) {
    const { createFakeConnect, tokenDigest, FAKE_VAULT_CANARY } = await import("../../src/adapters/onepassword-connect/fake");
    const fake = createFakeConnect({ tokenDigests: { [await tokenDigest(TOKEN)]: [VAULT] }, ...opts });
    return { fake, canary: FAKE_VAULT_CANARY };
  }
  const prime = (token = TOKEN, url = "https://connect.internal/v1/vaults") => new Request(url, { headers: { authorization: `Bearer ${token}`, accept: "application/json" } });

  it("ready() does not settle while Connect waits for a token; a priming GET /v1/vaults through the stub starts the sync, and ready answers cold, then warm", async () => {
    const { fake } = await connect({ syncAfterPolls: 2 });
    const ns = createFakeNamespace(fake, { ready: "connect" });
    const stub = ns.binding.getByName("connect");
    const first = stub.ready();
    const early = await Promise.race([first, new Promise((r) => setTimeout(() => r("pending"), 80))]);
    expect(early).toBe("pending");
    expect(fake.control.synced()).toBe(false);
    expect(fake.control.probes().filter((p) => p === "/health").length).toBeGreaterThan(1);
    const res = await stub.fetch(prime());
    expect(res.status).toBe(200);
    expect(await first).toBe("cold");
    expect(await stub.ready()).toBe("warm");
    expect(ns.calls.filter((c) => c.op === "ready-settled")).toEqual([
      { op: "ready-settled", outcome: "cold" },
      { op: "ready-settled", outcome: "warm" },
    ]);
  });

  it("the priming answer carries the status only: no body, no header of Connect's", async () => {
    const { fake, canary } = await connect();
    const ns = createFakeNamespace(fake, { ready: "connect" });
    const stub = ns.binding.getByName("connect");
    const res = await stub.fetch(prime());
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("");
    expect([...res.headers]).toEqual([]);
    const wrong = await stub.fetch(prime("pp-wrong-token"));
    expect(wrong.status).toBe(401);
    expect(await wrong.text()).toBe("");
    // Connect's body did carry the canary
    expect(fake.control.bodiesRead().some((b) => b.includes(canary))).toBe(true);
  });

  it("once synced, a priming request answers 204 and reaches nothing", async () => {
    const { fake } = await connect();
    const ns = createFakeNamespace(fake, { ready: "connect" });
    const stub = ns.binding.getByName("connect");
    const r = stub.ready();
    await stub.fetch(prime());
    expect(await r).toBe("cold");
    const before = fake.control.requests().length;
    const again = await stub.fetch(prime());
    expect(again.status).toBe(204);
    expect(fake.control.requests().length).toBe(before);
  });

  it("a warm-mode stub answers a priming request 204 without forwarding it; other modes forward it status-only", async () => {
    const { fake } = await connect();
    const warm = createFakeNamespace(fake, { ready: "warm" }).binding.getByName("connect");
    expect((await warm.fetch(prime())).status).toBe(204);
    expect(fake.control.requests()).toEqual([]);
    const cold = createFakeNamespace(fake, { ready: "cold" }).binding.getByName("connect");
    const res = await cold.fetch(prime());
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("");
    expect(fake.control.requests().map((q) => new URL(q.url).pathname)).toEqual(["/v1/vaults"]);
  });

  it("a connect-mode ready that never sees the sync gives up with the fixed failure after its bound, and stops polling", async () => {
    const { fake } = await connect();
    const ns = createFakeNamespace(fake, { ready: "connect", connectMaxMs: 60 });
    await expect(ns.binding.getByName("connect").ready()).rejects.toThrow(FAKE_READY_FAILURE);
    await ns.idle();
    const polls = fake.control.probes().length;
    await new Promise((r) => setTimeout(r, 60));
    expect(fake.control.probes().length).toBe(polls);
  });
});

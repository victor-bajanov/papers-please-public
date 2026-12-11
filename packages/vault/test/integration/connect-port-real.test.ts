// SPDX-License-Identifier: BUSL-1.1
// VB-03 review F1, F5: the Connect port against real workerd bindings, not
// plain-object fakes. A real Durable Object stub is an RPC proxy (its methods
// have no Function.prototype.call), a real namespace has no fetch, and a real
// service binding answers every property name with a function.
import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { CONNECT_INSTANCE, connectPort } from "../../src/consumer/connect-port";
import { SLOW_READY_MS, type TestReady } from "../harness/connect-test-object";

type TestStub = { setReady(mode: TestReady): Promise<void>; fetch(r: Request): Promise<Response> };
const real = env as unknown as { CONNECT_NS: { getByName(name: string): TestStub; fetch?: unknown }; CONNECT: Fetcher & { getByName?: unknown } };

describe("connectPort over real bindings", () => {
  it("ready on a real stub passes warm and cold through, and its transport reaches the object", async () => {
    const port = connectPort(real.CONNECT_NS);
    expect(port).toBeDefined();
    const stub = real.CONNECT_NS.getByName(CONNECT_INSTANCE);
    await stub.setReady("cold");
    expect(await port!.ready(3000)).toBe("cold");
    await stub.setReady("warm");
    expect(await port!.ready(3000)).toBe("warm");
    const res = await port!.transport.fetch(new Request("https://connect.internal/v1/vaults/x/items"));
    expect(await res.text()).toBe("test-object GET /v1/vaults/x/items");
  });

  it("a real stub that is still starting at the limit or answers another value is timeout", async () => {
    const port = connectPort(real.CONNECT_NS)!;
    const stub = real.CONNECT_NS.getByName(CONNECT_INSTANCE);
    // a rejecting ready() is covered with the fake namespace (test/consumer/connect-port.test.ts): a Durable
    // Object method that rejects here keeps the pool from popping the object's isolated storage
    await stub.setReady("bogus");
    expect(await port.ready(3000)).toBe("timeout");
    await stub.setReady("slow");
    expect(await port.ready(50)).toBe("timeout");
    // let the abandoned call settle inside this test (the pool pops the object's storage after it)
    await new Promise((r) => setTimeout(r, SLOW_READY_MS + 100));
    expect(await port.ready(SLOW_READY_MS + 2000)).toBe("cold");
    await stub.setReady("warm");
  });

  it("the runtime facts fetch-first rests on: a namespace has no fetch, a service binding has fetch and answers getByName too", async () => {
    expect(typeof real.CONNECT_NS.fetch).toBe("undefined");
    expect("fetch" in real.CONNECT_NS).toBe(false);
    expect(typeof real.CONNECT_NS.getByName).toBe("function");
    expect(typeof real.CONNECT.fetch).toBe("function");
    expect(typeof real.CONNECT.getByName).toBe("function");
    // the namespace takes the stub branch: its transport is not the binding, and ready asks the object
    const ns = connectPort(real.CONNECT_NS)!;
    expect(ns.transport).not.toBe(real.CONNECT_NS);
    await real.CONNECT_NS.getByName(CONNECT_INSTANCE).setReady("cold");
    expect(await ns.ready(3000)).toBe("cold");
    await real.CONNECT_NS.getByName(CONNECT_INSTANCE).setReady("warm");
    // the service binding takes the fetcher branch: it is its own transport and always warm
    const svc = connectPort(real.CONNECT)!;
    expect(svc.transport).toBe(real.CONNECT);
    expect(await svc.ready(0)).toBe("warm");
  });
});

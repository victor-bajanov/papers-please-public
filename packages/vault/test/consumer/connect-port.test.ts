// SPDX-License-Identifier: BUSL-1.1
// C2, C6, C7 (VB-03): the Connect port over either binding shape, and a
// ready() that settles within its limit and never rejects.
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  COLD_RETRY_DELAY_MS,
  COLD_RETRY_MIN_BUDGET_MS,
  CONNECT_INSTANCE,
  CONNECT_READY_MS,
  CONNECT_READY_RETRY_AFTER_S,
  connectPort,
  PRIME_MAX_TRIES,
  PRIME_RETRY_MS,
} from "../../src/consumer/connect-port";
import { createFakeNamespace } from "../harness/fake-namespace";

const fetcher = { fetch: async () => new Response("ok") };

describe("connectPort", () => {
  afterEach(() => vi.restoreAllMocks());

  it("the C6 and C7 constants have the plan's values", () => {
    expect([CONNECT_INSTANCE, CONNECT_READY_MS, CONNECT_READY_RETRY_AFTER_S, COLD_RETRY_DELAY_MS, COLD_RETRY_MIN_BUDGET_MS]).toEqual(["connect", 6500, 5, 500, 600]);
  });

  it("a namespace binding yields the stub named connect as transport", async () => {
    const ns = createFakeNamespace(fetcher);
    const port = connectPort(ns.binding);
    expect(port).toBeDefined();
    expect(ns.names).toEqual([CONNECT_INSTANCE]);
    expect(port!.transport).toBe(ns.binding.getByName(CONNECT_INSTANCE));
    expect(await (await port!.transport.fetch(new Request("https://connect.internal/v1/vaults/a/items"))).text()).toBe("ok");
    expect(ns.calls).toEqual([{ op: "fetch", method: "GET", url: "https://connect.internal/v1/vaults/a/items" }]);
  });

  it("a fetcher binding is its own transport and is always warm", async () => {
    const port = connectPort(fetcher);
    expect(port!.transport).toBe(fetcher);
    expect(await port!.ready(0)).toBe("warm");
    expect(await port!.ready(CONNECT_READY_MS)).toBe("warm");
  });

  it("a binding that has fetch is a fetcher even when getByName is a function too (a service binding answers every property name)", async () => {
    const asked: string[] = [];
    const rpcLike = { fetch: fetcher.fetch, getByName: (n: string) => (asked.push(n), fetcher) };
    const port = connectPort(rpcLike);
    expect(port!.transport).toBe(rpcLike);
    expect(await port!.ready(10)).toBe("warm");
    expect(asked).toEqual([]);
  });

  it("a binding with neither shape yields nothing", () => {
    const fn = Object.assign(() => undefined, { other: 1 });
    for (const b of [undefined, null, 0, 1, "connect", true, Symbol("x"), {}, { fetch: "x" }, { getByName: "x" }, { ready: () => "warm" }, fn, [], { getByName: 1, fetch: null }]) {
      expect(connectPort(b), String(typeof b)).toBeUndefined();
    }
  });

  it("a getByName that throws yields nothing", () => {
    expect(
      connectPort({
        getByName() {
          throw new Error("boom");
        },
      }),
    ).toBeUndefined();
  });

  it("ready passes warm and cold through", async () => {
    const ns = createFakeNamespace(fetcher, { ready: "warm" });
    const port = connectPort(ns.binding)!;
    expect(await port.ready(1000)).toBe("warm");
    ns.setReady("cold");
    expect(await port.ready(1000)).toBe("cold");
    ns.setReady({ after: 10, outcome: "cold" });
    expect(await port.ready(1000)).toBe("cold");
    expect(ns.readyCount()).toBe(3);
  });

  it("ready resolves timeout at the limit while the stub is still starting, and does not reject when the stub throws", async () => {
    const ns = createFakeNamespace(fetcher, { ready: "never" });
    const port = connectPort(ns.binding)!;
    const t0 = Date.now();
    expect(await port.ready(30)).toBe("timeout");
    expect(Date.now() - t0).toBeGreaterThanOrEqual(25);
    ns.setReady({ after: 200, outcome: "warm" });
    expect(await port.ready(20)).toBe("timeout");
    ns.setReady("failing");
    expect(await port.ready(1000)).toBe("timeout");
    ns.setReady("throwing");
    expect(await port.ready(1000)).toBe("timeout");
  });

  it("a stub that rejects after the limit is not an unhandled rejection", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (e: unknown) => unhandled.push(e);
    globalThis.addEventListener?.("unhandledrejection", onUnhandled as EventListener);
    try {
      const ns = createFakeNamespace(fetcher, { ready: { after: 30, outcome: "failing" } });
      expect(await connectPort(ns.binding)!.ready(5)).toBe("timeout");
      await new Promise((r) => setTimeout(r, 80));
      expect(unhandled).toEqual([]);
    } finally {
      globalThis.removeEventListener?.("unhandledrejection", onUnhandled as EventListener);
    }
  });

  it("a resolved value other than warm or cold is timeout", async () => {
    for (const v of ["timeout", "WARM", "", undefined, null, 1, { warm: true }, ["warm"]]) {
      const port = connectPort({ getByName: () => ({ fetch: fetcher.fetch, ready: async () => v }) })!;
      expect(await port.ready(100), JSON.stringify(v)).toBe("timeout");
    }
    // a stub whose ready is not a function
    expect(await connectPort({ getByName: () => ({ fetch: fetcher.fetch }) })!.ready(100)).toBe("timeout");
  });

  it("the limit timer is cleared when the stub settles first", async () => {
    const set = vi.spyOn(globalThis, "setTimeout");
    const clear = vi.spyOn(globalThis, "clearTimeout");
    const port = connectPort(createFakeNamespace(fetcher, { ready: "cold" }).binding)!;
    expect(await port.ready(CONNECT_READY_MS)).toBe("cold");
    const limitTimers = set.mock.results.filter((_, i) => set.mock.calls[i]?.[1] === CONNECT_READY_MS).map((r) => r.value as unknown);
    expect(limitTimers.length).toBe(1);
    expect(clear.mock.calls.map((c) => c[0] as unknown)).toContain(limitTimers[0]);
  });

  it("an invalid limit is timeout up front, without asking the stub, even when the stub is ready at once", async () => {
    const ns = createFakeNamespace(fetcher, { ready: "warm" });
    const port = connectPort(ns.binding)!;
    for (const ms of [Number.NaN, -1, Number.NEGATIVE_INFINITY, Number.POSITIVE_INFINITY, "100" as unknown as number, undefined as unknown as number]) {
      expect(await port.ready(ms), String(ms)).toBe("timeout");
    }
    expect(ns.readyCount()).toBe(0);
    // 0 is a valid limit: a stub that answers within the microtask queue still wins
    expect(await port.ready(0)).toBe("warm");
  });
});

// VB-24 (R27): credentialed readiness. The port asks the stub for ready() and, meanwhile, primes.
describe("connectPort ready(limit, prime)", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  /** A stub whose ready() settles only when the test says so, recording the order of events. */
  function gatedStub() {
    const order: string[] = [];
    let settle!: (v: unknown) => void;
    let fail!: (e: unknown) => void;
    let readyCalls = 0;
    const stub = {
      fetch: fetcher.fetch,
      ready: () => {
        readyCalls++;
        order.push("ready");
        return new Promise((res, rej) => {
          settle = res;
          fail = rej;
        });
      },
    };
    return { binding: { getByName: () => stub }, order, settle: (v: unknown) => settle(v), fail: (e: unknown) => fail(e), readyCalls: () => readyCalls };
  }

  it("the two priming constants are the plan's: 8 tries, 250 ms apart (R27)", () => {
    expect([PRIME_MAX_TRIES, PRIME_RETRY_MS]).toEqual([8, 250]);
  });

  it("a Connect that syncs only after a token request becomes ready through ready(limit, prime)", async () => {
    // the stub's ready() resolves only after the prime reached Connect, as the real container does
    let primed = 0;
    let synced: (() => void) | undefined;
    const stub = {
      fetch: fetcher.fetch,
      ready: () => new Promise<"cold">((res) => (synced = () => res("cold"))),
    };
    const port = connectPort({ getByName: () => stub })!;
    const result = port.ready(1000, async () => {
      primed++;
      queueMicrotask(() => synced?.());
      return 200;
    });
    expect(await result).toBe("cold");
    expect(primed).toBe(1);
  });

  it("without a prime it never becomes ready: the same Connect answers timeout at the limit", async () => {
    const stub = { fetch: fetcher.fetch, ready: () => new Promise<"cold">(() => undefined) };
    const port = connectPort({ getByName: () => stub })!;
    expect(await port.ready(30)).toBe("timeout");
  });

  it("ready() is asked first and not awaited before the first prime", async () => {
    const g = gatedStub();
    const port = connectPort(g.binding)!;
    const p = port.ready(1000, async () => {
      g.order.push("prime");
      return 204;
    });
    await new Promise((r) => setTimeout(r, 5));
    expect(g.order).toEqual(["ready", "prime"]);
    g.settle("warm");
    expect(await p).toBe("warm");
  });

  it("priming stops on 200 or 204: one try each", async () => {
    for (const status of [200, 204]) {
      vi.useFakeTimers();
      const g = gatedStub();
      let tries = 0;
      const p = connectPort(g.binding)!.ready(5000, async () => (tries++, status));
      await vi.advanceTimersByTimeAsync(PRIME_RETRY_MS * 4);
      expect(tries, String(status)).toBe(1);
      g.settle("cold");
      expect(await p).toBe("cold");
      vi.useRealTimers();
    }
  });

  it("a 401 or 403 on the priming request stops priming at once and ready times out; the token is sent once", async () => {
    for (const status of [401, 403]) {
      vi.useFakeTimers();
      const stub = { fetch: fetcher.fetch, ready: () => new Promise<"cold">(() => undefined) };
      let tries = 0;
      const p = connectPort({ getByName: () => stub })!.ready(3000, async () => (tries++, status));
      await vi.advanceTimersByTimeAsync(3000);
      expect(await p).toBe("timeout");
      expect(tries, String(status)).toBe(1);
      vi.useRealTimers();
    }
  });

  it("priming is tried at most 8 times, 250 ms apart, and never after ready settled", async () => {
    vi.useFakeTimers();
    const stub = { fetch: fetcher.fetch, ready: () => new Promise<"cold">(() => undefined) };
    const at: number[] = [];
    const t0 = Date.now();
    const p = connectPort({ getByName: () => stub })!.ready(6500, async () => (at.push(Date.now() - t0), 503));
    await vi.advanceTimersByTimeAsync(6500);
    expect(await p).toBe("timeout");
    expect(at).toEqual([0, 250, 500, 750, 1000, 1250, 1500, 1750]);
    expect(at).toHaveLength(PRIME_MAX_TRIES);

    // ready settles after the third try: no fourth
    const g = gatedStub();
    let tries = 0;
    const q = connectPort(g.binding)!.ready(6500, async () => (tries++, 0));
    await vi.advanceTimersByTimeAsync(PRIME_RETRY_MS * 2 + 10);
    expect(tries).toBe(3);
    g.settle("cold");
    expect(await q).toBe("cold");
    await vi.advanceTimersByTimeAsync(PRIME_RETRY_MS * 10);
    expect(tries).toBe(3);

    // a ready that fails also ends priming
    const h = gatedStub();
    let more = 0;
    const r = connectPort(h.binding)!.ready(6500, async () => (more++, 0));
    await vi.advanceTimersByTimeAsync(10);
    h.fail(new Error("not ready"));
    expect(await r).toBe("timeout");
    await vi.advanceTimersByTimeAsync(PRIME_RETRY_MS * 10);
    expect(more).toBe(1);
  });

  it("priming stops at the limit: no try after the call answered timeout", async () => {
    vi.useFakeTimers();
    const stub = { fetch: fetcher.fetch, ready: () => new Promise<"cold">(() => undefined) };
    let tries = 0;
    const p = connectPort({ getByName: () => stub })!.ready(600, async () => (tries++, 503));
    await vi.advanceTimersByTimeAsync(600);
    expect(await p).toBe("timeout");
    expect(tries).toBe(3);
    await vi.advanceTimersByTimeAsync(PRIME_RETRY_MS * 10);
    expect(tries).toBe(3);
  });

  it("a prime that throws, rejects or answers a non-number is a failed try and the call never rejects", async () => {
    vi.useFakeTimers();
    const answers: Array<() => unknown> = [
      () => {
        throw new Error("sync throw");
      },
      () => Promise.reject(new Error("rejected")),
      async () => "200",
      async () => null,
      async () => Number.NaN,
      async () => ({ status: 200 }),
      async () => 503,
      async () => 200,
    ];
    let n = 0;
    const g = gatedStub();
    const p = connectPort(g.binding)!.ready(6500, (() => answers[n++]!()) as () => Promise<number>);
    await vi.advanceTimersByTimeAsync(PRIME_RETRY_MS * 7 + 10);
    expect(n).toBe(8);
    await vi.advanceTimersByTimeAsync(PRIME_RETRY_MS * 4);
    expect(n).toBe(8);
    g.settle("cold");
    expect(await p).toBe("cold");
  });

  it("timers never outlive the call: none is left once ready answered, whichever way", async () => {
    vi.useFakeTimers();
    // settled first
    const g = gatedStub();
    const p = connectPort(g.binding)!.ready(6500, async () => 503);
    await vi.advanceTimersByTimeAsync(100);
    g.settle("warm");
    expect(await p).toBe("warm");
    expect(vi.getTimerCount()).toBe(0);
    // timed out while a pause was pending
    const stub = { fetch: fetcher.fetch, ready: () => new Promise<"cold">(() => undefined) };
    const q = connectPort({ getByName: () => stub })!.ready(300, async () => 503);
    await vi.advanceTimersByTimeAsync(300);
    expect(await q).toBe("timeout");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("the service-binding shape answers warm and never primes", async () => {
    let tries = 0;
    const port = connectPort(fetcher)!;
    expect(await port.ready(1000, async () => (tries++, 200))).toBe("warm");
    await new Promise((r) => setTimeout(r, 300));
    expect(tries).toBe(0);
  });

  it("an invalid limit never primes and never asks the stub; a prime that is not a function is no prime", async () => {
    const g = gatedStub();
    let tries = 0;
    const port = connectPort(g.binding)!;
    for (const ms of [Number.NaN, -1, Number.POSITIVE_INFINITY]) expect(await port.ready(ms, async () => (tries++, 200))).toBe("timeout");
    expect(tries).toBe(0);
    expect(g.readyCalls()).toBe(0);
    const p = port.ready(50, "prime" as unknown as () => Promise<number>);
    expect(await p).toBe("timeout");
    expect(g.readyCalls()).toBe(1);
  });
});

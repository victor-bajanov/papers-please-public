// SPDX-License-Identifier: BUSL-1.1
/**
 * A fake Durable Object namespace binding for `CONNECT` (plan C2, C6; VB-03).
 * It has the shape `connectPort` reads as a namespace: `getByName(name)` and
 * no `fetch` of its own. Each named stub wraps one `Transport` (a
 * `FakeConnect`, a recording fetcher) and answers `ready()` as it is told.
 *
 * API (used by VB-04, VB-05 and VB-13):
 * - `createFakeNamespace(transport, { ready? })` → `FakeNamespace`.
 * - `ns.binding`: pass it as `env.CONNECT`.
 * - `ns.names`: every name `getByName` was asked for, in order.
 * - `ns.calls`: every event on any stub, in order:
 *   - `{ op: "ready" }` when `ready()` is called;
 *   - `{ op: "ready-settled", outcome }` when its answer settles
 *     (`"warm"`, `"cold"`, or `"failed"` for a rejection or a synchronous
 *     throw; a `"never"` answer records nothing). Assert "ready before the
 *     verifier" on this event, not on `ready`: only it shows the caller
 *     waited (VB-03 review F4);
 *   - `{ op: "fetch", method, url }` before a fetch is forwarded.
 * - `onEvent` (option): called with each event as it is recorded, so a test
 *   can interleave it with a recording verifier in one shared log.
 * - `ns.setReady(mode)`: how later `ready()` calls answer:
 *   - `"warm"` / `"cold"`: resolve with that value at once;
 *   - `"failing"`: reject; `"throwing"`: throw synchronously;
 *   - `"never"`: never settle;
 *   - `{ after: ms, outcome }`: settle with `outcome` (`"warm"`, `"cold"`
 *     or `"failing"`) after `ms`;
 *   - `"connect"` (VB-24, R27): a real cold start. `ready()` polls the
 *     wrapped transport's `/health` (every `CONNECT_POLL_MS`) until it
 *     reports `sqlite` ACTIVE, `sync` ACTIVE and `account_data` AVAILABLE,
 *     answers `"cold"` then, and `"warm"` once seen synced; concurrent
 *     calls share one poll loop, which gives up (rejects with the fixed
 *     failure) after `connectMaxMs` (default 8000). Over the fake Connect,
 *     that needs a token-bearing request first: without the priming request
 *     `ready()` never answers ready.
 *   The default is `"warm"`.
 * - The priming request (`GET` of exactly `/v1/vaults`, no query) is
 *   answered as the Durable Object answers it: when the stub counts as
 *   synced (`"warm"` mode, or `"connect"` mode after it saw the sync) 204
 *   and nothing is forwarded; otherwise it is forwarded once and only its
 *   status comes back (empty body, no headers; a throw or a status outside
 *   200..599 is 503). It is still recorded as a `fetch` event.
 * - `ns.readyCount()`: the number of `ready` calls.
 * - `ns.idle()`: resolves once no "connect"-mode poll loop runs (await it
 *   at the end of a test whose Connect never syncs, with a short
 *   `connectMaxMs`, so no poll timer outlives the test).
 *
 * Fidelity, as a real stub: its `ready` has no `Function.prototype`, so
 * `ready.call`/`apply`/`bind` are absent (on a real stub they are RPC paths).
 * Not modelled: a real stub answers every property name with a function,
 * and a method the class lacks rejects when called.
 */
import type { Transport } from "../../src/adapters/onepassword-connect/transport";

export type FakeReady = "warm" | "cold" | "failing" | "throwing" | "never" | "connect" | { after: number; outcome: "warm" | "cold" | "failing" };

/** "connect" mode: the pause between two `/health` polls. */
export const CONNECT_POLL_MS = 20;

const READY_STATES: Readonly<Record<string, string>> = { sqlite: "ACTIVE", sync: "ACTIVE", account_data: "AVAILABLE" };

/** Whether a `/health` body reports the three ready states (the host's rule, simplified: test fakes only). */
function healthReady(text: string): boolean {
  try {
    const body = JSON.parse(text) as { dependencies?: Array<{ service?: unknown; status?: unknown }> };
    if (!Array.isArray(body.dependencies)) return false;
    const seen = new Map(body.dependencies.map((d) => [d.service, d.status]));
    return Object.entries(READY_STATES).every(([k, v]) => seen.get(k) === v);
  } catch {
    return false;
  }
}

function isPrime(request: Request): boolean {
  if (request.method !== "GET" || request.url.includes("?") || request.url.includes("#")) return false;
  try {
    return new URL(request.url).pathname === "/v1/vaults";
  } catch {
    return false;
  }
}

export type FakeNamespaceCall = { op: "ready" } | { op: "ready-settled"; outcome: "warm" | "cold" | "failed" } | { op: "fetch"; method: string; url: string };

export interface FakeStub extends Transport {
  ready(): Promise<"warm" | "cold">;
}

export interface FakeNamespace {
  binding: { getByName(name: string): FakeStub };
  names: string[];
  calls: FakeNamespaceCall[];
  setReady(mode: FakeReady): void;
  readyCount(): number;
  /** Resolves once no "connect"-mode poll loop is running (a test awaits it so no poll outlives it). */
  idle(): Promise<void>;
}

/** The error a `"failing"` stub rejects with (fixed text, no value). */
export const FAKE_READY_FAILURE = "fake namespace: ready failed";

export function createFakeNamespace(transport: Transport, opts: { ready?: FakeReady; onEvent?: (call: FakeNamespaceCall) => void; connectMaxMs?: number } = {}): FakeNamespace {
  let mode: FakeReady = opts.ready ?? "warm";
  const connectMaxMs = opts.connectMaxMs ?? 8000;
  let seenSynced = false;
  let polling: Promise<"cold"> | undefined;
  const names: string[] = [];
  const calls: FakeNamespaceCall[] = [];
  const record = (call: FakeNamespaceCall): void => {
    calls.push(call);
    opts.onEvent?.(call);
  };
  const stubs = new Map<string, FakeStub>();

  const pollUntilSynced = async (): Promise<"cold"> => {
    const until = Date.now() + connectMaxMs;
    for (;;) {
      let text = "";
      try {
        const res = await transport.fetch(new Request("http://container/health", { method: "GET", redirect: "manual" }));
        text = await res.text();
      } catch {
        text = "";
      }
      if (healthReady(text)) {
        seenSynced = true;
        return "cold";
      }
      if (Date.now() >= until) throw new Error(FAKE_READY_FAILURE);
      await new Promise((r) => setTimeout(r, CONNECT_POLL_MS));
    }
  };

  const answerFor = (m: FakeReady): Promise<"warm" | "cold"> => {
    if (m === "warm" || m === "cold") return Promise.resolve(m);
    if (m === "connect") {
      if (seenSynced) return Promise.resolve("warm");
      const shared = (polling ??= pollUntilSynced().finally(() => {
        polling = undefined;
      }));
      return shared;
    }
    if (m === "failing") return Promise.reject(new Error(FAKE_READY_FAILURE));
    if (m === "throwing") throw new Error(FAKE_READY_FAILURE);
    if (m === "never") return new Promise<never>(() => {});
    const { after, outcome } = m;
    return new Promise((resolve, reject) => {
      setTimeout(() => (outcome === "failing" ? reject(new Error(FAKE_READY_FAILURE)) : resolve(outcome)), after);
    });
  };

  const stubFor = (name: string): FakeStub => {
    let stub = stubs.get(name);
    if (stub === undefined) {
      const ready = function ready(): Promise<"warm" | "cold"> {
        record({ op: "ready" });
        let answer: Promise<"warm" | "cold">;
        try {
          answer = answerFor(mode);
        } catch (e) {
          record({ op: "ready-settled", outcome: "failed" });
          throw e;
        }
        return answer.then(
          (v) => (record({ op: "ready-settled", outcome: v }), v),
          (e: unknown) => {
            record({ op: "ready-settled", outcome: "failed" });
            throw e;
          },
        );
      };
      // as on a real stub, ready.call/apply/bind are not Function.prototype's (VB-03 review F1)
      Object.setPrototypeOf(ready, null);
      stub = {
        ready,
        async fetch(request: Request): Promise<Response> {
          record({ op: "fetch", method: request.method, url: request.url });
          if (!isPrime(request)) return transport.fetch(request);
          // the Durable Object's priming answer (R27): status only, nothing at all once synced
          if (mode === "warm" || (mode === "connect" && seenSynced)) return new Response(null, { status: 204 });
          let status = 503;
          try {
            const res = await transport.fetch(request);
            if (Number.isInteger(res.status) && res.status >= 200 && res.status <= 599) status = res.status;
            void res.body?.cancel().catch(() => undefined);
          } catch {
            status = 503;
          }
          return new Response(null, { status });
        },
      };
      stubs.set(name, stub);
    }
    return stub;
  };

  return {
    binding: {
      getByName(name: string): FakeStub {
        names.push(name);
        return stubFor(name);
      },
    },
    names,
    calls,
    setReady(m: FakeReady): void {
      mode = m;
    },
    readyCount: () => calls.filter((c) => c.op === "ready").length,
    idle: () => (polling === undefined ? Promise.resolve() : polling.then(() => undefined, () => undefined)),
  };
}

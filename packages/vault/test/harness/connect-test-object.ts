// SPDX-License-Identifier: BUSL-1.1
/**
 * A test-only Durable Object class with the Connect host's surface (plan C2,
 * C6): `ready()` and `fetch`. The integration and POC pools bind it as
 * `CONNECT_NS` (test/harness/pool.ts) so `connectPort` can be run against a
 * real namespace and a real stub (VB-03 review F1, F5). It stores nothing.
 * Tests steer it through its own RPC method `setReady`. Never deployed.
 */
import { DurableObject } from "cloudflare:workers";

/**
 * `slow`: answers `"cold"` after `SLOW_READY_MS`; `bogus`: answers a value that is neither. There is no
 * never-settling or rejecting mode: either keeps the pool from popping the object's isolated storage.
 */
export type TestReady = "warm" | "cold" | "slow" | "bogus";

export const SLOW_READY_MS = 300;

export class ConnectTestObject extends DurableObject {
  #mode: TestReady = "warm";

  setReady(mode: TestReady): void {
    this.#mode = mode;
  }

  async ready(): Promise<string> {
    if (this.#mode === "slow") return new Promise<string>((resolve) => setTimeout(() => resolve("cold"), SLOW_READY_MS));
    return this.#mode;
  }

  async fetch(request: Request): Promise<Response> {
    return new Response(`test-object ${request.method} ${new URL(request.url).pathname}`);
  }
}

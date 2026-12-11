// SPDX-License-Identifier: BUSL-1.1
/**
 * Test-only Worker for the unit pool (Q5). HarnessDO has no methods but a
 * no-op `alarm()`: tests reach its real SQLite storage with
 * `runInDurableObject` and build store state objects from it. Code under
 * test may arm an alarm (`armStandingAlarm`, the outbox retry); on a test
 * clock in the real past it fires at once, and without a handler that
 * breaks isolated storage. Never deployed.
 */
import { DurableObject } from "cloudflare:workers";

export class HarnessDO extends DurableObject {
  /** Alarms armed by code under test do nothing here. */
  async alarm(): Promise<void> {}
}

export default {
  async fetch(): Promise<Response> {
    return new Response("not found", { status: 404 });
  },
} satisfies ExportedHandler;

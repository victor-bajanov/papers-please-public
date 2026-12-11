// SPDX-License-Identifier: BUSL-1.1
// The event loop turns between tests. The upgrade-script tests are synchronous and block on child
// processes; if no macrotask runs between them, vitest's worker RPC replies (onTaskUpdate) are never
// read and the run fails with `Timeout calling "onTaskUpdate"` once a file passes 60 s under load.
import { describe, expect, it } from "vitest";

describe("event loop between synchronous tests", () => {
  let ran = false;

  it("schedules a macrotask and does not wait for it", () => {
    setImmediate(() => {
      ran = true;
    });
    expect(ran).toBe(false);
  });

  it("sees that macrotask run before the next test starts", () => {
    expect(ran).toBe(true);
  });
});

// SPDX-License-Identifier: BUSL-1.1
// Lets one macrotask run after every test, so vitest's worker RPC replies are read even when a file is
// made only of synchronous tests that block on child processes (test/event-loop.node.test.ts).
import { afterEach } from "vitest";

afterEach(() => new Promise<void>((resolve) => setImmediate(resolve)));

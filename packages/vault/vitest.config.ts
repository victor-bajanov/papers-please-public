// SPDX-License-Identifier: BUSL-1.1
import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";
import { unitPoolOptions } from "./test/harness/pool";

// Unit tests run inside workerd against a trivial test-only Worker
// (test/harness/unit-entry.ts) carrying the test registries (Q41).
export default defineWorkersConfig({
  test: {
    include: ["test/**/*.test.ts"],
    exclude: ["test/**/*.node.test.ts", "**/*.poc.test.ts", "test/integration/**", "**/node_modules/**"],
    poolOptions: { workers: unitPoolOptions() },
  },
});

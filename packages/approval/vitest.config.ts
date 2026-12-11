// SPDX-License-Identifier: BUSL-1.1
import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";
import { POOL_COMPATIBILITY_DATE } from "./test/harness/integration-pool";
import { TEST_SECRETS } from "./test/harness/test-secrets";

// Unit tests run inside workerd against a test-only Worker (test/harness)
// whose HarnessDO gives every store a real SQLite DurableObjectStorage (Q5).
// Storage is isolated per test file by the pool.
export default defineWorkersConfig({
  test: {
    include: ["test/**/*.test.ts"],
    exclude: ["test/**/*.node.test.ts", "**/*.poc.test.ts", "test/integration/**", "**/node_modules/**"],
    // SA-R42: a file's first test can pay the single worker's cold start (over 5 s in a whole-pool run); chain and POC pools use 30 s
    testTimeout: 15_000,
    poolOptions: {
      workers: {
        singleWorker: true,
        wrangler: { configPath: "./test/harness/wrangler.harness.jsonc" },
        miniflare: { compatibilityDate: POOL_COMPATIBILITY_DATE, bindings: { ...TEST_SECRETS } },
      },
    },
  },
});

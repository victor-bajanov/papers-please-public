// SPDX-License-Identifier: BUSL-1.1
import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";
import { POOL_COMPATIBILITY_DATE } from "./test/harness/integration-pool";
import { TEST_SECRETS } from "./test/harness/test-secrets";

// Unit tests run inside workerd against a test-only Worker (test/harness)
// whose HarnessDO gives every store a real SQLite DurableObjectStorage (Q5).
// Every test gets its own fresh object (inUserDo/inTenantDo: newHarnessStub),
// so the pool's per-test storage snapshots (isolatedStorage) add nothing, and
// with files in parallel their pop check raced SQLite files still closing
// ("Isolated storage failed: Expected .sqlite, got …-shm").
// `pnpm test` runs this config in four `--shard` runs, each its own workerd
// process: as one process the whole run made workerd fail to allocate (a V8
// heap abort, or SQLITE_NOMEM), locally and in CI's stand-alone gate
// (2026-12-16), while every part passed alone. Shards keep files parallel.
export default defineWorkersConfig({
  test: {
    include: ["test/**/*.test.ts"],
    exclude: ["test/**/*.node.test.ts", "**/*.poc.test.ts", "test/integration/**", "**/node_modules/**"],
    // SA-R42: a file's first test can pay its worker's cold start (over 5 s in a whole-pool run, over 15 s with
    // every worker compiling at once); 30 s as in the chain and POC pools
    testTimeout: 30_000,
    poolOptions: {
      workers: {
        // Files run in parallel workers; no test shares an object with another.
        // One worker made this run 442 s on a 10-core Mac; parallel, about 30 s (2026-12-11).
        singleWorker: false,
        isolatedStorage: false,
        wrangler: { configPath: "./test/harness/wrangler.harness.jsonc" },
        miniflare: { compatibilityDate: POOL_COMPATIBILITY_DATE, bindings: { ...TEST_SECRETS } },
      },
    },
  },
});

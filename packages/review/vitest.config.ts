// SPDX-License-Identifier: BUSL-1.1
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

/** The deployments' date (plan SB3): the pool's workerd supports it. */
const POOL_COMPATIBILITY_DATE = "2026-11-01";

// Worker tests: the review library runs in workerd, with no compatibility
// flags (G11). Each test passes its own fakes (model, fetch, KV). Node-side
// tests (*.node.test.ts) are in vitest.node.config.ts. One file at a time
// (`maxWorkers: 1`), each in its own runtime (vitest's default `isolate`).
export default defineConfig({
  plugins: [cloudflareTest({ miniflare: { compatibilityDate: POOL_COMPATIBILITY_DATE } })],
  test: {
    include: ["test/**/*.test.ts"],
    exclude: ["test/**/*.node.test.ts", "**/node_modules/**"],
    maxWorkers: 1,
  },
});

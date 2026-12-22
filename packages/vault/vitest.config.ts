// SPDX-License-Identifier: BUSL-1.1
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";
import { unitPoolOptions } from "./test/harness/pool";

// Unit tests run inside workerd against a trivial test-only Worker
// (test/harness/unit-entry.ts) carrying the test registries (Q41).
// One file at a time (`maxWorkers: 1`), each in its own runtime (vitest's
// default `isolate`): module state is shared only within a file, and storage
// is not reset between tests.
export default defineConfig({
  plugins: [cloudflareTest(unitPoolOptions())],
  test: {
    include: ["test/**/*.test.ts"],
    exclude: ["test/**/*.node.test.ts", "**/*.poc.test.ts", "test/integration/**", "**/node_modules/**"],
    maxWorkers: 1,
  },
});

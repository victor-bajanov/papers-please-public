// SPDX-License-Identifier: BUSL-1.1
import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";
import { integrationPoolOptions } from "./test/harness/integration-pool";

// Integration tests: the real entry module (src/entry.ts) in workerd, reached
// by stub caller Workers over real service bindings with props (Q5, Q6).
const name = "approval-integration";
export default defineWorkersConfig({
  test: {
    name,
    include: ["test/integration/**/*.test.ts"],
    poolOptions: { workers: integrationPoolOptions(name) },
  },
});

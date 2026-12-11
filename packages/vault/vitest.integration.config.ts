// SPDX-License-Identifier: BUSL-1.1
import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";
import { integrationPoolOptions } from "./test/harness/pool";

// Integration tests: the real vault entry in workerd with a fake Connect and a
// fake verifier, reached by stub consumer Workers over real service bindings
// with props (Q41).
const name = "vault-integration";
export default defineWorkersConfig({
  test: {
    name,
    include: ["test/integration/**/*.test.ts"],
    poolOptions: { workers: integrationPoolOptions(name) },
  },
});

// SPDX-License-Identifier: BUSL-1.1
import { cloudflareTest, getRunnerName } from "@cloudflare/vitest-plugin";
import type { TestProject } from "vitest/node";
import { defineConfig } from "vitest/config";
import { integrationPoolOptions } from "./test/harness/pool";

// Integration tests: the real vault entry in workerd with a fake Connect and a
// fake verifier, reached by stub consumer Workers over real service bindings
// with props (Q41). The stubs bind to the runner by the name the plugin gives
// it (getRunnerName reads only the project's name). One file at a time
// (`maxWorkers: 1`), each in its own runtime (vitest's default `isolate`):
// module state is shared only within a file, and storage is not reset
// between tests.
const name = "vault-integration";
export default defineConfig({
  plugins: [cloudflareTest(integrationPoolOptions(getRunnerName({ name } as TestProject)))],
  test: {
    name,
    include: ["test/integration/**/*.test.ts"],
    maxWorkers: 1,
  },
});

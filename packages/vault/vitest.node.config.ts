// SPDX-License-Identifier: BUSL-1.1
import { defineConfig } from "vitest/config";

// Node-side tests: static checks (console, no-storage, no-global-fetch, S16, V1).
export default defineConfig({
  test: {
    include: ["test/**/*.node.test.ts", "test/**/static/**/*.poc.test.ts"],
  },
});

// SPDX-License-Identifier: BUSL-1.1
import { defineConfig } from "vitest/config";

// Node-side tests: static checks (P9, I10, SPDX, console), scripts, config files.
export default defineConfig({
  test: {
    include: ["test/**/*.node.test.ts", "test/**/static/**/*.poc.test.ts"],
  },
});

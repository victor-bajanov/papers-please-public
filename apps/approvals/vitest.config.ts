// SPDX-License-Identifier: BUSL-1.1
import { defineConfig } from "vitest/config";

// Node-side tests: the wrangler config, the no-flags build, runtime config and scripts.
export default defineConfig({
  test: {
    include: ["test/**/*.node.test.ts"],
    setupFiles: ["test/support/yield-event-loop.ts"],
    // These tests spawn real scripts in sandboxes; under the parallel pnpm -r test several pass vitest's 5 s default (approvals "paste-check exits 3 on a difference…" 5.2 s, vault "the approvals step delegates…" 5.1 s).
    testTimeout: 30_000,
  },
});

// SPDX-License-Identifier: BUSL-1.1
import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";

/** The pool's bundled workerd supports dates up to 2026-03-10; the deployment keeps 2026-11-01. */
const POOL_COMPATIBILITY_DATE = "2026-03-10";

// Worker tests: src/index.ts runs in workerd; each test passes its own env
// (with or without TOKEN_DIGESTS). Node-side tests are in vitest.node.config.ts.
export default defineWorkersConfig({
  test: {
    include: ["test/**/*.test.ts"],
    exclude: ["test/**/*.node.test.ts", "**/node_modules/**"],
    poolOptions: {
      workers: {
        singleWorker: true,
        miniflare: { compatibilityDate: POOL_COMPATIBILITY_DATE },
      },
    },
  },
});

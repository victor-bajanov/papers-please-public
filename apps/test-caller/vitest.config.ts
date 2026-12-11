// SPDX-License-Identifier: BUSL-1.1
import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";
import { FAKE_PROPS, POOL_COMPATIBILITY_DATE, TEST_CALLER_KEY } from "./test/pool-constants";

// Worker tests: src/index.ts runs in workerd with APPROVALS bound, over a real
// service binding with the Q7 props, to a fake ProviderApi entrypoint
// (test/fake-approvals.mjs) that records every call. FAKE reaches the fake's
// control routes. Node-side tests are in vitest.node.config.ts.
export default defineWorkersConfig({
  test: {
    include: ["test/**/*.test.ts"],
    exclude: ["test/**/*.node.test.ts", "**/node_modules/**"],
    poolOptions: {
      workers: {
        singleWorker: true,
        miniflare: {
          compatibilityDate: POOL_COMPATIBILITY_DATE,
          bindings: { TEST_CALLER_KEY },
          serviceBindings: {
            APPROVALS: { name: "fake-approvals", entrypoint: "ProviderApi", props: { ...FAKE_PROPS } },
            FAKE: "fake-approvals",
          },
          workers: [
            {
              name: "fake-approvals",
              modules: true,
              scriptPath: "./test/fake-approvals.mjs",
              compatibilityDate: POOL_COMPATIBILITY_DATE,
            },
          ],
        },
      },
    },
  },
});

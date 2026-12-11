// SPDX-License-Identifier: BUSL-1.1
import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";
import { FAKE_PROPS, POOL_COMPATIBILITY_DATE, STUB_CONSUMER_KEY } from "./test/pool-constants";

// Worker tests: src/index.ts runs in workerd with APPROVALS and VAULT bound,
// over real service bindings with the Q43 props, to fake ProviderApi and
// ConsumerApi entrypoints (test/fake-chain.mjs) that record every call. FAKE
// reaches the fake's control routes. Node-side tests are in vitest.node.config.ts.
export default defineWorkersConfig({
  test: {
    include: ["test/**/*.test.ts"],
    exclude: ["test/**/*.node.test.ts", "**/node_modules/**"],
    poolOptions: {
      workers: {
        singleWorker: true,
        miniflare: {
          compatibilityDate: POOL_COMPATIBILITY_DATE,
          bindings: { STUB_CONSUMER_KEY },
          serviceBindings: {
            APPROVALS: { name: "fake-chain", entrypoint: "ProviderApi", props: { ...FAKE_PROPS } },
            VAULT: { name: "fake-chain", entrypoint: "ConsumerApi", props: { ...FAKE_PROPS } },
            FAKE: "fake-chain",
          },
          workers: [
            {
              name: "fake-chain",
              modules: true,
              scriptPath: "./test/fake-chain.mjs",
              compatibilityDate: POOL_COMPATIBILITY_DATE,
            },
          ],
        },
      },
    },
  },
});

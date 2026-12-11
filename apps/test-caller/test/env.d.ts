// SPDX-License-Identifier: BUSL-1.1
// Bindings of the test caller's Worker pool (vitest.config.ts).
declare module "cloudflare:test" {
  interface ProvidedEnv {
    APPROVALS: import("@papers-please/contract").ProviderApi;
    TEST_CALLER_KEY: string;
    /** The fake's control routes: GET /calls, POST /reset, POST /answer. */
    FAKE: Fetcher;
  }
}

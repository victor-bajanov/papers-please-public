// SPDX-License-Identifier: BUSL-1.1
// Bindings of the stub consumer's Worker pool (vitest.config.ts).
declare module "cloudflare:test" {
  interface ProvidedEnv {
    APPROVALS: import("@papers-please/contract").ProviderApi;
    VAULT: import("@papers-please/contract").ConsumerApi;
    STUB_CONSUMER_KEY: string;
    /** The fake's control routes: GET /calls, POST /reset, POST /answer. */
    FAKE: Fetcher;
  }
}

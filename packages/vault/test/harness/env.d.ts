// SPDX-License-Identifier: BUSL-1.1
// Bindings every vault test pool carries (test/harness/pool.ts). The
// integration and POC pools also bind CONNECT, VERIFIER, the STUB_CONSUMER*
// Workers and the SPY_KV/SPY_R2 stores; their types are declared with the
// integration tests (P3-08). The phase 4b device vars, which only those two
// pools carry, are declared here as optional.
// The plugin types `env` (cloudflare:test, cloudflare:workers) as `Cloudflare.Env`.
declare namespace Cloudflare {
  interface Env {
    DEPLOYMENT_NAME: string;
    CONSUMERS: string;
    SCOPES: string;
    ISOLATION_POLICY: string;
    OP_TOKEN_A: string;
    OP_TOKEN_B: string;
    /** Phase 4b (P4B-08): carried by the integration and POC pools only; absent in the unit pool (D45). */
    DEVICE_RELEASE?: string;
    DEVICE_SCOPES?: string;
    PP_RELEASE_KEY_ACME?: string;
  }
}

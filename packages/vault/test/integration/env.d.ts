// SPDX-License-Identifier: BUSL-1.1
// Extra bindings of the integration and POC pools' runner (test/harness/pool.ts):
// the fakes it points back to, the stub consumers and the S8 spy stores.
// The plugin types `env` (cloudflare:test, cloudflare:workers) as `Cloudflare.Env`.
declare namespace Cloudflare {
  interface Env {
    CONNECT: Fetcher;
    VERIFIER: Fetcher;
    /** Stub consumers: `POST /call { method, args }` → `{ ok, value | error }`. */
    STUB_CONSUMER: Fetcher;
    STUB_CONSUMER_B: Fetcher;
    STUB_CONSUMER_BETA: Fetcher;
    STUB_CONSUMER_MISMATCH: Fetcher;
    STUB_CONSUMER_GHOST: Fetcher;
    STUB_CONSUMER_OLD: Fetcher;
    SPY_KV: KVNamespace;
    SPY_R2: R2Bucket;
  }
}

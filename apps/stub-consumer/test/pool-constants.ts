// SPDX-License-Identifier: BUSL-1.1
/** Fixed values shared by vitest.config.ts and the Worker tests. */

/** The pool's bundled workerd supports dates up to 2026-03-10; the deployment keeps 2026-11-01. */
export const POOL_COMPATIBILITY_DATE = "2026-03-10";

/** The per-run bearer key in tests (the harness sets a fresh one per run). Not a deployment value. */
export const STUB_CONSUMER_KEY = "5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed";

/** Q43: the props both real bindings carry. */
export const FAKE_PROPS = {
  contract: 1,
  deployment: "vault-stub-consumer-dev",
  provider: "stub-consumer",
  tenant: "your-tenant-dev",
} as const;

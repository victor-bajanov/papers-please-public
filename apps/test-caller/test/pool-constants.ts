// SPDX-License-Identifier: BUSL-1.1
/** Fixed values shared by vitest.config.ts and the Worker tests. */

/** The deployment's date (plan SB3): the pool's workerd supports it. */
export const POOL_COMPATIBILITY_DATE = "2026-11-01";

/** The per-run bearer key in tests (the harness sets a fresh one per run). */
export const TEST_CALLER_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/** Q7: the props the real binding carries. */
export const FAKE_PROPS = {
  contract: 1,
  deployment: "approvals-test-caller-dev",
  provider: "test-caller",
  tenant: "your-tenant-dev",
} as const;

// SPDX-License-Identifier: BUSL-1.1
// Bindings of the unit pool's harness Worker (wrangler.harness.jsonc plus the
// test secrets in vitest.config.ts). Integration and POC bindings are in
// test/integration/env.d.ts.
declare module "cloudflare:test" {
  interface ProvidedEnv {
    HARNESS_DO: DurableObjectNamespace<import("./harness-worker").HarnessDO>;
    SITE_RATE_LIMIT: RateLimit;
    DEPLOYMENT_NAME: string;
    ALLOW_PII_IN_LOGS: string;
    APPROVAL_RETENTION_DAYS: string;
    VAPID_SUBJECT: string;
    VAPID_PUBLIC_KEY: string;
    VAPID_PRIVATE_KEY: string;
    APPROVAL_STATE_KEY: string;
    TENANTS: string;
    PROVIDERS: string;
    VERIFIERS: string;
    /** acme only: the release-signature.json test server key (P4B-03). */
    DEVICE_SERVER_KEYS: string;
  }
}

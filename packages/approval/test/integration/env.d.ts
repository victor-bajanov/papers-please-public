// SPDX-License-Identifier: BUSL-1.1
// Extra bindings of the integration and POC pools' main Worker
// (wrangler.integration.jsonc plus the stub callers of Q6 and the stub vaults of Q41). The shared vars
// and test secrets are declared in test/harness/env.d.ts; the declarations
// merge, so HARNESS_DO is typed here too but exists only in the unit pool.
declare module "cloudflare:test" {
  interface ProvidedEnv {
    USER_DO: DurableObjectNamespace;
    TENANT_DO: DurableObjectNamespace;
    /** Stub callers: `POST /call { method, args }` → `{ ok, value | error }`. */
    STUB_GMAIL: Fetcher;
    STUB_XERO: Fetcher;
    STUB_BETA: Fetcher;
    STUB_MISMATCH: Fetcher;
    STUB_UNREGISTERED: Fetcher;
    STUB_OLDCONTRACT: Fetcher;
    STUB_BROWSER: Fetcher;
    /** Stub vaults (Q41): `POST /verify { args }` → GrantVerifierApi.verifyForRelease; `POST /call { method, args }`. */
    STUB_VAULT: Fetcher;
    STUB_VAULT_BETA: Fetcher;
    STUB_VAULT_GHOST: Fetcher;
    STUB_VAULT_OLD: Fetcher;
  }
}

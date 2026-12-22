// SPDX-License-Identifier: BUSL-1.1
/**
 * Shared pool options for the integration and POC configs (Q5, Q6, Q41): the
 * real entry module from test/integration/wrangler.integration.jsonc, the
 * test secrets, the stub caller Workers bound to its ProviderApi entrypoint
 * and the stub vault Workers bound to its GrantVerifierApi entrypoint, each
 * with fixed `props`.
 *
 * The pool names its single runner Worker `vitest-pool-workers-runner-<project
 * name>` (pool-workers 0.12.21, `getRunnerName`); that runner is the approvals
 * Worker under test, so each stub binds to it by that name. P1-13's first
 * integration test proves `ctx.props` arrives; if it does not, it escalates.
 */
import { TEST_SECRETS } from "./test-secrets";

/** The pool's bundled workerd supports dates up to 2026-03-10 (Q1); deployments keep 2026-11-01. */
export const POOL_COMPATIBILITY_DATE = "2026-03-10";

const STUB_SCRIPT = "./test/integration/stub-caller.mjs";
const STUB_VAULT_SCRIPT = "./test/integration/stub-vault.mjs";
/** Script review (SR-D25, card S3): the stub review Worker the main Worker's REVIEW binding names (wrangler.integration.jsonc). */
const STUB_REVIEW_SCRIPT = "./test/integration/stub-review.mjs";

/** Q6: the stub callers, by binding name on the main Worker. */
export const STUB_CALLERS = {
  STUB_GMAIL: { worker: "stub-gmail", props: { contract: 1, deployment: "gmail-test", provider: "gmail", tenant: "acme" } },
  STUB_XERO: { worker: "stub-xero", props: { contract: 1, deployment: "xero-test", provider: "xero", tenant: "acme" } },
  STUB_BETA: { worker: "stub-beta", props: { contract: 1, deployment: "beta-mail", provider: "gmail", tenant: "beta" } },
  STUB_MISMATCH: { worker: "stub-mismatch", props: { contract: 1, deployment: "gmail-test", provider: "gmail", tenant: "beta" } },
  STUB_UNREGISTERED: { worker: "stub-unregistered", props: { contract: 1, deployment: "ghost-test", provider: "gmail", tenant: "acme" } },
  STUB_OLDCONTRACT: { worker: "stub-oldcontract", props: { contract: 0, deployment: "gmail-test", provider: "gmail", tenant: "acme" } },
  /** A release-capable consumer (P3-03): the caller whose grants the stub vaults verify. */
  STUB_BROWSER: { worker: "stub-browser", props: { contract: 1, deployment: "browser-test", provider: "browser", tenant: "acme" } },
} as const;

/** Q41 item 3: the stub vaults, by binding name on the main Worker (`VerifierProps`). */
export const STUB_VAULTS = {
  STUB_VAULT: { worker: "stub-vault", props: { contract: 2, deployment: "vault-test" } },
  STUB_VAULT_BETA: { worker: "stub-vault-beta", props: { contract: 2, deployment: "vault-beta" } },
  STUB_VAULT_GHOST: { worker: "stub-vault-ghost", props: { contract: 2, deployment: "vault-ghost" } },
  STUB_VAULT_OLD: { worker: "stub-vault-old", props: { contract: 0, deployment: "vault-test" } },
  /** A signing vault (pp ssh-agent SB21): the vault's own props, contract 3. */
  STUB_VAULT_SIGN: { worker: "stub-vault-sign", props: { contract: 3, deployment: "vault-test" } },
} as const;

export function runnerName(projectName: string): string {
  return `vitest-pool-workers-runner-${projectName.replace(/[^a-z0-9-]/gi, "_")}`;
}

export function integrationPoolOptions(projectName: string) {
  const main = runnerName(projectName);
  return {
    singleWorker: true,
    wrangler: { configPath: "./test/integration/wrangler.integration.jsonc" },
    miniflare: {
      compatibilityDate: POOL_COMPATIBILITY_DATE,
      bindings: { ...TEST_SECRETS },
      serviceBindings: Object.fromEntries([...Object.entries(STUB_CALLERS), ...Object.entries(STUB_VAULTS)].map(([binding, s]) => [binding, s.worker])),
      workers: [
        ...Object.values(STUB_CALLERS).map((s) => ({
          name: s.worker,
          modules: true,
          scriptPath: STUB_SCRIPT,
          compatibilityDate: POOL_COMPATIBILITY_DATE,
          serviceBindings: { APPROVALS: { name: main, entrypoint: "ProviderApi", props: { ...s.props } } },
        })),
        ...Object.values(STUB_VAULTS).map((s) => ({
          name: s.worker,
          modules: true,
          scriptPath: STUB_VAULT_SCRIPT,
          compatibilityDate: POOL_COMPATIBILITY_DATE,
          serviceBindings: { VERIFIER: { name: main, entrypoint: "GrantVerifierApi", props: { ...s.props } } },
        })),
        { name: "stub-review", modules: true, scriptPath: STUB_REVIEW_SCRIPT, compatibilityDate: POOL_COMPATIBILITY_DATE },
      ],
    },
  };
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * Pool options for packages/vault's workerd test configs (plan Q41).
 *
 * - Unit pool (vitest.config.ts): test/harness/wrangler.unit.jsonc, whose
 *   main is the trivial unit entry, plus the test registries and slot tokens.
 * - Integration and POC pools: test/harness/wrangler.integration.jsonc, whose
 *   main (integration-entry.ts, P3-08) is the real vault entry plus the
 *   test-only `FakeConnect` and `FakeVerifier` entrypoints in the same isolate
 *   (`singleWorker`, so tests control them through module state). The
 *   runner's CONNECT and VERIFIER are service bindings back to those named
 *   entrypoints; VERIFIER carries the props a real approvals Worker would get.
 *   Stub consumer Workers (stub-consumer.mjs, P3-08) are bound to the runner's
 *   ConsumerApi with fixed `props` (the P1 Q6 pattern). SPY_KV and SPY_R2 are
 *   spy stores for S8: the vault Worker must never write to them.
 * - Phase 4b (P4B-08): the integration and POC pools also carry
 *   `DEVICE_RELEASE` and `DEVICE_SCOPES` for tenant acme (host
 *   `approve.acme.example`, alice's approver) and `PP_RELEASE_KEY_ACME`, the
 *   test server key of clients/pp/testdata/release-signature.json ("TEST KEY
 *   — never enrol"). The unit pool carries none of them (D45: absent vars).
 *
 * Everything here is public test data, never a deployment value. The slot
 * tokens are fake Connect tokens; only the fake Connect accepts them.
 */

/** The pool's bundled workerd supports dates up to 2026-03-10 (P1 Q1); deployments keep 2026-11-01. */
export const POOL_COMPATIBILITY_DATE = "2026-03-10";

const ENDPOINT = "https://connect.internal";

/** Fake vault (Connect vault) ids, one per test user: `^[a-z0-9]{26}$`. */
export const TEST_NAMESPACES = {
  alice: "pptestvaultalice0000000000",
  bob: "pptestvaultbob000000000000",
} as const;

/**
 * The approvals Worker's `approverRef` of each test user (P3-14): what each
 * `SCOPES` entry pins. Fixed test values; the fake verifier does not derive them.
 */
export const TEST_APPROVER_REFS = {
  alice: "a11ce000000000000000000000000001",
  bob: "b0b00000000000000000000000000002",
} as const;

/** Q31 registries of the test vault Worker (deployment "vault-test"). */
export const TEST_VARS = {
  DEPLOYMENT_NAME: "vault-test",
  CONSUMERS: JSON.stringify({
    "browser-test": { tenant: "acme", provider: "browser" },
    "browser-beta": { tenant: "beta", provider: "browser" },
  }),
  SCOPES: JSON.stringify({
    "browser-test": {
      "alice@example.com": { slot: "a", adapter: "onepassword-connect", user: "alice", approverRef: TEST_APPROVER_REFS.alice, container: { endpoint: ENDPOINT, namespace: TEST_NAMESPACES.alice } },
      "bob@example.com": { slot: "b", adapter: "onepassword-connect", user: "bob", approverRef: TEST_APPROVER_REFS.bob, container: { endpoint: ENDPOINT, namespace: TEST_NAMESPACES.bob } },
    },
  }),
  ISOLATION_POLICY: "{}",
} as const;

/** Test-only slot tokens (`OP_TOKEN_<SLOT>`) for the fake Connect. Public test data. */
export const TEST_SECRETS = {
  OP_TOKEN_A: "pp-test-fake-connect-token-slot-a-not-a-secret",
  OP_TOKEN_B: "pp-test-fake-connect-token-slot-b-not-a-secret",
} as const;

/** The host the integration and POC pools serve `POST /device/v1/release` on (tenant acme). */
export const TEST_DEVICE_HOST = "approve.acme.example";

/**
 * The test release key: release-signature.json's test server key as the JWK
 * a `PP_RELEASE_KEY_*` secret holds (D20). Public test data, never a
 * deployment value. Spelled out here (pool.ts runs in Node, where the vector
 * file is not imported); test/device/vectors.test.ts and the integration
 * suite check it against the vector file.
 */
export const TEST_RELEASE_KEY = {
  serverKeyId: "pps_PxDiCqUOOjoNgfsTI7ypO6QhPDWUk5Pt2EiOhWUUOmY",
  jwk: {
    kty: "EC",
    crv: "P-256",
    x: "s0nziEETMK6MPURzFYO5pgUrE3FDAdsXE5LeK3H4L2E",
    y: "GqIcM-HDuu5Fg1vzHmHQ2Pa2uXdId9T1_g7gtg_zSLY",
    d: "CWIZyDC2WWEc1Dg_0d0LHE_fhC-SFtj7zYfAUap1b24",
  },
} as const;

/** Phase 4b device vars of the integration and POC pools. */
export const TEST_DEVICE_VARS = {
  DEVICE_RELEASE: JSON.stringify({ acme: { host: TEST_DEVICE_HOST, keySecret: "PP_RELEASE_KEY_ACME", serverKeyId: TEST_RELEASE_KEY.serverKeyId } }),
  DEVICE_SCOPES: JSON.stringify({
    acme: {
      [TEST_APPROVER_REFS.alice]: { slot: "a", adapter: "onepassword-connect", user: "alice", container: { endpoint: ENDPOINT, namespace: TEST_NAMESPACES.alice } },
    },
  }),
  PP_RELEASE_KEY_ACME: JSON.stringify(TEST_RELEASE_KEY.jwk),
} as const;

/** Props the runner's VERIFIER binding carries into the fake verifier (VerifierProps). */
export const VERIFIER_PROPS = { contract: 2, deployment: "vault-test" } as const;

/** Stub consumers, by binding name on the runner. */
export const STUB_CONSUMERS = {
  STUB_CONSUMER: { worker: "stub-consumer", props: { contract: 1, deployment: "browser-test", provider: "browser", tenant: "acme" } },
  /** Same deployment as STUB_CONSUMER; tests use it with a second principal. */
  STUB_CONSUMER_B: { worker: "stub-consumer-b", props: { contract: 1, deployment: "browser-test", provider: "browser", tenant: "acme" } },
  STUB_CONSUMER_BETA: { worker: "stub-consumer-beta", props: { contract: 1, deployment: "browser-beta", provider: "browser", tenant: "beta" } },
  STUB_CONSUMER_MISMATCH: { worker: "stub-consumer-mismatch", props: { contract: 1, deployment: "browser-test", provider: "browser", tenant: "beta" } },
  STUB_CONSUMER_GHOST: { worker: "stub-consumer-ghost", props: { contract: 1, deployment: "ghost-consumer", provider: "browser", tenant: "acme" } },
  STUB_CONSUMER_OLD: { worker: "stub-consumer-old", props: { contract: 0, deployment: "browser-test", provider: "browser", tenant: "acme" } },
} as const;

const STUB_SCRIPT = "./test/harness/stub-consumer.mjs";

/** The pool names its runner `vitest-pool-workers-runner-<project name>` (pool-workers 0.12.21). */
export function runnerName(projectName: string): string {
  return `vitest-pool-workers-runner-${projectName.replace(/[^a-z0-9-]/gi, "_")}`;
}

export function unitPoolOptions() {
  return {
    singleWorker: true,
    wrangler: { configPath: "./test/harness/wrangler.unit.jsonc" },
    miniflare: { compatibilityDate: POOL_COMPATIBILITY_DATE, bindings: { ...TEST_VARS, ...TEST_SECRETS } },
  };
}

export function integrationPoolOptions(projectName: string) {
  const main = runnerName(projectName);
  return {
    singleWorker: true,
    wrangler: { configPath: "./test/harness/wrangler.integration.jsonc" },
    miniflare: {
      compatibilityDate: POOL_COMPATIBILITY_DATE,
      bindings: { ...TEST_VARS, ...TEST_SECRETS, ...TEST_DEVICE_VARS },
      kvNamespaces: ["SPY_KV"],
      // a real namespace for the Connect port's runtime checks (VB-03 review F1, F5); test config only
      durableObjects: { CONNECT_NS: "ConnectTestObject" },
      r2Buckets: ["SPY_R2"],
      serviceBindings: {
        CONNECT: { name: main, entrypoint: "FakeConnect" },
        VERIFIER: { name: main, entrypoint: "FakeVerifier", props: { ...VERIFIER_PROPS } },
        ...Object.fromEntries(Object.entries(STUB_CONSUMERS).map(([binding, s]) => [binding, s.worker])),
      },
      workers: Object.values(STUB_CONSUMERS).map((s) => ({
        name: s.worker,
        modules: true,
        scriptPath: STUB_SCRIPT,
        compatibilityDate: POOL_COMPATIBILITY_DATE,
        serviceBindings: { VAULT: { name: main, entrypoint: "ConsumerApi", props: { ...s.props } } },
      })),
    },
  };
}

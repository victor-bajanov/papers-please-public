// SPDX-License-Identifier: BUSL-1.1
/**
 * Runner of the integration and POC pools (Q41): the real vault entry (its
 * 404 default handler and `ConsumerApi`), plus two test-only entrypoints in
 * the same isolate that the runner's own bindings point back to:
 * - `FakeConnect`: the P3-07 fake Connect server, seeded for the test users
 *   alice and bob (test/integration/seed.ts) and accepting the test slot
 *   tokens for their own vaults only (`CONNECT`);
 * - `FakeVerifier`: a controllable `GrantVerifierApi` (`VERIFIER`, with props);
 * - `ConnectTestObject`: a test-only Durable Object class bound as
 *   `CONNECT_NS`, so the Connect port can be checked against a real namespace.
 * Tests control both through module state (`fakeConnect()`, `fakeVerifier`).
 * Never deployed.
 */
import { WorkerEntrypoint } from "cloudflare:workers";
import { createFakeConnect, tokenDigest, type FakeConnect as FakeConnectServer } from "../../src/adapters/onepassword-connect/fake/index";
import { testSeed } from "../integration/seed";
import { TEST_NAMESPACES, TEST_SECRETS } from "./pool";

export { ConsumerApi, default } from "../../src/entry";
export { FakeVerifier, fakeVerifier } from "./fake-verifier";
export { ConnectTestObject } from "./connect-test-object";

let server: Promise<FakeConnectServer> | undefined;

async function build(): Promise<FakeConnectServer> {
  const fake = createFakeConnect({
    tokenDigests: {
      [await tokenDigest(TEST_SECRETS.OP_TOKEN_A)]: [TEST_NAMESPACES.alice],
      [await tokenDigest(TEST_SECRETS.OP_TOKEN_B)]: [TEST_NAMESPACES.bob],
    },
  });
  for (const [namespace, entries] of testSeed()) fake.control.seed({ endpoint: "https://connect.internal", namespace }, entries);
  return fake;
}

/** The current fake Connect server (seeded; records every request and body). */
export function fakeConnect(): Promise<FakeConnectServer> {
  server ??= build();
  return server;
}

/** Replaces the fake Connect server with a freshly seeded one. */
export function resetFakeConnect(): Promise<FakeConnectServer> {
  server = build();
  return server;
}

export class FakeConnect extends WorkerEntrypoint {
  async fetch(request: Request): Promise<Response> {
    return (await fakeConnect()).fetch(request);
  }
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * The chain suite's topology (plan P3-11, Q41 item 4): names, props and test
 * registries shared by `vitest.chain.config.ts` (Node) and the tests
 * (workerd). It imports nothing, so both sides can load it.
 *
 *   runner (approvals entry: ProviderApi, GrantVerifierApi, the site)
 *     ↑ APPROVALS (ProviderApi, CONSUMER_PROPS)
 *   stub-consumer-chain ──VAULT (ConsumerApi, CONSUMER_PROPS)──▶ vault-chain
 *   vault-chain ──VERIFIER (GrantVerifierApi, VERIFIER_PROPS)──▶ runner
 *   vault-chain ──CONNECT──▶ connect-tap-chain ──FAKE──▶ fake-connect-chain
 *   pp device (pp-chain.spec.ts, in the runner) ──CHAIN_VAULT──▶ vault-chain's
 *     default fetch (`POST /device/v1/release`, P4B-15); its other six
 *     targets go to the runner's own fetch (SELF)
 *
 * Every Worker in the chain names a tail Worker (`TAILS`, one instance of
 * `tail.mjs` per group), which keeps, per invocation, the console lines and
 * uncaught exceptions the runtime reports for that Worker. Miniflare leaves
 * `scriptName` unset on a tail event, so attribution is by which tail
 * received it; the groups are the consumers, the vault Workers, the fake
 * Connect, the tap and the down verifier.
 *
 * The refusal topologies reuse the same bundles:
 *   - stub-consumer-ghost: CONSUMER_PROPS with an unregistered deployment
 *     (the consumer → vault hop reads props, not arguments);
 *   - stub-consumer-via-ghost → vault-chain-ghost, whose VERIFIER props name
 *     a deployment absent from VERIFIERS (the vault → approvals hop reads
 *     props);
 *   - stub-consumer-via-down → vault-chain-down, whose VERIFIER is a Worker
 *     that always throws (the verifier is down);
 *   - stub-consumer-via-repinned → vault-chain-repinned: the same vault with
 *     `SCOPES` after an operator re-pinned the RELINK principal to the user
 *     it was relinked to (P3-14).
 *
 * The approver pin (P3-14): every `SCOPES` entry names the `approverRef` of
 * the user it was provisioned for, and a release is refused unless the
 * principal is linked to exactly that user. `SCOPES` is fixed when the
 * Workers start, while users are made per test, so the chain's users have
 * fixed ids (`USER_IDS`, which `linkedThroughChain` in support.ts passes to
 * `enrol` as its `fixedUserId`; storage is reset
 * between tests) and `APPROVER_REFS` holds their pins, checked against
 * `approverRefOf` by the suite.
 *
 * Everything here is public test data. The two slot tokens are fake Connect
 * tokens: only the chain's fake Connect accepts them, by digest.
 */

/** The dev fake Connect's fixed seed (packages/vault/src/adapters/onepassword-connect/fake/seed.ts, Q36). */
export const SEED = {
  vaultId: "ppdevreleasecheck000000000",
  itemId: "ppdevitem00000000000000001",
  version: "1",
  label: "Release check (test credential)",
  host: "release-check.example.com",
  fieldName: "password",
  /** The seeded test value: what an approved release must return, and what no log line may contain. */
  value: "papers-please-dev-test-secret-0001",
} as const;

/** A second fake vault for the other principal; the dev seed has no items in it. */
export const OTHER_VAULT_ID = "ppchainothervault000000000";

export const ALICE = "chain-alice@example.com";
export const BOB = "chain-bob@example.com";
/** A principal first linked to alice's user, then relinked to another user (P3-14). */
export const RELINK = "chain-relink@example.com";

/** Fixed userIds of the chain's users (22 base64url characters), so `SCOPES` can pin them. */
export const USER_IDS = {
  alice: "ChainAliceUser00000000",
  bob: "ChainBobUser0000000000",
  relinked: "ChainRelinkedUser00000",
} as const;

/** `approverRefOf("acme", USER_IDS[x])`, precomputed (topology imports nothing); the suite checks each. */
export const APPROVER_REFS = {
  alice: "86b424ede16194db6d34a7958defe7bd",
  bob: "3a5e662336976392d88597a41ab24685",
  relinked: "6b24b57f95cfd135639ea01fd328e112",
} as const;

/** Test-only fake Connect tokens, `OP_TOKEN_<SLOT>` (public test data, not secrets). */
export const SLOT_TOKENS = {
  OP_TOKEN_U1: "pp-chain-fake-connect-token-slot-u1-not-a-secret",
  OP_TOKEN_U2: "pp-chain-fake-connect-token-slot-u2-not-a-secret",
} as const;

export const CONNECT_ENDPOINT = "https://connect.internal";

/** The consumer's binding props on both of its bindings (APPROVALS and VAULT): the registered `browser-test`. */
export const CONSUMER_PROPS = { contract: 1, deployment: "browser-test", provider: "browser", tenant: "acme" } as const;
/** An unregistered consumer: the vault's CONSUMERS has no `ghost-consumer`. */
export const GHOST_CONSUMER_PROPS = { contract: 1, deployment: "ghost-consumer", provider: "browser", tenant: "acme" } as const;
/** The vault Worker's VERIFIER props: `vault-test` is in the approvals Worker's VERIFIERS for acme; contract 3, as the signing vault deploys (pp ssh-agent SB21). */
export const VERIFIER_PROPS = { contract: 3, deployment: "vault-test" } as const;
/** A vault Worker whose VERIFIER props name a deployment the approvals Worker does not know. */
export const GHOST_VERIFIER_PROPS = { contract: 2, deployment: "vault-ghost" } as const;

/** The vault Worker's test registries (Q31); deployment `vault-test`. */
export const VAULT_VARS = {
  DEPLOYMENT_NAME: "vault-test",
  CONSUMERS: JSON.stringify({ "browser-test": { tenant: "acme", provider: "browser" } }),
  SCOPES: JSON.stringify({
    "browser-test": {
      [ALICE]: { slot: "u1", adapter: "onepassword-connect", user: "alice", approverRef: APPROVER_REFS.alice, container: { endpoint: CONNECT_ENDPOINT, namespace: SEED.vaultId } },
      [BOB]: { slot: "u2", adapter: "onepassword-connect", user: "bob", approverRef: APPROVER_REFS.bob, container: { endpoint: CONNECT_ENDPOINT, namespace: OTHER_VAULT_ID } },
      // provisioned for alice: her vault, her pin
      [RELINK]: { slot: "u1", adapter: "onepassword-connect", user: "alice", approverRef: APPROVER_REFS.alice, container: { endpoint: CONNECT_ENDPOINT, namespace: SEED.vaultId } },
    },
  }),
  ISOLATION_POLICY: "{}",
} as const;

/**
 * `SCOPES` after the operator's handover of RELINK to the relinked user
 * (P3-14): that one entry, now pinning the new user. In this test topology
 * the new user is given the seeded vault so the release can be observed.
 */
export const REPINNED_SCOPES = JSON.stringify({
  "browser-test": {
    [RELINK]: { slot: "u1", adapter: "onepassword-connect", user: "relinked", approverRef: APPROVER_REFS.relinked, container: { endpoint: CONNECT_ENDPOINT, namespace: SEED.vaultId } },
  },
});

/**
 * Phase 4b (P4B-15): the device release of tenant acme. `vault-chain` serves
 * `POST /device/v1/release` on acme's host with the test release key of
 * clients/pp/testdata/release-signature.json ("TEST KEY — never enrol",
 * spelled out here because this file imports nothing; the suite checks it
 * against the vector), and `DEVICE_SCOPES` pins alice's approver to her
 * slot and the seeded vault (D28). The approvals Worker holds the same
 * key's public point in `DEVICE_SERVER_KEYS` (D20).
 */
export const ACME_DEVICE_HOST = "approve-acme.example.test";
export const PP_RELEASE_KEY = {
  serverKey: "BLNJ84hBEzCujD1EcxWDuaYFKxNxQwHbFxOS3itx-C9hGqIcM-HDuu5Fg1vzHmHQ2Pa2uXdId9T1_g7gtg_zSLY",
  serverKeyId: "pps_PxDiCqUOOjoNgfsTI7ypO6QhPDWUk5Pt2EiOhWUUOmY",
  jwk: {
    kty: "EC",
    crv: "P-256",
    x: "s0nziEETMK6MPURzFYO5pgUrE3FDAdsXE5LeK3H4L2E",
    y: "GqIcM-HDuu5Fg1vzHmHQ2Pa2uXdId9T1_g7gtg_zSLY",
    d: "CWIZyDC2WWEc1Dg_0d0LHE_fhC-SFtj7zYfAUap1b24",
  },
} as const;

/** The vault-chain Worker's device vars and its release key secret. */
export const VAULT_DEVICE_VARS = {
  DEVICE_RELEASE: JSON.stringify({ acme: { host: ACME_DEVICE_HOST, keySecret: "PP_RELEASE_KEY_ACME", serverKeyId: PP_RELEASE_KEY.serverKeyId } }),
  DEVICE_SCOPES: JSON.stringify({
    acme: { [APPROVER_REFS.alice]: { slot: "u1", adapter: "onepassword-connect", user: "alice", container: { endpoint: CONNECT_ENDPOINT, namespace: SEED.vaultId } } },
  }),
  PP_RELEASE_KEY_ACME: JSON.stringify(PP_RELEASE_KEY.jwk),
} as const;

/**
 * pp ssh-agent build P9: the signing keys the chain's fake Connect holds in
 * alice's vault (`SEED.vaultId`, the namespace of her `DEVICE_SCOPES`
 * entry), next to the dev seed, as Connect returns them
 * (`test/chain/support/fake-connect-ssh.ts`). Public test keys only:
 *
 * - `ed25519`: a 1Password SSH Key item holding the Ed25519 key whose seed
 *   is 32 bytes of `edSeedByte` (test/support/ssh-sign.ts `SIGNING_SEED`, the
 *   key of every `loginWire`), as PKCS#8 v2 with its `.pub` line;
 * - `hybrid`: a D9 item holding OpenSSH's published `ssh-mldsa44-ed25519`
 *   test key (packages/vault/test/fixtures/openssh, see NOTICE there).
 *
 * The chain's vault runs without `webcrypto_modern_algorithms` (D20, SB1a),
 * so only the Ed25519 item can sign here; the hybrid key is signed in the
 * vault's own suites.
 */
export const CHAIN_SSH = {
  ed25519: { itemId: "ppchainsshed25519item00001", version: 2, title: "Chain SSH key (test)" },
  hybrid: { itemId: "ppchainsshhybriditem000001", version: 1, title: "Chain hybrid SSH key (test)" },
  edSeedByte: 7,
  /** The hybrid key's files, relative to the repository root. */
  hybridKeyFile: "packages/vault/test/fixtures/openssh/mldsa44-ed25519",
  hybridPubFile: "packages/vault/test/fixtures/openssh/mldsa44-ed25519.pub",
} as const;

/** The approvals Worker's `DEVICE_SERVER_KEYS`: acme serves pp, beta does not (D21, D53). */
export const APPROVALS_DEVICE_SERVER_KEYS = JSON.stringify({ acme: { serverKey: PP_RELEASE_KEY.serverKey, serverKeyId: PP_RELEASE_KEY.serverKeyId } });

/** Worker names of the aux Workers. */
export const WORKERS = {
  vault: "vault-chain",
  vaultGhost: "vault-chain-ghost",
  vaultDown: "vault-chain-down",
  vaultRepinned: "vault-chain-repinned",
  fakeConnect: "fake-connect-chain",
  tap: "connect-tap-chain",
  verifierDown: "verifier-down-chain",
  /** P4B-15: vault-chain's twin (same device vars) whose VERIFIER is verifier-slow-chain. */
  vaultSlow: "vault-chain-slow",
  /** P4B-15: forwards verifyDeviceRelease to the runner's real GrantVerifierApi, then answers after the vault's bound. */
  verifierSlow: "verifier-slow-chain",
  consumer: "stub-consumer-chain",
  consumerGhost: "stub-consumer-ghost",
  consumerViaGhost: "stub-consumer-via-ghost",
  consumerViaDown: "stub-consumer-via-down",
  consumerViaRepinned: "stub-consumer-via-repinned",
} as const;

/** One tail Worker per group of chain Workers (see above). */
export const TAILS = {
  consumers: "tail-consumers-chain",
  vaults: "tail-vaults-chain",
  fakeConnect: "tail-fake-connect-chain",
  tap: "tail-tap-chain",
  verifier: "tail-verifier-chain",
} as const;

/** The audit `deployment` of each vault Worker, so their AUDIT lines are told apart in one tail. */
export const VAULT_DEPLOYMENTS = {
  [WORKERS.vault]: "vault-test",
  [WORKERS.vaultGhost]: "vault-test-ghost",
  [WORKERS.vaultDown]: "vault-test-down",
  [WORKERS.vaultRepinned]: "vault-test-repinned",
  [WORKERS.vaultSlow]: "vault-test-slow",
} as const;

/** The runner's bindings to the aux Workers (declared in test/chain/env.d.ts). */
export const RUNNER_BINDINGS = {
  CHAIN_CONSUMER: WORKERS.consumer,
  CHAIN_CONSUMER_GHOST: WORKERS.consumerGhost,
  CHAIN_CONSUMER_VIA_GHOST: WORKERS.consumerViaGhost,
  CHAIN_CONSUMER_VIA_DOWN: WORKERS.consumerViaDown,
  CHAIN_CONSUMER_VIA_REPINNED: WORKERS.consumerViaRepinned,
  CHAIN_TAP: WORKERS.tap,
  /** P4B-15: the vault Worker's default `fetch`, where the edge sends `POST /device/v1/release` (D2). */
  CHAIN_VAULT: WORKERS.vault,
  /** P4B-15: the slow-verifier vault's default `fetch` (an answer lost after the burn, D27). */
  CHAIN_VAULT_SLOW: WORKERS.vaultSlow,
  CHAIN_TAIL_CONSUMERS: TAILS.consumers,
  CHAIN_TAIL_VAULTS: TAILS.vaults,
  CHAIN_TAIL_FAKE_CONNECT: TAILS.fakeConnect,
  CHAIN_TAIL_TAP: TAILS.tap,
  CHAIN_TAIL_VERIFIER: TAILS.verifier,
} as const;

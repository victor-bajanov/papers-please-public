// SPDX-License-Identifier: BUSL-1.1
// Extra bindings of the chain pool's runner (vitest.chain.config.ts, test/chain/topology.ts),
// on top of the integration pool's (test/integration/env.d.ts). The declarations merge.
declare module "cloudflare:test" {
  interface ProvidedEnv {
    /** The stub consumer (`browser-test` props on both bindings): `POST /call` → ProviderApi, `POST /vault` → ConsumerApi. */
    CHAIN_CONSUMER: Fetcher;
    /** The stub consumer with an unregistered deployment in its props. */
    CHAIN_CONSUMER_GHOST: Fetcher;
    /** The stub consumer bound to a vault Worker whose VERIFIER props name an unknown verifier. */
    CHAIN_CONSUMER_VIA_GHOST: Fetcher;
    /** The stub consumer bound to a vault Worker whose verifier is down. */
    CHAIN_CONSUMER_VIA_DOWN: Fetcher;
    /** The stub consumer bound to a vault Worker whose SCOPES re-pin RELINK to the user it was relinked to (P3-14). */
    CHAIN_CONSUMER_VIA_REPINNED: Fetcher;
    /** The recording tap in front of the fake Connect: `GET https://tap.control/log`, `POST …/reset`, `POST …/log-canary`. */
    CHAIN_TAP: Fetcher;
    /** The vault Worker (vault-chain) itself: its default fetch serves `POST /device/v1/release` on acme's host (P4B-15). */
    CHAIN_VAULT: Fetcher;
    /** vault-chain-slow: vault-chain's twin whose verifier answers after the vault's 2 000 ms bound (P4B-15). */
    CHAIN_VAULT_SLOW: Fetcher;
    /** The tail Workers, one per group (`GET /events`, `POST /reset`): what each group of Workers logged. */
    CHAIN_TAIL_CONSUMERS: Fetcher;
    CHAIN_TAIL_VAULTS: Fetcher;
    CHAIN_TAIL_FAKE_CONNECT: Fetcher;
    CHAIN_TAIL_TAP: Fetcher;
    CHAIN_TAIL_VERIFIER: Fetcher;
  }
}

// P4B-15: the one Vite transform the chain specs use (pp-chain.spec.ts reads clients/pp/testdata/wire/*.json in
// place); declared here because `vite/client` is not a dependency of this package.
interface ImportMeta {
  glob(pattern: string, options: { eager: true; import: "default" }): Record<string, unknown>;
}

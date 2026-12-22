// SPDX-License-Identifier: BUSL-1.1
/**
 * The chain suite (plan P3-11, Q41 item 4): the phase-3 exit proven locally.
 *
 * The runner is the approvals entry with the integration pool's config, so
 * the phase-1 enrolment, link and approval helpers drive the real site. Next
 * to it run, as aux Workers joined by real service bindings with `props`:
 *
 * - `vault-chain`: the real vault Worker, bundled from `apps/vault` as it
 *   deploys (`wrangler deploy --dry-run -c <copy> --env dev --outdir`, the
 *   copy carrying a test image digest while the committed image is the
 *   placeholder), with the test
 *   registries, a test slot token, VERIFIER → the runner's GrantVerifierApi
 *   and CONNECT → the fake Connect (through a recording tap);
 * - `fake-connect-chain`: the dev fake Connect server, bundled with
 *   `apps/fake-connect`'s wrangler the same way, with the test token
 *   digests; since pp ssh-agent P9 its entry is
 *   `test/chain/support/fake-connect-ssh.ts`, which serves the dev seed as
 *   the dev Worker does and also holds the chain's two SSH key items
 *   (`CHAIN_SSH`) in alice's vault;
 * - `stub-consumer-chain`: a dependency-free stub consumer
 *   (`test/chain/stub-consumer.mjs`) bound to the runner's ProviderApi and to
 *   the vault's ConsumerApi, both with the `browser-test` props;
 * - the refusal topologies (an unregistered consumer, a vault whose verifier
 *   props are unknown, a vault whose verifier is down, a vault whose `SCOPES`
 *   re-pins a relinked principal, P3-14), the recording tap in
 *   front of the fake Connect, and the tail Workers, all of
 *   `test/chain/topology.ts`.
 *
 * Phase 4b (P4B-15): `vault-chain` also serves `POST /device/v1/release`
 * on acme's host (`VAULT_DEVICE_VARS`: `DEVICE_RELEASE`, `DEVICE_SCOPES`
 * pinned to alice's approver, and `PP_RELEASE_KEY_ACME`, the test release
 * key of clients/pp/testdata/release-signature.json, "TEST KEY — never
 * enrol"); the runner reaches its default fetch as `CHAIN_VAULT`. The
 * approvals Worker gets `DEVICE_SERVER_KEYS` naming that key's public point
 * for acme only (beta serves no pp). `vault-chain-slow` carries the same
 * device vars behind `verifier-slow-chain` (test/chain/verifier-slow.mjs),
 * which forwards to the runner's real `GrantVerifierApi` and answers after
 * the vault's 2 000 ms bound. The other vault Workers carry no device vars
 * (D45: absent reads `"{}"`).
 *
 * The bundles are built synchronously while this config loads; a failed
 * build throws, which fails the suite. Aux Workers get no compatibility
 * flags (G11); only the pool's own runner has the ones the pool injects.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";
import { appConfigPath } from "../../apps/vault/test/support/config-path";
import { testBundleConfig } from "../../apps/vault/test/support/config-rules";
import { parseJsonc } from "../../apps/vault/test/support/jsonc";
import { integrationPoolOptions, POOL_COMPATIBILITY_DATE, runnerName } from "./test/harness/integration-pool";
import {
  APPROVALS_DEVICE_SERVER_KEYS,
  CHAIN_SSH,
  CONSUMER_PROPS,
  GHOST_CONSUMER_PROPS,
  GHOST_VERIFIER_PROPS,
  OTHER_VAULT_ID,
  REPINNED_SCOPES,
  RUNNER_BINDINGS,
  SEED,
  SLOT_TOKENS,
  TAILS,
  VAULT_DEPLOYMENTS,
  VAULT_DEVICE_VARS,
  VAULT_VARS,
  VERIFIER_PROPS,
  WORKERS,
} from "./test/chain/topology";
import { FAULT_SHIM } from "./test/chain/fault-shim";

const name = "approval-chain";
const main = runnerName(name);
const REPO = fileURLToPath(new URL("../..", import.meta.url));
const CHAIN_DIR = fileURLToPath(new URL("./test/chain", import.meta.url));

/**
 * `pnpm --filter <app> exec wrangler deploy --dry-run [-c <config>] [--env
 * dev] --outdir <out>`; the bundle's source. It is passed to the pool as
 * `script` rather than `scriptPath`, because workerd resolves a module path
 * against the project root and refuses one outside it. `DOCKER_HOST` names a
 * socket nothing listens on, so a dry run that reached for Docker fails.
 */
function bundle(app: string, out: string, env: string | null, config: string | null = null): string {
  execFileSync("pnpm", ["--filter", app, "exec", "wrangler", "deploy", "--dry-run", ...(config === null ? [] : ["-c", config]), ...(env === null ? [] : ["--env", env]), "--outdir", out], {
    cwd: REPO,
    stdio: "pipe",
    // Offline and credential-free (review M-1): no telemetry, and no inherited Cloudflare credentials can reach wrangler.
    env: { ...process.env, WRANGLER_SEND_METRICS: "false", CLOUDFLARE_API_TOKEN: "", CLOUDFLARE_ACCOUNT_ID: "", DOCKER_HOST: `unix://${join(tmp, "no-docker.sock")}` },
  });
  // wrangler names the bundle after its entry: index.js for the apps, the support file's name for the chain's fake Connect
  const js = [join(out, "index.js"), join(out, "fake-connect-ssh.js")].find((p) => existsSync(p));
  if (js === undefined) throw new Error(`chain suite: ${app} produced no bundle`);
  return readFileSync(js, "utf8");
}

const tmp = mkdtempSync(join(tmpdir(), "pp-chain-"));
process.once("exit", () => rmSync(tmp, { recursive: true, force: true }));

/**
 * The vault's config as the bundle step reads it (vault-backend plan §16 R3):
 * while env.dev's image is the committed placeholder, wrangler refuses the
 * real file at validation, so the vault bundles from a temp copy that differs
 * only in an absolute `main` and a test digest reference in place of the
 * placeholder; the real `containers` block stays inside wrangler's checks.
 */
function vaultConfigCopy(): string {
  const app = join(REPO, "apps", "vault");
  const dir = join(tmp, "vault-config");
  mkdirSync(dir);
  const path = join(dir, "wrangler.json");
  writeFileSync(path, JSON.stringify(testBundleConfig(parseJsonc(readFileSync(appConfigPath(app), "utf8")), app), null, 2));
  return path;
}

/**
 * pp ssh-agent build P9: the fake Connect Worker the chain runs, bundled as
 * `apps/fake-connect` is (with its wrangler, from a temp config whose `main`
 * is `test/chain/support/fake-connect-ssh.ts`): the vault's dev fake Connect
 * server with the dev seed, plus the chain's SSH key items (`SSH_ITEMS`).
 */
function fakeConnectConfigCopy(): string {
  const dir = join(tmp, "fake-connect-config");
  mkdirSync(dir);
  const path = join(dir, "wrangler.json");
  writeFileSync(
    path,
    JSON.stringify({ name: "fake-connect-chain", main: join(CHAIN_DIR, "support", "fake-connect-ssh.ts"), compatibility_date: "2026-11-01", workers_dev: false, preview_urls: false }, null, 2),
  );
  return path;
}

// The vault as vault-dev deploys; the fake Connect with the dev seed and the chain's SSH key items.
const VAULT_SCRIPT = bundle("@apps/vault", join(tmp, "vault"), "dev", vaultConfigCopy());
const FAKE_CONNECT_SCRIPT = bundle("@apps/fake-connect", join(tmp, "fake-connect"), null, fakeConnectConfigCopy());
/** The hybrid test key's `.pub` line, for the runner (`CHAIN_SSH_HYBRID_PUB`): the chain asks with its public key. */
const HYBRID_PUB_LINE = readFileSync(join(REPO, CHAIN_SSH.hybridPubFile), "utf8").trimEnd();
/** The fake Connect's `SSH_ITEMS` (`ChainSshSpec`): the items are built in that Worker with the fake's own builders. */
const SSH_ITEMS = JSON.stringify({
  vaultId: SEED.vaultId,
  ed25519: CHAIN_SSH.ed25519,
  hybrid: CHAIN_SSH.hybrid,
  edSeedByte: CHAIN_SSH.edSeedByte,
  hybridKeyText: readFileSync(join(REPO, CHAIN_SSH.hybridKeyFile), "utf8"),
  hybridPubLine: HYBRID_PUB_LINE,
});

const sha256 = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");
const TOKEN_DIGESTS = JSON.stringify({ [sha256(SLOT_TOKENS.OP_TOKEN_U1)]: [SEED.vaultId], [sha256(SLOT_TOKENS.OP_TOKEN_U2)]: [OTHER_VAULT_ID] });

const aux = { modules: true, compatibilityDate: POOL_COMPATIBILITY_DATE, compatibilityFlags: [] as string[] };

/**
 * A chain Worker's script with the test-only fault shim in front (review
 * M-2): unhandled rejections and uncaught errors become console lines its
 * tail captures. Every chain Worker gets it except the tails themselves.
 */
const shimmed = (source: string): string => FAULT_SHIM + source;
const chainScript = (file: string): string => shimmed(readFileSync(join(CHAIN_DIR, file), "utf8"));

/** The real vault bundle, with the test registries and a tail; each instance's audit names itself. */
function vault(
  workerName: keyof typeof VAULT_DEPLOYMENTS,
  verifier: { name: string; entrypoint: string; props?: Record<string, unknown> },
  vars: Partial<Record<keyof typeof VAULT_VARS | keyof typeof VAULT_DEVICE_VARS, string>> = {},
) {
  return {
    ...aux,
    name: workerName,
    script: shimmed(VAULT_SCRIPT),
    bindings: { ...VAULT_VARS, ...vars, DEPLOYMENT_NAME: VAULT_DEPLOYMENTS[workerName], ...SLOT_TOKENS },
    serviceBindings: { VERIFIER: verifier, CONNECT: WORKERS.tap },
    tails: [TAILS.vaults],
  };
}

function consumer(workerName: string, vaultWorker: string, props: Record<string, unknown>) {
  return {
    ...aux,
    name: workerName,
    script: chainScript("stub-consumer.mjs"),
    serviceBindings: {
      APPROVALS: { name: main, entrypoint: "ProviderApi", props: { ...props } },
      VAULT: { name: vaultWorker, entrypoint: "ConsumerApi", props: { ...props } },
    },
    tails: [TAILS.consumers],
  };
}

/** One tail Worker per group: attribution is by which tail received the event (Miniflare leaves `scriptName` unset). */
function tail(workerName: string) {
  return { ...aux, name: workerName, scriptPath: "./test/chain/tail.mjs" };
}

const base = integrationPoolOptions(name);

export default defineWorkersConfig({
  test: {
    name,
    // `.spec.ts`, not `.test.ts`: the unit config's `test/**/*.test.ts` (a
    // phase-1 file this card does not own) would otherwise collect the chain
    // suite into the unit pool, where none of these bindings exist.
    include: ["test/chain/**/*.spec.ts"],
    // Whole ceremonies through the real Workers (enrol, link, approve, release), as the POC pool.
    testTimeout: 30_000,
    poolOptions: {
      workers: {
        ...base,
        miniflare: {
          ...base.miniflare,
          // P4B-15: the approvals Worker serves pp for acme with the test release key's public point (pinned here, not inherited)
          bindings: { ...base.miniflare.bindings, DEVICE_SERVER_KEYS: APPROVALS_DEVICE_SERVER_KEYS, CHAIN_SSH_HYBRID_PUB: HYBRID_PUB_LINE },
          serviceBindings: { ...base.miniflare.serviceBindings, ...RUNNER_BINDINGS },
          workers: [
            ...base.miniflare.workers,
            // P4B-15: the one vault that also serves device releases (acme's host, the test release key, alice's DEVICE_SCOPES)
            vault(WORKERS.vault, { name: main, entrypoint: "GrantVerifierApi", props: { ...VERIFIER_PROPS } }, { ...VAULT_DEVICE_VARS }),
            // P4B-15: the same device release behind a verifier that answers after the vault's 2 000 ms bound (D27)
            vault(WORKERS.vaultSlow, { name: WORKERS.verifierSlow, entrypoint: "GrantVerifierApi" }, { ...VAULT_DEVICE_VARS }),
            {
              ...aux,
              name: WORKERS.verifierSlow,
              script: chainScript("verifier-slow.mjs"),
              serviceBindings: { UPSTREAM: { name: main, entrypoint: "GrantVerifierApi", props: { ...VERIFIER_PROPS } } },
              tails: [TAILS.verifier],
            },
            vault(WORKERS.vaultGhost, { name: main, entrypoint: "GrantVerifierApi", props: { ...GHOST_VERIFIER_PROPS } }),
            vault(WORKERS.vaultDown, { name: WORKERS.verifierDown, entrypoint: "GrantVerifierApi" }),
            // P3-14: the vault after the operator re-pinned RELINK to the user it was relinked to
            vault(WORKERS.vaultRepinned, { name: main, entrypoint: "GrantVerifierApi", props: { ...VERIFIER_PROPS } }, { SCOPES: REPINNED_SCOPES }),
            { ...aux, name: WORKERS.fakeConnect, script: shimmed(FAKE_CONNECT_SCRIPT), bindings: { TOKEN_DIGESTS, SSH_ITEMS }, tails: [TAILS.fakeConnect] },
            { ...aux, name: WORKERS.tap, script: chainScript("connect-tap.mjs"), serviceBindings: { FAKE: WORKERS.fakeConnect }, tails: [TAILS.tap] },
            { ...aux, name: WORKERS.verifierDown, script: chainScript("verifier-down.mjs"), tails: [TAILS.verifier] },
            consumer(WORKERS.consumer, WORKERS.vault, CONSUMER_PROPS),
            consumer(WORKERS.consumerGhost, WORKERS.vault, GHOST_CONSUMER_PROPS),
            consumer(WORKERS.consumerViaGhost, WORKERS.vaultGhost, CONSUMER_PROPS),
            consumer(WORKERS.consumerViaDown, WORKERS.vaultDown, CONSUMER_PROPS),
            consumer(WORKERS.consumerViaRepinned, WORKERS.vaultRepinned, CONSUMER_PROPS),
            ...Object.values(TAILS).map(tail),
          ],
        },
      },
    },
  },
});

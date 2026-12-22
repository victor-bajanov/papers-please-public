// SPDX-License-Identifier: BUSL-1.1
/**
 * `@papers-please/vault/fake-vault`: the fake 1Password Connect server for
 * tests, and (default export) the dev-only fake Connect Worker that
 * `apps/fake-connect` deploys as `vault-fake-connect-dev` (plan Q36).
 *
 * The Worker serves the Q36 dev seed. Its only secret, `TOKEN_DIGESTS`, is
 * JSON `{ "<sha256 hex of a token>": ["<vault id>", …] }`: digests, not
 * credentials. Without it, or when it does not parse, every request is 401.
 * It records nothing.
 *
 * Canary for V15 (the vault Worker bundle must not contain it):
 * papers-please-fake-vault-canary
 */
import { isPlainObject, parseJson } from "../../../config/shared";
import { isConnectId } from "../map";
import { createFakeConnect, type FakeConnect } from "./server";
import { devSeed } from "./seed";

export { createFakeConnect, FAKE_VAULT_CANARY, tokenDigest } from "./server";
export type { ConnectField, ConnectItem, ConnectUrl, FakeConnect, FakeConnectControl, FakeConnectOptions } from "./server";
export { DEV_ITEM_ID, DEV_VAULT_ID, d9KeyItem, devSeed, sshKeyItem } from "./seed";
export type { D9KeyItemSpec, SshKeyItemSpec } from "./seed";

const DIGEST = /^[0-9a-f]{64}$/;

/** `TOKEN_DIGESTS` parsed, or `{}` (every request 401) when absent or invalid as a whole (a repeated key included). */
export function parseTokenDigests(raw: unknown): Record<string, string[]> {
  const parsed = parseJson(raw);
  if (!isPlainObject(parsed)) return {};
  const out: Record<string, string[]> = Object.create(null) as Record<string, string[]>;
  for (const [digest, vaults] of Object.entries(parsed)) {
    if (!DIGEST.test(digest) || !Array.isArray(vaults) || !vaults.every(isConnectId)) return {};
    out[digest] = [...(vaults as string[])];
  }
  return out;
}

let memo: { raw: unknown; fake: FakeConnect } | undefined;

function devFake(raw: unknown): FakeConnect {
  if (memo === undefined || memo.raw !== raw) {
    const fake = createFakeConnect({ tokenDigests: parseTokenDigests(raw), record: false });
    fake.control.seedItems(devSeed());
    memo = { raw, fake };
  }
  return memo.fake;
}

export interface FakeConnectEnv {
  TOKEN_DIGESTS?: string;
}

const fakeConnectWorker = {
  async fetch(request: Request, env: FakeConnectEnv): Promise<Response> {
    const d = typeof env === "object" && env !== null ? Object.getOwnPropertyDescriptor(env, "TOKEN_DIGESTS") : undefined;
    return devFake(d !== undefined && "value" in d ? d.value : undefined).fetch(request);
  },
};

export default fakeConnectWorker;

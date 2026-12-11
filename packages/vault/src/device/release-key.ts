// SPDX-License-Identifier: BUSL-1.1
/**
 * The device route's release-signing keys (phase 4b B6; S6 alt-4): one
 * per-isolate memo, on the config object `loadConfig` returned, of each
 * tenant's loaded key and the SHA-256 of the secret text it came from.
 */
import type { VaultConfig } from "../config/load";
import { releaseKeySecret } from "../env";
import { sha256Hex } from "../util/bytes";
import { loadReleaseKey } from "./config";

const utf8 = new TextEncoder();

/** Per config object and tenant: the SHA-256 (hex) of the secret text a load used, and its outcome (a key, or null for a failed load). */
const keyMemo = new WeakMap<VaultConfig, Map<string, { digest: string; key: CryptoKey | null }>>();

/**
 * The tenant's release key (`loadReleaseKey`, which imports the JWK and
 * signs a probe on every load), memoised per isolate on the config object
 * `loadConfig` returned (one object per set of var texts), the tenant and the
 * SHA-256 of the secret's text. The memo holds no key text, only the digest
 * and the non-extractable key, so no secret is compared or kept here (B6).
 * A failed load is remembered for that same digest, so a misconfigured key
 * costs one import per isolate and not one per request; a changed text
 * (another digest) loads again, and an absent secret is never remembered.
 */
export async function cachedReleaseKey(env: object, config: VaultConfig, tenant: string): Promise<CryptoKey | null> {
  try {
    const entry = config.deviceRelease.get(tenant);
    if (entry === undefined) return null;
    const secret = releaseKeySecret(env, entry.keySecret);
    if (secret === undefined) return null;
    const digest = await sha256Hex(utf8.encode(secret));
    const byTenant = keyMemo.get(config) ?? new Map<string, { digest: string; key: CryptoKey | null }>();
    keyMemo.set(config, byTenant);
    const hit = byTenant.get(tenant);
    if (hit !== undefined && hit.digest === digest) return hit.key;
    const key = await loadReleaseKey(env, config, tenant);
    byTenant.set(tenant, { digest, key });
    return key;
  } catch {
    return null;
  }
}

/** TESTS ONLY: whether any memo entry of `config` holds `text` (it never should: entries hold a digest and a key). */
export function releaseKeyMemoHoldsText(config: VaultConfig, text: string): boolean {
  const byTenant = keyMemo.get(config);
  if (byTenant === undefined) return false;
  for (const e of byTenant.values()) if (Object.values(e).some((v) => v === text)) return true;
  return false;
}

// SPDX-License-Identifier: BUSL-1.1
/**
 * The config step both release paths start with (Q31; S6 alt-3): the whole
 * checked config, or null after one `config.invalid` line per isolate and
 * key. Each caller passes its own module-level `seen` Set and its own key
 * tuple (the consumer path its three vars, the device route its five), so a
 * line is written once per path. The line carries no key and no var text.
 */
import { auditLine } from "../audit/log-line";
import type { Env } from "../env";
import type { VaultConfig } from "./load";

/**
 * `load()`, or null when it answers null or throws; a null writes
 * `{ event: "config.invalid", code: "unavailable" }` unless `seen` already
 * holds the key of `keyParts()` (`"unserialisable"` when the parts cannot be
 * read or serialised). Never throws.
 */
export async function configOrReport(load: () => VaultConfig | null, keyParts: () => unknown[], seen: Set<string>, env: Pick<Env, "DEPLOYMENT_NAME">): Promise<VaultConfig | null> {
  let config: VaultConfig | null;
  try {
    config = load();
  } catch {
    config = null;
  }
  if (config !== null) return config;
  let key: string;
  try {
    key = JSON.stringify(keyParts());
  } catch {
    key = "unserialisable";
  }
  if (!seen.has(key)) {
    seen.add(key);
    await auditLine(env, { event: "config.invalid", code: "unavailable" }).catch(() => undefined);
  }
  return null;
}

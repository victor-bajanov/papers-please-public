// SPDX-License-Identifier: BUSL-1.1
import { existsSync } from "node:fs";
import { join } from "node:path";

/**
 * The wrangler config of an app directory: the operator's `wrangler.jsonc`
 * when present, else the shipped `wrangler.example.jsonc` (the public tree
 * carries only the example, with its operator values placeheld). Throws when
 * the directory has neither.
 */
export function appConfigPath(appDir: string): string {
  for (const name of ["wrangler.jsonc", "wrangler.example.jsonc"]) {
    const path = join(appDir, name);
    if (existsSync(path)) return path;
  }
  throw new Error(`no wrangler.jsonc or wrangler.example.jsonc in ${appDir}`);
}

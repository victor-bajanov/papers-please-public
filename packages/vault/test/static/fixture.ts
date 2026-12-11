// SPDX-License-Identifier: BUSL-1.1
/** Temporary fixture trees for the static scanners' planted-violation tests (copied from packages/approval). */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

/** The repository root (packages/vault/test/static → ../../../..). */
export const REPO_ROOT = fileURLToPath(new URL("../../../../", import.meta.url));

/** Creates a temporary tree from `files` (relative path → content), runs `fn`, removes the tree. */
export function withFixture<T>(files: Record<string, string>, fn: (root: string) => T): T {
  const root = mkdtempSync(join(tmpdir(), "pp-vault-static-"));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const path = join(root, rel);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, content);
    }
    return fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** An empty module in each tree the vault Worker ships, so a planted tree has every scan root. */
export const SHIPPED_ROOT_STUBS: Record<string, string> = {
  "packages/vault/src/index.ts": "export {};\n",
  "apps/vault/src/index.ts": "export {};\n",
  "packages/contract/src/index.ts": "export {};\n",
};

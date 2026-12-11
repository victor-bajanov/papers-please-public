// SPDX-License-Identifier: BUSL-1.1
// The vault static bans scan every tree the vault Worker ships
// (VAULT_SHIPPED_DIRS). A configured root that is missing is an error, not an
// empty scan, so a moved or renamed tree cannot turn a ban vacuous. The
// real-tree tests scan VAULT_SHIPPED_DIRS_NOW, the shipped trees that exist
// in this commit; a shipped tree that exists but is not listed there fails.
import { existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { REPO_ROOT, SHIPPED_ROOT_STUBS, withFixture } from "./fixture";
import {
  findConsoleViolations,
  findEgressViolations,
  findGlobalFetchViolations,
  findStorageViolations,
  findStringifiedRequestViolations,
  VAULT_SHIPPED_DIRS,
  VAULT_SHIPPED_DIRS_NOW,
  vaultSourceFiles,
  walkFiles,
} from "./scanners";

const SCANNERS = [findConsoleViolations, findStringifiedRequestViolations, findStorageViolations, findGlobalFetchViolations, findEgressViolations];

describe("vault static scan roots", () => {
  it("the shipped trees are packages/vault/src, apps/vault/src and packages/contract/src", () => {
    expect([...VAULT_SHIPPED_DIRS]).toEqual(["packages/vault/src", "apps/vault/src", "packages/contract/src"]);
    expect([...VAULT_SHIPPED_DIRS_NOW]).toEqual(["packages/vault/src", "apps/vault/src", "packages/contract/src"]);
  });

  // MYTHOS L1: the vault bundle links contract code by value (normaliseHost,
  // locatorMatches, isReleaseRef, VaultError, VAULT_LIMITS), so every ban
  // covers packages/contract/src too.
  it("a planted console, reportError, fetch, egress or storage use in packages/contract/src is reported", () => {
    withFixture(
      {
        ...SHIPPED_ROOT_STUBS,
        "packages/contract/src/host.ts": "export function normaliseHost(raw: string) { console.log(raw); return raw; }\n",
        "packages/contract/src/report.ts": "reportError(new Error(x));\n",
        "packages/contract/src/net.ts": "export const g = () => fetch(u);\n",
        "packages/contract/src/ws.ts": "const ws = new WebSocket(u);\n",
        "packages/contract/src/store.ts": "await caches.default.put(a, b);\n",
        "packages/contract/src/json.ts": "JSON.stringify(request);\n",
      },
      (root) => {
        expect(findConsoleViolations(root, VAULT_SHIPPED_DIRS)).toEqual(["packages/contract/src/host.ts", "packages/contract/src/report.ts"]);
        expect(findGlobalFetchViolations(root, VAULT_SHIPPED_DIRS)).toEqual(["packages/contract/src/net.ts:1"]);
        expect(findEgressViolations(root, VAULT_SHIPPED_DIRS)).toEqual(["packages/contract/src/ws.ts:1"]);
        expect(findStorageViolations(root, VAULT_SHIPPED_DIRS)).toEqual(["packages/contract/src/store.ts:1"]);
        expect(findStringifiedRequestViolations(root, VAULT_SHIPPED_DIRS)).toEqual(["packages/contract/src/json.ts:1"]);
      },
    );
  });

  it("walkFiles throws on a missing root", () => {
    withFixture({}, (root) => expect(() => walkFiles(join(root, "nope"))).toThrow(/scan root missing/));
  });

  it("every scanner throws when a configured root is missing", () => {
    withFixture({ "packages/vault/src/a.ts": "export {};\n" }, (root) => {
      for (const scan of SCANNERS) expect(() => scan(root, VAULT_SHIPPED_DIRS), scan.name).toThrow(/scan root missing/);
    });
  });

  it("every scanner covers .ts, .mts, .cts, .tsx, .js, .mjs, .cjs and .jsx in every shipped tree", () => {
    const exts = [".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".jsx"];
    const files: Record<string, string> = { ...SHIPPED_ROOT_STUBS };
    for (const e of exts) {
      for (const d of VAULT_SHIPPED_DIRS) files[`${d}/x${e}`] = "console.log(1); JSON.stringify(request); caches; fetch(u); new WebSocket(u);\n";
    }
    withFixture(files, (root) => {
      const want = exts.flatMap((e) => VAULT_SHIPPED_DIRS.map((d) => `${d}/x${e}`)).sort();
      expect(vaultSourceFiles(root, VAULT_SHIPPED_DIRS).map((f) => f.replace(/^.*?((apps|packages)\/(vault|contract)\/src\/)/, "$1")).filter((f) => !f.endsWith("index.ts")).sort()).toEqual(want);
      for (const scan of SCANNERS) {
        expect(scan(root, VAULT_SHIPPED_DIRS).map((f) => f.replace(/:\d+$/, "")).sort(), scan.name).toEqual(want);
      }
    });
  });

  it("every shipped tree that exists in this commit is scanned by the real-tree tests, and each has files", () => {
    for (const d of VAULT_SHIPPED_DIRS) if (existsSync(join(REPO_ROOT, d))) expect(VAULT_SHIPPED_DIRS_NOW, d).toContain(d);
    for (const d of VAULT_SHIPPED_DIRS_NOW) expect(vaultSourceFiles(REPO_ROOT, [d]).length, d).toBeGreaterThan(0);
  });
});

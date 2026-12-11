// SPDX-License-Identifier: BUSL-1.1
// P3-04 review item L3: the real-tree static tests must not pass vacuously.
// The shipped vault source the static bans scan (VAULT_SHIPPED_DIRS_NOW) is
// non-empty and includes src/audit/log-line.ts, the one file allowed to name
// console, and the console ban really sees that file's console use.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { REPO_ROOT, withFixture } from "../static/fixture";
import { findConsoleViolations, rel, VAULT_SHIPPED_DIRS_NOW, vaultSourceFiles } from "../static/scanners";

describe("real-tree static scan coverage (L3)", () => {
  it("the real-tree scan lists packages/vault/src, its file list is non-empty and includes src/audit/log-line.ts", () => {
    expect(VAULT_SHIPPED_DIRS_NOW).toContain("packages/vault/src");
    const files = vaultSourceFiles(REPO_ROOT, VAULT_SHIPPED_DIRS_NOW).map((p) => rel(REPO_ROOT, p));
    expect(files.length).toBeGreaterThan(0);
    expect(files).toContain("packages/vault/src/audit/log-line.ts");
    expect(files).toContain("packages/vault/src/env.ts");
  });

  it("the console ban would report log-line.ts's console use if it lived anywhere else", () => {
    const src = readFileSync(`${REPO_ROOT}packages/vault/src/audit/log-line.ts`, "utf8");
    expect(src).toMatch(/\bconsole\b/);
    const found = withFixture({ "packages/vault/src/audit/log-line-moved.ts": src }, (root) => findConsoleViolations(root, ["packages/vault/src"]));
    expect(found).toEqual(["packages/vault/src/audit/log-line-moved.ts"]);
  });
});

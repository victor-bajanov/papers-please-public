// SPDX-License-Identifier: BUSL-1.1
// Simplify A1: the grant-life terms live in a leaf module, so nothing it is imported by can form a load-order cycle
// (alarm -> config/retention -> grants left MAX_REUSE_SECONDS undefined at load).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { REPO_ROOT } from "./fixture";

const SRC = join(REPO_ROOT, "packages/approval/src");
const read = (rel: string): string => readFileSync(join(SRC, rel), "utf8");

describe("grant-terms.ts is a leaf (simplify A1)", () => {
  it("imports nothing", () => {
    expect(read("user/grant-terms.ts")).not.toMatch(/^\s*import\b/m);
  });

  it("config/retention.ts and tenant/policy.ts take the reuse bound from it, not from grants.ts", () => {
    for (const rel of ["config/retention.ts", "tenant/policy.ts"]) {
      const src = read(rel);
      expect(src, rel).not.toMatch(/from "\.\.\/user\/grants"/);
      expect(src, rel).toMatch(/from "\.\.\/user\/grant-terms"/);
    }
  });

  it("no other module defines its own once-grant or release-window bound", () => {
    for (const rel of ["user/create-service.ts", "user/grants.ts", "user/release.ts", "site/pages/approval-page.ts"]) {
      expect(read(rel), rel).not.toMatch(/const (ONCE_GRANT|RELEASE_WINDOW)_[A-Z_]+ = \d/);
    }
  });
});

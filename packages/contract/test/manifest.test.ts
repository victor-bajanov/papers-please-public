// SPDX-License-Identifier: Apache-2.0
/**
 * The contract's package.json is what npm publishes from the public repository
 * (plan §5): trusted publishing with provenance, the public repo as
 * `repository`, workspace `exports` on src and published `exports` on dist.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const pkg = JSON.parse(readFileSync(join(import.meta.dirname, "..", "package.json"), "utf8")) as Record<
  string,
  unknown
>;

describe("contract package.json", () => {
  it("has a README for npm (npm packs README.md whatever `files` says)", () => {
    const readme = readFileSync(join(import.meta.dirname, "..", "README.md"), "utf8");
    expect(readme.startsWith("# @papers-please/contract\n")).toBe(true);
    expect(readme).toContain("npm install @papers-please/contract");
  });

  it("keeps its name, public and Apache-2.0; the package version is 0.8.1 (0.5.0 was the first npm version)", () => {
    expect(pkg.name).toBe("@papers-please/contract");
    expect(pkg.version).toBe("0.8.1");
    expect(pkg.private).toBe(false);
    expect(pkg.license).toBe("Apache-2.0");
  });

  it("names the public repository with the package directory", () => {
    expect(pkg.repository).toEqual({
      type: "git",
      url: "git+https://github.com/victor-bajanov/papers-please-public.git",
      directory: "packages/contract",
    });
    expect(pkg.homepage).toBe("https://github.com/victor-bajanov/papers-please-public/tree/main/packages/contract");
  });

  it("ships only dist and LICENSE", () => {
    expect(pkg.files).toEqual(["dist", "LICENSE"]);
  });

  it("exports src in the workspace and dist when published", () => {
    expect(pkg.exports).toEqual({ ".": "./src/index.ts" });
    expect(pkg.publishConfig).toEqual({
      access: "public",
      provenance: true,
      exports: {
        ".": {
          types: "./dist/index.d.ts",
          default: "./dist/index.js",
        },
      },
    });
  });

  it("publishes to npm, not GitHub Packages", () => {
    const publishConfig = pkg.publishConfig as Record<string, unknown>;
    expect(publishConfig.registry).toBeUndefined();
    expect(JSON.stringify(pkg)).not.toContain("npm.pkg.github.com");
  });
});

// SPDX-License-Identifier: BUSL-1.1
// appConfigPath: the operator's wrangler.jsonc when present, else the shipped
// wrangler.example.jsonc (the public tree has no wrangler.jsonc), else an error.
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { appConfigPath } from "./support/config-path";

describe("appConfigPath", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "pp-config-path-"));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it("prefers wrangler.jsonc when both exist", () => {
    writeFileSync(join(dir, "wrangler.jsonc"), "{}");
    writeFileSync(join(dir, "wrangler.example.jsonc"), "{}");
    expect(appConfigPath(dir)).toBe(join(dir, "wrangler.jsonc"));
  });

  it("falls back to wrangler.example.jsonc", () => {
    writeFileSync(join(dir, "wrangler.example.jsonc"), "{}");
    expect(appConfigPath(dir)).toBe(join(dir, "wrangler.example.jsonc"));
  });

  it("throws naming the directory when neither exists", () => {
    writeFileSync(join(dir, "wrangler.json"), "{}");
    expect(() => appConfigPath(dir)).toThrow(dir);
  });

  it("resolves the real vault app's config", () => {
    const app = fileURLToPath(new URL("..", import.meta.url));
    expect(appConfigPath(app)).toMatch(/\/wrangler(\.example)?\.jsonc$/);
  });
});

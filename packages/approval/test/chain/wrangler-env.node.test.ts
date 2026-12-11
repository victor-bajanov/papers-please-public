// SPDX-License-Identifier: BUSL-1.1
// Every test-side wrangler run is offline and credential-free (P3-11 review
// M-1). A `wrangler deploy --dry-run` still posts telemetry, and a child
// process inherits `process.env`: under `op run` a real CLOUDFLARE_API_TOKEN
// would reach a `wrangler deploy` process, one dropped `--dry-run` away from
// a real deploy. So each call that runs the real wrangler passes
// `WRANGLER_SEND_METRICS: "false"` and empty `CLOUDFLARE_API_TOKEN` and
// `CLOUDFLARE_ACCOUNT_ID` (the pattern of apps/fake-connect/test/support/dev-worker.ts).
//
// The scan finds a call to execFile/execFileSync/spawn/spawnSync whose
// statement names "wrangler" as an argument, in every .ts/.mjs/.js file of
// the repository outside node_modules, .git and .worktrees. Limit: a wrangler
// path built from a variable alone, or a call split across statements, is
// not seen.
import { mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const REPO = fileURLToPath(new URL("../../../..", import.meta.url));
/** This file: its planted fixtures are strings, not calls. */
const SELF = fileURLToPath(import.meta.url);
const SKIP = new Set(["node_modules", ".git", ".worktrees", "dist", ".wrangler"]);
const CALL = /\b(?:execFileSync|execFile|spawnSync|spawn)\s*\([^;]*?["']wrangler["'][^;]*;/gs;
const REQUIRED = [/WRANGLER_SEND_METRICS:\s*["']false["']/, /CLOUDFLARE_API_TOKEN:\s*["']["']/, /CLOUDFLARE_ACCOUNT_ID:\s*["']["']/];

function* files(dir: string): Generator<string> {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (SKIP.has(e.name)) continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) yield* files(p);
    else if (/\.(ts|mjs|js)$/.test(e.name)) yield p;
  }
}

/** Repository-relative `file: call` for every wrangler call missing one of the required env settings; and the files with any call. */
function scan(root: string): { offline: string[]; violations: string[] } {
  const offline: string[] = [];
  const violations: string[] = [];
  for (const f of files(root)) {
    if (f === SELF) continue;
    const src = readFileSync(f, "utf8");
    const rel = relative(root, f);
    for (const m of src.matchAll(CALL)) {
      if (REQUIRED.every((r) => r.test(m[0]))) offline.push(rel);
      else violations.push(`${rel}: ${m[0].slice(0, 80).replace(/\s+/g, " ")}`);
    }
  }
  return { offline, violations };
}

describe("test-side wrangler runs are offline and credential-free (M-1)", () => {
  it("a planted wrangler call without the env is reported; one with it, or a call that is not wrangler, is not", () => {
    const root = mkdtempSync(join(tmpdir(), "pp-wrangler-env-"));
    try {
      const plant = (p: string, s: string) => {
        mkdirSync(dirname(join(root, p)), { recursive: true });
        writeFileSync(join(root, p), s);
      };
      plant("a/bad.test.ts", `execFileSync("pnpm", ["exec", "wrangler", "deploy", "--dry-run"], { cwd: X, stdio: "pipe" });\n`);
      plant("a/bad2.ts", `const r = spawnSync(join(app, ".bin", "wrangler"), ["deploy"], { env: { ...process.env, WRANGLER_SEND_METRICS: "false" } });\n`);
      plant(
        "b/good.ts",
        `execFileSync("pnpm", ["exec", "wrangler", "deploy"], {\n  env: { ...process.env, WRANGLER_SEND_METRICS: "false", CLOUDFLARE_API_TOKEN: "", CLOUDFLARE_ACCOUNT_ID: "" },\n});\n`,
      );
      plant("b/other.ts", `execFileSync("node", [script, "generate"], { encoding: "utf8" });\n`);
      plant("node_modules/x/bad.js", `execFileSync("wrangler", ["deploy"]);\n`);
      const r = scan(root);
      expect(r.violations.map((v) => v.split(":")[0]).sort()).toEqual(["a/bad.test.ts", "a/bad2.ts"]);
      expect(r.offline).toEqual(["b/good.ts"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("every wrangler call in the repository passes WRANGLER_SEND_METRICS=false and empty Cloudflare credentials", () => {
    const r = scan(REPO);
    expect(r.violations).toEqual([]);
    // the chain suite's own bundle step is among the calls found
    expect(r.offline).toContain(join("packages", "approval", "vitest.chain.config.ts"));
  });
});

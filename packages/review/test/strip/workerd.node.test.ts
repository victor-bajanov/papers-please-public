// SPDX-License-Identifier: BUSL-1.1
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

// RW2 in workerd, with no compatibility flags (G11). workerd refuses to
// compile wasm from bytes, and its `process` global makes web-tree-sitter's
// emscripten glue take its Node path; so a probe Worker that imports the
// grammars as wasm modules is bundled by wrangler (as the review Worker will
// be) and run in Miniflare. The vitest workers pool cannot import `.wasm`, so
// this runs from Node.
const PKG = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const NM = join(PKG, "node_modules");
const RUNTIME_DATE = "2026-11-01";

const ENTRY = `
import runtime from ${JSON.stringify(join(NM, "web-tree-sitter/web-tree-sitter.wasm"))};
import bash from ${JSON.stringify(join(NM, "tree-sitter-bash/tree-sitter-bash.wasm"))};
import python from ${JSON.stringify(join(NM, "tree-sitter-python/tree-sitter-python.wasm"))};
import javascript from ${JSON.stringify(join(NM, "tree-sitter-javascript/tree-sitter-javascript.wasm"))};
import typescript from ${JSON.stringify(join(NM, "tree-sitter-typescript/tree-sitter-typescript.wasm"))};
import tsx from ${JSON.stringify(join(NM, "tree-sitter-typescript/tree-sitter-tsx.wasm"))};
import { createTreeSitterStripper } from ${JSON.stringify(join(PKG, "src/strip/index.ts"))};
export default {
  async fetch(request) {
    const { language, text } = await request.json();
    let compile = "allowed";
    try { await WebAssembly.compile(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0])); } catch { compile = "refused"; }
    const s = await createTreeSitterStripper({ runtime, grammars: { bash, python, javascript, typescript, tsx } });
    return Response.json({ compile, result: s.strip(language, text) });
  },
};
`;

let work = "";
let mf: Miniflare | undefined;

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), "rw2-strip-"));
  writeFileSync(join(work, "entry.js"), ENTRY);
  writeFileSync(join(work, "wrangler.json"), JSON.stringify({ name: "strip-probe", main: "entry.js", compatibility_date: RUNTIME_DATE }));
  const out = join(work, "out");
  const run = spawnSync("pnpm", ["exec", "wrangler", "deploy", "-c", join(work, "wrangler.json"), "--dry-run", "--outdir", out], {
    cwd: PKG,
    encoding: "utf8",
    env: { ...process.env, WRANGLER_HIDE_BANNER: "true", WRANGLER_SEND_METRICS: "false", CLOUDFLARE_API_TOKEN: "", CLOUDFLARE_ACCOUNT_ID: "", CI: "1" },
    timeout: 120_000,
  });
  expect(run.status, `${run.stdout}\n${run.stderr}`).toBe(0);
  const modules: Record<string, { type: "esm" | "wasm"; contents: string | Uint8Array }> = {};
  for (const f of readdirSync(out)) {
    if (f.endsWith(".js")) modules[f] = { type: "esm", contents: readFileSync(join(out, f), "utf8") };
    else if (f.endsWith(".wasm")) modules[f] = { type: "wasm", contents: new Uint8Array(readFileSync(join(out, f))) };
  }
  expect(Object.keys(modules).filter((f) => f.endsWith(".wasm")).length).toBe(6);
  mf = new Miniflare({
    workers: [
      {
        config: {
          name: "strip-probe",
          compatibilityDate: RUNTIME_DATE,
          compatibilityFlags: [],
          manifest: { mainModule: "entry.js", modulesRoot: out, modules },
          env: {},
        },
      },
    ],
  } as ConstructorParameters<typeof Miniflare>[0]);
}, 180_000);

afterAll(async () => {
  await mf?.dispose();
  if (work !== "") rmSync(work, { recursive: true, force: true });
});

async function strip(language: string, text: string): Promise<{ compile: string; result: unknown }> {
  const res = await mf!.dispatchFetch("http://probe/", { method: "POST", body: JSON.stringify({ language, text }) });
  return (await res.json()) as { compile: string; result: unknown };
}

describe("comment stripping in workerd (no compatibility flags)", () => {
  it("compiling wasm from bytes is refused there, so the stripper must take modules", async () => {
    expect((await strip("shell", "x\n")).compile).toBe("refused");
  });

  it("each language strips with the imported grammar modules", async () => {
    expect((await strip("shell", "#!/bin/sh\necho a#b\n# c\n")).result).toEqual({ text: "#!/bin/sh\necho a#b\n# c\n", stripped: false, comments: [], kept: [] });
    expect((await strip("python", "\n\nx = '#'  # c\n")).result).toEqual({ text: "\n\nx = '#'  \n", stripped: true, comments: ["# c"], kept: [] });
    expect((await strip("javascript", "a(); // c\n")).result).toEqual({ text: "a(); \n", stripped: true, comments: ["// c"], kept: [] });
    expect((await strip("typescript", "const a = <div>{/* c */}</div>;\n")).result).toEqual({
      text: "const a = <div>{ }</div>;\n",
      stripped: true,
      comments: ["/* c */"],
      kept: [],
    });
  }, 60_000);

  it("hostile input falls back there too, and the stripper keeps working", async () => {
    expect((await strip("javascript", "x = " + "[".repeat(120_000))).result).toMatchObject({ stripped: false });
    const big = "print(1)\n# a comment\n".repeat(6_000);
    expect((await strip("python", big)).result).toMatchObject({ stripped: true });
    expect((await strip("javascript", "a(); // c\n")).result).toMatchObject({ stripped: true });
  }, 120_000);
});

// SPDX-License-Identifier: BUSL-1.1
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { describe, expect, it } from "vitest";
import { createTreeSitterStripper } from "../../src/strip/index";

// RW2: a load failure never throws out of the stripper; it gives
// `stripped: false` for the languages it affects (SR-D17). Kept in its own
// file: web-tree-sitter's runtime is a process-wide singleton, and the
// broken-runtime case must run before any successful init.
const require = createRequire(import.meta.url);
/** workers-types declares `WebAssembly.Module` abstract; Node compiles synchronously. */
const WasmModule = WebAssembly.Module as unknown as new (bytes: Uint8Array) => WebAssembly.Module;
const compile = (spec: string): WebAssembly.Module => new WasmModule(readFileSync(require.resolve(spec)));

/** The smallest valid wasm module: no imports, no exports. */
const EMPTY_WASM = new WasmModule(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));

describe("loading", () => {
  it("a runtime that is not web-tree-sitter gives a stripper that never strips", async () => {
    const s = await createTreeSitterStripper({ runtime: EMPTY_WASM, grammars: { bash: compile("tree-sitter-bash/tree-sitter-bash.wasm") } });
    expect(s.strip("shell", "echo hi # c\n")).toEqual({ text: "echo hi # c\n", stripped: false, comments: [], kept: [] });
  });

  it("a grammar that fails to load affects only its language", async () => {
    const s = await createTreeSitterStripper({
      runtime: compile("web-tree-sitter/web-tree-sitter.wasm"),
      grammars: { bash: EMPTY_WASM, python: compile("tree-sitter-python/tree-sitter-python.wasm") },
    });
    expect(s.strip("shell", "echo hi # c\n")).toEqual({ text: "echo hi # c\n", stripped: false, comments: [], kept: [] });
    expect(s.strip("python", "x = 1  # c\n").stripped).toBe(true);
  });

  it("a language whose grammar was not supplied is not stripped", async () => {
    const s = await createTreeSitterStripper({ runtime: compile("web-tree-sitter/web-tree-sitter.wasm"), grammars: {} });
    expect(s.strip("javascript", "a(); // c\n")).toEqual({ text: "a(); // c\n", stripped: false, comments: [], kept: [] });
  });

  it("malformed module sets never reject", async () => {
    for (const bad of [{}, { runtime: compile("web-tree-sitter/web-tree-sitter.wasm") }, { runtime: compile("web-tree-sitter/web-tree-sitter.wasm"), grammars: null }, null]) {
      const s = await createTreeSitterStripper(bad as never);
      expect(s.strip("shell", "echo # c\n")).toEqual({ text: "echo # c\n", stripped: false, comments: [], kept: [] });
    }
  });

  it("the init leaves the process global as it found it", async () => {
    await createTreeSitterStripper({ runtime: compile("web-tree-sitter/web-tree-sitter.wasm"), grammars: {} });
    expect(Object.hasOwn(process, "type")).toBe(false);
  });

  it("TypeScript works with only one of the two TypeScript grammars", async () => {
    const s = await createTreeSitterStripper({
      runtime: compile("web-tree-sitter/web-tree-sitter.wasm"),
      grammars: { tsx: compile("tree-sitter-typescript/tree-sitter-tsx.wasm") },
    });
    expect(s.strip("typescript", "const a: number = 1; // c\n").stripped).toBe(true);
  });

  it("a grammar module supplied for the wrong language is caught by the checks or parses as that grammar, never loses code", async () => {
    const s = await createTreeSitterStripper({
      runtime: compile("web-tree-sitter/web-tree-sitter.wasm"),
      grammars: { python: compile("tree-sitter-javascript/tree-sitter-javascript.wasm") },
    });
    const src = "x = 1  # c\n";
    expect(s.strip("python", src)).toEqual({ text: src, stripped: false, comments: [], kept: [] });
  });
});

describe("STRIP_VERSION", () => {
  it("names the stripping rules and word list for the review cache key", async () => {
    const { STRIP_VERSION } = await import("../../src/strip/index");
    expect(STRIP_VERSION).toMatch(/^s[0-9]{1,4}$/u);
  });
});

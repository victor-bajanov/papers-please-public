// SPDX-License-Identifier: BUSL-1.1
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { describe, expect, it } from "vitest";
import { Language, Parser } from "web-tree-sitter";

// RW-0 smoke test: each grammar's prebuilt .wasm, as shipped by its pinned
// package, loads with the pinned web-tree-sitter (the grammar ABI matches the
// runtime) and parses a one-line program of its language without an error node.
const require = createRequire(import.meta.url);

const GRAMMARS = [
  { name: "bash", wasm: "tree-sitter-bash/tree-sitter-bash.wasm", source: "echo hi # note\n", comment: "comment" },
  { name: "python", wasm: "tree-sitter-python/tree-sitter-python.wasm", source: "print('hi')  # note\n", comment: "comment" },
  { name: "javascript", wasm: "tree-sitter-javascript/tree-sitter-javascript.wasm", source: "console.log('hi'); // note\n", comment: "comment" },
  { name: "typescript", wasm: "tree-sitter-typescript/tree-sitter-typescript.wasm", source: "const x: number = 1; // note\n", comment: "comment" },
  { name: "tsx", wasm: "tree-sitter-typescript/tree-sitter-tsx.wasm", source: "const x = <a href='y' />; // note\n", comment: "comment" },
] as const;

describe("tree-sitter grammars (RW-0)", () => {
  for (const g of GRAMMARS) {
    it(`${g.name}: the .wasm loads with the pinned web-tree-sitter and parses a one-line program`, async () => {
      await Parser.init();
      const bytes = new Uint8Array(await readFile(require.resolve(g.wasm)));
      const language = await Language.load(bytes);
      const parser = new Parser();
      try {
        parser.setLanguage(language);
        const tree = parser.parse(g.source);
        expect(tree).not.toBeNull();
        const root = tree!.rootNode;
        expect(root.hasError).toBe(false);
        expect(root.descendantsOfType(g.comment).length).toBe(1);
        tree!.delete();
      } finally {
        parser.delete();
      }
    });
  }
});

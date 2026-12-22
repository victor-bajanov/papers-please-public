// SPDX-License-Identifier: BUSL-1.1
import { defineConfig } from "vitest/config";

// Node-side tests: the grammar smoke test, comment stripping (web-tree-sitter
// with the grammars' prebuilt .wasm) and the evaluation-case checks.
export default defineConfig({
  test: {
    include: ["test/**/*.node.test.ts"],
  },
});

// SPDX-License-Identifier: BUSL-1.1
/// <reference path="./wasm.d.ts" />
/**
 * The compiled tree-sitter modules for the review Worker bundle (plan
 * SR-D17): web-tree-sitter's runtime and the four grammars the stripper
 * loads (Python, JavaScript, TypeScript, TSX). Imported as wasm modules,
 * because workerd refuses to compile wasm at run time; the stripper takes
 * them as they are (`Parser.init({ instantiateWasm })`,
 * `Language.loadSync(module)`).
 *
 * `tree-sitter-bash` is not imported: shell files are never stripped
 * (SR-D43), so its grammar would only cost bundle size and wasm memory.
 *
 * Only the deployable Worker imports this module; the vitest workers pool
 * cannot import `.wasm`, so tests pass their own modules or none. The paths
 * resolve from this package, which depends on the grammar packages at the
 * versions RW-0 pinned.
 */
import runtime from "web-tree-sitter/web-tree-sitter.wasm";
import python from "tree-sitter-python/tree-sitter-python.wasm";
import javascript from "tree-sitter-javascript/tree-sitter-javascript.wasm";
import typescript from "tree-sitter-typescript/tree-sitter-typescript.wasm";
import tsx from "tree-sitter-typescript/tree-sitter-tsx.wasm";
import type { TreeSitterModules } from "./strip/index.js";

export const TREE_SITTER_MODULES: TreeSitterModules = Object.freeze({
  runtime,
  grammars: Object.freeze({ python, javascript, typescript, tsx }),
});

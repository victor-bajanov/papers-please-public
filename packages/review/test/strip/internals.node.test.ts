// SPDX-License-Identifier: BUSL-1.1
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { beforeAll, describe, expect, it } from "vitest";
import { Language, Parser } from "web-tree-sitter";
import { createTreeSitterStripper, type TreeSitterModules } from "../../src/strip/index";
import { __testing } from "../../src/strip/tree-sitter";

// RW2 review minor 7: the defence-in-depth checks no natural input reaches
// with the shipped grammars get direct tests, so each one can fail.
const require = createRequire(import.meta.url);
const WasmModule = WebAssembly.Module as unknown as new (bytes: Uint8Array) => WebAssembly.Module;
const compile = (spec: string): WebAssembly.Module => new WasmModule(readFileSync(require.resolve(spec)));
const modules = (): TreeSitterModules => ({
  runtime: compile("web-tree-sitter/web-tree-sitter.wasm"),
  grammars: { javascript: compile("tree-sitter-javascript/tree-sitter-javascript.wasm") },
});

const { commentLooksRight, sameTreeWithoutComments, pythonEncodingAccepted, Budget } = __testing;

let js: Parser;
beforeAll(async () => {
  await createTreeSitterStripper(modules()); // runs the runtime init
  js = new Parser();
  js.setLanguage(Language.loadSync(compile("tree-sitter-javascript/tree-sitter-javascript.wasm")));
});

describe("commentLooksRight", () => {
  const c = (family: "hash-python" | "c-style", text: string, body: string): boolean => {
    const start = text.indexOf(body);
    return commentLooksRight(family, text, start, start + body.length, body);
  };

  it("c-style: a line comment holding any JS line terminator is refused", () => {
    expect(c("c-style", "a // b\n", "// b")).toBe(true);
    for (const t of ["\n", "\r", "\u2028", "\u2029"]) expect(c("c-style", `a // b${t}c()\n`, `// b${t}c()`), JSON.stringify(t)).toBe(false);
  });

  it("c-style: a block comment must be one /* … */ with nothing after an inner */", () => {
    expect(c("c-style", "a /* b */\n", "/* b */")).toBe(true);
    expect(c("c-style", "a /* b */ c() */\n", "/* b */ c() */")).toBe(false);
    expect(c("c-style", "a /*/\n", "/*/")).toBe(false);
  });

  it("hash-python: a CR inside the comment is refused", () => {
    expect(c("hash-python", "# a\rimport os\n", "# a\rimport os")).toBe(false);
    expect(c("hash-python", "x  # a\n", "# a")).toBe(true);
  });
});

describe("pythonEncodingAccepted", () => {
  it("accepts no cookie or a UTF-8/ASCII one on line 1 or 2, refuses any other", () => {
    expect(pythonEncodingAccepted("x = 1\n")).toBe(true);
    expect(pythonEncodingAccepted("#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n")).toBe(true);
    expect(pythonEncodingAccepted("# coding: utf-7\n")).toBe(false);
    expect(pythonEncodingAccepted("x = 1\r# coding: latin-1\n")).toBe(false);
    expect(pythonEncodingAccepted("x = 1\ny = 2\n# coding: utf-7\n")).toBe(true); // line 3: CPython ignores it
  });
});

describe("sameTreeWithoutComments", () => {
  const same = (a: string, b: string): boolean => {
    const ta = js.parse(a)!;
    const tb = js.parse(b)!;
    try {
      return sameTreeWithoutComments(ta, tb, new Budget(1_000_000, 1e9, () => 0));
    } finally {
      ta.delete();
      tb.delete();
    }
  };

  it("equal apart from comments", () => {
    expect(same("x = a /* c */ + b;\n", "x = a  + b;\n")).toBe(true);
    expect(same("// only\n", "\n")).toBe(true);
  });

  it("a changed token, a changed shape or a joined token is a difference", () => {
    expect(same("f(a);\n", "f(b);\n")).toBe(false);
    expect(same("x = a + b;\n", "x = a - b;\n")).toBe(false);
    expect(same("x = a + b * c;\n", "x = (a + b) * c;\n")).toBe(false);
    expect(same("let a = b in c;\n", "let a = bin c;\n")).toBe(false);
  });

  it("stops when the work budget runs out", () => {
    const src = "a;\n".repeat(10_000);
    const t = js.parse(src)!;
    try {
      expect(() => sameTreeWithoutComments(t, t, new Budget(10, 1e9, () => 0))).toThrow();
    } finally {
      t.delete();
    }
  });
});

describe("NUL", () => {
  it("text with a NUL is refused before any parse (no budget is even started)", async () => {
    let clock = 0;
    const s = await createTreeSitterStripper(modules(), { now: () => clock++ });
    expect(s.strip("javascript", "a(); // c\n\u0000\n")).toEqual({ text: "a(); // c\n\u0000\n", stripped: false, comments: [], kept: [] });
    expect(clock).toBe(0);
    expect(s.strip("javascript", "a(); // c\n").stripped).toBe(true);
    expect(clock).toBeGreaterThan(0);
  });
});

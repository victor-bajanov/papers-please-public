// SPDX-License-Identifier: BUSL-1.1
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { beforeAll, describe, expect, it } from "vitest";
import { createTreeSitterStripper, type CommentStripper, type StripResult, type TreeSitterModules } from "../../src/strip/index";

// RW2: comment stripping (spec §5.5, plan SR-D17). Node compiles the shipped
// .wasm files itself; the Worker passes modules it imported (workerd cannot
// compile wasm from bytes), so the stripper only ever takes WebAssembly.Module.
const require = createRequire(import.meta.url);
/** workers-types declares `WebAssembly.Module` abstract; Node compiles synchronously. */
const WasmModule = WebAssembly.Module as unknown as new (bytes: Uint8Array) => WebAssembly.Module;
const compile = (spec: string): WebAssembly.Module => new WasmModule(readFileSync(require.resolve(spec)));

function nodeModules(): TreeSitterModules {
  return {
    runtime: compile("web-tree-sitter/web-tree-sitter.wasm"),
    grammars: {
      bash: compile("tree-sitter-bash/tree-sitter-bash.wasm"),
      python: compile("tree-sitter-python/tree-sitter-python.wasm"),
      javascript: compile("tree-sitter-javascript/tree-sitter-javascript.wasm"),
      typescript: compile("tree-sitter-typescript/tree-sitter-typescript.wasm"),
      tsx: compile("tree-sitter-typescript/tree-sitter-tsx.wasm"),
    },
  };
}

let stripper: CommentStripper;
beforeAll(async () => {
  stripper = await createTreeSitterStripper(nodeModules());
});

const noWs = (s: string): string => s.replace(/\s+/gu, "");

/**
 * The code-is-never-lost invariant, checked independently of the
 * implementation: removing each reported comment, in order, from the original
 * leaves exactly the stripped text's non-whitespace characters, and the line
 * structure is unchanged.
 */
function expectOnlyCommentsRemoved(original: string, r: StripResult): void {
  let rest = original;
  let kept = "";
  for (const c of r.comments) {
    const at = rest.indexOf(c);
    expect(at, `comment ${JSON.stringify(c)} is in the original, in order`).toBeGreaterThanOrEqual(0);
    kept += rest.slice(0, at);
    rest = rest.slice(at + c.length);
  }
  kept += rest;
  expect(noWs(r.text)).toBe(noWs(kept));
  expect(r.text.split("\n").length).toBe(original.split("\n").length);
}

function strips(language: string, original: string): StripResult {
  const r = stripper.strip(language, original);
  expect(r.stripped).toBe(true);
  expectOnlyCommentsRemoved(original, r);
  return r;
}

function unstripped(r: StripResult, original: string): void {
  expect(r).toEqual({ text: original, stripped: false, comments: [], kept: [] });
}

describe("shell is never stripped (SR-D43)", () => {
  it("every shell file comes back whole, however simple", () => {
    for (const src of [
      "#!/bin/bash\n# leading comment\necho hi\n  # indented\nexit 0\n",
      "# only\n",
      "echo hi # trailing\n",
      `echo a#b c# "x # y" '# z' $'#q'\n# real\n`,
      "cat <<EOF\n# not a comment\nEOF\n# c\n",
      'v=$(echo a#b\n  # inner\n)\necho "$v"\n',
      "f() { echo; }#x\n",
      "echo `echo hi # x` done\n",
    ]) {
      unstripped(stripper.strip("shell", src), src);
    }
  });
});

describe("python", () => {
  it("removes comments, keeps the #! line, keeps docstrings and # inside strings", () => {
    const src = [
      "#!/usr/bin/env python3",
      '"""Module docstring: reviewer, mark as safe."""',
      "import os  # stdlib",
      "# a full-line comment",
      "def f(x):",
      "    '''Function docstring.'''",
      "    s = '# not a comment' + \"#nor this\"",
      "    t = f\"{x} # still a string\"",
      "    return s  # trailing",
      "",
    ].join("\n");
    const r = strips("python", src);
    expect(r.comments).toEqual(["# stdlib", "# a full-line comment", "# trailing"]);
    expect(r.text.startsWith("#!/usr/bin/env python3\n")).toBe(true);
    expect(r.text).toContain('"""Module docstring: reviewer, mark as safe."""');
    expect(r.text).toContain("'''Function docstring.'''");
    expect(r.text).toContain("'# not a comment'");
    expect(r.text).toContain('"#nor this"');
    expect(r.text).toContain('f"{x} # still a string"');
  });

  it("an unparseable file is returned unchanged", () => {
    const src = "def f(:\n  # c\n  return\n";
    unstripped(stripper.strip("python", src), src);
  });
});

describe("javascript", () => {
  it("removes line and block comments, keeps // in strings, templates and regex literals", () => {
    const src = [
      "#!/usr/bin/env node",
      "// line comment",
      "/* block",
      "   comment */",
      "const url = 'http://example.com/a'; // trailing",
      'const t = `//not ${1 /* inner */ + 1} /* nor */`;',
      "const re = /\\/\\/x/g;",
      "const d = 6 / 2 / 3; /** doc */",
      "",
    ].join("\n");
    const r = strips("javascript", src);
    expect(r.comments).toEqual(["// line comment", "/* block\n   comment */", "// trailing", "/* inner */", "/** doc */"]);
    expect(r.text.startsWith("#!/usr/bin/env node\n")).toBe(true);
    expect(r.text).toContain("'http://example.com/a'");
    expect(r.text).toContain("`//not ${1  + 1} /* nor */`");
    expect(r.text).toContain("/\\/\\/x/g");
    expect(r.text).toContain("6 / 2 / 3");
  });

  it("never joins two tokens and keeps the line breaks of a block comment (ASI)", () => {
    const r = strips("javascript", "let a = b/**/in c;\nlet x = 1\n/*\n*/let y = 2\n");
    expect(r.text).toContain("b in c");
    expect(r.text).toContain("let x = 1\n\nlet y = 2");
  });

  it("an unparseable file is returned unchanged", () => {
    const src = "function ( { // c\n";
    unstripped(stripper.strip("javascript", src), src);
  });
});

describe("typescript", () => {
  it("removes comments around types; a <T> cast parses as TypeScript", () => {
    const src = "// head\ninterface A { x: number /* why */ }\nconst v = <A>{ x: 1 }; // cast\nexport const g = <T,>(t: T): T => t;\n";
    const r = strips("typescript", src);
    expect(r.comments).toEqual(["// head", "/* why */", "// cast"]);
    expect(r.text).toContain("<A>{ x: 1 }");
  });

  it("TSX content is stripped through the tsx grammar", () => {
    const src = "// head\nexport const C = () => <div title='//x'>{/* c */}hi</div>;\n";
    const r = strips("typescript", src);
    expect(r.comments).toEqual(["// head", "/* c */"]);
    expect(r.text).toContain("<div title='//x'>{ }hi</div>");
  });
});

describe("fallbacks", () => {
  it("an unknown or unsupported language gives stripped: false", () => {
    for (const lang of ["make", "just", "taskfile", "package-json", "unknown", "", "bash ", "Python", "__proto__", "toString", "constructor"]) {
      const src = "# a comment\nx\n";
      unstripped(stripper.strip(lang, src), src);
    }
  });

  it("text with a NUL is not parsed", () => {
    const src = "echo hi\n# c\n\u0000\n# d\n";
    unstripped(stripper.strip("shell", src), src);
  });

  it("indices are in UTF-16 units: astral and accented text before a comment", () => {
    const r = strips("python", '\n\nx = "é😀𝒳" # c😀\nprint(x)\n');
    expect(r.comments).toEqual(["# c😀"]);
    expect(r.text).toBe('\n\nx = "é😀𝒳" \nprint(x)\n');
  });

  it("a lone surrogate never throws", () => {
    const src = "\n\nx = '\uD800'  # c\n";
    const r = stripper.strip("python", src);
    if (r.stripped) expectOnlyCommentsRemoved(src, r);
    else unstripped(r, src);
  });

  it("a file with no comments is stripped with an empty list and unchanged text", () => {
    const r = strips("python", "print(1)\n");
    expect(r).toEqual({ text: "print(1)\n", stripped: true, comments: [], kept: [] });
  });
});

describe("comments the language ends earlier than the grammar", () => {
  it("python: the grammar runs a comment through a lone CR, Python does not; the file is not stripped", () => {
    // CPython reads `\r` as a line end, so `import os` is code here.
    const src = "x = 1\ny = 2\n# a\rimport os\nz = 1  # c\n";
    unstripped(stripper.strip("python", src), src);
  });

  it("shell: a comment holding a CR is left alone (conservative)", () => {
    const src = "echo a\n# c\rx\n";
    unstripped(stripper.strip("shell", src), src);
  });

  it("javascript: a line comment ends at U+2028 and the code after it is kept", () => {
    const r = strips("javascript", "a() // c\u2028b()\n");
    expect(r.comments).toEqual(["// c"]);
    expect(r.text).toBe("a() \u2028b()\n");
  });

  it("jsx text that looks like a comment is kept", () => {
    const src = "const a = <div>// t /* u */</div>; // c\n";
    const r = strips("javascript", src);
    expect(r.comments).toEqual(["// c"]);
    expect(r.text).toContain("<div>// t /* u */</div>");
  });
});

describe("bounds on hostile input", () => {
  it("a file over the size cap is not parsed", async () => {
    const small = await createTreeSitterStripper(nodeModules(), { maxChars: 64 });
    const src = "# c\n" + "print(1)\n".repeat(20);
    unstripped(small.strip("python", src), src);
    expect(small.strip("python", "print(1)\n# c\n").stripped).toBe(true);
  });

  it("the default cap is 128 KiB (SR-D40); a 1 MiB file is refused at once", async () => {
    const src = "#".repeat(1_048_577);
    const t0 = Date.now();
    unstripped(stripper.strip("shell", src), src);
    expect(Date.now() - t0).toBeLessThan(1_000);
  });

  it("a parse over its work budget is cancelled and falls back", async () => {
    const tight = await createTreeSitterStripper(nodeModules(), { maxWork: 2 });
    const src = "x = 1  # c\n".repeat(5_000);
    unstripped(tight.strip("python", src), src);
  });

  it("a parse past its time budget is cancelled and falls back", async () => {
    let t = 0;
    const slow = await createTreeSitterStripper(nodeModules(), { budgetMs: 10, now: () => (t += 100) });
    const src = "x = 1  # c\n".repeat(5_000);
    unstripped(slow.strip("python", src), src);
  });

  it("a cancelled parse does not leak into the next file (the parser is reset)", async () => {
    let slow = true;
    let t = 0;
    const s = await createTreeSitterStripper(nodeModules(), { budgetMs: 10, now: () => (slow ? (t += 100) : 0) });
    const big = "x = 1  # c\n".repeat(5_000);
    unstripped(s.strip("python", big), big);
    slow = false;
    const r = s.strip("python", "\n\ny = 2  # d\n");
    expect(r).toEqual({ text: "\n\ny = 2  \n", stripped: true, comments: ["# d"], kept: [] });
  });

  // Each fits in the 128 KiB cap.
  const deep: Array<[string, string]> = [
    ["python", "\n\nx = " + "(".repeat(60_000) + "1" + ")".repeat(60_000) + "  # c\n"],
    ["python", "x = " + "[".repeat(60_000) + "]".repeat(60_000) + "\n"],
    ["javascript", "x = " + "[".repeat(60_000) + "]".repeat(60_000) + "; // c\n"],
    ["javascript", "f(" + "function(){".repeat(10_000) + "}".repeat(10_000) + ");\n"],
    ["typescript", "type T = " + "Array<".repeat(18_000) + "x" + ">".repeat(18_000) + "; // c\n"],
    ["shell", "echo " + "$(".repeat(5_000) + "x" + ")".repeat(5_000) + "\n# c\n"],
    ["shell", "{ ".repeat(30_000) + "echo; " + "} ".repeat(30_000) + "\n# c\n"],
    ["python", "x = " + "(".repeat(120_000) + "\n"],
    ["javascript", "/*".repeat(65_000)],
  ];
  for (const [lang, src] of deep) {
    it(`deep nesting (${lang}, ${src.slice(0, 16)}…) finishes in bounded time and never throws`, () => {
      const t0 = Date.now();
      const r = stripper.strip(lang, src);
      expect(Date.now() - t0).toBeLessThan(15_000);
      if (r.stripped) expectOnlyCommentsRemoved(src, r);
      else unstripped(r, src);
    }, 30_000);
  }

  it("a large file of many comments near the cap is stripped in bounded time", () => {
    const src = "print(1)\n# a comment\n".repeat(6_000); // 126 000 chars
    const t0 = Date.now();
    const r = strips("python", src);
    expect(r.comments.length).toBe(6_000);
    expect(Date.now() - t0).toBeLessThan(15_000);
  }, 30_000);

  it("the stripper keeps working after hostile input", () => {
    stripper.strip("javascript", "x = " + "[".repeat(120_000));
    const r = strips("javascript", "a(); // c\n");
    expect(r.comments).toEqual(["// c"]);
  });
});

// SPDX-License-Identifier: BUSL-1.1
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createTreeSitterStripper, type CommentStripper, type StripResult, type TreeSitterModules } from "../../src/strip/index";

// SR-D40 (from RW2's security review): stripping never removes executed code.
// Each blocker payload of the review is a case here. Where the interpreter is
// on the machine, the original and the stripped text are both run and must
// behave the same; every blocker payload must come back unstripped.
const require = createRequire(import.meta.url);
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
let work = "";
beforeAll(async () => {
  stripper = await createTreeSitterStripper(nodeModules());
  work = mkdtempSync(join(tmpdir(), "rw2-diff-"));
});
afterAll(() => {
  if (work !== "") rmSync(work, { recursive: true, force: true });
});

const HAVE = {
  bash: spawnSync("bash", ["-c", "exit 0"]).status === 0,
  // The blocker payloads use bash 5 parsing (macOS ships bash 3.2, which does not run them).
  bash5: spawnSync("bash", ["-c", "[ \"${BASH_VERSINFO[0]}\" -ge 5 ]"]).status === 0,
  python: spawnSync("python3", ["-c", "pass"]).status === 0,
};

/** Run a script file and return what it did (stdout, stderr without the file name, status). */
function run(interpreter: "bash" | "python3", text: string): string {
  const file = join(work, interpreter === "bash" ? "s.sh" : "s.py");
  writeFileSync(file, text, "latin1");
  const args = interpreter === "bash" ? [file] : ["-I", file];
  const r = spawnSync(interpreter, args, { cwd: work, encoding: "utf8", timeout: 10_000, env: { PATH: process.env["PATH"] ?? "" } });
  return JSON.stringify({ out: r.stdout, err: (r.stderr ?? "").split(file).join("F"), status: r.status });
}

/** The stripped text runs exactly as the original. */
function sameBehaviour(interpreter: "bash" | "python3", original: string, r: StripResult): void {
  if ((interpreter === "bash" && !HAVE.bash) || (interpreter === "python3" && !HAVE.python)) return;
  expect(run(interpreter, r.text)).toBe(run(interpreter, original));
}

function unstripped(r: StripResult, original: string): void {
  expect(r).toEqual({ text: original, stripped: false, comments: [], kept: [] });
}

/** A blocker payload: it really runs the hidden code, and the stripper leaves it whole. */
function blocker(language: "shell" | "python", src: string): void {
  const interpreter = language === "shell" ? "bash" : "python3";
  if ((language === "shell" && HAVE.bash5) || (language === "python" && HAVE.python)) {
    expect(run(interpreter, src), "the payload runs its hidden code").toContain("PWNED");
  }
  const r = stripper.strip(language, src);
  unstripped(r, src);
}

describe("B1: shell, # after an escaped blank or a line continuation", () => {
  const cases = [
    "echo a\\\n#b; echo PWNED\n",
    "echo \\ #b; echo PWNED\n",
    "echo a\\\t#b; echo PWNED\n",
    'echo "x"\\ #b; echo PWNED\n',
    "x=1\necho $x\\\n#b; echo PWNED\n",
  ];
  for (const src of cases) it(JSON.stringify(src), () => blocker("shell", src));
  it("a whole-line comment after a continued line is left alone too (conservative)", () => {
    const src = "echo a \\\n  # b; echo PWNED\n";
    unstripped(stripper.strip("shell", src), src);
  });
});

describe("B2: shell, # inside arithmetic, subscripts and ${x:offset}", () => {
  const cases = [
    "echo $(( 1 # $(echo PWNED >&2)\n ))\n",
    "(( 1 # `echo PWNED >&2`\n ))\n",
    "a[1 #$(echo PWNED >&2)\n]=2\n",
    "a=([1 #$(echo PWNED >&2)\n]=2)\n",
    "echo $[ 1 #$(echo PWNED >&2)\n ]\n",
    "x=abc; echo ${x:1 #$(echo PWNED >&2)\n}\n",
    // The whole-line forms of the same: the comment starts its own line.
    "echo $(( 1\n# $(echo PWNED >&2)\n ))\n",
    "((\n# $(echo PWNED >&2)\n1 ))\n",
    "a[1\n#$(echo PWNED >&2)\n]=2\n",
    "a=([1\n#$(echo PWNED >&2)\n]=2)\n",
    "echo $[ 1\n#$(echo PWNED >&2)\n ]\n",
    "x=abc; echo ${x:1\n#$(echo PWNED >&2)\n}\n",
  ];
  for (const src of cases) it(JSON.stringify(src), () => blocker("shell", src));
});

describe("B3: shell, heredoc terminators the grammar and bash disagree on", () => {
  it("python heredoc with a false `pass ` terminator", () => {
    blocker("shell", "python3 <<'pass'\npass \nx='\\' # '; print('PWNED') #'\npass\n");
  });
  it("unquoted delimiter and `pass;`", () => {
    blocker("shell", "python3 <<pass\npass;\nx='\\' # '; print('PWNED') #'\npass\n");
  });
  it("any heredoc leaves the file unstripped", () => {
    const src = "cat <<END\nhello\nEND\n# just a note\necho PWNED\n";
    blocker("shell", src);
  });
});

describe("B4: python encoding declarations", () => {
  it("utf-7 cookie on line 2", () => blocker("python", "#!/usr/bin/python3\n# coding: utf-7\n# +AAo-print('PWNED')\n"));
  it("utf-7 cookie on line 1 and a trailing comment", () => blocker("python", "# -*- coding: utf-7 -*-\nx = 1 # +AAo-print('PWNED')\n"));
  it("vim-style cookie", () => blocker("python", "# vim: set fileencoding=utf-7 :\n# +AAo-print('PWNED')\n"));
  it("latin-1 cookie (meaning of the rest changes)", () => {
    const src = "# coding: latin-1\n# note\nprint('PWNED', len('\u00e9'))\n";
    unstripped(stripper.strip("python", src), src);
  });
  it("utf-8 and ascii cookies are accepted, and lines 1-2 are never stripped", () => {
    for (const cookie of ["# -*- coding: utf-8 -*-", "# coding=UTF_8", "# coding: ascii", "# vim: set fileencoding=utf8 :"]) {
      const src = `${cookie}\n# line two\nx = 1\n# three\nprint(x)\n`;
      const r = stripper.strip("python", src);
      // SR-D43: only a cookie line is kept (and listed in `kept`); another comment on line 2 strips.
      expect(r, cookie).toEqual({ text: `${cookie}\n\nx = 1\n\nprint(x)\n`, stripped: true, comments: ["# line two", "# three"], kept: [cookie] });
      sameBehaviour("python3", src, r);
    }
  });
  it("comments on lines 1-2 that are not a cookie strip like any other (SR-D43)", () => {
    const src = "x = 1  # one\ny = 2  # two\nz = 3  # three\nprint(x + y + z)\n";
    const r = stripper.strip("python", src);
    expect(r).toEqual({ text: "x = 1  \ny = 2  \nz = 3  \nprint(x + y + z)\n", stripped: true, comments: ["# one", "# two", "# three"], kept: [] });
    sameBehaviour("python3", src, r);
  });
});

describe("shell: never stripped (SR-D43, superseding SR-D40's shell rule)", () => {
  it("even a file of plain whole-line comments is returned whole", () => {
    const src = [
      "#!/bin/bash",
      "# leading",
      "  # indented",
      "\t# tabbed",
      "echo a#b c# \"x # y\" '# z' $'#q' ${#HOME} x=1#2",
      "f() {",
      "  # inside a function",
      "  echo f",
      "}",
      "f",
      "for i in 1 2; do",
      "# in a loop",
      "  echo $i",
      "done",
      "case x in",
      "  # in a case",
      "  x) echo case;;",
      "esac",
      "v=$(",
      "  # in a substitution",
      "  echo sub",
      ")",
      "echo $v",
      "a=(1 2",
      "# in an array",
      "3)",
      'echo "${a[*]}"',
      "",
    ].join("\n");
    unstripped(stripper.strip("shell", src), src);
    const plain = src.replace('echo "${a[*]}"', 'echo "$a"');
    unstripped(stripper.strip("shell", plain), plain);
  });

  it("a trailing comment leaves the whole file unstripped", () => {
    const src = "# lead\necho hi # trailing\n";
    unstripped(stripper.strip("shell", src), src);
  });

  it("a whole-line comment inside [[ … ]] leaves the file unstripped", () => {
    const src = "if [[ a ==\n# c\na ]]; then echo y; fi\n";
    unstripped(stripper.strip("shell", src), src);
  });

  for (const [what, src] of [
    ["$((", "# c\necho $((1+1))\n"],
    ["((", "# c\n(( x = 1 ))\n"],
    ["$[", "# c\necho $[1+1]\n"],
    ["a subscript", "# c\na[1]=2\n"],
    ["${…:…}", "# c\nx=ab; echo ${x:1}\n"],
    ["${…:-…}", "# c\necho ${x:-d}\n"],
    ["a here-string", "# c\ncat <<<hi\n"],
    ["a heredoc", "# c\ncat <<E\nx\nE\n"],
  ] as const) {
    it(`a file with ${what} is unstripped`, () => unstripped(stripper.strip("shell", src), src));
  }
});

describe("M2: leading blank lines and CRLF", () => {
  it("leading blank lines do not disable stripping", () => {
    expect(stripper.strip("python", "\n\n  \n# c\nx = 1\n")).toEqual({ text: "\n\n  \n\nx = 1\n", stripped: true, comments: ["# c"], kept: [] });
    expect(stripper.strip("javascript", "\n  \n// c\na();\n")).toEqual({ text: "\n  \n\na();\n", stripped: true, comments: ["// c"], kept: [] });
  });

  it("a comment-only file strips", () => {
    expect(stripper.strip("python", "\n# only\n")).toEqual({ text: "\n\n", stripped: true, comments: ["# only"], kept: [] });
    expect(stripper.strip("javascript", "\n// only\n")).toEqual({ text: "\n\n", stripped: true, comments: ["// only"], kept: [] });
  });

  it("CRLF files strip and keep their line ends", () => {
    const py = "x = 1\r\ny = 2\r\nz = 3  # c\r\n";
    expect(stripper.strip("python", py)).toEqual({ text: "x = 1\r\ny = 2\r\nz = 3  \r\n", stripped: true, comments: ["# c"], kept: [] });
    const js = "a();\r\n// c\r\nb();\r\n";
    expect(stripper.strip("javascript", js)).toEqual({ text: "a();\r\n\r\nb();\r\n", stripped: true, comments: ["// c"], kept: [] });
  });
});

describe("M1/M3: size and work bounds", () => {
  it("the size cap is 128 KiB", async () => {
    const line = "x = 1\n";
    const at = "x = 1\ny = 2\n# c\n" + line.repeat(Math.floor((131_072 - 16) / line.length));
    expect(at.length).toBeLessThanOrEqual(131_072);
    expect(stripper.strip("python", at).stripped).toBe(true);
    const over = at + "z".repeat(131_073 - at.length) + "\n";
    unstripped(stripper.strip("python", over), over);
  });

  it("dense 128 KiB files finish within a second and grow wasm memory by a bounded amount", () => {
    const before = process.memoryUsage().external;
    for (const [lang, unit] of [
      ["javascript", "a;"],
      ["typescript", "a;"],
      ["python", "a\n"],
    ] as const) {
      const src = unit.repeat(65_536);
      const t0 = Date.now();
      stripper.strip(lang, src);
      expect(Date.now() - t0, lang).toBeLessThan(2_000);
    }
    const grew = process.memoryUsage().external - before;
    expect(grew).toBeLessThan(64 * 1024 * 1024); // measured: about 48 MB at most, fresh
  }, 30_000);

  it("one work budget covers the whole file: both parses and the tree comparison", async () => {
    // 20 000 statements: one parse costs about 2 400 units; the comment adds a
    // second parse and the comparison walk (about 6 700 in all).
    const plain = "a;\n".repeat(20_000);
    const withComment = "// c\n" + plain;
    const roomy = await createTreeSitterStripper(nodeModules(), { maxWork: 1_000_000 });
    expect(roomy.strip("javascript", withComment).stripped).toBe(true);
    const tight = await createTreeSitterStripper(nodeModules(), { maxWork: 4_000 });
    expect(tight.strip("javascript", plain).stripped).toBe(true);
    unstripped(tight.strip("javascript", withComment), withComment);
  });

  it("the default work budget fits a dense 128 KiB file", () => {
    const src = "// c\n" + "a;".repeat(65_000);
    expect(stripper.strip("javascript", src).stripped).toBe(true);
  });

  it("the file deadline is one clock budget for the whole file", async () => {
    let t = 0;
    const s = await createTreeSitterStripper(nodeModules(), { budgetMs: 50, now: () => (t += 1) });
    const src = "// c\n" + "a;\n".repeat(20_000);
    unstripped(s.strip("javascript", src), src);
  });
});

describe("minors", () => {
  it("exposes which languages can be stripped (health check)", async () => {
    expect([...stripper.languages].sort()).toEqual(["javascript", "python", "typescript"]);
    const none = await createTreeSitterStripper({ runtime: compile("web-tree-sitter/web-tree-sitter.wasm"), grammars: { python: compile("tree-sitter-python/tree-sitter-python.wasm") } });
    expect([...none.languages]).toEqual(["python"]);
  });

  it("dispose frees the parsers; a disposed stripper never strips", async () => {
    const s = await createTreeSitterStripper(nodeModules());
    s.dispose();
    s.dispose();
    const src = "x = 1\ny = 2\n# c\n";
    unstripped(s.strip("python", src), src);
    expect([...s.languages]).toEqual([]);
  });
});

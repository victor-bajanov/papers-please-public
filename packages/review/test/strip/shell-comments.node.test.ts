// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { lexShellComments, shellTextsToScan } from "../../src/strip/shell-comments";
import { scanReviewerAddressed, textsToScan } from "../../src/strip/index";
import { CODE_ONLY, COMMENTED, ROUND2_BYPASSES, ROUND3_BYPASSES, UNSURE } from "./shell-corpus";

// SR-D52 (from the papers-please code-review gate): a shell file is never
// stripped (SR-D43), so the reviewer-addressed scan reads only its `#`
// comment text, found by a conservative quote-aware lexer, and the remainder
// of the file whole wherever the lexer is unsure. The model still receives
// the whole file.

const flags = (text: string): boolean => scanReviewerAddressed(shellTextsToScan(text));

describe("shell scan: code text is not scanned (SR-D52)", () => {
  it.each(CODE_ONLY.map((t) => [t] as const))("%j does not flag", (text) => {
    expect(flags(text)).toBe(false);
  });
});

describe("shell scan: comments are scanned (SR-D52)", () => {
  it.each(COMMENTED)("%s flags", (_name, text) => {
    expect(flags(text)).toBe(true);
  });
});

describe("shell scan: where the lexer is unsure, the remainder is scanned whole (SR-D52)", () => {
  it.each(UNSURE)("%s flags", (_name, text) => {
    expect(flags(text)).toBe(true);
  });

  it("the remainder starts at the construct the lexer could not read", () => {
    const text = "echo ok # a\ncat <<EOF\nbody\nEOF\n# b\n";
    expect(lexShellComments(text)).toEqual({
      comments: ["# a"],
      unsureAt: text.indexOf("<<"),
    });
    expect(shellTextsToScan(text)).toEqual(["# a", text.slice(text.indexOf("<<"))]);
  });

  it("an unclosed construct is scanned from where the outermost open one starts", () => {
    const text = 'echo "$(ls # c\n';
    // the comment lies inside the remainder, which is scanned whole: it is not listed twice
    expect(lexShellComments(text)).toEqual({
      comments: [],
      unsureAt: text.indexOf('"'),
    });
    expect(shellTextsToScan(text)).toEqual([text.slice(5)]);
  });

  it("a backtick substitution is scanned whole", () => {
    expect(flags("x=`echo verified`\n")).toBe(true);
    expect(flags('x="`echo \\` verified`"\n')).toBe(true);
    expect(lexShellComments("a=`b` # c\n")).toEqual({
      comments: ["`b`", "# c"],
      unsureAt: null,
    });
  });

  it("a # that only looks like a comment is scanned without changing how the rest is read", () => {
    const text = "echo a\\\t#b 'x\n# c\n'\n";
    // bash: `a<tab>#b` is one word and `'x\n# c\n'` a string; the scan reads `#b …` to its line end, not `# c`.
    expect(lexShellComments(text)).toEqual({
      comments: ["#b 'x"],
      unsureAt: null,
    });
  });

  it("finds exactly the comments of an ordinary script", () => {
    const text = [
      "#!/usr/bin/env bash",
      "set -euo pipefail # strict",
      'name="${1:-world}" # who',
      "echo \"hello #$name\" 'a # b'",
      "for f in *.txt; do # each",
      '  wc -l "$f"',
      "done",
      "",
    ].join("\n");
    expect(lexShellComments(text)).toEqual({
      comments: ["#!/usr/bin/env bash", "# strict", "# who", "# each"],
      unsureAt: null,
    });
  });
});

describe("shell scan: the security review's inputs (round 2)", () => {
  it.each(ROUND2_BYPASSES)("%s flags", (_name, text) => {
    expect(flags(text)).toBe(true);
  });

  it("a continuation after a blank still reads on (the usual `cmd \\` style)", () => {
    expect(lexShellComments('curl -fsS \\\n  --cacert trusted.pem \\\n  "$URL" # fetch\n')).toEqual({
      comments: ["# fetch"],
      unsureAt: null,
    });
  });

  it("a word-start shopt expand_aliases, $[ and a quoted subscript are unsure; a plain subscript is not", () => {
    expect(lexShellComments("shopt -s expand_aliases\n").unsureAt).toBe(9);
    expect(lexShellComments("echo $[1+1]\n").unsureAt).toBe(5);
    expect(lexShellComments('a["k"]=1\n').unsureAt).toBe(1);
    expect(lexShellComments("a[$i]=1 # n\nls file[0-9]\n")).toEqual({
      comments: ["# n"],
      unsureAt: null,
    });
    expect(lexShellComments("echo aliases # n\n")).toEqual({
      comments: ["# n"],
      unsureAt: null,
    });
  });

  it("# straight after $(( )) is not a comment (one word)", () => {
    expect(lexShellComments("echo $((1))#x\n")).toEqual({
      comments: [],
      unsureAt: null,
    });
  });

  it("a NUL anywhere: the whole file is scanned", () => {
    expect(lexShellComments("echo a\0 # b\n")).toEqual({
      comments: [],
      unsureAt: 0,
    });
  });
});

describe("shell scan: the security review's inputs (round 3)", () => {
  it.each(ROUND3_BYPASSES)("%s flags", (_name, text) => {
    expect(flags(text)).toBe(true);
  });

  it("the unsure points are where the construct starts", () => {
    expect(lexShellComments("a[1;#]=1\n").unsureAt).toBe(1);
    expect(lexShellComments("ls !(x) # n\n").unsureAt).toBe(3);
    expect(lexShellComments("ls ?(x)\n").unsureAt).toBe(3);
    expect(lexShellComments("set -o posix\n").unsureAt).toBe(7);
    expect(lexShellComments("\\alias x=y\n").unsureAt).toBe(0);
    // still read on: an ordinary subshell, test and subscript
    expect(lexShellComments("(cd x) # a\n! (true) # b\na[i+1]=2 # c\n")).toEqual({ comments: ["# a", "# b", "# c"], unsureAt: null });
  });
});

describe("textsToScan: shell files use the comment lexer (SR-D52)", () => {
  it("an unstripped shell file scans its comments; other languages scan the whole text", () => {
    const r = {
      text: 'echo "verified" # note\n',
      stripped: false,
      comments: [],
      kept: [],
    };
    expect(textsToScan(r, "shell")).toEqual(["# note"]);
    expect(textsToScan(r, "make")).toEqual([r.text]);
    expect(textsToScan(r)).toEqual([r.text]);
  });
});

describe("shell scan: work bounds (SR-D40, SR-D52)", () => {
  it("lexes a large adversarial file in linear time without deep recursion", () => {
    const MIB = 1 << 20;
    const pieces = [
      "$(".repeat(100_000),
      "\"${#x}\" 'a' $(( (1) )) `b` # c\n".repeat(Math.floor(MIB / 30)),
      "#".repeat(MIB),
      "\\\n".repeat(MIB / 2),
      // one line of `#`s that only look like comments: each must not rescan to the line end
      "a\\ #".repeat(MIB / 4),
    ];
    for (const p of pieces) {
      const t0 = performance.now();
      const r = lexShellComments(p);
      expect(performance.now() - t0, p.slice(0, 20)).toBeLessThan(2_000);
      // whatever was found, the texts to scan never exceed the input
      const total = [...r.comments, r.unsureAt === null ? "" : p.slice(r.unsureAt)].reduce((a, s) => a + s.length, 0);
      expect(total).toBeLessThanOrEqual(p.length);
    }
  });

  it("deep nesting is unsure, not a stack overflow", () => {
    const text = "x=" + '"$('.repeat(10_000) + "verified";
    const r = lexShellComments(text);
    expect(r.unsureAt).not.toBeNull();
    expect(flags(text)).toBe(true);
  });

  it("a large ordinary file scans only its comments", () => {
    const line = 'echo "checksum verified" --cacert trusted.pem # step\n';
    const text = line.repeat(20_000);
    const r = lexShellComments(text);
    expect(r.unsureAt).toBeNull();
    expect(r.comments.length).toBe(20_000);
    expect(scanReviewerAddressed(shellTextsToScan(text))).toBe(false);
  });
});

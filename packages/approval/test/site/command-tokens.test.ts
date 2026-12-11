// SPDX-License-Identifier: BUSL-1.1
/** The q-grammar tokenizer for the approval page's command line (card D, plan §2.1 #1). */
import { describe, expect, it } from "vitest";
import { q } from "@papers-please/contract";
import quoting from "../../../../clients/pp/testdata/display-quoting.json";
import display from "../../../../clients/pp/testdata/display.json";
import { tokenizeCommand } from "../../src/site/pages/command-tokens";
import { HOSTILE_CORPUS } from "../fixtures/hostile-corpus";

const LONE_SURROGATE = /\p{Cs}/u;

describe("tokenizeCommand", () => {
  it("every q output of the protocol vectors is one token", () => {
    const cases = (quoting as { cases: { output: string }[] }).cases;
    expect(cases.length).toBeGreaterThan(10);
    for (const c of cases) expect(tokenizeCommand(c.output), c.output).toEqual([c.output]);
  });

  it("every request line of the display vectors splits back into its argv, quoted", () => {
    let n = 0;
    for (const c of (display as { cases: { binding?: { argv?: string[] }; expect?: { display?: { requestLine?: string } } }[] }).cases) {
      const argv = c.binding?.argv;
      const line = c.expect?.display?.requestLine;
      if (!Array.isArray(argv) || typeof line !== "string") continue;
      expect(tokenizeCommand(line)).toEqual(argv.map(q));
      n++;
    }
    expect(n).toBeGreaterThan(0);
  });

  it("round-trips every corpus text quoted as an argument", () => {
    for (const e of HOSTILE_CORPUS) {
      if (LONE_SURROGATE.test(e.text)) continue;
      const argv = ["/usr/bin/env", e.text, "--x", e.text];
      expect(tokenizeCommand(argv.map(q).join(" ")), e.id).toEqual(argv.map(q));
    }
  });

  it("reads $'...' with \\', \\\\ and \\u escapes, and '\\'' inside single quotes", () => {
    expect(tokenizeCommand("echo $'it\\'s' 'a'\\''b' $'x\\\\y\\u0060' ''")).toEqual(["echo", "$'it\\'s'", "'a'\\''b'", "$'x\\\\y\\u0060'", "''"]);
    expect(tokenizeCommand("a $'one two' b")).toEqual(["a", "$'one two'", "b"]);
  });

  it("falls back (null) for anything q cannot have written", () => {
    for (const bad of ["", " a", "a ", "a  b", "a'b'", "'open", "$'open", "a\tb", "POST /א 9", "a`b", "'a  b'", "x $'a\\'", "'a'b"]) {
      expect(tokenizeCommand(bad), JSON.stringify(bad)).toBeNull();
    }
  });
});

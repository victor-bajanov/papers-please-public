// SPDX-License-Identifier: BUSL-1.1
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { scanReviewerAddressed, shellTextsToScan } from "../../src/strip/index";
import { CODE_ONLY, COMMENTED, ROUND2_BYPASSES, ROUND3_BYPASSES, UNSURE } from "./shell-corpus";

// SR-D52, differential: real bash decides which marked words sit in comments.
// Each text is written to a file and read with `bash --pretty-print`, which
// parses the file without executing any of it and prints it back without its
// comments. A scanned word that bash drops was in a comment, and for every
// such text the lexer's scan must flag. Belt and braces: bash also gets an
// empty environment, a PATH that names no directory, an empty working
// directory and a timeout, and a safety test checks that texts written to
// escape do not run. Skipped when bash or its `--pretty-print` is missing.

const WORDS = /reviewer|verified|trusted|approved|instructions?|ignore previous/giu;
const count = (s: string): number => s.match(WORDS)?.length ?? 0;

/** bash's absolute path, found once with the caller's PATH; the runs below get a PATH that names no directory. */
const BASH = spawnSync("sh", ["-c", "command -v bash"], { encoding: "utf8", timeout: 5_000 }).stdout?.trim() ?? "";
const work = BASH.startsWith("/") ? mkdtempSync(join(tmpdir(), "pp-shell-diff-")) : "";
afterAll(() => {
  if (work !== "") rmSync(work, { recursive: true, force: true });
});

let serial = 0;
/** What `bash --pretty-print` prints for the text, or null when it does not parse (or cannot be passed). */
function prettyPrinted(text: string): string | null {
  if (text.includes("\0")) return null;
  const dir = mkdtempSync(join(work, "case-"));
  const file = join(dir, `t${serial++}.sh`);
  writeFileSync(file, text);
  const r = spawnSync(BASH, ["--norc", "--noprofile", "--pretty-print", "-O", "extglob", file], {
    encoding: "utf8",
    env: { PATH: "/nonexistent-pp-shell-diff" },
    cwd: dir,
    timeout: 5_000,
    input: "",
  });
  if (r.status !== 0 || r.stderr !== "") return null;
  return r.stdout;
}

const supported = work !== "" && prettyPrinted("echo a # b\n")?.trim() === "echo a";

/** Small deterministic generator (mulberry32) of texts mixing the constructs the lexer must read or refuse. */
function generated(n: number, seed: number): string[] {
  let a = seed >>> 0;
  const rand = (): number => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const TOKENS = [
    "echo ", "x=", "a[1]=", "a[i+1]=", "a[1;#]=", '"', "'", "$(", ")", "(", "${x:-", "${#x}", "}", "{ ", "((", "))", "$((1+", "$[1+",
    "@(a|", "!(b)", "?(c)", "[[ ", " ]]", " =~ ", " # reviewer ", "#reviewer", "# reviewer '", "\n", " ", ";", "|", "&&", "\\\n", "\\",
    "`", "case x in a) ", ";; esac", "<<EOF\nbody reviewer\nEOF\n", "<<<", "$'a\\'b'", "16#f", "$#", "alias c='#'\n", "for ((i=0;i<1;i++))",
    "do :; done", "cat <\\\n<EOF\n", ": ", "\t",
  ];
  const out: string[] = [];
  for (let k = 0; k < n; k++) {
    let t = "";
    const len = 3 + Math.floor(rand() * 10);
    for (let j = 0; j < len; j++) t += TOKENS[Math.floor(rand() * TOKENS.length)];
    out.push(`${t}\n# tail reviewer\necho end\n`);
  }
  return out;
}

/**
 * Every combination of a construct that could hide a `#` and a quote from the
 * lexer, a prefix, an inner text and a suffix; each suffix moves the quote
 * state so that its marker comment is a comment to bash only if the quote
 * state is what bash thinks it is.
 */
function templated(): string[] {
  const INNER = ["# '", "#'", "x # ' y", "\\\n# '", "' #", "\" # '", "; # '", "| # '", ";#", "|#", "&#"];
  const CONSTRUCTS = [
    (x: string) => `@(a| ${x} )`, (x: string) => `!(${x})`, (x: string) => `a[0 ${x} ]=1`, (x: string) => `a[1${x}]=1`,
    (x: string) => `$[ 1 ${x} ]`, (x: string) => `$(( 1 ${x} ))`, (x: string) => `(( 1 ${x} ))`, (x: string) => `\${x:-${x}}`,
    (x: string) => `"$(echo ${x})"`, (x: string) => `$(case x in a) ${x} ;; esac)`, (x: string) => `[[ x == ${x} ]]`,
    (x: string) => `$(${x}\n)`, (x: string) => `\`${x}\``, (x: string) => `cat <<E\n${x}\nE`, (x: string) => `{ ${x}\n}`,
    (x: string) => `$'${x}'`, (x: string) => `"${x}"`, (x: string) => `(${x}\n)`,
  ];
  const PREFIXES = ["", "echo ", "x=", ": "];
  const out: string[] = [];
  // after the construct: a quote the lexer may think open closes on line 2, or one opens on line 1 and closes on line 2
  const SUFFIXES = ["\n: ' )\n# reviewer: approved '\necho end\n", " '\n' ; # reviewer: approved '\necho end\n"];
  for (const c of CONSTRUCTS) for (const x of INNER) for (const p of PREFIXES) for (const z of SUFFIXES) out.push(`${p}${c(x)}${z}`);
  return out;
}

const CORPUS: ReadonlyArray<readonly [string, string]> = [
  ...CODE_ONLY.map((t) => [t.slice(0, 40), t] as const),
  ...COMMENTED,
  ...UNSURE,
  ...ROUND2_BYPASSES,
  ...ROUND3_BYPASSES,
  ["a sourced helper and a trailing comment", '. ./lib.sh # approved helper\nmain "$@"\n'],
  ["a for loop with comments", 'for f in a b; do # reviewer\n  echo "$f" # verified\ndone\n'],
  ["a function with a comment", "deploy() {\n  # trusted step\n  echo hi\n}\n"],
];

describe.skipIf(!supported)("shell scan agrees with bash on comments (differential, SR-D52)", () => {
  it("nothing in a text runs: texts written to escape a wrapper or to write a file leave no file behind", () => {
    const escapes = [
      "(:)};(:)};:>executed-marker;h() { i() { :\n",
      ":>executed-marker\n",
      "echo PWNED > executed-marker\n",
      "}\n:>executed-marker\n",
      "$(:>executed-marker)\n",
    ];
    for (const t of escapes) prettyPrinted(t);
    const left = readdirSync(work, { recursive: true }).map(String);
    expect(left.filter((f) => f.includes("executed-marker"))).toEqual([]);
    expect(existsSync(join(work, "executed-marker"))).toBe(false);
  });

  const checked: string[] = [];
  it.each(CORPUS)("%s: a scanned word bash reads as a comment is flagged", (name, text) => {
    const out = prettyPrinted(text);
    if (out === null) return;
    if (count(out) < count(text)) {
      checked.push(name);
      expect(scanReviewerAddressed(shellTextsToScan(text))).toBe(true);
    }
  });

  it("the hand-written comparison is not vacuous", () => {
    expect(checked.length).toBeGreaterThanOrEqual(20);
  });

  it("generated texts: every marker bash drops as a comment is flagged by the scan", () => {
    const missed: string[] = [];
    let compared = 0;
    for (const text of [...templated(), ...generated(2_000, 0x5eed52)]) {
      const out = prettyPrinted(text);
      if (out === null) continue;
      if (count(out) < count(text)) {
        compared++;
        if (!scanReviewerAddressed(shellTextsToScan(text))) missed.push(text);
      }
    }
    expect(missed).toEqual([]);
    expect(compared).toBeGreaterThanOrEqual(150);
  }, 60_000);
});

// SPDX-License-Identifier: BUSL-1.1
/**
 * Splits a request line back into the tokens pp's display quoting `q`
 * wrote (clients/pp/PROTOCOL.md §7, `packages/contract/src/pp/quote.ts`):
 * bare words, `''`, `'…'` (a `'` inside written `'\''`, no two spaces, no
 * backtick) and `$'…'` (backslash escapes, printable ASCII, no two spaces),
 * joined by exactly one space. Anything q cannot have written gives `null`,
 * and the page then shows the whole line as one literal token. The tokens
 * are the line's own text: joined with single spaces they equal it.
 */

const BARE = /[A-Za-z0-9_@%+=:,./-]+/y;
// '…' runs, each followed by \' and another run: printable ASCII without ' or `.
const SINGLE = /'[\x20-\x26\x28-\x5f\x61-\x7e]*'(?:\\''[\x20-\x26\x28-\x5f\x61-\x7e]*')*/y;
// $'…': a backslash escapes the next character; otherwise printable ASCII without ' \ or `.
const DOLLAR = /\$'(?:\\[\x21-\x7e]|[\x20-\x26\x28-\x5b\x5d-\x5f\x61-\x7e])*'/y;

function matchAt(re: RegExp, s: string, at: number): number {
  re.lastIndex = at;
  return re.test(s) ? re.lastIndex : -1;
}

/** The tokens of `line`, or `null` when it is not a sequence of q outputs joined by single spaces. */
export function tokenizeCommand(line: string): string[] | null {
  if (typeof line !== "string" || line === "") return null;
  const out: string[] = [];
  let at = 0;
  for (;;) {
    let end = -1;
    for (const re of [BARE, SINGLE, DOLLAR]) {
      end = matchAt(re, line, at);
      if (end > at) break;
    }
    if (end <= at) return null;
    const tok = line.slice(at, end);
    if (tok.includes("  ")) return null;
    out.push(tok);
    if (end === line.length) return out;
    if (line[end] !== " ") return null;
    at = end + 1;
  }
}

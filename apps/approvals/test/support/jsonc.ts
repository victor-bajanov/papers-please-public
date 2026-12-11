// SPDX-License-Identifier: BUSL-1.1
/**
 * Strip // and /* *\/ comments outside strings, then strict JSON.parse.
 * Reproduces the scaffold's hand-written stripper
 * (codemode-mcp apps/optical/src/__tests__/wrangler-config.test.ts); copied,
 * not imported. Trailing commas are not accepted.
 */
export function parseJsonc(src: string): any {
  let out = "";
  let i = 0;
  let inStr = false;
  while (i < src.length) {
    const c = src[i]!;
    const n = src[i + 1];
    if (inStr) {
      out += c;
      if (c === "\\") {
        out += n ?? "";
        i += 2;
        continue;
      }
      if (c === '"') inStr = false;
      i++;
    } else if (c === '"') {
      inStr = true;
      out += c;
      i++;
    } else if (c === "/" && n === "/") {
      while (i < src.length && src[i] !== "\n") i++;
    } else if (c === "/" && n === "*") {
      const end = src.indexOf("*/", i + 2);
      if (end === -1) throw new Error("unterminated block comment");
      i = end + 2;
    } else {
      out += c;
      i++;
    }
  }
  return JSON.parse(out);
}

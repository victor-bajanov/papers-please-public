// SPDX-License-Identifier: Apache-2.0
/**
 * Display quoting `q(s)` (clients/pp/PROTOCOL.md §7), for every shown string
 * built from a device's local data:
 *
 * 1. `''` for the empty string;
 * 2. `s` when every character is in `[A-Za-z0-9_@%+=:,./-]`;
 * 3. `'s'` (each `'` written `'\''`) when `s` is printable ASCII without a
 *    backtick and without two consecutive spaces;
 * 4. otherwise `$'…'`, per code point: `\\`, `\'`, the backtick as ```,
 *    U+0021–U+007E as itself, a space as itself when it starts a run and
 *    ` ` after that, anything else `\uHHHH` or `\UHHHHHHHH` (upper case).
 *
 * The output is printable ASCII with no two consecutive spaces and never a
 * backtick. A lone surrogate throws `papers-please: invalid_request` (the
 * binding refuses one before this runs). Vectors: display-quoting.json.
 */
import { invalid, isWellFormed } from "./bytes.js";

const BARE = /^[A-Za-z0-9_@%+=:,./-]+$/;
const PRINTABLE = /^[\x20-\x7e]*$/;

export function q(s: string): string {
  if (!isWellFormed(s)) throw invalid();
  if (s === "") return "''";
  if (BARE.test(s)) return s;
  if (PRINTABLE.test(s) && !s.includes("  ") && !s.includes("`")) return `'${s.replaceAll("'", "'\\''")}'`;
  let out = "$'";
  let prevSpace = false;
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (ch === " ") {
      out += prevSpace ? "\\u0020" : " ";
      prevSpace = true;
      continue;
    }
    prevSpace = false;
    if (ch === "\\") out += "\\\\";
    else if (ch === "'") out += "\\'";
    else if (ch === "`") out += "\\u0060";
    else if (cp >= 0x21 && cp <= 0x7e) out += ch;
    else if (cp <= 0xffff) out += "\\u" + cp.toString(16).toUpperCase().padStart(4, "0");
    else out += "\\U" + cp.toString(16).toUpperCase().padStart(8, "0");
  }
  return out + "'";
}
